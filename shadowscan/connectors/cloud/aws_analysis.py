"""AWS record analysis and finding builders for :class:`shadowscan.connectors.cloud.aws.AwsConnector`."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from shadowscan.connectors.cloud.aws_helpers import (
    _BEDROCK_TRUST_SERVICES,
    _BOUND_TYPES,
    _CLOUDTRAIL_TEXT_FIELDS,
    _ENVELOPE_ARN_TYPES,
    _LAYER_HINTS,
    _LLM_ENV_HINTS,
    _LLM_IMAGE_HINTS,
    _LLM_SECRET_KEYWORDS,
    _MAX_PROVENANCE_TEXT,
    _PROVENANCE_FIELDS,
    _REGISTRY_INPUT_KINDS,
    CLOUDTRAIL_EVENTS,
    _action_has_ai_scope,
    _bedrock_agent_metadata,
    _bedrock_approval_gate,
    _bedrock_malformed_functions,
    _bounded,
    _foreign_registry_record,
    _is_llm_event,
    _optional_str,
    _reportable,
    _resource_id,
    _trust_principals,
)
from shadowscan.connectors.cloud.aws_lineage import ASSUME_OPERATIONS, CloudTrailLineage, normalize_detail
from shadowscan.connectors.cloud.aws_registry import (
    AGENT_REGISTRY,
    AGENTCORE_REGISTRY,
    DESCRIPTOR_TYPES,
    KINDS,
    MAX_PROVENANCE,
    STATUSES,
    RegistryApi,
    approval_mode,
    approval_unrecognized,
    binding,
    bounded_summary,
    mapping,
    provenance_binds,
    sequence,
    source_coverage,
    text,
    unrecognized_relation,
)
from shadowscan.connectors.cloud.common import (
    RECORD_ERRORS,
    UNKNOWN_CALLER,
    RecordDispatch,
    aggregate_caller_event,
    audit_caller_assurance,
    cloud_finding,
    credential_name_matches,
    done,
    first_tag,
    name_hint,
    scan_blob,
    scan_env,
    scan_iam_actions,
)
from shadowscan.connectors.common import apply_matches, model_matches
from shadowscan.connectors.mcp_risk import record_server_risks
from shadowscan.models import Evidence, Finding, Kind, Surface
from shadowscan.registries import RECORD_KEY, RECORD_SCHEMA, registry_evidence
from shadowscan.utils.identity import has_aws_account_scope
from shadowscan.utils.redaction import sanitize_text_excerpt

if TYPE_CHECKING:
    from shadowscan.connectors.cloud.aws import AwsConnector


class AwsAnalyzer:
    """Collaborator that analyzes collected or replayed AWS records into findings."""

    def __init__(self, connector: AwsConnector) -> None:
        self.connector = connector
        self.ctx = connector.ctx
        self.index = connector.index
        self.name = connector.name
        self._registry_gaps: set[str] = set()
        self._registry_tainted = False

    def _ingest_account(self, rec: dict[str, Any], accounts: set[str]) -> bool:
        account = rec.get("account")
        if (
            self.connector._is_error_record(rec)
            or not isinstance(account, str)
            or not has_aws_account_scope("aws", account, None)
        ):
            return False
        accounts.add(account)
        return True

    def _ingest_cloudtrail(
        self,
        rec: dict[str, Any],
        lineage: CloudTrailLineage,
        callers: dict[str, dict[str, Any]],
    ) -> int:
        if "userIdentity" in rec:
            rec = normalize_detail(rec, rec.get("_region"))
        for field in _CLOUDTRAIL_TEXT_FIELDS:
            if rec.get(field) is not None and not isinstance(rec[field], str):
                raise ValueError("event field")
        # Only a named operation outside the collected set is
        # ignored; an event without its name is malformed.
        if not rec.get("eventName"):
            raise ValueError("event field")
        if rec.get("eventName") in ASSUME_OPERATIONS:
            lineage.add(rec)  # STS context for callers, never a caller itself
            return 0
        if not _is_llm_event(rec):
            return 0  # an ordinary service event in a full trail export
        if rec.get("eventName") not in CLOUDTRAIL_EVENTS:
            # Counted for its caller as before lineage existed; only the
            # listed operations carry a session trace.
            self._acc_caller(callers, rec)
            return 1
        if lineage.add(rec):
            self._acc_caller(callers, rec)
        return 0

    def _append_caller_findings(
        self,
        callers: dict[str, dict[str, Any]],
        lineage: CloudTrailLineage,
        pending: list[Finding],
    ) -> None:
        for key, agg in callers.items():
            self.ctx.check_deadline()
            try:
                finding = self._caller_finding(key, agg)
                finding.metadata["cloudtrail_lineage"] = lineage.for_principal(key)
                pending.append(finding)
            except RECORD_ERRORS:
                self.ctx.warn("cloud.aws: invalid aggregated caller fields")

    def _finalize_accounts(
        self,
        accounts: set[str],
        invalid_account: bool,
        expected_account: str | None,
        pending: list[Finding],
    ) -> None:
        if expected_account is not None:
            accounts.add(expected_account)
        ambiguous = invalid_account or len(accounts) > 1
        self.connector.account = None if ambiguous else next(iter(accounts), None)
        if ambiguous:
            self.ctx.warn(
                "cloud.aws: conflicting or invalid account envelopes; short resource identities unresolved"
            )
        for f in pending:
            self.ctx.check_deadline()
            self._resolve_finding_account(f, expected_account)

    def analyze(self, records: Iterable[dict[str, Any]]) -> Iterable[Finding]:
        # Resolve the complete export envelope before publishing identities.
        # Retain derived findings, not raw provider payloads: account records can
        # follow resources or contradict a previous envelope in concatenated dumps.
        pending: list[Finding] = []
        if self.connector.offline:
            self.connector.account = self.connector._configured_account
        self._registry_gaps = set()
        accounts: set[str] = set()
        invalid_account = False
        failure: Exception | None = None
        callers: dict[str, dict[str, Any]] = {}
        untraced = 0
        lineage = CloudTrailLineage(self.ctx.warn)
        dispatch = RecordDispatch(self.connector, "account", "cloudtrail-event", handlers=self)
        self._registry_tainted = False
        received = 0
        try:
            for rec in self._watched(records):
                kind = dispatch.kind(rec)
                if kind is None:
                    # An unreadable record may be the runtime or record a registry claim overlooks.
                    self._registry_tainted = True
                    continue
                received += kind in _REGISTRY_INPUT_KINDS
                try:
                    if kind == "account":
                        if not self._ingest_account(rec, accounts):
                            invalid_account = True
                            raise ValueError("account")
                    elif kind == "cloudtrail-event":
                        untraced += self._ingest_cloudtrail(rec, lineage, callers)
                    else:
                        f = dispatch.handlers[kind](rec)
                        if f:
                            pending.append(f)
                except RECORD_ERRORS:
                    if kind in _REGISTRY_INPUT_KINDS:
                        self._registry_tainted = True
                    dispatch.invalid()
        except Exception as exc:  # noqa: BLE001 - preserve observations before a collection failure
            failure = exc
        if not self.connector.offline and received < self.connector._registry_inputs:
            # The export rejected a record collection produced, so analysis never saw it.
            self._registry_tainted = True
        if untraced:
            self.ctx.warn(
                f"cloud.aws: {untraced} CloudTrail AI event(s) outside the lineage operation list "
                "counted for callers without session lineage",
                incomplete=False,
            )
        expected_account = self.connector.account  # configured offline, or verified by live STS
        self._append_caller_findings(callers, lineage, pending)
        self._finalize_accounts(accounts, invalid_account, expected_account, pending)
        self._unbind_unreported_regions(pending)
        self._withhold_claims_for_unresolved_resources(pending)
        self._void_registry_claims(pending)
        for f in pending:
            self.ctx.check_deadline()
            yield f
        if failure is not None:
            raise failure

    def _withhold_claims_for_unresolved_resources(self, findings: list[Finding]) -> None:
        """Withdraw registry claims when a runtime or gateway lacks the ARN a binding names.

        Such a finding (a gateway whose GetGateway was denied or returned no ARN, a runtime
        whose listing named no ARN, or either in an export written before the ARN was read)
        can match no binding, so a complete listing would read it as observed but not
        registered while its record is out of scope. Every ``listing_complete`` is withdrawn
        instead, and the scan is incomplete, live or replayed alike: a replay of a live
        export then reads exactly as the live scan did.
        """
        unresolved = any(
            f.resource_type in _BOUND_TYPES
            and source_coverage(f.resource, f.account, {str(f.region)}) != "in-scope"
            for f in findings
        )
        if not unresolved or not any(RECORD_KEY in f.metadata for f in findings):
            return
        self._registry_tainted = True
        self.ctx.warn("cloud.aws: AgentCore runtime or gateway without its ARN; registry claims withheld")

    def _watched(self, records: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        """``records``, noting a replay whose loader dropped input (it reports every drop)."""
        iterator = iter(records)
        while True:
            before = self.ctx.diagnostics_recorded()
            try:
                rec = next(iterator)
            except StopIteration:
                self._note_offline_drop(before)
                return
            self._note_offline_drop(before)
            yield rec

    def _note_offline_drop(self, before: int) -> None:
        if self.connector.offline and self.ctx.diagnostics_recorded() != before:
            self._registry_tainted = True

    def _void_registry_claims(self, findings: list[Finding]) -> None:
        """Withdraw registry completeness and scope claims when a record never reached the report.

        A record that analysis rejected, that an export or replay dropped, or whose finding
        ``run`` omits may be the runtime, gateway or registry record a claim depends on: every
        ``listing_complete`` becomes false and every in-scope binding ``unknown``, so
        reconciliation reports neither ``observed-not-registered`` nor ``registered-not-observed``.
        The scan is already incomplete through the diagnostic of each such drop.
        """
        records = [mapping(f.metadata.get(RECORD_KEY)) for f in findings if RECORD_KEY in f.metadata]
        if not records:
            return
        if not self._registry_tainted:
            for finding in findings:
                if RECORD_KEY in finding.metadata and not _reportable(finding):
                    self._registry_tainted = True
                    break
        if not self._registry_tainted:
            return
        for record in records:
            record["listing_complete"] = False
            for item in sequence(record.get("bindings")):
                if mapping(item).get("coverage") == "in-scope":
                    item["coverage"] = "unknown"

    def _unbind_unreported_regions(self, findings: list[Finding]) -> None:
        """Take registry bindings out of scope in a region whose runtime or gateway cannot be reported.

        ``run`` omits a finding that fails sanitization (with an error), so an in-scope binding
        to that region could match nothing and read as registered but not observed.
        """
        bindings = [
            item
            for finding in findings
            for item in sequence(mapping(finding.metadata.get(RECORD_KEY)).get("bindings"))
            if mapping(item).get("coverage") == "in-scope"
        ]
        if not bindings:
            return
        unreported: set[tuple[str | None, str | None]] = set()
        for finding in findings:
            # A runtime or gateway without its ARN (a gateway in an export written before
            # GetGateway was read) can match no binding either.
            if finding.resource_type in _BOUND_TYPES and (
                source_coverage(finding.resource, finding.account, {str(finding.region)}) != "in-scope"
                or not _reportable(finding)
            ):
                unreported.add((finding.account, finding.region))
        for item in bindings:
            if (item.get("account"), item.get("region")) in unreported:
                item["coverage"] = "out-of-scope"

    def _resolve_finding_account(self, finding: Finding, expected_account: str | None) -> None:
        # These resources have connector-generated ARNs, so their account is an
        # envelope claim, not independent evidence from a provider resource ARN.
        if finding.resource_type in _ENVELOPE_ARN_TYPES:
            before = finding.resource
            parts = before.split(":", 5)
            parts[4] = self.connector.account or ""
            finding.resource = ":".join(parts)
            for evidence in finding.evidence:
                if evidence.location == before:
                    evidence.location = finding.resource
            finding.account = self.connector.account
        else:
            arn = finding.resource.removeprefix("cloudtrail:")
            explicit_account = arn.split(":", 5)[4] if has_aws_account_scope("aws", None, arn) else None
            finding.account = explicit_account or self.connector.account
            scope = expected_account or self.connector.account
            # A CloudTrail caller can legitimately belong to another account, and so can
            # a record of another account's registry named in registry_arns; inventory
            # resources returned by account-scoped list APIs cannot.
            if (
                explicit_account
                and not finding.resource_type.startswith("caller/")
                and not _foreign_registry_record(finding)
                and has_aws_account_scope("aws", scope, None)
                and scope != explicit_account
            ):
                self.ctx.warn(
                    "cloud.aws: resource account differs from configured, authenticated or exported account; "
                    "identity unresolved"
                )
                finding.metadata["identity_unresolved"] = True
        if not has_aws_account_scope(finding.provider, finding.account, finding.resource):
            self.ctx.warn(
                "cloud.aws: resource lacks account scope; "
                "supply a consistent account_id or account export record"
            )
            finding.metadata["identity_unresolved"] = True
        finding.id = finding.compute_id()

    def _arn_account(self, arn: str | None) -> str | None:
        if has_aws_account_scope("aws", None, arn):
            assert arn is not None
            return arn.removeprefix("cloudtrail:").split(":", 5)[4]
        return self.connector.account

    def _h_bedrock_agent(self, rec: dict[str, Any]) -> Finding:
        arn = rec.get("agentArn") or rec.get("agentId")
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.AGENT,
            title=f"Bedrock Agent: {rec.get('agentName')}",
            resource=_resource_id(arn),
            resource_type="bedrock-agent",
            account=self._arn_account(arn),
            region=rec.get("_region"),
            first_seen=_optional_str(rec.get("createdAt")),
            last_seen=_optional_str(rec.get("updatedAt")),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_model_provider("provider.aws-bedrock")
        f.add_capability("tool-use")
        details = self._agent_version_details(rec)
        models = [rec.get("foundationModel"), *(v.get("foundationModel") for v in details.values())]
        if any(model is not None and not isinstance(model, str) for model in models):
            self.ctx.warn("cloud.aws: Bedrock agent has an invalid foundation model identifier")
        f.models = sorted({model for model in models if isinstance(model, str) and model})
        apply_matches(f, model_matches(self.index, *f.models), weight_scale=0.5)
        ags = rec.get("_action_groups") or []
        kbs = rec.get("_knowledge_bases") or []
        f.add_evidence(
            Evidence(
                signal="aws:bedrock-agent",
                description=(
                    f"Agent '{rec.get('agentName')}' ({rec.get('agentStatus')}) on "
                    f"{rec.get('foundationModel')} "
                    f"with {len(ags)} action group version(s), {len(kbs)} knowledge base association(s), "
                    f"{len(rec.get('_aliases') or [])} alias(es); role {rec.get('agentResourceRoleArn')}"
                ),
                location=arn,
                weight=0.97,
                signature="cloud.aws-bedrock-agents",
            )
        )
        for ag in ags:
            if ag.get("actionGroupState") == "DISABLED":
                continue
            ex = ag.get("actionGroupExecutor") or {}
            if ex.get("lambda"):
                f.add_capability("code-exec")
                f.add_evidence(
                    Evidence(
                        signal="aws:action-group",
                        description=(
                            f"Action group '{ag.get('actionGroupName')}' executes Lambda {ex.get('lambda')}"
                        ),
                        weight=0.4,
                    )
                )
            if ag.get("parentActionSignature") == "AMAZON.CodeInterpreter":
                f.add_capability("code-exec")
                f.add_evidence(
                    Evidence(
                        signal="aws:code-interpreter",
                        description="Built-in code interpreter enabled",
                        weight=0.4,
                    )
                )
            if ag.get("parentActionSignature") == "AMAZON.UserInput":
                # Autonomy: a person in the loop at some steps (oversight "gated"); it does not
                # make a person approve each action, so the ceiling stays open.
                f.add_tag("asks-user")
        if any(k.get("knowledgeBaseState") != "DISABLED" for k in kbs):
            f.add_capability("rag")
        if rec.get("_collaborators"):
            f.add_capability("multi-agent")
        deployed_versions = [v for v in rec.get("_versions_scanned") or [] if v != "DRAFT"]
        observed_versions = (
            [details[v] for v in deployed_versions if v in details] if deployed_versions else [rec]
        )
        if observed_versions and any(not v.get("guardrailConfiguration") for v in observed_versions):
            f.add_tag("no-guardrail")
        if rec.get("memoryConfiguration") or any(v.get("memoryConfiguration") for v in details.values()):
            f.add_capability("memory")
        f.owner = first_tag(rec.get("tags"), "owner", "Owner")
        name_hint(self.index, f, rec.get("agentName"), rec.get("description"))
        f.metadata.update(_bedrock_agent_metadata(rec, details, ags, kbs))
        if _bedrock_malformed_functions(ags):
            self.ctx.warn("cloud.aws: Bedrock action group has malformed function entries")
        gate = _bedrock_approval_gate(ags)
        if gate is not None:
            f.metadata["approval_gate"] = gate
        return done(f, self.index, Kind.AGENT)

    def _agent_version_details(self, rec: dict[str, Any]) -> dict[str, dict[str, Any]]:
        raw_details = rec.get("_version_details") or {}
        if not isinstance(raw_details, dict):
            self.ctx.warn("cloud.aws: Bedrock agent has invalid version details")
            raw_details = {}
        details: dict[str, dict[str, Any]] = {}
        for version, version_detail in raw_details.items():
            if not isinstance(version_detail, dict):
                if str(version) == "DRAFT":
                    # Older exports collapsed the self-referential DRAFT entry; the
                    # DRAFT details are the agent record itself by construction.
                    version_detail = rec
                else:
                    self.ctx.warn("cloud.aws: Bedrock agent has invalid version details")
                    continue
            details[str(version)] = version_detail
        return details

    def _h_bedrock_knowledge_base(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"Bedrock Knowledge Base: {rec.get('name')}",
            resource=_resource_id(rec.get("knowledgeBaseId") or rec.get("name")),
            resource_type="bedrock-knowledge-base",
            account=self.connector.account,
            region=rec.get("_region"),
            last_seen=_optional_str(rec.get("updatedAt")),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_capability("rag")
        f.add_evidence(
            Evidence(
                signal="aws:knowledge-base",
                description=(
                    f"Knowledge base '{rec.get('name')}' ({rec.get('status')}): "
                    f"{sanitize_text_excerpt(rec.get('description'), 120)}"
                ),
                weight=0.6,
                signature="cloud.aws-bedrock-agents",
            )
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_bedrock_flow(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.WORKFLOW,
            title=f"Bedrock Flow: {rec.get('name')}",
            resource=_resource_id(rec.get("arn") or rec.get("id")),
            resource_type="bedrock-flow",
            account=self.connector.account,
            region=rec.get("_region"),
            last_seen=_optional_str(rec.get("updatedAt")),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_model_provider("provider.aws-bedrock")
        f.add_evidence(
            Evidence(
                signal="aws:bedrock-flow",
                description=f"Flow '{rec.get('name')}' ({rec.get('status')}) v{rec.get('version')}",
                weight=0.9,
                signature="cloud.aws-bedrock-agents",
            )
        )
        return done(f, self.index, Kind.WORKFLOW)

    def _h_bedrock_logging(self, rec: dict[str, Any]) -> Finding | None:
        if "loggingConfig" not in rec or self.connector._is_error_record(rec):
            # Live collection always includes the key (null when disabled); an
            # export lacking it or carrying an error body cannot establish absence.
            self.ctx.warn(
                f"cloud.aws: Bedrock logging configuration unavailable for {rec.get('_region')}; "
                "coverage unknown",
                incomplete=True,
            )
            return None
        cfg = rec.get("loggingConfig")
        state = "enabled" if cfg else "DISABLED"
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"Bedrock model invocation logging {state} in {rec.get('_region')}",
            resource=f"arn:aws:bedrock:{rec.get('_region')}:{self.connector.account}:logging",
            resource_type="bedrock-logging",
            account=self.connector.account,
            region=rec.get("_region"),
        )
        f.add_model_provider("provider.aws-bedrock")
        destinations = (
            json.dumps({k: bool(v) for k, v in (cfg or {}).items() if k.endswith("Config")})
            if cfg
            else "not configured — LLM usage in this region is not auditable"
        )
        f.add_evidence(
            Evidence(
                signal="aws:bedrock-logging",
                description="Model invocation logging configuration: " + destinations,
                weight=0.2,
            )
        )
        if not cfg:
            f.add_tag("no-invocation-logging")
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_bedrock_guardrail(self, rec: dict[str, Any]) -> Finding | None:
        return None  # informational; agents reference guardrails directly

    def _h_bedrock_custom_model(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"Bedrock custom model: {rec.get('modelName')}",
            resource=_resource_id(rec.get("modelArn") or rec.get("modelName")),
            resource_type="bedrock-custom-model",
            account=self.connector.account,
            region=rec.get("_region"),
            first_seen=_optional_str(rec.get("creationTime")),
        )
        f.add_model_provider("provider.aws-bedrock")
        f.add_evidence(
            Evidence(
                signal="aws:custom-model",
                description=f"Custom model '{rec.get('modelName')}' based on {rec.get('baseModelName')}",
                weight=0.5,
            )
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_agentcore_runtime(self, rec: dict[str, Any]) -> Finding:
        arn = rec.get("agentRuntimeArn") or rec.get("agentRuntimeId")
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.AGENT,
            title=f"Bedrock AgentCore runtime: {rec.get('agentRuntimeName')}",
            resource=_resource_id(arn),
            resource_type="agentcore-runtime",
            account=self._arn_account(arn),
            region=rec.get("_region"),
            first_seen=_optional_str(rec.get("createdAt")),
            last_seen=_optional_str(rec.get("lastUpdatedAt")),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_capability("tool-use")
        artifact = rec.get("agentRuntimeArtifact") or {}
        image = (artifact.get("containerConfiguration") or {}).get("containerUri")
        network = (rec.get("networkConfiguration") or {}).get("networkMode")
        protocol = (rec.get("protocolConfiguration") or {}).get("serverProtocol")
        f.add_evidence(
            Evidence(
                signal="aws:agentcore-runtime",
                description=(
                    f"AgentCore runtime '{rec.get('agentRuntimeName')}' ({rec.get('status')}) "
                    f"role {rec.get('roleArn')} image {image or 'n/a'}; network {network}; protocol "
                    f"{protocol}"
                ),
                location=arn,
                weight=0.97,
                signature="cloud.aws-bedrock-agents",
            )
        )
        if image:
            apply_matches(f, self.index.match_image(image), weight_scale=0.8)
        scan_env(self.index, f, rec.get("environmentVariables"), location=arn)
        auth = rec.get("authorizerConfiguration")
        if not auth:
            f.add_tag("iam-auth-only")
        f.owner = first_tag(rec.get("tags"), "owner", "Owner")
        f.metadata.update(
            {
                "status": rec.get("status"),
                "role": rec.get("roleArn"),
                "image": image,
                "protocol": protocol,
                "network": network,
                "authorizer": bool(auth),
                "description": sanitize_text_excerpt(rec.get("description")),
            }
        )
        return done(f, self.index, Kind.AGENT)

    def _h_agentcore_gateway(self, rec: dict[str, Any]) -> Finding:
        arn = rec.get("gatewayArn") or rec.get("gatewayId")
        targets = rec.get("_targets") or []
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.MCP_SERVER,
            title=f"AgentCore Gateway (MCP): {rec.get('name')}",
            resource=_resource_id(arn),
            resource_type="agentcore-gateway",
            account=self._arn_account(arn),
            region=rec.get("_region"),
            first_seen=_optional_str(rec.get("createdAt")),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_framework("protocol.mcp")
        f.add_capability("tool-use")
        f.add_capability("saas-actions")
        f.add_evidence(
            Evidence(
                signal="aws:agentcore-gateway",
                description=(
                    f"Gateway '{rec.get('name')}' ({rec.get('status')}) protocol {rec.get('protocolType')} "
                    f"authorizer {rec.get('authorizerType')} with {len(targets)} target(s): "
                    f"{', '.join(str(t.get('name')) for t in targets[:8])}"
                ),
                location=arn,
                weight=0.95,
                signature="cloud.aws-bedrock-agents",
            )
        )
        if any(
            t.get("targetType") == "LAMBDA"
            or (t.get("targetConfiguration") or {}).get("mcp", {}).get("lambda")
            for t in targets
        ):
            f.add_capability("code-exec")
        f.metadata.update(
            {
                "protocol": rec.get("protocolType"),
                "authorizer": rec.get("authorizerType"),
                "targets": [{"name": t.get("name"), "status": t.get("status")} for t in targets][:30],
                "url": rec.get("gatewayUrl"),
            }
        )
        return done(f, self.index, Kind.MCP_SERVER)

    def _h_agentcore_memory(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"AgentCore Memory: {rec.get('name') or rec.get('id')}",
            resource=_resource_id(rec.get("arn") or rec.get("id")),
            resource_type="agentcore-memory",
            account=self.connector.account,
            region=rec.get("_region"),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_capability("memory")
        f.add_evidence(
            Evidence(
                signal="aws:agentcore-memory",
                description=f"Memory store '{rec.get('name') or rec.get('id')}' ({rec.get('status')})",
                weight=0.7,
                signature="cloud.aws-bedrock-agents",
            )
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_agentcore_browser(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"AgentCore Browser: {rec.get('name') or rec.get('browserId')}",
            resource=_resource_id(rec.get("browserArn") or rec.get("browserId")),
            resource_type="agentcore-browser",
            account=self.connector.account,
            region=rec.get("_region"),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_capability("browsing")
        f.add_evidence(
            Evidence(
                signal="aws:agentcore-browser",
                description=f"Managed browser '{rec.get('name')}' ({rec.get('status')})",
                weight=0.7,
                signature="cloud.aws-bedrock-agents",
            )
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_agentcore_code_interpreter(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"AgentCore Code Interpreter: {rec.get('name') or rec.get('codeInterpreterId')}",
            resource=_resource_id(rec.get("codeInterpreterArn") or rec.get("codeInterpreterId")),
            resource_type="agentcore-code-interpreter",
            account=self.connector.account,
            region=rec.get("_region"),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_capability("code-exec")
        f.add_evidence(
            Evidence(
                signal="aws:agentcore-code-interpreter",
                description=f"Code interpreter '{rec.get('name')}' ({rec.get('status')})",
                weight=0.7,
                signature="cloud.aws-bedrock-agents",
            )
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_agentcore_workload_identity(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.SERVICE_IDENTITY,
            title=f"AgentCore workload identity: {rec.get('name')}",
            resource=_resource_id(rec.get("workloadIdentityArn") or rec.get("name")),
            resource_type="agentcore-workload-identity",
            account=self.connector.account,
            region=rec.get("_region"),
            surface=Surface.IDENTITY,
        )
        f.add_framework("cloud.aws-bedrock-agents")
        f.add_capability("delegated-identity")
        return_urls = ", ".join(rec.get("allowedResourceOauth2ReturnUrls") or [])[:200] or "none"
        f.add_evidence(
            Evidence(
                signal="aws:agentcore-identity",
                description=f"Agent workload identity '{rec.get('name')}' (OAuth return URLs: {return_urls})",
                weight=0.8,
                signature="cloud.aws-bedrock-agents",
            )
        )
        return done(f, self.index, Kind.SERVICE_IDENTITY)

    def _h_agent_registry(self, rec: dict[str, Any]) -> None:
        self._registry_container(AGENT_REGISTRY, rec)

    def _h_agentcore_registry(self, rec: dict[str, Any]) -> None:
        self._registry_container(AGENTCORE_REGISTRY, rec)

    def _registry_container(self, api: RegistryApi, rec: dict[str, Any]) -> None:
        """A registry is reported through its records; its own record carries its coverage gaps.

        A record listing that failed, or a ``GetRegistry`` that failed, may leave no record to
        carry the gap, so the registry's record does. A registry record without these markers
        (an export written before they existed) has unknown coverage and is incomplete too.
        """
        if not api.is_registry_arn(rec.get("registryArn")):
            raise ValueError("invalid registry ARN")
        if rec.get("_listing_complete") is not True:
            self._registry_gap("cloud.aws: registry record listing incomplete; records may be missing")
        if rec.get("_detail") != "observed":
            self._registry_gap("cloud.aws: registry details unavailable; approval mode unknown")

    def _h_aws_registry_coverage(self, rec: dict[str, Any]) -> None:
        """Whether one registry listing finished: a gap that may have left no record to carry it."""
        namespace, region, arn = rec.get("namespace"), rec.get("_region"), rec.get("registryArn")
        if (
            namespace not in self.connector.registry_record_types
            or not isinstance(region, str)
            or re.fullmatch(r"[a-z0-9-]+", region) is None
            or type(rec.get("complete")) is not bool
            or (
                arn is not None
                and not (
                    namespace == AGENT_REGISTRY.registry_type
                    and AGENT_REGISTRY.is_registry_arn(arn)
                    and arn.split(":")[3] == region
                )
            )
        ):
            raise ValueError("invalid registry coverage record")
        if not rec["complete"]:
            self._registry_gap("cloud.aws: registry listing incomplete; registries or records may be missing")

    def _h_agent_registry_record(self, rec: dict[str, Any]) -> Finding:
        return self._registry_record_finding(AGENT_REGISTRY, rec, discoverable=False)

    def _h_agentcore_registry_record(self, rec: dict[str, Any]) -> Finding:
        return self._registry_record_finding(AGENTCORE_REGISTRY, rec, discoverable=False)

    def _h_agent_registry_discoverable_record(self, rec: dict[str, Any]) -> Finding:
        return self._registry_record_finding(AGENT_REGISTRY, rec, discoverable=True)

    def _registry_gap(self, message: str) -> None:
        """Report one kind of registry coverage gap once per analysis, live or replayed."""
        if message not in self._registry_gaps:
            self._registry_gaps.add(message)
            self.ctx.warn(message)

    @staticmethod
    def _validate_registry_record(
        api: RegistryApi, rec: dict[str, Any], *, discoverable: bool
    ) -> tuple[str, str, str, str, str, tuple[str | None, str | None], list[Any]]:
        registry_arn, arn, record_id = rec.get("registryArn"), rec.get("recordArn"), rec.get("recordId")
        if (
            not isinstance(arn, str)
            or not isinstance(record_id, str)
            or not api.owns(registry_arn, arn)
            or not arn.endswith(f"/{record_id}")
        ):
            raise ValueError("invalid registry record identity")
        assert isinstance(registry_arn, str)
        vendor_type, vendor_status = rec.get(api.type_field), rec.get("status")
        raw_names = (rec.get("name"), rec.get("displayName"))
        if not isinstance(vendor_type, str) or not isinstance(vendor_status, str):
            raise ValueError("invalid registry record type or status")
        if any(value is not None and not isinstance(value, str) for value in raw_names):
            raise ValueError("invalid registry record name")
        # An export is untrusted: replayed text is bounded to the lengths collection keeps.
        names = (text(raw_names[0]), text(raw_names[1]))
        entries = [] if discoverable else rec.get("provenance") or []
        if not isinstance(entries, list) or len(entries) > MAX_PROVENANCE:
            raise ValueError("invalid registry record provenance")
        return registry_arn, arn, record_id, vendor_type, vendor_status, names, entries

    def _record_registry_gaps(
        self,
        api: RegistryApi,
        rec: dict[str, Any],
        vendor_type: str,
        configuration: Any,
        entries: list[Any],
    ) -> str:
        descriptor_type = DESCRIPTOR_TYPES.get(vendor_type)
        if descriptor_type is None:
            self._registry_gap("cloud.aws: registry record type not recognized; classified as custom")
            descriptor_type = "custom"
        if approval_unrecognized(api, configuration):
            # An unknown mode still approves in a trusted registry, so the scan cannot be complete.
            self._registry_gap(
                "cloud.aws: registry approval configuration not recognized; approval mode unknown"
            )
        if any(unrecognized_relation(entry) for entry in entries):
            self._registry_gap("cloud.aws: registry record provenance relation not recognized; not bound")
        if rec.get("_detail") == "unknown":
            self._registry_gap("cloud.aws: registry record details unavailable; descriptor coverage unknown")
        if rec.get("_descriptor_parse") == "invalid":
            self._registry_gap("cloud.aws: registry record descriptor invalid; descriptor coverage unknown")
        if rec.get("_listing_complete") is False:
            self._registry_gap("cloud.aws: registry record listing incomplete; records may be missing")
        return descriptor_type

    @staticmethod
    def _attach_registry_references(
        f: Finding,
        summary: dict[str, Any],
        bindings: list[dict[str, Any]],
        name: str | None,
        arn: str,
    ) -> None:
        # Weightless locations let correlation link the record to the role it signs requests with.
        roles = [
            role
            for source in sequence(summary.get("sources"))
            for credential in sequence(mapping(source).get("credential_providers"))
            if isinstance(role := mapping(credential).get("roleArn"), str)
        ]
        for location in [*(item["resource"] for item in bindings), *roles][:MAX_PROVENANCE]:
            f.add_evidence(
                Evidence(
                    signal="aws:registry-record-reference",
                    description="Resource named by the registry record",
                    location=location,
                    weight=0.0,
                )
            )
        if mapping(summary.get("a2a")).get("auth_declared") is False:
            f.add_tag("no-auth-declared")
        mcp = mapping(summary.get("mcp"))
        remotes = sequence(mcp.get("remotes"))
        if remotes:
            record_server_risks(f, {"name": mcp.get("name") or name, "urls": list(remotes)}, arn)

    def _registry_record_finding(
        self, api: RegistryApi, rec: dict[str, Any], *, discoverable: bool
    ) -> Finding:
        """One registry record as a finding with ``metadata.registry_record``.

        The resource is the record ARN and the resource type is fixed per namespace, so the
        finding keeps its identity when the record's status or type changes. Bindings come only
        from the ``DETECTED_FROM`` provenance of a record the registry created by auto-detection
        (the runtime or gateway it detected the record from); provenance on a record created
        through the API is the publisher's assertion and binds nothing. A record read through the
        discovery API is approved-only by construction: its listing is never complete for
        reconciliation.
        """
        registry_arn, arn, record_id, vendor_type, vendor_status, names, entries = (
            self._validate_registry_record(api, rec, discoverable=discoverable)
        )
        registry = mapping(rec.get("_registry"))
        registry_name = _bounded(registry.get("name"))
        version = _bounded(rec.get("recordVersion"), 64)
        # The discovery API cannot read another account's approval configuration.
        configuration = None if discoverable else registry.get("approvalConfiguration")
        mode = approval_mode(api, configuration)
        descriptor_type = self._record_registry_gaps(api, rec, vendor_type, configuration, entries)
        status = STATUSES.get(vendor_status, "unknown")
        summary = bounded_summary(rec.get("_descriptor_summary"))
        kind = KINDS[descriptor_type]
        name = names[1] or names[0]
        f = cloud_finding(
            self.name,
            "aws",
            kind=kind,
            title=f"{api.label} record: {name or record_id}",
            resource=_resource_id(arn),
            resource_type=api.record_kind,
            account=self._arn_account(arn),
            region=rec.get("_region"),
            first_seen=_optional_str(rec.get("createdAt")),
            last_seen=_optional_str(rec.get("updatedAt")),
        )
        f.add_framework("cloud.aws-bedrock-agents")
        if descriptor_type == "mcp" or "mcp" in summary:
            f.add_framework("protocol.mcp")
        if descriptor_type == "a2a" or "a2a" in summary:
            f.add_framework("protocol.a2a")
        review = (
            # AGENTS.md: an automatic approval is not a human review. The mode is the registry's
            # setting at scan time, and a change applies only to records submitted after it, so
            # it cannot say how this record was approved.
            "; the registry currently auto-approves records; "
            "this record may not have been reviewed by a person"
            if status == "approved" and mode == "auto"
            else ""
        )
        scope = "; listed by the discovery API, which returns approved records only" if discoverable else ""
        f.add_evidence(
            registry_evidence(
                api.registry_type,
                f"{api.label} record '{name}' ({_bounded(vendor_status, 64)}, {_bounded(vendor_type, 64)} "
                f"{version}) in registry {registry_name or registry_arn}{review}{scope}",
                location=arn,
            )
        )
        bindings = (
            [item for entry in entries if (item := binding(entry)) is not None]
            if provenance_binds(rec)
            else []
        )
        self._attach_registry_references(f, summary, bindings, name, arn)
        record: dict[str, Any] = {
            "schema": RECORD_SCHEMA,
            "registry": api.registry_type,
            "registry_id": registry_arn,
            "record_id": record_id,
            "status": status,
            "descriptor_type": descriptor_type,
            "bindings": bindings,
            # A discovery listing omits every record that is not approved.
            "listing_complete": rec.get("_listing_complete") is True and not discoverable,
            "approval_mode": mode,
        }
        updated = _optional_str(rec.get("updatedAt"))
        if updated is not None:
            record["updated_at"] = updated
        f.metadata.update(
            {
                RECORD_KEY: record,
                "registry_arn": registry_arn,
                "registry_name": registry_name,
                "record_status": _bounded(vendor_status, 64),
                "record_type": _bounded(vendor_type, 64),
                "record_version": version,
                "status_reason": _bounded(rec.get("statusReason")),
                "created_by_auto_detection": (
                    auto if isinstance(auto := rec.get("createdByAutoDetection"), bool) else None
                ),
                "created_by": _bounded(rec.get("createdBy")),
                "name": names[0],
                "display_name": names[1],
                "provenance": [
                    {
                        k: _bounded(v, _MAX_PROVENANCE_TEXT)
                        for k, v in entry.items()
                        if k in _PROVENANCE_FIELDS and isinstance(v, str)
                    }
                    for entry in entries
                    if isinstance(entry, dict)
                ],
                # True only for a registry that approves records without a person.
                "registry_auto_approval": {"auto": True, "manual": False}.get(mode),
                "descriptor": summary,
            }
        )
        if discoverable:
            f.metadata["registry_coverage"] = "approved-only"
        return done(f, self.index, kind)

    def _h_lambda(self, rec: dict[str, Any]) -> Finding | None:
        arn = rec.get("FunctionArn")
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"Lambda function: {rec.get('FunctionName')}",
            resource=_resource_id(arn or rec.get("FunctionName")),
            resource_type="lambda-function",
            account=self._arn_account(arn),
            region=rec.get("_region"),
            last_seen=rec.get("LastModified"),
        )
        if rec.get("environment_coverage") == "unknown":
            # Preserve coverage when sanitized collection records are rescanned.
            self.ctx.warn("cloud.aws: Lambda environment coverage is unknown")
        scan_env(self.index, f, rec.get("Environment"), location=arn)
        for layer in rec.get("Layers") or []:
            # arn:aws:lambda:REGION:ACCOUNT:layer:NAME:VERSION -> NAME
            layer_name = layer.split(":")[6] if layer.count(":") >= 7 else layer
            hints = self.index.match_domains_in_text(layer)
            for m in hints + self.index.match_code(layer_name.replace("-", " ")):
                apply_matches(f, [m], location=arn, weight_scale=0.5)
            low = layer.lower()
            for key, sig in _LAYER_HINTS:
                if key in low:
                    sig_obj = self.index.get(sig)
                    if sig_obj:
                        if sig_obj.category == "provider":
                            f.add_model_provider(sig)
                        else:
                            f.add_framework(sig)
                        f.add_evidence(
                            Evidence(
                                signal="aws:lambda-layer",
                                description=f"Layer {layer} suggests {sig_obj.name}",
                                location=arn,
                                weight=0.5,
                                signature=sig,
                            )
                        )
        if rec.get("ImageUri"):
            apply_matches(f, self.index.match_image(rec["ImageUri"]), location=arn)
        name_hint(self.index, f, rec.get("FunctionName"), rec.get("Description"))
        scan_blob(self.index, f, rec.get("Tags") or {}, location=arn, weight_scale=0.4)
        if not f.frameworks and not f.model_providers:
            return None
        f.add_evidence(
            Evidence(
                signal="aws:lambda",
                description=(
                    f"Function '{rec.get('FunctionName')}' ({rec.get('Runtime') or rec.get('PackageType')}), "
                    f"role {rec.get('Role')}"
                ),
                location=arn,
                weight=0.2,
            )
        )
        f.owner = first_tag(rec.get("Tags"), "owner", "Owner", "team")
        f.metadata.update(
            {
                "runtime": rec.get("Runtime"),
                "role": rec.get("Role"),
                "handler": rec.get("Handler"),
                "layers": rec.get("Layers"),
                "image": rec.get("ImageUri"),
                "env_names": sorted((rec.get("Environment") or {}).keys())[:40],
                "environment_coverage": rec.get("environment_coverage", "unspecified"),
                "tags": rec.get("Tags"),
            }
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_ecs_task_definition(self, rec: dict[str, Any]) -> Finding | None:
        arn = rec.get("taskDefinitionArn")
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"ECS task definition: {rec.get('family')}",
            resource=_resource_id(arn or rec.get("family")),
            resource_type="ecs-task-definition",
            account=self._arn_account(arn),
            region=rec.get("_region"),
        )
        for c in rec.get("containers") or []:
            if c.get("image"):
                apply_matches(f, self.index.match_image(c["image"]), location=arn)
            scan_env(self.index, f, c.get("environment"), location=arn)
            for s in c.get("secrets") or []:
                apply_matches(f, self.index.match_env(str(s)), location=arn, weight_scale=0.6)
        if not f.frameworks and not f.model_providers:
            return None
        images = ", ".join(str(c.get("image")) for c in rec.get("containers") or [])[:300]
        f.add_evidence(
            Evidence(
                signal="aws:ecs",
                description=(
                    f"Task definition '{rec.get('family')}' containers: {images}; "
                    f"task role {rec.get('taskRoleArn')}"
                ),
                location=arn,
                weight=0.2,
            )
        )
        f.metadata.update(
            {
                "task_role": rec.get("taskRoleArn"),
                "containers": [
                    {"name": c.get("name"), "image": c.get("image")} for c in rec.get("containers") or []
                ],
                "task_definition_status": rec.get("status"),
                "revision": rec.get("revision"),
                "deployment_state": rec.get("deployment_state", "unknown"),
                "discovery_sources": rec.get("discovery_sources", []),
                "workload_references": rec.get("workload_references", []),
                "workload_reference_count": rec.get(
                    "workload_reference_count", len(rec.get("workload_references", []))
                ),
                "workload_references_truncated": rec.get("workload_references_truncated", False),
            }
        )
        if rec.get("workload_references"):
            f.add_evidence(
                Evidence(
                    signal="aws:ecs-workload-reference",
                    description=(
                        "Exact task definition referenced by ECS tasks or services; "
                        "this shows workload configuration, not observed model invocation."
                    ),
                    location=arn,
                    weight=0.2,
                )
            )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_sagemaker_endpoint(self, rec: dict[str, Any]) -> Finding | None:
        arn = rec.get("EndpointArn")
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.CLOUD_RESOURCE,
            title=f"SageMaker endpoint: {rec.get('EndpointName')}",
            resource=_resource_id(arn or rec.get("EndpointName")),
            resource_type="sagemaker-endpoint",
            account=self._arn_account(arn),
            region=rec.get("_region"),
            first_seen=rec.get("CreationTime"),
            last_seen=rec.get("LastModifiedTime"),
        )
        llm = False
        for m in rec.get("models") or []:
            for img in m.get("images") or []:
                if img:
                    ms = self.index.match_image(img)
                    apply_matches(f, ms, location=arn)
                    if ms or any(k in img.lower() for k in _LLM_IMAGE_HINTS):
                        llm = True
            scan_env(self.index, f, m.get("env"), location=arn)
            if any(k in json.dumps(m.get("env") or {}) for k in _LLM_ENV_HINTS):
                llm = True
        if not llm and not f.frameworks and not f.model_providers:
            return None
        if llm and not f.model_providers:
            f.add_model_provider("provider.huggingface")
        models = rec.get("models") or []
        f.add_evidence(
            Evidence(
                signal="aws:sagemaker",
                description=(
                    f"Endpoint '{rec.get('EndpointName')}' ({rec.get('EndpointStatus')}) serving "
                    f"{', '.join(str(m.get('name')) for m in models)} "
                    f"on {', '.join(str(m.get('instance')) for m in models)}"
                ),
                location=arn,
                weight=0.6,
            )
        )
        # Environment values never enter finding metadata: they are analysed
        # above and a benign value could otherwise be redacted out of sibling
        # identity fields. Keep the variable names, as the Lambda handler does.
        f.metadata.update(
            {
                "status": rec.get("EndpointStatus"),
                "models": [
                    {
                        **{k: v for k, v in m.items() if k != "env"},
                        "env_names": sorted(str(k) for k in (m.get("env") or {}))[:40],
                    }
                    for m in rec.get("models") or []
                    if isinstance(m, dict)
                ],
            }
        )
        return done(f, self.index, Kind.CLOUD_RESOURCE)

    def _h_state_machine(self, rec: dict[str, Any]) -> Finding | None:
        arn = rec.get("stateMachineArn")
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.WORKFLOW,
            title=f"Step Functions workflow with LLM steps: {rec.get('name')}",
            resource=_resource_id(arn),
            resource_type="state-machine",
            account=self._arn_account(arn),
            region=rec.get("_region"),
            first_seen=rec.get("creationDate"),
        )
        definition = rec.get("definition") or ""
        if "bedrock" not in definition.lower() and "sagemaker" not in definition.lower():
            return None
        scan_blob(self.index, f, definition, location=arn)
        if "arn:aws:states:::bedrock" in definition or "bedrock:invokeModel" in definition:
            f.add_model_provider("provider.aws-bedrock")
            f.add_evidence(
                Evidence(
                    signal="aws:sfn-bedrock",
                    description="State machine invokes Bedrock (optimized integration)",
                    location=arn,
                    weight=0.8,
                    signature="provider.aws-bedrock",
                )
            )
        # Autonomy: an unattended workflow definition. Neither approval-bypass nor initiation
        # evidence: a run can still be started by a person and wait at an approval step.
        f.add_capability("autonomous")
        f.metadata.update({"role": rec.get("roleArn")})
        return done(f, self.index, Kind.WORKFLOW)

    def _h_qbusiness_application(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.AGENT,
            title=f"Amazon Q Business application: {rec.get('displayName')}",
            resource=(
                f"arn:aws:qbusiness:{rec.get('_region')}:{self.connector.account}:"
                f"application/{rec.get('applicationId')}"
            ),
            resource_type="qbusiness-application",
            account=self.connector.account,
            region=rec.get("_region"),
            first_seen=_optional_str(rec.get("createdAt")),
            last_seen=_optional_str(rec.get("updatedAt")),
        )
        f.add_framework("cloud.aws-other-ai")
        f.add_capability("rag")
        f.add_evidence(
            Evidence(
                signal="aws:qbusiness",
                description=(
                    f"Q Business app '{rec.get('displayName')}' ({rec.get('status')}), "
                    f"identity type {rec.get('identityType')}"
                ),
                weight=0.9,
                signature="cloud.aws-other-ai",
            )
        )
        return done(f, self.index, Kind.AGENT)

    def _h_lex_bot(self, rec: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.AGENT,
            title=f"Lex bot: {rec.get('botName')}",
            resource=f"arn:aws:lex:{rec.get('_region')}:{self.connector.account}:bot/{rec.get('botId')}",
            resource_type="lex-bot",
            account=self.connector.account,
            region=rec.get("_region"),
            last_seen=_optional_str(rec.get("lastUpdatedDateTime")),
        )
        f.add_framework("cloud.aws-other-ai")
        f.add_evidence(
            Evidence(
                signal="aws:lex",
                description=(
                    f"Lex V2 bot '{rec.get('botName')}' ({rec.get('botStatus')}, type {rec.get('botType')})"
                ),
                weight=0.8,
                signature="cloud.aws-other-ai",
            )
        )
        return done(f, self.index, Kind.AGENT)

    def _h_secret_name(self, rec: dict[str, Any]) -> Finding | None:
        return self._name_only_secret(rec, "secretsmanager-secret", rec.get("ARN"))

    def _h_ssm_parameter(self, rec: dict[str, Any]) -> Finding | None:
        name = str(rec.get("Name") or "").lstrip("/")
        arn = f"arn:aws:ssm:{rec.get('_region')}:{self.connector.account}:parameter/{name}"
        return self._name_only_secret(rec, "ssm-parameter", arn)

    def _name_only_secret(self, rec: dict[str, Any], rtype: str, arn: str | None) -> Finding | None:
        name = str(rec.get("Name") or "")
        matches = credential_name_matches(self.index, name, _LLM_SECRET_KEYWORDS)
        if matches is None:
            return None
        text_hits = [
            m
            for m in self.index.match_name(name.replace("/", " ").replace("-", " "))
            if m.signature.category != "identity-app"
        ]
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.SECRET,
            title=f"Stored LLM credential ({rtype}): {name}",
            resource=arn or name,
            resource_type=rtype,
            account=self.connector.account,
            region=rec.get("_region"),
            last_seen=rec.get("LastAccessedDate") or rec.get("LastModifiedDate"),
        )
        apply_matches(f, matches + text_hits, location=arn, weight_scale=0.7)
        f.add_evidence(
            Evidence(
                signal=f"aws:{rtype}",
                description=(
                    f"{rtype} named '{name}' looks like an LLM provider credential (name only; value not "
                    "read)"
                ),
                location=arn,
                weight=0.4,
            )
        )
        f.add_tag("managed-secret")
        f.metadata.update({"name": name, "description": rec.get("Description"), "tags": rec.get("Tags")})
        return done(f, self.index, Kind.SECRET)

    def _h_iam_principal(self, rec: dict[str, Any]) -> Finding | None:
        actions = rec.get("actions") or []
        if not isinstance(actions, list) or any(not isinstance(action, str) for action in actions):
            raise ValueError("invalid IAM actions")
        default_patterns = [action for action in actions if _action_has_ai_scope(action)]
        ai_patterns = rec.get("ai_action_patterns", default_patterns)
        if not isinstance(ai_patterns, list) or any(
            not isinstance(action, str) or action not in actions or not _action_has_ai_scope(action)
            for action in ai_patterns
        ):
            raise ValueError("invalid AI action patterns")
        potential = rec.get("potential_actions") or []
        limitations = rec.get("policy_limitations") or []
        if not isinstance(potential, list) or any(not isinstance(action, str) for action in potential):
            raise ValueError("invalid potential IAM actions")
        if not isinstance(limitations, list) or any(not isinstance(limit, str) for limit in limitations):
            raise ValueError("invalid IAM policy limitations")
        if limitations:
            self.ctx.warn(
                "cloud.aws: IAM policy evidence has unevaluated semantics; effective authorization is unknown"
            )
        if not ai_patterns and not potential:
            return None
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.IAM_GRANT,
            title=f"IAM {rec.get('type')} with potential LLM/agent access: {rec.get('name')}",
            resource=_resource_id(rec.get("arn") or rec.get("name")),
            resource_type=f"iam-{str(rec.get('type', 'principal')).lower()}",
            account=self._arn_account(rec.get("arn")),
            first_seen=rec.get("created"),
            last_seen=rec.get("last_used"),
            surface=Surface.IDENTITY,
        )
        classified = scan_iam_actions(self.index, f, actions, location=rec.get("arn"))
        llm = [action for action in classified if action in ai_patterns]
        for action in potential:
            apply_matches(f, self.index.match_scope(action), location=rec.get("arn"), weight_scale=0.3)
        # Ancillary privileges remain evidence only after an AI grant exists.
        wildcard = [a for a in actions if "*" in a or "?" in a]
        principals = _trust_principals(rec.get("assume_role_policy"))
        if principals is None:
            # Unknown trust is not "no service trust": keep the grant evidence
            # but never let the scan read as complete.
            self.ctx.warn("cloud.aws: malformed IAM trust policy; trusted principals unknown")
            limitations = [*limitations, "malformed-trust-policy"]
            trust_note = "trust policy malformed, trusted principals unknown"
        else:
            trust_note = f"trusted by {', '.join(principals) or 'users/accounts'}"
        wildcard_note = " + wildcards " + ", ".join(wildcard[:3]) if wildcard else ""
        potential_note = "; potential NotAction grants " + ", ".join(potential[:8]) if potential else ""
        f.add_evidence(
            Evidence(
                signal="aws:iam",
                description=(
                    f"Policy evidence for {rec.get('type')} '{rec.get('name')}': explicit actions "
                    f"{', '.join(llm[:8]) or 'none'}{wildcard_note}{potential_note}; "
                    f"{trust_note}. Effective authorization is not evaluated."
                ),
                location=rec.get("arn"),
                weight=0.45 if llm else 0.25,
            )
        )
        if principals and _BEDROCK_TRUST_SERVICES.intersection(principals):
            f.add_framework("cloud.aws-bedrock-agents")
            f.add_tag("agent-execution-role")
        if wildcard:
            f.add_tag("wildcard-permissions")
        name_hint(self.index, f, rec.get("name"))
        f.owner = first_tag(rec.get("tags"), "owner", "Owner")
        f.metadata.update(
            {
                "principal_type": rec.get("type"),
                "llm_actions": llm[:40],
                "ai_action_patterns": ai_patterns,
                "potential_actions": potential,
                "policy_limitations": limitations,
                "effective_permissions": "not-evaluated",
                "wildcards": wildcard[:10],
                "attached_policies": rec.get("attached_policies"),
                "trusted_services": principals or [],
                "action_count": len(actions),
            }
        )
        return done(f, self.index, Kind.IAM_GRANT)

    @staticmethod
    def _acc_caller(callers: dict[str, dict[str, Any]], rec: dict[str, Any]) -> None:
        agg = aggregate_caller_event(
            callers,
            rec.get("principal") or UNKNOWN_CALLER,
            time=rec.get("eventTime"),
            tally_present={
                "agents": rec.get("userAgent"),
                "models": rec.get("modelId"),
                "ops": rec.get("eventName"),
                "ips": rec.get("sourceIp"),
            },
            seed={"identity_type": rec.get("identityType"), "regions": set(), "errors": 0},
        )
        agg["regions"].add(rec.get("_region"))
        if rec.get("errorCode"):
            agg["errors"] += 1

    def _caller_finding(self, principal: str, agg: dict[str, Any]) -> Finding:
        f = cloud_finding(
            self.name,
            "aws",
            kind=Kind.GATEWAY_CALLER,
            title=f"LLM caller (CloudTrail): {principal.rsplit('/', 1)[-1]} — {agg['events']} invocation(s)",
            resource=f"cloudtrail:{principal}",
            resource_type=f"caller/{agg.get('identity_type') or 'principal'}",
            account=self._arn_account(principal if principal.startswith("arn:") else None),
            first_seen=agg["first"],
            last_seen=agg["last"],
            surface=Surface.GATEWAY,
        )
        f.add_model_provider("provider.aws-bedrock")
        for model in list(agg["models"])[:10]:
            apply_matches(f, model_matches(self.index, model), weight_scale=0.4)
        for ua in list(agg["agents"])[:10]:
            apply_matches(f, self.index.match_user_agent(ua))
        f.models = sorted(agg["models"], key=lambda m: -agg["models"][m])[:10]
        weight = 0.5 if agg.get("identity_type") in {"AssumedRole", "AWSService", "WebIdentityUser"} else 0.3
        operations = ", ".join(f"{k}×{v}" for k, v in list(agg["ops"].items())[:5])
        f.add_evidence(
            Evidence(
                signal="aws:cloudtrail",
                description=(
                    f"{agg['events']} LLM API call(s) ({operations}) by {agg.get('identity_type')} "
                    f"{principal}"
                ),
                weight=weight,
            )
        )
        if any(op.startswith("InvokeAgent") or op == "InvokeFlow" for op in agg["ops"]):
            f.add_framework("cloud.aws-bedrock-agents")
            f.add_capability("tool-use")
        if agg.get("identity_type") == "IAMUser":
            f.add_tag("long-lived-credentials")
        name_hint(self.index, f, principal)
        f.metadata.update(
            {
                "principal": principal,
                "caller_identity_assurance": audit_caller_assurance(principal),
                "identity_type": agg.get("identity_type"),
                "events": agg["events"],
                "models": agg["models"],
                "operations": agg["ops"],
                "user_agents": dict(sorted(agg["agents"].items(), key=lambda kv: -kv[1])[:5]),
                "source_ips": dict(sorted(agg["ips"].items(), key=lambda kv: -kv[1])[:5]),
                "regions": sorted(r for r in agg["regions"] if r),
                "errors": agg["errors"],
            }
        )
        return done(f, self.index, Kind.GATEWAY_CALLER)
