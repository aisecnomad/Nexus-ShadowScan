"""AWS account scanner (boto3).

Enumerates, per region:

* Bedrock Agents (agents, action groups, knowledge bases, aliases), Bedrock Flows, Prompts,
  Bedrock AgentCore (runtimes, gateways, memories, browsers, code interpreters), guardrails,
  custom models and the model-invocation-logging configuration
* Lambda functions (env var names / plaintext credentials, layers, runtime), ECS task definitions
  (images, env), SageMaker endpoints (model images), Step Functions (Bedrock integrations)
* Amazon Q Business applications, Lex V2 bots
* IAM roles / users / policies granting Bedrock, SageMaker, Q, Lex actions (``iam-grant``)
* Secrets Manager / SSM parameter *names* hinting LLM credentials
* CloudTrail management-event callers for the last N days (``gateway-caller``).
  LookupEvents does not expose data events; import exported invocation records
  for model and agent data-plane activity.
* Opt-in (``services: [registry]``): AWS Agent Registry and AgentCore registry
  records of every status, as vendor registry records (``shadowscan.registries``),
  plus the approved records of other accounts' registries named in ``registry_arns``.

Auth: boto3 credential chain (``profile``, ``role_arn`` optional). Instance and
container role credentials require ``options.allow_instance_credentials``.
Offline export: JSONL of the raw records this connector emits (``_kind`` per record) – produce one
with ``shadowscan run cloud.aws --dump-records aws.jsonl``.
"""

from __future__ import annotations

from collections.abc import Generator, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from functools import partial
from itertools import islice
from typing import Any, ClassVar

from shadowscan.connectors.base import (
    BaseConnector,
    ConnectorContext,
    ConnectorError,
    _non_negative_limit,
    _positive_limit,
)
from shadowscan.connectors.cloud.aws_analysis import AwsAnalyzer
from shadowscan.connectors.cloud.aws_helpers import (
    _DENIED_CODES,
    _REGISTRY_INPUT_KINDS,
    _UNAVAILABLE_MARKERS,
    CLOUDTRAIL_EVENTS,
    LLM_ACTION_PREFIXES,
    _batch_error_code,
    _batches,
    _bedrock_approval_gate,
    _cloudtrail_record,
    _EcsInventory,
    _error_code,
    _failure_outcome,
    _iam_policy_signals,
    _is_account_id,
    _without_metadata,
)
from shadowscan.connectors.cloud.aws_registry import (
    AGENT_REGISTRY,
    AGENTCORE_REGISTRY,
    COVERAGE_KIND,
    DISCOVERABLE_RECORD_KIND,
    REGISTRY_ARN_PATTERN,
    RegistryApi,
    descriptor_summary,
    provenance,
    source_coverage,
    text,
)
from shadowscan.connectors.cloud.common import (
    InvalidPageTokenError,
    guarded_record,
    next_page_token,
    string_list,
)
from shadowscan.connectors.cloud.credentials import (
    allow_instance_credentials,
    configure_aws_session,
    reject_instance_profile_sources,
)
from shadowscan.models import Finding, Surface

__all__ = [
    "AwsConnector",
    "CLOUDTRAIL_EVENTS",
    "DEFAULT_REGIONS",
    "DEFAULT_SERVICES",
    "KNOWN_SERVICES",
    "LLM_ACTION_PREFIXES",
    "MAX_LIST_PAGES",
    "_bedrock_approval_gate",
    "_cloudtrail_record",
    "_iam_policy_signals",
]

DEFAULT_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1", "ap-northeast-1"]
KNOWN_SERVICES = frozenset(
    {
        "bedrock",
        "agentcore",
        "lambda",
        "ecs",
        "sagemaker",
        "stepfunctions",
        "qbusiness",
        "lex",
        "iam",
        "secrets",
        "cloudtrail",
        "registry",
    }
)
# Registry listing is opt-in: it needs agent-registry permissions that existing roles lack, and
# an upgrade must not add API calls, findings or denials (exit 3) to a configured scan.
DEFAULT_SERVICES = KNOWN_SERVICES - {"registry"}
MAX_LIST_PAGES = 1000
# AgentCore tool and identity inventories: (record _kind, list operation, items key).
_AGENTCORE_LISTS = (
    ("agentcore-browser", "list_browsers", "browserSummaries"),
    ("agentcore-code-interpreter", "list_code_interpreters", "codeInterpreterSummaries"),
    ("agentcore-workload-identity", "list_workload_identities", "workloadIdentities"),
)
# Live scope attestation: per `services` value, the listings whose requests do not depend
# on earlier responses. They enter the scope fingerprint with their region. Every other
# call (one per agent, gateway, function, registry...) is a detail: recorded without
# region and never fingerprinted, so a new resource does not change the scope.
_SCOPE_ENUMERATIONS: dict[str, frozenset[str]] = {
    "regions": frozenset({"describe_regions"}),
    "bedrock": frozenset(
        {
            "list_agents",
            "list_knowledge_bases",
            "list_flows",
            "get_model_invocation_logging_configuration",
            "list_guardrails",
            "list_custom_models",
        }
    ),
    "agentcore": frozenset(
        {"list_agent_runtimes", "list_gateways", "list_memories", *(op for _, op, _ in _AGENTCORE_LISTS)}
    ),
    "lambda": frozenset({"list_functions"}),
    "ecs": frozenset({"list_clusters", "list_task_definition_families"}),
    "sagemaker": frozenset({"list_endpoints"}),
    "stepfunctions": frozenset({"list_state_machines"}),
    "qbusiness": frozenset({"list_applications"}),
    "lex": frozenset({"list_bots"}),
    "secrets": frozenset({"list_secrets", "describe_parameters"}),
    "iam": frozenset({"get_account_authorization_details"}),
    "cloudtrail": frozenset({"lookup_events"}),
    "registry": frozenset({"list_registries", "list_discoverable_registry_records"}),
}
# Options a live scope attestation repeats: never credentials or the credential source.
_SCOPE_OPTIONS = frozenset(
    {
        "account_id",
        "role_arn",
        "regions",
        "services",
        "cloudtrail_days",
        "max_lambda",
        "max_ecs_api_calls",
        "max_registry_records",
        "registry_arns",
    }
)


class AwsConnector(BaseConnector):
    name: ClassVar[str] = "cloud.aws"
    _ENV_VALUES_ARE_CONFIGURATION: ClassVar[bool] = True
    surface: ClassVar[Surface] = Surface.CLOUD
    provider: ClassVar[str | None] = "aws"
    requires: ClassVar[list[str]] = ["boto3"]
    description: ClassVar[str] = (
        "Bedrock Agents / AgentCore, Lambda, ECS, SageMaker, Step Functions, Q Business, Lex, IAM grants, "
        "secret names and CloudTrail LLM callers; opt-in AWS Agent Registry and AgentCore registry records."
    )
    emits_registry_records: ClassVar[bool] = True
    registry_record_types: ClassVar[frozenset[str]] = frozenset(
        {AGENT_REGISTRY.registry_type, AGENTCORE_REGISTRY.registry_type}
    )
    attests_live_scope: ClassVar[bool] = True
    scope_options: ClassVar[frozenset[str]] = _SCOPE_OPTIONS
    config_keys: ClassVar[dict[str, str]] = {
        "profile": "AWS profile (env AWS_PROFILE)",
        "role_arn": "role to assume before scanning",
        "account_id": (
            "expected AWS account id for live scans (verified through STS); account label for offline exports"
        ),
        "allow_instance_credentials": (
            "allow EC2/ECS credential discovery (default false; inherited from options)"
        ),
        "regions": f"regions to scan (default {DEFAULT_REGIONS}; 'all' = every enabled region)",
        "services": (
            "subset of: bedrock, agentcore, lambda, ecs, sagemaker, stepfunctions, qbusiness, lex, iam, "
            "secrets, cloudtrail, registry (default: all except registry)"
        ),
        "cloudtrail_days": (
            "look-back window in days for LLM invocation events, a non-negative integer "
            "(default 7, 0 disables)"
        ),
        "max_lambda": "cap on Lambda functions per region, a positive integer (default 2000)",
        "max_ecs_api_calls": (
            "cap on ECS list/detail API calls per region, a positive integer "
            "(default 2000; reaching it marks coverage incomplete)"
        ),
        "max_registry_records": (
            "cap on registry records per region and registry namespace, a positive integer "
            "(default 1000; reaching it marks coverage incomplete)"
        ),
        "registry_arns": (
            "exact agent-registry registry ARNs of other accounts to read through the discovery API, "
            "which lists approved records only (needs services: registry)"
        ),
        "input": "offline: JSONL of dumped records",
    }
    offline_formats: ClassVar[str] = "JSONL dump of records"

    def __init__(self, ctx: ConnectorContext):
        super().__init__(ctx)
        try:
            regions = string_list(ctx.get("regions"), "regions", pattern=r"[a-z0-9-]+")
            self.regions = regions or DEFAULT_REGIONS
            self._default_regions = not regions
            services = string_list(ctx.get("services"), "services") or sorted(DEFAULT_SERVICES)
            registry_arns = string_list(
                ctx.get("registry_arns"), "registry_arns", pattern=REGISTRY_ARN_PATTERN
            )
        except ValueError as exc:
            raise ConnectorError(f"cloud.aws: {exc}") from None
        unknown = sorted(set(services) - KNOWN_SERVICES)
        if unknown:
            raise ConnectorError(
                f"cloud.aws: unknown services {', '.join(unknown)}; "
                f"choose from {', '.join(sorted(KNOWN_SERVICES))}"
            )
        if "all" in self.regions and self.regions != ["all"]:
            raise ConnectorError("cloud.aws: regions 'all' cannot be combined with explicit regions")
        if registry_arns and "registry" not in services:
            # Never accept a registry scope that collection would silently skip.
            raise ConnectorError("cloud.aws: registry_arns needs 'registry' in services")
        self.services = set(services)
        self.registry_arns: list[str] = registry_arns or []
        self.cloudtrail_days = _non_negative_limit(ctx.get("cloudtrail_days", 7), "cloudtrail_days")
        self.max_lambda = _positive_limit(ctx.get("max_lambda", 2000), "max_lambda")
        self.max_ecs_api_calls = _positive_limit(ctx.get("max_ecs_api_calls", 2000), "max_ecs_api_calls")
        self.max_registry_records = _positive_limit(
            ctx.get("max_registry_records", 1000), "max_registry_records"
        )
        # Registry collection state, reset by every collection run.
        self._agentcore_regions: set[str] = set()
        self._listed_registries: set[str] = set()
        self._registry_counts: dict[tuple[str, str], int] = {}
        # Registry coverage gaps already reported by this analysis run.
        self._registry_gaps: set[str] = set()
        # Records of _REGISTRY_INPUT_KINDS that collection produced, and whether analysis lost one.
        self._registry_inputs = 0
        self._registry_tainted = False
        account = ctx.get("account_id")
        # YAML numeric account IDs are common; never pad an already-truncated
        # identifier or accept booleans/floats as a cloud account identity.
        if isinstance(account, int) and not isinstance(account, bool):
            account = str(account)
        if account is not None and (not isinstance(account, str) or not account.strip()):
            raise ConnectorError("cloud.aws: account_id must be a nonempty string")
        if not self.offline and account is not None and not _is_account_id(account):
            raise ConnectorError(
                "cloud.aws: account_id must be exactly 12 ASCII digits (quote identifiers with leading zeros)"
            )
        self.account: str | None = account
        self._configured_account = account
        self._session: Any = None
        # The `services` value and region (or "global") of the listing in progress, for the
        # live scope record; empty outside collection.
        self._scope: tuple[str, str] = ("", "")
        self._analyzer = AwsAnalyzer(self)

    # ------------------------------------------------------------- session
    @staticmethod
    def _sdk_config() -> Any:
        from botocore.config import Config

        # Apply finite transport/retry bounds to STS as well as inventory calls.
        return Config(
            connect_timeout=10,
            read_timeout=30,
            ignore_configured_endpoint_urls=True,
            retries={"mode": "standard", "total_max_attempts": 3},
        )

    def _session_(self) -> Any:
        if self._session is not None:
            return self._session
        import boto3
        from botocore.loaders import Loader
        from botocore.session import Session

        profile = self.ctx.get("profile", env="AWS_PROFILE")
        # Configure this session only: process-wide environment changes race with
        # concurrent scans and can unexpectedly enable metadata access elsewhere.
        sdk_session = Session(profile=profile)
        # Endpoint rules are executable destination configuration too. Ignore
        # AWS_DATA_PATH and ~/.aws/models; both can override signed service
        # destinations even when configured endpoint URLs are disabled.
        sdk_session.register_component(
            "data_loader",
            Loader(
                extra_search_paths=[Loader.BUILTIN_DATA_PATH],
                include_default_search_paths=False,
            ),
        )
        sdk_session.set_default_client_config(self._sdk_config())
        allow_instance = allow_instance_credentials(self.ctx.get("allow_instance_credentials", False))
        configure_aws_session(sdk_session, allow_instance=allow_instance)
        if not allow_instance:
            # AssumeRoleProvider has its own source chain; removing providers
            # from this session alone cannot override a named instance profile.
            reject_instance_profile_sources(sdk_session, profile)
        session = boto3.Session(botocore_session=sdk_session)
        role = self.ctx.get("role_arn")
        try:
            if role:
                sts = session.client("sts", config=self._sdk_config())
                creds = sts.assume_role(RoleArn=role, RoleSessionName="shadowscan")["Credentials"]
                session = boto3.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    botocore_session=sdk_session,
                )
            account = session.client("sts", config=self._sdk_config()).get_caller_identity()["Account"]
            if not _is_account_id(account):
                raise ValueError("invalid STS account identifier")
        except Exception as exc:
            raise ConnectorError(f"cloud.aws: cannot authenticate ({type(exc).__name__})") from exc
        if self.account is not None and self.account != account:
            raise ConnectorError(
                "cloud.aws: configured account_id does not match the authenticated AWS account"
            )
        self.account = account
        self._session = session
        # The account STS reported, never the caller ARN: SSO and session names vary between
        # runs and can carry personal data. A configured role_arn is a requested option.
        self.ctx.attest_principal("aws", "account", account, "sts:GetCallerIdentity")
        return session

    def _client(self, service: str, region: str | None = None) -> Any:
        return self._session_().client(service, region_name=region, config=self._sdk_config())

    def _regions(self) -> list[str]:
        if self.regions == "all" or self.regions == ["all"]:
            ec2 = self._client("ec2", "us-east-1")
            try:
                regions = [r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"]]
            except Exception as exc:
                self.ctx.attest_operation("regions", "describe_regions", "global", _failure_outcome(exc))
                raise
            self.ctx.attest_operation("regions", "describe_regions", "global", "ok")
            return regions
        return list(self.regions)

    def _scoped(
        self, service: str, partition: str, records: Iterable[dict[str, Any]]
    ) -> Iterator[dict[str, Any]]:
        """Re-yield one service's records, attributing its listings to ``service`` and ``partition``."""
        outer = self._scope
        self._scope = (service, partition)
        try:
            yield from records
        finally:
            self._scope = outer

    def _attest_call(
        self,
        operation: str,
        outcome: str,
        *,
        enumeration: bool | None = None,
        scope: tuple[str, str] | None = None,
    ) -> None:
        """Record one call's outcome under the listing scope in progress (nothing outside collection)."""
        service, partition = scope or self._scope
        if not service:
            return
        if enumeration is None:
            enumeration = operation in _SCOPE_ENUMERATIONS.get(service, ())
        self.ctx.attest_operation(
            service, operation, partition if enumeration else None, outcome, enumeration=enumeration
        )

    def _pages(self, client: Any, op: str, **kwargs: Any) -> Iterator[dict[str, Any]]:
        """Keep successful pages when a later provider request fails."""
        outcome = "ok"
        scope = self._scope  # the listing's own scope, even if the generator is closed later
        try:
            try:
                paginator = client.get_paginator(op)
            except Exception as exc:  # some operations are not pageable
                if type(exc).__name__ != "OperationNotPageableError":
                    raise
                # Only failure to create a paginator permits the manual path.
                paginator = None
            if paginator is None:
                complete = yield from self._manual_pages(client, op, kwargs)
                if not complete:
                    outcome = "truncated"
                return
            for number, page in enumerate(islice(paginator.paginate(**kwargs), MAX_LIST_PAGES), start=1):
                if not isinstance(page, dict):
                    raise ValueError("invalid AWS list page")
                yield page
                if number == MAX_LIST_PAGES:
                    # Inspect the last response without fetching another page.
                    tokens = ("nextToken", "NextToken", "NextMarker", "Marker")
                    if page.get("IsTruncated") or any(page.get(key) for key in tokens):
                        outcome = "truncated"
                        self.ctx.warn(f"cloud.aws: {op} pagination limit reached")
                    return
        except Exception as exc:  # noqa: BLE001 - preserve pages already yielded
            outcome = _failure_outcome(exc)
            code = _error_code(exc)
            denied = code in _DENIED_CODES
            detail = f"access denied ({code})" if denied else type(exc).__name__
            self.ctx.warn(f"cloud.aws: {op} collection failed ({detail})")
        finally:
            # Also when the consumer stops early; a consumer that caps a listing records the
            # truncation itself, and the most severe outcome is kept.
            self._attest_call(op, outcome, scope=scope)

    def _manual_pages(
        self, client: Any, op: str, kwargs: dict[str, Any]
    ) -> Generator[dict[str, Any], None, bool]:
        """Follow ``nextToken``/``NextToken`` by hand for operations without a paginator.

        Returns False when the page limit stopped the listing.
        """
        seen: set[str] = set()
        request = dict(kwargs)
        for _ in range(MAX_LIST_PAGES):
            page = getattr(client, op)(**request)
            if not isinstance(page, dict):
                raise ValueError("invalid AWS list page")
            yield page
            token_key = "nextToken" if "nextToken" in page else "NextToken"
            try:
                token = next_page_token(page.get(token_key), seen)
            except InvalidPageTokenError:
                raise ValueError("invalid or repeated AWS pagination token") from None
            if token is None:
                return True
            request[token_key] = token
        self.ctx.warn(f"cloud.aws: {op} pagination limit reached")
        return False

    def _paginate(self, client: Any, op: str, key: str, **kwargs: Any) -> Iterator[dict[str, Any]]:
        for page in self._pages(client, op, **kwargs):
            if key not in page or "error" in page or "Error" in page:
                self._attest_call(op, "failed")
                self.ctx.warn(f"cloud.aws: missing or failed {key} page for {op}")
                continue
            items = page[key]
            if not isinstance(items, list):
                self._attest_call(op, "failed")
                self.ctx.warn(f"cloud.aws: invalid {key} page for {op}")
                continue
            for item in items:
                if not isinstance(item, dict):
                    self._attest_call(op, "failed")
                    self.ctx.warn(f"cloud.aws: invalid {key} record for {op}")
                    continue
                yield item

    def _list_items(self, client: Any, op: str, key: str, **kwargs: Any) -> list[dict[str, Any]]:
        """Every item of a paginated listing, read in full before any detail call.

        Provider failures keep the pages already read (see ``_pages``); any other
        failure yields no items and marks coverage incomplete (see ``_safe``).
        """
        return self._safe(list, self._paginate(client, op, key, **kwargs)) or []

    def _safe(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        """Call one SDK operation; a failure warns, marks coverage incomplete and returns None.

        The diagnostic names the operation and the provider's error code or
        the exception type, never the message: SDK errors echo request
        arguments, which are built from untrusted response fields, and
        denied-authorization messages can carry encoded policy context.
        A named SDK operation's outcome is recorded for the live scope.
        """
        result, outcome = self._call(fn, *args, **kwargs)
        operation = getattr(fn, "__name__", None)
        if isinstance(operation, str) and operation.isidentifier() and not isinstance(fn, type):
            self._attest_call(operation, outcome)
        return result

    def _resource_tags(self, client: Any, arn: Any) -> dict[str, str]:
        """The tags of one Bedrock or AgentCore resource, through ``ListTagsForResource``.

        Both control planes return a string map under ``tags``. ``GetAgent`` and
        ``GetAgentRuntime`` carry no tags, so this is the only way an agent's
        ``owner`` tag reaches its finding. Without an ARN (a listing whose
        detail call already failed) there is nothing to look up; a denied or
        failed call is reported by ``_safe`` and a malformed response here, and
        the resource is recorded without tags either way.
        """
        if not isinstance(arn, str) or not arn:
            return {}
        response = self._safe(client.list_tags_for_resource, resourceArn=arn)
        if response is None:
            return {}
        tags = response.get("tags") if isinstance(response, dict) else None
        if not isinstance(tags, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in tags.items()
        ):
            # The call returned, so _safe recorded it as ok; its data was rejected (as in _paginate).
            self._attest_call("list_tags_for_resource", "failed")
            self.ctx.warn("cloud.aws: invalid list_tags_for_resource response; owner coverage incomplete")
            return {}
        return tags

    def _call(self, fn: Any, *args: Any, **kwargs: Any) -> tuple[Any, str]:
        """``_safe`` without recording: the result (None on failure) and the live scope outcome."""
        try:
            return fn(*args, **kwargs), "ok"
        except Exception as exc:  # noqa: BLE001 - every failure below is reported as incomplete coverage
            code = _error_code(exc)
            msg = str(exc)
            operation = getattr(fn, "__name__", None)
            where = f" {operation}" if isinstance(operation, str) and operation.isidentifier() else ""
            detail = code or type(exc).__name__
            if code in _DENIED_CODES or "UnauthorizedOperation" in msg or "not authorized" in msg:
                self.ctx.warn(f"cloud.aws:{where} access denied ({detail})", incomplete=True)
            elif any(marker in msg for marker in _UNAVAILABLE_MARKERS):
                self.ctx.warn(f"cloud.aws:{where} service coverage unavailable ({detail})", incomplete=True)
            else:
                self.ctx.warn(f"cloud.aws:{where} request failed ({detail})", incomplete=True)
            return None, _failure_outcome(exc)

    # -------------------------------------------------------------- collect
    def collect(self) -> Iterable[dict[str, Any]]:
        self._registry_inputs = 0
        for rec in self._service_records():
            self._registry_inputs += rec.get("_kind") in _REGISTRY_INPUT_KINDS
            yield rec

    def _service_records(self) -> Iterator[dict[str, Any]]:
        # Explicit region lists do not create a client. Authenticate before
        # emitting account metadata rather than relying on region discovery.
        self._session_()
        regions = self._regions()
        self.ctx.attest_partition("regions", regions)
        acct = self.account
        if self._default_regions and self.services - {"iam"}:
            # Informational: the operator chose no scope, so name what was and was not covered.
            self.ctx.warn(
                "cloud.aws: no 'regions' option set; scanned only the default regions "
                f"({', '.join(regions)}). "
                "Resources in other regions were not scanned. Set 'regions' to a list, or "
                "'regions: all' for every enabled region, to change the scope",
                incomplete=False,
            )
        yield {"_kind": "account", "account": acct, "regions": regions}
        self._agentcore_regions = set()
        self._listed_registries = set()
        self._registry_counts = {}
        if "iam" in self.services:
            yield from self._scoped("iam", "global", self._collect_iam())
        regional = (
            ("bedrock", self._collect_bedrock),
            ("agentcore", self._collect_agentcore),
            ("lambda", self._collect_lambda),
            ("ecs", self._collect_ecs),
            ("sagemaker", self._collect_sagemaker),
            ("stepfunctions", self._collect_stepfunctions),
            ("qbusiness", self._collect_q),
            ("lex", self._collect_lex),
            ("secrets", self._collect_secret_names),
            ("cloudtrail", self._collect_cloudtrail),
        )
        for region in regions:
            for service, collector in regional:
                if service not in self.services or (service == "cloudtrail" and self.cloudtrail_days <= 0):
                    continue
                before = self.ctx.diagnostics_recorded()
                yield from self._scoped(service, region, collector(region))
                # Registry bindings to this region's runtimes and gateways are in scope only when
                # nothing was denied, truncated or malformed here, including while exporting and
                # analysing them (an export rejects a record it cannot sanitize with an error).
                if service == "agentcore" and self.ctx.diagnostics_recorded() == before:
                    self._agentcore_regions.add(region)
        if "registry" in self.services:
            # After every region: a record can bind a runtime or gateway of any scanned region.
            for region in regions:
                yield from self._scoped("registry", region, self._collect_registries(region))
            yield from self._collect_registry_arns()

    def _collect_bedrock(self, region: str) -> Iterator[dict[str, Any]]:
        ba = self._client("bedrock-agent", region)
        for summary in self._list_items(ba, "list_agents", "agentSummaries"):
            agent = guarded_record(self, "Bedrock agent", partial(self._bedrock_agent, ba, summary, region))
            if agent is not None:
                yield agent
        for kb in self._list_items(ba, "list_knowledge_bases", "knowledgeBaseSummaries"):
            kb["_kind"] = "bedrock-knowledge-base"
            kb["_region"] = region
            yield kb
        for flow in self._list_items(ba, "list_flows", "flowSummaries"):
            flow["_kind"] = "bedrock-flow"
            flow["_region"] = region
            yield flow
        b = self._client("bedrock", region)
        cfg = self._safe(b.get_model_invocation_logging_configuration)
        if cfg is not None:
            yield {"_kind": "bedrock-logging", "_region": region, "loggingConfig": cfg.get("loggingConfig")}
        for g in self._list_items(b, "list_guardrails", "guardrails"):
            g["_kind"] = "bedrock-guardrail"
            g["_region"] = region
            yield g
        for m in self._list_items(b, "list_custom_models", "modelSummaries"):
            m["_kind"] = "bedrock-custom-model"
            m["_region"] = region
            yield m

    def _bedrock_agent(self, ba: Any, summary: dict[str, Any], region: str) -> dict[str, Any]:
        """One agent with its aliases and, for DRAFT and every aliased version, its tools and sources."""
        detail = self._safe(ba.get_agent, agentId=summary["agentId"])
        agent: dict[str, Any] = (detail or {}).get("agent", summary)
        agent["_kind"] = "bedrock-agent"
        agent["_region"] = region
        agent_id = summary["agentId"]
        aliases = self._list_items(ba, "list_agent_aliases", "agentAliasSummaries", agentId=agent_id)
        agent["_aliases"] = aliases
        # An alias can route to a published version with different actions
        # from DRAFT. List summaries do not contain executors or built-ins.
        versions = {"DRAFT"}
        for alias in aliases:
            routes = alias.get("routingConfiguration") or []
            for route in routes:
                # Provider JSON is untrusted: a version that is not a string
                # would break the version sort for the whole agent.
                version = route.get("agentVersion") if isinstance(route, dict) else None
                if isinstance(version, str) and version:
                    versions.add(version)
                elif version is not None:
                    self.ctx.warn(
                        f"cloud.aws: invalid alias version for agent {agent_id}; version coverage incomplete",
                        incomplete=True,
                    )
        groups: list[dict[str, Any]] = []
        knowledge_bases: list[dict[str, Any]] = []
        collaborators: list[dict[str, Any]] = []
        # Snapshot the public DRAFT fields: storing the record itself creates a
        # cycle that export sanitization collapses to a redaction marker.
        version_details: dict[str, dict[str, Any]] = {
            "DRAFT": {k: v for k, v in agent.items() if not k.startswith("_")},
        }
        for version in sorted(versions):
            if version != "DRAFT":
                version_result = self._safe(ba.get_agent_version, agentId=agent_id, agentVersion=version)
                if isinstance(version_result, dict) and isinstance(version_result.get("agentVersion"), dict):
                    version_details[version] = version_result["agentVersion"]
                elif version_result is not None:
                    self.ctx.warn(
                        f"cloud.aws: invalid agent version response for {agent_id} version {version}",
                        incomplete=True,
                    )
            scope = {"agentId": agent_id, "agentVersion": version}
            for action in self._list_items(ba, "list_agent_action_groups", "actionGroupSummaries", **scope):
                detail = self._safe(ba.get_agent_action_group, **scope, actionGroupId=action["actionGroupId"])
                group = (detail or {}).get("agentActionGroup") or {}
                groups.append({**action, **group, "agentVersion": version})
            kbs = self._list_items(ba, "list_agent_knowledge_bases", "agentKnowledgeBaseSummaries", **scope)
            knowledge_bases.extend({**kb, "_agentVersion": version} for kb in kbs)
            collabs = self._list_items(ba, "list_agent_collaborators", "agentCollaboratorSummaries", **scope)
            collaborators.extend({**collab, "_agentVersion": version} for collab in collabs)
        agent["_versions_scanned"] = sorted(versions)
        agent["_version_details"] = version_details
        agent["_action_groups"] = groups
        agent["_knowledge_bases"] = knowledge_bases
        agent["_collaborators"] = collaborators
        # After the DRAFT snapshot: tags are not a GetAgent field, and
        # ``_h_bedrock_agent`` reads the agent's owner from them.
        agent["tags"] = self._resource_tags(ba, agent.get("agentArn"))
        return agent

    def _collect_agentcore(self, region: str) -> Iterator[dict[str, Any]]:
        try:
            ac = self._client("bedrock-agentcore-control", region)
        except Exception:  # noqa: BLE001 - old boto3
            self._attest_call("bedrock-agentcore-control", "unavailable", enumeration=True)
            self.ctx.warn(
                "cloud.aws: AgentCore unavailable in installed SDK; collection incomplete",
                incomplete=True,
            )
            return
        for rt in self._list_items(ac, "list_agent_runtimes", "agentRuntimes"):
            detail = self._safe(ac.get_agent_runtime, agentRuntimeId=rt.get("agentRuntimeId")) or {}
            rec = {**rt, **_without_metadata(detail)}
            rec["_kind"] = "agentcore-runtime"
            rec["_region"] = region
            rec["tags"] = self._resource_tags(ac, rec.get("agentRuntimeArn"))
            yield rec
        for gw in self._list_items(ac, "list_gateways", "items"):
            gateway = guarded_record(
                self, "AgentCore gateway", partial(self._agentcore_gateway, ac, gw, region)
            )
            if gateway is not None:
                yield gateway
        for mem in self._list_items(ac, "list_memories", "memories"):
            mem["_kind"] = "agentcore-memory"
            mem["_region"] = region
            yield mem
        for kind, op, key in _AGENTCORE_LISTS:
            for item in self._list_items(ac, op, key):
                item["_kind"] = kind
                item["_region"] = region
                yield item

    def _agentcore_gateway(self, ac: Any, gw: dict[str, Any], region: str) -> dict[str, Any]:
        gateway_id = gw.get("gatewayId")
        # ListGateways returns no ARN or URL, and registry provenance names the gateway by its
        # ARN: without one the finding could never match a binding in scope. Only these two
        # fields are kept from GetGateway; its authorizer settings name token issuers and clients.
        detail = self._safe(ac.get_gateway, gatewayIdentifier=gateway_id)
        if detail is not None and not isinstance(detail, dict):
            self.ctx.warn("cloud.aws: invalid AgentCore gateway details; gateway identity unresolved")
            detail = None
        for key in ("gatewayArn", "gatewayUrl"):
            if isinstance(detail, dict) and detail.get(key) is not None:
                gw[key] = detail[key]
        if detail is not None and not isinstance(gw.get("gatewayArn"), str):
            # A gateway without an ARN cannot match a registry binding: the region is not clean.
            self.ctx.warn("cloud.aws: AgentCore gateway ARN unavailable; gateway identity unresolved")
        targets = self._list_items(ac, "list_gateway_targets", "items", gatewayIdentifier=gateway_id)
        gw["_targets"] = []
        for target in targets:
            detail = self._safe(
                ac.get_gateway_target,
                gatewayIdentifier=gateway_id,
                targetId=target["targetId"],
            )
            gw["_targets"].append({**target, **_without_metadata(detail or {})})
        gw["_kind"] = "agentcore-gateway"
        gw["_region"] = region
        return gw

    # ------------------------------------------------------------ registries
    @staticmethod
    def _registry_coverage(api: RegistryApi, region: str, *, complete: bool, **extra: Any) -> dict[str, Any]:
        """An ``aws-registry-coverage`` record: whether one listing finished without a gap.

        A denied listing or an SDK without the service leaves no registry or record to carry
        the gap, so the export keeps it here and its replay is incomplete too.
        """
        return {
            "_kind": COVERAGE_KIND,
            "_region": region,
            "namespace": api.registry_type,
            "complete": complete,
            **extra,
        }

    def _collect_registries(self, region: str) -> Iterator[dict[str, Any]]:
        """Both registry namespaces through the control plane: records of every status.

        Each namespace ends with a coverage record that is complete only when the SDK has the
        service, ``ListRegistries`` finished without a gap, no registry was skipped and every
        registry's record listing is complete.
        """
        for api in (AGENT_REGISTRY, AGENTCORE_REGISTRY):
            try:
                client = self._client(api.service, region)
            except Exception:  # noqa: BLE001 - an installed SDK without this service
                self._attest_call(api.service, "unavailable", enumeration=True)
                self.ctx.warn(f"cloud.aws: {api.label} unavailable in installed SDK; collection incomplete")
                yield self._registry_coverage(api, region, complete=False)
                continue
            before = self.ctx.diagnostics_recorded()
            summaries = self._list_items(client, "list_registries", "registries")
            complete = self.ctx.diagnostics_recorded() == before
            for summary in summaries:
                registry = guarded_record(
                    self, api.product, partial(self._registry, api, client, summary, region), noun="registry"
                )
                if registry is None:
                    complete = False  # a skipped registry is missing from the listing
                    continue
                self._listed_registries.add(registry["registryArn"])
                records = self._registry_entries(api, client, registry, region)
                complete = complete and registry["_listing_complete"]
                yield registry
                yield from records
            yield self._registry_coverage(api, region, complete=complete)

    def _registry(
        self, api: RegistryApi, client: Any, summary: dict[str, Any], region: str
    ) -> dict[str, Any]:
        registry_id = summary["registryId"]
        if not isinstance(registry_id, str) or not registry_id:
            raise ValueError("invalid registry id")
        detail = self._safe(client.get_registry, registryId=registry_id)
        if detail is not None and not isinstance(detail, dict):
            self.ctx.warn(f"cloud.aws: invalid {api.product} registry details; approval mode unknown")
            detail = None
        merged = {**summary, **_without_metadata(detail or {})}
        arn = merged.get("registryArn")
        if not isinstance(arn, str) or not arn:
            raise ValueError("invalid registry ARN")
        discovery = merged.get("discoveryConfiguration")
        detection = merged.get("autoDetection")
        detection_settings = detection.get("configuration") if isinstance(detection, dict) else None
        return {
            "_kind": api.registry_kind,
            "_region": region,
            "registryId": registry_id,
            "registryArn": arn,
            "name": text(merged.get("name")),
            "description": text(merged.get("description")),
            "status": merged.get("status"),
            "authorizerType": merged.get("authorizerType")
            or (discovery.get("authorizerType") if isinstance(discovery, dict) else None),
            "autoDetectionEnabled": (
                detection_settings.get("enabled") if isinstance(detection_settings, dict) else None
            ),
            "createdAt": merged.get("createdAt"),
            "updatedAt": merged.get("updatedAt"),
            # Only GetRegistry returns it: without the details the approval mode stays unknown.
            "approvalConfiguration": merged.get("approvalConfiguration") if detail is not None else None,
            "_detail": "observed" if detail is not None else "unknown",
        }

    def _bounded_listing(
        self, api: RegistryApi, region: str, operation: str, listing: Any
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read one record listing in full, within ``max_registry_records`` for the namespace and region.

        Returns the items and whether the listing finished without denial, truncation, a
        malformed page or the cap.
        """
        key = (api.registry_type, region)
        used = self._registry_counts.get(key, 0)
        remaining = max(self.max_registry_records - used, 0)
        before = self.ctx.diagnostics_recorded()
        items: list[dict[str, Any]] = self._safe(lambda: list(islice(listing(), remaining + 1))) or []
        complete = self.ctx.diagnostics_recorded() == before
        if len(items) > remaining:
            self._attest_call(operation, "truncated")
            self.ctx.warn(f"cloud.aws: max_registry_records reached for {api.label} in {region}")
            items = items[:remaining]
            complete = False
        self._registry_counts[key] = used + len(items)
        return items, complete

    def _registry_entries(
        self, api: RegistryApi, client: Any, registry: dict[str, Any], region: str
    ) -> list[dict[str, Any]]:
        """Every record of one registry; ``_listing_complete`` goes on the registry and its records.

        The registry carries it too: a listing that failed or reached the cap before its first
        record leaves no record to carry the gap into an export.
        """
        listing = partial(
            self._paginate,
            client,
            "list_registry_records",
            "registryRecords",
            registryId=registry["registryId"],
        )
        summaries, complete = self._bounded_listing(api, region, "list_registry_records", listing)
        records = []
        for summary in summaries:
            record = guarded_record(
                self, api.label, partial(self._registry_entry, api, client, registry, summary, region)
            )
            if record is None:
                complete = False  # a skipped record is missing from the listing
            else:
                records.append(record)
        # Known only after every summary was read, so it is set before anything is emitted.
        for item in (registry, *records):
            item["_listing_complete"] = complete
        return records

    def _registry_entry(
        self,
        api: RegistryApi,
        client: Any,
        registry: dict[str, Any],
        summary: dict[str, Any],
        region: str,
    ) -> dict[str, Any]:
        record_id = summary["recordId"]
        if not isinstance(record_id, str) or not record_id:
            raise ValueError("invalid registry record id")
        detail = self._safe(client.get_registry_record, registryId=registry["registryId"], recordId=record_id)
        if detail is not None and not isinstance(detail, dict):
            self.ctx.warn(f"cloud.aws: invalid {api.label} record details; descriptor coverage unknown")
            detail = None
        merged = {**summary, **_without_metadata(detail or {})}
        if merged.get("registryArn") != registry["registryArn"]:
            # A listing never speaks for another registry, whose trust may differ.
            raise ValueError("registry record of another registry")
        record = self._registry_entry_record(
            api, api.record_kind, merged, region, detailed=detail is not None
        )
        record["_registry"] = {
            "name": registry.get("name"),
            "authorizerType": registry.get("authorizerType"),
            "approvalConfiguration": registry.get("approvalConfiguration"),
        }
        coverage = partial(source_coverage, account=self.account, collected_regions=self._agentcore_regions)
        # GetRegistryRecord returns the full provenance; the listing only its summary.
        sources = merged["provenance"] if "provenance" in merged else merged.get("provenanceSummaryList")
        record["provenance"] = provenance(sources, coverage)
        return record

    def _registry_entry_record(
        self, api: RegistryApi, kind: str, merged: dict[str, Any], region: str, *, detailed: bool
    ) -> dict[str, Any]:
        """The exported form of one record: bounded, sanitized fields and a descriptor summary.

        Raw descriptor documents (``data``, ``inlineContent``) and OAuth ``customParameters``
        are dropped here, before the record reaches analysis or an export.
        """
        summary, parse = descriptor_summary(
            api, merged.get("descriptors"), merged.get("synchronizationConfiguration")
        )
        if parse == "invalid":
            self.ctx.warn(
                f"cloud.aws: {api.label} record descriptor is not a bounded JSON document; "
                "descriptor coverage incomplete"
            )
        return {
            "_kind": kind,
            "_region": region,
            "registryArn": merged.get("registryArn"),
            "recordArn": merged.get("recordArn"),
            "recordId": merged["recordId"],
            "name": text(merged.get("name")),
            "displayName": text(merged.get("displayName")),
            "description": text(merged.get("description")),
            api.type_field: merged.get(api.type_field),
            "recordVersion": merged.get("recordVersion"),
            "status": merged.get("status"),
            "statusReason": text(merged.get("statusReason")),
            "createdAt": merged.get("createdAt"),
            "updatedAt": merged.get("updatedAt"),
            "createdByAutoDetection": merged.get("createdByAutoDetection"),
            "createdBy": merged.get("createdBy"),
            "_detail": "observed" if detailed else "unknown",
            "_descriptor_parse": parse,
            "_descriptor_summary": summary,
        }

    def _collect_registry_arns(self) -> Iterator[dict[str, Any]]:
        """Approved records of the configured registries, through the agent-registry data plane.

        A registry the control plane listed in this run is skipped: that listing already holds
        every record of every status (and the data plane cannot read a registry that uses a
        JWT authorizer with AWS credentials). Each registry read ends with a coverage record
        naming it; its ``complete`` says only that the listing finished, never that an
        approved-only listing is complete for reconciliation.
        """
        for arn in self.registry_arns:
            if arn in self._listed_registries:
                continue
            region = arn.split(":")[3]
            # A configured registry is a partition of its own: the ARN is a requested option.
            scope = ("registry", arn)
            try:
                client = self._client("agent-registry", region)
            except Exception:  # noqa: BLE001 - an installed SDK without this service
                self._attest_call("agent-registry", "unavailable", enumeration=True, scope=scope)
                self.ctx.warn(
                    "cloud.aws: Agent Registry discovery unavailable in installed SDK; collection incomplete"
                )
                yield self._registry_coverage(AGENT_REGISTRY, region, complete=False, registryArn=arn)
                return
            yield from self._scoped(*scope, self._discoverable_records(client, arn, region))

    def _discoverable_records(self, client: Any, arn: str, region: str) -> Iterator[dict[str, Any]]:
        listing = partial(
            self._paginate, client, "list_discoverable_registry_records", "registryRecords", registryId=arn
        )
        summaries, complete = self._bounded_listing(
            AGENT_REGISTRY, region, "list_discoverable_registry_records", listing
        )
        ids = [s["recordId"] for s in summaries if isinstance(s.get("recordId"), str) and s["recordId"]]
        details: dict[str, dict[str, Any]] = {}
        for batch in _batches(iter(ids), 100):
            response = self._safe(
                client.batch_get_discoverable_registry_record,
                entries=[{"registryId": arn, "recordIds": batch}],
            )
            if response is None:
                continue
            items = response.get("registryRecords") if isinstance(response, dict) else None
            errors = response.get("errors") if isinstance(response, dict) else None
            if not isinstance(items, list) or not isinstance(errors, list):
                self.ctx.warn("cloud.aws: invalid batch_get_discoverable_registry_record response")
                continue
            details.update(
                (item["recordId"], item)
                for item in items
                if isinstance(item, dict) and isinstance(item.get("recordId"), str)
            )
            if errors:
                self._attest_call("batch_get_discoverable_registry_record", "failed")
                # The error code only: the message can echo record identifiers or policy context.
                codes = sorted({_batch_error_code(error) for error in errors})
                self.ctx.warn(
                    f"cloud.aws: batch_get_discoverable_registry_record failed for {len(errors)} record(s) "
                    f"({', '.join(codes)})"
                )
        records = []
        for summary in summaries:
            record = guarded_record(
                self,
                "Agent Registry discoverable",
                partial(self._discoverable_record, arn, summary, details, region),
            )
            if record is None:
                complete = False
            else:
                records.append(record)
        for record in records:
            record["_listing_complete"] = complete
            yield record
        yield self._registry_coverage(AGENT_REGISTRY, region, complete=complete, registryArn=arn)

    def _discoverable_record(
        self, arn: str, summary: dict[str, Any], details: dict[str, dict[str, Any]], region: str
    ) -> dict[str, Any]:
        record_id = summary["recordId"]
        if not isinstance(record_id, str) or not record_id:
            raise ValueError("invalid registry record id")
        detail = details.get(record_id)
        merged = {**summary, **(detail or {})}
        if merged.get("registryArn") != arn:
            raise ValueError("registry record of another registry")
        return self._registry_entry_record(
            AGENT_REGISTRY, DISCOVERABLE_RECORD_KIND, merged, region, detailed=detail is not None
        )

    def _collect_lambda(self, region: str) -> Iterator[dict[str, Any]]:
        lam = self._client("lambda", region)
        for n, fn in enumerate(self._paginate(lam, "list_functions", "Functions"), start=1):
            if n > self.max_lambda:
                self._attest_call("list_functions", "truncated")
                self.ctx.warn(f"cloud.aws: max_lambda reached in {region}", incomplete=True)
                break
            rec = guarded_record(self, "Lambda function", partial(self._lambda_record, lam, fn, region))
            if rec is not None:
                yield rec

    def _lambda_record(self, lam: Any, fn: dict[str, Any], region: str) -> dict[str, Any]:
        environment = fn.get("Environment", {})
        environment_known = isinstance(environment, dict) and "Error" not in environment
        variables = environment.get("Variables", {}) if isinstance(environment, dict) else {}
        if not isinstance(variables, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in variables.items()
        ):
            environment_known = False
            variables = (
                {k: v for k, v in variables.items() if isinstance(k, str) and isinstance(v, str)}
                if isinstance(variables, dict)
                else {}
            )
        if not environment_known:
            # Do not echo the provider error: it can contain sensitive
            # configuration. Preserve known variables and other signals.
            self.ctx.warn(
                "cloud.aws: Lambda environment unavailable or malformed; configuration coverage unknown"
            )
        rec = {
            "_kind": "lambda",
            "_region": region,
            "FunctionName": fn.get("FunctionName"),
            "FunctionArn": fn.get("FunctionArn"),
            "Runtime": fn.get("Runtime"),
            "Role": fn.get("Role"),
            "Handler": fn.get("Handler"),
            "Environment": variables,
            "environment_coverage": "observed" if environment_known else "unknown",
            "Layers": [layer.get("Arn") for layer in fn.get("Layers") or []],
            "LastModified": fn.get("LastModified"),
            "PackageType": fn.get("PackageType"),
            "Description": fn.get("Description"),
            "ImageUri": None,
        }
        if fn.get("PackageType") == "Image":
            code = self._safe(lam.get_function, FunctionName=fn["FunctionName"]) or {}
            image = code.get("Code") or {}
            rec["ImageUri"] = image.get("ImageUri") or image.get("ResolvedImageUri")
        tags = self._safe(lam.list_tags, Resource=fn["FunctionArn"]) or {}
        rec["Tags"] = tags.get("Tags") or {}
        return rec

    def _collect_ecs(self, region: str) -> Iterator[dict[str, Any]]:
        yield from _EcsInventory(self, self._client("ecs", region), region).collect()

    def _collect_sagemaker(self, region: str) -> Iterator[dict[str, Any]]:
        sm = self._client("sagemaker", region)
        for ep in self._list_items(sm, "list_endpoints", "Endpoints"):
            rec = guarded_record(self, "SageMaker endpoint", partial(self._sagemaker_record, sm, ep, region))
            if rec is not None:
                yield rec

    def _sagemaker_record(self, sm: Any, ep: dict[str, Any], region: str) -> dict[str, Any]:
        desc = self._safe(sm.describe_endpoint, EndpointName=ep["EndpointName"]) or {}
        config_name = desc.get("EndpointConfigName", "")
        cfg = self._safe(sm.describe_endpoint_config, EndpointConfigName=config_name) or {}
        models = []
        for v in cfg.get("ProductionVariants") or []:
            m = self._safe(sm.describe_model, ModelName=v.get("ModelName", "")) or {}
            primary = [m["PrimaryContainer"]] if m.get("PrimaryContainer") else []
            containers = m.get("Containers") or primary
            models.append(
                {
                    "name": v.get("ModelName"),
                    "instance": v.get("InstanceType"),
                    "images": [c.get("Image") for c in containers],
                    "env": {k: v2 for c in containers for k, v2 in (c.get("Environment") or {}).items()},
                    "model_data": [c.get("ModelDataUrl") for c in containers],
                }
            )
        return {
            "_kind": "sagemaker-endpoint",
            "_region": region,
            "EndpointName": ep["EndpointName"],
            "EndpointArn": ep.get("EndpointArn"),
            "EndpointStatus": ep.get("EndpointStatus"),
            "CreationTime": str(ep.get("CreationTime")),
            "LastModifiedTime": str(ep.get("LastModifiedTime")),
            "models": models,
        }

    def _collect_stepfunctions(self, region: str) -> Iterator[dict[str, Any]]:
        sfn = self._client("stepfunctions", region)
        for sm in self._list_items(sfn, "list_state_machines", "stateMachines"):
            rec = guarded_record(
                self, "Step Functions state machine", partial(self._state_machine_record, sfn, sm, region)
            )
            if rec is not None:
                yield rec

    def _state_machine_record(self, sfn: Any, sm: dict[str, Any], region: str) -> dict[str, Any] | None:
        d = self._safe(sfn.describe_state_machine, stateMachineArn=sm["stateMachineArn"]) or {}
        definition = d.get("definition") or ""
        if not any(service in definition.lower() for service in ("bedrock", "sagemaker", "lambda")):
            return None
        return {
            "_kind": "state-machine",
            "_region": region,
            "name": sm.get("name"),
            "stateMachineArn": sm["stateMachineArn"],
            "roleArn": d.get("roleArn"),
            "definition": definition[:200_000],
            "creationDate": str(sm.get("creationDate")),
        }

    def _collect_q(self, region: str) -> Iterator[dict[str, Any]]:
        q = self._client("qbusiness", region)
        for app in self._list_items(q, "list_applications", "applications"):
            app["_kind"] = "qbusiness-application"
            app["_region"] = region
            yield app

    def _collect_lex(self, region: str) -> Iterator[dict[str, Any]]:
        lex = self._client("lexv2-models", region)
        for bot in self._list_items(lex, "list_bots", "botSummaries"):
            bot["_kind"] = "lex-bot"
            bot["_region"] = region
            yield bot

    def _collect_secret_names(self, region: str) -> Iterator[dict[str, Any]]:
        sm = self._client("secretsmanager", region)
        for s in self._list_items(sm, "list_secrets", "SecretList"):
            yield {
                "_kind": "secret-name",
                "_region": region,
                "Name": s.get("Name"),
                "ARN": s.get("ARN"),
                "LastAccessedDate": str(s.get("LastAccessedDate")),
                "Description": s.get("Description"),
                "Tags": {t["Key"]: t.get("Value") for t in s.get("Tags") or []},
            }
        ssm = self._client("ssm", region)
        for p in self._list_items(ssm, "describe_parameters", "Parameters"):
            yield {
                "_kind": "ssm-parameter",
                "_region": region,
                "Name": p.get("Name"),
                "Type": p.get("Type"),
                "LastModifiedDate": str(p.get("LastModifiedDate")),
            }

    def _collect_iam(self) -> Iterator[dict[str, Any]]:
        iam = self._client("iam")
        details = self._safe(lambda: list(self._paginate_details(iam)))
        if not details:
            return
        policies: dict[str, dict[str, Any]] = {}
        for item in details:
            if item.get("_type") == "Policies":
                arn = item.get("Arn")
                if not isinstance(arn, str):
                    self.ctx.warn(
                        "cloud.aws: malformed IAM policy record skipped; coverage incomplete", incomplete=True
                    )
                    continue
                for ver in item.get("PolicyVersionList") or []:
                    if ver.get("IsDefaultVersion"):
                        policies[arn] = ver.get("Document") or {}
        for item in details:
            if item.get("_type") in {"RoleDetailList", "UserDetailList", "GroupDetailList"}:
                rec = guarded_record(
                    self, "IAM principal", partial(self._iam_principal_record, item, policies)
                )
                if rec is not None:
                    yield rec

    def _iam_principal_record(
        self, item: dict[str, Any], policies: dict[str, dict[str, Any]]
    ) -> dict[str, Any] | None:
        inline = item.get("RolePolicyList") or item.get("UserPolicyList") or item.get("GroupPolicyList") or []
        docs = [p.get("PolicyDocument") for p in inline]
        attached = item.get("AttachedManagedPolicies") or []
        unresolved = [p.get("PolicyArn") for p in attached if p.get("PolicyArn") not in policies]
        if unresolved:
            self.ctx.warn(
                f"cloud.aws: unresolved attached policies for {item.get('Arn')}: "
                f"{', '.join(str(p) for p in unresolved)}",
                incomplete=True,
            )
        docs += [policies.get(p.get("PolicyArn"), {}) for p in attached]
        actions, ai_patterns, potential_actions, limitations = _iam_policy_signals(docs)
        if item.get("PermissionsBoundary"):
            limitations.add("permissions-boundary-not-evaluated")
        if limitations:
            # Documented as incomplete: conditions, denies and boundaries can remove
            # access that the evidence shows, so effective authorization is unknown.
            self.ctx.warn(
                f"cloud.aws: IAM policy analysis is partial for {item.get('Arn')} ("
                + ", ".join(sorted(limitations))
                + "); these limits are not evaluated, so effective authorization is unknown "
                "and the scan is marked incomplete"
            )
        if not (potential_actions or ai_patterns):
            return None
        last_used = item.get("RoleLastUsed")
        return {
            "_kind": "iam-principal",
            "type": item["_type"].replace("DetailList", ""),
            "name": item.get("RoleName") or item.get("UserName") or item.get("GroupName"),
            "arn": item.get("Arn"),
            "created": str(item.get("CreateDate")),
            "last_used": str((last_used or {}).get("LastUsedDate")) if last_used else None,
            "assume_role_policy": item.get("AssumeRolePolicyDocument"),
            "actions": sorted(actions),
            "ai_action_patterns": sorted(ai_patterns),
            "potential_actions": sorted(potential_actions),
            "policy_limitations": sorted(limitations),
            "attached_policies": [p.get("PolicyName") for p in attached],
            "tags": {t["Key"]: t.get("Value") for t in item.get("Tags") or []},
        }

    def _paginate_details(self, iam: Any) -> Iterator[dict[str, Any]]:
        principal_filter = ["Role", "User", "Group", "LocalManagedPolicy", "AWSManagedPolicy"]
        for page in self._pages(iam, "get_account_authorization_details", Filter=principal_filter):
            for key in ("RoleDetailList", "UserDetailList", "GroupDetailList", "Policies"):
                items = page.get(key, [])
                if not isinstance(items, list):
                    self.ctx.warn(f"cloud.aws: invalid IAM {key} page")
                    continue
                for item in items:
                    if not isinstance(item, dict):
                        self.ctx.warn(f"cloud.aws: invalid IAM {key} record")
                        continue
                    yield {**item, "_type": key}

    def _collect_cloudtrail(self, region: str) -> Iterator[dict[str, Any]]:
        self.ctx.warn(
            f"cloud.aws: CloudTrail LookupEvents in {region} covers management events only; "
            "model/agent invocation data events require a CloudTrail Lake or trail export. "
            "No returned callers does not establish absence of runtime activity.",
            incomplete=False,
        )
        ct = self._client("cloudtrail", region)
        start = datetime.now(UTC) - timedelta(days=min(self.cloudtrail_days, 90))
        for event_name in CLOUDTRAIL_EVENTS:
            lookup = [{"AttributeKey": "EventName", "AttributeValue": event_name}]
            for ev in self._list_items(
                ct,
                "lookup_events",
                "Events",
                LookupAttributes=lookup,
                StartTime=start,
            ):
                record = _cloudtrail_record(ev, region)
                if record is None:
                    self.ctx.warn("cloud.aws: invalid CloudTrail event JSON; event coverage incomplete")
                    continue
                yield record

    # -------------------------------------------------------------- analyze
    def analyze(self, records: Iterable[dict[str, Any]]) -> Iterable[Finding]:
        return self._analyzer.analyze(records)

    def _h_bedrock_agent(self, rec: dict[str, Any]) -> Finding:
        return self._analyzer._h_bedrock_agent(rec)

    def _h_bedrock_knowledge_base(self, rec: dict[str, Any]) -> Finding:
        return self._analyzer._h_bedrock_knowledge_base(rec)

    def _h_agentcore_runtime(self, rec: dict[str, Any]) -> Finding:
        return self._analyzer._h_agentcore_runtime(rec)

    def _h_agentcore_gateway(self, rec: dict[str, Any]) -> Finding:
        return self._analyzer._h_agentcore_gateway(rec)

    def _h_lambda(self, rec: dict[str, Any]) -> Finding | None:
        return self._analyzer._h_lambda(rec)

    def _h_ecs_task_definition(self, rec: dict[str, Any]) -> Finding | None:
        return self._analyzer._h_ecs_task_definition(rec)

    def _h_ssm_parameter(self, rec: dict[str, Any]) -> Finding | None:
        return self._analyzer._h_ssm_parameter(rec)
