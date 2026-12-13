"""Shared AWS constants, ECS inventory collector, and pure Bedrock/IAM/CloudTrail helpers."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from fnmatch import fnmatchcase
from itertools import islice
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from shadowscan.connectors.cloud.aws_lineage import normalize_detail
from shadowscan.connectors.cloud.aws_registry import (
    AGENT_REGISTRY,
    AGENTCORE_REGISTRY,
    COVERAGE_KIND,
    DISCOVERABLE_RECORD_KIND,
    text,
)
from shadowscan.connectors.cloud.common import resource_id
from shadowscan.models import Finding
from shadowscan.utils.redaction import SanitizationLimitError, sanitize_text_excerpt
from shadowscan.utils.safe_json import strict_json_loads
from shadowscan.utils.text import truncate

if TYPE_CHECKING:
    from shadowscan.connectors.cloud.aws import AwsConnector

# BatchGetDiscoverableRegistryRecord error codes; any other value is reported as unrecognized.
_BATCH_ERROR_CODES = frozenset({"RESOURCE_NOT_FOUND", "ACCESS_DENIED", "INTERNAL_ERROR"})
LLM_ACTION_PREFIXES = (
    "bedrock:",
    "bedrock-agentcore:",
    "sagemaker:invoke",
    "qbusiness:",
    "lex:",
    "q:",
    "kendra:",
)
CLOUDTRAIL_EVENTS = [
    "InvokeModel",
    "InvokeModelWithResponseStream",
    "Converse",
    "ConverseStream",
    "InvokeAgent",
    "InvokeFlow",
    "InvokeInlineAgent",
    "InvokeAgentRuntime",
    "RetrieveAndGenerate",
    "InvokeEndpoint",
    "ChatSync",
]
# Representative AI operations, not a complete IAM action catalogue. These
# establish potential access from NotAction; they never establish effective
# authorization or exhaustively evaluate a policy.
_AI_ACTION_CANDIDATES = (
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream",
    "bedrock:InvokeAgent",
    "bedrock:InvokeFlow",
    "bedrock:InvokeInlineAgent",
    "bedrock:RetrieveAndGenerate",
    "bedrock-agentcore:InvokeAgentRuntime",
    "sagemaker:InvokeEndpoint",
    "sagemaker:InvokeEndpointAsync",
    "sagemaker:InvokeEndpointWithResponseStream",
    "qbusiness:ChatSync",
    "qbusiness:Chat",
    "lex:RecognizeText",
    "lex:RecognizeUtterance",
    "lex:StartConversation",
    "q:SendMessage",
    "kendra:Query",
    "kendra:Retrieve",
)
# Lambda layer name fragments that suggest an AI framework or provider SDK.
_LAYER_HINTS = (
    ("langchain", "framework.langchain"),
    ("llamaindex", "framework.llamaindex"),
    ("llama-index", "framework.llamaindex"),
    ("openai", "provider.openai"),
    ("anthropic", "provider.anthropic"),
    ("bedrock", "provider.aws-bedrock"),
    ("crewai", "framework.crewai"),
    ("strands", "framework.aws-strands"),
    ("agentcore", "cloud.aws-bedrock-agents"),
    ("litellm", "platform.litellm"),
    ("mcp", "protocol.mcp"),
)
# SageMaker serving images and container settings used for LLM inference.
_LLM_IMAGE_HINTS = ("tgi", "djl", "vllm", "lmi", "huggingface", "llm", "triton")
_LLM_ENV_HINTS = ("HF_MODEL_ID", "SM_NUM_GPUS", "MAX_INPUT_LENGTH", "OPTION_MODEL_ID", "HF_TASK")
_LLM_SECRET_KEYWORDS = (
    "openai",
    "anthropic",
    "claude",
    "gemini",
    "llm",
    "bedrock",
    "huggingface",
    "mistral",
    "cohere",
    "groq",
    "langsmith",
    "langfuse",
    "pinecone",
    "tavily",
)
# Evidence heuristics over trust policy principals, not URL validation: the
# GitHub Actions OIDC issuer host and the Bedrock service principals.
_GITHUB_ACTIONS_OIDC = "token.actions.githubusercontent.com"
_BEDROCK_TRUST_SERVICES = frozenset({"bedrock.amazonaws.com", "bedrock-agentcore.amazonaws.com"})
# Operations through which a trust policy lets a principal assume the role
# (lowercase: IAM matches action names case-insensitively).
_ASSUME_ROLE_ACTIONS = ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml")
# Service principals in a role trust policy that run agents or AI workloads.
_WORKLOAD_TRUST_SERVICES = (
    "lambda.amazonaws.com",
    "bedrock.amazonaws.com",
    "bedrock-agentcore.amazonaws.com",
    "ecs-tasks.amazonaws.com",
    "sagemaker.amazonaws.com",
    "states.amazonaws.com",
    "ec2.amazonaws.com",
    "eks.amazonaws.com",
    "apprunner.amazonaws.com",
)
# Resources whose ARN this connector generates from the account envelope.
_ENVELOPE_ARN_TYPES = frozenset({"bedrock-logging", "qbusiness-application", "lex-bot", "ssm-parameter"})
# Findings a registry record's provenance can bind (see aws_registry.binding).
_BOUND_TYPES = frozenset({"agentcore-runtime", "agentcore-gateway"})
# The provenance fields collection exports (aws_registry.provenance), and their longest
# reported value: an AWS ARN is at most 2048 characters.
_PROVENANCE_FIELDS = frozenset(
    {"relation", "sourceId", "sourceType", "serverProtocol", "gatewayProtocol", "workloadIdentityArn"}
)
_MAX_PROVENANCE_TEXT = 2048
# Exported kinds a registry claim (a listing's completeness or a binding's scope) depends on.
_REGISTRY_INPUT_KINDS = _BOUND_TYPES | {
    AGENT_REGISTRY.registry_kind,
    AGENT_REGISTRY.record_kind,
    AGENTCORE_REGISTRY.registry_kind,
    AGENTCORE_REGISTRY.record_kind,
    DISCOVERABLE_RECORD_KIND,
    COVERAGE_KIND,
}
# Permission denials. AWS is not consistent about the spelling: IAM and most
# services use AccessDenied / AccessDeniedException, EC2 uses
# UnauthorizedOperation, and Organizations and SNS use AuthorizationError. A
# denial recorded under an unlisted name still marks the scan incomplete, but
# its diagnostic reads as an unexplained failure rather than naming a missing
# permission, which is the one thing the operator can act on.
_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedError",
        "AccessDeniedException",
        "AuthorizationError",
        "UnauthorizedOperation",
    }
)
# Error codes botocore's standard retry mode treats as throttling, raised once its attempts ran out.
_THROTTLING_CODES = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "RequestThrottledException",
        "TooManyRequestsException",
        "ProvisionedThroughputExceededException",
        "TransactionInProgressException",
        "RequestLimitExceeded",
        "BandwidthLimitExceeded",
        "LimitExceededException",
        "RequestThrottled",
        "SlowDown",
        "PriorRequestNotComplete",
        "EC2ThrottledException",
    }
)
_UNAVAILABLE_MARKERS = ("Could not connect to the endpoint", "UnknownServiceError", "EndpointConnectionError")
# A provider error code is a fixed identifier (``AccessDeniedException``,
# ``ThrottlingException``); anything else is not reported as one.
_ERROR_CODE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")

# CloudTrail event fields that must be text (or absent) before aggregation.
_CLOUDTRAIL_TEXT_FIELDS = (
    "principal",
    "userAgent",
    "modelId",
    "eventName",
    "sourceIp",
    "eventTime",
    "_region",
    "eventSource",
)
# CloudTrail event sources whose API calls the caller tally counts, as every
# cloudtrail-event record did before session lineage. Only CLOUDTRAIL_EVENTS
# carry a session trace; a normalized record without a source is one of those.
_LLM_EVENT_SOURCES = frozenset(
    {
        "bedrock",
        "sagemaker",
        "q",
        "qbusiness",
        "qapps",
        "qdeveloper",
        "qconnect",
        "codewhisperer",
        "wisdom",
        "lex",
        "kendra",
    }
)


def _error_code(exc: BaseException) -> str | None:
    """The provider's error code of a botocore ``ClientError``-shaped exception, else None."""
    response = getattr(exc, "response", None)
    error = response.get("Error") if isinstance(response, dict) else None
    code = error.get("Code") if isinstance(error, dict) else None
    return code if isinstance(code, str) and _ERROR_CODE_RE.fullmatch(code) else None


def _failure_outcome(exc: BaseException) -> str:
    """The live scope outcome of a failed SDK call; the message is classified, never reported."""
    code = _error_code(exc)
    message = str(exc)
    if code in _DENIED_CODES or "UnauthorizedOperation" in message or "not authorized" in message:
        return "denied"
    if code in _THROTTLING_CODES:
        return "throttled"
    if type(exc).__name__ in _UNAVAILABLE_MARKERS or any(
        marker in message for marker in _UNAVAILABLE_MARKERS
    ):
        return "unavailable"
    return "failed"


def _is_llm_event(rec: dict[str, Any]) -> bool:
    """Whether a CloudTrail event is an AI-service call the caller tally counts."""
    source = rec.get("eventSource")
    if not source or not isinstance(source, str):
        return rec.get("eventName") in CLOUDTRAIL_EVENTS
    service = source.partition(".")[0].lower()
    return service in _LLM_EVENT_SOURCES or service.partition("-")[0] in {"bedrock", "sagemaker"}


def _action_has_ai_scope(action: str, resource_services: set[str] | None = None) -> bool:
    """Whether an action expression can refer to an AI service in this scope."""
    if "[" in action or "]" in action:
        return False  # IAM uses * and ?, not fnmatch character classes.
    scopes = {"*"} if resource_services is None else resource_services
    lowered = action.lower()
    service = lowered.split(":", 1)[0]
    if lowered.startswith(LLM_ACTION_PREFIXES) and any(fnmatchcase(service, scope) for scope in scopes):
        return True
    return any(
        fnmatchcase(candidate.lower(), lowered)
        and any(fnmatchcase(candidate.split(":", 1)[0], scope) for scope in scopes)
        for candidate in _AI_ACTION_CANDIDATES
    )


def _is_account_id(value: Any) -> bool:
    """A 12-digit AWS account identifier (ASCII digits only)."""
    return isinstance(value, str) and len(value) == 12 and value.isascii() and value.isdigit()


def _resource_id(value: Any) -> str:
    """Reject malformed provider identifiers instead of inventing an identity."""
    return resource_id(value, "AWS")


def _optional_str(value: Any) -> str | None:
    """Provider timestamps as text, cut to 64 characters; absent or empty values stay unknown.

    A live value is a datetime, so any value is read as text, but a replayed export is
    untrusted and must not carry unbounded text into a finding's times or metadata.
    """
    return truncate(str(value), 64) if value else None


def _bounded(value: Any, limit: int = 300) -> str | None:
    """Provider text, possibly replayed, cut to ``limit`` characters with credentials redacted.

    Anything but text is absent: an export is untrusted, and collection exports these fields
    only as provider strings.
    """
    return text(value, limit)


def _reportable(finding: Finding) -> bool:
    """Whether ``run`` can sanitize the finding, or will omit it (with an error)."""
    try:
        # A copy: a failed pass leaves fields half redacted, and run() must still see the
        # original finding to omit and report it.
        copy.deepcopy(finding).sanitize()
    except SanitizationLimitError:
        return False
    return True


def _without_metadata(response: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


class _EcsInventory:
    """Task definitions used by one region's ECS workloads, within an API call budget.

    Families resolve to the latest ACTIVE revision, which is not necessarily
    deployed. Exact references from running tasks and service deployments are
    discovered first, including INACTIVE definitions still in use, and then the
    latest registered revision of every active family.
    """

    def __init__(self, connector: AwsConnector, client: Any, region: str) -> None:
        self.connector = connector
        self.ctx = connector.ctx
        self.client = client
        self.region = region
        self.remaining = connector.max_ecs_api_calls
        self.limit_reported = False
        self.definitions: dict[str, dict[str, Any]] = {}
        self.attempted: set[str] = set()
        self.reference_keys: dict[str, set[str]] = {}

    def collect(self) -> Iterator[dict[str, Any]]:
        for cluster in self.identifiers("list_clusters", "clusterArns"):
            self.add_task_references(cluster)
            self.add_service_references(cluster)
        for family in self.identifiers("list_task_definition_families", "families", status="ACTIVE"):
            self.add_definition(family, "registered-family")
        yield from self.definitions.values()

    def call(self, op: str, **kwargs: Any) -> dict[str, Any] | None:
        """One budgeted request; exhaustion, failures and malformed responses mark coverage incomplete."""
        if self.remaining == 0:
            self.connector._attest_call(op, "truncated")
            if not self.limit_reported:
                self.ctx.warn(f"cloud.aws: max_ecs_api_calls reached in {self.region}", incomplete=True)
                self.limit_reported = True
            return None
        self.remaining -= 1
        response, outcome = self.connector._call(lambda: getattr(self.client, op)(**kwargs))
        if response is None:
            self.connector._attest_call(op, outcome if outcome != "ok" else "failed")
            return None
        if not isinstance(response, dict):
            self.connector._attest_call(op, "failed")
            self.ctx.warn(f"cloud.aws: invalid ECS {op} response in {self.region}", incomplete=True)
            return None
        if response.get("failures"):
            self.connector._attest_call(op, "failed")
            self.ctx.warn(f"cloud.aws: partial ECS {op} failure in {self.region}", incomplete=True)
            return response
        self.connector._attest_call(op, "ok")
        return response

    def identifiers(self, op: str, key: str, **kwargs: Any) -> Iterator[str]:
        token = None
        seen: set[str] = set()
        while True:
            response = self.call(op, maxResults=100, **kwargs, **({"nextToken": token} if token else {}))
            if response is None:
                return
            values = response.get(key)
            if not isinstance(values, list) or any(
                not isinstance(value, str) or not value for value in values
            ):
                self.ctx.warn(f"cloud.aws: invalid ECS {key} page in {self.region}", incomplete=True)
                return
            yield from values
            token = response.get("nextToken")
            if token is None or token == "":
                return
            if not isinstance(token, str) or token in seen:
                self.ctx.warn(
                    f"cloud.aws: invalid or repeated ECS pagination token in {self.region}",
                    incomplete=True,
                )
                return
            seen.add(token)

    def describe(
        self,
        op: str,
        key: str,
        arn_key: str,
        batch: list[str],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """Describe one batch; a response that omits a requested ARN marks coverage incomplete."""
        response = self.call(op, **kwargs)
        if response is None:
            return []
        returned = response.get(key, [])
        if not isinstance(returned, list) or any(not isinstance(item, dict) for item in returned):
            self.ctx.warn(f"cloud.aws: invalid ECS {key} in {self.region}", incomplete=True)
            return []
        if set(batch) != {item.get(arn_key) for item in returned}:
            noun = key.removesuffix("s")
            self.ctx.warn(f"cloud.aws: incomplete ECS {noun} descriptions in {self.region}", incomplete=True)
        return returned

    def add_task_references(self, cluster: str) -> None:
        # Desired RUNNING also covers tasks whose lastStatus is PENDING.
        tasks = self.identifiers("list_tasks", "taskArns", cluster=cluster, desiredStatus="RUNNING")
        for batch in _batches(tasks, 100):
            returned = self.describe(
                "describe_tasks", "tasks", "taskArn", batch, cluster=cluster, tasks=batch
            )
            for task in returned:
                self.add_definition(
                    task.get("taskDefinitionArn"),
                    "task",
                    {
                        "cluster": cluster,
                        "task": task.get("taskArn"),
                        "last_status": task.get("lastStatus"),
                        "desired_status": task.get("desiredStatus"),
                    },
                )

    def add_service_references(self, cluster: str) -> None:
        services = self.identifiers("list_services", "serviceArns", cluster=cluster)
        for batch in _batches(services, 10):
            returned = self.describe(
                "describe_services", "services", "serviceArn", batch, cluster=cluster, services=batch
            )
            for service in returned:
                if service.get("status") == "INACTIVE":
                    continue
                rollouts = [*(service.get("deployments") or []), *(service.get("taskSets") or [])]
                for deployment in [service, *rollouts]:
                    if deployment.get("taskDefinition"):
                        self.add_definition(
                            deployment["taskDefinition"],
                            "service",
                            {
                                "cluster": cluster,
                                "service": service.get("serviceArn"),
                                "deployment": deployment.get("id"),
                                "status": deployment.get("status"),
                                "running_count": deployment.get("runningCount"),
                                "desired_count": deployment.get("desiredCount"),
                            },
                        )

    def add_definition(self, identifier: Any, source: str, reference: dict[str, Any] | None = None) -> None:
        if not isinstance(identifier, str) or not identifier:
            self.ctx.warn(
                f"cloud.aws: missing ECS task definition identifier in {self.region}",
                incomplete=True,
            )
            return
        record = self.definitions.get(identifier)
        if record is None:
            if identifier in self.attempted:
                return
            self.attempted.add(identifier)
            record = self.describe_definition(identifier)
            if record is None:
                return
        if source not in record["discovery_sources"]:
            record["discovery_sources"].append(source)
        if reference:
            self.add_reference(record, reference)

    def describe_definition(self, identifier: str) -> dict[str, Any] | None:
        response = self.call("describe_task_definition", taskDefinition=identifier)
        if response is None:
            return None
        definition = response.get("taskDefinition")
        if (
            not isinstance(definition, dict)
            or not isinstance(definition.get("taskDefinitionArn"), str)
            or not definition["taskDefinitionArn"]
        ):
            self.ctx.warn(f"cloud.aws: invalid ECS task definition in {self.region}", incomplete=True)
            return None
        arn = definition["taskDefinitionArn"]
        if identifier.startswith("arn:") and arn != identifier:
            self.ctx.warn(f"cloud.aws: mismatched ECS task definition in {self.region}", incomplete=True)
            return None
        return self.definitions.setdefault(arn, _ecs_definition_record(definition, arn, self.region))

    def add_reference(self, record: dict[str, Any], reference: dict[str, Any]) -> None:
        keys = self.reference_keys.setdefault(record["taskDefinitionArn"], set())
        key = json.dumps(reference, sort_keys=True)
        if key not in keys:
            keys.add(key)
            record["workload_reference_count"] += 1
            # Inventory every referenced definition, but do not embed
            # an unbounded fleet of task IDs in a single finding.
            if len(record["workload_references"]) < 100:
                record["workload_references"].append(reference)
            else:
                record["workload_references_truncated"] = True
        if reference.get("task") and reference.get("last_status") == "RUNNING":
            record["deployment_state"] = "running-task-observed"
        elif record["deployment_state"] == "registered-only":
            record["deployment_state"] = "workload-referenced"


def _batches(values: Iterator[str], size: int) -> Iterator[list[str]]:
    while batch := list(islice(values, size)):
        yield batch


def _foreign_registry_record(finding: Finding) -> bool:
    """A record of a registry read through the discovery API, which may belong to another account."""
    return (
        finding.resource_type == AGENT_REGISTRY.record_kind
        and finding.metadata.get("registry_coverage") == "approved-only"
    )


def _batch_error_code(error: Any) -> str:
    code = error.get("errorCode") if isinstance(error, dict) else None
    return code if isinstance(code, str) and code in _BATCH_ERROR_CODES else "unrecognized"


def _ecs_definition_record(definition: dict[str, Any], arn: str, region: str) -> dict[str, Any]:
    return {
        "_kind": "ecs-task-definition",
        "_region": region,
        "family": definition.get("family"),
        "taskDefinitionArn": arn,
        "taskRoleArn": definition.get("taskRoleArn"),
        "status": definition.get("status"),
        "revision": definition.get("revision"),
        "containers": [
            {
                "name": c.get("name"),
                "image": c.get("image"),
                "environment": {e["name"]: e.get("value") for e in c.get("environment") or []},
                "secrets": [s.get("name") for s in c.get("secrets") or []],
            }
            for c in definition.get("containerDefinitions") or []
        ],
        "discovery_sources": [],
        "workload_references": [],
        "workload_reference_count": 0,
        "workload_references_truncated": False,
        "deployment_state": "registered-only",
    }


def _cloudtrail_record(ev: dict[str, Any], region: str) -> dict[str, Any] | None:
    """Normalize one LookupEvents entry, or None when its embedded JSON is invalid.

    Ambiguous (duplicate-field) or malformed event JSON is not read as an empty
    event: the caller skips it and marks event coverage incomplete.
    """
    try:
        detail = strict_json_loads(ev.get("CloudTrailEvent") or "{}")
        if not isinstance(detail, dict):
            return None
        return normalize_detail(
            {
                **detail,
                "eventID": detail.get("eventID") or ev.get("EventId"),
                "eventName": detail.get("eventName") or ev.get("EventName"),
                "eventTime": detail.get("eventTime") or _optional_str(ev.get("EventTime")),
                "eventSource": detail.get("eventSource") or ev.get("EventSource"),
            },
            region,
        )
    except (ValueError, RecursionError):
        return None


def _bedrock_malformed_functions(ags: list[Any]) -> int:
    """Function entries of enabled action groups that are not objects, or a non-list ``functions``.

    Such an entry cannot be read, so it could be an unconfirmed function: it keeps the gate
    partial and makes the scan incomplete.
    """
    malformed = 0
    for ag in ags:
        if (
            not isinstance(ag, dict)
            or ag.get("actionGroupState") == "DISABLED"
            or ag.get("parentActionSignature") == "AMAZON.UserInput"
        ):
            continue
        schema = ag.get("functionSchema")
        if schema is None:
            continue
        functions = schema.get("functions") if isinstance(schema, dict) else None
        if not isinstance(functions, list):
            malformed += 1
            continue
        malformed += sum(1 for fn in functions if not isinstance(fn, dict))
    return malformed


def _bedrock_approval_gate(ags: list[Any]) -> dict[str, Any] | None:
    """Positive approval gating from action group function ``requireConfirmation`` settings.

    Every action is gated only when every enabled action group (the user-input group asks for
    information and acts on nothing) defines functions and each one requires confirmation. A
    code interpreter or an API-schema group carries no per-function setting this reader can
    verify, so it leaves the gate partial. No confirmation at all records nothing.
    """
    acting = [
        ag
        for ag in ags
        if isinstance(ag, dict)
        and ag.get("actionGroupState") != "DISABLED"
        and ag.get("parentActionSignature") != "AMAZON.UserInput"
    ]
    every = bool(acting) and not _bedrock_malformed_functions(ags)
    confirmed = total = 0
    for ag in acting:
        schema = ag.get("functionSchema")
        functions = schema.get("functions") if isinstance(schema, dict) else None
        functions = [fn for fn in functions if isinstance(fn, dict)] if isinstance(functions, list) else []
        required = sum(1 for fn in functions if fn.get("requireConfirmation") == "ENABLED")
        confirmed += required
        total += len(functions)
        if not functions or required < len(functions):
            every = False
    if not confirmed:
        return None
    return {
        "scope": "every-action" if every else "some-actions",
        "settings": [
            {
                "setting": "functionSchema.functions.requireConfirmation",
                "value": f"ENABLED for {confirmed} of {total} function(s)",
            }
        ],
    }


def _bedrock_agent_metadata(
    rec: dict[str, Any],
    details: dict[str, dict[str, Any]],
    ags: list[Any],
    kbs: list[Any],
) -> dict[str, Any]:
    return {
        "agent_id": rec.get("agentId"),
        "status": rec.get("agentStatus"),
        "foundation_model": rec.get("foundationModel"),
        "role": rec.get("agentResourceRoleArn"),
        "instruction": sanitize_text_excerpt(rec.get("instruction"), 300),
        "versions_scanned": rec.get("_versions_scanned") or [],
        "version_models": {v: d.get("foundationModel") for v, d in details.items()},
        "version_guardrails": {v: d.get("guardrailConfiguration") for v, d in details.items()},
        "action_groups": [
            {
                "name": a.get("actionGroupName"),
                "lambda": (a.get("actionGroupExecutor") or {}).get("lambda"),
                "state": a.get("actionGroupState"),
                "version": a.get("agentVersion"),
            }
            for a in ags
        ],
        "knowledge_bases": sorted({k.get("knowledgeBaseId") for k in kbs if k.get("knowledgeBaseId")}),
        "knowledge_base_versions": [
            {
                "id": k.get("knowledgeBaseId"),
                "version": k.get("_agentVersion"),
                "state": k.get("knowledgeBaseState"),
            }
            for k in kbs
        ],
        "collaborator_versions": [
            {
                "name": c.get("collaboratorName"),
                "id": c.get("collaboratorId"),
                "version": c.get("_agentVersion"),
            }
            for c in rec.get("_collaborators") or []
        ],
        "aliases": [a.get("agentAliasName") for a in rec.get("_aliases") or []],
        "guardrail": rec.get("guardrailConfiguration"),
        "collaboration": rec.get("agentCollaboration"),
    }


def _policy_strings(value: Any) -> list[str] | None:
    """A policy element as a nonempty list of nonblank strings, or None when malformed."""
    values = [value] if isinstance(value, str) else value
    if (
        not isinstance(values, list)
        or not values
        or any(not isinstance(v, str) or not v.strip() for v in values)
    ):
        return None
    return values


def _policy_document(value: Any) -> Any:
    """A policy document as given, or decoded from JSON text or URL-encoded JSON text.

    The IAM API returns documents URL-encoded; SDKs and most exports decode them.
    Raises ValueError (or RecursionError) for text that is neither.
    """
    if not isinstance(value, str):
        return value
    try:
        return strict_json_loads(value)
    except json.JSONDecodeError:
        # Only text that is not JSON at all is retried: an ambiguous (duplicate
        # field) document stays malformed rather than being reinterpreted.
        return strict_json_loads(unquote(value))


def _grants_assume_role(action: str) -> bool:
    """Whether an IAM action expression (``*`` and ``?`` wildcards, any case) includes role assumption."""
    if "[" in action or "]" in action:
        return False  # IAM uses * and ?, not fnmatch character classes.
    return any(fnmatchcase(candidate, action.lower()) for candidate in _ASSUME_ROLE_ACTIONS)


def _trust_principals(document: Any) -> list[str] | None:
    """Workload service principals and OIDC federation that a role trust policy allows.

    Only ``Allow`` statements whose ``Action`` includes role assumption count,
    with principals read from ``Principal.Service`` and ``Principal.Federated``.
    ``Deny``, ``NotAction`` and ``NotPrincipal`` statements never establish
    trust; conditions are not evaluated. An absent document trusts no service.
    Returns None for a malformed document: its trusted principals are unknown.
    """
    if document is None:
        return []
    try:
        policy = _policy_document(document)
    except (ValueError, RecursionError):
        return None
    statements = policy.get("Statement") if isinstance(policy, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        return None
    services: set[str] = set()
    federated = False
    for st in statements:
        if (
            not isinstance(st, dict)
            or not isinstance(st.get("Effect"), str)
            or st["Effect"] not in {"Allow", "Deny"}
            or ("Action" in st) == ("NotAction" in st)
            or ("Principal" in st) == ("NotPrincipal" in st)
        ):
            return None
        if st["Effect"] != "Allow" or "Action" not in st or "Principal" not in st:
            continue
        actions = _policy_strings(st["Action"])
        # "*" is everyone: it names no service or identity provider.
        principal = {} if st["Principal"] == "*" else st["Principal"]
        named = (
            {key: _policy_strings(value) for key, value in principal.items()}
            if isinstance(principal, dict)
            else None
        )
        if actions is None or named is None or any(names is None for names in named.values()):
            return None
        if not any(_grants_assume_role(action) for action in actions):
            continue
        services.update(named.get("Service") or [])
        federated = federated or any(
            "oidc-provider" in name or _GITHUB_ACTIONS_OIDC in name for name in named.get("Federated") or []
        )
    principals = [svc for svc in _WORKLOAD_TRUST_SERVICES if svc in services]
    if federated:
        principals.append("oidc-federated")
    return principals


def _resource_services(resources: list[str] | None, limitations: set[str]) -> set[str]:
    """Service scopes of a statement's resources (``*`` for any); others limit the analysis."""
    services: set[str] = set()
    for resource in resources or []:
        parts = resource.split(":", 5)
        if resource == "*":
            services.add("*")
        elif (
            len(parts) == 6 and parts[0] == "arn" and parts[2] and "[" not in parts[2] and "]" not in parts[2]
        ):
            services.add(parts[2].lower())
        else:
            limitations.add("resource-scope-not-evaluated")
    return services


def _policy_statements(doc: Any, limitations: set[str]) -> list[Any] | None:
    if isinstance(doc, str):
        try:
            doc = strict_json_loads(doc)
        except (ValueError, RecursionError):
            limitations.add("malformed-policy")
            return None
    if not isinstance(doc, dict):
        limitations.add("malformed-policy")
        return None
    stmts = doc.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list) or not stmts:
        limitations.add("missing-policy-statements")
        return None
    return stmts


def _apply_notaction_signals(
    st: dict[str, Any],
    resources: list[str] | None,
    services: set[str],
    potential: set[str],
    limitations: set[str],
) -> None:
    limitations.add("notaction-partially-evaluated")
    excluded = _policy_strings(st["NotAction"])
    if excluded is None or any("[" in action or "]" in action for action in excluded):
        limitations.add("malformed-action-expression")
        return
    if resources is None or "NotResource" in st:
        return
    for action in _AI_ACTION_CANDIDATES:
        service = action.split(":", 1)[0]
        if any(fnmatchcase(service, scope) for scope in services) and not any(
            fnmatchcase(action.lower(), pattern.lower()) for pattern in excluded
        ):
            potential.add(action)


def _apply_statement_signals(
    st: Any,
    actions: set[str],
    ai_patterns: set[str],
    potential: set[str],
    limitations: set[str],
) -> None:
    if (
        not isinstance(st, dict)
        or not isinstance(st.get("Effect"), str)
        or st["Effect"] not in {"Allow", "Deny"}
    ):
        limitations.add("malformed-policy-statement")
        return
    if st["Effect"] == "Deny":
        limitations.add("explicit-deny-not-evaluated")
        return
    if "Condition" in st:
        limitations.add("conditions-not-evaluated")
    if "NotResource" in st:
        limitations.add("notresource-not-evaluated")
    if "Principal" in st or "NotPrincipal" in st:
        limitations.add("resource-policy-principals-not-evaluated")
    if ("Action" in st) == ("NotAction" in st):
        limitations.add("malformed-action-expression")
        return
    resources = _policy_strings(st.get("Resource"))
    if resources is None and "NotResource" not in st:
        limitations.add("missing-or-malformed-resource")
    services = _resource_services(resources, limitations)
    if "Action" not in st:
        _apply_notaction_signals(st, resources, services, potential, limitations)
        return
    explicit = _policy_strings(st["Action"])
    if explicit is None:
        limitations.add("malformed-action-expression")
        return
    actions.update(explicit)
    # Keep explicit policy evidence when resource scope is
    # unknown, with the limitation above. Known non-AI resource
    # scopes must not turn '*' into an AI grant.
    scope = None if resources is None else services
    ai_patterns.update(action for action in explicit if _action_has_ai_scope(action, scope))


def _iam_policy_signals(docs: list[Any]) -> tuple[set[str], set[str], set[str], set[str]]:
    """Collect policy evidence without claiming effective permissions.

    NotAction has an open-ended action universe. Check representative AI
    operations only, scoped to the resource's service, and disclose that the
    complement, resource/action compatibility and policy evaluation are partial.
    Conditions, denies and boundaries can restrict every observation here.
    """
    actions: set[str] = set()
    ai_patterns: set[str] = set()
    potential: set[str] = set()
    limitations: set[str] = set()
    for doc in docs:
        stmts = _policy_statements(doc, limitations)
        if stmts is None:
            continue
        for st in stmts:
            _apply_statement_signals(st, actions, ai_patterns, potential, limitations)
    return actions, ai_patterns, potential, limitations
