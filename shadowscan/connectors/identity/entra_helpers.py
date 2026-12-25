"""Stateless Microsoft Graph schema constants, export state, and record helpers for ``identity.entra``."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from shadowscan.connectors.base import ConnectorError
from shadowscan.models import Evidence, Finding
from shadowscan.registries import LISTING_SCOPES, MAX_IDENTIFIER_LENGTH
from shadowscan.utils.redaction import sanitize_excerpt
from shadowscan.utils.safe_json import strict_json_loads

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"
# Microsoft Agent 365 catalog; documented under v1.0 and beta.
COPILOT_PACKAGES = "/copilot/admin/catalog/packages"
AGENT_REGISTRY_APIS = {"v1.0": GRAPH, "beta": GRAPH_BETA}
# Entra Agent ID agent identities are a service principal subtype listed by an OData cast (beta only).
AGENT_IDENTITIES = f"{GRAPH_BETA}/servicePrincipals/microsoft.graph.agentIdentity"
AGENT_365 = "microsoft-agent-365"
DEPRECATED_REGISTRY = "entra-agent-registry"
AUTH_MODES = ("app-only", "delegated")
DEFAULT_DELEGATED_TOKEN_ENV = "GRAPH_DELEGATED_TOKEN"  # noqa: S105 - env var name, not a secret
MAX_DELEGATED_TOKEN_CHARS = 16 * 1024
# The audiences of a Microsoft Graph access token: v1 tokens name the resource URI, v2 tokens its appId.
GRAPH_AUDIENCES = frozenset(
    {"https://graph.microsoft.com", "https://graph.microsoft.com/", "00000003-0000-0000-c000-000000000000"}
)
# The coverage marker a live collection appends when an opt-in collection ran; it survives export,
# so a replay knows which collections were complete.
COVERAGE_KIND = "agentRegistryCoverage"
COVERAGE_STATES = ("complete", "incomplete", "not-collected")
PACKAGE_DETAIL_STATES = ("observed", "unavailable", "limit")
# Detail states of a package whose detail call failed or was capped: its request status is unknown.
_MISSING_DETAIL = frozenset({"unavailable", "limit"})
FIRST_PARTY_OWNER = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"  # Microsoft services tenant
MAX_CONFLICTING_SNAPSHOTS = 16
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
# Live scope attestation: the Graph call that reports the token's tenant, and the per-object
# detail listing, recorded by template and never fingerprinted.
ORGANIZATION = "/organization"
_ROLE_ASSIGNMENTS = "/v1.0/servicePrincipals/{id}/appRoleAssignments"
_TOKEN_CHARACTERS = re.compile(r"[A-Za-z0-9._~+/=-]+")
# Package element types and governance classes that make a package an agent; enum spellings
# vary between the Graph reference and its examples, so they are compared case-insensitively.
_AGENT_ELEMENT_TYPES = frozenset({"bot", "bots", "declarativeagent", "customengineagent"})
_AGENT_CLASSES = frozenset({"promptagent", "hostedagent", "workflowagent", "managedagent", "unmanaged"})
# Package types an organization publishes itself; Microsoft and partner packages are vendor-published.
_ORG_PUBLISHED_TYPES = frozenset({"shared", "custom", "lob"})
# Package types Microsoft or a partner publishes. Only these are approved without a request: a
# missing type or another member (``unknownFutureValue``, a new one) may be the organization's own.
_VENDOR_PUBLISHED_TYPES = frozenset({"microsoft", "external"})
_AVAILABLE = frozenset({"allowedforall", "all", "allowedforsome", "some"})
_AVAILABLE_TO_NONE = frozenset({"allowedfornone", "none"})
# User and group lists of a package; only their sizes are kept.
_ACCESS_LISTS = ("allowedUsersAndGroups", "acquireUsersAndGroups", "sharedWithUsersAndGroups")
# Never kept in a collected package record: member ids, the package file and element definitions.
_DROPPED_PACKAGE_FIELDS = frozenset({"zipFile", "elementDetails", "@odata.context", *_ACCESS_LISTS})
_PACKAGE_STRINGS = (
    "type",
    "shortDescription",
    "longDescription",
    "platform",
    "version",
    "manifestId",
    "manifestVersion",
    "assetId",
    "agentIdentityId",
    "governanceMetadata",
    "requestStatus",
    "requestType",
    "publisher",
    "availableTo",
    "deployedTo",
    "sensitivity",
    "createdDateTime",
    "lastModifiedDateTime",
    "lastUsedDateTime",
    "_detail",
)
_INSTANCE_STRINGS = (
    "agentIdentityId",
    "agentIdentityBlueprintId",
    "agentUserId",
    "url",
    "preferredTransport",
    "originatingStore",
    "sourceAgentId",
    "managedBy",
    "createdBy",
    "createdDateTime",
    "lastModifiedDateTime",
)
_CARD_STRINGS = (
    "id",
    "displayName",
    "description",
    "protocolVersion",
    "version",
    "documentationUrl",
    "iconUrl",
    "originatingStore",
    "managedBy",
    "createdBy",
    "createdDateTime",
    "lastModifiedDateTime",
)
# Typed Graph fields: a record whose field has another JSON type is rejected.
_STRING_FIELDS = (
    "_kind",
    "id",
    "appId",
    "displayName",
    "appDisplayName",
    "publisherName",
    "notes",
    "description",
    "servicePrincipalType",
    "appOwnerOrganizationId",
    "scope",
    "consentType",
    "principalId",
    "clientId",
    "appRoleId",
    "resourceId",
    "homepage",
    "loginUrl",
)
_ARRAY_FIELDS = (
    "appRoles",
    "oauth2PermissionScopes",
    "replyUrls",
    "requiredResourceAccess",
    "passwordCredentials",
    "keyCredentials",
    "tags",
)


class _GraphExport:
    """Graph records indexed by principal; conflicting principal snapshots are retained."""

    def __init__(self) -> None:
        self.sps: dict[str, dict[str, Any]] = {}
        self.grants: dict[str, list[dict[str, Any]]] = {}
        self.role_assignments: dict[str, list[dict[str, Any]]] = {}
        self.applications: list[dict[str, Any]] = []
        # App role and scope ids are unique per resource only, so labels are
        # kept per (resource principal id, role id) and (resource appId, role
        # id); roleMap labels name no resource. Every label seen is retained.
        self.resource_role_labels: dict[tuple[str, str], set[str]] = {}
        self.app_role_labels: dict[tuple[str, str], set[str]] = {}
        self.role_labels: dict[str, set[str]] = {}
        self.role_map_labels: dict[str, set[str]] = {}
        self.reported_role_conflicts: set[tuple[str | None, str]] = set()
        self.conflicting_sps: set[str] = set()
        self.conflicting_snapshots: dict[str, list[dict[str, Any]]] = {}
        self.truncated_snapshots: set[str] = set()
        # Agent ID, Agent 365 and deprecated agent registry records, by id. A second record
        # with the same id and another body makes the id conflicting; snapshots are bounded.
        self.agent_identities: dict[str, dict[str, Any]] = {}
        self.conflicting_agent_identities: set[str] = set()
        self.agent_identity_snapshots: dict[str, list[dict[str, Any]]] = {}
        self.packages: dict[str, dict[str, Any]] = {}
        self.conflicting_packages: set[str] = set()
        self.package_snapshots: dict[str, list[dict[str, Any]]] = {}
        self.agent_instances: dict[str, dict[str, Any]] = {}
        self.conflicting_instances: set[str] = set()
        self.card_manifests: dict[str, dict[str, Any]] = {}
        self.conflicting_cards: set[str] = set()
        self.coverage_markers: list[dict[str, Any]] = []
        # Whether any record was rejected: a listing missing a record is not complete.
        self.rejected = False

    def agent_identity_id(self, value: Any) -> str | None:
        """``value`` when it names a listed agent identity whose records do not conflict."""
        principal_id = _text(value)
        if (
            principal_id is None
            or principal_id not in self.agent_identities
            or principal_id in self.conflicting_agent_identities
            or principal_id in self.conflicting_sps
        ):
            return None
        return principal_id


@dataclass(frozen=True, slots=True)
class _Coverage:
    """Which collections of the run (or of the replayed export) finished complete."""

    packages: str = "unknown"
    agent_identities: str = "unknown"
    applications: str = "unknown"
    listing_scope: str = "registry"
    # A rejected record may be the object a binding names, so no binding is known to be in scope.
    rejected: bool = False
    # The export names another tenant than tenant_id: its records are not attributed to tenant_id.
    foreign_tenant: bool = False


def _grant_consent(grants: list[dict[str, Any]]) -> tuple[set[str], set[str], bool]:
    """Delegated scopes, consenting users and whether an admin consented for all users."""
    delegated: set[str] = set()
    principals: set[str] = set()
    admin_consented = False
    for g in grants:
        delegated.update((g.get("scope") or "").split())
        if g.get("consentType") == "AllPrincipals":
            admin_consented = True
        elif g.get("principalId"):
            principals.add(g["principalId"])
    return delegated, principals, admin_consented


def _permission_evidence(
    f: Finding, delegated: set[str], principals: set[str], admin_consented: bool, app_perms: list[str]
) -> None:
    """Evidence for delegated consent and granted app-only permissions."""
    if delegated:
        consenters = "admin, all users" if admin_consented else f"{len(principals)} user(s)"
        f.add_evidence(
            Evidence(
                signal="entra:delegated-consent",
                description=f"Delegated consent ({consenters}): {' '.join(sorted(delegated))[:400]}",
                weight=0.25,
            )
        )
    if app_perms:
        f.add_evidence(
            Evidence(
                signal="entra:application-permissions",
                description=f"Application (app-only) permissions: {', '.join(app_perms)[:400]}",
                weight=0.35,
            )
        )
        f.add_tag("app-only-permissions")


def _graph_operation(path: str) -> str:
    """A Graph listing as a live scope operation: its version and path, without the host."""
    for base, version in ((GRAPH_BETA, "/beta"), (GRAPH, "/v1.0")):
        if path.startswith(base + "/"):
            return version + path[len(base) :]
    return "/v1.0" + path


def _unverified_claims(token: str) -> dict[str, Any] | None:
    """A JWT's claims without signature verification; None when it is not a strict JWT."""
    import jwt as pyjwt

    try:
        # Duplicate claim names would make the tenant binding ambiguous.
        for segment in token.split(".")[:2]:
            strict_json_loads(pyjwt.utils.base64url_decode(segment))
        claims = pyjwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
            },
        )
    except (pyjwt.PyJWTError, RecursionError, ValueError):
        return None
    return claims if isinstance(claims, dict) else None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _enum(value: Any) -> str | None:
    """An evolvable Graph enum member, compared case-insensitively."""
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _strings(value: Any) -> bool:
    return value is None or (isinstance(value, list) and all(isinstance(item, str) for item in value))


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _bounded_ids(rec: dict[str, Any], *fields: str) -> bool:
    """Identities that fit a registry record once prefixed (``entra:sp:``) as binding resources."""
    return all(len(rec.get(field) or "") <= MAX_IDENTIFIER_LENGTH // 2 for field in fields)


def _valid_coverage(rec: dict[str, Any]) -> bool:
    tenant = rec.get("tenantId")
    return (
        rec.get("packages") in COVERAGE_STATES
        and rec.get("agentIdentities") in COVERAGE_STATES
        and rec.get("applications") in ("complete", "incomplete")
        and rec.get("listingScope") in LISTING_SCOPES
        # Optional: an older export names no tenant.
        and (tenant is None or (isinstance(tenant, str) and 0 < len(tenant.strip()) <= MAX_IDENTIFIER_LENGTH))
    )


def _package_record(item: dict[str, Any]) -> dict[str, Any]:
    """A collected package without member ids, the package file or element definitions."""
    record = {key: value for key, value in item.items() if key not in _DROPPED_PACKAGE_FIELDS}
    counts = {field: len(item[field]) for field in _ACCESS_LISTS if isinstance(item.get(field), list)}
    if counts:
        record["_accessCounts"] = counts
    return record


def _access_counts(package: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = dict(package.get("_accessCounts") or {})
    for field in _ACCESS_LISTS:
        if isinstance(package.get(field), list):
            counts[field] = len(package[field])
    return counts


def _package_status(package: dict[str, Any]) -> str:
    """The registry status of an Agent 365 package.

    Blocked, then a package whose details are missing (its request status is unknown), then
    an open or rejected request, then a package available to nobody (draft). Otherwise a
    package explicitly not blocked and available to all or some users is approved when its
    request was approved. With no request, an organization's own package (shared, custom,
    lob) is only registered, since no person is known to have approved it, and a vendor
    package (microsoft, external) is approved (made available by the tenant). Any other
    combination (a missing flag or type, an unknown enum member) is unknown.
    """
    if package.get("isBlocked") is True:
        return "blocked"
    if package.get("_detail") in _MISSING_DETAIL:
        return "unknown"
    request = _enum(package.get("requestStatus"))
    if request == "pending":
        return "pending"
    if request == "rejected":
        return "rejected"
    available = _enum(package.get("availableTo"))
    if available in _AVAILABLE_TO_NONE:
        return "draft"
    if package.get("isBlocked") is False and available in _AVAILABLE:
        if request == "approved":
            return "approved"
        if request is None:
            package_type = _enum(package.get("type"))
            if package_type in _ORG_PUBLISHED_TYPES:
                return "registered"
            if package_type in _VENDOR_PUBLISHED_TYPES:
                return "approved"
    return "unknown"


def _bindable_app_id(package: dict[str, Any]) -> str | None:
    """The appId of an organization's own package; a vendor package's app is registered elsewhere.

    Microsoft and partner packages are registered in the publisher's tenant, so an app
    registration of this tenant with that appId is not theirs and is never bound.
    """
    return _text(package.get("appId")) if _enum(package.get("type")) in _ORG_PUBLISHED_TYPES else None


def _binding_coverage(state: str, coverage: _Coverage) -> str:
    """``in-scope`` only for a collection that finished complete over the whole tenant.

    Any rejected record leaves coverage unknown: the bound object may be the one rejected.
    """
    if state == "complete" and coverage.listing_scope == "registry" and not coverage.rejected:
        return "in-scope"
    return "unknown"


def _app_only(claims: dict[str, Any] | None) -> bool:
    """Whether unverified token claims show an app-only token (``idtyp: app`` and no ``scp``)."""
    return claims is not None and "scp" not in claims and claims.get("idtyp") == "app"


def _tenant_mismatch(label: str) -> ConnectorError:
    """The fixed refusal of a token whose ``tid`` is not ``tenant_id``; ``label`` names the token."""
    return ConnectorError(
        f"identity.entra: the tenant (tid) of {label} does not match tenant_id (use the tenant ID)"
    )


def _check_graph_audience(claims: dict[str, Any], label: str) -> None:
    """Refuse a token issued for another resource; ``label`` is fixed text, claims are never shown."""
    audience = claims.get("aud")
    if not isinstance(audience, str) or audience not in GRAPH_AUDIENCES:
        raise ConnectorError(f"identity.entra: {label} is not a Microsoft Graph token (aud)")


def _agentic_package(package: dict[str, Any]) -> bool:
    elements = {_enum(element) for element in package.get("elementTypes") or []}
    return bool(elements & _AGENT_ELEMENT_TYPES) or _enum(package.get("governanceMetadata")) in _AGENT_CLASSES


def _card_summary(card: dict[str, Any]) -> dict[str, Any]:
    """A bounded summary of an A2A agent card manifest; scheme definitions are named, not copied."""
    provider = card.get("provider") or {}
    skills = card.get("skills") or []
    return {
        "id": card.get("id"),
        "name": card.get("displayName"),
        "description": sanitize_excerpt(card.get("description") or "", 300) or None,
        "protocol_version": card.get("protocolVersion"),
        "version": card.get("version"),
        "provider": provider.get("organization"),
        "skills": [name for skill in skills if (name := skill.get("name") or skill.get("id"))][:25],
        "input_modes": (card.get("defaultInputModes") or [])[:10],
        "output_modes": (card.get("defaultOutputModes") or [])[:10],
        "capabilities": sorted(
            str(name) for name, value in (card.get("capabilities") or {}).items() if value is True
        )[:10],
        "security_schemes": sorted(str(name) for name in card.get("securitySchemes") or {})[:10],
        "documentation_url": card.get("documentationUrl"),
    }


def _agent_identity_snapshots(sp_id: str, graph: _GraphExport) -> list[dict[str, Any]]:
    """Every agent identity record of a principal: its conflicting snapshots, or the one record."""
    if sp_id in graph.conflicting_agent_identities:
        return graph.agent_identity_snapshots[sp_id]
    identity = graph.agent_identities.get(sp_id)
    return [identity] if identity is not None else []
