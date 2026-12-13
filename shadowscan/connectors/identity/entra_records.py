"""Graph record classification and Entra agent identity evidence."""

from __future__ import annotations

import re
from typing import Any

from shadowscan.models import Evidence, Finding

GRAPH_GUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")

# Graph casts of the agent-related kinds; a record's @odata.type names its kind exactly.
_ODATA_KINDS = {
    "agentidentity": "agentIdentity",
    "copilotpackage": "copilotPackage",
    "copilotpackagedetail": "copilotPackage",
    "agentinstance": "agentInstance",
    "agentcardmanifest": "agentCardManifest",
}


def infer_kind(rec: dict[str, Any]) -> str:
    odata = str(rec.get("@odata.type", "")).lower()
    cast = odata.rsplit(".", 1)[-1].lstrip("#")
    if cast in _ODATA_KINDS:
        return _ODATA_KINDS[cast]
    if not odata:
        # Shapes of untyped agent records. Agent identities also carry servicePrincipalType, and
        # agent instances an agentIdentityBlueprintId, so these come before the older shapes.
        if {"elementTypes", "supportedHosts", "isBlocked"} & rec.keys():
            return "copilotPackage"
        if {"preferredTransport", "agentUserId", "agentIdentityId"} & rec.keys():
            return "agentInstance"
        if {"protocolVersion", "skills"} <= rec.keys():
            return "agentCardManifest"
        if "agentIdentityBlueprintId" in rec:
            return "agentIdentity"
    if "serviceprincipal" in odata or "servicePrincipalType" in rec:
        return "servicePrincipal"
    if "permissiongrant" in odata or "consentType" in rec:
        return "oauth2PermissionGrant"
    if "approleassignment" in odata or "appRoleId" in rec:
        return "appRoleAssignment"
    if "application" in odata or "requiredResourceAccess" in rec or "passwordCredentials" in rec:
        return "application"
    if "roles" in rec and len(rec) == 1:
        return "roleMap"
    return "unknown"


def blueprint_hint(sp: dict[str, Any]) -> str | None:
    """Validate a projected service principal field without changing the Graph record type."""
    value = sp.get("agentIdentityBlueprintId")
    if (
        not isinstance(value, str)
        or not GRAPH_GUID.fullmatch(value)
        or value == "00000000-0000-0000-0000-000000000000"
    ):
        return None
    return value.lower()


def record_blueprint_hint(f: Finding, blueprint: str) -> None:
    """A base service principal can suggest an agent but cannot attest an Agent ID binding."""
    f.add_tag("agent-blueprint-hint")
    f.metadata["agent_identity_blueprint_hint"] = blueprint
    f.add_evidence(
        Evidence(
            signal="entra:agent-blueprint-hint",
            description=f"Service principal lists agent blueprint {blueprint} without an Agent ID record",
            weight=0.3,
        )
    )


def agent_identity_details(f: Finding, identity: dict[str, Any], name: Any) -> None:
    """Agent ID evidence, tag and metadata for a principal that is an agent identity."""
    blueprint = identity.get("agentIdentityBlueprintId")
    creator = identity.get("createdByAppId")
    f.add_evidence(
        Evidence(
            signal="entra:agent-identity",
            description=(
                f"Entra Agent ID agent identity '{name}' (blueprint appId {blueprint or 'unknown'}, "
                f"created by appId {creator or 'unknown'})"
            ),
            location=(
                "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ManagedAppMenuBlade/"
                f"~/Overview/objectId/{identity.get('id')}"
            ),
            weight=0.4,
        )
    )
    f.add_tag("entra-agent-identity")
    f.metadata.update(
        {
            "agent_identity": True,
            "agent_identity_blueprint_id": blueprint,
            "created_by_app_id": creator,
            "disabled_by_microsoft_status": identity.get("disabledByMicrosoftStatus"),
            "manager_applications": (identity.get("managerApplications") or [])[:10],
        }
    )
