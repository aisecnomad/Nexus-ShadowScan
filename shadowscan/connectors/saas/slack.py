"""Slack: installed apps, bot users and their scopes.

Live (bot/user token with ``users:read``; org admin token for the ``admin.apps.*`` methods):

* ``users.list``                 – bot users (``is_bot``) with their app ids
* ``admin.apps.approved.list``   – approved apps with scopes (Enterprise Grid / admin API)
* ``admin.apps.restricted.list`` – restricted apps
* ``admin.apps.requests.list``   – pending install requests (shadow demand)
* ``team.integrationLogs``       – who installed what, when (admin)

An org-level token (Enterprise Grid, as the ``admin.apps.*`` methods need) must name
the workspace: ``team_id`` is sent with ``users.list``, ``team.integrationLogs`` and
the ``admin.apps.*`` methods, and a workspace-level token ignores it.

Offline export: any mix of the above objects (``_kind`` optional; inferred from shape).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any, ClassVar

from requests import RequestException

from shadowscan.connectors.base import BaseConnector, ConnectorContext, ConnectorError
from shadowscan.connectors.common import config_boolean, failure_summary, finalize
from shadowscan.connectors.identity.common import (
    app_product_or_hint,
    assess_app,
    common_ai_words_only,
    summarize_scopes,
)
from shadowscan.connectors.offline import UNCOLLECTED_NEXT_PAGE
from shadowscan.models import Evidence, Finding, Kind, Surface
from shadowscan.utils.http import HttpClient, HttpError
from shadowscan.utils.text import get_path, parse_timestamp, to_iso

# Narrow opt-in suppression list. Keep unknown, administrative and elevated
# scopes for review even if a signature pack does not yet classify them.
_ROUTINE_SCOPES = frozenset(
    {
        "app_mentions:read",
        "channels:history",
        "channels:read",
        "chat:write",
        "commands",
        "files:read",
        "im:history",
        "im:read",
        "reactions:read",
        "reactions:write",
        "users:read",
        "users:read.email",
    }
)


class _SlackExport:
    """Slack records indexed by app id, with the workspace identities they declare."""

    def __init__(self) -> None:
        self.teams: dict[str, str | None] = {}
        # Non-team records with the workspace ids they name (None: an invalid
        # id), held until the export's workspace is known.
        self.pending: list[tuple[str, dict[str, Any], set[str | None]]] = []
        self.foreign_records = 0
        self.invalid_scope = False
        self.bots: dict[str, dict[str, Any]] = {}
        self.conflicting_bots: set[str] = set()
        self.apps: dict[str, dict[str, Any]] = {}
        self.app_records: dict[str, dict[str, Any]] = {}
        self.conflicting_apps: set[str] = set()
        self.logs: dict[str, list[dict[str, Any]]] = {}
        self.requests: list[dict[str, Any]] = []


class SlackConnector(BaseConnector):
    name: ClassVar[str] = "saas.slack"
    _OFFLINE_COLLECTION_KINDS: ClassVar[dict[str, str]] = {
        "approved_apps": "approved_app",
        "restricted_apps": "restricted_app",
        "app_requests": "app_request",
    }
    surface: ClassVar[Surface] = Surface.SAAS
    provider: ClassVar[str | None] = "slack"
    description: ClassVar[str] = "Slack apps, bot users, approved/restricted apps and install logs."
    config_keys: ClassVar[dict[str, str]] = {
        "token": "xoxb/xoxp token (env SLACK_TOKEN); admin.apps.* need an org admin user token",
        "team_id": (
            "expected workspace id for live collection (env SLACK_TEAM_ID), sent with users.list, "
            "admin.apps.* and team.integrationLogs as an org-level token requires; "
            "required for offline exports without a team record"
        ),
        "ai_focused": "omit apps with routine scopes and no specific AI signal (default false)",
        "input": "offline: JSON export of users / apps / integration logs",
    }

    def __init__(self, ctx: ConnectorContext):
        super().__init__(ctx)
        self.ai_focused = config_boolean(ctx.get("ai_focused", False), "ai_focused")
        self.team_id = ctx.get("team_id", env="SLACK_TEAM_ID")
        if self.team_id is not None and not self._workspace_id_valid(self.team_id):
            raise ConnectorError("saas.slack: team_id must be a Slack workspace ID")

    @staticmethod
    def _workspace_id_valid(value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(r"T[A-Z0-9]+", value) is not None

    def collect(self) -> Iterable[dict[str, Any]]:
        token = self.ctx.get("token", env="SLACK_TOKEN")
        if not token:
            raise ConnectorError("saas.slack: token required")
        http = HttpClient("https://slack.com/api", headers={"Authorization": f"Bearer {token}"})
        info = self._api(http, "/team.info")
        if info is None:
            return
        team = info.get("team")
        if (
            not isinstance(team, dict)
            or not self._record_fields_valid(team, required=("id",), strings=("name", "domain"))
            or not self._workspace_id_valid(team["id"])
        ):
            self.ctx.warn("saas.slack: invalid team.info response; workspace identity and coverage unknown")
            return
        if self.team_id is not None and team["id"] != self.team_id:
            self.ctx.warn(
                "saas.slack: authenticated workspace does not match configured team_id; inventory not "
                "collected"
            )
            return
        yield {**team, "_kind": "team"}
        # users.list and team.integrationLogs require team_id with an org-level token (the
        # Enterprise token the admin.apps.* methods need) and ignore it with a workspace token.
        scoped: dict[str, Any] = {"team_id": self.team_id} if self.team_id else {}
        for u in self._cursor(http, "/users.list", {"limit": 200, **scoped}, "members"):
            if u.get("is_bot") or u.get("is_app_user"):
                u["_kind"] = "bot_user"
                yield u
        params: dict[str, Any] = {"limit": 100, **scoped}
        for method, kind, key in (
            ("admin.apps.approved.list", "approved_app", "approved_apps"),
            ("admin.apps.restricted.list", "restricted_app", "restricted_apps"),
            ("admin.apps.requests.list", "app_request", "app_requests"),
        ):
            for item in self._cursor(http, f"/{method}", params, key):
                item["_kind"] = kind
                yield item
        page = 1
        while page <= 1000:
            data = self._api(http, "/team.integrationLogs", {"count": 1000, "page": page, **scoped})
            if data is None:
                return
            logs = data.get("logs")
            if not isinstance(logs, list):
                self.ctx.warn("saas.slack: invalid integration logs collection; coverage unknown")
                return
            for entry in logs:
                if not isinstance(entry, dict):
                    self.ctx.warn("saas.slack: invalid integration log record; coverage unknown")
                    continue
                yield {**entry, "_kind": "integration_log"}
            paging = data.get("paging")
            pages = paging.get("pages") if isinstance(paging, dict) else None
            if type(pages) is not int or pages < 0 or (pages == 0 and logs):
                self.ctx.warn("saas.slack: invalid integration log pagination; coverage unknown")
                return
            if page >= pages:
                return
            page += 1
        self.ctx.warn("saas.slack: integration log page limit reached", incomplete=True)

    def _api(
        self, http: HttpClient, path: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        try:
            data = http.get_json(path, params=params)
        except (HttpError, RequestException, RuntimeError, ValueError) as exc:
            reason = failure_summary(exc)
            self.ctx.warn(f"saas.slack: {path}: {reason}; coverage unknown", incomplete=True)
            return None
        if not isinstance(data, dict) or data.get("ok") is not True:
            error = data.get("error") if isinstance(data, dict) else None
            # Preserve only known machine-readable denial codes; provider text may contain sensitive data.
            if not isinstance(error, str) or error not in {
                "missing_scope",
                "not_allowed_token_type",
                "restricted_action",
                "invalid_auth",
                "not_authed",
                "token_revoked",
                "account_inactive",
                "team_access_not_granted",
                "org_login_required",
                "not_allowed",
            }:
                error = "invalid or failed response"
            self.ctx.warn(f"saas.slack: {path}: {error}; coverage unknown", incomplete=True)
            return None
        if "error" in data or data.get("errors"):
            self.ctx.warn(
                f"saas.slack: {path}: contradictory success response; coverage unknown", incomplete=True
            )
        return data

    def _cursor(
        self, http: HttpClient, path: str, params: dict[str, Any], key: str
    ) -> Iterable[dict[str, Any]]:
        params = dict(params)
        seen: set[str] = set()
        for _ in range(1000):
            data = self._api(http, path, params)
            if data is None:
                return
            items = data.get(key)
            if not isinstance(items, list):
                self.ctx.warn(f"saas.slack: invalid {key} collection for {path}; coverage unknown")
                return
            for item in items:
                if not isinstance(item, dict):
                    self.ctx.warn(f"saas.slack: invalid {key} record for {path}; coverage unknown")
                    continue
                yield item
            metadata = data.get("response_metadata", {})
            if not isinstance(metadata, dict) or not isinstance(metadata.get("next_cursor", ""), str):
                self.ctx.warn(f"saas.slack: invalid cursor for {path}; coverage unknown")
                return
            cursor = metadata.get("next_cursor", "").strip()
            if not cursor:
                return
            if cursor in seen:
                self.ctx.warn(f"saas.slack: repeated cursor for {path}", incomplete=True)
                return
            seen.add(cursor)
            params["cursor"] = cursor
        self.ctx.warn(f"saas.slack: page limit for {path}", incomplete=True)

    @staticmethod
    def _offline_pagination_issue(data: dict[str, Any]) -> str | None:
        # team.integrationLogs pages by number (paging.page of paging.pages)
        # rather than by the cursor the shared check reads; collect() reads to
        # the last page, so an earlier saved page is a partial export.
        issue = BaseConnector._offline_pagination_issue(data)
        if issue or "paging" not in data:
            return issue
        paging = data["paging"]
        page = paging.get("page", 1) if isinstance(paging, dict) else None
        pages = paging.get("pages") if isinstance(paging, dict) else None
        if (
            type(page) is not int
            or type(pages) is not int
            or page < 1
            or pages < 0
            or (pages == 0 and data.get("logs"))
        ):
            return "offline export has invalid pagination metadata"
        return UNCOLLECTED_NEXT_PAGE if page < pages else None

    def analyze(self, records: Iterable[dict[str, Any]]) -> Iterable[Finding]:
        export = self._index_records(records)
        workspace = self._workspace(export)
        if workspace is None:
            return
        team_id, scope_source = workspace
        self._index_workspace_records(export, team_id)
        if export.foreign_records:
            # A record of another workspace (for example a Slack Connect bot)
            # is not attributed here, and it must not hide this workspace's apps.
            self.ctx.warn(
                f"saas.slack: skipped {export.foreign_records} records that name another or an invalid "
                "workspace; coverage incomplete"
            )
        team_name = export.teams.get(team_id)
        bots, logs = export.bots, export.logs
        conflicting_apps, conflicting_bots = export.conflicting_apps, export.conflicting_bots
        # A conflicting identity is withheld entirely: neither snapshot may
        # describe the app, nor may its bot record stand in for it.
        seen: set[str] = set(conflicting_apps)
        for app_id, entry in export.apps.items():
            if app_id in conflicting_apps:
                continue
            self.ctx.examined()
            seen.add(app_id)
            f = self._app_finding(
                app_id,
                entry["app"],
                entry["scopes"],
                entry["status"],
                None if app_id in conflicting_bots else bots.get(app_id),
                logs.get(app_id, []),
                team_id,
            )
            if f:
                f.metadata.update(workspace_name=team_name, workspace_scope_source=scope_source)
                yield f
        for app_id, bot in bots.items():
            if app_id in seen or app_id in conflicting_bots:
                continue
            self.ctx.examined()
            app = {
                "id": app_id,
                "name": get_path(bot, "profile.real_name", "real_name", "name"),
                "description": get_path(bot, "profile.title"),
            }
            f = self._app_finding(app_id, app, [], "installed", bot, logs.get(app_id, []), team_id)
            if f:
                f.metadata.update(workspace_name=team_name, workspace_scope_source=scope_source)
                yield f
        for req in export.requests:
            self.ctx.examined()
            app = req.get("app") or {}
            f = self._app_finding(
                str(app.get("id") or app.get("app_id")),
                app,
                req.get("scopes") or [],
                "requested",
                None,
                [],
                team_id,
                requester=get_path(req, "user.email", "user.name", "user.id"),
                message=req.get("message"),
            )
            if f:
                f.add_tag("pending-request")
                f.metadata.update(workspace_name=team_name, workspace_scope_source=scope_source)
                yield f

    def _index_records(self, records: Iterable[dict[str, Any]]) -> _SlackExport:
        """Index workspace (team) records; hold the others until the workspace is known."""
        export = _SlackExport()
        for rec in records:
            kind = self._record_kind(rec)
            if kind is None:
                self.ctx.warn("saas.slack: unsupported or malformed provider record; coverage incomplete")
                if rec.get("_kind") == "team" or _infer(rec) == "team":
                    export.invalid_scope = True
                continue
            teams: set[str | None] = set()
            for field in ("team_id", "team") if kind == "bot_user" else ("team_id",):
                if field in rec:
                    teams.add(rec[field] if self._workspace_id_valid(rec[field]) else None)
            if kind == "team":
                export.invalid_scope = export.invalid_scope or None in teams
                export.teams[rec["id"]] = rec.get("name") or rec.get("domain")
            else:
                export.pending.append((kind, rec, teams))
        return export

    def _index_workspace_records(self, export: _SlackExport, team_id: str) -> None:
        """Index the records of workspace ``team_id``; count those naming another or an invalid one."""
        for kind, rec, teams in export.pending:
            if teams - {team_id}:
                export.foreign_records += 1
                continue
            if kind == "bot_user":
                if rec.get("deleted") is True:
                    # Slack deactivates the bot user of an uninstalled app; it
                    # is not evidence that the app is installed.
                    continue
                app_id = get_path(rec, "profile.api_app_id") or rec.get("id")
                app_key = str(app_id)
                existing = export.bots.get(app_key)
                if existing is None:
                    export.bots[app_key] = rec
                elif existing != rec and app_key not in export.conflicting_bots:
                    export.conflicting_bots.add(app_key)
                    self.ctx.warn("saas.slack: conflicting bot records; app identity coverage incomplete")
            elif kind in {"approved_app", "restricted_app"}:
                app = rec.get("app") or rec
                app_id = app.get("id") or app.get("app_id")
                app_key = str(app_id)
                previous = export.app_records.get(app_key)
                if previous is not None:
                    if previous != rec and app_key not in export.conflicting_apps:
                        export.conflicting_apps.add(app_key)
                        self.ctx.warn("saas.slack: conflicting app records; app identity coverage incomplete")
                    continue
                export.app_records[app_key] = rec
                entry = export.apps.setdefault(
                    app_key,
                    {
                        "app": app,
                        "scopes": [],
                        "status": kind.replace("_app", ""),
                        "last_resolved_by": None,
                        "date_updated": None,
                    },
                )
                entry["scopes"] = rec.get("scopes") or app.get("scopes") or []
                entry["last_resolved_by"] = get_path(
                    rec, "last_resolved_by.actor_id", "last_resolved_by.actor_type"
                )
                entry["date_updated"] = rec.get("date_updated")
            elif kind == "app_request":
                export.requests.append(rec)
            elif kind == "integration_log":
                key = (
                    rec.get("app_id")
                    or rec.get("service_id")
                    or rec.get("app_type")
                    or rec.get("service_type")
                )
                export.logs.setdefault(str(key), []).append(rec)

    def _workspace(self, export: _SlackExport) -> tuple[str, str] | None:
        """The single workspace the export belongs to and where its id came from, or None."""
        # App IDs are shared across workspaces. Resolve the entire export before
        # emitting findings so a later conflicting team cannot relabel earlier
        # records. Names are presentation metadata, never identity.
        teams = export.teams
        if (
            export.invalid_scope
            or len(teams) > 1
            or (teams and self.team_id is not None and self.team_id not in teams)
        ):
            self.ctx.warn("saas.slack: conflicting or malformed workspace identity; findings not attributed")
            return None
        team_id = next(iter(teams), None)
        scope_source = "team-record"
        if team_id is None and self.offline and self.team_id is not None:
            team_id = self.team_id
            scope_source = "operator-configured"
        if team_id is None:
            self.ctx.warn("saas.slack: workspace identity missing; supply team_id for an offline export")
            return None
        return team_id, scope_source

    def _record_kind(self, rec: dict[str, Any]) -> str | None:
        if not self._record_fields_valid(
            rec,
            strings=(
                "_kind",
                "id",
                "name",
                "real_name",
                "domain",
                "app_id",
                "service_id",
                "app_type",
                "service_type",
                "change_type",
                "scope",
                "user_name",
                "user_id",
                "message",
            ),
            mappings=("profile", "app", "user", "last_resolved_by"),
        ):
            return None
        if any(
            rec.get(key) is not None and not isinstance(rec[key], bool)
            for key in ("is_bot", "is_app_user", "deleted")
        ):
            return None
        kind = rec.get("_kind") or _infer(rec)
        if kind in {"team", "user", "bot_user"}:
            if not self._record_fields_valid(rec, required=("id",)):
                return None
            if kind == "team" and not self._workspace_id_valid(rec["id"]):
                return None
            profile = rec.get("profile") or {}
            if not self._record_fields_valid(profile, strings=("api_app_id", "real_name", "title")):
                return None
        elif kind in {"approved_app", "restricted_app", "app_request"}:
            app = rec.get("app") if "app" in rec else rec
            if not isinstance(app, dict) or not self._record_fields_valid(
                app,
                strings=(
                    "id",
                    "app_id",
                    "name",
                    "description",
                    "additional_info",
                    "publisher",
                    "app_homepage_url",
                    "privacy_policy_url",
                    "app_directory_url",
                ),
            ):
                return None
            if not (
                isinstance(app.get("id"), str)
                and app["id"].strip()
                or isinstance(app.get("app_id"), str)
                and app["app_id"].strip()
            ):
                return None
            if kind == "app_request" and not isinstance(rec.get("app"), dict):
                return None
        elif kind == "integration_log":
            if not any(
                isinstance(rec.get(key), str) and rec[key].strip()
                for key in ("app_id", "service_id", "app_type", "service_type")
            ):
                return None
        else:
            return None
        return kind

    def _retain_app(
        self, finding: Finding, status: str, scoped_bot: bool, names: tuple[str | None, ...]
    ) -> bool:
        if app_product_or_hint(finding) or status == "requested":
            return True
        policies = {tag for tag in finding.tags if tag.startswith("policy.")}
        if not policies and not scoped_bot:
            return False
        if not self.ai_focused or status == "restricted" or policies - {"policy.data-access-scopes"}:
            return True
        if not set(finding.permissions) <= _ROUTINE_SCOPES:
            return True
        # A standalone "AI" in a name or description is sufficient to
        # retain an app for review, even without a product signature.
        if any(re.search(r"(?i)\bai\b", text) for text in names if text):
            return True
        return "ai-name-hint" in finding.tags and not common_ai_words_only(self.index, names)

    def _app_finding(
        self,
        app_id: str,
        app: dict[str, Any],
        scopes: Any,
        status: str,
        bot: dict[str, Any] | None,
        logs: list[dict[str, Any]],
        team: str | None,
        requester: str | None = None,
        message: str | None = None,
    ) -> Finding | None:
        name = app.get("name") or get_path(bot or {}, "profile.real_name", "real_name") or app_id
        scope_names: list[str] = []
        if not isinstance(scopes, list):
            self.ctx.warn("saas.slack: app scopes must be a list; scope coverage unknown")
            scopes = []
        for scope in scopes:
            scope_name = scope.get("name") if isinstance(scope, dict) else scope
            if not isinstance(scope_name, str) or not scope_name.strip():
                self.ctx.warn("saas.slack: invalid app scope entry; scope coverage unknown")
                continue
            scope_names.append(scope_name.strip())
        installer = None
        installed_at = None
        for log in sorted(logs, key=lambda entry: str(entry.get("date", ""))):
            if log.get("change_type") in {"added", "enabled", "expanded", None}:
                installer = log.get("user_name") or log.get("user_id")
                installed_at = to_iso(parse_timestamp(log.get("date")))
            if log.get("scope"):
                scope_names.extend(str(log["scope"]).split(","))
        f = Finding(
            surface=Surface.SAAS,
            connector=self.name,
            kind=Kind.BOT_APP,
            title=f"Slack app{' (bot)' if bot else ''}: {name}",
            resource=f"slack:app:{app_id}",
            resource_type="slack-app",
            provider="slack",
            account=team,
            owner=installer or requester,
            first_seen=installed_at,
            last_seen=to_iso(parse_timestamp((bot or {}).get("updated"))),
        )
        publisher = app.get("publisher") or get_path(app, "app_homepage_url")
        description = app.get("description") or app.get("additional_info")
        assess_app(
            self.index,
            f,
            name=name,
            publisher=publisher,
            description=description,
            urls=[
                app.get("app_homepage_url"),
                app.get("privacy_policy_url"),
                get_path(app, "app_directory_url"),
            ],
            scopes=scope_names,
            # Slack app ids are what a rule pack's client_id signal binds.
            client_id=app_id,
        )
        if not self._retain_app(
            f, status, bool(bot and scope_names), (name, app.get("publisher"), description)
        ):
            return None
        f.add_evidence(
            Evidence(
                signal="slack:app",
                description=(
                    f"App '{name}' ({status}){' with bot user' if bot else ''}; scopes: "
                    f"{', '.join(sorted(set(scope_names)))[:400] or 'unknown'}"
                )
                + (f"; requested by {requester}: {message}" if requester else ""),
                weight=0.3 if bot else 0.2,
            )
        )
        if bot:
            f.add_tag("bot-user")
        if app.get("is_app_directory_approved") is False:
            f.add_tag("not-directory-approved")
        f.metadata.update(
            {
                "app_id": app_id,
                "status": status,
                "scopes": summarize_scopes(scope_names),
                "bot_user_id": (bot or {}).get("id"),
                "is_directory_approved": app.get("is_app_directory_approved"),
                "install_logs": len(logs),
                "homepage": app.get("app_homepage_url"),
            }
        )
        finalize(f, self.index)
        f.kind = Kind.BOT_APP
        return f


def _infer(rec: dict[str, Any]) -> str:
    if rec.get("is_bot") or rec.get("is_app_user"):
        return "bot_user"
    if "app" in rec and "user" in rec and "message" in rec:
        return "app_request"
    if "app" in rec and ("scopes" in rec or "last_resolved_by" in rec):
        return "approved_app"
    if rec.get("is_bot") is False or rec.get("is_app_user") is False:
        return "user"
    if "change_type" in rec or "service_type" in rec or ("app_type" in rec and "user_id" in rec):
        return "integration_log"
    if "domain" in rec and "name" in rec and "id" in rec and "is_bot" not in rec:
        return "team"
    return "approved_app" if "scopes" in rec else "unknown"
