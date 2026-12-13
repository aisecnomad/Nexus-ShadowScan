"""All Graph requests are simulated. No credential or tenant is used."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema
import pytest

from shadowscan.utils.http import HttpClient, HttpError
from tools.acceptance import verify as gate
from tools.canaries.run import CanaryConfigError, load_config, run, validate

ROOT = Path(__file__).resolve().parents[1]
ENV = "NEXUS_CANARY_ENTRA_SECRET"


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.delenv("GRAPH_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv(ENV, raising=False)
    return load_config(ROOT / "examples/canaries/entra-live.yaml")


def graph(monkeypatch, policy, *, tenant=None, error=None, omit=False):
    monkeypatch.setenv(ENV, "synthetic-canary-only")
    tenant = tenant or policy["scope"]["tenant_id"]
    principals = [
        {"id": control["record"]["id"], "appId": control["record"]["id"], "displayName": name}
        for control, name in zip(policy["controls"], ("Otter.ai", "Attendance Tracker"), strict=True)
    ]

    def post(self, url, **kwargs):
        assert kwargs["data"]["grant_type"] == "client_credentials"
        assert kwargs["data"]["client_id"] == policy["connector"]["client_id"]
        assert kwargs["data"]["client_secret"] == "synthetic-canary-only"
        return object()

    def pages(self, path, **kwargs):
        if path == "/applications" and error:
            raise HttpError(error, "https://graph.microsoft.com/v1.0/applications")
        if path == "/servicePrincipals":
            yield from principals[:1] if omit else principals

    monkeypatch.setattr(HttpClient, "post", post)
    monkeypatch.setattr(HttpClient, "read_json_response", lambda *a: {"access_token": "fake-test-value"})
    monkeypatch.setattr(HttpClient, "get_json", lambda *a, **kw: {"value": [{"id": tenant}]})
    monkeypatch.setattr(HttpClient, "paginate_odata", pages)


def test_explicit_client_and_verified_tenant_required(policy, monkeypatch):
    schema = json.loads((ROOT / "tools/canaries/config.schema.json").read_text())
    jsonschema.validate(policy, schema)
    assert run(policy)["status"] == "LIVE_NOT_RUN"
    monkeypatch.setenv("GRAPH_ACCESS_TOKEN", "ambient-test-only")
    monkeypatch.setenv(ENV, "synthetic-test-only")
    assert run(policy)["status"] == "LIVE_NOT_RUN"


@pytest.mark.parametrize(
    "field,value",
    [
        ("auth_mode", "delegated"),
        ("access_token", "test-only"),
        ("client_secret", "literal"),
        ("client_id", "malformed"),
        ("tenant_id", "common"),
        ("input", "saved.json"),
    ],
)
def test_rejects_noncanonical_configuration(policy, field, value):
    policy["connector"][field] = value
    with pytest.raises(CanaryConfigError):
        validate(policy)


def test_sp_id_and_scope_are_mandatory(policy):
    policy["controls"][0]["record"]["id"] = "displayName"
    policy["controls"][0]["finding"]["resource"] = "entra:sp:displayName"
    with pytest.raises(CanaryConfigError):
        validate(policy)


@pytest.mark.parametrize("variant", ["complete", "wrong-tenant", "missing-control", "denied"])
def test_complete_requires_both_controls_and_all_listings(policy, monkeypatch, variant):
    graph(
        monkeypatch,
        policy,
        tenant=policy["connector"]["client_id"] if variant == "wrong-tenant" else None,
        error=403 if variant == "denied" else None,
        omit=variant == "missing-control",
    )
    receipt = run(policy)
    assert receipt["live_acceptance"] is (variant == "complete"), receipt
    assert receipt["status"] == ("LIVE_PASS" if variant == "complete" else "LIVE_FAIL")
    assert "synthetic-canary-only" not in json.dumps(receipt)


@pytest.mark.parametrize("error", [None, 401, 403, 429, 500])
def test_only_a_classified_listing_denial_qualifies(policy, monkeypatch, error):
    graph(monkeypatch, policy, error=error)
    policy.update(expectation="permission-denied", controls=[])
    receipt = run(policy)
    assert receipt["status"] == ("LIVE_PASS" if error == 403 else "LIVE_FAIL"), receipt
    assert not receipt["live_acceptance"]


@pytest.mark.parametrize("denied", [False, True])
def test_simulated_receipt_round_trip_through_offline_verifier(policy, monkeypatch, tmp_path, denied):
    # Exercise the actual serialization boundary. All transport and operator
    # declarations here are simulated and never retained as deployment evidence.
    graph(monkeypatch, policy, error=403 if denied else None)
    policy["ground_truth"]["reviewed_at"] = "2000-01-01"
    if denied:
        policy.update(expectation="permission-denied", controls=[])
    receipt = run(policy)
    tenant = policy["scope"]["tenant_id"]
    client = policy["connector"]["client_id"]
    digest = hashlib.sha256(f"{tenant}:{client}".encode("ascii")).hexdigest()
    assert receipt["observed_scope_ids"] == [tenant]
    assert receipt["entra"] == {
        "configured_client_sha256": digest,
        "listings": {
            "/v1.0/servicePrincipals": "ok",
            "/v1.0/oauth2PermissionGrants": "ok",
            "/v1.0/applications": "denied" if denied else "ok",
        },
    }
    raw = json.dumps(receipt)
    assert client not in raw and "synthetic-canary-only" not in raw and "fake-test-value" not in raw
    (tmp_path / "receipt.json").write_text(raw, encoding="utf-8")
    ref = {
        "artifact": {"path": "receipt.json", "sha256": hashlib.sha256(raw.encode()).hexdigest()},
        "principal_ref": "synthetic-app",
        "process_exit_code": 0,
        "separate_process": True,
        "real_tenant_transport": True,
    }
    now = datetime.now(UTC)
    assert (
        gate._receipt(
            ref,
            tmp_path,
            "identity.entra",
            policy["scope"],
            policy["expectation"],
            now,
            timedelta(hours=1),
            receipt["scanner"]["source_sha256"],
            receipt["signature_sha256"],
            now,
        )
        == digest
    )
