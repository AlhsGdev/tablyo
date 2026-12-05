"""End-to-end tests for the public-forms routes, against a throwaway
SQLite database per test (same technique the project's own docs describe
for local testing: DATABASE_URL=sqlite:///...). Exercises the real FastAPI
app, not just public_forms.py's pure functions — this is what proves the
plan gate, the open-link flow, and the closed-link single-use rule all
actually wire together correctly.
"""
import importlib
import re

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def app_client(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("ADMIN_API_KEY", "test-admin-key")
    import main
    importlib.reload(main)  # fresh app bound to this test's own sqlite file
    with TestClient(main.app) as c:
        yield c, main


def _register(app_client, email="test@example.com"):
    client, main = app_client
    r = client.post("/api/auth/register", json={
        "email": email, "password": "Password123!", "device_id": "DEV1",
    })
    assert r.status_code == 200, r.text
    return r.json()["session_token"]


def _allow_public_forms(main, plan_code="trial"):
    db = main.SessionLocal()
    try:
        plan = db.query(main.LicensePlan).filter(main.LicensePlan.code == plan_code).first()
        plan.allow_public_forms = True
        db.commit()
    finally:
        db.close()


_SCHEMA = [
    {"id": 1, "name": "Nom", "type": "text", "required": True},
    {"id": 2, "name": "Email", "type": "email", "required": True},
    {"id": 3, "name": "Avis", "type": "list", "required": True, "options": ["Oui", "Non"]},
]


def test_create_link_blocked_without_plan(app_client):
    client, main = app_client
    token = _register(app_client)
    r = client.post("/api/public-forms/links", json={
        "session_token": token, "table_local_id": 1, "table_name": "Clients",
        "mode": "open", "columns": _SCHEMA,
    })
    assert r.status_code == 403


def test_open_link_full_roundtrip(app_client):
    client, main = app_client
    token = _register(app_client)
    _allow_public_forms(main)

    r = client.post("/api/public-forms/links", json={
        "session_token": token, "table_local_id": 1, "table_name": "Clients",
        "mode": "open", "title": "Enquête", "columns": _SCHEMA,
    })
    assert r.status_code == 200, r.text
    url = r.json()["link"]["url"]
    form_token = url.rsplit("/f/", 1)[1]

    page = client.get(f"/f/{form_token}")
    assert page.status_code == 200
    assert "<form" in page.text

    submit = client.post(f"/f/{form_token}/submit", data={"f_1": "Alice", "f_2": "alice@example.com", "f_3": "Oui"})
    assert submit.status_code == 200
    assert "enregistrée" in submit.text

    subs = client.get("/api/public-forms/submissions", params={"session_token": token})
    assert subs.status_code == 200
    body = subs.json()
    assert len(body["submissions"]) == 1
    assert body["submissions"][0]["values"] == {"1": "Alice", "2": "alice@example.com", "3": "Oui"}
    sub_id = body["submissions"][0]["id"]

    ack = client.post("/api/public-forms/submissions/ack", json={"session_token": token, "submission_ids": [sub_id]})
    assert ack.status_code == 200
    assert ack.json()["deleted"] == 1

    subs2 = client.get("/api/public-forms/submissions", params={"session_token": token})
    assert subs2.json()["submissions"] == []


def test_open_link_rejects_invalid_submission(app_client):
    client, main = app_client
    token = _register(app_client)
    _allow_public_forms(main)
    r = client.post("/api/public-forms/links", json={
        "session_token": token, "table_local_id": 1, "table_name": "Clients",
        "mode": "open", "columns": _SCHEMA,
    })
    url = r.json()["link"]["url"]
    form_token = url.rsplit("/f/", 1)[1]
    submit = client.post(f"/f/{form_token}/submit", data={"f_1": "", "f_2": "bad", "f_3": "Peut-être"})
    assert submit.status_code == 422
    assert client.get("/api/public-forms/submissions", params={"session_token": token}).json()["submissions"] == []


def test_closed_link_invite_is_single_use(app_client, monkeypatch):
    client, main = app_client
    import public_forms
    token = _register(app_client)
    _allow_public_forms(main)

    fixed_token = "fixed-test-token-0123456789"
    monkeypatch.setattr(public_forms, "generate_token", lambda: fixed_token)

    r = client.post("/api/public-forms/links", json={
        "session_token": token, "table_local_id": 1, "table_name": "Évaluations",
        "mode": "closed", "columns": _SCHEMA, "invite_emails": ["invitee@example.com"],
    })
    assert r.status_code == 200, r.text
    assert r.json()["invites"][0]["email"] == "invitee@example.com"
    # No BREVO_API_KEY in the test env: the send fails, but the invite (and
    # its token) still exists server-side — this test is about the
    # single-use token rule, not about actually delivering the e-mail.

    first = client.post(f"/f/{fixed_token}/submit", data={"f_1": "Bob", "f_2": "bob@example.com", "f_3": "Non"})
    assert first.status_code == 200
    assert "enregistrée" in first.text

    # Same personal link again: must be refused, not accepted a second time.
    second_page = client.get(f"/f/{fixed_token}")
    assert second_page.status_code == 404
    second_submit = client.post(f"/f/{fixed_token}/submit", data={"f_1": "Eve", "f_2": "eve@example.com", "f_3": "Oui"})
    assert second_submit.status_code == 404

    subs = client.get("/api/public-forms/submissions", params={"session_token": token}).json()["submissions"]
    assert len(subs) == 1
    assert subs[0]["values"]["1"] == "Bob"


def test_links_listing_never_leaks_token(app_client):
    client, main = app_client
    token = _register(app_client)
    _allow_public_forms(main)
    client.post("/api/public-forms/links", json={
        "session_token": token, "table_local_id": 1, "table_name": "Clients",
        "mode": "open", "columns": _SCHEMA,
    })
    listing = client.get("/api/public-forms/links", params={"session_token": token})
    assert listing.status_code == 200
    raw = listing.text
    assert "token" not in raw.lower() or re.search(r'"token_hash"|"token":', raw) is None


def test_delete_link_removes_it_and_its_submissions(app_client):
    client, main = app_client
    token = _register(app_client)
    _allow_public_forms(main)

    created = client.post("/api/public-forms/links", json={
        "session_token": token, "table_local_id": 1, "table_name": "Clients",
        "mode": "open", "columns": _SCHEMA,
    })
    link_id = created.json()["link"]["id"]
    url = created.json()["link"]["url"]
    form_token = url.rsplit("/f/", 1)[1]
    client.post(f"/f/{form_token}/submit", data={"f_1": "Alice", "f_2": "alice@example.com", "f_3": "Oui"})

    deleted = client.post(f"/api/public-forms/links/{link_id}/delete", json={"session_token": token})
    assert deleted.status_code == 200, deleted.text

    listing = client.get("/api/public-forms/links", params={"session_token": token})
    assert listing.json()["links"] == []

    subs = client.get("/api/public-forms/submissions", params={"session_token": token})
    assert subs.json()["submissions"] == []


def test_bulk_delete_links(app_client):
    client, main = app_client
    token = _register(app_client)
    _allow_public_forms(main)

    ids = []
    for _ in range(3):
        created = client.post("/api/public-forms/links", json={
            "session_token": token, "table_local_id": 1, "table_name": "Clients",
            "mode": "open", "columns": _SCHEMA,
        })
        ids.append(created.json()["link"]["id"])

    deleted = client.post("/api/public-forms/links/bulk-delete", json={
        "session_token": token, "link_ids": ids[:2],
    })
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted"] == 2

    listing = client.get("/api/public-forms/links", params={"session_token": token})
    remaining = listing.json()["links"]
    assert len(remaining) == 1
    assert remaining[0]["id"] == ids[2]


def test_delete_link_requires_ownership(app_client):
    client, main = app_client
    token_a = _register(app_client, email="a@example.com")
    token_b = _register(app_client, email="b@example.com")
    _allow_public_forms(main)

    created = client.post("/api/public-forms/links", json={
        "session_token": token_a, "table_local_id": 1, "table_name": "Clients",
        "mode": "open", "columns": _SCHEMA,
    })
    link_id = created.json()["link"]["id"]

    denied = client.post(f"/api/public-forms/links/{link_id}/delete", json={"session_token": token_b})
    assert denied.status_code == 404

    listing = client.get("/api/public-forms/links", params={"session_token": token_a})
    assert len(listing.json()["links"]) == 1
