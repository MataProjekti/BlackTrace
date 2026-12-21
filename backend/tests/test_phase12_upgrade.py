"""Tests for the platform upgrade: bootstrap admin, org management, malware lab, exercises,
website analyzer/simulator, simulation history, and dashboard additions."""

from __future__ import annotations

import uuid

from httpx import AsyncClient

from app.core.config import get_settings
from app.core.security import verify_password
from app.core.seed import seed_database
from app.models.lab import SimulationSession
from app.models.user import User
from app.services import website_service
from tests.conftest import auth_headers, create_org_ctx, register_user


async def test_bootstrap_admin_seed_and_forced_password_change(api_client: AsyncClient, db_session) -> None:
    settings = get_settings()
    first = await seed_database(db_session)
    # second run is idempotent
    second = await seed_database(db_session)
    assert first == second
    user = (
        await db_session.execute(User.__table__.select().where(User.email == settings.bootstrap_admin_email.lower()))
    ).first()
    assert user is not None
    assert user.must_change_password is True
    assert verify_password(user.hashed_password, settings.bootstrap_admin_password)
    assert user.hashed_password != settings.bootstrap_admin_password  # Argon2 hash, never plaintext

    login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": settings.bootstrap_admin_email, "password": settings.bootstrap_admin_password},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    me = await api_client.get("/api/v1/auth/me", headers=auth_headers(token))
    assert me.status_code == 200
    body = me.json()
    assert body["must_change_password"] is True
    assert body["role"] == "owner"
    assert body["organization_name"]
    assert "organizations:create" in body["permissions"]

    # wrong current password is rejected
    bad = await api_client.post(
        "/api/v1/auth/change-password",
        headers=auth_headers(token),
        json={"current_password": "wrong", "new_password": "NewStrongPass-2026!"},
    )
    assert bad.status_code == 400

    # weak new password rejected
    weak = await api_client.post(
        "/api/v1/auth/change-password",
        headers=auth_headers(token),
        json={"current_password": settings.bootstrap_admin_password, "new_password": "short"},
    )
    assert weak.status_code == 422

    changed = await api_client.post(
        "/api/v1/auth/change-password",
        headers=auth_headers(token),
        json={"current_password": settings.bootstrap_admin_password, "new_password": "NewStrongPass-2026!"},
    )
    assert changed.status_code == 200, changed.text
    me2 = await api_client.get("/api/v1/auth/me", headers=auth_headers(token))
    assert me2.json()["must_change_password"] is False
    # old password no longer works, new one does
    old_login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": settings.bootstrap_admin_email, "password": settings.bootstrap_admin_password},
    )
    assert old_login.status_code == 401
    new_login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": settings.bootstrap_admin_email, "password": "NewStrongPass-2026!"},
    )
    assert new_login.status_code == 200


async def test_register_login_logout_and_errors(api_client: AsyncClient) -> None:
    reg = await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "new.owner@example.com",
            "password": "VeryStrongPass123!",
            "full_name": "New Owner",
            "organization_name": "Empty Org",
            "organization_description": "A fresh tenant",
        },
    )
    assert reg.status_code == 201, reg.text
    assert reg.cookies.get("refresh_token")
    token = reg.json()["access_token"]

    me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(token))).json()
    assert me["organization_name"] == "Empty Org"
    assert me["organization_description"] == "A fresh tenant"
    assert me["must_change_password"] is False

    # New organization starts completely empty
    assets = await api_client.get("/api/v1/assets", headers=auth_headers(token))
    assert assets.status_code == 200
    assert assets.json()["total"] == 0
    incidents = await api_client.get("/api/v1/incidents", headers=auth_headers(token))
    assert incidents.status_code == 200
    assert incidents.json()["total"] == 0
    sessions = await api_client.get("/api/v1/lab/sessions", headers=auth_headers(token))
    assert sessions.status_code == 200
    assert sessions.json() == []

    bad = await api_client.post("/api/v1/auth/login", json={"email": "new.owner@example.com", "password": "wrong-password"})
    assert bad.status_code == 401
    assert bad.json()["detail"] == "Invalid credentials"

    relogin = await api_client.post("/api/v1/auth/login", json={"email": "new.owner@example.com", "password": "VeryStrongPass123!"})
    assert relogin.status_code == 200
    token2 = relogin.json()["access_token"]
    logout = await api_client.post("/api/v1/auth/logout", headers=auth_headers(token2))
    assert logout.status_code == 204
    # refresh cookie cleared
    refresh = await api_client.post("/api/v1/auth/refresh")
    assert refresh.status_code == 401


async def test_organization_profile_management_and_isolation(api_client: AsyncClient, db_session) -> None:
    ctx = await create_org_ctx(api_client, email="orgadmin@example.com", organization_name="Profile Org")
    headers = ctx["headers"]
    current = await api_client.get("/api/v1/organizations/current", headers=headers)
    assert current.status_code == 200
    assert current.json()["name"] == "Profile Org"
    assert current.json()["description"] is None
    assert current.json()["member_count"] == 1

    patch = await api_client.patch(
        "/api/v1/organizations/current",
        headers=headers,
        json={"name": "Renamed Org", "description": "Security team workspace", "logo_url": "https://cdn.example.com/logo.png"},
    )
    assert patch.status_code == 200, patch.text
    body = patch.json()
    assert body["name"] == "Renamed Org"
    assert body["description"] == "Security team workspace"
    assert body["logo_url"] == "https://cdn.example.com/logo.png"

    bad_logo = await api_client.patch("/api/v1/organizations/current", headers=headers, json={"logo_url": "javascript:alert(1)"})
    assert bad_logo.status_code == 422
    data_logo = await api_client.patch(
        "/api/v1/organizations/current",
        headers=headers,
        json={"logo_url": "data:image/png;base64,iVBORw0KGgo="},
    )
    assert data_logo.status_code == 200
    assert data_logo.json()["logo_url"].startswith("data:image/png;base64,")

    # security settings
    sec = await api_client.patch(
        "/api/v1/settings/org",
        headers=headers,
        json={"security_settings": {"session_timeout_minutes": 15, "default_difficulty": "advanced", "allow_member_invites": True}},
    )
    assert sec.status_code == 200, sec.text
    assert sec.json()["security_settings"]["session_timeout_minutes"] == 15
    assert sec.json()["security_settings"]["default_difficulty"] == "advanced"

    # invite a brand-new user: account is created with a temporary password and forced change
    inv = await api_client.post(
        f"/api/v1/organizations/{ctx['org_id']}/members/invitations",
        headers=headers,
        json={"email": "invited@example.com", "role": "analyst", "full_name": "Invited Analyst"},
    )
    assert inv.status_code == 201, inv.text
    temp_password = inv.json()["temporary_password"]
    assert temp_password and len(temp_password) >= 12
    login = await api_client.post("/api/v1/auth/login", json={"email": "invited@example.com", "password": temp_password})
    assert login.status_code == 200, login.text
    invited_token = login.json()["access_token"]
    invited_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(invited_token))).json()
    assert invited_me["must_change_password"] is True
    assert invited_me["role"] == "analyst"
    assert invited_me["organization_id"] == ctx["org_id"]

    # analyst cannot update org profile or invite
    assert (await api_client.patch("/api/v1/organizations/current", headers=auth_headers(invited_token), json={"name": "X Org"})).status_code == 403
    assert (
        await api_client.post(
            f"/api/v1/organizations/{ctx['org_id']}/members/invitations",
            headers=auth_headers(invited_token),
            json={"email": "another@example.com", "role": "viewer"},
        )
    ).status_code == 403

    # remove member
    members = (await api_client.get(f"/api/v1/organizations/{ctx['org_id']}/members", headers=headers)).json()
    invited_membership = next(m for m in members if m["email"] == "invited@example.com")
    removed = await api_client.delete(
        f"/api/v1/organizations/{ctx['org_id']}/members/{invited_membership['id']}", headers=headers
    )
    assert removed.status_code == 204
    # removed member token now fails auth
    after = await api_client.get("/api/v1/auth/me", headers=auth_headers(invited_token))
    assert after.status_code in {401, 403}

    # create a second organization: starts empty, tokens switch
    created = await api_client.post(
        "/api/v1/organizations",
        headers=headers,
        json={"name": "Second Org", "description": "Isolated second tenant"},
    )
    assert created.status_code == 201, created.text
    second = created.json()
    assert second["organization"]["name"] == "Second Org"
    new_token = second["access_token"]
    me_second = (await api_client.get("/api/v1/auth/me", headers=auth_headers(new_token))).json()
    assert me_second["organization_id"] == second["organization"]["organization_id"]
    assert me_second["organization_name"] == "Second Org"
    # second org sees no lab sessions from first org
    assert (await api_client.get("/api/v1/lab/sessions", headers=auth_headers(new_token))).json() == []
    # duplicate name conflict
    dup = await api_client.post("/api/v1/organizations", headers=auth_headers(new_token), json={"name": "Second Org"})
    assert dup.status_code == 409

    # can delete current org only because another membership exists
    deleted = await api_client.delete("/api/v1/organizations/current", headers=auth_headers(new_token))
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted"] is True
    assert deleted.json()["next_organization_id"] == ctx["org_id"]
    # deleting the active org returns a fresh token for the next organization
    back_token = deleted.json()["access_token"]
    assert back_token
    back_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(back_token))).json()
    assert back_me["organization_id"] == ctx["org_id"]

    # stale token for the deleted org is rejected
    stale = await api_client.get("/api/v1/auth/me", headers=auth_headers(new_token))
    assert stale.status_code in {401, 403}

    # switch-org explicitly back to first org works with the fresh token
    switched = await api_client.post(
        "/api/v1/auth/switch-org",
        headers=auth_headers(back_token),
        json={"organization_id": ctx["org_id"]},
    )
    assert switched.status_code == 200, switched.text
    switched_me = (await api_client.get("/api/v1/auth/me", headers=auth_headers(switched.json()["access_token"]))).json()
    assert switched_me["organization_id"] == ctx["org_id"]

    # last remaining org cannot be deleted
    only = await api_client.delete("/api/v1/organizations/current", headers=headers)
    assert only.status_code == 400


async def test_org_invite_can_be_disabled(api_client: AsyncClient) -> None:
    ctx = await create_org_ctx(api_client, email="disabled@example.com", organization_name="No Invite Org")
    await api_client.patch(
        "/api/v1/settings/org",
        headers=ctx["headers"],
        json={"security_settings": {"allow_member_invites": False}},
    )
    resp = await api_client.post(
        f"/api/v1/organizations/{ctx['org_id']}/members/invitations",
        headers=ctx["headers"],
        json={"email": "someone@example.com", "role": "viewer"},
    )
    assert resp.status_code == 403


async def test_org_creation_requires_auth(api_client: AsyncClient) -> None:
    resp = await api_client.post("/api/v1/organizations", json={"name": "No Auth Org"})
    assert resp.status_code == 401


async def test_malware_catalog_and_session_flow(api_client: AsyncClient) -> None:
    ctx = await create_org_ctx(api_client, email="lab@example.com", organization_name="Lab Org")
    headers = ctx["headers"]
    catalog = await api_client.get("/api/v1/lab/malware", headers=headers)
    assert catalog.status_code == 200
    items = catalog.json()
    assert len(items) == 15
    ids = {item["id"] for item in items}
    assert {"ransomware", "trojan", "worm", "spyware", "keylogger", "rootkit", "rat", "botnet", "cryptojacker", "fileless", "wiper", "banking", "infostealer", "browser_hijacker", "supply_chain"} <= ids

    detail = await api_client.get("/api/v1/lab/malware/ransomware?difficulty=advanced", headers=headers)
    assert detail.status_code == 200
    content = detail.json()
    assert content["is_simulated"] is True
    assert len(content["stages"]) >= 3
    # answer keys must not leak before submission
    assert all("correct" not in task for task in content["tasks"])
    assert all("correct" not in action for action in content["containment"])
    assert content["hints_visible"] is False
    assert content["max_score"] > 0

    unknown = await api_client.get("/api/v1/lab/malware/not-a-malware", headers=headers)
    assert unknown.status_code == 404

    # start a session
    started = await api_client.post(
        "/api/v1/lab/malware/ransomware/sessions",
        headers=headers,
        json={"difficulty": "beginner"},
    )
    assert started.status_code == 201, started.text
    session = started.json()["session"]
    assert session["status"] == "in_progress"
    assert session["is_simulated"] is True
    session_id = session["id"]

    # internal answer key is used server side to build a perfect submission
    from app.simulator.malware_catalog import get_malware

    item = get_malware("ransomware")
    assert item is not None
    answers = [{"task_id": task["id"], "selected": task["correct"]} for task in item["tasks"]]
    good_actions = [action["id"] for action in item["containment"] if action["correct"]]
    submit = await api_client.post(
        f"/api/v1/lab/sessions/{session_id}/submit",
        headers=headers,
        json={"answers": answers, "containment": good_actions, "elapsed_seconds": 95},
    )
    assert submit.status_code == 200, submit.text
    result = submit.json()
    assert result["status"] == "completed"
    assert result["score"] == result["max_score"]
    assert result["result"]["percent"] == 100.0
    assert result["result"]["grade"] == "S"
    assert result["result"]["is_simulated"] is True
    achievement_ids = {a["id"] for a in result["result"]["achievements"]}
    assert {"sharp_analyst", "threat_hunter", "clean_containment", "rapid_responder"} <= achievement_ids

    # cannot submit twice
    again = await api_client.post(
        f"/api/v1/lab/sessions/{session_id}/submit",
        headers=headers,
        json={"answers": answers, "containment": good_actions},
    )
    assert again.status_code == 409

    # partial/incorrect submission scores lower and explains answers
    started2 = await api_client.post(
        "/api/v1/lab/malware/keylogger/sessions", headers=headers, json={"difficulty": "beginner"}
    )
    sid2 = started2.json()["session"]["id"]
    wrong = await api_client.post(
        f"/api/v1/lab/sessions/{sid2}/submit",
        headers=headers,
        json={"answers": [{"task_id": "k1", "selected": [3]}], "containment": ["c4"]},
    )
    assert wrong.status_code == 200
    w = wrong.json()["result"]
    assert w["score"] < w["max_score"]
    assert w["tasks"][0]["is_correct"] is False
    assert w["tasks"][0]["correct"]  # correct answer now revealed with explanation
    assert w["containment"][0]["explanation"]

    # PDF report download
    pdf = await api_client.get(f"/api/v1/lab/sessions/{session_id}/report.pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")

    # viewer cannot start or submit
    viewer_reg = await register_user(api_client, email="viewer.lab@example.com", organization_name="Viewer Own Org")
    await api_client.post(
        f"/api/v1/organizations/{ctx['org_id']}/members/invitations",
        headers=headers,
        json={"email": "viewer.lab@example.com", "role": "viewer"},
    )
    from app.core.tokens import create_access_token

    viewer_token = create_access_token(
        subject=(await api_client.get("/api/v1/auth/me", headers=auth_headers(viewer_reg["token"]))).json()["user_id"],
        organization_id=ctx["org_id"],
        role="viewer",
    )
    denied = await api_client.post(
        "/api/v1/lab/malware/worm/sessions", headers=auth_headers(viewer_token), json={"difficulty": "beginner"}
    )
    assert denied.status_code == 403
    can_read = await api_client.get("/api/v1/lab/sessions", headers=auth_headers(viewer_token))
    assert can_read.status_code == 200


async def test_exercises_catalog_and_grading(api_client: AsyncClient) -> None:
    ctx = await create_org_ctx(api_client, email="exercise@example.com", organization_name="Exercise Org")
    headers = ctx["headers"]
    catalog = await api_client.get("/api/v1/lab/exercises", headers=headers)
    assert catalog.status_code == 200
    items = catalog.json()
    assert len(items) == 12
    expected = {
        "phishing_investigation",
        "sql_injection_defense",
        "xss_defense",
        "brute_force_detection",
        "ddos_visualization",
        "mitm_detection",
        "suspicious_login",
        "network_intrusion",
        "privilege_escalation",
        "data_exfiltration",
        "insider_threat",
        "zero_day_response",
    }
    assert {item["id"] for item in items} == expected

    from app.simulator.exercise_catalog import get_exercise

    item = get_exercise("phishing_investigation")
    assert item is not None
    started = await api_client.post(
        "/api/v1/lab/exercises/phishing_investigation/sessions",
        headers=headers,
        json={"difficulty": "expert"},
    )
    assert started.status_code == 201, started.text
    sid = started.json()["session"]["id"]
    assert started.json()["content"]["hints_visible"] is False
    answers = [{"task_id": task["id"], "selected": task["correct"]} for task in item["tasks"]]
    actions = [action["id"] for action in item["containment"] if action["correct"]]
    result = await api_client.post(
        f"/api/v1/lab/sessions/{sid}/submit",
        headers=headers,
        json={"answers": answers, "containment": actions, "elapsed_seconds": 120},
    )
    assert result.status_code == 200
    # expert multiplier doubles the base points
    assert result.json()["max_score"] == 2 * (sum(t["points"] for t in item["tasks"]) + 10 * len(actions))


async def test_simulation_history_compare_delete_and_isolation(api_client: AsyncClient, db_session) -> None:
    ctx_a = await create_org_ctx(api_client, email="history.a@example.com", organization_name="History A")
    ctx_b = await create_org_ctx(api_client, email="history.b@example.com", organization_name="History B")
    from app.simulator.malware_catalog import get_malware

    def build_submission(malware_id: str) -> dict:
        item = get_malware(malware_id)
        assert item is not None
        return {
            "answers": [{"task_id": t["id"], "selected": t["correct"]} for t in item["tasks"]],
            "containment": [a["id"] for a in item["containment"] if a["correct"]],
            "elapsed_seconds": 100,
        }

    ids = []
    for malware_id in ("ransomware", "wiper"):
        started = await api_client.post(
            f"/api/v1/lab/malware/{malware_id}/sessions", headers=ctx_a["headers"], json={"difficulty": "beginner"}
        )
        sid = started.json()["session"]["id"]
        sub = await api_client.post(f"/api/v1/lab/sessions/{sid}/submit", headers=ctx_a["headers"], json=build_submission(malware_id))
        assert sub.status_code == 200
        ids.append(sid)

    listing = await api_client.get("/api/v1/lab/sessions", headers=ctx_a["headers"])
    assert listing.status_code == 200
    assert len(listing.json()) == 2
    detail = await api_client.get(f"/api/v1/lab/sessions/{ids[0]}", headers=ctx_a["headers"])
    assert detail.status_code == 200
    assert detail.json()["module"] == "malware"

    # cross-tenant access fails closed
    assert (await api_client.get(f"/api/v1/lab/sessions/{ids[0]}", headers=ctx_b["headers"])).status_code == 404
    assert (await api_client.get(f"/api/v1/lab/sessions/{ids[0]}/report.pdf", headers=ctx_b["headers"])).status_code == 404
    assert (await api_client.delete(f"/api/v1/lab/sessions/{ids[0]}", headers=ctx_b["headers"])).status_code == 404
    assert (await api_client.get("/api/v1/lab/sessions", headers=ctx_b["headers"])).json() == []

    compare = await api_client.get(
        f"/api/v1/lab/sessions/compare?ids={ids[0]},{ids[1]}", headers=ctx_a["headers"]
    )
    assert compare.status_code == 200
    cbody = compare.json()
    assert cbody["count"] == 2
    assert cbody["best_percent"] == 100.0
    # compare with foreign session fails closed
    foreign = await api_client.post(
        "/api/v1/lab/malware/worm/sessions", headers=ctx_b["headers"], json={"difficulty": "beginner"}
    )
    compare_foreign = await api_client.get(
        f"/api/v1/lab/sessions/compare?ids={ids[0]},{foreign.json()['session']['id']}", headers=ctx_a["headers"]
    )
    assert compare_foreign.status_code == 404

    # delete one session
    deleted = await api_client.delete(f"/api/v1/lab/sessions/{ids[0]}", headers=ctx_a["headers"])
    assert deleted.status_code == 204
    remaining = (await api_client.get("/api/v1/lab/sessions", headers=ctx_a["headers"])).json()
    assert len(remaining) == 1

    # clear all history
    cleared = await api_client.delete("/api/v1/lab/sessions", headers=ctx_a["headers"])
    assert cleared.status_code == 200
    assert cleared.json()["deleted"] == 1
    assert (await api_client.get("/api/v1/lab/sessions", headers=ctx_a["headers"])).json() == []


async def test_website_url_validation_and_ssrf_guard(api_client: AsyncClient) -> None:
    ctx = await create_org_ctx(api_client, email="web@example.com", organization_name="Web Org")
    headers = ctx["headers"]
    invalid_cases = [
        "not a url at all",
        "ftp://example.com/file",
        "http://user:pass@example.com/",
        "http://127.0.0.1/admin",
        "http://localhost/",
        "http://10.0.0.5/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://printer.local/",
        "http://intranet/",
        "http://example.com:22/",
    ]
    for candidate in invalid_cases:
        resp = await api_client.post("/api/v1/website/analyze", headers=headers, json={"url": candidate})
        assert resp.status_code in {400, 422, 502}, (candidate, resp.status_code, resp.text)
    # viewer cannot run analysis
    assert (await api_client.post("/api/v1/website/analyze", headers=headers, json={"url": ""})).status_code == 422


def test_analyze_profile_flags_weak_headers() -> None:
    weak = website_service.analyze_profile(
        url="http://insecure.example/",
        final_url="http://insecure.example/",
        status_code=200,
        headers={"server": "Apache/2.4.1", "x-powered-by": "PHP/7.0"},
        cookies=["session=abc; Path=/"],
        html='<script src="http://insecure.example/x.js"></script>',
        tls={"available": False, "error": "Site is not served over HTTPS", "version": None},
        scope="test",
    )
    ids = {f["id"] for f in weak["findings"]}
    assert {"no_https", "missing_csp", "missing_xfo", "cookie_httponly", "tech_disclosure"} <= ids
    assert "missing_hsts" not in ids  # HSTS is only meaningful over HTTPS
    assert "cookie_insecure" not in ids  # Secure flag is only meaningful over HTTPS
    assert weak["risk_level"] == "high"
    assert weak["risk_score"] >= 45
    assert weak["passive_only"] is True
    assert weak["is_simulated"] is False
    assert weak["recommendations"]

    strong = website_service.analyze_profile(
        url="https://secure.example/",
        final_url="https://secure.example/",
        status_code=200,
        headers={
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        },
        cookies=["session=abc; Secure; HttpOnly; SameSite=Lax"],
        html="<html><body>ok</body></html>",
        tls={
            "available": True,
            "version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "issuer": "Test CA",
            "subject": "secure.example",
            "days_until_expiry": 200,
            "error": None,
        },
        scope="test",
    )
    assert strong["findings"] == []
    assert strong["risk_level"] == "minimal"
    assert strong["risk_score"] == 0


def test_attack_timeline_has_nine_simulated_stages() -> None:
    analysis = website_service.analyze_profile(
        url="https://demo.example/",
        final_url="https://demo.example/",
        status_code=200,
        headers={"content-security-policy": "default-src 'self'"},
        cookies=[],
        html="<html></html>",
        tls={"available": True, "version": "TLSv1.3", "days_until_expiry": 100, "error": None},
        scope="test",
    )
    stages = website_service.build_attack_timeline(analysis)
    assert len(stages) == 9
    assert [s["name"] for s in stages] == [
        "Reconnaissance",
        "Target discovery",
        "Initial access scenario",
        "Vulnerability exploitation scenario",
        "Privilege escalation scenario",
        "Simulated internal movement",
        "Simulated data exposure",
        "Impact assessment",
        "Detection and incident response",
    ]
    for stage in stages:
        assert stage["is_simulated"] is True
        assert stage["attacker_view"] and stage["analyst_view"] and stage["soc_view"]
        assert stage["events"] and stage["defenses"] and stage["mitre"]
        assert stage["risk_level"] in {"low", "medium", "high", "critical"}


async def test_website_sandbox_analysis_simulation_and_history(api_client: AsyncClient) -> None:
    ctx = await create_org_ctx(api_client, email="sandbox@example.com", organization_name="Sandbox Org")
    headers = ctx["headers"]
    sandbox = await api_client.post("/api/v1/website/sandbox", headers=headers)
    assert sandbox.status_code == 200, sandbox.text
    analysis = sandbox.json()["analysis"]
    assert analysis["sandbox"] is True
    assert analysis["scope"].startswith("Isolated local sandbox")
    assert analysis["risk_level"] in {"low", "medium", "high"}
    assert any(f["id"] == "missing_csp" for f in analysis["findings"])
    assert analysis["tls"]["version"] == "TLSv1.2"

    sim = await api_client.post("/api/v1/website/simulate", headers=headers, json={"sandbox": True})
    assert sim.status_code == 200, sim.text
    body = sim.json()
    assert len(body["stages"]) == 9
    assert body["session"]["module"] == "website_attack"
    assert body["session"]["is_simulated"] is True
    session_id = body["session"]["id"]

    stored = await api_client.get(f"/api/v1/lab/sessions/{session_id}", headers=headers)
    assert stored.status_code == 200
    detail = stored.json()
    assert detail["result"]["analysis"]["sandbox"] is True
    assert len(detail["result"]["stages"]) == 9
    assert detail["result"]["note"].startswith("SIMULATED attack scenario")

    pdf = await api_client.get(f"/api/v1/lab/sessions/{session_id}/report.pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")

    history = await api_client.get("/api/v1/lab/sessions?module=website_attack", headers=headers)
    assert history.status_code == 200
    assert len(history.json()) == 1
    analyses = await api_client.get("/api/v1/website/analyses", headers=headers)
    assert analyses.status_code == 200


async def test_website_simulate_from_saved_analysis_and_isolation(api_client: AsyncClient) -> None:
    # Use monkeypatched live analysis to avoid any external network call in tests.
    ctx = await create_org_ctx(api_client, email="webtest@example.com", organization_name="WebTest Org")
    ctx_b = await create_org_ctx(api_client, email="webtest.b@example.com", organization_name="WebTest B")

    async def fake_analyze(self, principal, *, url, request=None):  # type: ignore[no-untyped-def]
        target = website_service.parse_target(url)
        sandbox = website_service.SANDBOX_PROFILE
        analysis = website_service.analyze_profile(
            url=target.normalized,
            final_url=target.normalized,
            status_code=200,
            headers=sandbox["headers"],
            cookies=sandbox["headers"]["set-cookie"],
            html="<html></html>",
            tls={"available": True, "version": "TLSv1.2", "days_until_expiry": 10, "error": None},
            scope="test passive",
        )
        from app.models.lab import WebsiteAnalysis

        record = WebsiteAnalysis(
            organization_id=principal.organization_id,
            created_by=principal.user_id,
            url=analysis["final_url"],
            hostname=analysis["hostname"],
            scheme=analysis["scheme"],
            risk_level=analysis["risk_level"],
            risk_score=analysis["risk_score"],
            result=analysis,
            is_simulated=False,
            source="passive_http",
        )
        self.session.add(record)
        await self.session.commit()
        return {"analysis_id": str(record.id), "analysis": analysis}

    original = website_service.WebsiteService.analyze
    website_service.WebsiteService.analyze = fake_analyze  # type: ignore[method-assign]
    try:
        analyzed = await api_client.post("/api/v1/website/analyze", headers=ctx["headers"], json={"url": "https://demo.example"})
        assert analyzed.status_code == 200, analyzed.text
        analysis_id = analyzed.json()["analysis_id"]
        assert analyzed.json()["analysis"]["is_simulated"] is False
        assert analyzed.json()["analysis"]["passive_only"] is True

        # another org cannot simulate from this analysis
        denied = await api_client.post(
            "/api/v1/website/simulate", headers=ctx_b["headers"], json={"analysis_id": analysis_id}
        )
        assert denied.status_code == 404

        sim = await api_client.post(
            "/api/v1/website/simulate", headers=ctx["headers"], json={"analysis_id": analysis_id}
        )
        assert sim.status_code == 200, sim.text
        assert sim.json()["session"]["module"] == "website_attack"
        assert sim.json()["analysis"]["hostname"] == "demo.example"
        assert len(sim.json()["stages"]) == 9
    finally:
        website_service.WebsiteService.analyze = original  # type: ignore[method-assign]


async def test_dashboard_advanced_sections(api_client: AsyncClient) -> None:
    ctx = await create_org_ctx(api_client, email="dash@example.com", organization_name="Dash Org")
    headers = ctx["headers"]
    # empty org: recommendations include add assets and start training
    overview = await api_client.get("/api/v1/dashboard/overview", headers=headers)
    assert overview.status_code == 200, overview.text
    body = overview.json()
    for key in ("recommendations", "mitre_coverage", "recent_events", "simulation_activity", "threat_intel"):
        assert key in body, key
    rec_ids = {r["id"] for r in body["recommendations"]}
    assert {"add_assets", "start_training"} <= rec_ids
    assert body["mitre_coverage"]["total_tactics"] == 14
    assert len(body["mitre_coverage"]["tactics"]) == 14
    assert body["simulation_activity"]["total"] == 0
    assert "total_cves" in body["threat_intel"]

    # run a sandbox website simulation -> appears in dashboard simulation activity
    sim = await api_client.post("/api/v1/website/simulate", headers=headers, json={"sandbox": True})
    assert sim.status_code == 200
    overview2 = (await api_client.get("/api/v1/dashboard/overview", headers=headers)).json()
    assert overview2["simulation_activity"]["total"] == 1
    assert overview2["simulation_activity"]["by_module"].get("website_attack") == 1
    assert len(overview2["simulation_activity"]["recent"]) == 1
    assert overview2["simulation_activity"]["recent"][0]["is_simulated"] is True


async def test_platform_tables_tenant_scoped(db_session) -> None:
    # ensure new session model enforces organization_id column presence
    session_cols = SimulationSession.__table__.columns
    assert "organization_id" in session_cols
    assert "is_simulated" in session_cols
    _ = uuid.uuid4()
