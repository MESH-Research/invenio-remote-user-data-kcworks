# Part of invenio-remote-user-data-kcworks
# Copyright (C) 2023-2026, MESH Research
#
# invenio-remote-user-data-kcworks is free software; you can redistribute
# and/or modify it under the terms of the MIT License; see LICENSE file for more
# details.

"""Silent “are they already logged in at Profiles?” checks.

Covers:

- Silent SSO session checks behave as intended.
"""

import time
from unittest.mock import MagicMock
from urllib.parse import urlencode

from flask import request, url_for


def _test_client_url(app, path: str) -> str:
    """Absolute URL the Flask test client uses for `path`.

    Silent SSO passes `request.url` as `final_redirect` (see
    `ext.py`), which follows the WSGI/test-client scheme (`http`),
    not `SITE_UI_URL`. Assert against that, not the canonical UI base.

    Returns:
        String URL of the test client.
    """
    with app.test_request_context(path):
        return request.url


def test_sso_login_success(base_app, client, requests_mock):
    """Test that the sso login check works for anonymous visitor.

    - call front page (ui) view function with client
        - ensure client does not have session cookie
        - ensure client is not logged in
    - check that sso session check is made (Profiles url is called)
    """
    sso_check_url = base_app.config.get("SSO_BROKER_SILENT_LOGIN_URL")
    expected_final_redirect = _test_client_url(base_app, "/search")
    expected_return_to = url_for(
        "invenio_remote_user_data_kcworks_sso.broker_callback",
        _external=True,
        _scheme="https",
    )
    query = urlencode({
        "return_to": expected_return_to,
        "final_redirect": expected_final_redirect,
    })
    request_url = f"{sso_check_url}?{query}"

    response = client.get("/search", headers={"Cookie": ""})
    assert response.status_code == 302
    assert response.headers["Location"] == request_url


def test_sso_pass_with_cookie(base_app_with_templates, client):
    """Test that the sso login check is skipped when the timeout cookie is not expired.

    - call front page (ui) view function with client
        - ensure client does not have session cookie
        - ensure client is not logged in
    - check that sso session check is made (Profiles url is called)
    """
    base_app = base_app_with_templates
    expected_request_url = _test_client_url(base_app, "/search")
    cookie_name = base_app.config["SSO_BROKER_RETRY_COOKIE_NAME"]
    cookie_val = str(int(time.time()))
    client.set_cookie(cookie_name, cookie_val)

    response = client.get("/search")

    assert response.request.url == expected_request_url

    # cookie is not re-set
    set_cookie = response.headers.getlist("Set-Cookie")
    assert not any(
        s for s in set_cookie if s.startswith(cookie_name) and cookie_val in s
    )

    # cookie remains on client
    assert (
        client.get_cookie(cookie_name, domain="localhost", path="/").value == cookie_val
    )

    assert response.status_code == 200


def test_sso_check_pass_logged_in(base_app_with_templates, client, monkeypatch):
    """Test that the sso login check is skipped when a user is logged in.

    - call search page (ui) view function with client
        - ensure client *does* a valid session cookie
        - ensure client *does not* have the _sso_checked cookie set
    - check that sso session check is *not* made (Profiles url is *not* called)
    - check that we ended up at the final redirect
    """
    base_app = base_app_with_templates

    user = MagicMock()
    user.id = "1"
    user.is_authenticated = True
    user.is_anonymous = False
    user.get_id.return_value = "1"

    expected_request_url = _test_client_url(base_app, "/search")

    ds = client.application.extensions["security"].datastore
    monkeypatch.setattr(
        ds, "find_user", lambda **kw: user if kw.get("id") == "1" else None
    )

    with client.session_transaction() as session:
        session["_user_id"] = "1"
        session["_fresh"] = True

    response = client.get("/search")
    assert response.request.url == expected_request_url
    assert not client.get_cookie(base_app.config["SSO_BROKER_RETRY_COOKIE_NAME"])
    assert response.status_code == 200


def test_sso_check_pass_api(base_app_with_templates, client):
    """Test that the sso login check is skipped on api requests."""
    base_app = base_app_with_templates

    target_endpoint = base_app.config["SITE_API_URL"] + "/records"
    response = client.get(target_endpoint, headers={"Cookie": ""})

    assert response.status_code == 200
    assert not response.headers.get("Location")
    assert response.request.url == target_endpoint
    assert not client.get_cookie(base_app.config["SSO_BROKER_RETRY_COOKIE_NAME"])


def test_sso_skipped_for_configured_paths(base_app_with_templates, client):
    """Configured skip paths bypass silent SSO for any User-Agent.

    Exercises `sso_silent_login_check` via real requests. Covers the
    crawler/infrastructure prefixes in `SSO_SILENT_LOGIN_SKIP_PATHS` plus
    API/static paths already in that list.
    """
    skip_paths = (
        "/sitemap.xml",
        "/sitemap_0.xml",
        "/help/search",
        "/robots.txt",
        "/oai2d",
        "/api/records",
        "/static/anything.css",
    )
    for path in skip_paths:
        response = client.get(
            path,
            headers={"Cookie": "", "User-Agent": "Mozilla/5.0"},
        )
        location = response.headers.get("Location") or ""
        assert "silent-login" not in location, path


def test_sso_still_runs_for_browser_on_records(base_app, client):
    """Anonymous browser UA on /records/ still triggers silent SSO."""
    sso_check_url = base_app.config.get("SSO_BROKER_SILENT_LOGIN_URL")
    response = client.get(
        "/records/does-not-need-to-exist",
        headers={
            "Cookie": "",
            "User-Agent": "Mozilla/5.0 (Macintosh) Chrome/120.0.0.0",
        },
    )
    assert response.status_code == 302
    assert response.headers["Location"].startswith(sso_check_url)


def test_sso_skipped_for_record_file_preview(base_app, client):
    """Record file preview paths skip silent SSO (iframe embedding)."""
    response = client.get(
        "/records/abcde-12345/preview/example.pdf",
        headers={
            "Cookie": "",
            "User-Agent": "Mozilla/5.0 (Macintosh) Chrome/120.0.0.0",
        },
    )
    location = response.headers.get("Location") or ""
    assert "silent-login" not in location


def test_sso_still_runs_when_user_agent_missing(base_app, client):
    """Missing User-Agent on /records/ does not skip silent SSO."""
    sso_check_url = base_app.config.get("SSO_BROKER_SILENT_LOGIN_URL")
    response = client.get(
        "/records/does-not-need-to-exist",
        headers={"Cookie": ""},
    )
    assert response.status_code == 302
    assert response.headers["Location"].startswith(sso_check_url)


def test_sso_skipped_for_googlebot_on_records(base_app, client):
    """Configured Googlebot UA skips silent SSO on /records/."""
    response = client.get(
        "/records/does-not-need-to-exist",
        headers={
            "Cookie": "",
            "User-Agent": (
                "Mozilla/5.0 (compatible; Googlebot/2.1; "
                "+http://www.google.com/bot.html)"
            ),
        },
    )
    location = response.headers.get("Location") or ""
    assert "silent-login" not in location


def test_sso_skipped_for_googlebot_ia_on_records(base_app, client):
    """Configured Googlebot-IA UA skips silent SSO on /records/."""
    response = client.get(
        "/records/does-not-need-to-exist",
        headers={"Cookie": "", "User-Agent": "Googlebot-IA/2.1"},
    )
    location = response.headers.get("Location") or ""
    assert "silent-login" not in location


def test_sso_skipped_for_googlebot_ia_case_insensitive(base_app, client):
    """UA allowlist matching is case-insensitive."""
    response = client.get(
        "/records/does-not-need-to-exist",
        headers={"Cookie": "", "User-Agent": "googlebot-ia/2.1"},
    )
    location = response.headers.get("Location") or ""
    assert "silent-login" not in location


def test_sso_custom_allowlist_only_matches_configured_ua(
    base_app, client, monkeypatch
):
    """Only UAs in SSO_SILENT_LOGIN_SKIP_USER_AGENTS skip silent SSO."""
    monkeypatch.setitem(
        base_app.config,
        "SSO_SILENT_LOGIN_SKIP_USER_AGENTS",
        ("TestScholarBot",),
    )
    sso_check_url = base_app.config.get("SSO_BROKER_SILENT_LOGIN_URL")

    google = client.get(
        "/records/x",
        headers={"Cookie": "", "User-Agent": "Googlebot/2.1"},
    )
    assert google.status_code == 302
    assert google.headers["Location"].startswith(sso_check_url)

    custom = client.get(
        "/records/x",
        headers={"Cookie": "", "User-Agent": "TestScholarBot/1.0"},
    )
    location = custom.headers.get("Location") or ""
    assert "silent-login" not in location


def test_sso_empty_allowlist_never_skips_by_ua(base_app, client, monkeypatch):
    """Empty allowlist disables UA-based silent SSO skips on /records/."""
    monkeypatch.setitem(base_app.config, "SSO_SILENT_LOGIN_SKIP_USER_AGENTS", ())
    sso_check_url = base_app.config.get("SSO_BROKER_SILENT_LOGIN_URL")
    response = client.get(
        "/records/x",
        headers={"Cookie": "", "User-Agent": "Googlebot/2.1"},
    )
    assert response.status_code == 302
    assert response.headers["Location"].startswith(sso_check_url)
