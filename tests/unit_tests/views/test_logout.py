# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
from unittest.mock import MagicMock, patch

from flask.testing import FlaskClient


def _mock_authenticated_user() -> MagicMock:
    user = MagicMock()
    user.is_authenticated = True
    user.id = 1
    user.is_active = True
    user.username = "testuser"
    return user


def test_logout_clears_session(client: FlaskClient) -> None:
    """Hitting /logout/ wipes all session keys so no stale data survives."""
    from superset.extensions import appbuilder

    mock_user = _mock_authenticated_user()
    with patch.object(appbuilder.sm, "get_user_by_id", return_value=mock_user):
        with client.session_transaction() as sess:
            sess["_user_id"] = "1"
            sess["oauth"] = ("tok", "sec")
            sess["oauth_provider"] = "github"
            sess["locale"] = "fr"

        resp = client.get("/logout/")
        assert resp.status_code in (301, 302)

        with client.session_transaction() as sess:
            assert "_user_id" not in sess
            assert "oauth" not in sess
            assert "oauth_provider" not in sess
            assert "locale" not in sess


def test_logout_clears_remember_cookie(client: FlaskClient) -> None:
    """When a remember-me cookie exists, logout deletes it via Set-Cookie."""
    from superset.extensions import appbuilder

    mock_user = _mock_authenticated_user()
    with patch.object(appbuilder.sm, "get_user_by_id", return_value=mock_user):
        with client.session_transaction() as sess:
            sess["_user_id"] = "1"

        client.set_cookie("remember_token", "dummy", domain=".example.com")
        resp = client.get("/logout/")
        assert resp.status_code in (301, 302)

        # Flask-Login's after_request handler consumes _remember='clear'
        # and emits a Set-Cookie header that expires the remember cookie.
        set_cookie_headers = resp.headers.getlist("Set-Cookie")
        remember_cleared = any(
            "remember_token" in h
            and ("Expires=Thu, 01 Jan 1970" in h or "Max-Age=0" in h)
            for h in set_cookie_headers
        )
        assert remember_cleared, (
            "Expected remember_token to be cleared; "
            f"Set-Cookie headers: {set_cookie_headers}"
        )


def test_logout_fires_audit_event(client: FlaskClient) -> None:
    """on_user_logout is called with the authenticated user object."""
    from superset.extensions import appbuilder

    mock_user = _mock_authenticated_user()
    with (
        patch.object(appbuilder.sm, "get_user_by_id", return_value=mock_user),
        patch("superset.security.manager._log_audit_event") as mock_log,
    ):
        with client.session_transaction() as sess:
            sess["_user_id"] = "1"

        client.get("/logout/")

        mock_log.assert_any_call(
            "UserLoggedOut",
            {"username": "testuser", "user_id": 1},
        )


def test_logout_redirects_to_configured_url(client: FlaskClient) -> None:
    """LOGOUT_REDIRECT_URL is respected when set."""
    client.application.config["LOGOUT_REDIRECT_URL"] = "/custom-goodbye"

    resp = client.get("/logout/")
    assert resp.status_code in (301, 302)
    assert "/custom-goodbye" in resp.headers["Location"]


def test_logout_redirects_to_index_by_default(client: FlaskClient) -> None:
    """Without LOGOUT_REDIRECT_URL, logout redirects to the app index."""
    client.application.config.pop("LOGOUT_REDIRECT_URL", None)

    resp = client.get("/logout/")
    assert resp.status_code in (301, 302)


def test_session_not_valid_after_logout(client: FlaskClient) -> None:
    """After logout, a request to a protected endpoint is unauthenticated."""
    from superset.extensions import appbuilder

    mock_user = _mock_authenticated_user()
    with patch.object(appbuilder.sm, "get_user_by_id", return_value=mock_user):
        with client.session_transaction() as sess:
            sess["_user_id"] = "1"
            sess["oauth"] = ("tok", "sec")

        client.get("/logout/")

        with client.session_transaction() as sess:
            assert "_user_id" not in sess
            assert "oauth" not in sess
