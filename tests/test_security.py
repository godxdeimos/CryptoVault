
import sys
import re
import time
import uuid
import secrets

from io import BytesIO

import pytest


TEST_PASSWORD = "CryptoVault@Test2026!"


# Isolated testing database

@pytest.fixture(scope="module")
def flask_app(tmp_path_factory):

    assert "app" not in sys.modules, (
        "Run test_security.py in a fresh Python process"
    )

    path = tmp_path_factory.mktemp(
        "cryptovault"
    ) / "test.db"

    with pytest.MonkeyPatch.context() as patch:

        patch.setenv(
            "CRYPTOVAULT_DATABASE_URI",
            f"sqlite:///{path.as_posix()}"
        )

        patch.setenv(
            "SECRET_KEY",
            secrets.token_hex(32)
        )

        from app import app

    app.config["TESTING"] = True

    yield app


# Read real CSRF token from rendered form

def get_csrf(client, path):

    response = client.get(path)

    assert response.status_code == 200

    match = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        response.get_data(as_text=True)
    )

    assert match is not None

    return match.group(1)


# Register temporary test account

def register(client, username="SecurityTester"):

    email = uuid.uuid4().hex + "@example.com"

    token = get_csrf(client, "/register")

    response = client.post(
        "/register",
        data={
            "username": username,
            "email": email,
            "password": TEST_PASSWORD,
            "confirm_password": TEST_PASSWORD,
            "csrf_token": token
        }
    )

    assert response.status_code == 302

    return email


# Login helper

def login(client, email, password=TEST_PASSWORD):

    token = get_csrf(client, "/login")

    return client.post(
        "/login",
        data={
            "email": email,
            "password": password,
            "csrf_token": token
        }
    )


# TEST 1 - Authentication required

def test_protected_routes(flask_app):

    client = flask_app.test_client()

    for path in [
        "/", "/encrypt", "/decrypt",
        "/history", "/export-history",
        "/tools", "/security"
    ]:

        response = client.get(path)

        assert response.status_code == 302

        assert "/login" in response.location


# TEST 2 - CSRF protection

def test_csrf_protection(flask_app):

    client = flask_app.test_client()

    response = client.post(
        "/login",
        data={
            "email": "test@example.com",
            "password": TEST_PASSWORD
        }
    )

    assert response.status_code == 400


# TEST 3 - SQL injection rejection

def test_sql_injection(flask_app):

    client = flask_app.test_client()

    response = login(
        client,
        "' OR '1'='1' --",
        "InvalidPassword"
    )

    assert response.status_code == 200

    assert client.get("/").status_code == 302


# TEST 4 - Stored XSS protection

def test_xss_protection(flask_app):

    client = flask_app.test_client()

    marker = "<script>alert(1)</script>"

    email = register(client, marker)

    assert login(
        client, email
    ).status_code == 302

    response = client.get("/")

    assert response.status_code == 200

    assert marker.encode() not in response.data

    assert b"&lt;script&gt;" in response.data


# TEST 5 - Valid authentication

def test_valid_login(flask_app):

    client = flask_app.test_client()

    email = register(client)

    assert login(
        client, email
    ).status_code == 302

    assert client.get("/").status_code == 200


# TEST 6 - Incorrect password rejection

def test_invalid_password(flask_app):

    client = flask_app.test_client()

    email = register(client)

    response = login(
        client,
        email,
        "WrongPassword123!"
    )

    assert response.status_code == 200

    assert client.get("/").status_code == 302


# TEST 7 - Login rate limiting

def test_rate_limiting(flask_app):

    client = flask_app.test_client()

    email = register(client)

    for _ in range(5):

        response = login(
            client,
            email,
            "WrongPassword123!"
        )

        assert response.status_code == 200

    response = login(client, email)

    assert response.status_code == 429


# TEST 8 - User data isolation

def test_user_isolation(flask_app):

    user_a = flask_app.test_client()

    user_b = flask_app.test_client()

    email_a = register(user_a)

    email_b = register(user_b)

    assert login(
        user_a, email_a
    ).status_code == 302

    assert login(
        user_b, email_b
    ).status_code == 302

    filename = "private_user_a_" + uuid.uuid4().hex + ".txt"

    token = get_csrf(
        user_a, "/encrypt"
    )

    response = user_a.post(
        "/encrypt",
        data={
            "file": (
                BytesIO(b"Confidential test data"),
                filename
            ),
            "password": TEST_PASSWORD,
            "confirm_password": TEST_PASSWORD,
            "csrf_token": token
        }
    )

    assert response.status_code == 200

    assert filename.encode() in user_a.get(
        "/history"
    ).data

    assert filename.encode() not in user_b.get(
        "/history"
    ).data

    assert filename.encode() not in user_b.get(
        "/export-history"
    ).data

    assert filename.encode() not in user_b.get(
        "/"
    ).data


# TEST 9 - Session expiration

def test_session_timeout(flask_app):

    client = flask_app.test_client()

    email = register(client)

    assert login(
        client, email
    ).status_code == 302

    with client.session_transaction() as session:

        session["last_activity"] = int(
            time.time()
        ) - 901

    response = client.get("/")

    assert response.status_code == 302

    assert "/login" in response.location


# TEST 10 - Logout security

def test_logout(flask_app):

    client = flask_app.test_client()

    email = register(client)

    assert login(
        client, email
    ).status_code == 302

    token = get_csrf(client, "/")

    response = client.post(
        "/logout",
        data={"csrf_token": token}
    )

    assert response.status_code == 302

    assert client.get("/").status_code == 302


# TEST 11 - HTTP security headers

def test_security_headers(flask_app):

    client = flask_app.test_client()

    response = client.get("/login")

    assert response.headers.get(
        "X-Frame-Options"
    ) == "DENY"

    assert response.headers.get(
        "X-Content-Type-Options"
    ) == "nosniff"

    assert "no-store" in response.headers.get(
        "Cache-Control", ""
    )


# TEST 12 - Oversized file rejection

def test_oversized_upload(flask_app):

    client = flask_app.test_client()

    email = register(client)

    assert login(
        client, email
    ).status_code == 302

    token = get_csrf(
        client, "/encrypt"
    )

    response = client.post(
        "/encrypt",
        data={
            "file": (
                BytesIO(b"A" * (18 * 1024 * 1024)),
                "oversized.txt"
            ),
            "password": TEST_PASSWORD,
            "confirm_password": TEST_PASSWORD,
            "csrf_token": token
        }
    )

    assert response.status_code == 413
