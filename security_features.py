
import time
import hmac
import hashlib

from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint, render_template, request,
    session, flash, redirect, url_for,
    current_app
)

from flask_login import (
    login_required, current_user, logout_user
)

from sqlalchemy.exc import SQLAlchemyError

from database.models import db, SecurityEvent


security = Blueprint("security", __name__)


# Security configuration

SESSION_TIMEOUT = 15 * 60

LOGIN_WINDOW = 15 * 60

MAX_ACCOUNT_FAILURES = 5

MAX_CLIENT_FAILURES = 25


EVENT_LABELS = {
    "register_success": "Account Created",
    "login_success": "Login Successful",
    "login_failed": "Login Failed",
    "login_blocked": "Login Rate Limited",
    "logout": "User Logged Out",
    "session_timeout": "Session Expired",
    "encrypt_success": "Encryption Successful",
    "encrypt_failed": "Encryption Failed",
    "decrypt_success": "Decryption Successful",
    "decrypt_failed": "Decryption Failed"
}


# Create privacy-preserving identifiers

def private_identifier(namespace, value):

    key = current_app.secret_key

    if isinstance(key, str):
        key = key.encode("utf-8")

    message = (
        namespace + ":" + value
    ).encode("utf-8")

    return hmac.new(
        key,
        message,
        hashlib.sha256
    ).hexdigest()


def get_login_identifiers(email):

    client = request.remote_addr or "unknown"

    return (
        private_identifier("client", client),
        private_identifier("account", email)
    )


# Stage a security event in current transaction

def stage_event(
    event_type,
    user_id=None,
    client_key=None,
    account_key=None
):

    event = SecurityEvent(
        user_id=user_id,
        event_type=event_type,
        client_key=client_key,
        account_key=account_key
    )

    db.session.add(event)


# Save security event immediately

def record_event(
    event_type,
    user_id=None,
    client_key=None,
    account_key=None
):

    try:

        stage_event(
            event_type,
            user_id,
            client_key,
            account_key
        )

        db.session.commit()

    except SQLAlchemyError:

        db.session.rollback()
        raise


# Best-effort logging for logout and expiration

def best_effort_event(event_type, user_id):

    try:

        record_event(event_type, user_id)

    except SQLAlchemyError:

        current_app.logger.error(
            "Security audit write failed"
        )


# Login brute-force protection

def is_login_limited(client_key, account_key):

    cutoff = (
        datetime.now(timezone.utc)
        .replace(tzinfo=None)
        - timedelta(seconds=LOGIN_WINDOW)
    )

    failures = SecurityEvent.query.filter(
        SecurityEvent.event_type == "login_failed",
        SecurityEvent.created_at >= cutoff
    )

    account_failures = failures.filter_by(
        account_key=account_key
    ).count()

    client_failures = failures.filter_by(
        client_key=client_key
    ).count()

    return (
        account_failures >= MAX_ACCOUNT_FAILURES
        or client_failures >= MAX_CLIENT_FAILURES
    )


# Session inactivity protection

def enforce_session_timeout():

    if request.endpoint in (None, "static"):
        return None

    if not current_user.is_authenticated:
        return None

    now = int(time.time())

    last_activity = session.get("last_activity")

    if (
        not isinstance(last_activity, (int, float))
        or now - last_activity >= SESSION_TIMEOUT
        or last_activity > now
    ):

        user_id = current_user.id

        session.clear()
        logout_user()

        best_effort_event(
            "session_timeout",
            user_id
        )

        flash(
            "Your session expired. Please login again.",
            "error"
        )

        return redirect(url_for("auth.login"))

    session["last_activity"] = now

    return None


# Initialize security features

def init_security(app):

    app.register_blueprint(security)

    app.before_request(enforce_session_timeout)


# Cybersecurity tools page

@security.route("/tools")
@login_required
def tools():

    return render_template("tools.html")


# Security monitoring dashboard

@security.route("/security")
@login_required
def dashboard():

    query = SecurityEvent.query.filter_by(
        user_id=current_user.id
    )

    stats = {

        "successful": query.filter_by(
            event_type="login_success"
        ).count(),

        "failed": query.filter_by(
            event_type="login_failed"
        ).count(),

        "blocked": query.filter_by(
            event_type="login_blocked"
        ).count(),

        "expired": query.filter_by(
            event_type="session_timeout"
        ).count()

    }

    events = query.order_by(
        SecurityEvent.created_at.desc(),
        SecurityEvent.id.desc()
    ).limit(100).all()

    return render_template(
        "security.html",
        stats=stats,
        events=events,
        labels=EVENT_LABELS
    )
