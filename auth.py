
import re
import time
import secrets

from flask import (
    Blueprint, render_template,
    request, redirect, url_for,
    flash, session
)

from flask_login import (
    LoginManager, login_user,
    logout_user, login_required,
    current_user
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from sqlalchemy.exc import IntegrityError

from database.models import db, User

from security_features import (
    get_login_identifiers,
    is_login_limited,
    stage_event,
    record_event,
    best_effort_event
)


auth = Blueprint("auth", __name__)

login_manager = LoginManager()

login_manager.login_view = "auth.login"

login_manager.login_message = (
    "Please login to access CryptoVault."
)

login_manager.login_message_category = "error"


# Reduce login timing differences for unknown users

DUMMY_HASH = generate_password_hash(
    secrets.token_hex(32),
    method="scrypt"
)


@login_manager.user_loader
def load_user(user_id):

    try:
        return db.session.get(User, int(user_id))

    except (ValueError, TypeError):
        return None


# User registration

@auth.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm = request.form.get(
            "confirm_password", ""
        )

        if not 3 <= len(username) <= 100:

            flash("Enter a valid username.", "error")

            return render_template("register.html")

        if (
            len(email) > 150
            or not re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+",
                email
            )
        ):

            flash("Enter a valid email.", "error")

            return render_template("register.html")

        if not 12 <= len(password) <= 128:

            flash(
                "Password must contain 12 to 128 characters.",
                "error"
            )

            return render_template("register.html")

        if password != confirm:

            flash("Passwords do not match.", "error")

            return render_template("register.html")

        if User.query.filter_by(email=email).first():

            flash(
                "Unable to register with this email.",
                "error"
            )

            return render_template("register.html")

        user = User(

            username=username,

            email=email,

            password_hash=generate_password_hash(
                password,
                method="scrypt"
            )

        )

        try:

            db.session.add(user)

            db.session.flush()

            stage_event(
                "register_success",
                user_id=user.id
            )

            db.session.commit()

        except IntegrityError:

            db.session.rollback()

            flash(
                "Unable to register with this email.",
                "error"
            )

            return render_template("register.html")

        flash(
            "Account created successfully. Please login.",
            "success"
        )

        return redirect(url_for("auth.login"))

    return render_template("register.html")


# Secure login

@auth.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        client_key, account_key = get_login_identifiers(
            email[:150]
        )

        user = None

        if email and len(email) <= 150:

            user = User.query.filter_by(
                email=email
            ).first()

        user_id = user.id if user else None

        # Check repeated failed login attempts

        if is_login_limited(client_key, account_key):

            record_event(
                "login_blocked",
                user_id,
                client_key,
                account_key
            )

            flash(
                "Too many failed login attempts. "
                "Please try again later.",
                "error"
            )

            return (
                render_template("login.html"),
                429,
                {"Retry-After": "900"}
            )

        # Validate password

        password_valid = False

        if 1 <= len(password) <= 128:

            stored_hash = (
                user.password_hash
                if user
                else DUMMY_HASH
            )

            password_valid = check_password_hash(
                stored_hash,
                password
            )

        if user and password_valid:

            record_event(
                "login_success",
                user.id
            )

            session.clear()

            login_user(
                user,
                remember=False
            )

            session["last_activity"] = int(time.time())

            flash(
                "Welcome to CryptoVault!",
                "success"
            )

            return redirect(url_for("home"))

        # Record failed login

        record_event(
            "login_failed",
            user_id,
            client_key,
            account_key
        )

        flash(
            "Invalid email or password.",
            "error"
        )

        return render_template("login.html")

    return render_template("login.html")


# Secure logout

@auth.route("/logout", methods=["POST"])
@login_required
def logout():

    user_id = current_user.id

    session.clear()

    logout_user()

    best_effort_event(
        "logout",
        user_id
    )

    flash(
        "Logged out successfully.",
        "success"
    )

    return redirect(url_for("auth.login"))
