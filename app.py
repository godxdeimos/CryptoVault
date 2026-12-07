import os
import csv

from io import BytesIO, StringIO
from datetime import datetime, timedelta, timezone

from flask import (
    Flask, render_template, request,
    send_file, flash, abort
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename
from sqlalchemy import or_, inspect, text
from dotenv import load_dotenv
from flask_login import login_required, current_user
from security_features import init_security, stage_event
from database.models import db, FileOperation, User
from auth import auth, login_manager
from encryption.encrypt import encrypt_data
from encryption.decrypt import decrypt_data

# Application configuration

app = Flask(__name__)

load_dotenv()

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "CRYPTOVAULT_DATABASE_URI",
    "sqlite:///database.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["MAX_CONTENT_LENGTH"] = 17 * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True

app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["REMEMBER_COOKIE_HTTPONLY"] = True

app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"

MAX_FILE_SIZE = 16 * 1024 * 1024
ENCRYPTION_OVERHEAD = 49

IST = timezone(timedelta(hours=5, minutes=30))

os.makedirs(app.instance_path, exist_ok=True)

db.init_app(app)

csrf = CSRFProtect(app)

login_manager.init_app(app)

app.register_blueprint(auth)
init_security(app)

with app.app_context():

    db.create_all()

    with db.engine.begin() as connection:

        columns = [
            column["name"]
            for column in inspect(connection).get_columns(
                "file_operations"
            )
        ]

        if "user_id" not in columns:

            connection.execute(text(
                "ALTER TABLE file_operations "
                "ADD COLUMN user_id INTEGER "
                "REFERENCES users(id)"
            ))

            print("[+] user_id column added successfully")

        else:
            print("[+] user_id column already exists")

        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS "
            "ix_file_operations_user_id "
            "ON file_operations(user_id)"
        ))

    print("[+] Database initialized successfully")



# Security headers


@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Cache-Control"] = "no-store"

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    response.headers["Cross-Origin-Opener-Policy"] = (
        "same-origin"
    )

    response.headers["Cross-Origin-Resource-Policy"] = (
        "same-origin"
    )

    return response



# Format timestamps for Indian Standard Time

@app.template_filter("localtime")
def localtime(value):

    return value.replace(
        tzinfo=timezone.utc
    ).astimezone(IST).strftime(
        "%d %b %Y, %I:%M %p"
    )


# Format file sizes

@app.template_filter("filesize")
def format_filesize(size):

    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.2f} MB"

    if size >= 1024:
        return f"{size / 1024:.2f} KB"

    return f"{size} B"


# Record database activity


def log_operation(
    original_name,
    encrypted_name,
    operation,
    size,
    status
):

    record = FileOperation(
        user_id=current_user.id,
        original_filename=original_name,
        encrypted_filename=encrypted_name,
        operation_type=operation,
        file_size=size,
        operation_status=status
    )

    try:

        db.session.add(record)

        event_type = (
            operation.lower()
            + "_"
            + status.lower()
        )

        stage_event(
            event_type,
            user_id=current_user.id
        )

        db.session.commit()

    except Exception:

        db.session.rollback()

        app.logger.error(
            "Activity database write failed"
        )

        abort(503)


    record = FileOperation(
        original_filename=original_name,
        encrypted_filename=encrypted_name,
        operation_type=operation,
        file_size=size,
        user_id=current_user.id,
        operation_status=status
    )

    try:
        db.session.add(record)
        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.error("Activity database write failed")
        abort(503)


# Count database operations

def user_operations():
    return FileOperation.query.filter_by(
        user_id=current_user.id
    )


def count_operations(operation=None, status=None):
    query = user_operations()

    if operation is not None:
        query = query.filter_by(operation_type=operation)

    if status is not None:
        query = query.filter_by(operation_status=status)

    return query.count()


# Generate seven-day chart data

def weekly_activity():

    today = datetime.now(IST).date()

    days = [
        today - timedelta(days=i)
        for i in range(6, -1, -1)
    ]

    start = datetime.combine(
        days[0],
        datetime.min.time(),
        tzinfo=IST
    ).astimezone(timezone.utc).replace(
        tzinfo=None
    )

    records = user_operations().filter(
        FileOperation.created_at >= start,
        FileOperation.operation_status == "Success"
    ).all()

    daily = {
        day: {"Encrypt": 0, "Decrypt": 0}
        for day in days
    }

    for record in records:

        day = record.created_at.replace(
            tzinfo=timezone.utc
        ).astimezone(IST).date()

        if day in daily:
            if record.operation_type in daily[day]:
                daily[day][record.operation_type] += 1

    peak = max(
        [1] + [
            max(values.values())
            for values in daily.values()
        ]
    )

    return [
        {
            "label": day.strftime("%a"),
            "date": day.strftime("%d %b"),
            "encrypted": daily[day]["Encrypt"],
            "decrypted": daily[day]["Decrypt"],
            "encrypt_height":
                daily[day]["Encrypt"] / peak * 100,
            "decrypt_height":
                daily[day]["Decrypt"] / peak * 100
        }
        for day in days
    ]


# Dashboard route

@app.route("/")
@login_required
def home():

    encrypted = count_operations(
        "Encrypt", "Success"
    )

    decrypted = count_operations(
        "Decrypt", "Success"
    )

    failed = count_operations(
        status="Failed"
    )

    recent = user_operations().order_by(
        FileOperation.created_at.desc(),
        FileOperation.id.desc()
    ).limit(5).all()

    return render_template(
        "index.html",
        encrypted=encrypted,
        decrypted=decrypted,
        successful=encrypted + decrypted,
        failed=failed,
        recent=recent,
        weekly=weekly_activity()
    )


# Encryption route

@app.route("/encrypt", methods=["GET", "POST"])
@login_required
def encrypt():

    if request.method == "POST":

        uploaded = request.files.get("file")
        password = request.form.get("password", "")
        confirm = request.form.get(
            "confirm_password", ""
        )

        filename = (
            secure_filename(uploaded.filename or "")
            if uploaded is not None
            else ""
        )

        filename = filename[:240] or "file"
        output_name = filename + ".enc"

        def fail(message, size=0):

            log_operation(
                filename, None,
                "Encrypt", size, "Failed"
            )

            flash(message, "error")
            return render_template("encrypt.html")

        if uploaded is None or not uploaded.filename:
            return fail("Please select a file.")

        if not 12 <= len(password) <= 1024:
            return fail(
                "Use a password of 12 to 1024 characters."
            )

        if password != confirm:
            return fail("Passwords do not match.")

        data = uploaded.read(MAX_FILE_SIZE + 1)

        if len(data) > MAX_FILE_SIZE:
            return fail(
                "Maximum file size is 16 MB.",
                len(data)
            )

        try:
            encrypted_data = encrypt_data(
                data, password
            )

        except ValueError:
            return fail("Encryption failed.", len(data))

        log_operation(
            filename,
            output_name,
            "Encrypt",
            len(data),
            "Success"
        )

        return send_file(
            BytesIO(encrypted_data),
            as_attachment=True,
            download_name=output_name,
            mimetype="application/octet-stream"
        )

    return render_template("encrypt.html")


# Decryption route

@app.route("/decrypt", methods=["GET", "POST"])
@login_required
def decrypt():

    if request.method == "POST":

        uploaded = request.files.get("file")
        password = request.form.get("password", "")

        filename = (
            secure_filename(uploaded.filename or "")
            if uploaded is not None
            else ""
        )

        def fail(message, size=0):

            log_operation(
                None,
                filename[:255] or None,
                "Decrypt",
                size,
                "Failed"
            )

            flash(message, "error")
            return render_template("decrypt.html")

        if uploaded is None or not uploaded.filename:
            return fail(
                "Please select an encrypted file."
            )

        if not password or len(password) > 1024:
            return fail("Please enter a valid password.")

        if not filename.lower().endswith(".enc"):
            return fail(
                "Please select a CryptoVault .enc file."
            )

        if len(filename) > 255:
            return fail("Filename is too long.")

        limit = MAX_FILE_SIZE + ENCRYPTION_OVERHEAD

        encrypted_data = uploaded.read(limit + 1)

        if len(encrypted_data) > limit:
            return fail(
                "Encrypted file is too large.",
                len(encrypted_data)
            )

        try:
            decrypted_data = decrypt_data(
                encrypted_data,
                password
            )

        except ValueError:
            return fail(
                "Incorrect password or corrupted file.",
                len(encrypted_data)
            )

        original_name = secure_filename(
            filename[:-4]
        ) or "restored_file"

        log_operation(
            original_name,
            filename,
            "Decrypt",
            len(encrypted_data),
            "Success"
        )

        return send_file(
            BytesIO(decrypted_data),
            as_attachment=True,
            download_name=original_name,
            mimetype="application/octet-stream"
        )

    return render_template("decrypt.html")


# Search and filter activity

def filtered_operations():

    search = request.args.get("search", "").strip()[:255]
    operation = request.args.get("operation", "")
    status = request.args.get("status", "")

    query = user_operations()

    if search:
        query = query.filter(
            or_(
                FileOperation.original_filename.contains(
                    search, autoescape=True
                ),
                FileOperation.encrypted_filename.contains(
                    search, autoescape=True
                )
            )
        )

    if operation in ["Encrypt", "Decrypt"]:
        query = query.filter_by(
            operation_type=operation
        )

    if status in ["Success", "Failed"]:
        query = query.filter_by(
            operation_status=status
        )

    return query.order_by(
        FileOperation.created_at.desc(),
        FileOperation.id.desc()
    )


# Activity history

@app.route("/history")
@login_required
def history():

    query = filtered_operations()

    total = query.count()

    records = query.limit(100).all()

    return render_template(
        "history.html",
        records=records,
        total=total
    )


# Prevent spreadsheet formula injection

def safe_csv(value):

    value = str(value or "")

    if (
        value.startswith(("\t", "\r", "\n"))
        or value.lstrip().startswith(
            ("=", "+", "-", "@", "＝", "＋", "－", "＠")
        )
    ):
        return "'" + value

    return value


# Export filtered activity as CSV

@app.route("/export-history")
@login_required
def export_history():

    records = filtered_operations().limit(10000).all()

    output = StringIO(newline="")
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)

    writer.writerow([
        "ID",
        "Original Filename",
        "Encrypted Filename",
        "Operation",
        "Algorithm",
        "File Size (Bytes)",
        "Status",
        "Date and Time (IST)"
    ])

    for record in records:

        writer.writerow([
            record.id,
            safe_csv(record.original_filename),
            safe_csv(record.encrypted_filename),
            record.operation_type,
            record.algorithm,
            record.file_size,
            record.operation_status,
            localtime(record.created_at)
        ])

    return send_file(
        BytesIO(output.getvalue().encode("utf-8-sig")),
        as_attachment=True,
        download_name="CryptoVault_Activity_Report.csv",
        mimetype="text/csv"
    )


# Oversized upload handler

@app.errorhandler(413)
def file_too_large(error):

    return (
        "File is too large. Maximum original "
        "file size is 16 MB.",
        413
    )


# Database error handler

@app.errorhandler(503)
def database_error(error):

    return (
        "Operation could not be recorded. "
        "Please check the activity database.",
        503
    )


# Start local server

if __name__ == "__main__":

    from waitress import serve

    print("CryptoVault Security Server Started")
    print("http://127.0.0.1:5000")

    serve(
        app,
        host="127.0.0.1",
        port=5000,
        ident="CryptoVault",
        threads=4,
        max_request_body_size=17 * 1024 * 1024
    )