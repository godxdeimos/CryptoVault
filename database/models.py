
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin

db = SQLAlchemy()


# User Model

class User(UserMixin, db.Model):

    __tablename__ = "users"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    username = db.Column(
        db.String(100),
        nullable=False
    )

    email = db.Column(
        db.String(150),
        unique=True,
        nullable=False
    )

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(
            timezone.utc
        ).replace(tzinfo=None)
    )


# File Operation Model

class FileOperation(db.Model):

    __tablename__ = "file_operations"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    original_filename = db.Column(
        db.String(255),
        nullable=True
    )

    encrypted_filename = db.Column(
        db.String(255),
        nullable=True
    )

    operation_type = db.Column(
        db.String(20),
        nullable=False,
        index=True
    )

    algorithm = db.Column(
        db.String(50),
        default="AES-256-GCM",
        nullable=False
    )

    file_size = db.Column(
        db.BigInteger,
        nullable=False,
        default=0
    )

    operation_status = db.Column(
        db.String(20),
        nullable=False,
        index=True
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(
            timezone.utc
        ).replace(tzinfo=None),
        nullable=False,
        index=True
    )

# Phase 6 - Security Audit Model

class SecurityEvent(db.Model):

    __tablename__ = "security_events"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=True,
        index=True
    )

    event_type = db.Column(
        db.String(50),
        nullable=False,
        index=True
    )

    client_key = db.Column(
        db.String(64),
        nullable=True,
        index=True
    )

    account_key = db.Column(
        db.String(64),
        nullable=True,
        index=True
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(
            timezone.utc
        ).replace(tzinfo=None),
        nullable=False,
        index=True
    )
