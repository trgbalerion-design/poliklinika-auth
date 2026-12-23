import os
import secrets

import click
from dotenv import load_dotenv
from flask import Flask, g, redirect, url_for
from sqlalchemy import inspect, text

from models import (
    AuditLog,
    MedicalRecord,
    PatientDoctorAssignment,
    Role,
    User,
    db,
)

load_dotenv()

INITIAL_ROLES = ("bemor", "shifokor", "hamshira", "registrator", "admin")


def _normalize_database_url(database_url):
    if database_url.startswith("postgres://"):
        return "postgresql+psycopg://" + database_url[len("postgres://") :]
    if database_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + database_url[len("postgresql://") :]
    return database_url


def create_app(test_config=None):
    app = Flask(__name__)
    secret_key = os.getenv("SECRET_KEY")
    database_url = _normalize_database_url(
        os.getenv("DATABASE_URL", "sqlite:///poliklinika.db")
    )
    app.config.from_mapping(
        SECRET_KEY=secret_key or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=database_url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        DEBUG=os.getenv("FLASK_DEBUG") == "1",
        GOOGLE_CLIENT_ID=os.getenv("GOOGLE_CLIENT_ID"),
        GOOGLE_CLIENT_SECRET=os.getenv("GOOGLE_CLIENT_SECRET"),
        GOOGLE_REDIRECT_URI=os.getenv("GOOGLE_REDIRECT_URI"),
        SMTP_HOST=os.getenv("SMTP_HOST", "smtp.gmail.com"),
        SMTP_PORT=int(os.getenv("SMTP_PORT", "587")),
        SMTP_USERNAME=os.getenv("SMTP_USERNAME"),
        SMTP_PASSWORD=os.getenv("SMTP_PASSWORD"),
        SMTP_FROM_EMAIL=os.getenv("SMTP_FROM_EMAIL") or os.getenv("SMTP_USERNAME"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE") == "1",
        EXPOSE_RESET_LINKS=os.getenv("EXPOSE_RESET_LINKS") == "1",
        DEMO_LOGIN_ENABLED=(
            os.getenv("DEMO_LOGIN_ENABLED") == "1"
            or os.getenv("FLASK_DEBUG") == "1"
        ),
    )
    if test_config:
        app.config.update(test_config)
    if not secret_key and not (test_config and test_config.get("SECRET_KEY")):
        app.logger.warning(
            "SECRET_KEY is not configured; using a temporary key. "
            "Set a stable secret in .env."
        )

    if database_url.startswith("sqlite:"):
        os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)

    from auth import register_auth
    from rbac import register_rbac

    register_auth(app)
    register_rbac(app)

    @app.get("/")
    def index():
        if g.get("current_user") is not None:
            return redirect(url_for("rbac.dashboard"))
        return redirect(url_for("auth.login"))

    @app.cli.command("grant-admin")
    @click.argument("email")
    def grant_admin(email):
        """Grant the initial admin role to an existing account."""
        normalized_email = email.strip().casefold()
        user = db.session.execute(
            db.select(User).where(User.email == normalized_email)
        ).scalar_one_or_none()
        if user is None:
            raise click.ClickException("No account found for that email.")
        admin_role = db.session.execute(
            db.select(Role).where(Role.name == "admin")
        ).scalar_one()
        if admin_role not in user.roles:
            user.roles.append(admin_role)
            db.session.add(
                AuditLog(
                    user_id=user.id,
                    action="ROLE_CHANGE",
                    target_resource="user:" + str(user.id),
                    status="success",
                    details="role=admin; source=cli_bootstrap",
                )
            )
            db.session.commit()
        click.echo("Admin role is assigned.")

    with app.app_context():
        db.create_all()
        session_columns = {
            column["name"] for column in inspect(db.engine).get_columns("sessions")
        }
        if "last_activity_at" not in session_columns:
            db.session.execute(
                text("ALTER TABLE sessions ADD COLUMN last_activity_at DATETIME")
            )
            db.session.execute(
                text(
                    "UPDATE sessions SET last_activity_at = created_at "
                    "WHERE last_activity_at IS NULL"
                )
            )
            db.session.commit()
        record_columns = {
            column["name"]
            for column in inspect(db.engine).get_columns("medical_records")
        }
        if "vitals" not in record_columns:
            db.session.execute(
                text("ALTER TABLE medical_records ADD COLUMN vitals JSON")
            )
            db.session.commit()
        user_columns = {
            column["name"] for column in inspect(db.engine).get_columns("users")
        }
        if "display_name" not in user_columns:
            db.session.execute(
                text("ALTER TABLE users ADD COLUMN display_name VARCHAR(120)")
            )
            db.session.commit()
        if "phone_number" not in user_columns:
            db.session.execute(
                text("ALTER TABLE users ADD COLUMN phone_number VARCHAR(16)")
            )
            db.session.commit()
        if "phone_verified_at" not in user_columns:
            db.session.execute(
                text("ALTER TABLE users ADD COLUMN phone_verified_at DATETIME")
            )
            db.session.commit()
        existing_record_assignments = db.session.execute(
            db.select(
                MedicalRecord.patient_id,
                MedicalRecord.doctor_id,
            ).distinct()
        ).all()
        for patient_id, doctor_id in existing_record_assignments:
            assignment_id = db.session.execute(
                db.select(PatientDoctorAssignment.id).where(
                    PatientDoctorAssignment.patient_id == patient_id,
                    PatientDoctorAssignment.doctor_id == doctor_id,
                )
            ).scalar_one_or_none()
            if assignment_id is None:
                db.session.add(
                    PatientDoctorAssignment(
                        patient_id=patient_id,
                        doctor_id=doctor_id,
                        assigned_by=None,
                        is_active=True,
                    )
                )
        existing_roles = {
            role.name for role in db.session.execute(db.select(Role)).scalars()
        }
        for role_name in INITIAL_ROLES:
            if role_name not in existing_roles:
                db.session.add(Role(name=role_name))
        db.session.commit()

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
