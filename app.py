import os
import secrets

from dotenv import load_dotenv
from flask import Flask, render_template
from sqlalchemy import inspect, text

from models import Role, db

load_dotenv()

INITIAL_ROLES = ("bemor", "shifokor", "hamshira", "registrator", "admin")


def create_app(test_config=None):
    app = Flask(__name__)
    secret_key = os.getenv("SECRET_KEY")
    app.config.from_mapping(
        SECRET_KEY=secret_key or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///poliklinika.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        DEBUG=os.getenv("FLASK_DEBUG") == "1",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE") == "1",
        EXPOSE_RESET_LINKS=os.getenv("EXPOSE_RESET_LINKS") == "1",
    )
    if test_config:
        app.config.update(test_config)
    if not secret_key and not (test_config and test_config.get("SECRET_KEY")):
        app.logger.warning(
            "SECRET_KEY is not configured; using a temporary key. "
            "Set a stable secret in .env."
        )

    os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)

    from auth import register_auth

    register_auth(app)

    @app.get("/")
    def index():
        return render_template("base.html", title="Poliklinika")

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
