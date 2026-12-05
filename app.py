import os

from dotenv import load_dotenv
from flask import Flask, render_template

from models import Role, db

load_dotenv()

INITIAL_ROLES = ("bemor", "shifokor", "hamshira", "registrator", "admin")


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///poliklinika.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)

    @app.get("/")
    def index():
        return render_template("base.html", title="Poliklinika")

    with app.app_context():
        db.create_all()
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
