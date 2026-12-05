import unittest

from app import create_app
from auth import password_hasher
from models import MedicalRecord, PatientDoctorAssignment, User, db
from seed import DEMO_PASSWORD, seed_demo_data


class DemoSeedTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "seed-test-key",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )

    def test_seed_is_idempotent_and_creates_expected_roles_and_cards(self):
        first = seed_demo_data(self.app)
        second = seed_demo_data(self.app)
        self.assertEqual(first, second)
        with self.app.app_context():
            users = db.session.execute(db.select(User)).scalars().all()
            records = db.session.execute(db.select(MedicalRecord)).scalars().all()
            assignments = db.session.execute(
                db.select(PatientDoctorAssignment).where(
                    PatientDoctorAssignment.is_active.is_(True)
                )
            ).scalars().all()
            self.assertEqual(len(users), 7)
            self.assertEqual(len(records), 2)
            self.assertEqual(len(assignments), 2)
            for user in users:
                self.assertIsNotNone(user.password_hash)
                self.assertTrue(
                    password_hasher.verify(user.password_hash, DEMO_PASSWORD)
                )

    def test_seed_preserves_existing_demo_password(self):
        existing_password_hash = password_hasher.hash("ExistingAccountPassword!")
        with self.app.app_context():
            user = User(
                email="bemor1@poliklinika.uz",
                password_hash=existing_password_hash,
            )
            db.session.add(user)
            db.session.commit()

        seed_demo_data(self.app)

        with self.app.app_context():
            user = db.session.execute(
                db.select(User).where(User.email == "bemor1@poliklinika.uz")
            ).scalar_one()
            self.assertEqual(user.password_hash, existing_password_hash)


if __name__ == "__main__":
    unittest.main()
