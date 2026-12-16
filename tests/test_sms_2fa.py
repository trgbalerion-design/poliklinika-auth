import re
import unittest
from datetime import timedelta
from unittest.mock import patch

import auth as auth_module
from app import create_app
from models import SmsChallenge, User, UserSession, db, utc_now


class SmsTwoFactorTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "sms-2fa-test-key",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "SESSION_COOKIE_SECURE": False,
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            self.user = User(
                email="sms-user@example.com",
                password_hash=auth_module.password_hasher.hash("CorrectHorseBattery!"),
                phone_number="+998901234567",
            )
            db.session.add(self.user)
            db.session.commit()
            self.user_id = self.user.id

    @staticmethod
    def _csrf(response):
        return re.search(
            r'name="_csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        ).group(1)

    def _start_login_and_capture_code(self):
        page = self.client.get("/login")
        messages = []
        with patch.object(
            auth_module,
            "_send_sms",
            side_effect=lambda phone_number, message: messages.append(
                (phone_number, message)
            ),
        ):
            response = self.client.post(
                "/login",
                data={
                    "_csrf_token": self._csrf(page),
                    "email": "sms-user@example.com",
                    "password": "CorrectHorseBattery!",
                },
            )
        code = re.search(r"(\d{6})", messages[0][1]).group(1)
        return response, code, messages[0][0]

    def test_sms_code_expires_after_ten_minutes_and_completes_login(self):
        response, code, destination = self._start_login_and_capture_code()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/2fa/verify"))
        self.assertEqual(destination, "+998901234567")

        with self.app.app_context():
            challenge = db.session.execute(
                db.select(SmsChallenge)
            ).scalar_one()
            self.assertAlmostEqual(
                (challenge.expires_at - challenge.created_at).total_seconds(),
                600,
                delta=1,
            )
            self.assertNotEqual(challenge.code_hash, code)
            challenge_id = challenge.id

        page = self.client.get(response.location)
        verified = self.client.post(
            response.location,
            data={"_csrf_token": self._csrf(page), "code": code},
        )
        self.assertEqual(verified.status_code, 302)
        with self.app.app_context():
            challenge = db.session.get(SmsChallenge, challenge_id)
            self.assertIsNotNone(challenge.consumed_at)
            self.assertEqual(
                db.session.scalar(db.select(db.func.count(UserSession.id))),
                1,
            )
            self.assertIsNotNone(
                db.session.get(User, self.user_id).phone_verified_at
            )

    def test_expired_sms_code_does_not_create_authenticated_session(self):
        response, code, _ = self._start_login_and_capture_code()
        with self.app.app_context():
            challenge = db.session.execute(
                db.select(SmsChallenge)
            ).scalar_one()
            challenge.expires_at = utc_now() - timedelta(seconds=1)
            db.session.commit()

        page = self.client.get(response.location)
        rejected = self.client.post(
            response.location,
            data={"_csrf_token": self._csrf(page), "code": code},
        )
        self.assertEqual(rejected.status_code, 401)
        with self.app.app_context():
            self.assertEqual(
                db.session.scalar(db.select(db.func.count(UserSession.id))),
                0,
            )

    def test_login_fails_closed_when_twilio_is_not_configured(self):
        page = self.client.get("/login")
        response = self.client.post(
            "/login",
            data={
                "_csrf_token": self._csrf(page),
                "email": "sms-user@example.com",
                "password": "CorrectHorseBattery!",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/2fa/verify"))
        verify_page = self.client.get(response.location)
        html = verify_page.get_data(as_text=True)
        self.assertIn("TWILIO_ACCOUNT_SID", html)
        self.assertIn("TWILIO_AUTH_TOKEN", html)
        self.assertIn("TWILIO_FROM_NUMBER", html)
        with self.app.app_context():
            self.assertEqual(
                db.session.scalar(db.select(db.func.count(UserSession.id))),
                0,
            )


if __name__ == "__main__":
    unittest.main()
