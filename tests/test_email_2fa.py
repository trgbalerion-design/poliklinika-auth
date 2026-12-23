import re
import unittest
from datetime import timedelta
from unittest.mock import patch

import auth as auth_module
from app import create_app
from models import AuditLog, EmailChallenge, PasswordResetToken, User, UserSession, db, utc_now


class EmailTwoFactorTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "email-2fa-test-key",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "SESSION_COOKIE_SECURE": False,
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            self.user = User(
                email="email-user@gmail.com",
                password_hash=auth_module.password_hasher.hash("CorrectHorseBattery!"),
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
        emails = []
        with patch.object(
            auth_module,
            "_send_email",
            side_effect=lambda recipient, subject, body: emails.append(
                (recipient, subject, body)
            ),
        ):
            response = self.client.post(
                "/login",
                data={
                    "_csrf_token": self._csrf(page),
                    "email": "email-user@gmail.com",
                    "password": "CorrectHorseBattery!",
                },
            )
        code = re.search(r"(\d{6})", emails[0][2]).group(1)
        return response, code, emails[0][0]

    def test_smtp_sender_uses_configured_gmail_connection(self):
        self.app.config.update(
            SMTP_HOST="smtp.gmail.com",
            SMTP_PORT=587,
            SMTP_USERNAME="sender@gmail.com",
            SMTP_PASSWORD="app-password",
            SMTP_FROM_EMAIL="sender@gmail.com",
        )
        with self.app.app_context(), patch.object(
            auth_module.smtplib, "SMTP"
        ) as smtp_factory:
            auth_module._send_email(
                "recipient@gmail.com", "Login code", "Your code is 123456."
            )

        smtp = smtp_factory.return_value.__enter__.return_value
        smtp.starttls.assert_called_once()
        message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["To"], "recipient@gmail.com")
        self.assertEqual(message["From"], "sender@gmail.com")
        self.assertIn("123456", message.get_content())

    def test_registration_does_not_require_a_phone_number(self):
        page = self.client.get("/register")
        response = self.client.post(
            "/register",
            data={
                "_csrf_token": self._csrf(page),
                "email": "new-user@gmail.com",
                "password": "AnotherCorrectHorse!",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = db.session.execute(
                db.select(User).where(User.email == "new-user@gmail.com")
            ).scalar_one()
            self.assertIsNone(user.phone_number)
        login_page = self.client.get("/login")
        self.assertEqual(login_page.status_code, 200)
        self.assertIn("Ro'yxatdan o'tish", login_page.get_data(as_text=True))

    def test_email_code_expires_after_ten_minutes_and_completes_login(self):
        response, code, destination = self._start_login_and_capture_code()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/2fa/verify"))
        self.assertEqual(destination, "email-user@gmail.com")

        with self.app.app_context():
            challenge = db.session.execute(
                db.select(EmailChallenge)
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
            challenge = db.session.get(EmailChallenge, challenge_id)
            self.assertIsNotNone(challenge.consumed_at)
            self.assertEqual(
                db.session.scalar(db.select(db.func.count(UserSession.id))),
                1,
            )
            self.assertEqual(db.session.get(User, self.user_id).email, destination)

    def test_expired_email_code_does_not_create_authenticated_session(self):
        response, code, _ = self._start_login_and_capture_code()
        with self.app.app_context():
            challenge = db.session.execute(
                db.select(EmailChallenge)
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

    def test_password_reset_completion_revokes_sessions_and_token_is_single_use(self):
        with self.app.app_context():
            now = utc_now()
            raw_token = "single-use-reset-token"
            reset = PasswordResetToken(
                user_id=self.user_id,
                token_hash=auth_module._token_hash(raw_token),
                created_at=now,
                expires_at=now + timedelta(minutes=15),
            )
            old_session = UserSession(
                user_id=self.user_id,
                session_token_hash="old-reset-session",
                created_at=now,
                last_activity_at=now,
                expires_at=now + timedelta(hours=8),
            )
            db.session.add_all([reset, old_session])
            db.session.commit()

        page = self.client.get(
            "/reset-password",
            query_string={"token": raw_token},
        )
        response = self.client.post(
            "/reset-password",
            data={
                "_csrf_token": self._csrf(page),
                "token": raw_token,
                "password": "NewCorrectHorse!",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = db.session.get(User, self.user_id)
            self.assertIsNotNone(user.password_hash)
            self.assertTrue(
                auth_module.password_hasher.verify(
                    user.password_hash,
                    "NewCorrectHorse!",
                )
            )
            reset = db.session.execute(
                db.select(PasswordResetToken)
            ).scalar_one()
            self.assertIsNotNone(reset.used_at)
            old_session = db.session.execute(
                db.select(UserSession)
            ).scalar_one()
            self.assertIsNotNone(old_session.revoked_at)

        reused_page = self.client.get("/login")
        reused = self.client.post(
            "/reset-password",
            data={
                "_csrf_token": self._csrf(reused_page),
                "token": raw_token,
                "password": "AnotherCorrectHorse!",
            },
        )
        self.assertEqual(reused.status_code, 400)

    def test_idle_and_absolute_session_limits_are_enforced(self):
        with self.app.app_context():
            now = utc_now()
            idle_session = UserSession(
                user_id=self.user_id,
                session_token_hash=auth_module._token_hash("idle-token"),
                created_at=now - timedelta(hours=1),
                last_activity_at=now - timedelta(minutes=31),
                expires_at=now + timedelta(hours=8),
            )
            db.session.add(idle_session)
            db.session.commit()

        client = self.app.test_client()
        client.set_cookie("poliklinika_session", "idle-token")
        response = client.get("/dashboard")
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            idle_session = db.session.execute(
                db.select(UserSession).where(
                    UserSession.session_token_hash
                    == auth_module._token_hash("idle-token")
                )
            ).scalar_one()
            self.assertIsNotNone(idle_session.revoked_at)

        with self.app.app_context():
            now = utc_now()
            absolute_session = UserSession(
                user_id=self.user_id,
                session_token_hash=auth_module._token_hash("expired-token"),
                created_at=now - timedelta(hours=9),
                last_activity_at=now,
                expires_at=now - timedelta(seconds=1),
            )
            db.session.add(absolute_session)
            db.session.commit()

        client = self.app.test_client()
        client.set_cookie("poliklinika_session", "expired-token")
        response = client.get("/dashboard")
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            absolute_session = db.session.execute(
                db.select(UserSession).where(
                    UserSession.session_token_hash
                    == auth_module._token_hash("expired-token")
                )
            ).scalar_one()
            self.assertIsNotNone(absolute_session.revoked_at)

    def test_password_reset_request_sends_email_in_production_mode(self):
        self.app.config["TESTING"] = False
        self.app.config["EXPOSE_RESET_LINKS"] = False
        page = self.client.get("/forgot-password")
        sent = []
        with patch.object(
            auth_module,
            "_send_email",
            side_effect=lambda recipient, subject, body: sent.append(
                (recipient, subject, body)
            ),
        ):
            response = self.client.post(
                "/forgot-password",
                data={
                    "_csrf_token": self._csrf(page),
                    "email": "email-user@gmail.com",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(sent[0][0], "email-user@gmail.com")
        self.assertIn("/reset-password", sent[0][2])
        with self.app.app_context():
            token = db.session.execute(
                db.select(PasswordResetToken)
            ).scalar_one()
            self.assertIsNotNone(token.expires_at)

    def test_login_is_limited_by_ip_after_many_failures(self):
        with self.app.app_context():
            db.session.add_all(
                [
                    AuditLog(
                        action="login_failed",
                        status="failed",
                        ip_address="127.0.0.1",
                    )
                    for _ in range(auth_module.IP_LOGIN_LIMIT)
                ]
            )
            db.session.commit()

        page = self.client.get("/login")
        response = self.client.post(
            "/login",
            data={
                "_csrf_token": self._csrf(page),
                "email": "email-user@gmail.com",
                "password": "WrongPassword!",
            },
        )
        self.assertEqual(response.status_code, 429)

    def test_password_reset_request_is_limited_by_ip(self):
        for index in range(auth_module.IP_RESET_REQUEST_LIMIT):
            page = self.client.get("/forgot-password")
            response = self.client.post(
                "/forgot-password",
                data={
                    "_csrf_token": self._csrf(page),
                    "email": "unknown{}@example.com".format(index),
                },
            )
            self.assertEqual(response.status_code, 200)

        page = self.client.get("/forgot-password")
        response = self.client.post(
            "/forgot-password",
            data={
                "_csrf_token": self._csrf(page),
                "email": "unknown@example.com",
            },
        )
        self.assertEqual(response.status_code, 429)

    def test_login_fails_closed_when_smtp_is_not_configured(self):
        page = self.client.get("/login")
        response = self.client.post(
            "/login",
            data={
                "_csrf_token": self._csrf(page),
                "email": "email-user@gmail.com",
                "password": "CorrectHorseBattery!",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/2fa/verify"))
        verify_page = self.client.get(response.location)
        html = verify_page.get_data(as_text=True)
        self.assertIn("SMTP_USERNAME", html)
        self.assertIn("SMTP_PASSWORD", html)
        self.assertIn("SMTP_FROM_EMAIL", html)
        self.assertIn("email-user@gmail.com", html)
        with self.app.app_context():
            self.assertEqual(
                db.session.scalar(db.select(db.func.count(UserSession.id))),
                0,
            )


if __name__ == "__main__":
    unittest.main()
