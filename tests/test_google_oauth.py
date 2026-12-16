import base64
import hashlib
import re
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import auth as auth_module
from app import create_app
from auth import GoogleOAuthError
from models import AuditLog, OAuthTransaction, Role, User, UserSession, db


class GoogleOAuthTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "google-oauth-test-key",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "GOOGLE_CLIENT_ID": "test-client.apps.googleusercontent.com",
                "GOOGLE_CLIENT_SECRET": "test-client-secret",
                "GOOGLE_REDIRECT_URI": (
                    "http://127.0.0.1:5000/auth/google/callback"
                ),
                "SESSION_COOKIE_SECURE": False,
            }
        )
        self.client = self.app.test_client()
        self.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        numbers = self.private_key.public_key().public_numbers()
        self.jwk = {
            "kty": "RSA",
            "kid": "test-key",
            "use": "sig",
            "alg": "RS256",
            "n": self._base64url_integer(numbers.n),
            "e": self._base64url_integer(numbers.e),
        }

    @staticmethod
    def _base64url_integer(value):
        encoded = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")

    def _begin_flow(self, client=None):
        client = client or self.client
        response = client.get("/auth/google")
        self.assertEqual(response.status_code, 302)
        params = parse_qs(urlparse(response.location).query)
        with self.app.app_context():
            transaction = db.session.execute(
                db.select(OAuthTransaction).order_by(OAuthTransaction.id.desc())
            ).scalars().first()
            verifier = transaction.code_verifier
            nonce = transaction.nonce
            state = transaction.state
        expected_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        self.assertEqual(params["scope"], ["openid email profile"])
        self.assertEqual(params["code_challenge_method"], ["S256"])
        self.assertEqual(params["code_challenge"], [expected_challenge])
        self.assertGreaterEqual(len(verifier), 43)
        self.assertLessEqual(len(verifier), 128)
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Lax", response.headers["Set-Cookie"])
        return state, nonce, verifier

    def _id_token(
        self,
        nonce,
        email,
        subject,
        email_verified=True,
        audience=None,
        issuer="https://accounts.google.com",
        expires_at=None,
    ):
        now = datetime.now(timezone.utc)
        claims = {
            "iss": issuer,
            "aud": audience or self.app.config["GOOGLE_CLIENT_ID"],
            "sub": subject,
            "exp": expires_at or now + timedelta(minutes=5),
            "iat": now,
            "nonce": nonce,
            "email": email,
            "email_verified": email_verified,
        }
        return jwt.encode(
            claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

    def _google_response(self, expected_token, expected_verifier=None):
        def response(url, data=None):
            if url == auth_module.GOOGLE_TOKEN_ENDPOINT:
                body = parse_qs(data.decode("ascii"))
                self.assertEqual(body["client_secret"], ["test-client-secret"])
                self.assertEqual(body["grant_type"], ["authorization_code"])
                if expected_verifier:
                    self.assertEqual(body["code_verifier"], [expected_verifier])
                return {"id_token": expected_token}
            self.assertEqual(url, auth_module.GOOGLE_JWKS_ENDPOINT)
            return {"keys": [self.jwk]}

        return response

    def _finish_sms_login(self, client, response):
        phone_page = client.get(response.location)
        token = re.search(
            r'name="_csrf_token" value="([^"]+)"',
            phone_page.get_data(as_text=True),
        ).group(1)
        sent_messages = []
        with patch.object(
            auth_module,
            "_send_sms",
            side_effect=lambda phone_number, message: sent_messages.append(message),
        ):
            challenge_response = client.post(
                response.location,
                data={
                    "_csrf_token": token,
                    "phone_number": "+15555550123",
                },
            )
            verify_page = client.get(challenge_response.location)
            csrf = re.search(
                r'name="_csrf_token" value="([^"]+)"',
                verify_page.get_data(as_text=True),
            ).group(1)
            code = re.search(r"(\d{6})", sent_messages[-1]).group(1)
            return client.post(
                challenge_response.location,
                data={"_csrf_token": csrf, "code": code},
            )

    def test_state_mismatch_is_rejected_and_audited_before_exchange(self):
        client = self.app.test_client()
        self._begin_flow(client)
        with patch.object(
            auth_module,
            "_google_json_request",
            side_effect=AssertionError("state must be checked before token exchange"),
        ):
            response = client.get(
                "/auth/google/callback",
                query_string={"state": "incorrect", "code": "authorization-code"},
            )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            event = db.session.execute(
                db.select(AuditLog).where(
                    AuditLog.action == "OAUTH_STATE_MISMATCH"
                )
            ).scalar_one()
            self.assertEqual(event.status, "failed")

    def test_pkce_callback_verifies_jwt_and_creates_patient(self):
        state, nonce, verifier = self._begin_flow()
        token = self._id_token(nonce, "patient@example.com", "google-subject")
        with patch.object(
            auth_module,
            "_google_json_request",
            side_effect=self._google_response(token, verifier),
        ):
            response = self.client.get(
                "/auth/google/callback",
                query_string={"state": state, "code": "authorization-code"},
            )
        response = self._finish_sms_login(self.client, response)
        self.assertEqual(response.status_code, 302)
        self.assertIn("HttpOnly", response.headers.get("Set-Cookie", ""))
        with self.app.app_context():
            user = db.session.execute(
                db.select(User).where(User.email == "patient@example.com")
            ).scalar_one()
            self.assertEqual(user.google_sub, "google-subject")
            self.assertEqual({role.name for role in user.roles}, {"bemor"})
            self.assertEqual(
                db.session.scalar(db.select(db.func.count(UserSession.id))), 1
            )

    def test_verified_google_email_links_existing_password_account(self):
        with self.app.app_context():
            patient_role = db.session.execute(
                db.select(Role).where(Role.name == "bemor")
            ).scalar_one()
            user = User(email="existing@example.com", password_hash="local-hash")
            user.roles.append(patient_role)
            db.session.add(user)
            db.session.commit()
            user_id = user.id

        state, nonce, verifier = self._begin_flow()
        token = self._id_token(nonce, "existing@example.com", "linked-subject")
        with patch.object(
            auth_module,
            "_google_json_request",
            side_effect=self._google_response(token, verifier),
        ):
            response = self.client.get(
                "/auth/google/callback",
                query_string={"state": state, "code": "authorization-code"},
            )
        response = self._finish_sms_login(self.client, response)
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = db.session.get(User, user_id)
            self.assertEqual(user.google_sub, "linked-subject")
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(User.id)).where(
                        User.email == "existing@example.com"
                    )
                ),
                1,
            )

    def test_logged_in_user_can_link_google_account(self):
        with self.app.app_context():
            patient_role = db.session.execute(
                    db.select(Role).where(Role.name == "bemor")
            ).scalar_one()
            user = User(
                    email="linked-user@example.com",
                    password_hash="local-hash",
            )
            user.roles.append(patient_role)
            db.session.add(user)
            db.session.flush()
            raw_token = "google-link-session-token"
            db.session.add(
                    UserSession(
                        user_id=user.id,
                        session_token_hash=hashlib.sha256(
                            raw_token.encode("utf-8")
                        ).hexdigest(),
                        created_at=datetime.now(timezone.utc),
                        last_activity_at=datetime.now(timezone.utc),
                        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                    )
            )
            db.session.commit()
            user_id = user.id

        client = self.app.test_client()
        client.set_cookie("poliklinika_session", raw_token)
        state, nonce, verifier = self._begin_flow(client)
        token = self._id_token(nonce, "linked-user@example.com", "new-google-sub")
        with patch.object(
            auth_module,
            "_google_json_request",
            side_effect=self._google_response(token, verifier),
        ):
            response = client.get(
                    "/auth/google/callback",
                    query_string={"state": state, "code": "authorization-code"},
            )

        self.assertEqual(response.status_code, 302)
        self.assertIn("/dashboard", response.headers["Location"])
        with self.app.app_context():
            user = db.session.get(User, user_id)
            self.assertEqual(user.google_sub, "new-google-sub")

    def test_invalid_claims_and_signature_are_rejected(self):
        with self.app.app_context(), patch.object(
            auth_module, "_google_json_request", return_value={"keys": [self.jwk]}
        ):
            wrong_audience = self._id_token(
                "expected-nonce",
                "patient@example.com",
                "subject",
                audience="other-client",
            )
            wrong_issuer = self._id_token(
                "expected-nonce",
                "patient@example.com",
                "subject",
                issuer="https://attacker.example",
            )
            unverified_email = self._id_token(
                "expected-nonce",
                "patient@example.com",
                "subject",
                email_verified=False,
            )
            expired_token = self._id_token(
                "expected-nonce",
                "patient@example.com",
                "subject",
                expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
            )
            for token, nonce in (
                (wrong_audience, "expected-nonce"),
                (wrong_issuer, "expected-nonce"),
                (unverified_email, "expected-nonce"),
                (expired_token, "expected-nonce"),
                (self._id_token("different-nonce", "patient@example.com", "subject"),
                 "expected-nonce"),
            ):
                with self.subTest(token=token[:12]):
                    with self.assertRaises(GoogleOAuthError):
                        auth_module._verify_google_id_token(token, nonce)

            other_key = rsa.generate_private_key(
                public_exponent=65537, key_size=2048
            )
            bad_signature = jwt.encode(
                {
                    "iss": "https://accounts.google.com",
                    "aud": self.app.config["GOOGLE_CLIENT_ID"],
                    "sub": "subject",
                    "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
                    "nonce": "expected-nonce",
                    "email": "patient@example.com",
                    "email_verified": True,
                },
                other_key,
                algorithm="RS256",
                headers={"kid": "test-key"},
            )
            with self.assertRaises(GoogleOAuthError):
                auth_module._verify_google_id_token(
                    bad_signature, "expected-nonce"
                )


if __name__ == "__main__":
    unittest.main()
