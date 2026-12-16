import base64
import hashlib
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import auth as auth_module

_original_database_url = os.environ.get("DATABASE_URL")
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
from app import create_app
if _original_database_url is None:
    os.environ.pop("DATABASE_URL")
else:
    os.environ["DATABASE_URL"] = _original_database_url

from models import (
    AuditLog,
    BreakGlassGrant,
    MedicalRecord,
    OAuthTransaction,
    User,
    UserSession,
    db,
)
from seed import DEMO_PASSWORD, seed_demo_data


def _csrf_token(response):
    match = re.search(
        r'name="_csrf_token" value="([^"]+)"',
        response.get_data(as_text=True),
    )
    if not match:
        raise AssertionError("Formda CSRF token topilmadi.")
    return match.group(1)


def _login(client, email, password=DEMO_PASSWORD, query_string=None):
    with test_app.app_context():
        user = db.session.execute(
            db.select(User).where(User.email == email.casefold())
        ).scalar_one()
        if not user.phone_number:
            user.phone_number = "+15555550123"
        user.phone_verified_at = datetime.now(timezone.utc)
        db.session.commit()

    page = client.get("/login", query_string=query_string)
    sent_messages = []
    with patch.object(
        auth_module,
        "_send_sms",
        side_effect=lambda phone_number, message: sent_messages.append(message),
    ):
        response = client.post(
            "/login",
            query_string=query_string,
            data={
                "_csrf_token": _csrf_token(page),
                "email": email,
                "password": password,
            },
        )
        if response.status_code == 302 and sent_messages:
            verify_page = client.get(response.location)
            code = re.search(r"(\d{6})", sent_messages[-1]).group(1)
            response = client.post(
                response.location,
                data={"_csrf_token": _csrf_token(verify_page), "code": code},
            )
    return response


def _new_client():
    return test_app.test_client()


def _record_result(label, expected, actual, passed):
    result = "PASS" if passed else "FAIL"
    print(
        "{}\n  Kutilgan natija: {}\n  Haqiqiy natija: {}\n  {}".format(
            label, expected, actual, result
        )
    )
    return passed


def _run_case(label, expected, check):
    try:
        actual, passed = check()
    except Exception as error:
        actual = "{}: {}".format(type(error).__name__, error)
        passed = False
    return _record_result(label, expected, actual, passed)


def _test_t1_idor():
    client = _new_client()
    login_response = _login(client, "bemor1@poliklinika.uz")
    response = client.get(
        "/records/" + str(seed_data["records"]["bemor2@poliklinika.uz"])
    )
    passed = login_response.status_code == 302 and response.status_code == 403
    return "HTTP {}".format(response.status_code), passed


def _test_t2_vertical_privilege_escalation():
    client = _new_client()
    _login(client, "bemor1@poliklinika.uz")
    response = client.get("/admin")
    with test_app.app_context():
        event = db.session.execute(
            db.select(AuditLog)
            .where(
                AuditLog.action == "ACCESS_DENIED",
                AuditLog.target_resource == "/admin",
            )
            .order_by(AuditLog.id.desc())
        ).scalars().first()
    passed = response.status_code == 403 and event is not None
    return "HTTP {}; ACCESS_DENIED audit={}".format(
        response.status_code, event is not None
    ), passed


def _test_t3_doctor_horizontal_privilege_escalation():
    client = _new_client()
    login_response = _login(client, "aliyev@poliklinika.uz")
    record_id = seed_data["records"]["bemor2@poliklinika.uz"]
    page = client.get("/records/" + str(record_id))
    csrf = _csrf_token(page)
    get_denied = page.status_code == 403
    post_response = client.post(
        "/records/" + str(record_id),
        data={
            "_csrf_token": csrf,
            "diagnosis": "unauthorized change",
            "prescriptions": "unauthorized change",
        },
    )
    with test_app.app_context():
        record = db.session.get(MedicalRecord, record_id)
        unchanged = record.diagnosis != "unauthorized change"
    passed = (
        login_response.status_code == 302
        and get_denied
        and post_response.status_code == 403
        and unchanged
    )
    return "GET HTTP {}; POST HTTP {}; diagnosis unchanged={}".format(
        page.status_code, post_response.status_code, unchanged
    ), passed


def _test_t4_mass_assignment():
    client = _new_client()
    page = client.get("/register")
    email = "mass-assignment-test@poliklinika.uz"
    response = client.post(
        "/register",
        data={
            "_csrf_token": _csrf_token(page),
            "email": email,
            "password": DEMO_PASSWORD,
            "phone_number": "+15555550123",
            "role": "admin",
        },
    )
    with test_app.app_context():
        user = db.session.execute(
            db.select(User).where(User.email == email)
        ).scalar_one_or_none()
        role_names = {role.name for role in user.roles} if user else set()
    passed = (
        response.status_code == 302
        and "bemor" in role_names
        and "admin" not in role_names
    )
    return "HTTP {}; roles={}".format(response.status_code, sorted(role_names)), passed


def _test_t5_brute_force_lockout():
    client = _new_client()
    page = client.get("/login")
    responses = []
    for _ in range(5):
        response = client.post(
            "/login",
            data={
                "_csrf_token": _csrf_token(page),
                "email": "bemor1@poliklinika.uz",
                "password": "DefinitelyWrongPassword",
            },
        )
        responses.append(response.status_code)
        page = response
    with test_app.app_context():
        user = db.session.execute(
            db.select(User).where(User.email == "bemor1@poliklinika.uz")
        ).scalar_one()
        locked = user.locked_until is not None and user.failed_attempts == 5
    blocked = client.post(
        "/login",
        data={
            "_csrf_token": _csrf_token(client.get("/login")),
            "email": "bemor1@poliklinika.uz",
            "password": DEMO_PASSWORD,
        },
    )
    passed = locked and all(status == 401 for status in responses) and blocked.status_code == 401
    return "failed_attempts=5; locked={}; sixth attempt HTTP {}".format(
        locked, blocked.status_code
    ), passed


def _test_t6_session_rotation():
    client = _new_client()
    first_login = _login(client, "karimova@poliklinika.uz")
    old_cookie = client.get_cookie("poliklinika_session")
    if old_cookie is None:
        raise AssertionError("Birinchi login server sessiya cookie'sini bermadi.")
    old_token = old_cookie.value
    old_hash = hashlib.sha256(old_token.encode("utf-8")).hexdigest()

    second_login = _login(client, "karimova@poliklinika.uz")
    new_cookie = client.get_cookie("poliklinika_session")
    if new_cookie is None:
        raise AssertionError("Qayta login yangi sessiya cookie'sini bermadi.")
    with test_app.app_context():
        old_session = db.session.execute(
            db.select(UserSession).where(
                UserSession.session_token_hash == old_hash
            )
        ).scalar_one()
    passed = (
        first_login.status_code == 302
        and second_login.status_code == 302
        and old_token != new_cookie.value
        and old_session.revoked_at is not None
    )
    return "sessiya ID almashtirildi={}; eski sessiya bekor={}".format(
        old_token != new_cookie.value, old_session.revoked_at is not None
    ), passed


def _test_t7_logout_revokes_old_cookie():
    client = _new_client()
    login_response = _login(client, "hamshira@poliklinika.uz")
    old_cookie = client.get_cookie("poliklinika_session")
    if old_cookie is None:
        raise AssertionError("Login cookie topilmadi.")
    old_token = old_cookie.value
    page = client.get("/")
    logout_response = client.post(
        "/logout",
        data={"_csrf_token": _csrf_token(page)},
    )
    replay_client = _new_client()
    replay_client.set_cookie("poliklinika_session", old_token)
    replay_response = replay_client.get("/2fa/setup")
    passed = (
        login_response.status_code == 302
        and logout_response.status_code == 302
        and replay_response.status_code == 302
        and urlparse(replay_response.location).path == "/login"
    )
    return "logout HTTP {}; replay HTTP {} -> {}".format(
        logout_response.status_code,
        replay_response.status_code,
        urlparse(replay_response.location).path,
    ), passed


def _test_t8_oauth_state():
    client = _new_client()
    start = client.get("/auth/google")
    state = parse_qs(urlparse(start.location).query)["state"][0]
    wrong = client.get(
        "/auth/google/callback",
        query_string={"state": "incorrect-state", "code": "unused"},
    )
    missing = client.get(
        "/auth/google/callback",
        query_string={"code": "unused"},
    )
    with test_app.app_context():
        mismatch_count = db.session.scalar(
            db.select(db.func.count(AuditLog.id)).where(
                AuditLog.action == "OAUTH_STATE_MISMATCH"
            )
        )
    passed = (
        start.status_code == 302
        and bool(state)
        and wrong.status_code == 403
        and missing.status_code == 403
        and mismatch_count >= 2
    )
    return "noto'g'ri HTTP {}; bo'sh HTTP {}; mismatch auditlari={}".format(
        wrong.status_code, missing.status_code, mismatch_count
    ), passed


def _b64url_integer(value):
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _test_t9_forged_id_token():
    client = _new_client()
    start = client.get("/auth/google")
    state = parse_qs(urlparse(start.location).query)["state"][0]
    with test_app.app_context():
        transaction = db.session.execute(
            db.select(OAuthTransaction)
            .order_by(OAuthTransaction.id.desc())
        ).scalars().first()
        nonce = transaction.nonce

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": "security-test-key",
        "use": "sig",
        "alg": "RS256",
        "n": _b64url_integer(public_numbers.n),
        "e": _b64url_integer(public_numbers.e),
    }
    now = datetime.now(timezone.utc)
    fake_token = jwt.encode(
        {
            "iss": "https://accounts.google.com",
            "aud": "wrong-client-id",
            "sub": "forged-subject",
            "exp": now + timedelta(minutes=5),
            "iat": now,
            "nonce": nonce,
            "email": "forged@poliklinika.uz",
            "email_verified": True,
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "security-test-key"},
    )

    def fake_google_response(url, data=None):
        if url == auth_module.GOOGLE_TOKEN_ENDPOINT:
            return {"id_token": fake_token}
        if url == auth_module.GOOGLE_JWKS_ENDPOINT:
            return {"keys": [jwk]}
        raise AssertionError("Kutilmagan Google endpoint: " + url)

    with patch.object(
        auth_module, "_google_json_request", side_effect=fake_google_response
    ):
        response = client.get(
            "/auth/google/callback",
            query_string={"state": state, "code": "mock-code"},
        )
    with test_app.app_context():
        user = db.session.execute(
            db.select(User).where(User.google_sub == "forged-subject")
        ).scalar_one_or_none()
    passed = response.status_code == 401 and user is None
    return "noto'g'ri aud bilan imzolangan ID token HTTP {}; foydalanuvchi yaratilmagan={}".format(
        response.status_code, user is None
    ), passed


def _test_t10_open_redirect():
    client = _new_client()
    response = _login(
        client,
        "admin@poliklinika.uz",
        query_string={"next": "https://evil.com"},
    )
    target = urlparse(response.location)
    passed = (
        response.status_code == 302
        and target.netloc != "evil.com"
        and target.path == "/"
    )
    return "HTTP {}; yo'naltirish manzili={!r}".format(
        response.status_code, response.location
    ), passed


def _test_t11_csrf():
    client = _new_client()
    _login(client, "registrator@poliklinika.uz")
    response = client.post("/logout")
    with test_app.app_context():
        event = db.session.execute(
            db.select(AuditLog)
            .where(
                AuditLog.action == "ACCESS_DENIED",
                AuditLog.details == "csrf_validation_failed",
            )
            .order_by(AuditLog.id.desc())
        ).scalars().first()
    passed = response.status_code == 400 and event is not None
    return "HTTP {}; CSRF denial auditi={}".format(
        response.status_code, event is not None
    ), passed


def _test_t12_break_glass():
    client = _new_client()
    _login(client, "aliyev@poliklinika.uz")
    record_id = seed_data["records"]["bemor2@poliklinika.uz"]
    form_page = client.get("/records/" + str(record_id) + "/break-glass")
    short_response = client.post(
        "/records/" + str(record_id) + "/break-glass",
        data={"_csrf_token": _csrf_token(form_page), "reason": "urgent"},
    )
    with test_app.app_context():
        grants_after_short = db.session.scalar(
            db.select(db.func.count(BreakGlassGrant.id))
        )
    form_page = client.get("/records/" + str(record_id) + "/break-glass")
    reason = "Emergency treatment required"
    granted = client.post(
        "/records/" + str(record_id) + "/break-glass",
        data={"_csrf_token": _csrf_token(form_page), "reason": reason},
    )
    detail = client.get("/records/" + str(record_id))
    with test_app.app_context():
        grant = db.session.execute(
            db.select(BreakGlassGrant).where(
                BreakGlassGrant.medical_record_id == record_id
            )
        ).scalar_one_or_none()
        audit = db.session.execute(
            db.select(AuditLog).where(
                AuditLog.action == "BREAK_GLASS_ACCESS",
                AuditLog.target_resource.contains(
                    "medical_record:" + str(record_id)
                ),
            )
        ).scalar_one_or_none()
    passed = (
        short_response.status_code == 403
        and grants_after_short == 0
        and granted.status_code == 302
        and detail.status_code == 200
        and grant is not None
        and audit is not None
        and audit.details == reason
        and audit.user_id == seed_data["users"]["aliyev@poliklinika.uz"]
    )
    return (
        "qisqa sabab HTTP {}; to'g'ri sabab HTTP {}; "
        "BREAK_GLASS_ACCESS auditi={}"
    ).format(
        short_response.status_code,
        granted.status_code,
        audit is not None,
    ), passed


def main():
    global test_app, seed_data
    test_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "local-security-test-key",
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "SESSION_COOKIE_SECURE": False,
            "GOOGLE_CLIENT_ID": "security-test-client",
            "GOOGLE_CLIENT_SECRET": "not-used-outside-mocks",
            "GOOGLE_REDIRECT_URI": (
                "http://127.0.0.1:5000/auth/google/callback"
            ),
            "EXPOSE_RESET_LINKS": False,
        }
    )
    seed_data = seed_demo_data(test_app)
    cases = (
        (
            "T1 — IDOR",
            "Bemor 1 boshqa bemor kartasida 403 oladi.",
            _test_t1_idor,
        ),
        (
            "T2 — Vertikal huquq oshirish",
            "Bemor /admin uchun 403 oladi va ACCESS_DENIED yoziladi.",
            _test_t2_vertical_privilege_escalation,
        ),
        (
            "T3 — Shifokorlararo IDOR",
            "Dr. Aliyev boshqa shifokor kartasini o'qiy/yoza olmaydi (403).",
            _test_t3_doctor_horizontal_privilege_escalation,
        ),
        (
            "T4 — Mass assignment",
            "Ro'yxatdan o'tishdagi role=admin e'tiborsiz qoladi.",
            _test_t4_mass_assignment,
        ),
        (
            "T5 — Brute-force",
            "5 ta xato urinish akkauntni 5 daqiqaga bloklaydi.",
            _test_t5_brute_force_lockout,
        ),
        (
            "T6 — Session fixation",
            "Qayta login yangi sessiya ID beradi va eskisini bekor qiladi.",
            _test_t6_session_rotation,
        ),
        (
            "T7 — Logout cookie replay",
            "Logout'dan keyingi eski cookie /2fa/setup'dan login'ga qaytadi.",
            _test_t7_logout_revokes_old_cookie,
        ),
        (
            "T8 — OAuth state",
            "Noto'g'ri/bo'sh state 403 va OAUTH_STATE_MISMATCH beradi.",
            _test_t8_oauth_state,
        ),
        (
            "T9 — Soxta ID token",
            "Noto'g'ri aud'li token 401 bilan rad etiladi.",
            _test_t9_forged_id_token,
        ),
        (
            "T10 — Open redirect",
            "next=https://evil.com tashqi manzilga yo'naltirmaydi.",
            _test_t10_open_redirect,
        ),
        (
            "T11 — CSRF",
            "CSRF tokenisiz POST 400 va ACCESS_DENIED audit beradi.",
            _test_t11_csrf,
        ),
        (
            "T12 — Break-glass",
            "Qisqa sabab rad etiladi; to'g'ri sabab 15 daqiqalik grant/audit beradi.",
            _test_t12_break_glass,
        ),
    )
    results = [
        _run_case(label, expected, check)
        for label, expected, check in cases
    ]
    passed = sum(results)
    print("\nNatija: {}/{} test PASS".format(passed, len(results)))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
