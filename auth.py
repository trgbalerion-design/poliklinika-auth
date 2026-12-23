import base64
import hashlib
import hmac
import io
import json
import re
import secrets
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from http.client import HTTPException
from urllib.parse import urlencode
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

import jwt
import pyotp
import qrcode
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import or_

from models import (
    AuditLog,
    BackupCode,
    EmailChallenge,
    OAuthTransaction,
    PasswordResetToken,
    Role,
    User,
    UserSession,
    db,
    utc_now,
)

auth = Blueprint("auth", __name__)
password_hasher = PasswordHasher(type=Type.ID)
DUMMY_PASSWORD_HASH = password_hasher.hash(secrets.token_urlsafe(24))

AUTH_COOKIE_NAME = "poliklinika_session"
SESSION_IDLE_TIMEOUT = timedelta(minutes=30)
SESSION_ABSOLUTE_TIMEOUT = timedelta(hours=8)
RESET_TOKEN_LIFETIME = timedelta(minutes=15)
EMAIL_CODE_LIFETIME = timedelta(minutes=10)
EMAIL_CODE_SEND_COOLDOWN = timedelta(minutes=1)
MAX_EMAIL_CODE_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=5)
MAX_FAILED_ATTEMPTS = 5
IP_LOGIN_LIMIT = 20
IP_RESET_REQUEST_LIMIT = 10
IP_RATE_WINDOW = timedelta(minutes=15)
GOOGLE_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_ENDPOINT = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_FLOW_COOKIE_NAME = "poliklinika_google_flow"
GOOGLE_FLOW_LIFETIME = timedelta(minutes=10)


class GoogleOAuthError(Exception):
    pass


class EmailDeliveryError(Exception):
    pass


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


google_http_client = build_opener(_RejectRedirects())


COMMON_PASSWORDS = {
    "1234567890",
    "123456789",
    "password123",
    "password1234",
    "qwerty12345",
    "qwerty123",
    "admin123456",
    "letmein123",
    "welcome123",
    "iloveyou123",
    "abc1234567",
    "1111111111",
    "0000000000",
}


def _password_error(password):
    normalized = password.casefold()
    if len(password) < 10:
        return "Parol kamida 10 ta belgidan iborat bo'lishi kerak."
    if len(password) > 256:
        return "Parol 256 ta belgidan oshmasligi kerak."
    if normalized in COMMON_PASSWORDS:
        return "Bu parol keng tarqalgan. Boshqa parol tanlang."
    return None


def _normalize_email(value):
    email = (value or "").strip().casefold()
    if (
        len(email) > 255
        or email.count("@") != 1
        or any(char.isspace() for char in email)
        or email.startswith("@")
        or email.endswith("@")
        or "." not in email.rsplit("@", 1)[1]
    ):
        return None
    return email


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _email_code_hash(challenge_id, code):
    message = "{}:{}".format(challenge_id, code).encode("ascii")
    key = current_app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _pending_2fa_expired():
    expires_at = session.get("pending_2fa_expires_at")
    return not isinstance(expires_at, int) or expires_at <= int(
        utc_now().timestamp()
    )


def _clear_pending_2fa():
    session.pop("pending_2fa_user_id", None)
    session.pop("pending_2fa_challenge_id", None)
    session.pop("pending_2fa_expires_at", None)
    session.pop("pending_2fa_email_failed", None)
    session.pop("pending_2fa_email_configuration_missing", None)


def _send_email(recipient, subject, body):
    host = current_app.config.get("SMTP_HOST")
    port = current_app.config.get("SMTP_PORT")
    username = current_app.config.get("SMTP_USERNAME")
    password = current_app.config.get("SMTP_PASSWORD")
    sender = current_app.config.get("SMTP_FROM_EMAIL")
    if not all((host, port, username, password, sender)):
        raise EmailDeliveryError("smtp_not_configured")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message.set_content(body)
    try:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(username, password)
            smtp.send_message(message)
    except (smtplib.SMTPException, OSError, TimeoutError) as error:
        raise EmailDeliveryError("smtp_request_failed") from error


def _issue_email_code(user):
    now = utc_now()
    recent_challenge = db.session.execute(
        db.select(EmailChallenge)
        .where(
            EmailChallenge.user_id == user.id,
            EmailChallenge.email == user.email,
            EmailChallenge.consumed_at.is_(None),
            EmailChallenge.created_at > now - EMAIL_CODE_SEND_COOLDOWN,
        )
        .order_by(EmailChallenge.created_at.desc())
    ).scalars().first()
    if recent_challenge:
        session["pending_2fa_challenge_id"] = recent_challenge.id
        session["pending_2fa_expires_at"] = int(
            _utc(recent_challenge.expires_at).timestamp()
        )
        session.pop("pending_2fa_email_failed", None)
        session.pop("pending_2fa_email_configuration_missing", None)
        return True

    db.session.query(EmailChallenge).filter(
        EmailChallenge.user_id == user.id,
        EmailChallenge.consumed_at.is_(None),
    ).update({"consumed_at": now})
    code = "{:06d}".format(secrets.randbelow(1_000_000))
    challenge = EmailChallenge(
        user_id=user.id,
        email=user.email,
        code_hash="",
        created_at=now,
        expires_at=now + EMAIL_CODE_LIFETIME,
    )
    db.session.add(challenge)
    db.session.flush()
    challenge.code_hash = _email_code_hash(challenge.id, code)
    db.session.commit()

    session["pending_2fa_challenge_id"] = challenge.id
    session["pending_2fa_expires_at"] = int(
        _utc(challenge.expires_at).timestamp()
    )
    try:
        _send_email(
            user.email,
            "Poliklinika tizimiga kirish kodi",
            "Poliklinika hisobingizga kirish kodingiz: {}.\n"
            "Kod 10 daqiqada eskiradi.".format(code),
        )
    except EmailDeliveryError as error:
        challenge.consumed_at = utc_now()
        _audit(
            "email_otp_delivery_failed",
            "failed",
            user=user,
            details=str(error),
        )
        db.session.commit()
        current_app.logger.error("Email OTP delivery failed: %s", error)
        session["pending_2fa_email_failed"] = True
        session["pending_2fa_email_configuration_missing"] = (
            str(error) == "smtp_not_configured"
        )
        return False

    session.pop("pending_2fa_email_failed", None)
    session.pop("pending_2fa_email_configuration_missing", None)
    _audit("email_otp_sent", "success", user=user)
    db.session.commit()
    return True


def _begin_two_factor(user):
    session["pending_2fa_user_id"] = user.id
    session["pending_2fa_expires_at"] = int(
        (utc_now() + EMAIL_CODE_LIFETIME).timestamp()
    )
    if not _issue_email_code(user):
        flash(
            "Email kodi yuborilmadi. Authenticator/zaxira kodidan foydalaning yoki "
            "keyinroq qayta urinib ko'ring.",
            "warning",
        )
    return redirect(url_for("auth.verify_2fa"))


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _audit(action, status, user=None, target=None, details=None):
    db.session.add(
        AuditLog(
            user_id=user.id if user else None,
            action=action,
            target_resource=target,
            ip_address=request.remote_addr,
            status=status,
            details=details,
        )
    )


def _csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _record_failure(user, action="login_failed"):
    now = utc_now()
    if user:
        if user.locked_until and _utc(user.locked_until) > now:
            _audit("login_blocked", "locked", user=user)
            db.session.commit()
            return
        if user.locked_until and _utc(user.locked_until) <= now:
            user.failed_attempts = 0
            user.locked_until = None
        user.failed_attempts += 1
        if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = now + LOCKOUT_DURATION
            _audit(action, "locked", user=user, details="5 consecutive failures")
        else:
            _audit(action, "failed", user=user)
    else:
        _audit(action, "failed")
    db.session.commit()


def _ip_attempt_count(action_names, ip_address):
    cutoff = utc_now() - IP_RATE_WINDOW
    return db.session.scalar(
        db.select(db.func.count(AuditLog.id)).where(
            AuditLog.ip_address == ip_address,
            AuditLog.action.in_(action_names),
            AuditLog.timestamp >= cutoff,
        )
    ) or 0


def _ip_login_limited():
    return _ip_attempt_count(
        ("login_failed", "login_blocked"),
        request.remote_addr,
    ) >= IP_LOGIN_LIMIT


def _revoke_presented_session():
    token = request.cookies.get(AUTH_COOKIE_NAME)
    if token:
        existing = db.session.execute(
            db.select(UserSession).where(
                UserSession.session_token_hash == _token_hash(token),
                UserSession.revoked_at.is_(None),
            )
        ).scalar_one_or_none()
        if existing:
            existing.revoked_at = utc_now()


def _login_response(user):
    now = utc_now()
    _revoke_presented_session()
    user.failed_attempts = 0
    user.locked_until = None
    raw_token = secrets.token_urlsafe(32)
    db.session.add(
        UserSession(
            user_id=user.id,
            session_token_hash=_token_hash(raw_token),
            created_at=now,
            last_activity_at=now,
            expires_at=now + SESSION_ABSOLUTE_TIMEOUT,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string[:512],
        )
    )
    _audit("login", "success", user=user)
    db.session.commit()
    session.clear()
    response = make_response(redirect(url_for("rbac.dashboard")))
    response.set_cookie(
        AUTH_COOKIE_NAME,
        raw_token,
        max_age=int(SESSION_ABSOLUTE_TIMEOUT.total_seconds()),
        httponly=True,
        secure=current_app.config["SESSION_COOKIE_SECURE"],
        samesite="Lax",
        path="/",
    )
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("current_user") is None:
            flash("Davom etish uchun tizimga kiring.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def _verify_password(user, password):
    encoded_hash = user.password_hash if user and user.password_hash else DUMMY_PASSWORD_HASH
    try:
        valid = password_hasher.verify(encoded_hash, password)
    except (InvalidHashError, VerificationError, VerifyMismatchError):
        valid = False
    return bool(user and user.password_hash and valid)


def _google_json_request(url, data=None):
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    google_request = Request(
        url,
        data=data,
        headers=headers,
        method="POST" if data is not None else "GET",
    )
    try:
        with google_http_client.open(google_request, timeout=10) as response:
            body = response.read(1_048_577)
    except (HTTPException, TimeoutError, OSError) as error:
        raise GoogleOAuthError("google_endpoint_unavailable") from error
    if len(body) > 1_048_576:
        raise GoogleOAuthError("google_response_too_large")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise GoogleOAuthError("google_response_invalid") from error
    if not isinstance(payload, dict):
        raise GoogleOAuthError("google_response_invalid")
    return payload


def _exchange_google_code(code, code_verifier):
    form_data = urlencode(
        {
            "client_id": current_app.config["GOOGLE_CLIENT_ID"],
            "client_secret": current_app.config["GOOGLE_CLIENT_SECRET"],
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": current_app.config["GOOGLE_REDIRECT_URI"],
            "grant_type": "authorization_code",
        }
    ).encode("ascii")
    token_response = _google_json_request(GOOGLE_TOKEN_ENDPOINT, form_data)
    id_token = token_response.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise GoogleOAuthError("id_token_missing")
    return id_token


def _verify_google_id_token(id_token, expected_nonce):
    client_id = current_app.config["GOOGLE_CLIENT_ID"]
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as error:
        raise GoogleOAuthError("id_token_invalid") from error
    if (
        header.get("alg") != "RS256"
        or not isinstance(header.get("kid"), str)
        or not header["kid"]
    ):
        raise GoogleOAuthError("id_token_signing_key_invalid")

    jwks = _google_json_request(GOOGLE_JWKS_ENDPOINT)
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        raise GoogleOAuthError("google_jwks_invalid")
    matching_keys = [
        key
        for key in keys
        if isinstance(key, dict)
        and key.get("kid") == header["kid"]
        and key.get("kty") == "RSA"
        and key.get("use", "sig") == "sig"
        and key.get("alg", "RS256") == "RS256"
    ]
    if len(matching_keys) != 1:
        raise GoogleOAuthError("id_token_signing_key_invalid")
    try:
        signing_key = jwt.algorithms.RSAAlgorithm.from_jwk(
            json.dumps(matching_keys[0])
        )
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=["https://accounts.google.com", "accounts.google.com"],
            options={
                "require": ["iss", "aud", "exp", "sub", "nonce"],
            },
        )
    except (jwt.PyJWTError, TypeError, ValueError, KeyError) as error:
        raise GoogleOAuthError("id_token_invalid") from error

    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not secrets.compare_digest(
        token_nonce, expected_nonce
    ):
        raise GoogleOAuthError("id_token_nonce_invalid")
    audience = claims.get("aud")
    authorized_party = claims.get("azp")
    if authorized_party is not None and authorized_party != client_id:
        raise GoogleOAuthError("id_token_authorized_party_invalid")
    if isinstance(audience, list) and len(audience) > 1 and not authorized_party:
        raise GoogleOAuthError("id_token_authorized_party_invalid")
    if claims.get("email_verified") is not True:
        raise GoogleOAuthError("google_email_not_verified")
    email = _normalize_email(claims.get("email"))
    if not email or not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise GoogleOAuthError("google_identity_invalid")
    claims["email"] = email
    return claims


def _google_user_for_identity(claims):
    google_sub = claims["sub"]
    email = claims["email"]
    user = db.session.execute(
        db.select(User).where(User.google_sub == google_sub)
    ).scalar_one_or_none()
    email_owner = db.session.execute(
        db.select(User).where(User.email == email)
    ).scalar_one_or_none()

    if user:
        if email_owner and email_owner.id != user.id:
            raise GoogleOAuthError("google_email_account_conflict")
        return user
    if email_owner:
        if email_owner.password_hash and not email_owner.google_sub:
            email_owner.google_sub = google_sub
            _audit("google_account_linked", "success", user=email_owner)
            db.session.commit()
            return email_owner
        raise GoogleOAuthError("google_account_link_rejected")

    patient_role = db.session.execute(
        db.select(Role).where(Role.name == "bemor")
    ).scalar_one()
    user = User(email=email, google_sub=google_sub)
    user.roles.append(patient_role)
    db.session.add(user)
    db.session.flush()
    _audit("google_register", "success", user=user)
    db.session.commit()
    return user


@auth.get("/auth/google")
def google_login():
    client_id = current_app.config.get("GOOGLE_CLIENT_ID")
    redirect_uri = current_app.config.get("GOOGLE_REDIRECT_URI")
    if not client_id or not redirect_uri or not current_app.config.get(
        "GOOGLE_CLIENT_SECRET"
    ):
        _audit("google_oauth_configuration_error", "failed")
        db.session.commit()
        return "Google OAuth is not configured.", 503

    if g.get("current_user") is not None:
        session["pending_google_link_user_id"] = g.current_user.id
    else:
        session.pop("pending_google_link_user_id", None)

    now = utc_now()
    browser_token = secrets.token_urlsafe(32)
    browser_token_hash = _token_hash(browser_token)
    cleanup_conditions = [
        OAuthTransaction.expires_at <= now,
        OAuthTransaction.consumed_at.is_not(None),
    ]
    previous_browser_token = request.cookies.get(GOOGLE_FLOW_COOKIE_NAME)
    if previous_browser_token:
        cleanup_conditions.append(
            OAuthTransaction.browser_token_hash
            == _token_hash(previous_browser_token)
        )
    db.session.query(OAuthTransaction).filter(
        or_(*cleanup_conditions)
    ).delete(synchronize_session=False)

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    db.session.add(
        OAuthTransaction(
            browser_token_hash=browser_token_hash,
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            created_at=now,
            expires_at=now + GOOGLE_FLOW_LIFETIME,
        )
    )
    db.session.commit()

    authorization_url = GOOGLE_AUTHORIZATION_ENDPOINT + "?" + urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    response = make_response(redirect(authorization_url))
    response.set_cookie(
        GOOGLE_FLOW_COOKIE_NAME,
        browser_token,
        max_age=int(GOOGLE_FLOW_LIFETIME.total_seconds()),
        httponly=True,
        secure=current_app.config["SESSION_COOKIE_SECURE"],
        samesite="Lax",
        path="/",
    )
    return response


@auth.get("/auth/google/callback")
def google_callback():
    received_state = request.args.get("state", "")
    browser_token = request.cookies.get(GOOGLE_FLOW_COOKIE_NAME, "")
    transaction = None
    if browser_token:
        transaction = db.session.execute(
            db.select(OAuthTransaction).where(
                OAuthTransaction.browser_token_hash == _token_hash(browser_token),
                OAuthTransaction.consumed_at.is_(None),
            )
        ).scalar_one_or_none()

    if (
        not received_state
        or not transaction
        or _utc(transaction.expires_at) <= utc_now()
        or not secrets.compare_digest(transaction.state, received_state)
    ):
        _audit(
            "OAUTH_STATE_MISMATCH",
            "failed",
            target="/auth/google/callback",
        )
        db.session.commit()
        return "OAuth state mismatch.", 403

    g.clear_google_flow_cookie = True
    consumed = db.session.execute(
        db.update(OAuthTransaction)
        .where(
            OAuthTransaction.id == transaction.id,
            OAuthTransaction.consumed_at.is_(None),
        )
        .values(consumed_at=utc_now())
    )
    if consumed.rowcount != 1:
        _audit(
            "OAUTH_STATE_MISMATCH",
            "failed",
            target="/auth/google/callback",
        )
        db.session.commit()
        return "OAuth state mismatch.", 403
    db.session.commit()

    code = request.args.get("code", "")
    if not code:
        _audit("google_oauth_callback_invalid", "failed")
        db.session.commit()
        return "Google authorization failed.", 401

    try:
        id_token = _exchange_google_code(code, transaction.code_verifier)
        claims = _verify_google_id_token(id_token, transaction.nonce)
    except GoogleOAuthError as error:
        _audit(
            "google_oauth_failed",
            "failed",
            details=str(error),
        )
        db.session.commit()
        return "Google authentication failed.", 401

    link_user_id = session.pop("pending_google_link_user_id", None)
    if link_user_id:
        link_user = db.session.get(User, link_user_id)
        google_sub_owner = db.session.execute(
            db.select(User).where(User.google_sub == claims["sub"])
        ).scalar_one_or_none()
        if link_user is None:
            _audit("google_account_link_rejected", "failed")
            db.session.commit()
            return "Unable to link Google account.", 400
        if google_sub_owner and google_sub_owner.id != link_user.id:
            _audit(
                "google_account_link_rejected",
                "failed",
                user=link_user,
                details="google_sub_already_linked",
            )
            db.session.commit()
            flash("Bu Google akkaunti boshqa hisobga bog‘langan.", "danger")
            return redirect(url_for("rbac.dashboard"))

        link_user.google_sub = claims["sub"]
        if not link_user.display_name:
            link_user.display_name = claims.get("name")
        _audit(
            "google_account_linked",
            "success",
            user=link_user,
            details="source=google_oauth",
        )
        db.session.commit()
        flash("Google akkaunti hisobingizga bog‘landi.", "success")
        return redirect(url_for("rbac.dashboard"))

    try:
        user = _google_user_for_identity(claims)
    except GoogleOAuthError as error:
        _audit(
            "google_oauth_failed",
            "failed",
            details=str(error),
        )
        db.session.commit()
        return "Google authentication failed.", 401

    if user.locked_until and _utc(user.locked_until) > utc_now():
        _audit("google_login_blocked", "locked", user=user)
        db.session.commit()
        return "Account is temporarily locked.", 403
    _audit("google_login_pending_2fa", "success", user=user)
    db.session.commit()
    return _begin_two_factor(user)


@auth.route("/register", methods=["GET", "POST"])
def register():
    if g.get("current_user") is not None:
        return redirect(url_for("rbac.dashboard"))
    if request.method == "POST":
        email = _normalize_email(request.form.get("email"))
        password = request.form.get("password", "")
        error = _password_error(password)
        if not email:
            error = "To'g'ri email manzilini kiriting."
        if error:
            return render_template("register.html", error=error), 400
        if db.session.execute(
            db.select(User.id).where(User.email == email)
        ).scalar_one_or_none():
            return render_template(
                "register.html",
                error="Ro'yxatdan o'tish amalga oshmadi. Ma'lumotlarni tekshiring.",
            ), 400

        patient_role = db.session.execute(
            db.select(Role).where(Role.name == "bemor")
        ).scalar_one()
        user = User(
            email=email,
            password_hash=password_hasher.hash(password),
        )
        user.roles.append(patient_role)
        db.session.add(user)
        db.session.flush()
        _audit("register", "success", user=user)
        db.session.commit()
        flash("Ro'yxatdan o'tdingiz. Endi tizimga kiring.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if _ip_login_limited():
            _audit("ip_login_rate_limit", "limited")
            db.session.commit()
            flash("Juda ko'p urinish amalga oshirildi. Keyinroq urinib ko'ring.", "danger")
            return render_template("login.html"), 429
        email = _normalize_email(request.form.get("email"))
        password = request.form.get("password", "")
        user = None
        if email:
            user = db.session.execute(
                db.select(User).where(User.email == email)
            ).scalar_one_or_none()

        password_valid = (
            _verify_password(user, password) if len(password) <= 256 else False
        )
        now = utc_now()
        is_locked = bool(user and user.locked_until and _utc(user.locked_until) > now)
        if is_locked:
            _record_failure(user)
            flash(
                "Kirish amalga oshmadi. Ma'lumotlarni tekshiring yoki keyinroq urinib ko'ring.",
                "danger",
            )
            return render_template("login.html"), 401
        if not password_valid:
            _record_failure(user)
            flash(
                "Kirish amalga oshmadi. Ma'lumotlarni tekshiring yoki keyinroq urinib ko'ring.",
                "danger",
            )
            return render_template("login.html"), 401

        return _begin_two_factor(user)
    return render_template("login.html")


@auth.route("/2fa/verify", methods=["GET", "POST"])
def verify_2fa():
    user_id = session.get("pending_2fa_user_id")
    user = db.session.get(User, user_id) if user_id else None
    if user is None or _pending_2fa_expired():
        _clear_pending_2fa()
        flash("Avval tizimga kirishni boshlang.", "warning")
        return redirect(url_for("auth.login"))

    challenge_id = session.get("pending_2fa_challenge_id")
    challenge = (
        db.session.get(EmailChallenge, challenge_id) if challenge_id else None
    )
    if (
        challenge is not None
        and (
            challenge.user_id != user.id
            or challenge.consumed_at is not None
        )
    ):
        challenge = None

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        now = utc_now()
        email_valid = bool(
            challenge
            and challenge.attempts < MAX_EMAIL_CODE_ATTEMPTS
            and _utc(challenge.expires_at) > now
            and challenge.email == user.email
            and len(code) == 6
            and code.isdigit()
            and secrets.compare_digest(
                challenge.code_hash,
                _email_code_hash(challenge.id, code),
            )
        )
        totp_valid = bool(
            user.is_2fa_enabled
            and user.totp_secret
            and code.isdigit()
            and len(code) == 6
            and pyotp.TOTP(user.totp_secret).verify(code, valid_window=1)
        )
        used_backup_code = None
        if not email_valid and not totp_valid:
            normalized_code = code.replace(" ", "").upper()
            if normalized_code:
                used_backup_code = db.session.execute(
                    db.select(BackupCode).where(
                        BackupCode.user_id == user.id,
                        BackupCode.code_hash == _token_hash(normalized_code),
                        BackupCode.used_at.is_(None),
                    )
                ).scalar_one_or_none()
        valid = email_valid or totp_valid or used_backup_code is not None
        if not valid:
            if (
                challenge
                and challenge.attempts < MAX_EMAIL_CODE_ATTEMPTS
                and _utc(challenge.expires_at) > now
            ):
                challenge.attempts += 1
            _record_failure(user, action="two_factor_failed")
            flash("Kod noto'g'ri yoki muddati o'tgan.", "danger")
            return render_template(
                "2fa_verify.html",
                email_address=user.email,
                email_failed=session.get("pending_2fa_email_failed", False),
                smtp_not_configured=session.get(
                    "pending_2fa_email_configuration_missing", False
                ),
                totp_available=user.is_2fa_enabled,
                email_expired=bool(
                    challenge and _utc(challenge.expires_at) <= now
                ),
            ), 401

        if used_backup_code:
            used_backup_code.used_at = utc_now()
        if challenge:
            challenge.consumed_at = now
        _clear_pending_2fa()
        return _login_response(user)
    return render_template(
        "2fa_verify.html",
        email_address=user.email,
        email_failed=session.get("pending_2fa_email_failed", False),
        smtp_not_configured=session.get(
            "pending_2fa_email_configuration_missing", False
        ),
        totp_available=user.is_2fa_enabled,
        email_expired=bool(
            challenge and _utc(challenge.expires_at) <= utc_now()
        ),
    )


@auth.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = g.current_user
    if user.is_2fa_enabled:
        flash("Ikki bosqichli tasdiqlash allaqachon yoqilgan.", "info")
        return redirect(url_for("rbac.dashboard"))
    if not user.totp_secret:
        user.totp_secret = pyotp.random_base32()
        db.session.commit()

    recovery_codes = None
    error = None
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if not (
            code.isdigit()
            and len(code) == 6
            and pyotp.TOTP(user.totp_secret).verify(code, valid_window=1)
        ):
            error = "Tasdiqlash kodi noto'g'ri."
        else:
            user.is_2fa_enabled = True
            recovery_codes = [secrets.token_hex(5).upper() for _ in range(5)]
            user.backup_codes.clear()
            for backup_code in recovery_codes:
                user.backup_codes.append(
                    BackupCode(code_hash=_token_hash(backup_code))
                )
            _audit("two_factor_enabled", "success", user=user)
            db.session.commit()
            flash(
                "Ikki bosqichli tasdiqlash yoqildi. "
                "Zaxira kodlarini xavfsiz joyda saqlang.",
                "success",
            )

    provisioning_uri = pyotp.TOTP(user.totp_secret).provisioning_uri(
        name=user.email, issuer_name="Poliklinika"
    )
    qr_image = qrcode.make(provisioning_uri)
    image_buffer = io.BytesIO()
    qr_image.save(image_buffer, format="PNG")
    qr_data_uri = "data:image/png;base64," + base64.b64encode(
        image_buffer.getvalue()
    ).decode("ascii")
    return render_template(
        "2fa_setup.html",
        secret=user.totp_secret,
        qr_data_uri=qr_data_uri,
        recovery_codes=recovery_codes,
        error=error,
    )


@auth.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    reset_url = None
    if request.method == "POST":
        reset_request_count = _ip_attempt_count(
            ("password_reset_request",),
            request.remote_addr,
        )
        if reset_request_count >= IP_RESET_REQUEST_LIMIT:
            _audit("ip_password_reset_rate_limit", "limited")
            db.session.commit()
            return render_template(
                "forgot_password.html",
                reset_url=None,
                error="Juda ko'p so'rov yuborildi. Keyinroq urinib ko'ring.",
            ), 429
        email = _normalize_email(request.form.get("email"))
        user = None
        if email:
            user = db.session.execute(
                db.select(User).where(User.email == email)
            ).scalar_one_or_none()

        raw_token = secrets.token_urlsafe(32)
        if user:
            now = utc_now()
            db.session.query(PasswordResetToken).filter_by(
                user_id=user.id, used_at=None
            ).update({"used_at": now})
            db.session.add(
                PasswordResetToken(
                    user_id=user.id,
                    token_hash=_token_hash(raw_token),
                    created_at=now,
                    expires_at=now + RESET_TOKEN_LIFETIME,
                )
            )
        _audit("password_reset_request", "accepted", user=user)
        _audit("password_reset_requested", "accepted", user=user)
        db.session.commit()

        expose_test_link = current_app.testing or (
            current_app.debug and current_app.config["EXPOSE_RESET_LINKS"]
        )
        if expose_test_link:
            reset_url = url_for(
                "auth.reset_password", token=raw_token
            )
            print("Password reset test link: " + reset_url, flush=True)
        elif user:
            try:
                reset_link = url_for(
                    "auth.reset_password",
                    token=raw_token,
                    _external=True,
                )
                _send_email(
                    user.email,
                    "Poliklinika parolini tiklash",
                    "Parolingizni tiklash havolasi:\n{}\n"
                    "Havola 15 daqiqada eskiradi.".format(reset_link),
                )
                db.session.add(
                    AuditLog(
                        user_id=user.id,
                        action="password_reset_email",
                        status="success",
                        ip_address=request.remote_addr,
                    )
                )
                db.session.commit()
            except EmailDeliveryError as error:
                db.session.add(
                    AuditLog(
                        user_id=user.id,
                        action="password_reset_email",
                        status="failed",
                        ip_address=request.remote_addr,
                        details=str(error),
                    )
                )
                db.session.commit()
                current_app.logger.error("Password reset email failed: %s", error)
    return render_template("forgot_password.html", reset_url=reset_url)


@auth.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    token = request.values.get("token", "")
    reset_record = None
    if token:
        reset_record = db.session.execute(
            db.select(PasswordResetToken).where(
                PasswordResetToken.token_hash == _token_hash(token),
                PasswordResetToken.used_at.is_(None),
            )
        ).scalar_one_or_none()
    now = utc_now()
    valid_token = bool(reset_record and _utc(reset_record.expires_at) > now)

    if request.method == "POST":
        password = request.form.get("password", "")
        error = _password_error(password)
        if not valid_token:
            error = "Tiklash havolasi yaroqsiz yoki muddati o'tgan."
        if error:
            return render_template(
                "reset_password.html", token=token, error=error
            ), 400

        user = reset_record.user
        user.password_hash = password_hasher.hash(password)
        user.failed_attempts = 0
        user.locked_until = None
        reset_record.used_at = now
        db.session.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        ).update({"used_at": now})
        db.session.query(UserSession).filter(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        ).update({"revoked_at": now})
        _audit("password_reset", "success", user=user)
        db.session.commit()
        flash("Parol yangilandi. Yangi parol bilan tizimga kiring.", "success")
        return redirect(url_for("auth.login"))

    if not valid_token:
        return render_template(
            "reset_password.html",
            token=token,
            error="Tiklash havolasi yaroqsiz yoki muddati o'tgan.",
        ), 400
    return render_template("reset_password.html", token=token)


@auth.route("/logout", methods=["POST"])
@login_required
def logout():
    auth_session = g.auth_session
    auth_session.revoked_at = utc_now()
    _audit("logout", "success", user=g.current_user)
    db.session.commit()
    response = make_response(redirect(url_for("auth.login")))
    response.delete_cookie(AUTH_COOKIE_NAME, path="/", samesite="Lax")
    return response


@auth.route("/logout-all", methods=["POST"])
@login_required
def logout_all():
    now = utc_now()
    db.session.query(UserSession).filter(
        UserSession.user_id == g.current_user.id,
        UserSession.revoked_at.is_(None),
    ).update({"revoked_at": now})
    _audit("logout_all", "success", user=g.current_user)
    db.session.commit()
    response = make_response(redirect(url_for("auth.login")))
    response.delete_cookie(AUTH_COOKIE_NAME, path="/", samesite="Lax")
    return response


def register_auth(app):
    app.register_blueprint(auth)

    @app.context_processor
    def inject_auth_context():
        return {
            "csrf_token": _csrf_token,
            "current_user": g.get("current_user"),
        }

    @app.before_request
    def enforce_csrf_and_load_auth_session():
        g.current_user = None
        g.auth_session = None
        g.clear_auth_cookie = False
        if request.method == "POST":
            submitted = request.form.get("_csrf_token", "")
            expected = session.get("_csrf_token", "")
            if not submitted or not expected or not secrets.compare_digest(
                submitted, expected
            ):
                _audit(
                    "ACCESS_DENIED",
                    "denied",
                    details="csrf_validation_failed",
                )
                db.session.commit()
                abort(400, description="CSRF token is missing or invalid.")

        token = request.cookies.get(AUTH_COOKIE_NAME)
        if not token:
            return
        auth_session = db.session.execute(
            db.select(UserSession).where(
                UserSession.session_token_hash == _token_hash(token)
            )
        ).scalar_one_or_none()
        if auth_session is None or auth_session.revoked_at is not None:
            g.clear_auth_cookie = True
            return

        now = utc_now()
        if (
            _utc(auth_session.expires_at) <= now
            or now - _utc(auth_session.last_activity_at) >= SESSION_IDLE_TIMEOUT
        ):
            auth_session.revoked_at = now
            db.session.commit()
            g.clear_auth_cookie = True
            return
        auth_session.last_activity_at = now
        g.auth_session = auth_session
        g.current_user = db.session.get(User, auth_session.user_id)
        db.session.commit()

    @app.after_request
    def clear_revoked_auth_cookie(response):
        if getattr(g, "clear_auth_cookie", False):
            response.delete_cookie(AUTH_COOKIE_NAME, path="/", samesite="Lax")
        if getattr(g, "clear_google_flow_cookie", False):
            response.delete_cookie(
                GOOGLE_FLOW_COOKIE_NAME, path="/", samesite="Lax"
            )
        sensitive_page = (
            request.path in {
                "/dashboard",
                "/forgot-password",
                "/reset-password",
                "/auth/google/callback",
            }
            or request.path.startswith("/records/")
            or request.path.startswith("/admin")
        )
        if sensitive_page:
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

