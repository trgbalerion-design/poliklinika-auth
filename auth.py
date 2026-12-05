import base64
import hashlib
import io
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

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

from models import (
    AuditLog,
    BackupCode,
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
LOCKOUT_DURATION = timedelta(minutes=5)
MAX_FAILED_ATTEMPTS = 5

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
    response = make_response(redirect(url_for("index")))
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


@auth.route("/register", methods=["GET", "POST"])
def register():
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
        user = User(email=email, password_hash=password_hasher.hash(password))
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

        if user.is_2fa_enabled and user.totp_secret:
            session["pending_2fa_user_id"] = user.id
            return redirect(url_for("auth.verify_2fa"))
        return _login_response(user)
    return render_template("login.html")


@auth.route("/2fa/verify", methods=["GET", "POST"])
def verify_2fa():
    user_id = session.get("pending_2fa_user_id")
    user = db.session.get(User, user_id) if user_id else None
    if user is None:
        session.pop("pending_2fa_user_id", None)
        flash("Avval tizimga kirishni boshlang.", "warning")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        valid = bool(
            user.totp_secret
            and code.isdigit()
            and len(code) == 6
            and pyotp.TOTP(user.totp_secret).verify(code, valid_window=1)
        )
        used_backup_code = None
        if not valid:
            normalized_code = code.replace(" ", "").upper()
            if normalized_code:
                used_backup_code = db.session.execute(
                    db.select(BackupCode).where(
                        BackupCode.user_id == user.id,
                        BackupCode.code_hash == _token_hash(normalized_code),
                        BackupCode.used_at.is_(None),
                    )
                ).scalar_one_or_none()
                valid = used_backup_code is not None
        if not valid:
            _record_failure(user, action="two_factor_failed")
            flash("Kod noto'g'ri yoki muddati o'tgan.", "danger")
            return render_template("2fa_verify.html"), 401

        if used_backup_code:
            used_backup_code.used_at = utc_now()
        session.pop("pending_2fa_user_id", None)
        return _login_response(user)
    return render_template("2fa_verify.html")


@auth.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = g.current_user
    if user.is_2fa_enabled:
        flash("Ikki bosqichli tasdiqlash allaqachon yoqilgan.", "info")
        return redirect(url_for("index"))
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
        if request.path in {"/forgot-password", "/reset-password"}:
            response.headers["Cache-Control"] = "no-store"
        if request.path == "/reset-password":
            response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

