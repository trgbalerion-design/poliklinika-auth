import math
import re
from datetime import timedelta, timezone
from functools import wraps

from flask import (
    Blueprint,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from auth import (
    AUTH_COOKIE_NAME,
    SESSION_IDLE_TIMEOUT,
    _normalize_email,
    _password_error,
    password_hasher,
)
from models import (
    AuditLog,
    BreakGlassGrant,
    MedicalRecord,
    PatientDoctorAssignment,
    Role,
    User,
    UserSession,
    db,
    utc_now,
)

rbac = Blueprint("rbac", __name__)
BREAK_GLASS_DURATION = timedelta(minutes=15)
ROLE_NAMES = {"bemor", "shifokor", "hamshira", "registrator", "admin"}


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _role_names(user):
    return {role.name for role in user.roles}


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


def _deny(target, details, status_code=403):
    _audit(
        "ACCESS_DENIED",
        "denied",
        user=g.get("current_user"),
        target=target or request.path,
        details=details,
    )
    db.session.commit()
    return "Forbidden", status_code


def roles_required(*required_roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = g.get("current_user")
            if user is None:
                return _deny(request.path, "authentication_required")
            if not _role_names(user).intersection(required_roles):
                return _deny(
                    request.path,
                    "required_roles=" + ",".join(sorted(required_roles)),
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


def _doctor_is_assigned(record, doctor):
    if record.doctor_id != doctor.id:
        return False
    return (
        db.session.execute(
            db.select(PatientDoctorAssignment.id).where(
                PatientDoctorAssignment.patient_id == record.patient_id,
                PatientDoctorAssignment.doctor_id == doctor.id,
                PatientDoctorAssignment.is_active.is_(True),
            )
        ).scalar_one_or_none()
        is not None
    )


def _active_break_glass_grant(record, doctor):
    now = utc_now()
    grants = db.session.execute(
        db.select(BreakGlassGrant)
        .where(
            BreakGlassGrant.user_id == doctor.id,
            BreakGlassGrant.medical_record_id == record.id,
            BreakGlassGrant.expires_at > now,
        )
        .order_by(BreakGlassGrant.created_at.desc())
    ).scalars()
    return next(grants, None)


def _record_view_mode(record, user):
    roles = _role_names(user)
    if "bemor" in roles and record.patient_id == user.id:
        return "patient", None
    if "shifokor" in roles:
        if _doctor_is_assigned(record, user):
            return "doctor", None
        grant = _active_break_glass_grant(record, user)
        if grant:
            return "break_glass", grant
        return None, None
    if "hamshira" in roles:
        return "nurse", None
    if "registrator" in roles:
        return "registrator", None
    return None, None


def _record_denied(record_id, reason, offer_break_glass=False):
    target = "medical_record:" + str(record_id)
    _audit(
        "ACCESS_DENIED",
        "denied",
        user=g.get("current_user"),
        target=target,
        details=reason,
    )
    db.session.commit()
    if offer_break_glass:
        return (
            render_template(
                "record_detail.html",
                denied=True,
                record_id=record_id,
                can_break_glass=True,
            ),
            403,
        )
    return "Forbidden", 403


def _valid_patient_and_doctor(patient_id, doctor_id):
    patient = db.session.get(User, patient_id)
    doctor = db.session.get(User, doctor_id)
    if (
        patient is None
        or doctor is None
        or "bemor" not in _role_names(patient)
        or "shifokor" not in _role_names(doctor)
    ):
        return None, None
    return patient, doctor


def _assign_patient(patient_id, doctor_id, assigned_by):
    now = utc_now()
    active_assignments = db.session.execute(
        db.select(PatientDoctorAssignment).where(
            PatientDoctorAssignment.patient_id == patient_id,
            PatientDoctorAssignment.is_active.is_(True),
        )
    ).scalars()
    for assignment in active_assignments:
        if assignment.doctor_id != doctor_id:
            assignment.is_active = False

    assignment = db.session.execute(
        db.select(PatientDoctorAssignment).where(
            PatientDoctorAssignment.patient_id == patient_id,
            PatientDoctorAssignment.doctor_id == doctor_id,
        )
    ).scalar_one_or_none()
    if assignment is None:
        assignment = PatientDoctorAssignment(
            patient_id=patient_id,
            doctor_id=doctor_id,
            assigned_by=assigned_by.id,
            assigned_at=now,
            is_active=True,
        )
        db.session.add(assignment)
    else:
        assignment.assigned_by = assigned_by.id
        assignment.assigned_at = now
        assignment.is_active = True
    return assignment


def _parse_vitals():
    blood_pressure = request.form.get("blood_pressure", "").strip()
    temperature = request.form.get("temperature_c", "").strip()
    if not blood_pressure and not temperature:
        return None, "Kamida bitta ko'rsatkichni kiriting."
    if blood_pressure and not re.fullmatch(r"\d{2,3}/\d{2,3}", blood_pressure):
        return None, "Qon bosimini masalan 120/80 shaklida kiriting."

    temperature_value = None
    if temperature:
        try:
            temperature_value = float(temperature)
        except ValueError:
            return None, "Harorat son bo'lishi kerak."
        if not math.isfinite(temperature_value) or not 25 <= temperature_value <= 45:
            return None, "Harorat 25 dan 45 °C gacha bo'lishi kerak."

    return {
        "blood_pressure": blood_pressure or None,
        "temperature_c": temperature_value,
    }, None


@rbac.get("/dashboard")
@roles_required("bemor", "shifokor", "hamshira", "registrator", "admin")
def dashboard():
    user = g.current_user
    roles = _role_names(user)
    data = {
        "roles": roles,
        "records": [],
        "assigned_patients": [],
        "patients": [],
        "doctors": [],
    }

    if "bemor" in roles:
        data["patient_records"] = db.session.execute(
            db.select(MedicalRecord)
            .where(MedicalRecord.patient_id == user.id)
            .order_by(MedicalRecord.created_at.desc())
        ).scalars().all()
    if "shifokor" in roles:
        assignments = db.session.execute(
            db.select(PatientDoctorAssignment)
            .where(
                PatientDoctorAssignment.doctor_id == user.id,
                PatientDoctorAssignment.is_active.is_(True),
            )
            .order_by(PatientDoctorAssignment.assigned_at.desc())
        ).scalars()
        data["assigned_patients"] = [assignment.patient for assignment in assignments]
        data["records"] = db.session.execute(
            db.select(MedicalRecord)
            .join(
                PatientDoctorAssignment,
                (PatientDoctorAssignment.patient_id == MedicalRecord.patient_id)
                & (PatientDoctorAssignment.doctor_id == user.id)
                & (PatientDoctorAssignment.is_active.is_(True)),
            )
            .where(MedicalRecord.doctor_id == user.id)
            .order_by(MedicalRecord.created_at.desc())
        ).scalars().all()
    if "hamshira" in roles:
        data["nurse_records"] = db.session.execute(
            db.select(MedicalRecord).order_by(MedicalRecord.created_at.desc()).limit(100)
        ).scalars().all()
    if "registrator" in roles:
        data["patients"] = db.session.execute(
            db.select(User).where(User.roles.any(Role.name == "bemor")).order_by(User.email)
        ).scalars().all()
        data["doctors"] = db.session.execute(
            db.select(User).where(User.roles.any(Role.name == "shifokor")).order_by(User.email)
        ).scalars().all()
        data["registrator_records"] = db.session.execute(
            db.select(MedicalRecord).order_by(MedicalRecord.created_at.desc()).limit(100)
        ).scalars().all()

    return render_template("dashboard.html", **data)


@rbac.get("/records/<int:record_id>")
@roles_required("bemor", "shifokor", "hamshira", "registrator")
def record_detail(record_id):
    record = db.session.get(MedicalRecord, record_id)
    roles = _role_names(g.current_user)
    if record is None:
        return _record_denied(
            record_id,
            "record_unavailable",
            offer_break_glass="shifokor" in roles,
        )
    mode, grant = _record_view_mode(record, g.current_user)
    if mode is None:
        return _record_denied(
            record_id,
            "doctor_not_assigned_or_patient_not_owner",
            offer_break_glass="shifokor" in roles,
        )
    return render_template(
        "record_detail.html",
        record=record,
        mode=mode,
        grant=grant,
        denied=False,
        can_break_glass=False,
    )


@rbac.post("/records/<int:record_id>")
@roles_required("shifokor", "hamshira")
def update_record(record_id):
    record = db.session.get(MedicalRecord, record_id)
    if record is None:
        return _record_denied(record_id, "record_unavailable")
    user = g.current_user
    roles = _role_names(user)

    if "shifokor" in roles:
        if not _doctor_is_assigned(record, user):
            return _record_denied(
                record_id,
                "doctor_not_assigned_or_role_cannot_edit",
            )
        diagnosis = request.form.get("diagnosis", "").strip()
        if not diagnosis:
            _audit(
                "RECORD_UPDATE_REJECTED",
                "failed",
                user=user,
                target="medical_record:" + str(record.id),
                details="diagnosis_required",
            )
            db.session.commit()
            return (
                render_template(
                    "record_detail.html",
                    record=record,
                    mode="doctor",
                    grant=None,
                    denied=False,
                    can_break_glass=False,
                    error="Tashxis bo'sh bo'lishi mumkin emas.",
                ),
                400,
            )
        record.diagnosis = diagnosis
        record.prescriptions = request.form.get("prescriptions", "").strip() or None
        _audit(
            "RECORD_UPDATE",
            "success",
            user=user,
            target="medical_record:" + str(record.id),
        )
    elif "hamshira" in roles:
        vitals, error = _parse_vitals()
        if error:
            _audit(
                "VITALS_UPDATE_REJECTED",
                "failed",
                user=user,
                target="medical_record:" + str(record.id),
                details=error,
            )
            db.session.commit()
            return (
                render_template(
                    "record_detail.html",
                    record=record,
                    mode="nurse",
                    grant=None,
                    denied=False,
                    can_break_glass=False,
                    error=error,
                ),
                400,
            )
        record.vitals = vitals
        _audit(
            "VITALS_UPDATE",
            "success",
            user=user,
            target="medical_record:" + str(record.id),
        )
    else:
        return _record_denied(
            record_id,
            "doctor_not_assigned_or_role_cannot_edit",
        )

    db.session.commit()
    flash("Tibbiy karta yangilandi.", "success")
    return redirect(url_for("rbac.record_detail", record_id=record.id))


@rbac.route("/records/new", methods=["POST"])
@roles_required("registrator")
def create_record():
    try:
        patient_id = int(request.form.get("patient_id", ""))
        doctor_id = int(request.form.get("doctor_id", ""))
    except ValueError:
        return _deny("medical_record:new", "invalid_patient_or_doctor")

    patient, doctor = _valid_patient_and_doctor(patient_id, doctor_id)
    if patient is None:
        return _deny("medical_record:new", "invalid_patient_or_doctor")

    _assign_patient(patient.id, doctor.id, g.current_user)
    record = MedicalRecord(
        patient_id=patient.id,
        doctor_id=doctor.id,
        diagnosis="",
    )
    db.session.add(record)
    db.session.flush()
    _audit(
        "RECORD_CREATE",
        "success",
        user=g.current_user,
        target="medical_record:" + str(record.id),
    )
    _audit(
        "PATIENT_ASSIGNMENT",
        "success",
        user=g.current_user,
        target="patient:" + str(patient.id),
        details="doctor_id=" + str(doctor.id),
    )
    db.session.commit()
    flash("Yangi tibbiy karta ochildi.", "success")
    return redirect(url_for("rbac.record_detail", record_id=record.id))


@rbac.post("/assignments")
@roles_required("registrator")
def assign_patient():
    try:
        patient_id = int(request.form.get("patient_id", ""))
        doctor_id = int(request.form.get("doctor_id", ""))
    except ValueError:
        return _deny("patient_assignment", "invalid_patient_or_doctor")

    patient, doctor = _valid_patient_and_doctor(patient_id, doctor_id)
    if patient is None:
        return _deny("patient_assignment", "invalid_patient_or_doctor")
    _assign_patient(patient.id, doctor.id, g.current_user)
    _audit(
        "PATIENT_ASSIGNMENT",
        "success",
        user=g.current_user,
        target="patient:" + str(patient.id),
        details="doctor_id=" + str(doctor.id),
    )
    db.session.commit()
    flash("Bemor shifokorga biriktirildi.", "success")
    return redirect(url_for("rbac.dashboard"))


@rbac.route("/records/<int:record_id>/break-glass", methods=["GET", "POST"])
@roles_required("shifokor")
def break_glass(record_id):
    record = db.session.get(MedicalRecord, record_id)
    if record is None:
        return _deny("medical_record:" + str(record_id), "record_unavailable")
    doctor = g.current_user
    if _doctor_is_assigned(record, doctor):
        return redirect(url_for("rbac.record_detail", record_id=record.id))

    if request.method == "POST":
        reason = request.form.get("reason", "").strip()
        if len(reason) < 10 or len(reason) > 2000:
            _audit(
                "ACCESS_DENIED",
                "denied",
                user=doctor,
                target="medical_record:" + str(record.id),
                details="break_glass_reason_required",
            )
            db.session.commit()
            return (
                render_template(
                    "break_glass.html",
                    record_id=record.id,
                    error="Sabab 10 dan 2000 tagacha belgidan iborat bo'lishi kerak.",
                ),
                403,
            )

        now = utc_now()
        grant = BreakGlassGrant(
            user_id=doctor.id,
            medical_record_id=record.id,
            reason=reason,
            ip_address=request.remote_addr,
            created_at=now,
            expires_at=now + BREAK_GLASS_DURATION,
        )
        db.session.add(grant)
        _audit(
            "BREAK_GLASS_ACCESS",
            "success",
            user=doctor,
            target=(
                "patient:"
                + str(record.patient_id)
                + ";medical_record:"
                + str(record.id)
            ),
            details=reason,
        )
        db.session.commit()
        flash("Favqulodda o'qish ruxsati 15 daqiqaga berildi.", "warning")
        return redirect(url_for("rbac.record_detail", record_id=record.id))

    return render_template("break_glass.html", record_id=record.id, error=None)


@rbac.get("/admin")
@roles_required("admin")
def admin_panel():
    users = db.session.execute(
        db.select(User).order_by(User.email)
    ).scalars().all()
    roles = db.session.execute(
        db.select(Role).order_by(Role.name)
    ).scalars().all()
    now = utc_now()
    all_sessions = db.session.execute(
        db.select(UserSession)
        .where(
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        .order_by(UserSession.created_at.desc())
    ).scalars()
    active_sessions = [
        auth_session
        for auth_session in all_sessions
        if now - _utc(auth_session.last_activity_at) < SESSION_IDLE_TIMEOUT
    ]
    audit_logs = db.session.execute(
        db.select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(100)
    ).scalars()
    login_history = db.session.execute(
        db.select(AuditLog)
        .where(
            AuditLog.action == "login",
            AuditLog.status == "success",
        )
        .order_by(AuditLog.timestamp.desc())
        .limit(100)
    ).scalars().all()
    return render_template(
        "admin_panel.html",
        users=users,
        roles=roles,
        active_sessions=active_sessions,
        audit_logs=audit_logs,
        login_history=login_history,
    )


@rbac.post("/admin/users")
@roles_required("admin")
def create_admin_user():
    email = _normalize_email(request.form.get("email"))
    password = request.form.get("password", "")
    display_name = request.form.get("display_name", "").strip()[:120]
    requested_roles = set(request.form.getlist("roles"))

    if not email:
        flash("To'g'ri email manzilini kiriting.", "danger")
        return redirect(url_for("rbac.admin_panel"))
    password_error = _password_error(password)
    if password_error:
        flash(password_error, "danger")
        return redirect(url_for("rbac.admin_panel"))
    if not requested_roles or not requested_roles.issubset(ROLE_NAMES):
        flash("Kamida bitta mavjud rolni tanlang.", "danger")
        return redirect(url_for("rbac.admin_panel"))
    if db.session.execute(
        db.select(User.id).where(User.email == email)
    ).scalar_one_or_none():
        flash("Bu email bilan foydalanuvchi allaqachon mavjud.", "danger")
        return redirect(url_for("rbac.admin_panel"))

    role_rows = db.session.execute(
        db.select(Role).where(Role.name.in_(requested_roles))
    ).scalars().all()
    if {role.name for role in role_rows} != requested_roles:
        flash("Tanlangan rollarni topib bo'lmadi.", "danger")
        return redirect(url_for("rbac.admin_panel"))

    user = User(
        email=email,
        display_name=display_name or None,
        password_hash=password_hasher.hash(password),
    )
    user.roles = role_rows
    db.session.add(user)
    db.session.flush()
    _audit(
        "USER_CREATE",
        "success",
        user=g.current_user,
        target="user:" + str(user.id),
        details="roles=" + ",".join(sorted(requested_roles)),
    )
    db.session.commit()
    flash("Foydalanuvchi yaratildi.", "success")
    return redirect(url_for("rbac.admin_panel"))


@rbac.post("/admin/users/<int:user_id>/roles")
@roles_required("admin")
def update_user_roles(user_id):
    user = db.session.get(User, user_id)
    if user is None:
        return _deny("user:" + str(user_id), "user_not_found")
    if user.id == g.current_user.id:
        return _deny("user:" + str(user_id), "admin_cannot_change_own_roles")

    requested_roles = set(request.form.getlist("roles"))
    if not requested_roles.issubset(ROLE_NAMES):
        return _deny("user:" + str(user_id), "unknown_role")
    role_rows = db.session.execute(
        db.select(Role).where(Role.name.in_(requested_roles))
    ).scalars().all()
    if {role.name for role in role_rows} != requested_roles:
        return _deny("user:" + str(user_id), "unknown_role")

    old_roles = sorted(_role_names(user))
    new_roles = sorted(requested_roles)
    if old_roles != new_roles:
        user.roles = role_rows
        _audit(
            "ROLE_CHANGE",
            "success",
            user=g.current_user,
            target="user:" + str(user.id),
            details="roles=" + ",".join(new_roles),
        )
        db.session.commit()
        flash("Foydalanuvchi rollari yangilandi.", "success")
    else:
        flash("Rollar o'zgarmadi.", "info")
    return redirect(url_for("rbac.admin_panel"))


@rbac.post("/admin/sessions/<int:session_id>/revoke")
@roles_required("admin")
def revoke_session(session_id):
    auth_session = db.session.get(UserSession, session_id)
    if auth_session is None or auth_session.revoked_at is not None:
        return _deny("session:" + str(session_id), "session_unavailable")

    auth_session.revoked_at = utc_now()
    _audit(
        "SESSION_REVOKE",
        "success",
        user=g.current_user,
        target="session:" + str(auth_session.id),
        details="owner_user_id=" + str(auth_session.user_id),
    )
    revoke_current_cookie = (
        g.auth_session is not None and g.auth_session.id == auth_session.id
    )
    db.session.commit()
    flash("Sessiya bekor qilindi.", "success")
    response = make_response(redirect(url_for("rbac.admin_panel")))
    if revoke_current_cookie:
        response.delete_cookie(AUTH_COOKIE_NAME, path="/", samesite="Lax")
    return response


def register_rbac(app):
    app.register_blueprint(rbac)
