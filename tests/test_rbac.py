import hashlib
import re
import unittest
from datetime import timedelta

from app import create_app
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


class RBACTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "rbac-test-key",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "SESSION_COOKIE_SECURE": False,
            }
        )

    def _new_user(self, email, role_names):
        user = User(email=email, password_hash="test-password-hash")
        for role_name in role_names:
            role = db.session.execute(
                db.select(Role).where(Role.name == role_name)
            ).scalar_one()
            user.roles.append(role)
        db.session.add(user)
        db.session.flush()
        return user

    def _authenticated_client(self, user_id):
        raw_token = "test-session-token-" + str(user_id)
        now = utc_now()
        db.session.add(
            UserSession(
                user_id=user_id,
                session_token_hash=hashlib.sha256(
                    raw_token.encode("utf-8")
                ).hexdigest(),
                created_at=now,
                last_activity_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        db.session.commit()
        client = self.app.test_client()
        client.set_cookie("poliklinika_session", raw_token)
        return client

    @staticmethod
    def _csrf(response):
        match = re.search(
            r'name="_csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        if not match:
            raise AssertionError("CSRF token not found in rendered form")
        return match.group(1)

    def test_doctor_idor_denial_and_audited_break_glass_read(self):
        with self.app.app_context():
            doctor = self._new_user("doctor1@example.com", ["shifokor"])
            other_doctor = self._new_user(
                "doctor2@example.com", ["shifokor"]
            )
            patient = self._new_user("patient@example.com", ["bemor"])
            record = MedicalRecord(
                patient_id=patient.id,
                doctor_id=other_doctor.id,
                diagnosis="restricted diagnosis",
            )
            db.session.add(record)
            db.session.flush()
            db.session.add(
                PatientDoctorAssignment(
                    patient_id=patient.id,
                    doctor_id=other_doctor.id,
                    assigned_by=other_doctor.id,
                    is_active=True,
                )
            )
            db.session.commit()
            doctor_id = doctor.id
            patient_id = patient.id
            record_id = record.id
            client = self._authenticated_client(doctor_id)

        response = client.get("/records/" + str(record_id))
        self.assertEqual(response.status_code, 403)
        self.assertIn("Break-glass", response.get_data(as_text=True))
        with self.app.app_context():
            denial = db.session.execute(
                db.select(AuditLog).where(AuditLog.action == "ACCESS_DENIED")
            ).scalar_one()
            self.assertEqual(denial.user_id, doctor_id)
            self.assertEqual(denial.target_resource, "medical_record:" + str(record_id))

        page = client.get("/records/" + str(record_id) + "/break-glass")
        short_reason_response = client.post(
            "/records/" + str(record_id) + "/break-glass",
            data={"_csrf_token": self._csrf(page), "reason": "urgent"},
        )
        self.assertEqual(short_reason_response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(BreakGlassGrant.id))
                ),
                0,
            )

        page = client.get("/records/" + str(record_id) + "/break-glass")
        reason = "Emergency treatment required"
        grant_response = client.post(
            "/records/" + str(record_id) + "/break-glass",
            data={"_csrf_token": self._csrf(page), "reason": reason},
        )
        self.assertEqual(grant_response.status_code, 302)
        record_response = client.get("/records/" + str(record_id))
        self.assertEqual(record_response.status_code, 200)
        self.assertIn("restricted diagnosis", record_response.get_data(as_text=True))
        self.assertIn("faqat o'qish", record_response.get_data(as_text=True))
        denied_edit = client.post(
            "/records/" + str(record_id),
            data={
                "_csrf_token": self._csrf(record_response),
                "diagnosis": "unauthorized edit",
                "prescriptions": "unauthorized edit",
            },
        )
        self.assertEqual(denied_edit.status_code, 403)
        with self.app.app_context():
            grant = db.session.execute(
                db.select(BreakGlassGrant)
            ).scalar_one()
            audit = db.session.execute(
                db.select(AuditLog).where(
                    AuditLog.action == "BREAK_GLASS_ACCESS"
                )
            ).scalar_one()
            self.assertEqual(grant.reason, reason)
            self.assertEqual(grant.user_id, doctor_id)
            self.assertEqual(audit.user_id, doctor_id)
            self.assertEqual(
                audit.target_resource,
                "patient:" + str(patient_id) + ";medical_record:" + str(record_id),
            )
            self.assertEqual(audit.ip_address, "127.0.0.1")
            self.assertEqual(audit.details, reason)
            self.assertAlmostEqual(
                (grant.expires_at - grant.created_at).total_seconds(),
                900,
                delta=2,
            )
            record = db.session.get(MedicalRecord, record_id)
            self.assertEqual(record.diagnosis, "restricted diagnosis")
            grant.expires_at = utc_now() - timedelta(seconds=1)
            db.session.commit()
        expired_access = client.get("/records/" + str(record_id))
        self.assertEqual(expired_access.status_code, 403)

    def test_nurse_can_change_vitals_but_not_diagnosis(self):
        with self.app.app_context():
            doctor = self._new_user("doctor@example.com", ["shifokor"])
            nurse = self._new_user("nurse@example.com", ["hamshira"])
            patient = self._new_user("patient@example.com", ["bemor"])
            record = MedicalRecord(
                patient_id=patient.id,
                doctor_id=doctor.id,
                diagnosis="doctor-only diagnosis",
            )
            db.session.add(record)
            db.session.flush()
            db.session.add(
                PatientDoctorAssignment(
                    patient_id=patient.id,
                    doctor_id=doctor.id,
                    assigned_by=doctor.id,
                    is_active=True,
                )
            )
            db.session.commit()
            record_id = record.id
            client = self._authenticated_client(nurse.id)

        page = client.get("/records/" + str(record_id))
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("doctor-only diagnosis", page.get_data(as_text=True))
        response = client.post(
            "/records/" + str(record_id),
            data={
                "_csrf_token": self._csrf(page),
                "diagnosis": "malicious diagnosis change",
                "prescriptions": "malicious prescription change",
                "blood_pressure": "120/80",
                "temperature_c": "36.7",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            updated = db.session.get(MedicalRecord, record_id)
            self.assertEqual(updated.diagnosis, "doctor-only diagnosis")
            self.assertEqual(updated.vitals["blood_pressure"], "120/80")
            self.assertEqual(updated.vitals["temperature_c"], 36.7)

    def test_admin_can_create_user_and_non_admin_is_denied(self):
        with self.app.app_context():
            admin = self._new_user("admin@example.com", ["admin"])
            patient = self._new_user("patient@example.com", ["bemor"])
            admin_id = admin.id
            patient_id = patient.id
            admin_client = self._authenticated_client(admin_id)
            patient_client = self._authenticated_client(patient_id)

        page = admin_client.get("/admin")
        response = admin_client.post(
            "/admin/users",
            data={
                "_csrf_token": self._csrf(page),
                "display_name": "Yangi Bemor",
                "email": "new-user@example.com",
                "password": "AnotherCorrectHorse!",
                "roles": "bemor",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = db.session.execute(
                db.select(User).where(User.email == "new-user@example.com")
            ).scalar_one()
            self.assertEqual({role.name for role in user.roles}, {"bemor"})
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(AuditLog.id)).where(
                        AuditLog.action == "USER_CREATE",
                        AuditLog.status == "success",
                    )
                ),
                1,
            )

        denied_page = patient_client.get("/forgot-password")
        denied = patient_client.post(
            "/admin/users",
            data={
                "_csrf_token": self._csrf(denied_page),
                "email": "forbidden@example.com",
                "password": "AnotherCorrectHorse!",
                "roles": "admin",
            },
        )
        self.assertEqual(denied.status_code, 403)
        with self.app.app_context():
            forbidden = db.session.execute(
                db.select(User).where(User.email == "forbidden@example.com")
            ).scalar_one_or_none()
            self.assertIsNone(forbidden)

    def test_admin_create_rejects_unknown_role_duplicate_and_weak_password(self):
        with self.app.app_context():
            admin = self._new_user("admin@example.com", ["admin"])
            existing = self._new_user("existing@example.com", ["bemor"])
            client = self._authenticated_client(admin.id)

        page = client.get("/admin")

        unknown_role = client.post(
            "/admin/users",
            data={
                "_csrf_token": self._csrf(page),
                "email": "unknown-role@example.com",
                "password": "AnotherCorrectHorse!",
                "roles": "superadmin",
            },
        )
        self.assertEqual(unknown_role.status_code, 302)

        weak_page = client.get("/admin")
        weak = client.post(
            "/admin/users",
            data={
                "_csrf_token": self._csrf(weak_page),
                "email": "weak@example.com",
                "password": "short",
                "roles": "bemor",
            },
        )
        self.assertEqual(weak.status_code, 302)

        duplicate_page = client.get("/admin")
        duplicate = client.post(
            "/admin/users",
            data={
                "_csrf_token": self._csrf(duplicate_page),
                "email": "existing@example.com",
                "password": "AnotherCorrectHorse!",
                "roles": "bemor",
            },
        )
        self.assertEqual(duplicate.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(
                db.session.execute(
                    db.select(User).where(User.email == "unknown-role@example.com")
                ).scalar_one_or_none()
            )
            self.assertIsNone(
                db.session.execute(
                    db.select(User).where(User.email == "weak@example.com")
                ).scalar_one_or_none()
            )
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(User.id)).where(
                        User.email == "existing@example.com"
                    )
                ),
                1,
            )

    def test_admin_cannot_change_own_roles_but_can_change_another_user(self):
        with self.app.app_context():
            admin = self._new_user("admin@example.com", ["admin"])
            patient = self._new_user("patient@example.com", ["bemor"])
            admin_id = admin.id
            patient_id = patient.id
            client = self._authenticated_client(admin_id)
            self._authenticated_client(patient_id)

        page = client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Faol sessiyalar", page.get_data(as_text=True))
        csrf = self._csrf(page)
        denied = client.post(
            "/admin/users/" + str(admin_id) + "/roles",
            data={"_csrf_token": csrf, "roles": "bemor"},
        )
        self.assertEqual(denied.status_code, 403)
        changed = client.post(
            "/admin/users/" + str(patient_id) + "/roles",
            data={"_csrf_token": csrf, "roles": ["bemor", "shifokor"]},
        )
        self.assertEqual(changed.status_code, 302)
        with self.app.app_context():
            updated_patient = db.session.get(User, patient_id)
            self.assertEqual(
                {role.name for role in updated_patient.roles},
                {"bemor", "shifokor"},
            )
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(AuditLog.id)).where(
                        AuditLog.action == "ACCESS_DENIED"
                    )
                ),
                1,
            )
            patient_session = db.session.execute(
                db.select(UserSession).where(UserSession.user_id == patient_id)
            ).scalar_one()
            session_id = patient_session.id
        revoked = client.post(
            "/admin/sessions/" + str(session_id) + "/revoke",
            data={"_csrf_token": csrf},
        )
        self.assertEqual(revoked.status_code, 302)
        with self.app.app_context():
            self.assertIsNotNone(db.session.get(UserSession, session_id).revoked_at)
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(AuditLog.id)).where(
                        AuditLog.action == "SESSION_REVOKE"
                    )
                ),
                1,
            )
            self.assertEqual(
                db.session.scalar(
                    db.select(db.func.count(AuditLog.id)).where(
                        AuditLog.action == "ROLE_CHANGE"
                    )
                ),
                1,
            )

    def test_post_without_csrf_is_denied_and_audited(self):
        with self.app.app_context():
            admin = self._new_user("admin@example.com", ["admin"])
            client = self._authenticated_client(admin.id)
        response = client.post("/admin/users/1/roles", data={"roles": "bemor"})
        self.assertEqual(response.status_code, 400)
        create_response = client.post(
            "/admin/users",
            data={
                "email": "csrf-user@example.com",
                "password": "AnotherCorrectHorse!",
                "roles": "bemor",
            },
        )
        self.assertEqual(create_response.status_code, 400)
        with self.app.app_context():
            event = db.session.execute(
                db.select(AuditLog)
                .where(
                    AuditLog.action == "ACCESS_DENIED",
                    AuditLog.details == "csrf_validation_failed",
                )
                .order_by(AuditLog.id.desc())
            ).scalars().first()
            self.assertIsNotNone(event)
            self.assertEqual(event.details, "csrf_validation_failed")
            self.assertIsNone(
                db.session.execute(
                    db.select(User).where(User.email == "csrf-user@example.com")
                ).scalar_one_or_none()
            )

    def test_operator_can_bootstrap_initial_admin_from_cli(self):
        with self.app.app_context():
            user = self._new_user("first-admin@example.com", ["bemor"])
            db.session.commit()
            user_id = user.id
        result = self.app.test_cli_runner().invoke(
            args=["grant-admin", "FIRST-ADMIN@example.com"]
        )
        self.assertEqual(result.exit_code, 0, result.output)
        with self.app.app_context():
            user = db.session.get(User, user_id)
            self.assertIn("admin", {role.name for role in user.roles})

    def test_admin_sees_only_successful_login_history(self):
        with self.app.app_context():
            admin = self._new_user("admin@example.com", ["admin"])
            user = self._new_user("user@example.com", ["bemor"])
            db.session.add_all(
                [
                    AuditLog(
                        user_id=user.id,
                        action="login",
                        status="success",
                        ip_address="127.0.0.1",
                    ),
                    AuditLog(
                        user_id=user.id,
                        action="login",
                        status="failed",
                        ip_address="127.0.0.2",
                    ),
                    AuditLog(
                        user_id=admin.id,
                        action="logout",
                        status="success",
                        ip_address="127.0.0.3",
                    ),
                ]
            )
            db.session.commit()
            client = self._authenticated_client(admin.id)

        response = client.get("/admin")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Saytga kirganlar", html)
        login_panel = html.split("Saytga kirganlar", 1)[1].split("So'nggi audit yozuvlari", 1)[0]
        self.assertIn("user@example.com", login_panel)
        self.assertIn("127.0.0.1", login_panel)
        self.assertNotIn("127.0.0.2", login_panel)
        self.assertNotIn("127.0.0.3", login_panel)

    def test_registrator_opens_record_without_diagnosis_access(self):
        with self.app.app_context():
            registrar = self._new_user("registrar@example.com", ["registrator"])
            patient = self._new_user("patient@example.com", ["bemor"])
            doctor = self._new_user("doctor@example.com", ["shifokor"])
            patient_id = patient.id
            doctor_id = doctor.id
            client = self._authenticated_client(registrar.id)

        page = client.get("/dashboard")
        html = page.get_data(as_text=True)
        self.assertIn("patient@example.com", html)
        self.assertIn("doctor@example.com", html)
        response = client.post(
            "/records/new",
            data={
                "_csrf_token": self._csrf(page),
                "patient_id": str(patient_id),
                "doctor_id": str(doctor_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        record_id = int(response.location.rsplit("/", 1)[1])
        record_page = client.get("/records/" + str(record_id))
        self.assertEqual(record_page.status_code, 200)
        self.assertIn("tashxis va retseptlarni ko'ra olmaydi", record_page.get_data(as_text=True))
        with self.app.app_context():
            record = db.session.get(MedicalRecord, record_id)
            assignment = db.session.execute(
                db.select(PatientDoctorAssignment).where(
                    PatientDoctorAssignment.patient_id == patient_id,
                    PatientDoctorAssignment.doctor_id == doctor_id,
                    PatientDoctorAssignment.is_active.is_(True),
                )
            ).scalar_one()
            self.assertEqual(record.patient_id, patient_id)
            self.assertEqual(record.doctor_id, doctor_id)
            self.assertEqual(record.diagnosis, "")
            self.assertTrue(assignment.is_active)


if __name__ == "__main__":
    unittest.main()
