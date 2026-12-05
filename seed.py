from auth import password_hasher
from models import (
    MedicalRecord,
    PatientDoctorAssignment,
    Role,
    User,
    db,
)

DEMO_PASSWORD = "Poliklinika2026!"

DEMO_USERS = (
    ("admin@poliklinika.uz", "Administrator", "admin"),
    ("aliyev@poliklinika.uz", "Dr. Aliyev", "shifokor"),
    ("karimova@poliklinika.uz", "Dr. Karimova", "shifokor"),
    ("hamshira@poliklinika.uz", "Hamshira", "hamshira"),
    ("registrator@poliklinika.uz", "Registrator", "registrator"),
    ("bemor1@poliklinika.uz", "Bemor 1", "bemor"),
    ("bemor2@poliklinika.uz", "Bemor 2", "bemor"),
)

DEMO_RECORDS = (
    (
        "bemor1@poliklinika.uz",
        "aliyev@poliklinika.uz",
        "Namuna: mavsumiy allergiya",
        "Namuna retsept: allergiya bo'yicha ko'rsatma",
        {"blood_pressure": "120/80", "temperature_c": 36.6},
    ),
    (
        "bemor2@poliklinika.uz",
        "karimova@poliklinika.uz",
        "Namuna: profilaktik ko'rik",
        "Namuna retsept: kuzatuv tavsiyasi",
        {"blood_pressure": "118/78", "temperature_c": 36.7},
    ),
)


def seed_demo_data(app):
    with app.app_context():
        role_map = {
            role.name: role
            for role in db.session.execute(db.select(Role)).scalars()
        }
        users = {}
        for email, display_name, role_name in DEMO_USERS:
            user = db.session.execute(
                db.select(User).where(User.email == email)
            ).scalar_one_or_none()
            if user is None:
                user = User(
                    email=email,
                    display_name=display_name,
                    password_hash=password_hasher.hash(DEMO_PASSWORD),
                )
                db.session.add(user)
                db.session.flush()
            elif not user.display_name:
                user.display_name = display_name

            role = role_map[role_name]
            if role not in user.roles:
                user.roles.append(role)
            users[email] = user

        db.session.flush()
        admin_id = users["admin@poliklinika.uz"].id
        record_ids = {}
        for patient_email, doctor_email, diagnosis, prescriptions, vitals in DEMO_RECORDS:
            patient = users[patient_email]
            doctor = users[doctor_email]
            assignment = db.session.execute(
                db.select(PatientDoctorAssignment).where(
                    PatientDoctorAssignment.patient_id == patient.id,
                    PatientDoctorAssignment.doctor_id == doctor.id,
                )
            ).scalar_one_or_none()
            if assignment is None:
                assignment = PatientDoctorAssignment(
                    patient_id=patient.id,
                    doctor_id=doctor.id,
                    assigned_by=admin_id,
                    is_active=True,
                )
                db.session.add(assignment)
            elif not assignment.is_active:
                assignment.is_active = True
                assignment.assigned_by = admin_id

            for other_assignment in db.session.execute(
                db.select(PatientDoctorAssignment).where(
                    PatientDoctorAssignment.patient_id == patient.id,
                    PatientDoctorAssignment.is_active.is_(True),
                    PatientDoctorAssignment.doctor_id != doctor.id,
                )
            ).scalars():
                other_assignment.is_active = False

            record = db.session.execute(
                db.select(MedicalRecord)
                .where(
                    MedicalRecord.patient_id == patient.id,
                    MedicalRecord.doctor_id == doctor.id,
                )
                .order_by(MedicalRecord.created_at)
            ).scalars().first()
            if record is None:
                record = MedicalRecord(
                    patient_id=patient.id,
                    doctor_id=doctor.id,
                    diagnosis=diagnosis,
                    prescriptions=prescriptions,
                    vitals=vitals,
                )
                db.session.add(record)
                db.session.flush()
            record_ids[patient_email] = record.id

        db.session.commit()
        return {
            "users": {email: user.id for email, user in users.items()},
            "records": record_ids,
        }


if __name__ == "__main__":
    from app import app

    seed_demo_data(app)
    print("Demo foydalanuvchilar va namunaviy kartalar tayyor.")
    print("Barcha yangi demo hisoblar paroli: " + DEMO_PASSWORD)
    print("Bu hisoblarni faqat mahalliy demo/test muhitida ishlating.")
