# Poliklinika elektron tibbiy kartasi

Flask va SQLite asosidagi loyiha skeleti. Hozirgi bosqichda ma'lumotlar bazasi
modellari, boshlang'ich sahifa va dastlabki rollar yaratiladi. Firebase, Auth0
yoki boshqa tayyor autentifikatsiya xizmati ishlatilmaydi; autentifikatsiya
hali amalga oshirilmagan.

## Ishga tushirish (Windows PowerShell)

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

`.env` faylida `SECRET_KEY` qiymatini o'zingiz yaratgan maxfiy qiymatga
almashtiring. So'ng:

```powershell
python app.py
```

Ilova `http://127.0.0.1:5000` manzilida ishga tushadi. SQLite fayli
`instance/poliklinika.db` manzilida yaratiladi. Dastlabki ishga tushishda
`bemor`, `shifokor`, `hamshira`, `registrator` va `admin` rollari qo'shiladi.

`DATABASE_URL` orqali bazaning manzilini o'zgartirish mumkin. Jadvallar
SQLAlchemy `create_all()` orqali yaratiladi; bu boshlang'ich skeletda migratsiya
tizimi hali sozlanmagan.
