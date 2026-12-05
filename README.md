# Poliklinika elektron tibbiy kartasi

Flask va SQLite asosidagi poliklinika loyihasi. Autentifikatsiya va sessiyalar
loyiha ichida amalga oshirilgan; Firebase, Auth0 yoki boshqa tayyor auth-servis
ishlatilmaydi.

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
SQLAlchemy `create_all()` orqali yaratiladi. Ilova oldingi skeletdagi
`sessions.last_activity_at` ustunini ham mavjud bazaga qo'shib migratsiya qiladi.

## Auth funksiyalari

- Ro'yxatdan o'tish va kirish; parollar Argon2id bilan xeshlanadi va keng
  tarqalgan parollar rad etiladi.
- Ketma-ket 5 ta noto'g'ri credential urinishidan keyin akkaunt 5 daqiqaga
  bloklanadi; hodisalar `audit_logs` ga yoziladi.
- Server tomonidagi sessiya cookie'si HttpOnly va SameSite=Lax; sessiya 30
  daqiqalik harakatsizlikda yoki 8 soatdan so'ng tugaydi. `/logout` va
  `/logout-all` POST marshrutlari mavjud.
- TOTP sozlash `/2fa/setup` orqali; xeshlangan beshta zaxira kod bir marta
  ko'rsatiladi.
- Parolni tiklash tokenlari 15 daqiqada tugaydi va bir marta ishlatiladi.

Hozircha email yuborish xizmati ulanmagan. Mahalliy sinov uchun `.env.example`
`EXPOSE_RESET_LINKS=1` bilan keladi: tiklash havolasi sahifada va konsolda
chiqariladi. Bu sozlama email egasini tasdiqlamaydi va ishlab chiqarish
muhitida albatta `EXPOSE_RESET_LINKS=0` qilib, haqiqiy email yuborish oqimi
qo'shilishi kerak. Reset havolasi faqat test yoki debug rejimida ko'rsatiladi.
Ishlab chiqarishda `SESSION_COOKIE_SECURE=1` va kuchli, barqaror `SECRET_KEY`
belgilang; `FLASK_DEBUG=0` bo'lsin.

Barcha forma POST so'rovlari CSRF tokeni bilan himoyalangan. Bu boshlang'ich
auth qatlamiga email tasdiqlash, parolni tiklash email jo'natish, rate-limitni
IP bo'yicha boshqarish va ma'muriy foydalanuvchi yaratish hali kiritilmagan.
