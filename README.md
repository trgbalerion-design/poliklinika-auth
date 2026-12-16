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
almashtiring. PowerShell'da xavfsiz tasodifiy qiymat yaratish:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

So'ng:

```powershell
python app.py
```

Ilova `http://127.0.0.1:5000` manzilida ishga tushadi. SQLite fayli
`instance/poliklinika.db` manzilida yaratiladi. Dastlabki ishga tushishda
`bemor`, `shifokor`, `hamshira`, `registrator` va `admin` rollari qo'shiladi.

`DATABASE_URL` orqali bazaning manzilini o'zgartirish mumkin. Jadvallar
SQLAlchemy `create_all()` orqali yaratiladi. Ilova oldingi skeletdagi
`sessions.last_activity_at` va `medical_records.vitals` ustunlarini mavjud
bazaga qo'shadi; avvalgi kartalar shifokor biriktirish jadvaliga ko'chiriladi.

## Auth funksiyalari

- Ro'yxatdan o'tish va kirish; parollar Argon2id bilan xeshlanadi va keng
  tarqalgan parollar rad etiladi.
- Ketma-ket 5 ta noto'g'ri credential urinishidan keyin akkaunt 5 daqiqaga
  bloklanadi; hodisalar `audit_logs` ga yoziladi.
- Server tomonidagi sessiya cookie'si HttpOnly va SameSite=Lax; sessiya 30
  daqiqalik harakatsizlikda yoki 8 soatdan so'ng tugaydi. `/logout` va
  `/logout-all` POST marshrutlari mavjud.
- Parol yoki Google bilan birinchi bosqichdan o'tgach, har kirishda Twilio
  orqali 6 xonali SMS kodi so'raladi; kod 10 daqiqada eskiradi va bir marta
  ishlatiladi. Yangi yoki eski akkauntlar uchun telefon raqami xalqaro
  `+998...` formatida kiritilib, SMS kodi bilan tasdiqlanadi.
- TOTP sozlash `/2fa/setup` orqali; SMS ishlamaganida Authenticator kodi yoki
  xeshlangan, bir martalik beshta zaxira kodidan foydalanish mumkin.
- Parolni tiklash tokenlari 15 daqiqada tugaydi va bir marta ishlatiladi.
- Google OAuth 2.0 / OIDC Authorization Code + PKCE `S256` oqimi, serverdagi
  vaqtinchalik tranzaksiya, JWKS/RS256 tekshiruvi va email bo'yicha xavfsiz
  akkaunt bog'lash mavjud.
- Bemor/shifokor/hamshira/registrator/admin uchun server-side RBAC, shifokor
  biriktirilishini tekshiruvchi ABAC va 15 daqiqalik, faqat o'qish uchun
  Break-glass ruxsati qo'llanadi.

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

Google OAuth uchun Google Cloud Console'da OAuth Web client yarating, callback
URI'ni aniq `GOOGLE_REDIRECT_URI` bilan bir xil qilib ruxsat eting va uchala
`GOOGLE_*` qiymatni `.env` fayliga kiriting. SMS uchun Twilio'dan
`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` va `TWILIO_FROM_NUMBER` qiymatlarini
`.env`/Vercel environment'iga kiriting. SMS yuborish ishlamasa, yoqilgan TOTP
yoki bir martalik zaxira kodlari muqobil tasdiqlash bo'lib xizmat qiladi;
aks holda login yakunlanmaydi.
`GOOGLE_CLIENT_SECRET` hech qachon
brauzerga yuborilmaydi. Ulanish bosqichidagi `state`, `nonce` va PKCE verifier
`oauth_transactions` jadvalida qisqa muddatga saqlanadi; callback'da state
birinchi bo'lib tekshiriladi. Google orqali kirish ham SMS tasdiqlashini talab
qiladi; yoqilgan TOTP yoki zaxira kodlari muqobil usul bo'lib qoladi.

Ilk administrator uchun avval oddiy foydalanuvchi hisobini yarating, so'ng
ishonchli server muhitida `flask --app app grant-admin user@example.com`
buyrug'ini bajaring. Admin o'z rolini veb-panel orqali o'zgartira olmaydi.
Registrator bemorni shifokorga biriktirishi/yangi karta ochishi, hamshira
vitals (qon bosimi, harorat) kiritishi, shifokor esa biriktirilgan kartadagi
tashxis va retseptlarni tahrirlashi mumkin. Registrator tashxisni, hamshira
tashxis/retseptni o'zgartira olmaydi; rad etilgan amallar va Break-glass
sababi audit jurnaliga yoziladi.

## Vercel'ga joylash

Vercel Flask ilovasini `app.py` faylidagi `app` obyekti orqali ishga tushiradi.
Deploydan oldin Neon'da PostgreSQL baza yarating va Vercel loyihasiga quyidagi
environment variable'larni kiriting:

| O'zgaruvchi | Qiymat |
|---|---|
| `DATABASE_URL` | Neon'dan olingan pooled PostgreSQL connection string |
| `SECRET_KEY` | `python -c "import secrets; print(secrets.token_urlsafe(48))"` orqali yaratilgan tasodifiy qiymat |
| `FLASK_DEBUG` | `0` |
| `SESSION_COOKIE_SECURE` | `1` |
| `EXPOSE_RESET_LINKS` | `0` |
| `DEMO_LOGIN_ENABLED` | `0` |
| `TWILIO_ACCOUNT_SID` | Twilio Account SID |
| `TWILIO_AUTH_TOKEN` | Twilio Auth Token |
| `TWILIO_FROM_NUMBER` | Twilio'da tasdiqlangan yuboruvchi raqam |

`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` va `GOOGLE_REDIRECT_URI` Google
OAuth ishlatilsa, Vercel'da alohida sozlanadi. OAuth callback manzili deploy
qilingan domen bilan HTTPS orqali mos kelishi kerak.

Vercel'dagi fayl tizimi doimiy ma'lumotlar bazasi emas. Mahalliy
`instance/poliklinika.db` avtomatik ko'chirilmaydi; u `.gitignore` orqali
deployga kiritilmaydi. Neon bazasida jadvallar ilova birinchi ishga tushganda
yaratiladi. Haqiqiy bemor ma'lumotlarini yuklashdan oldin zaxira, kirish
ruxsatlari va maxfiylik talablarini tekshiring. Demo hisoblarini ishlab
chiqarish bazasiga qo'shmang.

## Demo foydalanuvchilar

Demo hisoblari va namunaviy tibbiy kartalarni yaratish uchun:

```powershell
python seed.py
```

Skript mavjud foydalanuvchining parolini yoki namunaviy kartani qayta
yozmaydi; demo roli yoki bemor-shifokor biriktirishi yo'q bo'lsa, uni
qo'shadi. Yangi demo hisoblarining barchasiga
`Poliklinika2026!` paroli qo'yiladi:

| Email | Rol |
|---|---|
| `admin@poliklinika.uz` | admin |
| `aliyev@poliklinika.uz` | shifokor (Dr. Aliyev) |
| `karimova@poliklinika.uz` | shifokor (Dr. Karimova) |
| `hamshira@poliklinika.uz` | hamshira |
| `registrator@poliklinika.uz` | registrator |
| `bemor1@poliklinika.uz` | bemor (Dr. Aliyevga biriktirilgan) |
| `bemor2@poliklinika.uz` | bemor (Dr. Karimovaga biriktirilgan) |

Bu hisoblar faqat lokal demo uchun. Umumiy parolni ishlab chiqarish
serverida ishlatmang; demo ma'lumotlarini serverga joylashdan oldin olib
tashlang yoki parollarini almashtiring.

## T1–T12 xavfsizlik ssenariylari

Virtual muhit va bog'liqliklar o'rnatilgandan keyin quyidagini ishga tushiring:

```powershell
python test_security.py
```

Skript alohida, in-memory SQLite bazasidan foydalanib, T1–T12 ssenariylarining
har biri uchun kutilgan natija, haqiqiy natija va PASS/FAIL holatini chiqaradi.
OAuth testlari Google'ga so'rov yubormaydi: token almashinuvi va JWKS javoblari
test ichida mock qilinadi. Biror ssenariy muvaffaqiyatsiz bo'lsa, skript noldan
farqli exit code bilan tugaydi.
