# Poliklinika elektron tibbiy kartasi

Flask ilovasi. Standart sozlamada SQLite ishlatiladi; `DATABASE_URL` orqali
PostgreSQL kabi boshqa qo'llab-quvvatlanadigan baza ham tanlanishi mumkin.
Autentifikatsiya va sessiya boshqaruvi ilovaning o'zida amalga oshiriladi.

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
py -c "import secrets; print(secrets.token_urlsafe(48))"
```

So'ng:

```powershell
py app.py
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
- Akkaunt uchun ketma-ket 5 ta noto'g'ri credential urinishidan so'ng 5
  daqiqalik blok qo'llanadi. Bundan tashqari, bitta `request.remote_addr`
  manzilidan 15 daqiqada 20 ta login xatosi yoki bloklangan urinish qayd
  etilgach, keyingi login urinishlari 429 bilan cheklanadi.
- Parol tiklash so'rovlari har bir `request.remote_addr` manzili uchun
  15 daqiqada 10 taga cheklangan. Urinishlar va autentifikatsiya hodisalari
  `audit_logs` jadvalida qayd etiladi.
- Server tomonidagi sessiya cookie'si HttpOnly va SameSite=Lax; sessiya 30
  daqiqalik harakatsizlikda yoki 8 soatdan so'ng tugaydi. `/logout` va
  `/logout-all` POST marshrutlari mavjud.
- Parol yoki Google bilan birinchi bosqichdan o'tgach, emailga 6 xonali kod
  yuboriladi; kod 10 daqiqada eskiradi va bir marta ishlatiladi. Bu bosqich
  ishlashi uchun SMTP sozlamalari kerak.
- TOTP sozlash `/2fa/setup` orqali; email ishlamaganida Authenticator kodi yoki
  xeshlangan, bir martalik beshta zaxira kodidan foydalanish mumkin.
- Parolni tiklash havolasi SMTP orqali yuboriladi. Token 15 daqiqada tugaydi
  va bir marta ishlatiladi; parol almashtirilganda faol sessiyalar bekor qilinadi.
- Google OAuth 2.0 / OIDC Authorization Code + PKCE `S256` oqimi, vaqtinchalik
  tranzaksiya va JWKS/RS256 ID token tekshiruvi mavjud. Tasdiqlangan Google
  emaili mavjud parolli akkauntga bog'lanishi mumkin.
- Bemor/shifokor/hamshira/registrator/admin uchun server-side RBAC, shifokor
  biriktirilishini tekshiruvchi ABAC va 15 daqiqalik, faqat o'qish uchun
  Break-glass ruxsati qo'llanadi.

`.env.example` lokal ishlatish uchun `FLASK_DEBUG=1` va
`EXPOSE_RESET_LINKS=1` qiymatlaridan foydalanadi. Shu holatda parol tiklash
havolasi sahifada va konsolda chiqariladi; bu emailga egalikni tasdiqlamaydi.
Production muhitida `FLASK_DEBUG=0`, `EXPOSE_RESET_LINKS=0`,
`SESSION_COOKIE_SECURE=1` va maxfiy, barqaror `SECRET_KEY` sozlang. SMTP
ishlamasa, parol tiklash emaili yuborilmaydi; xatolik server logiga yoziladi.

Barcha forma POST so'rovlari CSRF tokeni tekshiruvidan o'tadi. Ro'yxatdan
o'tishda emailni alohida tasdiqlash oqimi yo'q. Login va parol tiklash
cheklovlari ilovaning audit yozuvlari va `request.remote_addr` qiymatiga
tayanadi; proksi ortida to'g'ri IP aniqlanishi deploy sozlamalariga bog'liq.
Bu cheklovlar taqsimlangan rate-limit xizmati emas. Admin panelida admin roli
serverda tekshirilgach foydalanuvchi yaratish va rollarini boshqarish mumkin.

Google OAuth uchun Google Cloud Console'da OAuth Web client yarating, callback
URI'ni aniq `GOOGLE_REDIRECT_URI` bilan bir xil qilib ruxsat eting va uchala
`GOOGLE_*` qiymatni `.env` fayliga kiriting. Email kodi yuborish uchun Google
akkauntida 2 bosqichli tasdiqlashni yoqib, App Password yarating va
`SMTP_USERNAME` ga yuboruvchi Gmail manzilini, `SMTP_PASSWORD` ga App
Password'ni kiriting. `SMTP_FROM_EMAIL` bo'sh bo'lsa, `SMTP_USERNAME`
yuboruvchi sifatida ishlatiladi. Email kodi yuborilmasa, yoqilgan TOTP yoki
zaxira kodi bilan tasdiqlash mumkin; muqobil usul bo'lmasa, login yakunlanmaydi.
`GOOGLE_CLIENT_SECRET` server konfiguratsiyasida saqlanadi. OAuth
`state`, `nonce` va PKCE verifier vaqtinchalik tranzaksiyada saqlanadi;
callback'da `state` token almashinuvidan oldin tekshiriladi. Google loginidan
keyin ham ilovaning email/TOTP tasdiqlash bosqichi qo'llanadi.

Ilk administrator uchun avval oddiy hisob yarating, so'ng server muhitida
`py -m flask --app app grant-admin user@example.com` buyrug'ini bajaring. Buyruq
mavjud hisobga admin rolini beradi. Keyinchalik admin panelidan foydalanuvchi
yaratish va rollarni boshqarish mumkin; admin o'z rolini paneldan o'zgartira
olmaydi. Ilovada registrator bemorni shifokorga biriktirishi/yangi karta
ochishi, hamshira ko'rsatkichlar kiritishi, shifokor biriktirilgan kartadagi
tashxis va retseptlarni tahrirlashi uchun rollar tekshiriladi. Shifokor uchun
Break-glass ruxsati 15 daqiqa davomida faqat o'qish huquqini beradi. Bu
funksiyalar qonuniy, tibbiy yoki maxfiylik talablariga muvofiqlikni
sertifikatlamaydi; haqiqiy tibbiy ma'lumotlar bilan ishlatishdan oldin
mustaqil xavfsizlik va muvofiqlik tekshiruvi talab etiladi.

## Vercel'ga joylash

Vercel Flask ilovasini `app.py` faylidagi `app` obyekti orqali ishga tushiradi.
Deploydan oldin Neon'da PostgreSQL baza yarating va Vercel loyihasiga quyidagi
environment variable'larni kiriting:

| O'zgaruvchi | Qiymat |
|---|---|
| `DATABASE_URL` | Neon'dan olingan pooled PostgreSQL connection string |
| `SECRET_KEY` | `py -c "import secrets; print(secrets.token_urlsafe(48))"` orqali yaratilgan tasodifiy qiymat |
| `FLASK_DEBUG` | `0` |
| `SESSION_COOKIE_SECURE` | `1` |
| `EXPOSE_RESET_LINKS` | `0` |
| `DEMO_LOGIN_ENABLED` | `0` |
| `SMTP_HOST` | Gmail uchun `smtp.gmail.com` |
| `SMTP_PORT` | `587` (STARTTLS) |
| `SMTP_USERNAME` | Yuboruvchi Gmail manzili |
| `SMTP_PASSWORD` | Shu Google akkauntning App Password'i |
| `SMTP_FROM_EMAIL` | Ko'rsatiladigan yuboruvchi manzil |

`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` va `GOOGLE_REDIRECT_URI` Google
OAuth ishlatilsa, Vercel'da alohida sozlanadi. `GOOGLE_REDIRECT_URI` Google
Console'da ruxsat etilgan callback URL bilan aynan mos bo'lishi kerak.

Vercel'dagi fayl tizimi doimiy ma'lumotlar bazasi emas. Mahalliy
`instance/poliklinika.db` avtomatik ko'chirilmaydi; u `.gitignore` orqali
deployga kiritilmaydi. Neon bazasida jadvallar ilova birinchi ishga tushganda
yaratiladi. Bu deploy yo'riqnomasi ma'lumotlarni zaxiralash, saqlash muddati,
kirish siyosati yoki maxfiylik/qonuniy muvofiqlikni sozlamaydi. Haqiqiy
tibbiy ma'lumotlarni joylashdan oldin shu talablarni alohida baholang.
Demo hisoblarini production bazasiga qo'shmang.

## Demo foydalanuvchilar

Demo hisoblari va namunaviy tibbiy kartalarni yaratish uchun:

```powershell
py seed.py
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
py test_security.py
```

Skript alohida, in-memory SQLite bazasidan foydalanib, T1–T12 ssenariylarining
har biri uchun kutilgan natija, haqiqiy natija va PASS/FAIL holatini chiqaradi.
OAuth testlari Google'ga so'rov yubormaydi: token almashinuvi va JWKS javoblari
test ichida mock qilinadi. Biror ssenariy muvaffaqiyatsiz bo'lsa, skript noldan
farqli exit code bilan tugaydi.
