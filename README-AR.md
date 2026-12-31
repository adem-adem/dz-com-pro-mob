# DZ Commerce PRO — نسخة الهاتف (PWA + Android APK)

جاهزة للاستخدام على أي هاتف Android أو تحويلها إلى ملف **`.apk`** بدون الحاجة إلى Android Studio على جهاز **Windows 7 32-bit**.

## المحتويات
- `www/` — التطبيق الكامل (HTML/CSS/JS + `manifest.json` + `sw.js` + أيقونات `192/512`) يعمل بالكامل بدون إنترنت ويخزّن البيانات محلياً في الهاتف.
- `.github/workflows/build-apk.yml` — ملف **GitHub Actions** لبناء ملف `.apk` سحابياً مجاناً عبر Capacitor.
- `package.json` و `capacitor.config.json` — إعدادات Capacitor 5 الجاهزة.

## الطرق الثلاث للتشغيل والتحويل إلى APK من Windows 7

### 1. الأسرع للتجربة اليوم (عبر XAMPP على نفس شبكة Wi-Fi)
1. انسخ محتويات المجلد **`www/`** إلى **`C:\xampp\htdocs\dz-commerce-mobile\`**.
2. افتح `http://<عنوان-جهازك>/dz-commerce-mobile/` من متصفح Chrome على الهاتف، ثم اضغط **«إضافة إلى الشاشة الرئيسية»**.

### 2. تحويل إلى APK عبر المتصفح (**PWABuilder**)
1. ارفع محتويات **`www/`** على استضافة HTTPS مجانية (**GitHub Pages** أو **Netlify**).
2. افتح **[PWABuilder.com](https://www.pwabuilder.com)**، الصق رابط التطبيق، واضغط **Package for Android** لتحميل ملف **`.apk`** مباشرة.

### 3. تحويل إلى APK عبر **GitHub Actions** (مجاناً بدون Android Studio)
1. ارفع كامل مجلد **`DZ-Commerce-PRO-Mobile-PWA`** إلى مستودع GitHub خاص (Private Repo).
2. من تبويب **Actions** شغّل **Build Android APK**.
3. بعد دقيقتين ستجد ملف **`DZ-Commerce-PRO-APK`** جاهزاً للتحميل والتثبيت على أي هاتف.

## التفعيل والترخيص
- التطبيق متوافق مع **`keygen.html`** (يولّد بصمة `DZ-...` ويقبل مفاتيح **`DZPRO-...`** مدى الحياة أو لمدة محددة `7 أيام / 6 أشهر / سنة`).
