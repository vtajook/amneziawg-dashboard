# Amnezia Dashboard (امنزیا داشبورد)

پنل مدیریت اختصاصی **AmneziaWG** با موتور مستقل خودش (`amneziawg-go` + `awg-quick`). با پنل وایرگارد قاطی نمی‌شود: اینترفیس‌ها `awgN` هستند، دیتابیس جدا و مسیر نصب جدا دارد.

A standalone management panel for **AmneziaWG** with its own engine. It never touches `wg*` interfaces or any WireGuard panel.

## نصب (یک خط)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/vtajook/amneziawg-dashboard/main/install.sh)
```

پورت دلخواه: `... install.sh) --port 8443` — اوبونتو/دبیان لازم است و با روت اجرا شود. در پایان آدرس و رمز ادمین چاپ می‌شود.

بعد از نصب: پنل → **اینترفیس‌ها** → **اینترفیس جدید** (یا ایمپورت اینترفیس موجود، مثل `awg0` سرور تست) → **اکانت‌ها** → اکانت جدید.

دستورات مدیریت: `amnezia-dashboard status | logs | passwd | update | backup | restore FILE | uninstall`

## امکانات

- ساخت اکانت با یک فرم ساده: نام، پلن (یا روز و حجم)، **نوع کانفیگ**
- **نوع کانفیگ** (فقط سمت کلاینت عوض می‌شود، کلید و ترافیک همان می‌ماند، هر زمان قابل تغییر):
  - `استاندارد` بدون پکت امضا
  - `DNS` پکت اول شبیه کوئری DNS، روی پورت ۵۳
  - `QUIC` پکت اول شبیه QUIC، پورت ۴۴۳
  - `STUN` شبیه تماس تصویری، پورت ۳۴۷۸
- پروفایل پروتکل: `جدید 3.1` (S1..S4، HeaderProtectionKey، RandomTrailers، I1) یا `کلاسیک` برای اپ‌های قدیمی
- پارامترهای مبهم‌سازی هر اینترفیس تصادفی ساخته می‌شود و قابل ساخت مجدد است
- چند اینترفیس، ساب‌نت /20 (حدود ۴۰۹۴ کاربر) و بزرگ‌کردن ساب‌نت بدون قطع اکانت‌ها
- پورت‌های اضافه (مثل ۵۳) با DNAT/REDIRECT خودکار به پورت اصلی
- حجم، انقضا، «شروع شمارش از اولین اتصال»، تمدید، افزودن حجم، ریست مصرف
- قطع خودکار پس از اتمام حجم/زمان و وصل مجدد بعد از تمدید، حذف خودکار منقضی‌ها بعد از N روز
- سیاست تک‌دستگاه: اگر در بازه‌ی زمانی از چند آی‌پی متفاوت وصل شد، هشدار یا غیرفعال‌سازی خودکار
- نماینده (ریسلر): موجودی، قیمت نماینده، سقف اکانت، مجوز حذف/تمدید، دفتر حسابداری
- لینک کانفیگ برای هر اکانت (`/c/TOKEN`) و QR، عملیات گروهی، خروجی CSV، بکاپ، لاگ فعالیت‌ها
- وضعیت سرور، آنلاین‌ها، مصرف
- فارسی/English با تاریخ شمسی، تم تیره/روشن، مخصوص موبایل
- **API برای ربات** (کلید جدا از صفحه کلیدهای API)
- **صفحه اشتراک کاربر** (`/s/TOKEN`): QR، دانلود کانفیگ، حجم و زمان باقی‌مانده، فارسی/English، بدون نیاز به ورود
- **نودها (چند سرور):** روی سرور دوم `... install.sh) --node` را بزن، آدرس و توکن و اثرانگشت چاپ‌شده را در «نودها» وارد کن. ارتباط با HTTPS و اثرانگشت گواهی و امضای HMAC است. اینترفیس را موقع ساخت روی نود بساز؛ همه امکانات (نماینده، حجم، تک‌دستگاه، ترافیک) روی نودها هم کار می‌کند
- **نمایندگی کامل:** کیف پول و دفتر تراکنش، قیمت ماهانه / هر گیگ / ماه اضافه، اکانت تست رایگان با سقف، اینترفیس‌های مجاز، سقف تعداد، مجوز حذف و تمدید، کلید API اختصاصی هر نماینده (کسر از کیف پول)، ورود ادمین به پنل نماینده، قطع/وصل همه اکانت‌های نماینده، حذف منقضی‌های نماینده
- **بکاپ:** دستی و خودکار (هر N ساعت)، ارسال به تلگرام، نگه‌داشتن N تا، پیش‌نمایش و بازگردانی (با بکاپ از وضعیت فعلی قبل از بازگردانی)
- **اعلان تلگرام** وقتی اینترفیس یا نود قطع می‌شود
- **ترافیک روزانه** و نمودار ۳۰ روزه در داشبورد
- **تک‌دستگاه با جریمه پلکانی:** مثلاً ۱۰ دقیقه، بعد ۶۰ دقیقه، بعد ۶ ساعت (قابل تنظیم)، دکمه «پاک کردن هشدار»
- **ورود دو مرحله‌ای (TOTP)** برای ادمین و نماینده‌ها
- **Update Center:** آپدیت از داخل پنل با بکاپ کد، بررسی سلامت و برگشت خودکار اگر بالا نیامد
- حذف همه منقضی‌ها با یک دکمه (قبلش بکاپ)، لاگ فعالیت هر اکانت
- سخت‌سازی: هدرهای امنیتی (CSP، X-Frame، nosniff، HSTS اختیاری)، کوکی Secure خودکار روی HTTPS، محدودیت درخواست هر IP، فشرده‌سازی gzip، کش استاتیک نسخه‌دار
- بهینه‌سازی شبکه (RPS و UDP GRO) به‌صورت سرویس `amnezia-tune` هنگام نصب

## API ربات

هدر: `Authorization: Bearer KEY`

| متد | مسیر | توضیح |
|---|---|---|
| POST | `/api/v1/peers` | `{"name","days","gb","type":"dns","interface","plan_id","count","endpoint","start_on_connect","note"}` |
| GET | `/api/v1/peers/<id\|name\|token>` | اطلاعات، مصرف و کانفیگ |
| GET | `/api/v1/peers?state=expiring&days=3` | اکانت‌های نزدیک انقضا (برای یادآوری ربات) |
| POST | `/api/v1/peers/<ref>/renew` | `{"days":30,"gb":0,"reset_usage":true}` یا `plan_id` |
| POST | `/api/v1/peers/<ref>/enable \| disable \| reset \| regen \| clearflag` | |
| POST | `/api/v1/peers/<ref>/add_volume` | `{"gb":5}` |
| POST | `/api/v1/peers/<ref>/type` | `{"type":"dns"}` |
| POST | `/api/v1/peers/<ref>/endpoint` | `{"endpoint":"sub.example.com"}` |
| DELETE | `/api/v1/peers/<ref>` | |
| GET | `/api/v1/stats` `/interfaces` `/plans` | |

نمونه PHP:

```php
$ch = curl_init("https://panel.example.com/api/v1/peers");
curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER=>1, CURLOPT_POST=>1,
  CURLOPT_HTTPHEADER=>["Authorization: Bearer KEY","Content-Type: application/json"],
  CURLOPT_POSTFIELDS=>json_encode(["name"=>"ali","days"=>30,"gb"=>0,"type"=>"dns"])]);
$r = json_decode(curl_exec($ch), true);   // $r["peer"]["config"] , $r["peer"]["config_url"]
```

## نکته‌های مهم

- **سرور چند آی‌پی:** پاسخ باید از همان آی‌پی‌ای برود که کلاینت به آن وصل شده. در تنظیمات اینترفیس «آی‌پی عمومی سرور» را همان آی‌پی اتصال بگذار و مسیر پیش‌فرض را روی آن src کن: `ip route replace default via GATEWAY dev IFACE src IP` (برای ماندگاری در systemd سرویس بساز).
- **پورت ۵۳:** اگر روی سرور DNS اجرا می‌کنی، ریدایرکت پورت ۵۳ با آن تداخل دارد؛ آن را از «پورت‌های اضافه» حذف کن.
- **Secure Boot:** ماژول کرنل امضا نشده لود نمی‌شود؛ این پنل به همین دلیل از نسخه userspace استفاده می‌کند و مشکلی ندارد.
- **پورت پنل:** برای پشت Cloudflare بودن از پورت‌های پشتیبانی‌شده مثل 8443 یا 2053 استفاده کن و HTTPS فعال باشد.
- **سیاست تک‌دستگاه** بر اساس تعداد آی‌پی‌های متفاوت است و تقریبی؛ شبکه‌های موبایل ممکن است آی‌پی عوض کنند، عدد را مناسب بگذار.
- پکت‌های امضا (DNS/QUIC/STUN) فقط ظاهر شروع اتصال را عوض می‌کنند و تضمین عبور از فیلترینگ یا سرعت آپلود نیستند؛ هر اپراتور را تست کن.
- اشتراک چندلوکیشنی (یک کاربر با چند کانفیگ و حجم مشترک) هنوز ندارد.
- پشت Cloudflare یا پروکسی، گزینه «پشت پروکسی» را در تنظیمات روشن کن تا IP واقعی کاربران برای محدودیت درخواست و تک‌دستگاه استفاده شود.

## English quick start

```bash
bash <(curl -Ls https://raw.githubusercontent.com/vtajook/amneziawg-dashboard/main/install.sh)
```

Open the printed URL, create an interface (or import an existing `awgN.conf`), then add accounts. Config types (standard / DNS / QUIC / STUN) only change the client config. Bot API: see the table above. Data lives in `/opt/amnezia-dashboard/data/panel.db` (`amnezia-dashboard backup`).

MIT License.
