import datetime

_EN = """dashboard=Dashboard
peers=Accounts
interfaces=Interfaces
plans=Plans
resellers=Resellers
apikeys=API keys
settings=Settings
logout=Logout
login=Login
username=Username
password=Password
total=Total
active=Active
online=Online
expired=Expired
quota=Volume finished
disabled=Disabled
flagged=Flagged (multi-device)
traffic=Traffic
add=Add
create=Create
name=Name
note=Note
interface=Interface
days=Days
volume_gb=Volume (GB)
unlimited=Unlimited
start_on_connect=Start counting on first connect
count=Count
plan=Plan
none=None
status=Status
ip=IP
used=Used
expires=Expires
last_seen=Last seen
actions=Actions
enable=Enable
disable=Disable
delete=Delete
renew=Renew
reset_usage=Reset usage
regen_keys=New keys
download=Download
qr=QR code
config=Config
save=Save
edit=Edit
never=Never
search=Search
all=All
confirm=Are you sure?
endpoint=Endpoint
port=Port
subnet=Address / subnet
dns=DNS
mtu=MTU
out_iface=Outgoing interface
pub_ip=Server public IP
extra_ports=Extra UDP ports (comma separated)
profile=Protocol profile
signature=Signature packet (I1)
sig_dns_domain=DNS domain for signature
regen_params=Regenerate obfuscation params
start=Start
stop=Stop
apply=Apply
import_existing=Import existing interface
new_interface=New interface
price=Price
reseller_price=Reseller price
balance=Balance
topup=Top up
ledger=Ledger
max_peers=Max accounts (0 = unlimited)
can_delete=Can delete
can_renew=Can renew
created=Created
key_shown_once=Copy this key now, it is shown only once
single_user=Single-device policy
off=Off
flag_only=Only warn
auto_disable=Auto disable
ips_threshold=Distinct IPs to trigger
window_sec=Window (seconds)
change_password=Change password
new_password=New password
panel_title=Panel title
language=Language
no_config=No private key (imported peer): config can not be generated
flagged_warning=This account was used from several IPs
running=Running
stopped=Stopped
log=Log
owner=Owner
endpoint_override=Endpoint override (host or host:port or :port)
days_left=days left
of=of
yes=Yes
no=No
saved=Saved
error=Error
copy=Copy
new_account=New account
bulk_hint=Count > 1 creates name-1, name-2 ...
resize_hint=You can only enlarge the subnet (e.g. /24 to /20)
params_warn=Existing client configs stop working after regenerating params
clear_flag=Clear flag
edit_limits=Edit limits
show_qr=Show QR
sub_link=Config link
panel_url=Public panel URL (used in API links)
fa=فارسی
en=English
cfg_type=Config type
t_standard=Standard (fast, simple)
t_dns=DNS (looks like DNS, port 53)
t_quic=QUIC (looks like QUIC)
t_stun=STUN (looks like video call)
default_type=Default config type
v_classic=Classic (older apps)
v_v31=New 3.1 (recommended)
type_hint=Only the client config changes. Keys and traffic stay the same.
change_type=Change type
copied=Copied
open_link=Config link (send to user)
back=Back
details=Details
advanced=Advanced
new_params=New params
extra_ports_hint=Ports like 53 are redirected to the main port, needed for DNS type
bulk=With selected
audit=Activity log
backup=Backup (download)
export_csv=Export CSV
auto_delete=Delete expired accounts after N days (0 = never)
server=Server
load=Load
memory=Memory
disk=Disk
uptime_h=Uptime (hours)
time=Time
action=Action
detail=Detail
select_all=Select all"""

_FA = """dashboard=داشبورد
peers=اکانت‌ها
interfaces=اینترفیس‌ها
plans=پلن‌ها
resellers=نماینده‌ها
apikeys=کلیدهای API
settings=تنظیمات
logout=خروج
login=ورود
username=نام کاربری
password=رمز عبور
total=کل
active=فعال
online=آنلاین
expired=منقضی
quota=اتمام حجم
disabled=غیرفعال
flagged=مشکوک (چند دستگاه)
traffic=ترافیک
add=افزودن
create=ساخت
name=نام
note=یادداشت
interface=اینترفیس
days=روز
volume_gb=حجم (گیگ)
unlimited=نامحدود
start_on_connect=شروع شمارش از اولین اتصال
count=تعداد
plan=پلن
none=هیچ
status=وضعیت
ip=آی‌پی
used=مصرف
expires=انقضا
last_seen=آخرین اتصال
actions=عملیات
enable=فعال‌سازی
disable=غیرفعال‌سازی
delete=حذف
renew=تمدید
reset_usage=ریست مصرف
regen_keys=کلید جدید
download=دانلود
qr=کد QR
config=کانفیگ
save=ذخیره
edit=ویرایش
never=هرگز
search=جستجو
all=همه
confirm=مطمئنی؟
endpoint=اندپوینت
port=پورت
subnet=آدرس / ساب‌نت
dns=DNS
mtu=MTU
out_iface=اینترفیس خروجی
pub_ip=آی‌پی عمومی سرور
extra_ports=پورت‌های UDP اضافه (با کاما)
profile=پروفایل پروتکل
signature=پکت امضا (I1)
sig_dns_domain=دامنه DNS برای امضا
regen_params=ساخت مجدد پارامترهای مبهم‌سازی
start=استارت
stop=توقف
apply=اعمال
import_existing=ایمپورت اینترفیس موجود
new_interface=اینترفیس جدید
price=قیمت
reseller_price=قیمت نماینده
balance=موجودی
topup=شارژ
ledger=حسابداری
max_peers=حداکثر اکانت (۰ = نامحدود)
can_delete=اجازه حذف
can_renew=اجازه تمدید
created=ساخته شده
key_shown_once=این کلید را همین الان کپی کن، فقط یک بار نمایش داده می‌شود
single_user=سیاست تک‌دستگاه
off=خاموش
flag_only=فقط هشدار
auto_disable=غیرفعال خودکار
ips_threshold=تعداد آی‌پی متفاوت برای فعال شدن
window_sec=بازه (ثانیه)
change_password=تغییر رمز
new_password=رمز جدید
panel_title=عنوان پنل
language=زبان
no_config=کلید خصوصی ندارد (ایمپورت شده): ساخت کانفیگ ممکن نیست
flagged_warning=این اکانت از چند آی‌پی استفاده شده
running=در حال اجرا
stopped=متوقف
log=لاگ
owner=مالک
endpoint_override=اندپوینت اختصاصی (host یا host:port یا :port)
days_left=روز مانده
of=از
yes=بله
no=خیر
saved=ذخیره شد
error=خطا
copy=کپی
new_account=اکانت جدید
bulk_hint=تعداد بیشتر از ۱ یعنی name-1، name-2 ...
resize_hint=فقط می‌توانی ساب‌نت را بزرگ‌تر کنی (مثلاً /24 به /20)
params_warn=بعد از ساخت مجدد پارامترها کانفیگ‌های قبلی کار نمی‌کنند
clear_flag=پاک کردن هشدار
edit_limits=ویرایش محدودیت‌ها
show_qr=نمایش QR
sub_link=لینک کانفیگ
panel_url=آدرس عمومی پنل (برای لینک‌های API)
fa=فارسی
en=English
cfg_type=نوع کانفیگ
t_standard=استاندارد (ساده و سریع)
t_dns=DNS (شبیه DNS، پورت ۵۳)
t_quic=QUIC (شبیه کوییک)
t_stun=STUN (شبیه تماس تصویری)
default_type=نوع پیش‌فرض کانفیگ
v_classic=کلاسیک (برنامه‌های قدیمی)
v_v31=جدید ۳.۱ (پیشنهادی)
type_hint=فقط کانفیگ کلاینت عوض می‌شود. کلیدها و ترافیک همان می‌ماند.
change_type=تغییر نوع
copied=کپی شد
open_link=لینک کانفیگ (برای ارسال به کاربر)
back=بازگشت
details=جزئیات
advanced=پیشرفته
new_params=پارامتر جدید
extra_ports_hint=پورت‌هایی مثل ۵۳ به پورت اصلی هدایت می‌شوند، برای نوع DNS لازم است
bulk=عملیات روی انتخاب‌شده‌ها
audit=گزارش فعالیت‌ها
backup=بکاپ (دانلود)
export_csv=خروجی CSV
auto_delete=حذف خودکار اکانت‌های منقضی بعد از N روز (۰ = هرگز)
server=سرور
load=بار
memory=رم
disk=دیسک
uptime_h=آپتایم (ساعت)
time=زمان
action=عملیات
detail=جزئیات
select_all=انتخاب همه"""


def _parse(s):
    return dict(l.split("=", 1) for l in s.splitlines() if "=" in l)


TR = {"en": _parse(_EN), "fa": _parse(_FA)}


def make_t(lang):
    d = TR.get(lang, TR["en"])
    return lambda k: d.get(k) or TR["en"].get(k, k)


def _g2j(gy, gm, gd):
    gdm = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    gy2 = gy + 1 if gm > 2 else gy
    days = 355666 + 365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100 + (gy2 + 399) // 400 + gd + gdm[gm - 1]
    jy = -1595 + 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        jm, jd = 1 + days // 31, 1 + days % 31
    else:
        jm, jd = 7 + (days - 186) // 30, 1 + (days - 186) % 30
    return jy, jm, jd


def fmt_date(ts, lang, with_time=False):
    if not ts:
        return "-"
    d = datetime.datetime.fromtimestamp(ts)
    if lang == "fa":
        jy, jm, jd = _g2j(d.year, d.month, d.day)
        s = "%04d/%02d/%02d" % (jy, jm, jd)
    else:
        s = d.strftime("%Y-%m-%d")
    return s + (d.strftime(" %H:%M") if with_time else "")


def fmt_bytes(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return ("%d %s" % (n, u)) if u == "B" else ("%.2f %s" % (n, u))
        n /= 1024
