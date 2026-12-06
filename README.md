# Split Tunnel — تانل تک‌خطی و اوپن‌سورس VLESS / XHTTP

> 🌐 **[سایت گرافیکی آموزش خیلی ساده (ELI5) + سازندهٔ دستورات نصب](https://xemadx.github.io/split-tunnel/)**

---

## به زبان خیلی ساده (ELI5): این تانل چیکار می‌کنه؟

در تانل‌های عادی، هم درخواست‌های تو (**آپلود**) و هم فایل‌ها و فیلم‌هایی که دانلود می‌کنی (**دانلود**) از سرور ایران عبور می‌کنند؛ بنابراین ترافیک سرور ایران زود تمام می‌شود و سرعت می‌افتد.

در **Split Tunnel** کار بین دو سرور تقسیم می‌شود:
- **سرور ایران (`upload`)**: فقط درخواست‌های کوچک تو (**آپلود**) را می‌گیرد و از یک تونل امن رمزنگاری‌شده (`mTLS`) می‌فرستد به سرور خارج. *(نیازی به نصب Xray ندارد.)*
- **سرور خارج (`exit`)**: ترافیک **دانلود** را **مستقیماً** از خود سرور خارج (یا CDN) می‌فرستد به گوشی/کامپیوتر تو — بدون اینکه حجم دانلود از سرور ایران رد شود!

```mermaid
flowchart LR
    C["📱 گوشی / کامپیوتر کاربر"]
    U["🇮🇷 سرور ایران (upload)<br/>فقط split-tunnel<br/>پورت 443"]
    E["🌍 سرور خارج (exit)<br/>Backhaul mTLS (پورت 9443)<br/>+ Xray-core یا پنل 3x-ui"]
    D["⬇️ دانلود مستقیم<br/>پورت 443 سرور خارج"]

    C -- "۱. فقط آپلود" --> U
    U -- "۲. تونل امن mTLS" --> E
    E --> D
    D -- "۳. دانلود مستقیم به کاربر (بدون عبور از ایران)" --> C
```

---

## نصب فوق‌ساده (فقط یک دستور روی هر سرور اوبونتو!)

**پیش‌نیاز قبل از اجرا:** دو ساب‌دامین بسازید و پروکسی کلودفلر را **خاموش (DNS Only)** بگذارید:
- یک دامنه روی IP سرور ایران (مثلاً `up.domain.com`)
- یک دامنه روی IP سرور خارج (مثلاً `down.domain.com`)

### قدم ۱ — فقط روی سرور خارج (Ubuntu) این ۱ خط را بزن:
```bash
curl -fsSL https://raw.githubusercontent.com/xemadx/split-tunnel/main/install.sh -o install.sh && sudo bash install.sh
```
در منوی نصب:
1. عدد **`1`** (Foreign Server) را بزن.
2. دامنهٔ ایران (`up.domain.com:443`) و دامنهٔ خارج (`down.domain.com:443`) را وارد کن.
3. برای پورت Backhaul فقط **Enter** بزن (پیش‌فرض `9443`).
4. اگر هنوز SSL نگرفته‌ای، عدد **`1`** را بزن تا **خود باینری داخلی** گواهی Let's Encrypt بگیرد (بدون نیاز به `apt` یا `certbot`، فقط پورت `80` آزاد باشد و DNS متصل شده باشد).
5. در پایان، لینک اتصال اولین کاربر (`vless://...`) را بهت می‌دهد!
6. در فایروال سرور خارج پورت‌های **`443/tcp`** و **`9443/tcp`** را باز کن.

### قدم ۲ — کپی کردن پوشهٔ `upload` از سرور خارج به سرور ایران:
همان‌جا روی سرور خارج این ۱ دستور را بزن (IP سرور ایران را جایگزین کن):
```bash
scp -r cp-deployment/upload root@YOUR_IRAN_IP:/root/upload
```

### قدم ۳ — فقط روی سرور ایران (Ubuntu) همین ۱ خط را بزن:
```bash
curl -fsSL https://raw.githubusercontent.com/xemadx/split-tunnel/main/install.sh -o install.sh && sudo bash install.sh
```
در منوی نصب:
1. عدد **`2`** (Iran Server) را بزن.
2. مسیر پوشهٔ `upload` را خودش پیدا می‌کند (`/root/upload`) — فقط **Enter** بزن!
3. عدد **`1`** را بزن تا خودش گواهی SSL دامنهٔ ایران را بگیرد و رله را استارت کند.
4. در فایروال سرور ایران پورت **`443/tcp`** را باز کن.

---

## منوی مدیریتی بعد از نصب (`sudo split-tunnel`)

روی هر کدام از سرورها دستور `sudo split-tunnel` را بزنی این منو باز می‌شود:

```text
SPLIT  /  TUNNEL    1.1.1-oss

  -- SETUP ---------------------------------
  [1]  Create node pair        (ساخت دستی جفت تنظیمات)
  [8]  Connect a panel inbound (وصل کردن پنل 3x-ui / NX)

  -- USERS ---------------------------------
  [3]  List users              [4]  Get user link
  [5]  Add user                [6]  Remove user

  -- STATUS --------------------------------
  [2]  Node status             [7]  Host capacity
  [0]  Exit
```

> **نکته:** اگر کاربر جدید اضافه یا حذف کردی (`[5]` یا `[6]`)، یک بار بزن: `sudo systemctl restart split-tunnel-core`

---

## اتصال به پنل (`3x-ui` / `NX` / ...)

1. روی سرور خارج داخل پنل یک اینباند **VLESS** با شبکهٔ **XHTTP**، آدرس Listen برابر `127.0.0.1`، پورت مثلاً `19101`، مسیر `/connect/shop`، حالت `auto` و **TLS خاموش** بساز.
2. دستورات زیر را روی هر سرور بزن:
```bash
# فقط روی سرور خارج:
sudo split-tunnel panel add /connect/shop 127.0.0.1:19101
sudo systemctl restart split-tunnel

# فقط روی سرور ایران:
sudo split-tunnel panel add /connect/shop -
sudo systemctl restart split-tunnel
```
3. برای ساخت لینک کاربران پنل (`3x-ui` لینک صحیح Split Tunnel را نمی‌سازد، پس لینک را از اینجا بگیر):
```bash
# مستقیم روی سرور خارج با UUID کاربر پنل:
sudo split-tunnel panel link /connect/shop USER_UUID admin

# یا از کامپیوتر خودت تونل SSH بزن و http://127.0.0.1:19080 را باز کن:
ssh -N -L 19080:127.0.0.1:19080 root@YOUR_EXIT_IP
```

---

## دستورات مفید روزمره

```bash
sudo split-tunnel status                               # وضعیت JSON گره
journalctl -u split-tunnel -n 50 --no-pager            # لاگ سرویس رله
journalctl -u split-tunnel-core -n 50 --no-pager       # لاگ هسته Xray (سرور خارج)
sudo bash install.sh upgrade                           # آپدیت به آخرین نسخه
```

---

## ساختار کد منبع (Go خالص — بدون کتابخانهٔ خارجی)

| فایل | وظیفه |
|---|---|
| `main.go` | پارس دستورات CLI، منوی تعاملی کنسول، `status` و مدیریت سیگنال‌ها |
| `config.go` | ساختار `node.json` (۱۷ فیلد)، اعتبارسنجی، تولید `core.json` (مسدودسازی رنج خصوصی با `blackhole`) و ساخت لینک `vless://` |
| `setup.go` | صدور CA داخلی (`ECDSA P-256`) و گواهی‌های دو-سالهٔ mTLS برای دو گره |
| `relay.go` | هستهٔ رلهٔ HTTP/2، بافر استخرشدهٔ 32KiB، انتقال `X-CP-Tunnel-Client-IP` و سرور لوکال ادمین |
| `prewarm.go` | چرخش دوره‌ای اتصال‌های Backhaul (`BackhaulMaxAgeSeconds`) و پیش‌گرم‌سازی (`BackhaulPrewarm`) |
| `live_limits.go` | جفت‌کردن نشست آپلود/دانلود (مهلت ۲۰ ثانیه) و محدودیت آی‌پی زنده (`LiveAddressPolicy`) |
| `front.go` / `edgeconfig.go` | فیلتر IP پیش از هندشیک TLS و ژنراتور کانفیگ `HAProxy` |
| `dashboard.go` | داشبورد وب فارسی روی `127.0.0.1:19080` |
| `users.go` / `panel.go` | مدیریت کاربران `core.json` و ثبت مسیرهای پنل |
| `capacity.go` / `bench.go` | ظرفیت‌سنجی لینوکس (`/proc/meminfo`, cgroups) و ابزار تست سرعت `fixture`/`bench` |
| `lock_linux.go` / `lock_other.go` | قفل انحصاری فایل با `flock` |

## مجوز
منتشرشده تحت مجوز **MIT** — باینری‌های آماده برای اوبونتو (`amd64`, `arm64`, `386`) و ویندوز در [Releases](https://github.com/xemadx/split-tunnel/releases).
