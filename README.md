# Split Tunnel (Open-Source VLESS/XHTTP Split Relay)

یک رلهٔ **متن‌باز (MIT)**، مستقل و دو-سروری به زبان **Go خالص (بدون هیچ وابستگی خارجی)** برای پروتکل **VLESS / XHTTP** (بر پایهٔ `Xray-core`).

> 🌐 **[راهنمای جامع گرافیکی + سازندهٔ خودکار دستورات نصب (GitHub Pages)](https://xemadx.github.io/split-tunnel/)**  
> اگر دنبال آموزش تصویری، دیاگرام تعاملی و تولید خودکار دستورات برای سرورهای اوبونتو هستی، مستقیماً سایت بالا را باز کن!

---

## چطور کار می‌کند؟ (دیاگرام جریان ترافیک)

در تانل‌های معمولی، هم آپلود و هم دانلود حجیم از سرور ایران عبور می‌کند. **Split Tunnel** با تفکیک مسیرها، فقط آپلود را از ایران می‌فرستد و دانلود را مستقیماً از سرور خارج برمی‌گرداند:

```mermaid
flowchart LR
    C["📱 کلاینت<br/>(Xray / v2rayN)"]
    U["🇮🇷 سرور ایران (upload)<br/>up.example.org:443<br/>فقط split-tunnel"]
    E["🌍 سرور خارج (exit)<br/>Backhaul mTLS :9443<br/>ECDSA P-256 + HTTP/2"]
    X["⚙️ Xray-core / پنل 3x-ui<br/>127.0.0.1:19081<br/>+ Blackhole رنج خصوصی"]
    D["⬇️ دانلود عمومی (exit)<br/>down.example.org:443"]

    C -- "۱. آپلود (POST + TLS)" --> U
    U -- "۲. Backhaul (HTTP/2 mTLS)" --> E
    E -- "۳. تحویل به هسته محلی" --> X
    X -- "۴. پاسخ دانلود (GET)" --> D
    D -- "۵. بازگشت مستقیم به کلاینت (بدون عبور از ایران)" --> C
```

### خط لولهٔ پردازش داخل `split-tunnel`

```mermaid
flowchart TD
    A["اتصال TCP ورودی"] --> B["frontListener: فیلتر CIDR پیش از هندشیک TLS"]
    B --> C["cappedListener: اعمال سقف MaxStreams"]
    C --> D["liveLimits: جفت‌سازی Upload/Download (مهلت ۲۰s) و LiveAddressPolicy"]
    D --> E["forwardHandler: استخر بافر 32KiB + هدر X-CP-Tunnel-Client-IP"]
    E --> F["poolTransport: چرخش اتصال (BackhaulMaxAgeSeconds) + HEAD Prewarm"]
```

---

## آیا به اسکریپت Bash (`install.sh`) نیاز است؟

برای اینکه روی سرورهای اوبونتو درگیر ساخت کاربر سیستم، تنظیم `systemd`، دانلود `Xray-core` و بررسی `SHA256` نشوید، فایل [install.sh](install.sh) خودش همان **نصاب آسان و خودکار** است. البته می‌توانید از **[سازندهٔ دستورات در سایت GitHub Pages](https://xemadx.github.io/split-tunnel/#builder)** استفاده کنید تا همهٔ دستورات را آماده و کپی‌پست‌شدنی تحویل بگیرید.

---

## نصب سریع روی سرورهای اوبونتو (۴ قدم ساده)

> پیش‌نیاز: روی دامنهٔ ایران و خارج با `certbot` گواهی SSL گرفته باشید.

### ۱. ساخت تنظیمات جفت سرور (یک‌بار روی سرور خارج)
```bash
curl -fL -o install.sh https://raw.githubusercontent.com/xemadx/split-tunnel/main/install.sh
bash install.sh init \
  --upload up.example.org:443 \
  --download down.example.org:443 \
  --download-name down.example.org \
  --backhaul down.example.org:9443 \
  --out cp-deployment
```

### ۲. نصب روی سرور خارج (`exit`)
```bash
sudo bash install.sh install ./cp-deployment/exit \
  /etc/letsencrypt/live/down.example.org/fullchain.pem \
  /etc/letsencrypt/live/down.example.org/privkey.pem

# دریافت لینک اتصال اولین کاربر:
sudo split-tunnel user link first-user
```

### ۳. انتقال پوشهٔ `upload` و نصب روی سرور ایران (`upload`)
پوشهٔ `cp-deployment/upload` را به سرور ایران منتقل کنید و اجرا کنید:
```bash
curl -fL -o install.sh https://raw.githubusercontent.com/xemadx/split-tunnel/main/install.sh
sudo bash install.sh install ./upload \
  /etc/letsencrypt/live/up.example.org/fullchain.pem \
  /etc/letsencrypt/live/up.example.org/privkey.pem
```

### ۴. داشبورد وب فارسی
از کامپیوتر خودتان به گره مورد نظر SSH بزنید و آدرس `http://127.0.0.1:19080` را باز کنید:
```bash
ssh -N -L 19080:127.0.0.1:19080 root@YOUR_SERVER_IP
```

---

## اتصال به پنل‌ها (`3x-ui` / `NX` / ...)
روی سرور خارج یک اینباند محلی `VLESS + XHTTP` (بدون TLS، روی `127.0.0.1:19101` با مسیر `/connect/shop`) بسازید و ثبت کنید:
```bash
# سرور خارج
sudo split-tunnel panel add /connect/shop 127.0.0.1:19101
sudo systemctl restart split-tunnel

# سرور ایران
sudo split-tunnel panel add /connect/shop -
sudo systemctl restart split-tunnel
```

---

## ساختار ماژول‌های سورس‌کد (Go خالص)

| فایل | وظیفه |
|---|---|
| `main.go` | پارس دستورات CLI، منوی تعاملی کنسول، `status` و مدیریت سیگنال‌ها |
| `config.go` | ساختار `node.json` (۱۷ فیلد)، اعتبارسنجی، تولید `core.json` (به‌همراه مسدودسازی رنج‌های خصوصی با `blackhole`) و ساخت لینک `vless://` |
| `setup.go` | دستور `init`: صدور CA داخلی (`ECDSA P-256`) و گواهی‌های دو-سالهٔ mTLS برای دو گره |
| `relay.go` | هستهٔ رلهٔ HTTP/2، بافر استخرشدهٔ 32KiB، انتقال `X-CP-Tunnel-Client-IP` / `X-Forwarded-For`، سقف `MaxStreams` و سرور لوکال ادمین |
| `prewarm.go` | چرخش دوره‌ای اتصال‌های Backhaul (`BackhaulMaxAgeSeconds`) و پیش‌گرم‌سازی (`BackhaulPrewarm` با `HEAD`) |
| `live_limits.go` | جفت‌کردن نشست آپلود/دانلود (مهلت ۲۰ ثانیه) و اعمال محدودیت آی‌پی زنده (`LiveAddressPolicy`) |
| `front.go` | فیلتر IP پیش از هندشیک TLS (`FrontNetworks`) برای حالت پشت پراکسی یا CDN |
| `edgeconfig.go` | دستور `front-config`: تولید پیکربندی آمادهٔ `HAProxy` در حالت `mode tcp` |
| `dashboard.go` | داشبورد وب فارسی تک‌فایلی روی `127.0.0.1:19080` برای مشاهدهٔ آمار زنده و ساخت لینک پنل |
| `users.go` | دستور `user` (`list`/`add`/`remove`/`link`/`json`) و خروجی کامل کلاینت Xray با SOCKS5 (`127.0.0.1:10808`) |
| `panel.go` | دستور `panel add /connect/NAME TARGET` برای اتصال به اینباند پنل‌ها |
| `capacity.go` | محاسبهٔ ظرفیت سخت‌افزاری میزبان از `/proc/meminfo`، cgroups v1/v2 و `/proc/self/limits` |
| `bench.go` | دستورهای `fixture` و `bench` (دارای کلاینت SOCKS5 داخلی بدون کتابخانهٔ خارجی) |
| `lock_linux.go` / `lock_other.go` | قفل فایل انحصاری با `flock` در لینوکس |

---

## باینری‌های آماده و بیلد خودکار (GitHub Actions)
باینری‌های کامپایل‌شده برای **اوبونتو/لینوکس (`amd64`, `arm64`, `386`)** و **ویندوز (`amd64`)** در صفحهٔ [Releases](https://github.com/xemadx/split-tunnel/releases) موجودند.  
در هر Push روی `main`، ورک‌فلو [ci-release.yml](.github/workflows/ci-release.yml) دستورات `go vet ./...` و `go test -v -race ./...` را اجرا و باینری‌ها را بیلد می‌کند.

## مجوز
منتشرشده تحت مجوز **MIT** — تمام سورس‌کد به‌صورت آزاد قابل بررسی، تغییر و توسعه است.
