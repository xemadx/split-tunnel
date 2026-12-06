# Split Tunnel (Open-Source VLESS/XHTTP Split Relay)

یک رلهٔ **متن‌باز (MIT)**، مستقل و دو-سروری به زبان **Go خالص (بدون هیچ وابستگی خارجی)** برای پروتکل **VLESS / XHTTP** (بر پایهٔ `Xray-core`).

در این معماری مسیر **آپلود** و **دانلود** از هم تفکیک می‌شوند:
- **گرهٔ آپلود (`upload` — سرور ایران):** ترافیک آپلود (`POST`) را با TLS معتبر می‌گیرد و از طریق اتصال **HTTP/2 + mTLS (ECDSA P-256)** روی Backhaul به گرهٔ خروجی می‌فرستد. (نیازی به Xray ندارد.)
- **گرهٔ خروجی (`exit` — سرور خارج):** درخواست‌ها را تحویل هستهٔ محلی `Xray-core` (یا اینباند XHTTP پنل‌هایی مثل `3x-ui` / `NX`) می‌دهد و بدنهٔ پاسخ (**دانلود / `GET`**) مستقیماً از گرهٔ خارج (یا لبهٔ آن) به کلاینت برمی‌گردد.

---

## معماری کد و ماژول‌ها

کل پروژه فقط با کتابخانهٔ استاندارد Go نوشته شده است:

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

## شروع سریع

### ۱. ساخت تنظیمات جفت سرور
روی یک سیستم یا یکی از سرورها:
```bash
./split-tunnel init \
  --upload up.example.org:443 \
  --download down.example.org:443 \
  --download-name down.example.org \
  --backhaul link.example.org:9443 \
  --out cp-deployment
```
پوشهٔ `cp-deployment/upload` را به سرور ایران و `cp-deployment/exit` را به سرور خارج منتقل کنید.

### ۲. نصب روی سرورهای لینوکسی (systemd)
پس از گرفتن گواهی TLS دامنهٔ هر گره (مثلاً با Certbot):
```bash
curl -fL -o install.sh https://raw.githubusercontent.com/xemadx/split-tunnel/main/install.sh

# روی سرور خارج
sudo bash install.sh install ./exit /etc/letsencrypt/live/down.example.org/fullchain.pem /etc/letsencrypt/live/down.example.org/privkey.pem

# روی سرور ایران
sudo bash install.sh install ./upload /etc/letsencrypt/live/up.example.org/fullchain.pem /etc/letsencrypt/live/up.example.org/privkey.pem
```

### ۳. اتصال به پنل (`3x-ui` / `NX` / ...)
روی سرور خارج یک اینباند محلی `VLESS + XHTTP` (بدون TLS، روی `127.0.0.1:19101` با مسیر `/connect/shop`) بسازید و ثبت کنید:
```bash
# سرور خارج
sudo split-tunnel panel add /connect/shop 127.0.0.1:19101
sudo systemctl restart split-tunnel

# سرور ایران
sudo split-tunnel panel add /connect/shop -
sudo systemctl restart split-tunnel
```

### ۴. داشبورد فارسی
از کامپیوتر خودتان تونل SSH بزنید و آدرس `http://127.0.0.1:19080` را باز کنید:
```bash
ssh -N -L 19080:127.0.0.1:19080 user@your-server
```

---

## بیلد و تست (GitHub Actions)
در هر Push روی `main`، ورک‌فلو [ci-release.yml](.github/workflows/ci-release.yml) دستورات `go vet ./...` و `go test -v -race ./...` را اجرا کرده و باینری‌های `linux/amd64`، `linux/arm64` و `windows/amd64` را می‌سازد. برای انتشار خودکار در Releases کافی است یک تگ `v*` (مثلاً `v1.0.0`) بزنید.

## مجوز
منتشرشده تحت مجوز **MIT** — تمام سورس‌کد به‌صورت آزاد قابل بررسی، تغییر و توسعه است.
