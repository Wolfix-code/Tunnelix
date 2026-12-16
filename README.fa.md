<div align="center">

<img src="docs/logo.png" width="112" alt="Tunnelix" />

# Tunnelix

**کلاینت VPN و پروکسی چندپروتکلی برای اندروید، ویندوز، لینوکس و macOS**

SSTP · L2TP/IPsec · OpenVPN · WireGuard · V2Ray (Xray-core) 

[![Build](https://github.com/Wolfix-code/Tunnelix/actions/workflows/build.yml/badge.svg)](https://github.com/Wolfix-code/Tunnelix/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/Wolfix-code/Tunnelix?logo=github&color=6E56CF)](https://github.com/Wolfix-code/Tunnelix/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Wolfix-code/Tunnelix/total?logo=github&color=2EA043)](https://github.com/Wolfix-code/Tunnelix/releases)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
<br />
![Android](https://img.shields.io/badge/Android-7.0%2B-3DDC84?logo=android&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64-FCC624?logo=linux&logoColor=black)
![Arch Linux](https://img.shields.io/badge/Arch%20Linux-pacman-1793D1?logo=archlinux&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-Intel%20%7C%20Apple%20silicon-000000?logo=apple&logoColor=white)
<br />
![.NET](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet&logoColor=white)
![Avalonia](https://img.shields.io/badge/Avalonia-12-8B44AC)
![Kotlin](https://img.shields.io/badge/Kotlin-Android-7F52FF?logo=kotlin&logoColor=white)
![Xray-core](https://img.shields.io/badge/Xray--core-26.11-1F6FEB)

[English](README.md) · **فارسی**

<img src="docs/screenshots/desktop-home-dark.png" width="760" alt="Tunnelix desktop" />

</div>

<div dir="rtl">

## ویژگی‌ها

- **SSTP، L2TP/IPsec، OpenVPN و WireGuard** که مستقیم با Kotlin و C# پیاده شده‌اند؛ بدون `openvpn.exe`، درایور TAP یا WireGuard، یا پروفایل VPN سیستم.
  WireGuard با reserved مخصوص WARP، نویز و تنظیمات AmneziaWG؛ کانفیگ رایگان Cloudflare WARP در Discover.
- **V2Ray** با Xray-core: پروتکل‌های VLESS (REALITY)، VMess، Trojan، Shadowsocks و Hysteria2. اشتراک (با لینک یا بدون لینک) با به‌روزرسانی خودکار، تست پینگ، QR، TLS fragment و Mux.
- **VPN Gate** با بررسی زنده‌بودن سرور و به‌روزرسانی خودکار آینه‌ها.
- **اسکنر IP**: پیدا کردن IPهای سالم در رنج‌های CDN یا هر رنج دلخواه (TCP، TLS / HTTP، تأخیر واقعی، سرعت) و endpointهای سالم WARP.
- **DNS رمزگذاری‌شده** (DoH / DoT) برای نام سرورها وقتی DNS سیستم فیلتر شده است – جدا برای هر پروتکل.
- **حالت VPN** برای کل دستگاه یا **حالت Proxy** (SOCKS5 + HTTP محلی، پروکسی سیستم، اشتراک در شبکهٔ محلی با رمز اختیاری).
- Kill switch، جلوگیری از نشت DNS و IPv6، SNI پوششی، تونل جزئی (دامنه، رنج IP، گزینهٔ ایران)، اتصال مجدد خودکار.
- صفحه‌های Status، Log و Requests؛ بررسی نسخهٔ جدید از GitHub Releases داخل برنامه.

## تصاویر

| دسکتاپ                                                            |                                                                 |                                                                 |
| ----------------------------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| <img src="docs/screenshots/desktop-home-light.png" width="280" /> | <img src="docs/screenshots/desktop-discover.png" width="280" /> | <img src="docs/screenshots/desktop-settings.png" width="280" /> |

| اندروید                                                          |                                                                   |                                                                 |                                                                 |
| ---------------------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| <img src="docs/screenshots/android-home-dark.png" width="170" /> | <img src="docs/screenshots/android-home-light.png" width="170" /> | <img src="docs/screenshots/android-discover.png" width="170" /> | <img src="docs/screenshots/android-settings.png" width="170" /> |

## دانلود

از صفحهٔ [**Releases**](../../releases):

| پلتفرم            | فایل                                                                                                    |
| ----------------- | ------------------------------------------------------------------------------------------------------- |
| اندروید ۷ به بالا | `arm64-v8a.apk` (بیشتر گوشی‌ها)، `armeabi-v7a.apk` (گوشی‌های قدیمی ۳۲ بیتی)، `universal.apk` (همه)      |
| ویندوز ۱۰/۱۱ x64  | `Tunnelix-<ver>-windows-x64.exe`                                                                        |
| دبیان / اوبونتو   | `tunnelix_<ver>_amd64.deb` ← `sudo apt install ./tunnelix_*.deb`                                        |
| فدورا / openSUSE  | `tunnelix-<ver>-1.x86_64.rpm` ← `sudo dnf install ./tunnelix-*.rpm`                                     |
| آرچ / مانجارو     | `tunnelix-<ver>-1-x86_64.pkg.tar.zst` ← `sudo pacman -U ./tunnelix-*.pkg.tar.zst`                       |
| هر لینوکسی        | `Tunnelix-<ver>-x86_64.AppImage` (برای حالت VPN یک بار: `sudo ./Tunnelix-*.AppImage --install-service`) |
| macOS 12 به بالا  | `macos-arm64.dmg` (Apple silicon) / `macos-x64.dmg` (اینتل) – فقط حالت Proxy                            |

> [!WARNING]
> **نسخه‌های لینوکس و macOS تا الان تست نشده‌اند.** خودکار ساخته و بررسی می‌شوند، ولی تست روی سیستم واقعی بر عهدهٔ خود کاربر است. لطفاً مشکلات را در [Issues](../../issues) گزارش کنید.

macOS: برنامه امضای اپل ندارد؛ بار اول روی Tunnelix راست‌کلیک ← **Open**، یا:
`xattr -dr com.apple.quarantine /Applications/Tunnelix.app`

## ساخت از سورس

راهنمای کامل: [`docs/BUILD.fa.md`](docs/BUILD.fa.md) ([English](docs/BUILD.md)) · امضا و انتشار: [`docs/SIGNING.md`](docs/SIGNING.md)

</div>

```bash
bash tools/fetch-deps.sh
(cd android && ./gradlew :app:assembleRelease) && bash tools/collect-apks.sh   # Android
bash tools/build-desktop.sh                                                    # Windows + Linux
bash tools/fetch-deps.sh macos && bash tools/package-macos.sh arm64            # macOS (on a Mac)
```

<div dir="rtl">

## مجوز

[GPL-3.0-or-later](LICENSE) © 2026 Wolfix · [github.com/Wolfix-code](https://github.com/Wolfix-code)

</div>
