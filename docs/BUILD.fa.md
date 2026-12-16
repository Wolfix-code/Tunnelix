<div dir="rtl">

# ساخت Tunnelix

[English](BUILD.md) · **فارسی**

این راهنما ساخت Tunnelix از سورس، اجرای تست‌ها و تغییر کد را توضیح می‌دهد.

## فهرست

1. [پیش‌نیازها](#1)
2. [دریافت سورس](#2)
3. [فایل‌های جانبی](#3)
4. [اندروید](#4)
5. [دسکتاپ: ویندوز، لینوکس، macOS](#5)
6. [تست‌ها](#6)
7. [شمارهٔ نسخه](#7)
8. [هر چیز کجاست](#8)
9. [نصب خروجی](#9)
10. [مشکلات رایج](#10)

<a id="1"></a>
## ۱. پیش‌نیازها

| ابزار | برای | دانلود |
|---|---|---|
| .NET 10 SDK | برنامهٔ دسکتاپ (همهٔ سیستم‌عامل‌ها) | https://dotnet.microsoft.com/download/dotnet/10.0 |
| JDK 17 و Android SDK 34 (build-tools 34) | برنامهٔ اندروید | [Android Studio](https://developer.android.com/studio) هر دو را دارد |
| Git | دریافت سورس | https://git-scm.com |

اختیاری، فقط برای بسته‌های لینوکس:

| ابزار | برای |
|---|---|
| `rpmbuild` | بستهٔ rpm (`apt install rpm` / `dnf install rpm-build`) |
| `bsdtar` و `zstd` | بستهٔ آرچ (`apt install libarchive-tools zstd`) |

`appimagetool` خودکار دانلود می‌شود. برای ساخت نسخهٔ مک، Xcode Command Line Tools هم لازم است (`xcode-select --install`).

روی لینوکس بدون Android Studio، اسکریپت `tools/setup-toolchains-linux.sh` همهٔ ابزارها را در یک پوشه دانلود می‌کند: JDK 17، Android SDK و .NET SDK. دستورش این است: `TOOLS=/opt/tunnelix-tools bash tools/setup-toolchains-linux.sh`

اگر Android SDK یا JDK در مسیر پیش‌فرض نیست، `ANDROID_HOME` و `JAVA_HOME` را تنظیم کنید.

<a id="2"></a>
## ۲. دریافت سورس

<div dir="ltr">

```bash
git clone https://github.com/Wolfix-code/Tunnelix.git
cd Tunnelix
```

</div>

در ویندوز پروژه را در مسیری کوتاه، بدون فاصله و بدون حروف فارسی بگذارید (مثلاً `C:\dev\Tunnelix`). Gradle با مسیرهای طولانی یا غیرانگلیسی مشکل دارد.

<a id="3"></a>
## ۳. فایل‌های جانبی

Xray-core و کتابخانهٔ Xray اندروید در مخزن نیستند. اسکریپت زیر نسخه‌های مشخص‌شده را از صفحهٔ رسمی GitHub آن‌ها دانلود می‌کند و SHA-256 را بررسی می‌کند:

<div dir="ltr">

```bash
bash tools/fetch-deps.sh            # all; or: android | windows | linux | macos
```

</div>

- در ویندوز: `powershell -ExecutionPolicy Bypass -File tools\fetch-deps.ps1`
- برای دانلود دوباره: `FORCE=1` (در ویندوز: `-Force`)
- اسکریپت‌های ساخت پایین این کار را خودشان انجام می‌دهند.

| فایل | منبع |
|---|---|
| `android/app/libs/libv2ray.aar` | [AndroidLibXrayLite v26.12.11](https://github.com/2dust/AndroidLibXrayLite/releases/tag/v26.12.11) |
| `desktop/Tunnelix.Desktop/Native/xray/xray.exe.gz` | [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)، فایل `Xray-windows-64.zip` فشرده‌شده با gzip |
| `desktop/Tunnelix.Desktop/Native/xray/linux-{x64,arm64}/xray` | همان صفحه، `Xray-linux-64.zip` و `Xray-linux-arm64-v8a.zip` |
| `desktop/Tunnelix.Desktop/Native/xray/macos-{x64,arm64}/xray` | همان صفحه، `Xray-macos-64.zip` و `Xray-macos-arm64-v8a.zip` |

اگر به GitHub دسترسی ندارید، این فایل‌ها را دستی دانلود کنید و در همین مسیرها بگذارید.

<a id="4"></a>
## ۴. اندروید


### ساخت

| سیستم | دستور |
|---|---|
| ویندوز | `tools\build-android.bat` |
| لینوکس / مک | `(cd android && ./gradlew :app:assembleRelease) && bash tools/collect-apks.sh release` |

بار اول Gradle و کتابخانه‌ها دانلود می‌شوند و ساخت ۵ تا ۱۵ دقیقه طول می‌کشد. دفعه‌های بعد حدود یک دقیقه. خروجی در پوشهٔ `release/` است:

| فایل | برای |
|---|---|
| `Tunnelix-<ver>-android-arm64-v8a.apk` | بیشتر گوشی‌ها (۶۴ بیتی) |
| `Tunnelix-<ver>-android-armeabi-v7a.apk` | گوشی‌های قدیمی ۳۲ بیتی |
| `Tunnelix-<ver>-android-universal.apk` | همهٔ دستگاه‌ها (حجم بیشتر) |

بدون کلید، Gradle فایل‌های `*-unsigned.apk` می‌سازد و اندروید آن‌ها را نصب نمی‌کند. می‌شود بعداً امضایشان کرد:
- دستور: `bash tools/sign-apk.sh` (در ویندوز: `tools\sign-apk.bat`)؛
- همهٔ `release/*-unsigned.apk`ها را امضا می‌کند، یا فقط فایل‌هایی را که به آن بدهید.

### Android Studio

1. یک‌بار `fetch-deps` را اجرا کنید (بخش ۳).
2. **File → Open** و پوشهٔ `android` را انتخاب کنید، نه ریشهٔ مخزن را.
3. صبر کنید Gradle Sync تمام شود. اگر پیشنهاد ارتقای Android Gradle Plugin آمد، قبول نکنید. پروژه با AGP 8.5.2 و Gradle 8.7 کار می‌کند.
4. دکمهٔ **Run ▶** نسخهٔ debug را با نام `com.tunnelix.app.debug` کنار نسخهٔ اصلی نصب می‌کند.

APKهای release که از IDE ساخته می‌شوند در `android/app/build/outputs/apk/release/` هستند. دستور `bash tools/collect-apks.sh release` آن‌ها را با همان نام‌های بالا در `release/` کپی می‌کند.

<a id="5"></a>
## ۵. دسکتاپ: ویندوز، لینوکس، macOS

برنامهٔ دسکتاپ یک کد Avalonia / .NET 10 در پوشهٔ `desktop/` است.

> **نسخه‌های لینوکس و macOS تا الان توسط سازنده تست نشده‌اند.** CI آن‌ها را می‌سازد و از بررسی‌های خودکار رد می‌شوند، ولی تست روی سیستم واقعی بر عهدهٔ خود کاربر است. گزارش مشکل خوشحالمان می‌کند.

### ویندوز

<div dir="ltr">

```
tools\build-windows.bat
```

</div>

خروجی `release\Tunnelix-<ver>-windows-x64.exe` است: یک فایل تکی، حدود ۶۵ مگابایت، با Xray و Wintun داخلش، که دسترسی ادمین می‌خواهد.

### لینوکس (یا WSL)

<div dir="ltr">

```bash
bash tools/build-desktop.sh                 # Windows exe + Linux x64 and ARM64 packages → dist/
bash tools/build-desktop.sh linux-x64       # one target: windows | linux-x64 | linux-arm64
bash tools/package-linux.sh arm64 deb       # one package type
```

</div>

خروجی بسته‌های deb، rpm، AppImage و آرچ (`.pkg.tar.zst`) برای x64 و ARM64 است.

### آرچ لینوکس

<div dir="ltr">

```bash
cd packaging/arch && makepkg -si
```

</div>

این دستور نسخهٔ تگ‌شده را از سورس می‌سازد و از Xray مخزن آرچ استفاده می‌کند.

### macOS

روی مک:

<div dir="ltr">

```bash
bash tools/fetch-deps.sh macos
bash tools/package-macos.sh arm64           # Intel Mac: x64
```

</div>

خروجی: `dist/Tunnelix-<ver>-macos-arm64.dmg`

- نسخهٔ مک فعلاً **فقط حالت Proxy** دارد. حالت VPN (TUN) پیاده نشده است.
- برنامه امضای اپل ندارد. بار اول روی **Tunnelix** راست‌کلیک کنید و **Open** را بزنید، یا این دستور را اجرا کنید: `xattr -dr com.apple.quarantine /Applications/Tunnelix.app`

### IDE

فایل `desktop/Tunnelix.slnx` را در Visual Studio، Rider یا VS Code باز کنید و **Tunnelix.Desktop** را اجرا کنید. در ویندوز آن را به‌صورت Administrator اجرا کنید.

با `TUNNELIX_DEMO=1` رابط کاربری با دادهٔ نمونه و بدون شبکه باز می‌شود.

<a id="6"></a>
## ۶. تست‌ها

| چه چیزی | دستور |
|---|---|
| هستهٔ پروتکل‌ها (#C) | `cd desktop/Tunnelix.CoreTest && dotnet run -c Release -- unit` |
| رابط کاربری دسکتاپ، بدون نمایشگر، با عکس | `bash tools/ui-test.sh` → `desktop/review/shots/` |
| عکس‌های رابط کاربری اندروید (Robolectric) | `cd android && ./gradlew :app:testDebugUnitTest` → `android/app/build/shots*` |

<a id="7"></a>
## ۷. شمارهٔ نسخه

همهٔ پلتفرم‌ها یک نسخهٔ مشترک دارند. برای تغییرش:

<div dir="ltr">

```bash
bash tools/set-version.sh 2.2.0             # Windows: powershell -ExecutionPolicy Bypass -File tools\set-version.ps1 2.2.0
```

</div>

این دستور این تغییرها را می‌دهد:
- `<Version>` در `desktop/Directory.Build.props`؛
- `versionName` در `android/app/build.gradle.kts`؛
- `versionCode` را یکی بالا می‌برد. اندروید فقط آپدیتی را نصب می‌کند که `versionCode` بزرگ‌تری داشته باشد.

تغییرات را در `CHANGELOG.md` بنویسید. CI بخش اول این فایل را متن Release می‌کند.

<a id="8"></a>
## ۸. هر چیز کجاست

<div dir="ltr">

```
android/app      Android app (UI built in code, no XML layouts)
android/core     protocol core in Kotlin: SSTP, PPP, L2TP/IPsec, OpenVPN, VPN Gate parser
desktop/Tunnelix.Core       protocol core in C#
desktop/Tunnelix.Desktop    Avalonia desktop app
desktop/Tunnelix.CoreTest   core tests
desktop/Tunnelix.UiTests    headless UI harness
packaging/       systemd service, .desktop file, icons, Arch PKGBUILD
tools/           build, packaging, signing and version scripts
shared/          country database (geo-country.bin.gz)
art/             app icon and country flags
```

</div>

**اندروید** (`android/app/src/main/java/com/tunnelix/app/`):

| فایل | محتوا |
|---|---|
| `MainActivity.kt` | صفحهٔ اصلی: Home، Discover، Settings، Status |
| `Ui.kt`، `Anim.kt` | رنگ‌های تم، دکمه‌ها، کارت‌ها، انیمیشن‌ها |
| `V2Ui.kt`، `V2Store.kt`، `V2Tester.kt`، `V2VpnService.kt` | بخش V2Ray (Xray) |
| `SstpVpnService.kt`، `Tunnels.kt`، `VpnHub.kt` | سرویس VPN برای SSTP، L2TP و OpenVPN |
| `Store.kt`، `Prefs.kt` | سرورها و تنظیمات ذخیره‌شده |
| `Updater.kt` | بررسی آپدیت از GitHub Releases |
| `app/build.gradle.kts` | نسخه، `applicationId`، امضا |

**دسکتاپ** (`desktop/Tunnelix.Desktop/`):

| مسیر | محتوا |
|---|---|
| `Views/` | پنجرهٔ اصلی و صفحه‌ها |
| `Shell/AppCore*.cs` | منطق برنامه: اتصال، لیست‌ها، V2Ray، tray، آپدیت |
| `Shell/Dialogs.cs` | افزودن/ویرایش سرور، QR، پنجره‌های تأیید |
| `Theme/Palette.cs`، `Controls/`، `Styles/` | رنگ‌ها و کنترل‌های سفارشی |
| `Engine/` | مدیریت تونل، تنظیمات، اجرای Xray، آپدیت |
| `Platform/Windows`، `Platform/Linux`، `Platform/Mac` | مسیرها، DNS، Wintun، سرویس root، nftables |

محل ذخیرهٔ تنظیمات:
- ویندوز: `%APPDATA%\Tunnelix\`
- لینوکس: `~/.config/Tunnelix/`

**دیتابیس کشورها:** فایل `shared/geo-country.bin.gz` از DB-IP Lite با مجوز CC BY 4.0 است. برای به‌روزکردنش `python3 tools/make-geo.py` را اجرا کنید و دوباره build بگیرید.

<a id="9"></a>
## ۹. نصب خروجی

**اندروید**

- APK را به گوشی منتقل کنید و بازش کنید. وقتی اندروید پرسید، اجازهٔ نصب از همان برنامه را بدهید.
- یا با USB debugging نصب کنید: `adb install -r release/Tunnelix-<ver>-android-arm64-v8a.apk`
- اگر Play Protect هشدار «برنامهٔ ناشناس» داد، **More details → Install anyway** را بزنید.

**ویندوز**

- فایل exe بدون امضا هشدار SmartScreen می‌دهد («Windows protected your PC»). روی **More info → Run anyway** بزنید، یا روی فایل راست‌کلیک کنید و **Properties → Unblock** را تیک بزنید.
- فایلی که روی همان سیستم build شده باشد این هشدار را ندارد.

**لینوکس**

| بسته | دستور نصب |
|---|---|
| deb | `sudo apt install ./tunnelix_<ver>_amd64.deb` |
| rpm | `sudo dnf install ./tunnelix-<ver>-1.x86_64.rpm` |
| آرچ | `sudo pacman -U ./tunnelix-<ver>-1-x86_64.pkg.tar.zst` |

هر سه بسته سرویس root به نام `tunnelix.service` را نصب و روشن می‌کنند. حالت VPN به این سرویس نیاز دارد. وضعیتش را با `systemctl status tunnelix` ببینید.

AppImage را با `chmod +x` اجرایی کنید و اجرا کنید. برای حالت VPN یک‌بار این دستور را بزنید:
`sudo ./Tunnelix-<ver>-x86_64.AppImage --install-service`
برای حذف سرویس: `--uninstall-service`

<a id="10"></a>
## ۱۰. مشکلات رایج

| مشکل | راه‌حل |
|---|---|
| `running scripts is disabled on this system` | از فایل‌های `.bat` استفاده کنید یا `powershell -ExecutionPolicy Bypass -File …` |
| `SDK location not found` | Android Studio را یک‌بار باز کنید تا SDK نصب شود، یا `ANDROID_HOME` را تنظیم کنید |
| `JAVA_HOME is not set` | Android Studio یا JDK 17 را نصب کنید و `JAVA_HOME` را تنظیم کنید |
| `Could not find libv2ray.aar` یا `CS1566 … xray.exe.gz` | `fetch-deps` را اجرا کنید (بخش ۳) |
| `SHA-256 mismatch` | دانلود ناقص است. دوباره اجرا کنید: `FORCE=1 bash tools/fetch-deps.sh` (در ویندوز `-Force`) |
| دانلود Gradle یا کتابخانه‌ها timeout می‌شود | مشکل شبکه است. فقط ساخت اول به اینترنت نیاز دارد |
| `OutOfMemoryError` / `Gradle daemon disappeared` | مقدار `-Xmx1100m` را در `android/gradle.properties` بیشتر کنید، مثلاً `-Xmx2048m` |
| «App not installed as package appears to be invalid» | APK امضا نشده است. امضایش کنید (بخش ۴) |
| «App not installed» / «package conflicts» | برنامهٔ نصب‌شده با کلید دیگری امضا شده یا `versionCode` بالاتری دارد. اول حذفش کنید |
| آنتی‌ویروس exe یا `xray` را پاک می‌کند | این تشخیص اشتباه برای ابزارهای VPN و پروکسی رایج است. پوشه را استثنا کنید، یا فایل را در https://www.microsoft.com/wdsi/filesubmission گزارش کنید |
| بعد از تغییر کد، Android Studio خطای قدیمی نشان می‌دهد | **Build → Clean Project** و بعد **File → Sync Project with Gradle Files** |

</div>
