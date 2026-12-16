# Building Tunnelix

**English** · [فارسی](BUILD.fa.md)

This guide covers building Tunnelix from source, running the tests and changing the code. 


## Contents

1. [Requirements](#1-requirements)
2. [Get the source](#2-get-the-source)
3. [Third-party binaries](#3-third-party-binaries)
4. [Android](#4-android)
5. [Desktop: Windows, Linux, macOS](#5-desktop-windows-linux-macos)
6. [Tests](#6-tests)
7. [Version number](#7-version-number)
8. [Where things are](#8-where-things-are)
9. [Installing your build](#9-installing-your-build)
10. [Troubleshooting](#10-troubleshooting)

## 1. Requirements

| Tool | Needed for | Download |
|---|---|---|
| .NET 10 SDK | desktop app (all platforms) | https://dotnet.microsoft.com/download/dotnet/10.0 |
| JDK 17 and Android SDK 34 (build-tools 34) | Android app | [Android Studio](https://developer.android.com/studio) includes both |
| Git | getting the source | https://git-scm.com |

Optional, Linux packages only:

| Tool | Needed for |
|---|---|
| `rpmbuild` | `.rpm` packages (`apt install rpm` / `dnf install rpm-build`) |
| `bsdtar`, `zstd` | Arch packages (`apt install libarchive-tools zstd`) |

`appimagetool` is downloaded automatically. macOS builds also need the Xcode command line tools
(`xcode-select --install`).

On Linux without Android Studio, `tools/setup-toolchains-linux.sh` downloads JDK 17, the Android SDK and the .NET SDK into
one folder (`TOOLS=/opt/tunnelix-tools bash tools/setup-toolchains-linux.sh`).

If the Android SDK or the JDK is not in the default location, set `ANDROID_HOME` and `JAVA_HOME`.

## 2. Get the source

```bash
git clone https://github.com/Wolfix-code/Tunnelix.git
cd Tunnelix
```

On Windows, use a short path without spaces or non-ASCII characters (for example `C:\dev\Tunnelix`). Gradle has
problems with long or non-ASCII paths.

## 3. Third-party binaries

Xray-core and the Android Xray library are not in the repository. The fetch script downloads the pinned versions from
their official GitHub releases and checks their SHA-256:

```bash
bash tools/fetch-deps.sh            # all; or: android | windows | linux | macos
```

On Windows: `powershell -ExecutionPolicy Bypass -File tools\fetch-deps.ps1`. To download again, use `FORCE=1` (Windows: `-Force`).
The build scripts below run it for you.

| File | Source |
|---|---|
| `android/app/libs/libv2ray.aar` | [AndroidLibXrayLite v26.12.11](https://github.com/2dust/AndroidLibXrayLite/releases/tag/v26.12.11) |
| `desktop/Tunnelix.Desktop/Native/xray/xray.exe.gz` | [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9), `Xray-windows-64.zip`, gzip-compressed |
| `desktop/Tunnelix.Desktop/Native/xray/linux-{x64,arm64}/xray` | same release, `Xray-linux-64.zip` / `Xray-linux-arm64-v8a.zip` |
| `desktop/Tunnelix.Desktop/Native/xray/macos-{x64,arm64}/xray` | same release, `Xray-macos-64.zip` / `Xray-macos-arm64-v8a.zip` |

Without access to GitHub, download them by hand and put them at these paths.

## 4. Android


### Build

| System | Command |
|---|---|
| Windows | `tools\build-android.bat` |
| Linux / macOS | `(cd android && ./gradlew :app:assembleRelease) && bash tools/collect-apks.sh release` |

The first build downloads Gradle and the libraries (5–15 minutes); later builds take about a minute. The output is
in `release/`:

| File | For |
|---|---|
| `Tunnelix-<ver>-android-arm64-v8a.apk` | most phones (64-bit) |
| `Tunnelix-<ver>-android-armeabi-v7a.apk` | older 32-bit phones |
| `Tunnelix-<ver>-android-universal.apk` | any device (larger) |

Without a key, Gradle builds `*-unsigned.apk` files, and Android refuses to install them. Sign them later with
`bash tools/sign-apk.sh` (Windows: `tools\sign-apk.bat`). It signs every `release/*-unsigned.apk`, or only the files
you pass.

### Android Studio

1. Run `fetch-deps` once (section 3).
2. **File → Open** and select the `android` folder, not the repository root.
3. Wait for Gradle sync. If Android Studio offers to upgrade the Android Gradle Plugin, decline. The project uses
   AGP 8.5.2 and Gradle 8.7.
4. **Run ▶** installs a debug build (`com.tunnelix.app.debug`) next to the release app.

Release APKs built from the IDE go to `android/app/build/outputs/apk/release/`. `bash tools/collect-apks.sh release`
copies them to `release/` with the names above.

## 5. Desktop: Windows, Linux, macOS

The desktop app is one Avalonia / .NET 10 code base in `desktop/`.

> **Linux and macOS builds have not been tested by the author.** They are built by CI and pass the automated
> checks, but running them on real systems is up to you. Bug reports are welcome.

### Windows

```
tools\build-windows.bat
```

Output: `release\Tunnelix-<ver>-windows-x64.exe`. It is a single file of about 65 MB, includes Xray and Wintun, and
asks for administrator rights.

### Linux (or WSL)

```bash
bash tools/build-desktop.sh                 # Windows exe + Linux x64 and ARM64 packages → dist/
bash tools/build-desktop.sh linux-x64       # one target: windows | linux-x64 | linux-arm64
bash tools/package-linux.sh arm64 deb       # one package type
```

This produces `.deb`, `.rpm`, `.AppImage` and Arch `.pkg.tar.zst` files for x64 and ARM64.

### Arch Linux

```bash
cd packaging/arch && makepkg -si            # builds the tagged release from source, uses the repo's xray
```

### macOS

On a Mac:

```bash
bash tools/fetch-deps.sh macos
bash tools/package-macos.sh arm64           # Intel Mac: x64
```

Output: `dist/Tunnelix-<ver>-macos-arm64.dmg`.

- The macOS version has **proxy mode only**; VPN (TUN) mode is not implemented.
- The app is not signed by Apple. On first start, right-click **Tunnelix → Open**, or run
  `xattr -dr com.apple.quarantine /Applications/Tunnelix.app`.

### IDE

Open `desktop/Tunnelix.slnx` in Visual Studio, Rider or VS Code and run **Tunnelix.Desktop**. On Windows, run it as
administrator.

Set `TUNNELIX_DEMO=1` to open the UI with sample data and no network access.

## 6. Tests

| What | Command |
|---|---|
| Protocol core (C#) | `cd desktop/Tunnelix.CoreTest && dotnet run -c Release -- unit` |
| Desktop UI, headless with screenshots | `bash tools/ui-test.sh` → `desktop/review/shots/` |
| Android UI screenshots (Robolectric) | `cd android && ./gradlew :app:testDebugUnitTest` → `android/app/build/shots*` |

## 7. Version number

All platforms share one version. Change it with:

```bash
bash tools/set-version.sh 2.2.0             # Windows: powershell -ExecutionPolicy Bypass -File tools\set-version.ps1 2.2.0
```

The script makes these changes:

- `<Version>` in `desktop/Directory.Build.props`;
- `versionName` in `android/app/build.gradle.kts`;
- raises `versionCode` by one. Android only installs an update with a higher `versionCode`.

Add the changes to `CHANGELOG.md`. CI uses its first section as the release notes.

## 8. Where things are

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

**Android** (`android/app/src/main/java/com/tunnelix/app/`):

| File | Contents |
|---|---|
| `MainActivity.kt` | main screen: Home, Discover, Settings, Status |
| `Ui.kt`, `Anim.kt` | theme colours, buttons, cards, animations |
| `V2Ui.kt`, `V2Store.kt`, `V2Tester.kt`, `V2VpnService.kt` | V2Ray (Xray) |
| `SstpVpnService.kt`, `Tunnels.kt`, `VpnHub.kt` | VPN service for SSTP, L2TP and OpenVPN |
| `Store.kt`, `Prefs.kt` | saved servers and settings |
| `Updater.kt` | update check against GitHub Releases |
| `app/build.gradle.kts` | version, `applicationId`, signing |

**Desktop** (`desktop/Tunnelix.Desktop/`):

| Path | Contents |
|---|---|
| `Views/` | main window and pages |
| `Shell/AppCore*.cs` | app logic: connecting, lists, V2Ray, tray, updates |
| `Shell/Dialogs.cs` | add/edit server, QR, confirmations |
| `Theme/Palette.cs`, `Controls/`, `Styles/` | colours and custom controls |
| `Engine/` | tunnel manager, settings, Xray runtime, updater |
| `Platform/Windows`, `Platform/Linux`, `Platform/Mac` | routes, DNS, Wintun, root service, nftables |

Settings are stored in `%APPDATA%\Tunnelix\` on Windows and in `~/.config/Tunnelix/` on Linux.

**Country database:** `shared/geo-country.bin.gz` comes from DB-IP Lite (CC BY 4.0). To refresh it, run
`python3 tools/make-geo.py` and rebuild.

## 9. Installing your build

**Android**

- Copy the APK to the phone and open it. Allow installing from that app when Android asks.
- Or install over USB debugging: `adb install -r release/Tunnelix-<ver>-android-arm64-v8a.apk`.
- If Play Protect warns that the app is unknown, choose **More details → Install anyway**.

**Windows**

- An unsigned exe triggers SmartScreen ("Windows protected your PC"). Click **More info → Run anyway**, or
  right-click → **Properties → Unblock**.
- A file you built on the same PC does not trigger SmartScreen.

**Linux**

| Package | Install command |
|---|---|
| deb | `sudo apt install ./tunnelix_<ver>_amd64.deb` |
| rpm | `sudo dnf install ./tunnelix-<ver>-1.x86_64.rpm` |
| Arch | `sudo pacman -U ./tunnelix-<ver>-1-x86_64.pkg.tar.zst` |

All three install and start the root service `tunnelix.service`, which VPN mode needs. Check it with
`systemctl status tunnelix`.

For an AppImage, `chmod +x` it and run it. To use VPN mode, run once:
`sudo ./Tunnelix-<ver>-x86_64.AppImage --install-service`. Remove the service with `--uninstall-service`.

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| `running scripts is disabled on this system` | Use the `.bat` files, or `powershell -ExecutionPolicy Bypass -File …` |
| `SDK location not found` | Open Android Studio once so it installs the SDK, or set `ANDROID_HOME` |
| `JAVA_HOME is not set` | Install Android Studio, or JDK 17, and set `JAVA_HOME` |
| `Could not find libv2ray.aar`, `CS1566 … xray.exe.gz` | Run `fetch-deps` (section 3) |
| `SHA-256 mismatch` | Incomplete download: run `fetch-deps` again (`FORCE=1 bash tools/fetch-deps.sh`, or `-Force` on Windows) |
| Gradle or library downloads time out | Network problem; only the first build needs internet |
| `OutOfMemoryError` / `Gradle daemon disappeared` | Raise `-Xmx1100m` in `android/gradle.properties`, for example to `-Xmx2048m` |
| "App not installed as package appears to be invalid" | The APK is unsigned: sign it (section 4) |
| "App not installed" / "package conflicts" | The installed app was signed with a different key, or has a higher `versionCode`; uninstall it first |
| Antivirus removes the exe or `xray` | A common false positive for VPN and proxy tools. Add an exclusion, or report it at https://www.microsoft.com/wdsi/filesubmission |
| Old errors in Android Studio after code changes | **Build → Clean Project**, then **File → Sync Project with Gradle Files** |
