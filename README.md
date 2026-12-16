<div align="center">

<img src="docs/logo.png" width="112" alt="Tunnelix" />

# Tunnelix

**Multi-protocol VPN & proxy client for Android, Windows, Linux and macOS**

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

**English** · [فارسی](README.fa.md)

<img src="docs/screenshots/desktop-home-dark.png" width="760" alt="Tunnelix desktop" />

</div>

## Features

- **SSTP, L2TP/IPsec, OpenVPN and WireGuard** implemented natively in Kotlin and C# – no `openvpn.exe`, TAP or WireGuard driver, or system VPN profile.
  WireGuard with WARP reserved bytes, noise and AmneziaWG options; free Cloudflare WARP configs in Discover.
- **V2Ray** via Xray-core: VLESS (REALITY), VMess, Trojan, Shadowsocks, Hysteria2; TCP, WS, gRPC, HTTPUpgrade, XHTTP, mKCP, QUIC.
  Subscriptions (with or without a link) with auto-update, latency tests, QR codes, TLS fragment, Mux.
- **VPN Gate** browser with live handshake checks and automatic mirror updates.
- **IP scanner**: working IPs in CDN or any ranges (TCP, TLS / HTTP, real delay, speed) and working WARP endpoints.
- **Encrypted DNS** (DoH / DoT) for server names when the system DNS is filtered – per protocol.
- **VPN mode** (whole device) or **proxy mode** (local SOCKS5 + HTTP, optional system proxy, LAN sharing with optional login).
- Kill switch, DNS / IPv6 leak protection, cover SNI, split tunnelling (domains, IP ranges, Iran preset), auto-reconnect.
- Status, log and per-site **Requests** view; in-app update check from GitHub Releases.

## Screenshots

| Desktop                                                           |                                                                 |                                                                 |
| ----------------------------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| <img src="docs/screenshots/desktop-home-light.png" width="280" /> | <img src="docs/screenshots/desktop-discover.png" width="280" /> | <img src="docs/screenshots/desktop-settings.png" width="280" /> |

| Android                                                          |                                                                   |                                                                 |                                                                 |
| ---------------------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------- |
| <img src="docs/screenshots/android-home-dark.png" width="170" /> | <img src="docs/screenshots/android-home-light.png" width="170" /> | <img src="docs/screenshots/android-discover.png" width="170" /> | <img src="docs/screenshots/android-settings.png" width="170" /> |

## Download

[**Releases**](../../releases)

| Platform          | File                                                                                                                   |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Android 7.0+      | `Tunnelix-<ver>-android-arm64-v8a.apk` (most phones), `-armeabi-v7a.apk` (older 32-bit), `-universal.apk`              |
| Windows 10/11 x64 | `Tunnelix-<ver>-windows-x64.exe` – single file, runs as administrator                                                  |
| Debian / Ubuntu   | `tunnelix_<ver>_amd64.deb` / `_arm64.deb` → `sudo apt install ./tunnelix_*.deb`                                        |
| Fedora / openSUSE | `tunnelix-<ver>-1.x86_64.rpm` / `.aarch64.rpm` → `sudo dnf install ./tunnelix-*.rpm`                                   |
| Arch / Manjaro    | `tunnelix-<ver>-1-x86_64.pkg.tar.zst` / `-aarch64` → `sudo pacman -U ./tunnelix-*.pkg.tar.zst`                         |
| Any Linux         | `Tunnelix-<ver>-x86_64.AppImage` / `-aarch64.AppImage` (VPN mode: `sudo ./Tunnelix-*.AppImage --install-service` once) |
| macOS 12+         | `Tunnelix-<ver>-macos-arm64.dmg` (Apple silicon) / `-x64.dmg` (Intel) – proxy mode only, not notarised                 |

> [!WARNING]
> **Linux and macOS builds have not been tested yet.** They are built and checked automatically, but testing them on
> a real system is up to you. Please report problems in [Issues](../../issues).

macOS: the app is not signed by Apple. On first start right-click **Tunnelix → Open**, or run
`xattr -dr com.apple.quarantine /Applications/Tunnelix.app`.

VPN Gate servers use `vpn` / `vpn` (L2TP PSK `vpn`); Tunnelix fills this in.

## Build from source

Requirements: **.NET 10 SDK** (desktop), **JDK 17 + Android SDK 34** (Android). Xray-core and `libv2ray.aar`
are downloaded by `tools/fetch-deps.sh` (pinned, SHA-256 checked).

```bash
bash tools/fetch-deps.sh                     # third-party binaries

# Android → release/Tunnelix-<ver>-android-{arm64-v8a,armeabi-v7a,universal}[-unsigned].apk
(cd android && ./gradlew :app:assembleRelease) && bash tools/collect-apks.sh

# Windows exe + Linux deb/rpm/AppImage/Arch → dist/
bash tools/build-desktop.sh                  # or: windows | linux-x64 | linux-arm64
```

Windows: `tools\build-android.bat`, `tools\build-windows.bat`.
Full guide: [`docs/BUILD.md`](docs/BUILD.md) ([فارسی](docs/BUILD.fa.md)).

### macOS

Not tested yet – you build and test it at your own risk. On a Mac with the Xcode command line tools (`xcode-select --install`) and the .NET 10 SDK:

```bash
git clone https://github.com/Wolfix-code/Tunnelix.git && cd Tunnelix
bash tools/fetch-deps.sh macos
bash tools/package-macos.sh arm64            # Intel Mac: x64
open dist/Tunnelix-*-macos-arm64.dmg         # drag Tunnelix to Applications
```

To run without packaging: `dotnet run --project desktop/Tunnelix.Desktop` (V2Ray needs `xray` from
`desktop/Tunnelix.Desktop/Native/xray/macos-*/` next to the built app).

### Arch Linux

Not tested yet on a real Arch system.

```bash
cd packaging/arch && makepkg -si             # builds the tagged release from source, uses the repo's xray
```

## Project layout

```
android/core, android/app   Kotlin protocol core and Android app
desktop/Tunnelix.Core       C# protocol core (.NET 10)
desktop/Tunnelix.Desktop    Avalonia desktop app (Windows, Linux, macOS)
desktop/*Test*              unit tests and headless UI harness
packaging/                  Linux (systemd, desktop file) and Arch (PKGBUILD) files
tools/                      build, packaging, signing and versioning scripts
```

## Third-party components

Xray-core (MPL-2.0), Wintun (prebuilt, © WireGuard LLC), Avalonia UI, CommunityToolkit.Mvvm and QRCoder (MIT),
Noto fonts (OFL-1.1), Fluent UI System Icons (MIT), DB-IP IP-to-Country Lite (CC BY 4.0). Licence texts:
[`desktop/licenses/`](desktop/licenses).

Tunnelix is a client only. Public servers (VPN Gate, shared V2Ray links) are run by third parties; use them at your
own risk and within the law of your country.

## License

[GPL-3.0-or-later](LICENSE) © 2026 Wolfix · [github.com/Wolfix-code](https://github.com/Wolfix-code)
