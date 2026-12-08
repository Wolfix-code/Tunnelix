#!/usr/bin/env bash
# Builds the Linux packages of the desktop app for one architecture:
#   dist/tunnelix_<ver>_<amd64|arm64>.deb      (dpkg-deb)
#   dist/tunnelix-<ver>-1.<x86_64|aarch64>.rpm  (rpmbuild, if installed)
#   dist/Tunnelix-<ver>-<x86_64|aarch64>.AppImage (appimagetool, if available / downloadable)
#   dist/tunnelix-<ver>-1-<x86_64|aarch64>.pkg.tar.zst  (Arch Linux / Manjaro / EndeavourOS: sudo pacman -U …; needs bsdtar + zstd)
# All of them contain the self-contained app + the official Xray-core in /usr/lib/tunnelix. The .deb / .rpm also
# install and start the root service (systemd unit tunnelix.service) that VPN mode needs; the AppImage runs in
# proxy mode as is and installs the service with:  sudo ./Tunnelix-….AppImage --install-service
#
# Usage: bash tools/package-linux.sh <x64|arm64> [deb,rpm,appimage,arch]
# Needs: .NET 10 SDK, the xray binaries (bash tools/fetch-deps.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${1:-x64}"
FORMATS="${2:-deb,rpm,appimage,arch}"
case "$ARCH" in
  x64)   DEB=amd64; RPM=x86_64;  AI=x86_64 ;;
  arm64) DEB=arm64; RPM=aarch64; AI=aarch64 ;;
  *) echo "arch must be x64 or arm64"; exit 1 ;;
esac
VER=$(grep -oE '<Version>[^<]+' "$ROOT/desktop/Directory.Build.props" | cut -d'>' -f2)
XRAY="$ROOT/desktop/Tunnelix.Desktop/Native/xray/linux-$ARCH/xray"
[ -f "$XRAY" ] || { echo "[!] $XRAY missing – run: bash tools/fetch-deps.sh"; exit 1; }
DIST="$ROOT/dist"; mkdir -p "$DIST"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PKG="$ROOT/packaging/linux"

echo "[*] Publishing Tunnelix $VER for linux-$ARCH"
dotnet publish "$ROOT/desktop/Tunnelix.Desktop/Tunnelix.Desktop.csproj" -c Release -r "linux-$ARCH" --self-contained \
  -p:DebugType=none -p:DebugSymbols=false -nologo -v q -o "$WORK/app"

# ---------------------------------------------------------------- common file tree
STAGE="$WORK/root"
install -d "$STAGE/usr/lib/tunnelix" "$STAGE/usr/bin" "$STAGE/usr/lib/systemd/system" "$STAGE/usr/share/applications" \
           "$STAGE/usr/share/doc/tunnelix"
cp -a "$WORK/app/." "$STAGE/usr/lib/tunnelix/"
install -m 755 "$XRAY" "$STAGE/usr/lib/tunnelix/xray"
chmod 755 "$STAGE/usr/lib/tunnelix/Tunnelix"
ln -s ../lib/tunnelix/Tunnelix "$STAGE/usr/bin/tunnelix"
install -m 644 "$PKG/tunnelix.service" "$STAGE/usr/lib/systemd/system/tunnelix.service"
install -m 644 "$PKG/tunnelix.desktop" "$STAGE/usr/share/applications/tunnelix.desktop"
for s in 32 48 64 128 256; do
  install -D -m 644 "$PKG/icons/tunnelix-$s.png" "$STAGE/usr/share/icons/hicolor/${s}x${s}/apps/tunnelix.png"
done
cp "$ROOT/desktop/licenses/"*.txt "$STAGE/usr/share/doc/tunnelix/"
install -D -m 644 "$ROOT/LICENSE" "$STAGE/usr/share/licenses/tunnelix/LICENSE"
rm -f "$STAGE/usr/share/doc/tunnelix/LICENSE-Wintun.txt"
cat > "$STAGE/usr/share/doc/tunnelix/README" <<EOF
Tunnelix $VER – multi-protocol VPN and proxy client (SSTP, L2TP/IPsec, OpenVPN, V2Ray/Xray).

VPN mode uses the root service tunnelix.service (TUN device tunnelix0, routes, nftables rules).
  status:   systemctl status tunnelix
  logs:     journalctl -u tunnelix -f
Proxy mode (SOCKS5 + HTTP on 127.0.0.1) works without the service.
EOF
INSTALLED_KB=$(du -sk "$STAGE" | cut -f1)
DESC="Multi-protocol VPN and proxy client
 Tunnelix connects to SSTP, L2TP/IPsec, OpenVPN and V2Ray (VLESS, VMess,
 Trojan, Shadowsocks, Hysteria2 via Xray-core) servers, finds free VPN Gate
 servers and imports V2Ray subscriptions. VPN mode (TUN) or local proxy mode."

# ---------------------------------------------------------------- .deb
if [[ ",$FORMATS," == *",deb,"* ]]; then
  D="$WORK/deb"; cp -a "$STAGE" "$D"; install -d "$D/DEBIAN"
  cat > "$D/DEBIAN/control" <<EOF
Package: tunnelix
Version: $VER
Architecture: $DEB
Maintainer: Wolfix <tunnelix@users.noreply.github.com>
Section: net
Priority: optional
Installed-Size: $INSTALLED_KB
Depends: libc6 (>= 2.31), libstdc++6, libgcc-s1, zlib1g, libfontconfig1, libx11-6, libice6, libsm6, nftables, iproute2
Recommends: libxrandr2, libxi6, libxcursor1
Description: $DESC
EOF
  for s in postinst prerm postrm; do install -m 755 "$PKG/$s" "$D/DEBIAN/$s"; done
  dpkg-deb --root-owner-group -Zxz --build "$D" "$DIST/tunnelix_${VER}_${DEB}.deb" >/dev/null
  echo "[+] $DIST/tunnelix_${VER}_${DEB}.deb"
fi

# ---------------------------------------------------------------- .rpm
if [[ ",$FORMATS," == *",rpm,"* ]]; then
  if command -v rpmbuild >/dev/null; then
    R="$WORK/rpm"; install -d "$R/SPECS" "$R/BUILD" "$R/RPMS"
    {
      echo "Name: tunnelix"; echo "Version: $VER"; echo "Release: 1"; echo "Summary: Multi-protocol VPN and proxy client"
      echo "License: GPL-3.0-or-later"; echo "AutoReqProv: no"   # arch comes from --target (BuildArch breaks cross builds)
      echo "Requires: glibc, libstdc++, zlib, fontconfig, libX11, libICE, libSM, nftables, iproute"
      echo "%description"; echo "$DESC" | sed 's/^ //'
      echo "%install"; echo "cp -a $STAGE/. %{buildroot}/"
      echo "%files"; echo "/usr/lib/tunnelix"; echo "/usr/bin/tunnelix"; echo "/usr/lib/systemd/system/tunnelix.service"
      echo "/usr/share/applications/tunnelix.desktop"; echo "/usr/share/icons/hicolor/*/apps/tunnelix.png"; echo "/usr/share/doc/tunnelix"
      echo "/usr/share/licenses/tunnelix"
      echo "%post"; tail -n +2 "$PKG/postinst"
      echo "%preun"; tail -n +2 "$PKG/prerm"
      echo "%postun"; tail -n +2 "$PKG/postrm"
    } > "$R/SPECS/tunnelix.spec"
    rpmbuild -bb --target "$RPM" --define "_topdir $R" --define "_build_id_links none" --define "__strip /bin/true" \
      --define "_binary_payload w9.xzdio" "$R/SPECS/tunnelix.spec" >/dev/null \
      && cp "$R/RPMS/$RPM/"*.rpm "$DIST/" && echo "[+] $DIST/tunnelix-$VER-1.$RPM.rpm" \
      || echo "[!] rpmbuild failed – skipping .rpm"
  else
    echo "[-] rpmbuild not installed – skipping .rpm (apt install rpm / dnf install rpm-build)"
  fi
fi

# ---------------------------------------------------------------- Arch Linux (.pkg.tar.zst, same layout makepkg produces)
if [[ ",$FORMATS," == *",arch,"* ]]; then
  if command -v bsdtar >/dev/null && command -v zstd >/dev/null; then
    P="$WORK/arch"; cp -a "$STAGE" "$P"
    cat > "$P/.PKGINFO" <<EOF
# Generated by tools/package-linux.sh
pkgname = tunnelix
pkgbase = tunnelix
pkgver = $VER-1
pkgdesc = Multi-protocol VPN and proxy client (SSTP, L2TP/IPsec, OpenVPN, V2Ray/Xray)
url = https://github.com/Wolfix-code/Tunnelix
builddate = $(date +%s)
packager = Tunnelix CI
size = $((INSTALLED_KB * 1024))
arch = $AI
license = GPL-3.0-or-later
depend = glibc
depend = gcc-libs
depend = zlib
depend = fontconfig
depend = libx11
depend = libice
depend = libsm
depend = nftables
depend = iproute2
EOF
    cat > "$P/.INSTALL" <<'EOF'
post_install() {
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now tunnelix.service >/dev/null 2>&1 || true
}
post_upgrade() {
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl try-restart tunnelix.service >/dev/null 2>&1 || true
}
pre_remove() {
  systemctl disable --now tunnelix.service >/dev/null 2>&1 || true
}
post_remove() {
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -rf /var/lib/tunnelix
}
EOF
    OUT="$DIST/tunnelix-$VER-1-$AI.pkg.tar.zst"
    ( cd "$P"
      LANG=C bsdtar --no-fflags -cf - --format=mtree --options='!all,use-set,type,uid,gid,mode,time,size,md5,sha256,link' \
        --uid 0 --gid 0 .PKGINFO .INSTALL usr | gzip -c -n > .MTREE
      LANG=C bsdtar --no-fflags -cf - --uid 0 --gid 0 --uname root --gname root .MTREE .PKGINFO .INSTALL usr | zstd -q -19 -T0 -o "$OUT" -f )
    echo "[+] $OUT"
  else
    echo "[-] bsdtar / zstd not installed – skipping Arch package (apt install libarchive-tools zstd)"
  fi
fi

# ---------------------------------------------------------------- AppImage
if [[ ",$FORMATS," == *",appimage,"* ]]; then
  TOOL="${APPIMAGETOOL:-}"
  if [ -z "$TOOL" ]; then
    TOOL="$WORK/appimagetool"
    HOSTARCH=$(uname -m)
    if curl -fsSL --retry 2 -o "$TOOL" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$HOSTARCH.AppImage"; then
      chmod +x "$TOOL"
    else TOOL=""; fi
  fi
  if [ -n "$TOOL" ]; then
    A="$WORK/Tunnelix.AppDir"; install -d "$A/usr"
    cp -a "$STAGE/usr/lib" "$A/usr/"; rm -rf "$A/usr/lib/systemd"
    cp -a "$STAGE/usr/share" "$A/usr/"
    cp "$PKG/tunnelix.desktop" "$A/tunnelix.desktop"; sed -i 's|^Exec=.*|Exec=Tunnelix %U|' "$A/tunnelix.desktop"
    cp "$PKG/icons/tunnelix-256.png" "$A/tunnelix.png"; ln -s tunnelix.png "$A/.DirIcon"
    cat > "$A/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/lib/tunnelix/Tunnelix" "$@"
EOF
    chmod 755 "$A/AppRun"
    # the tool is itself an AppImage: run it extracted so no FUSE is needed on the build machine
    ( cd "$WORK" && "$TOOL" --appimage-extract >/dev/null 2>&1 ) && TOOLRUN="$WORK/squashfs-root/AppRun" || TOOLRUN="$TOOL"
    ARCH=$AI "$TOOLRUN" --no-appstream "$A" "$DIST/Tunnelix-$VER-$AI.AppImage" >/dev/null 2>&1 \
      && echo "[+] $DIST/Tunnelix-$VER-$AI.AppImage" || echo "[!] appimagetool failed"
  else
    echo "[-] appimagetool not available – skipping AppImage"
  fi
fi
