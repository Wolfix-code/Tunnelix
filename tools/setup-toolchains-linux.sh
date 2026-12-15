#!/usr/bin/env bash
# Installs everything needed to build both the Android APK and the Windows EXE on a Linux machine.
# Usage:  TOOLS=/opt/sstp-tools ./setup-toolchains-linux.sh
set -euo pipefail
TOOLS="${TOOLS:-/var/tmp/tools}"
mkdir -p "$TOOLS"
cd "$TOOLS"

# ---------- JDK 17 (Android Gradle Plugin needs a full JDK with jlink) ----------
if [ ! -x "$TOOLS/jdk17/bin/jlink" ]; then
  echo "[*] Downloading Temurin JDK 17"
  curl -sSL -o jdk.tgz "https://api.adoptium.net/v3/binary/latest/17/ga/linux/x64/jdk/hotspot/normal/eclipse"
  mkdir -p jdk17 && tar -xzf jdk.tgz -C jdk17 --strip-components=1 && rm jdk.tgz
fi
export JAVA_HOME="$TOOLS/jdk17"; export PATH="$JAVA_HOME/bin:$PATH"

# ---------- Gradle ----------
GRADLE_VER=8.7
if [ ! -x "$TOOLS/gradle-$GRADLE_VER/bin/gradle" ]; then
  echo "[*] Downloading Gradle $GRADLE_VER"
  curl -sSL -o gradle.zip "https://services.gradle.org/distributions/gradle-$GRADLE_VER-bin.zip"
  unzip -q gradle.zip && rm gradle.zip
fi

# ---------- Android SDK ----------
export ANDROID_HOME="$TOOLS/android-sdk"
if [ ! -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ]; then
  echo "[*] Downloading Android command line tools"
  mkdir -p "$ANDROID_HOME/cmdline-tools"
  curl -sSL -o clt.zip "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
  unzip -q clt.zip -d "$ANDROID_HOME/cmdline-tools" && rm clt.zip
  mv "$ANDROID_HOME/cmdline-tools/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
fi
yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$ANDROID_HOME" --licenses >/dev/null || true
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$ANDROID_HOME" "platforms;android-34" "build-tools;34.0.0" "platform-tools"

# ---------- .NET 10 SDK ----------
if [ ! -x "$TOOLS/dotnet/dotnet" ]; then
  echo "[*] Installing .NET 10 SDK"
  curl -sSL -o dotnet-install.sh https://dot.net/v1/dotnet-install.sh
  bash dotnet-install.sh --channel 10.0 --install-dir "$TOOLS/dotnet"
fi
cat > "$TOOLS/env.sh" <<ENV
export TOOLS=$TOOLS
export GRADLE_USER_HOME=\$TOOLS/gradle-home
export ANDROID_HOME=\$TOOLS/android-sdk
export ANDROID_SDK_ROOT=\$ANDROID_HOME
export DOTNET_ROOT=\$TOOLS/dotnet
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export JAVA_HOME=\$TOOLS/jdk17
export PATH=\$JAVA_HOME/bin:\$TOOLS/gradle-$GRADLE_VER/bin:\$DOTNET_ROOT:\$PATH
ENV
echo "[+] Toolchains ready in $TOOLS  ->  run:  source $TOOLS/env.sh"
