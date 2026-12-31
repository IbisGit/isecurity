#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/.."
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [ -z "$sdk" ]; then
    printf '%s\n' 'Set ANDROID_SDK_ROOT to an Android SDK with Android 35 and Build Tools 35.0.0.' >&2
    exit 1
fi
tools="$sdk/build-tools/35.0.0"
platform="$sdk/platforms/android-35/android.jar"
mkdir -p .runtime release
work=$(mktemp -d "$PWD/.runtime/android-package.XXXXXX")
signing=${DELUXE_ANDROID_SIGNING_DIR:-"$PWD/.runtime/android-signing"}
mkdir -p "$signing"
if [ ! -f "$signing/release.jks" ]; then
    if [ ! -f "$signing/password" ]; then
        python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$signing/password"
    fi
    keytool -genkeypair -noprompt -storetype JKS -keystore "$signing/release.jks" \
        -storepass:file "$signing/password" -keypass:file "$signing/password" \
        -alias deluxe-guard -dname 'CN=Deluxe Guard' -keyalg RSA -keysize 3072 -validity 9125
fi

mkdir -p "$work/classes" "$work/dex"
"$tools/aapt2" compile --dir android/res -o "$work/resources.zip"
"$tools/aapt2" link -I "$platform" --manifest android/AndroidManifest.xml -A android/assets \
    -o "$work/unsigned.apk" "$work/resources.zip"
find android/src -name '*.java' -print > "$work/sources.txt"
javac --release 8 -encoding UTF-8 -classpath "$platform" -d "$work/classes" "@$work/sources.txt"
jar cf "$work/classes.jar" -C "$work/classes" .
"$tools/d8" --lib "$platform" --min-api 26 --output "$work/dex" "$work/classes.jar"
jar uf "$work/unsigned.apk" -C "$work/dex" classes.dex
"$tools/zipalign" -f -p 4 "$work/unsigned.apk" "$work/aligned.apk"
"$tools/apksigner" sign --ks "$signing/release.jks" --ks-key-alias deluxe-guard \
    --ks-pass "file:$signing/password" \
    --out "$work/signed.apk" "$work/aligned.apk"
"$tools/apksigner" verify --verbose "$work/signed.apk"
mv "$work/signed.apk" release/DeluxeGuard-Android.apk
