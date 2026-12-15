#!/usr/bin/env bash
# Builds the unsigned template of the VMOS phone app: vmos/phoneapp/vmos-admin-template.apk
# Needs (Ubuntu / Debian):  sudo apt install default-jdk-headless aapt dalvik-exchange libandroid-23-java zipalign
# VMOS itself adds the pairing information to a copy of this file and signs it with a key of its own for each QR code, so the template is never installed as it is.
set -euo pipefail
cd "$(dirname "$0")"
ANDROID_JAR="${ANDROID_JAR:-/usr/lib/android-sdk/platforms/android-23/android.jar}"
DX_JAR="${DX_JAR:-/usr/share/java/com.android.dx.jar}"
OUT=build
rm -rf "$OUT"; mkdir -p "$OUT/classes"
javac --release 8 -Xlint:-options -encoding UTF-8 -cp "$ANDROID_JAR" -d "$OUT/classes" $(find src -name '*.java')
java -cp "$DX_JAR" com.android.dx.command.Main --dex --min-sdk-version=24 --output="$OUT/classes.dex" "$OUT/classes"
# what version this build is, for the server: it offers a phone an update when this number is higher than the one the phone runs
CODE=$(sed -n 's/.*android:versionCode="\([0-9]*\)".*/\1/p' AndroidManifest.xml)
NAME=$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' AndroidManifest.xml)
NOTES=$(head -n 1 release-notes.txt | tr -d '"\\')
mkdir -p "$OUT/assets"
printf '{"package":"%s","code":%s,"name":"%s","notes":"%s"}\n' "org.vmos.admin" "$CODE" "$NAME" "$NOTES" > "$OUT/assets/vmos-app.json"
aapt package -f -M AndroidManifest.xml -S res -A "$OUT/assets" -I "$ANDROID_JAR" -F "$OUT/unsigned.apk" --min-sdk-version 24 --target-sdk-version 34
( cd "$OUT" && aapt add unsigned.apk classes.dex >/dev/null )
zipalign -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
mkdir -p ../vmos/phoneapp
cp "$OUT/aligned.apk" ../vmos/phoneapp/vmos-admin-template.apk
echo "built ../vmos/phoneapp/vmos-admin-template.apk ($(stat -c %s ../vmos/phoneapp/vmos-admin-template.apk) bytes)"
