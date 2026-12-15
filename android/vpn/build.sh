#!/usr/bin/env bash
# Builds the unsigned template of the VMOS VPN phone app: vmos/phoneapp/vmos-vpn-template.apk
# Same tools and same method as ../build.sh (Ubuntu / Debian: sudo apt install default-jdk-headless aapt dalvik-exchange libandroid-23-java zipalign).
# It shares the pairing and sign-in code of the Tailscale app (../src: Client, Http, KeystoreSig, Diag, and the daily update check: Updater, UpdateInfo, UpdateResult), adds the WireGuard engine (../wg) and the VPN screen and service (src here).
# VMOS adds the pairing information to a copy of this file and signs it with a key of its own for each QR code, so the template is never installed as it is.
set -euo pipefail
cd "$(dirname "$0")"
ANDROID_JAR="${ANDROID_JAR:-/usr/lib/android-sdk/platforms/android-23/android.jar}"
DX_JAR="${DX_JAR:-/usr/share/java/com.android.dx.jar}"
OUT=build
rm -rf "$OUT"; mkdir -p "$OUT/classes"
SHARED="../src/org/vmos/admin/Client.java ../src/org/vmos/admin/Http.java ../src/org/vmos/admin/KeystoreSig.java ../src/org/vmos/admin/Diag.java ../src/org/vmos/admin/Updater.java ../src/org/vmos/admin/UpdateInfo.java ../src/org/vmos/admin/UpdateResult.java"
javac --release 8 -Xlint:-options -encoding UTF-8 -cp "$ANDROID_JAR" -d "$OUT/classes" $SHARED $(find ../wg src -name '*.java')
java -cp "$DX_JAR" com.android.dx.command.Main --dex --min-sdk-version=26 --output="$OUT/classes.dex" "$OUT/classes"
# what version this build is, for the server: it offers a phone an update when this number is higher than the one the phone runs
CODE=$(sed -n 's/.*android:versionCode="\([0-9]*\)".*/\1/p' AndroidManifest.xml)
NAME=$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' AndroidManifest.xml)
NOTES=$(head -n 1 release-notes.txt | tr -d '"\\')
mkdir -p "$OUT/assets"
printf '{"package":"%s","code":%s,"name":"%s","notes":"%s"}\n' "org.vmos.vpn" "$CODE" "$NAME" "$NOTES" > "$OUT/assets/vmos-app.json"
aapt package -f -M AndroidManifest.xml -S res -A "$OUT/assets" -I "$ANDROID_JAR" -F "$OUT/unsigned.apk" --min-sdk-version 33 --target-sdk-version 34
( cd "$OUT" && aapt add unsigned.apk classes.dex >/dev/null )
zipalign -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
mkdir -p ../../vmos/phoneapp
cp "$OUT/aligned.apk" ../../vmos/phoneapp/vmos-vpn-template.apk
echo "built ../../vmos/phoneapp/vmos-vpn-template.apk ($(stat -c %s ../../vmos/phoneapp/vmos-vpn-template.apk) bytes)"
