#!/bin/bash
set -euo pipefail
umask 077
sim=${1:?Pass the UDID of a booted disposable iOS Simulator}
[[ $sim =~ ^[0-9A-Fa-f-]{36}$ ]] || exit 1
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
bundle=com.getiwas.sdk.transfer.p$(openssl rand -hex 8)
installed=false
cleanup() {
    if $installed; then xcrun simctl uninstall "$sim" "$bundle" || echo "Uninstall failed: $bundle" >&2; fi
    rm -rf "$work"
}
trap cleanup EXIT
sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
cat >"$work/entitlements.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>application-identifier</key><string>LOCALTEST1.$bundle</string>
<key>keychain-access-groups</key><array><string>LOCALTEST1.$bundle</string></array>
</dict></plist>
PLIST
dir="$work"; version=1
app="$dir/Switch.app"
mkdir -p "$app"
sed 's/2027-/2099-/g' Tests/IWASTests/Fixtures/issuance.json >"$app/issuance.json"
cat >"$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$bundle</string>
<key>CFBundleExecutable</key><string>Switch</string>
<key>CFBundleName</key><string>Switch</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$version</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>MinimumOSVersion</key><string>15.0</string>
<key>UIApplicationSceneManifest</key><dict><key>UIApplicationSupportsMultipleScenes</key><false/></dict>
<key>UILaunchScreen</key><dict/>
</dict></plist>
PLIST
xcrun --sdk iphonesimulator swiftc -sdk "$sdk" -target "$(uname -m)-apple-ios15.0-simulator" \
    -parse-as-library -module-name IWAS Sources/IWAS/*.swift \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$work/entitlements.plist" \
    Scripts/Switch/Probe.swift Scripts/Switch/Live.swift -o "$app/Switch"
codesign --force --sign - "$app"
xcrun simctl install "$sim" "$app"
installed=true
data=$(xcrun simctl get_app_container "$sim" "$bundle" data)
file="$data/Documents/result"
if [[ -n ${IWAS_SWITCH_DIR:-} ]]; then mkdir -p "$data/Documents"; touch "$data/Documents/live"; fi
relay() {
    if [[ -n ${IWAS_SWITCH_DIR:-} ]]; then
        local bridge="$IWAS_SWITCH_DIR"
        if [[ ! -e "$bridge/request" && ! -e "$bridge/reply" ]] && [[ -s "$data/Documents/outbox" ]]; then
            cat "$data/Documents/outbox" >"$bridge/writing"
            rm "$data/Documents/outbox"
            mv "$bridge/writing" "$bridge/request"
        fi
        if [[ -s "$bridge/reply" ]]; then
            cp "$bridge/reply" "$data/Documents/writing" && mv "$data/Documents/writing" "$data/Documents/inbox"
            rm "$bridge/reply"
        fi
    fi
}
await_marker() {
    for ((i=0; i<180; i++)); do
        if [[ -s "$data/Documents/$1" ]]; then return; fi
        if [[ -f "$file" ]]; then cat "$file"; exit 1; fi
        relay
        sleep 0.25
    done
    exit 1
}
xcrun simctl launch "$sim" "$bundle"
await_marker accepted
xcrun simctl terminate "$sim" "$bundle"
[[ ! -e "$file" ]]
xcrun simctl launch "$sim" "$bundle"
await_marker restored
touch "$data/Documents/confirm"
await_marker result
[[ $(cat "$file") == PASS ]] || { cat "$file"; exit 1; }
echo 'PASS: post-submit process death, isolated recovery and confirmed replay'
