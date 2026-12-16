#!/bin/bash
set -euo pipefail
umask 077
: "${IWAS_SANDBOX_A:?Provide the private Sandbox A JSON file}"
: "${IWAS_SANDBOX_B:?Provide the private Sandbox B JSON file}"
: "${1:?Pass the UDID of a booted iOS simulator}"
sim=$1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
bundle=com.getiwas.sdk.staging.p$(openssl rand -hex 8)
cleanup() {
    xcrun simctl uninstall "$sim" "$bundle" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
cd "$work"
cp -R "$root/Package.swift" "$root/Sources" "$root/Tests" .
demo=Examples/PasspointDemo
mkdir -p "$demo"
cp -R "$root/$demo/PasspointDemo.xcodeproj" "$root/$demo/PasspointDemo-Info.plist" \
    "$root/$demo/PasspointDemo.entitlements" "$demo/"
mkdir "$demo/Resources"
printf '{}\n' >"$demo/Resources/PasspointConfig.json"
cp "$root/$demo/DemoActions.swift" "$demo/"
cp "$here/Probe.swift" "$demo/PasspointDemo.swift"
xcodebuild -project "$demo/PasspointDemo.xcodeproj" -scheme PasspointDemo -configuration Debug \
    -destination "platform=iOS Simulator,id=$sim" -derivedDataPath "$work/build" \
    PRODUCT_BUNDLE_IDENTIFIER="$bundle" ENABLE_TESTABILITY=YES build >build.log || {
    grep -i 'error:' build.log | head -10
    exit 1
}
xcrun simctl install "$sim" "$work/build/Build/Products/Debug-iphonesimulator/PasspointDemo.app"
container=$(xcrun simctl get_app_container "$sim" "$bundle" data)
xcrun simctl launch "$sim" "$bundle"
node "$here/bridge.mjs" "$container/Documents" "$sim" "$bundle"
