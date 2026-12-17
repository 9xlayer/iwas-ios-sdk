#!/bin/bash
set -euo pipefail
umask 077
sim=${1:?Pass the UDID of a booted disposable iOS Simulator}
[[ $sim =~ ^[0-9A-Fa-f-]{36}$ ]] || exit 1
cd "$(dirname "$0")/../.."
preview=c8bdd4ca42293d5870ff8c144910b8f33d305afc
scoped=948591afccd6483657a1890e55773176ab3200f7
work=$(mktemp -d)
bundle=com.getiwas.sdk.upgrade.p$(openssl rand -hex 8)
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
version=0
for phase in PREVIEW SCOPED CURRENT; do
    case "$phase" in
        PREVIEW) ref=$preview ;;
        SCOPED) ref=$scoped ;;
        CURRENT) ref=HEAD ;;
    esac
    version=$((version + 1))
    dir="$work/$phase"
    app="$dir/Upgrade.app"
    mkdir -p "$app"
    git archive "$ref" Sources/IWAS | tar -xf - -C "$dir"
    sed 's/2027-/2099-/g' Tests/IWASTests/Fixtures/issuance.json >"$app/issuance.json"
    cat >"$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$bundle</string>
<key>CFBundleExecutable</key><string>Upgrade</string>
<key>CFBundleName</key><string>Upgrade</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$version</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>MinimumOSVersion</key><string>15.0</string>
<key>UIApplicationSceneManifest</key><dict><key>UIApplicationSupportsMultipleScenes</key><false/></dict>
<key>UILaunchScreen</key><dict/>
</dict></plist>
PLIST
    cp Examples/PasspointDemo/Enforcement.swift "$dir/Sources/IWAS/"
    if [[ $phase == CURRENT ]]; then
        sed '/^import IWAS$/d' Scripts/Upgrade/Restore.swift >"$dir/Sources/IWAS/Restore.swift"
    fi
    xcrun --sdk iphonesimulator swiftc -sdk "$sdk" -target "$(uname -m)-apple-ios15.0-simulator" \
        -parse-as-library -D "$phase" -module-name IWAS "$dir"/Sources/IWAS/*.swift \
        -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$work/entitlements.plist" \
        Scripts/Upgrade/Probe.swift -o "$app/Upgrade"
    codesign --force --sign - "$app"
    xcrun simctl install "$sim" "$app"
    installed=true
    data=$(xcrun simctl get_app_container "$sim" "$bundle" data)
    file="$data/Documents/result"
    [[ ! -e "$file" ]] || exit 1
    xcrun simctl launch "$sim" "$bundle"
    for ((i=0; i<60; i++)); do
        if [[ -f "$file" ]]; then break; fi
        sleep 1
    done
    result=$(cat "$file")
    echo "$phase: $result"
    [[ $result == PASS ]] || exit 1
    xcrun simctl terminate "$sim" "$bundle"
    rm "$file"
done
