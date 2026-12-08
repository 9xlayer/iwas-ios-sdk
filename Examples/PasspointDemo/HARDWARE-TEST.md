# Signed iPhone Passpoint harness

Use a sandbox venue advertised by a qualified test AP, a synthetic tenant account, and the tenant grant endpoint. Use a fresh test enrollment issued by the signed harness. Existing credentials from a build that stored the EAP key in the default group need an approved recovery or re-enrollment flow.

## Build and inspect

1. Open PasspointDemo.xcodeproj, select an iOS 16 or later physical iPhone, set your Development Team, and use a bundle ID registered to that team. For a second tenant use a second bundle ID so both apps can stay installed.
2. Keep the Hotspot Configuration and Keychain Sharing entitlements. The sample uses DEVELOPMENT_TEAM for the Network Extension group prefix. If your signed app uses a different prefix, set IWAS_KEYCHAIN_PREFIX to the correct prefix without a trailing dot.
3. Build and run the signed app. Inspect the built app before testing if signing is uncertain:

   ```sh
   codesign -d --entitlements :- "/path/to/PasspointDemo.app"
   /usr/libexec/PlistBuddy -c 'Print :IWASNetworkExtensionKeychainGroup' "/path/to/PasspointDemo.app/Info.plist"
   ```

   Confirm the entitlement is true, the private app group comes first, and the configured Network Extension group matches the signed entitlements.
4. Use a sandbox PasspointConfig.json with the registered App ID and configure the demo grant URL in the local Run scheme. Set the opaque account scope and short-lived app session token in the local Run scheme as described in the [demo guide](README.md).

## Record evidence separately

| Check | Action | Passing evidence |
| --- | --- | --- |
| Consent | On a fresh install, tap Install Wi-Fi, confirm setup, decline the first iOS prompt, then retry and accept | The demo reports User declined, retains the enrollment ID, and retries against the same issued credential. |
| Apply | Accept the system prompt | The demo reports Applied. For an existing association, record the separate Already associated outcome. |
| EAP-TLS | Enter coverage of the matching sandbox AP with Wi-Fi enabled and allow Passpoint discovery | Correlate successful EAP-TLS and an Access-Accept from the test AP with the issued credential. Verify IP connectivity through that AP. Enrollment ACTIVE and the iOS apply result alone do not establish a Wi-Fi connection. |
| Across venues | Visit a second Passpoint-enabled venue of the same tenant, then test an active DENY at that venue on a fresh connection | The same credential works at both venues before the DENY. The second venue rejects after DENY and the first venue still accepts. |
| Tenant isolation | Repeat with the second signed app and distinct tenant HomeSP in both installation orders | Each matching venue authenticates the expected credential and settings for both tenants remain usable. |
| Trust | Use the approved staging EAP test fixtures to verify the expected trust chain and server identity policy | The approved credential and server configuration authenticate. Record rejection for the untrusted staging fixture. |

Record iPhone model, iOS build, bundle ID, AP and firmware, observed prompt, local installation result, redacted RADIUS evidence, and pass/fail for each row. Record only fixture aliases or approved public fingerprints. After testing, remove the sandbox configuration through the device's Wi-Fi settings or uninstall the test app in accordance with the staging run sheet.
