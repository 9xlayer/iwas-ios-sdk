import Foundation
import Security

protocol PasspointKeyStore: Sendable {
    func key(tag: String) throws -> SecKey?
    func createKey(tag: String) throws -> SecKey
    func createEAPKey(tag: String) throws -> SecKey
    func record(tag: String) throws -> Data?
    func saveRecord(_ data: Data, tag: String, replacing: Bool) throws
    func removeEAPKey(tag: String) throws
    func removeRevokedIssue(recordTag: String, eapKeyTag: String) throws
}

extension PasspointKeyStore {
    func createEAPKey(tag: String) throws -> SecKey { try createKey(tag: tag) }
}

struct PasspointKeychain: PasspointKeyStore {
    func key(tag: String) throws -> SecKey? {
        var query = keyQuery(tag)
        query[kSecReturnRef] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        try check(status)
        guard let item, CFGetTypeID(item) == SecKeyGetTypeID() else {
            throw PasspointProvisioner.Error.invalidKey
        }
        let key = item as! SecKey
        return key
    }

    func createKey(tag: String) throws -> SecKey {
        try createKey(tag: tag, accessGroup: nil)
    }

    func createEAPKey(tag: String) throws -> SecKey {
        #if os(iOS) && !targetEnvironment(simulator)
        try createKey(tag: tag, accessGroup: PasspointNativeInstaller.configuredAccessGroup)
        #else
        try createKey(tag: tag)
        #endif
    }

    private func createKey(tag: String, accessGroup: String?) throws -> SecKey {
        var privateAttributes: [CFString: Any] = [
            kSecAttrIsPermanent: true,
            kSecAttrApplicationTag: Data(tag.utf8),
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        if let accessGroup { privateAttributes[kSecAttrAccessGroup] = accessGroup }
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: privateAttributes,
        ]
        var error: Unmanaged<CFError>?
        if let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) { return key }
        let cause = error?.takeRetainedValue()
        if let cause, CFErrorGetCode(cause) == Int(errSecDuplicateItem), let key = try key(tag: tag) { return key }
        throw PasspointProvisioner.Error.keychainFailure(cause.map { CFErrorGetCode($0) } ?? Int(errSecInternalError))
    }

    func record(tag: String) throws -> Data? {
        var query = recordQuery(tag)
        query[kSecReturnData] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        try check(status)
        guard let data = item as? Data else { throw PasspointProvisioner.Error.invalidRecord }
        return data
    }

    func saveRecord(_ data: Data, tag: String, replacing: Bool) throws {
        var query = recordQuery(tag)
        if replacing {
            try check(SecItemUpdate(query as CFDictionary, [kSecValueData: data] as CFDictionary))
        } else {
            query[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            query[kSecValueData] = data
            try check(SecItemAdd(query as CFDictionary, nil))
        }
    }

    func removeRevokedIssue(recordTag: String, eapKeyTag: String) throws {
        try removeEAPKey(tag: eapKeyTag)
        try remove(recordQuery(recordTag))
    }

    func removeEAPKey(tag: String) throws {
        var key = keyQuery(tag)
        #if os(iOS) && !targetEnvironment(simulator)
        if let group = PasspointNativeInstaller.configuredAccessGroup {
            key[kSecAttrAccessGroup] = group
        }
        #endif
        try remove(key)
    }

    private func remove(_ query: [CFString: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
    }

    private func keyQuery(_ tag: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassKey,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: Data(tag.utf8),
            kSecUseDataProtectionKeychain: true,
        ]
    }

    private func recordQuery(_ tag: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "com.getiwas.sdk.passpoint",
            kSecAttrAccount: tag,
            kSecUseDataProtectionKeychain: true,
        ]
    }

    private func check(_ status: OSStatus) throws {
        guard status == errSecSuccess else { throw PasspointProvisioner.Error.keychainFailure(Int(status)) }
    }
}

struct PasspointDeviceKey {
    let reference: SecKey

    func publicKeyBytes() throws -> Data {
        guard let key = SecKeyCopyPublicKey(reference),
              let bytes = SecKeyCopyExternalRepresentation(key, nil) else {
            throw PasspointProvisioner.Error.invalidKey
        }
        return bytes as Data
    }

    func sign(_ message: Data) throws -> Data {
        guard let bytes = SecKeyCreateSignature(
            reference, .ecdsaSignatureMessageX962SHA256, message as CFData, nil
        ) else { throw PasspointProvisioner.Error.signingFailed }
        return bytes as Data
    }
}
