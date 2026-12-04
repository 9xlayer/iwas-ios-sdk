import Foundation

public struct PasspointSetupResult: Sendable {
    public enum Configuration: Sendable, Equatable {
        case applied
        /// iOS reports association. The applied credential and its EAP status are unverified.
        case alreadyAssociated
    }

    public let issuance: Passpoint.Issuance
    public let configuration: Configuration
}

public struct PasspointSetupFailure: LocalizedError, Sendable {
    public enum Stage: String, Sendable {
        case preflight
        case issuance
        case organizationAccess
        case installation
    }

    public let stage: Stage
    public let underlyingError: any Error
    public let enrollmentID: String?

    init(stage: Stage, underlyingError: any Error, enrollmentID: String? = nil) {
        self.stage = stage
        self.underlyingError = underlyingError
        self.enrollmentID = enrollmentID
    }

    public var errorDescription: String? {
        if let cause = underlyingError as? PasspointSetupError { return cause.errorDescription }
        switch stage {
        case .preflight: return "Wi-Fi setup could not start."
        case .issuance: return "The Passpoint credential could not be issued."
        case .organizationAccess: return "The backend could not grant organization Wi-Fi access."
        case .installation: return "iOS could not apply the Wi-Fi configuration."
        }
    }
}

public enum PasspointSetupError: LocalizedError, Equatable, Sendable {
    case unsupportedPlatform
    case setupInProgress
    case missingOrganizationAccessProvider
    case appNotInForeground
    case missingKeychainConfiguration
    case keychainFailure(Int)
    case credentialExpired
    case invalidCertificate
    case identityUnavailable
    case trustConfigurationFailed
    case userDenied

    public var errorDescription: String? {
        switch self {
        case .unsupportedPlatform: "Wi-Fi installation requires a signed app on a physical iPhone."
        case .missingOrganizationAccessProvider: "Configure an organization Wi-Fi access provider."
        case .setupInProgress: "Wi-Fi setup is already in progress."
        case .appNotInForeground: "Open the app and try installing Wi-Fi again."
        case .missingKeychainConfiguration: "The app is missing its Network Extension Keychain group."
        case let .keychainFailure(status): "Keychain operation failed (OSStatus \(status))."
        case .credentialExpired: "The issued Wi-Fi credential has expired."
        case .invalidCertificate: "The Wi-Fi configuration contains an invalid certificate."
        case .identityUnavailable: "The issued certificate and its EAP key are unavailable to iOS."
        case .trustConfigurationFailed: "The Wi-Fi server trust settings could not be applied."
        case .userDenied: "The Wi-Fi installation prompt was declined."
        }
    }
}

#if os(iOS) && !targetEnvironment(simulator)
import NetworkExtension
import Security
import UIKit

enum PasspointNativeInstaller {
    static var configuredAccessGroup: String? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "IWASNetworkExtensionKeychainGroup") as? String,
              group.hasSuffix(".com.apple.networkextensionsharing"),
              !group.contains("$"), !group.hasPrefix(".") else { return nil }
        return group
    }

    @MainActor
    static func preflight() throws {
        guard UIApplication.shared.applicationState == .active else {
            throw PasspointSetupError.appNotInForeground
        }
        guard let group = configuredAccessGroup else { throw PasspointSetupError.missingKeychainConfiguration }
        let status = SecItemCopyMatching([
            kSecClass: kSecClassIdentity,
            kSecAttrAccessGroup: group,
            kSecUseDataProtectionKeychain: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ] as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PasspointSetupError.keychainFailure(Int(status))
        }
    }

    @MainActor
    static func apply(
        _ issued: Passpoint.Issuance, eapPublicKey: Data
    ) async throws -> PasspointSetupResult.Configuration {
        try preflight()
        guard let group = configuredAccessGroup else { throw PasspointSetupError.missingKeychainConfiguration }
        let chain = try issued.credential.certificateChainPem.map(certificate)
        guard let leaf = chain.first, let leafKey = SecCertificateCopyKey(leaf),
              let leafBytes = SecKeyCopyExternalRepresentation(leafKey, nil),
              leafBytes as Data == eapPublicKey else { throw PasspointSetupError.identityUnavailable }

        let anchors = try issued.profile.trustAnchorsPem.map(certificate)
        guard !anchors.isEmpty, anchors.count <= 10 else { throw PasspointSetupError.trustConfigurationFailed }
        for item in chain + anchors { try save(item, group: group) }
        let identity = try installedIdentity(for: leaf, group: group)

        let eap = NEHotspotEAPSettings()
        eap.supportedEAPTypes = [NSNumber(value: NEHotspotEAPSettings.EAPType.EAPTLS.rawValue)]
        eap.isTLSClientCertificateRequired = true
        eap.trustedServerNames = issued.profile.trustedServerNames
        guard eap.setIdentity(identity) else { throw PasspointSetupError.identityUnavailable }
        guard eap.setTrustedServerCertificates(anchors) else { throw PasspointSetupError.trustConfigurationFailed }

        let hs20 = NEHotspotHS20Settings(domainName: issued.profile.homeSp, roamingEnabled: false)
        hs20.naiRealmNames = [issued.profile.naiRealm]
        let configuration = NEHotspotConfiguration(hs20Settings: hs20, eapSettings: eap)
        do {
            try await NEHotspotConfigurationManager.shared.apply(configuration)
            return .applied
        } catch let error as NSError where error.domain == NEHotspotConfigurationErrorDomain {
            switch NEHotspotConfigurationError(rawValue: error.code) {
            case .userDenied: throw PasspointSetupError.userDenied
            case .applicationIsNotInForeground: throw PasspointSetupError.appNotInForeground
            case .alreadyAssociated: return .alreadyAssociated
            default: throw error
            }
        }
    }

    private static func certificate(_ pem: String) throws -> SecCertificate {
        let body = pem.split(whereSeparator: \.isNewline)
        guard body.first == "-----BEGIN CERTIFICATE-----", body.last == "-----END CERTIFICATE-----",
              let der = Data(base64Encoded: body.dropFirst().dropLast().joined()),
              let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw PasspointSetupError.invalidCertificate
        }
        return certificate
    }

    private static func save(_ certificate: SecCertificate, group: String) throws {
        let status = SecItemAdd([
            kSecClass: kSecClassCertificate,
            kSecValueRef: certificate,
            kSecAttrAccessGroup: group,
            kSecUseDataProtectionKeychain: true,
        ] as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else {
            throw PasspointSetupError.keychainFailure(Int(status))
        }
    }

    private static func installedIdentity(for certificate: SecCertificate, group: String) throws -> SecIdentity {
        var items: CFTypeRef?
        let status = SecItemCopyMatching([
            kSecClass: kSecClassIdentity,
            kSecAttrAccessGroup: group,
            kSecUseDataProtectionKeychain: true,
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitAll,
        ] as CFDictionary, &items)
        if status == errSecItemNotFound { throw PasspointSetupError.identityUnavailable }
        guard status == errSecSuccess else { throw PasspointSetupError.keychainFailure(Int(status)) }
        let expected = SecCertificateCopyData(certificate) as Data
        for identity in items as? [SecIdentity] ?? [] {
            var leaf: SecCertificate?
            if SecIdentityCopyCertificate(identity, &leaf) == errSecSuccess,
               let leaf, SecCertificateCopyData(leaf) as Data == expected {
                return identity
            }
        }
        throw PasspointSetupError.identityUnavailable
    }
}
#else
enum PasspointNativeInstaller {
    static func preflight() throws { throw PasspointSetupError.unsupportedPlatform }

    static func apply(
        _ issued: Passpoint.Issuance, eapPublicKey: Data
    ) async throws -> PasspointSetupResult.Configuration {
        throw PasspointSetupError.unsupportedPlatform
    }
}
#endif
