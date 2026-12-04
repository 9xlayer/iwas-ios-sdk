import CryptoKit
import Foundation

public struct PasspointProofInput: Sendable {
    public let method: String
    /// The public request URL without query or fragment.
    public let target: URL
    public let grant: String
    public let nonce: String?
}

/// Public portion of the installation key for the tenant backend's grant request.
public struct PasspointInstallationPublicKey: Encodable, Equatable, Sendable {
    public let kty = "EC"
    public let crv = "P-256"
    public let x: String
    public let y: String

    public init(_ key: P256.Signing.PublicKey) {
        let coordinates = key.x963Representation.dropFirst()
        x = Data(coordinates.prefix(32)).base64URL
        y = Data(coordinates.suffix(32)).base64URL
    }
}

public struct PasspointProofSigner: Sendable {
    private let sign: @Sendable (PasspointProofInput) async throws -> String

    public init(sign: @escaping @Sendable (PasspointProofInput) async throws -> String) {
        self.sign = sign
    }

    func proof(for input: PasspointProofInput) async throws -> String {
        try await sign(input)
    }

    /// Use the same installation key whose public JWK was bound to the grant.
    /// The caller supplies the key and controls its lifetime.
    public static func es256(using key: P256.Signing.PrivateKey) -> Self {
        es256(publicKey: PasspointInstallationPublicKey(key.publicKey)) { message in
            try key.signature(for: message).rawRepresentation
        }
    }

    static func es256(
        publicKey: PasspointInstallationPublicKey,
        sign: @escaping @Sendable (Data) async throws -> Data
    ) -> Self {
        Self { input in
            let encoder = JSONEncoder()
            let header = try encoder.encode(ProofHeader(jwk: publicKey)).base64URL
            let claims = ProofClaims(
                htm: input.method,
                htu: input.target.absoluteString,
                iat: Int(Date().timeIntervalSince1970),
                jti: UUID().uuidString,
                ath: Data(SHA256.hash(data: Data(input.grant.utf8))).base64URL,
                nonce: input.nonce
            )
            let payload = try encoder.encode(claims).base64URL
            let message = "\(header).\(payload)"
            let signature = try await sign(Data(message.utf8))
            return "\(message).\(signature.base64URL)"
        }
    }

    private struct ProofHeader: Encodable {
        let typ = "dpop+jwt"
        let alg = "ES256"
        let jwk: PasspointInstallationPublicKey
    }

    private struct ProofClaims: Encodable {
        let htm: String
        let htu: String
        let iat: Int
        let jti: String
        let ath: String
        let nonce: String?
    }
}

private extension Data {
    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
