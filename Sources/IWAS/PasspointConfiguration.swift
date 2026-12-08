import Foundation

/// Reads and validates IWAS configuration from the host application's JSON resource.
public struct PasspointConfiguration: Sendable {
    public let environment: PasspointClient.Environment
    public let appId: String

    public enum Error: Swift.Error, Equatable, Sendable, LocalizedError {
        case missingResource(String)
        case unreadableResource(String)
        case invalidJSON
        case invalidField(String)

        public var errorDescription: String? {
            switch self {
            case let .missingResource(name):
                return "IWAS configuration resource '\(name).json' is missing from the app bundle."
            case let .unreadableResource(name):
                return "IWAS configuration resource '\(name).json' could not be read."
            case .invalidJSON:
                return "IWAS configuration must be a JSON object containing the required string fields."
            case let .invalidField(field):
                return "Invalid IWAS configuration field: \(field)."
            }
        }
    }

    /// Looks in the host app bundle, not the IWAS package's own resources.
    public static func load(
        bundle: Bundle = .main, resourceName: String = "PasspointConfig"
    ) throws -> Self {
        guard let url = bundle.url(forResource: resourceName, withExtension: "json") else {
            throw Error.missingResource(resourceName)
        }
        guard let data = try? Data(contentsOf: url) else {
            throw Error.unreadableResource(resourceName)
        }
        return try Self(data: data)
    }

    /// Decodes and validates configuration without filesystem or network access.
    public init(data: Data) throws {
        let payload: Payload
        do {
            payload = try JSONDecoder().decode(Payload.self, from: data)
        } catch {
            // Never expose JSON contents or tokens in decoding diagnostics.
            throw Error.invalidJSON
        }
        switch payload.environment {
        case "sandbox": environment = .sandbox
        case "production": environment = .production
        default: throw Error.invalidField("environment")
        }
        guard Self.isValidAppID(payload.appId) else {
            throw Error.invalidField("appId")
        }
        appId = payload.appId
    }

    static func isValidAppID(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 128 &&
            value.utf8.allSatisfy { byte in
                switch byte {
                case 45, 46, 48...57, 65...90, 95, 97...122: true
                default: false
                }
            }
    }

    private struct Payload: Decodable {
        let appId: String
        let environment: String
    }
}
