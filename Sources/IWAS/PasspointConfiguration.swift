import Foundation

/// Reads and validates IWAS configuration from the host application's JSON resource.
public struct PasspointConfiguration: Sendable {
    public let environment: PasspointClient.Environment
    public let grantEndpoint: String
    public let venueAccessEndpoint: String
    public let venueID: String?

    /// App backend URL for organization Wi-Fi access. Accepts the legacy JSON key too.
    public var organizationAccessEndpoint: String { venueAccessEndpoint }

    public enum Error: Swift.Error, Equatable, Sendable, LocalizedError {
        case missingResource(String)
        case unreadableResource(String)
        case invalidJSON
        case invalidField(String)
        case mismatchedBackendOrigin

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
            case .mismatchedBackendOrigin:
                return "IWAS backend endpoints must use the same HTTPS host and port."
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
        if let venueID = payload.venueID,
           venueID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw Error.invalidField("venueID")
        }
        guard let accessEndpoint = payload.organizationAccessEndpoint ?? payload.venueAccessEndpoint else {
            throw Error.invalidJSON
        }
        let accessField = payload.organizationAccessEndpoint == nil ? "venueAccessEndpoint" : "organizationAccessEndpoint"
        let grant = try Self.httpsEndpoint(payload.grantEndpoint, field: "grantEndpoint")
        let access = try Self.httpsEndpoint(accessEndpoint, field: accessField)
        guard grant.host?.lowercased() == access.host?.lowercased(),
              (grant.port ?? 443) == (access.port ?? 443) else {
            throw Error.mismatchedBackendOrigin
        }
        grantEndpoint = payload.grantEndpoint
        venueAccessEndpoint = accessEndpoint
        venueID = payload.venueID
    }

    private static func httpsEndpoint(_ value: String, field: String) throws -> URL {
        guard value.lowercased().hasPrefix("https://"),
              value.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              !value.contains("\\"),
              let parts = URLComponents(string: value),
              parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              (0...65_535).contains(parts.port ?? 443),
              let url = parts.url else {
            throw Error.invalidField(field)
        }
        return url
    }

    private struct Payload: Decodable {
        let environment: String
        let grantEndpoint: String
        let organizationAccessEndpoint: String?
        let venueAccessEndpoint: String?
        let venueID: String?
    }
}
