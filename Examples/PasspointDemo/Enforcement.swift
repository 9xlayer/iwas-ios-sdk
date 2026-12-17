import CryptoKit
import Foundation

/// A status-only pointer scoped to the sandbox app and account.
struct Enforcement {
    private let key: String

    init(app: String, scope: String) {
        let bytes = Data("\(app.utf8.count):\(app)\(scope)".utf8)
        key = "sandbox.enforcement." + Data(SHA256.hash(data: bytes)).base64EncodedString()
    }

    var id: String? { UserDefaults.standard.string(forKey: key) }
    func remember(_ value: String) { UserDefaults.standard.set(value, forKey: key) }
    func actionable(_ saved: String?) -> String? { saved == id ? nil : saved }
}
