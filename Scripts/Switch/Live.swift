import Foundation

/// The host forwards signed SDK requests to a disposable NestJS instance.
struct Live {
    let dir: URL
    struct Mint: Encodable {
        let actor: String
        let purpose: String
        let id: String?
        let key: PasspointInstallationPublicKey
    }
    struct Post: Encodable {
        let path: String
        let headers: [String: String]
        let payload: String
    }
    func exchange(_ message: some Encodable) async throws -> String {
        try JSONEncoder().encode(message).write(to: dir.appendingPathComponent("outbox"), options: .atomic)
        let reply = dir.appendingPathComponent("inbox")
        for _ in 0..<300 {
            if let text = try? String(contentsOf: reply, encoding: .utf8) {
                try FileManager.default.removeItem(at: reply)
                return text
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw URLError(.timedOut)
    }
}
