import Foundation

enum PasspointCSR {
    private static let ecPublicKey = Data([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
    private static let prime256v1 = Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
    private static let ecdsaSHA256 = Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])
    private static let commonName = Data([0x06, 0x03, 0x55, 0x04, 0x03])

    static func make(publicKey: Data, sign: (Data) throws -> Data) throws -> String {
        let version = der(0x02, Data([0]))
        let subject = der(0x30, der(0x31, der(0x30, commonName + der(0x0C, Data("IWAS EAP-TLS".utf8)))))
        let publicKeyInfo = der(0x30, der(0x30, ecPublicKey + prime256v1) + bitString(publicKey))
        let requestInfo = der(0x30, version + subject + publicKeyInfo + der(0xA0, Data()))
        let signature = try sign(requestInfo)
        let request = der(0x30, requestInfo + der(0x30, ecdsaSHA256) + bitString(signature))
        let encoded = request.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE REQUEST-----\n\(encoded)\n-----END CERTIFICATE REQUEST-----\n"
    }

    private static func bitString(_ data: Data) -> Data {
        der(0x03, Data([0]) + data)
    }

    private static func der(_ tag: UInt8, _ data: Data) -> Data {
        var length = data.count
        if length < 128 {
            return Data([tag, UInt8(length)]) + data
        }
        var octets: [UInt8] = []
        while length > 0 {
            octets.append(UInt8(truncatingIfNeeded: length))
            length >>= 8
        }
        return Data([tag, 0x80 | UInt8(octets.count)]) + Data(octets.reversed()) + data
    }
}
