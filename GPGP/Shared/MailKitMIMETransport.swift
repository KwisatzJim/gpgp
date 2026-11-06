import Foundation

enum MailKitEncryptionTransport {
    static let maximumIncomingBytes = 2 * 1024 * 1024
    // Delivery can add headers after Mail hands the message to the extension.
    static let maximumOutgoingBytes = maximumIncomingBytes - 64 * 1024

    static func checkOutgoingSize(_ raw: Data) throws {
        guard raw.count <= maximumOutgoingBytes else {
            throw NSError(domain: "com.JimKelley.GPGP.Mail", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "The secured message is too large. Reduce the message or remove an attachment to leave room for delivery headers."
            ])
        }
    }

    /// Returns true for encrypted PGP/MIME, false for signed PGP/MIME, and nil otherwise.
    static func incomingPGPEncryption(_ data: Data) -> Bool? {
        // Recognize headers in both Mail's LF storage format and wire CRLF.
        // The helper restores canonical MIME bytes before checking signatures.
        let prefix = String(decoding: data.prefix(128 * 1024), as: UTF8.self)
            .replacingOccurrences(of: "\r\n", with: "\n")
        guard let end = prefix.range(of: "\n\n") else { return nil }
        let headers = String(prefix[..<end.lowerBound])
            .replacingOccurrences(of: #"\n[ \t]+"#, with: " ", options: .regularExpression)
        let encrypted = #"(?im)^Content-Type:[ \t]*multipart/encrypted[ \t]*(?:;[^\n]*?)?;[ \t]*protocol[ \t]*=[ \t]*(?:"application/pgp-encrypted"|application/pgp-encrypted)(?=[ \t]*(?:;|$))"#
        let signed = #"(?im)^Content-Type:[ \t]*multipart/signed[ \t]*(?:;[^\n]*?)?;[ \t]*protocol[ \t]*=[ \t]*(?:"application/pgp-signature"|application/pgp-signature)(?=[ \t]*(?:;|$))"#
        if headers.range(of: encrypted, options: .regularExpression) != nil { return true }
        if headers.range(of: signed, options: .regularExpression) != nil { return false }
        return nil
    }

    /// MailKit's message viewer uses LF separators as well as its encrypted
    /// outgoing-message parser. Preserve every other byte, including encoded
    /// body data; crypto verification has already finished in the helper.
    static func decoded(_ raw: Data) -> Data {
        let bytes = Array(raw)
        var native = Data()
        native.reserveCapacity(bytes.count)
        for index in bytes.indices {
            if bytes[index] == 13, index + 1 < bytes.count, bytes[index + 1] == 10 { continue }
            native.append(bytes[index])
        }
        return native
    }
    /// Use Mail's native LF representation for both signed and encrypted sends.
    /// Canonical CRLF is restored by incoming MIME processing before signature
    /// verification. Do not change the ciphertext or inner MIME content here.
    static func prepare(_ raw: Data, encrypted: Bool = true) throws -> Data {
        guard let text = String(data: raw, encoding: .utf8) else { throw failure() }
        let native = text.replacingOccurrences(of: "\r\n", with: "\n")
        guard let split = native.range(of: "\n\n") else { throw failure() }
        let headers = String(native[..<split.lowerBound])
        let body = String(native[split.upperBound...])
        let contentTypes = headers.components(separatedBy: "\n").filter { $0.lowercased().hasPrefix("content-type:") }
        let mediaType = encrypted ? "multipart/encrypted" : "multipart/signed"
        let armorType = encrypted ? "PGP MESSAGE" : "PGP SIGNATURE"
        guard contentTypes.count == 1, contentTypes[0].lowercased().contains(mediaType),
              body.contains("-----BEGIN \(armorType)-----\n"), body.contains("\n-----END \(armorType)-----") else {
            throw failure()
        }
        return Data(native.utf8)
    }

    private static func failure() -> NSError {
        NSError(domain: "com.JimKelley.GPGP.Mail", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "The secured message is incomplete. No message was returned for sending."])
    }
}
