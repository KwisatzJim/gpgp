import Foundation
import CryptoKit

nonisolated enum PersonalKeyBackup {
    static func create(executable: String, destination: URL, keyring: URL? = nil,
                       identity: String, selectedFingerprint: String) -> String {
        let home = keyring ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".gnupg")
        let folder = destination.appendingPathComponent("GPGP-Key-Backup-" + UUID().uuidString)
        do {
            guard FileManager.default.fileExists(atPath: home.path) else {
                return "No personal keyring found. Nothing was exported."
            }
            let common = ["--no-options", "--homedir", home.path, "--batch", "--no-tty", "--no-auto-check-trustdb"]
            let listed = try KeyringCatalog.command(executable, common + ["--with-colons", "--fingerprint", "--list-secret-keys", selectedFingerprint], timeout: 15)
            let rows = listed.output.split(separator: "\n").map { $0.split(separator: ":", omittingEmptySubsequences: false) }
            guard listed.status == 0, rows.filter({ $0.first == "sec" }).count == 1,
                  let fpr = rows.first(where: { $0.first == "fpr" }), fpr.count > 9,
                  fpr[9] == Substring(selectedFingerprint), KeyringCatalog.validFingerprint(selectedFingerprint) else {
                return "Could not identify exactly one personal secret key for \(identity). Nothing was exported."
            }
            let fingerprint = String(fpr[9])
            let revocation = home.appendingPathComponent("openpgp-revocs.d").appendingPathComponent(fingerprint + ".rev")
            let includesRevocation = FileManager.default.fileExists(atPath: revocation.path)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                     attributes: [.posixPermissions: 0o700])
            let secret = folder.appendingPathComponent("personal-secret-key.asc")
            let publicKey = folder.appendingPathComponent("personal-public-key.asc")
            let exportedSecret = try KeyringCatalog.command(executable, common + ["--pinentry-mode", "ask", "--armor", "--output", secret.path,
                "--export-secret-keys", fingerprint], timeout: 180)
            guard exportedSecret.status == 0 else {
                return "Secret-key export did not complete. Partial backup retained at:\n\(folder.path)\n\(exportedSecret.error.suffix(500))"
            }
            let exportedPublic = try KeyringCatalog.command(executable, common + ["--armor", "--output", publicKey.path, "--export", fingerprint], timeout: 15)
            guard exportedPublic.status == 0 else {
                return "Public-key export failed. Partial backup retained at:\n\(folder.path)"
            }
            for (file, recordType) in [(secret, "sec"), (publicKey, "pub")] {
                let checked = try KeyringCatalog.command(executable, common + ["--with-colons", "--import-options", "show-only", "--dry-run", "--import", file.path], timeout: 15)
                let records = checked.output.split(separator: "\n").map { $0.split(separator: ":", omittingEmptySubsequences: false) }
                let fingerprints = records.filter { $0.first == "fpr" && $0.count > 9 }
                guard checked.status == 0, records.filter({ $0.first == Substring(recordType) }).count == 1,
                      fingerprints.first?[9] == Substring(fingerprint) else {
                    return "Export verification needs review. Partial backup retained at:\n\(folder.path)"
                }
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            }
            let savedRevocation = folder.appendingPathComponent("revocation-certificate.rev")
            var files = [secret, publicKey]
            if includesRevocation {
                try FileManager.default.copyItem(at: revocation, to: savedRevocation)
                guard try Data(contentsOf: savedRevocation) == Data(contentsOf: revocation) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: savedRevocation.path)
                files.append(savedRevocation)
            }
            let revocationNote = includesRevocation
                ? "Revocation certificate copied and checked. Keep it private because it can invalidate your key."
                : "Warning: No revocation certificate was available. This backup can restore your key, but it does not contain a certificate to revoke it."
            var hashes: [String: String] = [:]
            for file in files {
                hashes[file.lastPathComponent] = SHA256.hash(data: try Data(contentsOf: file)).map { String(format: "%02x", $0) }.joined()
            }
            let manifest: [String: Any] = ["identity": identity, "fingerprint": fingerprint,
                "includesRevocationCertificate": includesRevocation,
                "created": ISO8601DateFormatter().string(from: Date()), "sha256": hashes,
                "verification": "Export fingerprints and file hashes checked. Restore not yet tested."]
            try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys])
                .write(to: folder.appendingPathComponent("backup-manifest.json"), options: .withoutOverwriting)
            let instructions = """
            GPGP personal-key backup
            Identity: \(identity)
            Fingerprint: \(fingerprint)

            personal-secret-key.asc is PRIVATE. Keep this backup in a secure location.
            The secret-key export retains the key's passphrase protection, if assigned.
            personal-public-key.asc can be shared with correspondents.
            \(revocationNote)

            Fingerprints and file hashes were checked. A restore has not yet been tested.
            Your original keyring was not modified by this export.
            """
            try Data(instructions.utf8).write(to: folder.appendingPathComponent("README.txt"), options: .withoutOverwriting)
            return "Backup exported and fingerprints checked.\n\(revocationNote)\n\(folder.path)\nKeep this folder in a secure backup location. A restore test is still needed."
        } catch {
            return "Backup stopped: \(error.localizedDescription)\nAny partial backup remains at:\n\(folder.path)\nOriginal keys were retained."
        }
    }
}
