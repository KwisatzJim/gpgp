import Foundation
import Darwin

nonisolated struct GPGPKey: Identifiable, Hashable, Sendable {
    let fingerprint: String
    let identities: [String]
    let emails: [String]
    let canSign: Bool
    let canEncrypt: Bool
    let usable: Bool
    let expires: Date?
    let secret: Bool
    var id: String { fingerprint }
    var title: String { identities.first ?? "OpenPGP key" }
}

nonisolated struct RecipientApproval: Codable, Identifiable, Hashable, Sendable {
    let email: String
    let fingerprint: String
    let approvedAt: Date
    var id: String { email }
}

nonisolated enum KeyringCatalog {
    static var home: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".gnupg") }
    static var executable: String? {
        GnuPGRuntime.candidatePaths.first {
            FileManager.default.isExecutableFile(atPath: $0)
        }
    }
    static var policyFile: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/GPGP/recipients.json")
    }
    static func failure(_ message: String) -> NSError {
        NSError(domain: "com.JimKelley.GPGP.Keyring", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
    static func validFingerprint(_ value: String) -> Bool {
        [40, 64].contains(value.count) && value.allSatisfy { $0.isHexDigit }
    }
    static func normalizedEmail(_ value: String) -> String? {
        let email = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard email.count <= 254, email.range(of: #"^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$"#, options: .regularExpression) != nil,
              !email.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { return nil }
        return email
    }

    static func list(secret: Bool = false, executable: String? = nil, keyring: URL? = nil) throws -> [GPGPKey] {
        let keyring = keyring ?? home
        guard FileManager.default.fileExists(atPath: keyring.path) else { return [] }
        guard let executable = executable ?? Self.executable else { throw failure("GnuPG is not installed.") }
        let result = try command(executable, ["--no-options", "--homedir", keyring.path, "--batch", "--no-tty",
            "--no-auto-check-trustdb", "--with-colons", "--fingerprint", secret ? "--list-secret-keys" : "--list-keys"])
        guard result.status == 0 else { throw failure("Unable to read the keyring. " + result.error) }
        return parse(result.output)
    }

    static func parse(_ listing: String, now: Date = Date()) -> [GPGPKey] {
        struct Pending {
            var fingerprint = ""
            var identities: [String] = []
            var emails: [String] = []
            let capabilities: String
            let validity: String
            let expires: Date?
            let secret: Bool
        }
        var current: Pending?
        var keys: [GPGPKey] = []
        func finish() {
            guard let key = current, validFingerprint(key.fingerprint) else { return }
            let usable = !["r", "e", "d", "i"].contains(key.validity) && !key.capabilities.contains("D")
                && (key.expires == nil || key.expires! > now)
            keys.append(GPGPKey(fingerprint: key.fingerprint, identities: key.identities, emails: key.emails,
                canSign: key.capabilities.contains("S"), canEncrypt: key.capabilities.contains("E"),
                usable: usable, expires: key.expires, secret: key.secret))
        }
        for line in listing.split(separator: "\n") {
            let row = line.split(separator: ":", omittingEmptySubsequences: false)
            guard let type = row.first else { continue }
            if type == "pub" || type == "sec" {
                finish()
                guard row.count > 11 else { current = nil; continue }
                let seconds = TimeInterval(row[6]) ?? 0
                current = Pending(capabilities: String(row[11]), validity: String(row[1]),
                                  expires: seconds > 0 ? Date(timeIntervalSince1970: seconds) : nil, secret: type == "sec")
            } else if type == "fpr", row.count > 9, current?.fingerprint.isEmpty == true {
                current?.fingerprint = String(row[9]).uppercased()
            } else if type == "uid", row.count > 9, !["r", "e", "d", "i"].contains(String(row[1])) {
                let uid = decode(String(row[9]))
                current?.identities.append(uid)
                let email: String?
                if let start = uid.lastIndex(of: "<"), uid.hasSuffix(">") {
                    email = normalizedEmail(String(uid[uid.index(after: start)..<uid.index(before: uid.endIndex)]))
                } else { email = normalizedEmail(uid) }
                if let email, current?.emails.contains(email) == false { current?.emails.append(email) }
            }
        }
        finish()
        return keys
    }

    private static func decode(_ value: String) -> String {
        let bytes = Array(value.utf8)
        var result = Data(); var index = 0
        while index < bytes.count {
            if bytes[index] == 92, index + 3 < bytes.count, bytes[index + 1] == 120,
               let byte = UInt8(String(decoding: bytes[(index + 2)...(index + 3)], as: UTF8.self), radix: 16) {
                result.append(byte); index += 4
            } else { result.append(bytes[index]); index += 1 }
        }
        return String(decoding: result, as: UTF8.self)
    }

    static func approvals(at url: URL = policyFile) throws -> [RecipientApproval] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let result = try JSONDecoder().decode([RecipientApproval].self, from: Data(contentsOf: url))
        guard Set(result.map(\.email)).count == result.count,
              result.allSatisfy({ normalizedEmail($0.email) == $0.email && validFingerprint($0.fingerprint) }) else {
            throw failure("The recipient approval file needs review. It has not been changed.")
        }
        return result.sorted { $0.email < $1.email }
    }
    static func approve(email: String, fingerprint: String, at url: URL = policyFile) throws {
        guard let email = normalizedEmail(email), validFingerprint(fingerprint) else { throw failure("Invalid recipient identity.") }
        var entries = try approvals(at: url)
        entries.removeAll { $0.email == email }
        entries.append(RecipientApproval(email: email, fingerprint: fingerprint.uppercased(), approvedAt: Date()))
        try save(entries, to: url)
    }
    static func revoke(email: String, at url: URL = policyFile) throws {
        try save(approvals(at: url).filter { $0.email != email }, to: url)
    }

    static func delete(_ key: GPGPKey, executable: String, keyring: URL = home,
                       policy: URL = policyFile, sender: URL = SenderIdentity.file) throws {
        let fingerprint = key.fingerprint
        guard validFingerprint(fingerprint), fingerprint.utf8.allSatisfy({
            (48...57).contains($0) || (65...70).contains($0)
        }), try list(executable: executable, keyring: keyring).contains(where: { $0.fingerprint == fingerprint }) else {
            throw failure("The selected key is no longer in the keyring. Refresh the list and try again.")
        }
        let hasSecret = try list(secret: true, executable: executable, keyring: keyring)
            .contains { $0.fingerprint == fingerprint }
        guard hasSecret == key.secret else {
            throw failure("The key’s private material changed. Review the updated key before deleting it.")
        }

        let selection = try SenderIdentity.load(at: sender)
        let existingApprovals = try approvals(at: policy)
        let keptApprovals = existingApprovals.filter { $0.fingerprint.uppercased() != fingerprint }
        // Clear references first so a failed or partial deletion cannot leave an
        // identity selected or silently reapprove it after a future import.
        do {
            if keptApprovals.count != existingApprovals.count { try save(keptApprovals, to: policy) }
            if selection?.fingerprint == fingerprint { try FileManager.default.removeItem(at: sender) }
            let operation = hasSecret ? "--delete-secret-and-public-key" : "--delete-keys"
            // The user already confirmed deletion of this exact fingerprint.
            let result = try command(executable, ["--no-options", "--homedir", keyring.path, "--batch", "--no-tty", "--yes",
                operation, "--", fingerprint], timeout: 90)
            guard result.status == 0,
                  try !list(executable: executable, keyring: keyring).contains(where: { $0.fingerprint == fingerprint }) else {
                throw failure(result.error.isEmpty ? "GnuPG could not confirm deletion." : result.error)
            }
        } catch {
            throw failure("Key deletion did not complete. Review the key list and any sender or recipient settings cleared for this key. \(error.localizedDescription)")
        }
    }

    private static func save(_ entries: [RecipientApproval], to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        try JSONEncoder().encode(entries.sorted { $0.email < $1.email }).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    static func preview(_ data: Data, executable: String) throws -> GPGPKey {
        guard data.count <= 5 * 1024 * 1024 else { throw failure("Public-key files must be smaller than 5 MB.") }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("gpgp-key-preview-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("key.pgp"); try data.write(to: file)
        let result = try command(executable, ["--no-options", "--homedir", folder.path, "--batch", "--no-tty", "--no-autostart",
            "--with-colons", "--import-options", "show-only", "--dry-run", "--import", file.path])
        let rows = result.output.split(separator: "\n")
        guard !rows.contains(where: { $0.hasPrefix("sec:") || $0.hasPrefix("ssb:") }) else {
            throw failure("This is a private-key file. The Recipients tab accepts public keys only.")
        }
        let keys = parse(result.output)
        guard result.status == 0, keys.count == 1, let key = keys.first, !key.emails.isEmpty else {
            throw failure("Choose a file containing exactly one public key with an email identity.")
        }
        // show-only output may not aggregate capabilities; a real keyring check
        // after import is authoritative for encryption availability.
        return key
    }

    static func importRecipient(_ data: Data, email: String, fingerprint: String, executable: String,
                                keyring: URL? = nil, policy: URL? = nil) throws {
        let home = keyring ?? Self.home
        let previewed = try preview(data, executable: executable)
        guard previewed.fingerprint == fingerprint, let email = normalizedEmail(email), previewed.emails.contains(email) else {
            throw failure("The selected public key no longer matches the reviewed identity.")
        }
        guard FileManager.default.fileExists(atPath: home.path) else { throw failure("Create your own key before importing recipient keys.") }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("gpgp-key-import-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("public-key.pgp"); try data.write(to: file)
        let imported = try command(executable, ["--no-options", "--homedir", home.path, "--batch", "--no-tty",
            "--import-options", "import-minimal", "--import", file.path])
        guard imported.status == 0 else { throw failure("Public-key import failed. " + imported.error) }
        guard let key = try list(executable: executable, keyring: home).first(where: { $0.fingerprint == fingerprint }),
              key.usable, key.canEncrypt, key.emails.contains(email) else {
            throw failure("The key was imported for verification, but has no usable encryption key for this email. It was not approved for encryption.")
        }
        try approve(email: email, fingerprint: fingerprint, at: policy ?? policyFile)
    }

    struct CommandResult: Sendable { let status: Int32; let output: String; let error: String }

    static func command(_ executable: String, _ arguments: [String], timeout: TimeInterval = 15) throws -> CommandResult {
        guard timeout.isFinite, timeout > 0 else { throw failure("GnuPG did not finish in time.") }
        let output = Pipe()
        let errors = Pipe()
        let outputHandle = output.fileHandleForReading
        let errorHandle = errors.fileHandleForReading
        let outputWriter = output.fileHandleForWriting
        let errorWriter = errors.fileHandleForWriting
        let handles = [outputHandle, errorHandle, outputWriter, errorWriter]
        defer { handles.forEach { try? $0.close() } }
        for handle in handles {
            guard fcntl(handle.fileDescriptor, F_SETFD, FD_CLOEXEC) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
        }

        var child = try spawn(executable, arguments, stdout: outputWriter.fileDescriptor,
                              stderr: errorWriter.fileDescriptor)
        do {
            try outputWriter.close()
            try errorWriter.close()
            let (outData, errData) = try capture(
                stdout: outputHandle.fileDescriptor, stderr: errorHandle.fileDescriptor,
                child: &child, deadline: .now() + timeout
            )
            return CommandResult(status: child.status, output: String(decoding: outData, as: UTF8.self),
                                 error: String(decoding: errData, as: UTF8.self))
        } catch {
            child.terminateAndReap()
            throw error
        }
    }

    private static func spawn(_ executable: String, _ arguments: [String],
                              stdout: Int32, stderr: Int32) throws -> OwnedChild {
        func check(_ result: Int32) throws {
            if result != 0 { throw POSIXError(POSIXErrorCode(rawValue: result) ?? .EIO) }
        }

        // Keep dup sources separate from stdin/stdout/stderr even if the caller closed one.
        let output = fcntl(stdout, F_DUPFD_CLOEXEC, 3)
        guard output >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { _ = Darwin.close(output) }
        let errors = fcntl(stderr, F_DUPFD_CLOEXEC, 3)
        guard errors >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { _ = Darwin.close(errors) }

        var actions: posix_spawn_file_actions_t?
        try check(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try check(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0))
        try check(posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO))
        try check(posix_spawn_file_actions_adddup2(&actions, errors, STDERR_FILENO))

        var attributes: posix_spawnattr_t?
        try check(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        try check(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)))

        let path = URL(fileURLWithPath: executable).path
        var argv = ([path] + arguments).map { strdup($0) }
        defer { argv.forEach { free($0) } }
        guard argv.allSatisfy({ $0 != nil }) else { throw POSIXError(.ENOMEM) }
        argv.append(nil)
        var pid: pid_t = 0
        try check(posix_spawn(&pid, path, &actions, &attributes, &argv, environ))
        return OwnedChild(pid: pid)
    }

    // No Foundation Process or other waiter owns this PID. Until waitpid
    // consumes the child's status, the kernel cannot recycle its identifier.
    private struct OwnedChild {
        var pid: pid_t?
        private(set) var status: Int32 = 0

        mutating func reap(_ options: Int32) throws -> Bool {
            guard let pid else { return true }
            var waitStatus: Int32 = 0
            while true {
                let result = waitpid(pid, &waitStatus, options)
                if result == 0 { return false }
                if result < 0 {
                    if errno == EINTR { continue }
                    let code = errno
                    self.pid = nil
                    throw POSIXError(POSIXErrorCode(rawValue: code) ?? .ECHILD)
                }
                let signal = waitStatus & 0x7f
                status = signal == 0 ? (waitStatus >> 8) & 0xff : signal
                self.pid = nil
                return true
            }
        }

        mutating func terminateAndReap() {
            guard (try? reap(WNOHANG)) == false, let pid else { return }
            _ = Darwin.kill(pid, SIGTERM)
            let grace = DispatchTime.now() + .milliseconds(200)
            while DispatchTime.now() < grace {
                guard (try? reap(WNOHANG)) == false else { return }
                Thread.sleep(forTimeInterval: 0.01)
            }
            if let pid = self.pid {
                _ = Darwin.kill(pid, SIGKILL)
                _ = try? reap(0)
            }
        }
    }

    private static func capture(stdout: Int32, stderr: Int32, child: inout OwnedChild,
                                deadline: DispatchTime) throws -> (Data, Data) {
        let streamLimit = 5 * 1024 * 1024
        let diagnosticLimit = 2_000
        var descriptors = [pollfd(fd: stdout, events: Int16(POLLIN), revents: 0),
                           pollfd(fd: stderr, events: Int16(POLLIN), revents: 0)]
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        var output = Data()
        var diagnostic = Data()
        var stderrCount = 0

        while true {
            let running = try !child.reap(WNOHANG)
            let now = DispatchTime.now()
            guard now < deadline else { throw failure("GnuPG did not finish in time.") }
            let remaining = deadline.uptimeNanoseconds - now.uptimeNanoseconds
            // After exit, drain already-queued bytes without waiting on inherited pipes.
            let wait = running ? Int32(min(50, ceil(Double(remaining) / 1_000_000))) : 0
            let ready = descriptors.withUnsafeMutableBufferPointer {
                Darwin.poll($0.baseAddress, nfds_t($0.count), wait)
            }
            if ready < 0 {
                if errno == EINTR { continue }
                throw failure("Could not read GnuPG output.")
            }
            if ready == 0, !running { return (output, diagnostic) }

            for index in descriptors.indices where descriptors[index].revents != 0 {
                let count = buffer.withUnsafeMutableBytes {
                    Darwin.read(descriptors[index].fd, $0.baseAddress, $0.count)
                }
                if count < 0 {
                    if errno == EINTR || errno == EAGAIN { continue }
                    throw failure("Could not read GnuPG output.")
                }
                if count == 0 {
                    descriptors[index].fd = -1
                    continue
                }
                let previousCount = index == 0 ? output.count : stderrCount
                guard count <= streamLimit - previousCount else {
                    throw failure("GnuPG returned too much key metadata.")
                }
                if index == 0 {
                    output.append(contentsOf: buffer.prefix(count))
                } else {
                    stderrCount += count
                    diagnostic.append(contentsOf: buffer.prefix(min(count, diagnosticLimit - diagnostic.count)))
                }
            }
        }
    }
}
