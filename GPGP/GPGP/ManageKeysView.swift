import SwiftUI

struct ManageKeysView: View {
    let executable: String
    let didChange: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var keys: [GPGPKey] = []
    @State private var selection: GPGPKey.ID?
    @State private var confirmingDeletion = false
    @State private var busy = true
    @State private var message: String?

    private var selectedKey: GPGPKey? { keys.first { $0.id == selection } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Manage OpenPGP Keys").font(.title2.bold())
            Text("These keys are stored in this Mac’s GnuPG keyring, which other GnuPG apps may also use.")
                .foregroundStyle(.secondary)
            List(keys, selection: $selection) { key in
                VStack(alignment: .leading, spacing: 4) {
                    Text(key.title).font(.headline)
                    Text(key.secret ? "Private and public key" : "Public key")
                    Text(key.fingerprint).font(.system(.caption, design: .monospaced))
                }
                .padding(.vertical, 4)
                .tag(key.id)
            }
            .frame(minHeight: 200)
            .disabled(busy)
            .overlay {
                if busy { ProgressView() }
                else if keys.isEmpty { Text("No keys found.").foregroundStyle(.secondary) }
            }
            if let message { Text(message).textSelection(.enabled) }
            HStack {
                Button("Delete Key…", role: .destructive) { confirmingDeletion = true }
                    .disabled(busy || selectedKey == nil)
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction).disabled(busy)
            }
        }
        .padding(24)
        .frame(width: 620)
        .interactiveDismissDisabled(busy)
        .task { await reload() }
        .alert("Permanently delete this key?", isPresented: $confirmingDeletion, presenting: selectedKey) { key in
            Button("Delete Key", role: .destructive) { delete(key) }
            Button("Cancel", role: .cancel) {}
        } message: { key in
            Text("\(key.title)\n\(key.fingerprint)\n\n" + (key.secret
                ? "This removes the private and public key. Without a backup, you may permanently lose access to messages encrypted to this key."
                : "This removes the public key used to encrypt to this recipient or verify their signatures.")
                + "\n\nGPGP clears any sender selection and recipient approvals that use this key.")
        }
    }

    private func reload() async {
        let result = await Task.detached {
            Result {
                let secret = try KeyringCatalog.list(secret: true, executable: executable)
                let fingerprints = Set(secret.map(\.fingerprint))
                let publicKeys = try KeyringCatalog.list(executable: executable)
                return (secret + publicKeys.filter { !fingerprints.contains($0.fingerprint) })
                    .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
            }
        }.value
        switch result {
        case .success(let updated): keys = updated
        case .failure(let error): keys = []; message = error.localizedDescription
        }
        if selectedKey == nil { selection = nil }
        busy = false
    }

    private func delete(_ key: GPGPKey) {
        busy = true
        Task {
            let result = await Task.detached {
                Result { try KeyringCatalog.delete(key, executable: executable) }
            }.value
            switch result {
            case .success: message = "Deleted \(key.title)."
            case .failure(let error): message = error.localizedDescription
            }
            await reload()
            didChange()
        }
    }
}
