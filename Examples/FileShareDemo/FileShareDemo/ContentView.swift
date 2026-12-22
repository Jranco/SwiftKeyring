import SwiftUI
import QuickLook
import UniformTypeIdentifiers
import SwiftKeyring

struct ContentView: View {
    @State private var model = DemoModel()
    @State private var isPickingFile = false
    @State private var previewURL: URL?

    var body: some View {
        NavigationStack {
            Form {
                keysSection
                shareSection
                encryptSection
                decryptSection
            }
            .navigationTitle("Secure file sharing")
            .toolbar {
                Button("Reset", role: .destructive) { model.resetAll() }
            }
            .fileImporter(isPresented: $isPickingFile, allowedContentTypes: [.item]) { result in
                if case .success(let url) = result {
                    model.aliceEncrypts(fileAt: url)
                }
            }
            .quickLookPreview($previewURL)
            .alert(
                "Something went wrong",
                isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.dismissError() } })
            ) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(model.errorMessage ?? "")
            }
        }
    }

    // MARK: 1. Keys

    private var keysSection: some View {
        Section {
            personRow(model.alice)
            personRow(model.bob)
        } header: {
            Text("1 · Create keys")
        } footer: {
            Text("Each person gets a P-256 and an ML-KEM-768 key pair, created in this device's Secure Enclave. Needs a real device: the Simulator has no Secure Enclave.")
        }
    }

    private func personRow(_ person: DemoPerson) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(person.name).font(.headline)
                Text(person.publicKeys?.fingerprint ?? "No keys yet")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if person.keyID == nil {
                Button("Create keys") { model.createKeys(for: person) }
            } else {
                Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
            }
        }
    }

    // MARK: 2. Share Bob's public key

    private var shareSection: some View {
        Section {
            if let qr = model.bobQRCode {
                Image(uiImage: qr)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 260)
                    .frame(maxWidth: .infinity)
            }
            if let contact = model.aliceContactBob {
                LabeledContent("Alice saved Bob", value: contact.publicKeys.fingerprint)
                    .font(.caption.monospaced())
            } else {
                Button("Alice scans Bob's code") { model.aliceScansBobsCode() }
                    .disabled(model.bob.keyID == nil || model.alice.keyID == nil)
            }
        } header: {
            Text("2 · Bob shares his public key")
        } footer: {
            Text("The QR code holds only Bob's two public keys. Both fingerprints should match.")
        }
    }

    // MARK: 3. Alice encrypts

    private var encryptSection: some View {
        Section {
            Button("Alice picks a file to encrypt for Bob…") { isPickingFile = true }
                .disabled(model.aliceContactBob == nil)

            if let url = model.encryptedFileURL {
                LabeledContent("Original", value: "\(model.originalFileName ?? "") · \(format(model.originalFileSize))")
                LabeledContent("Encrypted", value: "\(url.lastPathComponent) · \(format(model.encryptedFileSize))")
                ShareLink("Send encrypted file", item: url)
            }
        } header: {
            Text("3 · Alice encrypts a file for Bob")
        } footer: {
            Text("The file name and contents are encrypted together. Only Bob's Secure Enclave can open the result.")
        }
    }

    // MARK: 4. Bob decrypts

    private var decryptSection: some View {
        Section {
            Button("Bob opens the file") { model.bobDecrypts() }
                .disabled(model.encryptedFileURL == nil)

            if let url = model.decryptedFileURL {
                LabeledContent("Bob got", value: url.lastPathComponent)
                Button("Preview") { previewURL = url }
            }

            Button("Eve tries to open it") { model.eveTriesToDecrypt() }
                .disabled(model.encryptedFileURL == nil)

            if let result = model.eveResult {
                Text(result).font(.callout).foregroundStyle(.secondary)
            }
        } header: {
            Text("4 · Bob opens it")
        } footer: {
            Text("Eve has her own keys, so decryption fails for her.")
        }
    }

    private func format(_ bytes: Int?) -> String {
        guard let bytes else { return "–" }
        return ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
    }
}
