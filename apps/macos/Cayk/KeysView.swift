import AppKit
import CaykXPC
import SwiftUI

/// The keys of one paired or owned YubiKey: its slots at the left, the selected slot at the right.
/// Opened from the Manage window's Keys group.
///
/// For every key it shows what kind it is, whether Yubico vouches for it and when it asks for
/// Touch ID and a touch, hands out its public key and certificate request, and keeps, on this
/// Mac, whether SSH is offered it and under what comment. On an owned YubiKey it also makes, replaces and
/// deletes keys, each after a confirmation and Touch ID. A paired YubiKey is never written to.
struct KeysView: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss
    @State private var selection: UInt8?
    @State private var sheet: Sheet?
    /// What went wrong copying or saving, which `caykd` has no part in.
    @State private var fileError: String?

    private enum Sheet: Identifiable {
        case generate(slot: UInt8?)
        case replace(SlotSummary)
        case delete(SlotSummary)

        var id: String {
            switch self {
            case .generate: "generate"
            case .replace(let slot): "replace-\(slot.slot)"
            case .delete(let slot): "delete-\(slot.slot)"
            }
        }
    }

    private var token: PairingModel.Token? {
        model.tokens.first { $0.serial == serial }
    }

    /// The keys read from the YubiKey, or nil when it is not plugged in or could not be verified.
    private var keys: [SlotSummary]? {
        guard let token, token.isMine, case .attested(let slots, _) = token.state else { return nil }
        return slots
    }

    /// Whether this Mac owns the YubiKey and can use it, which making and deleting keys needs.
    private var managesKeys: Bool {
        if case .owned = token?.relationship { true } else { false }
    }

    /// The slots listed: every key, and on an owned YubiKey the empty standard slots too, since a
    /// key can be made there.
    private func slots(_ keys: [SlotSummary]) -> [UInt8] {
        let occupied = Set(keys.map(\.slot))
        return PIVSlots.all.filter { occupied.contains($0) || (managesKeys && PIVSlots.standard.contains($0)) }
    }

    private func emptySlots(_ keys: [SlotSummary]) -> [UInt8] {
        let occupied = Set(keys.map(\.slot))
        return PIVSlots.all.filter { !occupied.contains($0) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(token?.name ?? "YubiKey")
                    .font(.headline)
                Text(String(serial))
                    .foregroundStyle(.secondary)
                Spacer()
                if let activity = model.activity, activity.serial == serial {
                    Text(activity.label)
                        .foregroundStyle(.secondary)
                    ProgressView()
                        .controlSize(.small)
                } else if let token, token.isMine {
                    Text(token.isOwned ? "Owned by this Mac" : "Paired")
                        .foregroundStyle(.secondary)
                }
            }

            if let token, let keys {
                let listed = slots(keys)
                let selected = selection.flatMap { listed.contains($0) ? $0 : nil } ?? keys.first?.slot ?? listed.first
                HStack(alignment: .top, spacing: 16) {
                    VStack(alignment: .leading, spacing: 10) {
                        GroupBox {
                            VStack(spacing: 2) {
                                ForEach(listed, id: \.self) { slot in
                                    SlotRow(
                                        slot: slot,
                                        key: keys.first { $0.slot == slot },
                                        isSelected: slot == selected
                                    ) { selection = slot }
                                }
                            }
                        }
                        if managesKeys {
                            Button("Generate Key…") { sheet = .generate(slot: nil) }
                                .disabled(model.isWorking || emptySlots(keys).isEmpty)
                        }
                    }
                    .frame(width: 190)

                    VStack(alignment: .leading, spacing: 12) {
                        if let selected {
                            if let key = keys.first(where: { $0.slot == selected }) {
                                detail(of: key, among: keys, on: token)
                                    // A key that changed under the window starts its comment afresh.
                                    .id("\(key.slot)-\(key.comment)-\(key.publicKey?.fingerprint ?? "")")
                            } else {
                                empty(selected)
                            }
                        }
                        if !managesKeys {
                            Text(
                                token.isOwned
                                    ? "This YubiKey can't be used until it is recovered, so Cayk makes and deletes no keys on it. What is set here is kept on this Mac."
                                    : "A paired YubiKey is read-only, so Cayk makes and deletes no keys on it. What is set here is kept on this Mac. Take ownership to have Cayk manage its keys."
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                Text(
                    token?.isMine == true
                        ? "Plug the YubiKey in to see its keys. If it is plugged in, it couldn't be verified; see its Manage window."
                        : "This YubiKey isn't paired with this Mac or owned by it."
                )
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            if let error = fileError ?? model.errors[serial] {
                Text(error)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 660)
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .generate(let slot):
                GenerateKeyDialog(
                    serial: serial,
                    model: model,
                    emptySlots: emptySlots(keys ?? []),
                    slot: slot,
                    hasFirmware57: token?.hasFirmware(5, 7) ?? true
                )
            case .replace(let key):
                ReplaceKeyDialog(serial: serial, model: model, key: key)
            case .delete(let key):
                DeleteKeyDialog(serial: serial, model: model, key: key)
            }
        }
    }

    // MARK: A slot that holds a key

    @ViewBuilder
    private func detail(of key: SlotSummary, among keys: [SlotSummary], on token: PairingModel.Token) -> some View {
        title(key.slot)
        GroupBox("Key") {
            Grid(alignment: .topLeading, horizontalSpacing: 12, verticalSpacing: 4) {
                if let algorithm = key.algorithm {
                    GridRow {
                        Text("Algorithm").foregroundStyle(.secondary)
                        Text(algorithm)
                    }
                }
                GridRow {
                    Text("Origin").foregroundStyle(.secondary)
                    if key.isAttested {
                        Text("Made on this YubiKey. Verified by Yubico.")
                    } else {
                        Text("Imported, so a copy may exist elsewhere. A YubiKey can't attest an imported key.")
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                GridRow {
                    Text("Touch ID").foregroundStyle(.secondary)
                    Text(key.touchIDRule + (key.isAttested ? "" : ", as the YubiKey reports"))
                }
                GridRow {
                    Text("Touch").foregroundStyle(.secondary)
                    Text(key.touchRule + (key.isAttested ? "" : ", as the YubiKey reports"))
                }
                if let fingerprint = key.publicKey?.fingerprint {
                    GridRow {
                        Text("Fingerprint").foregroundStyle(.secondary)
                        Text(fingerprint)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        GroupBox("SSH") {
            SSHSettings(serial: serial, model: model, key: key, fileError: $fileError)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        // A request holds the key's SSH public key, so a key SSH has no encoding for has none.
        if key.isAttested, key.publicKey != nil {
            GroupBox("Certificate request") {
                ActionRow(
                    text: "For an SSH certificate authority: the public key, Yubico's certificate that it was made on YubiKey \(String(serial)) and can't leave it, and Apple's proof that Cayk made the request. Each request can be used once."
                ) {
                    Button("Save Request…") { saveRequest(for: key) }
                        .disabled(model.isWorking)
                }
            }
        }
        if managesKeys {
            GroupBox("Replace or delete") {
                VStack(alignment: .leading, spacing: 8) {
                    ActionRow(
                        text: "Makes a new key in this slot and destroys this one. Every server that trusts this key needs the new public key."
                    ) {
                        Button("Replace…", role: .destructive) { sheet = .replace(key) }
                            .disabled(model.isWorking)
                    }
                    Divider()
                    let isOnlyKey = key.isAttested && keys.filter(\.isAttested).count == 1
                    let canDelete = token.hasFirmware(5, 7)
                    ActionRow(
                        text: isOnlyKey
                            ? "Destroys this key. It is this YubiKey's only key, and a YubiKey needs one to be verified, so it can be replaced but not deleted."
                            : canDelete
                                ? "Destroys this key and any certificate stored with it. The YubiKey's other keys are kept."
                                : "Destroys this key. Deleting a key needs firmware 5.7, so on this YubiKey it can be replaced but not deleted."
                    ) {
                        Button("Delete…", role: .destructive) { sheet = .delete(key) }
                            .disabled(model.isWorking || isOnlyKey || !canDelete)
                    }
                }
            }
        }
    }

    // MARK: An empty slot

    @ViewBuilder
    private func empty(_ slot: UInt8) -> some View {
        title(slot)
        GroupBox("Key") {
            VStack(alignment: .leading, spacing: 8) {
                Text("Empty")
                    .foregroundStyle(.secondary)
                ActionRow(text: Self.purpose(of: slot)) {
                    Button("Generate Key…") { sheet = .generate(slot: slot) }
                        .disabled(model.isWorking)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func title(_ slot: UInt8) -> some View {
        HStack {
            Text(PIVSlots.name(slot))
                .font(.headline)
            // A retired slot's name is its number already.
            if PIVSlots.standard.contains(slot) {
                Text("Slot \(PIVSlots.number(slot))")
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    /// What a key made in `slot` would ask for, which is how the slots differ.
    private static func purpose(of slot: UInt8) -> String {
        switch slot {
        case PIVSlots.signature:
            "A key made here asks for Touch ID and a touch for every signature, which suits signing commits or a key you rarely use."
        case PIVSlots.cardAuthentication:
            "A key made here asks for neither Touch ID nor a touch, so any program on this Mac can use it while the YubiKey is plugged in."
        case PIVSlots.keyManagement:
            "A key made here asks for Touch ID once, when the YubiKey connects, and a touch that then stands for 15 seconds. The PIV standard keeps this slot for decryption keys."
        default:
            "A key made here asks for Touch ID once, when the YubiKey connects, and a touch that then stands for 15 seconds, which suits everyday sign-ins."
        }
    }

    private func saveRequest(for key: SlotSummary) {
        fileError = nil
        Task {
            guard let request = await model.certificateRequest(serial: serial, slot: key.slot) else { return }
            fileError = KeyFiles.save(
                request.archive(serial: serial, slot: key.slot),
                named: "\(CertificateRequest.name(serial: serial, slot: key.slot))-request.zip",
                in: nil,
                message: "Save a request to certify the key in slot \(PIVSlots.number(key.slot)): its public key, its attestation and Cayk's App Attest assertion."
            )
        }
    }
}

/// A row of the slot list: the slot's name over its number and what it holds.
private struct SlotRow: View {
    let slot: UInt8
    let key: SlotSummary?
    let isSelected: Bool
    let select: () -> Void

    private var detail: String {
        guard let key else { return "Empty" }
        return [key.algorithm ?? "Key", key.isAttested ? nil : "Imported"].compactMap { $0 }.joined(separator: " · ")
    }

    var body: some View {
        Button(action: select) {
            VStack(alignment: .leading, spacing: 1) {
                Text(PIVSlots.name(slot))
                    .foregroundStyle(isSelected ? AnyShapeStyle(.white) : key == nil ? AnyShapeStyle(.secondary) : AnyShapeStyle(.primary))
                Text("\(PIVSlots.number(slot)) · \(detail)")
                    .font(.caption)
                    .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(.secondary))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(isSelected ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.clear), in: RoundedRectangle(cornerRadius: 5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

/// Whether SSH is offered a key, its comment, and its public key to copy or save. The first two
/// are kept on this Mac; nothing here reaches the YubiKey.
private struct SSHSettings: View {
    let serial: UInt
    let model: PairingModel
    let key: SlotSummary
    @Binding var fileError: String?
    @State private var comment: String
    @FocusState private var isEditingComment: Bool

    init(serial: UInt, model: PairingModel, key: SlotSummary, fileError: Binding<String?>) {
        self.serial = serial
        self.model = model
        self.key = key
        _fileError = fileError
        _comment = State(initialValue: key.comment)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle(
                "Offer this key to SSH",
                isOn: Binding(
                    get: { key.isOffered },
                    set: { save(KeySettings(offersToSSH: $0, comment: key.comment)) }
                )
            )
            .disabled(!key.isSupported || model.isWorking)
            if !key.isSupported {
                Text("Ed25519 and X25519 keys are not offered to SSH yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                HStack {
                    Text("Comment").foregroundStyle(.secondary)
                    TextField(PIVSlots.defaultComment(slot: key.slot, serial: serial), text: $comment)
                        .textFieldStyle(.roundedBorder)
                        .focused($isEditingComment)
                        .onSubmit(saveComment)
                        .onChange(of: isEditingComment) { _, isEditing in
                            if !isEditing { saveComment() }
                        }
                }
                if let line = key.publicKey?.authorizedKey(comment: key.comment) {
                    // Shown in full when it is short, as an EC key's is. A long one is shortened
                    // here by hand, since a `Text` only truncates in the middle on a single line.
                    // It is not selectable, so that what is copied is always the whole line, from
                    // Copy or Save.
                    Text(Self.shortened(line))
                        .font(.callout.monospaced())
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
                    HStack {
                        Spacer()
                        Button("Copy Public Key") {
                            fileError = nil
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(line, forType: .string)
                        }
                        Button("Save Public Key…") {
                            fileError = KeyFiles.save(
                                line + "\n",
                                named: "yubikey-\(serial)-\(PIVSlots.number(key.slot)).pub",
                                in: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh"),
                                message: "Save the public key of the key in slot \(PIVSlots.number(key.slot)). ssh -i and IdentityFile take this file."
                            )
                        }
                    }
                }
            }
        }
    }

    /// `line` with the middle of its base64 left out when that is longer than an EC key's, so an
    /// RSA key takes a few lines and not a dozen.
    static func shortened(_ line: String) -> String {
        let parts = line.split(separator: " ", maxSplits: 2).map(String.init)
        guard parts.count >= 2, parts[1].count > 200 else { return line }
        let key = "\(parts[1].prefix(96))…\(parts[1].suffix(24))"
        return ([parts[0], key] + parts.dropFirst(2)).joined(separator: " ")
    }

    private func saveComment() {
        guard comment != key.comment else { return }
        save(KeySettings(offersToSSH: key.isOffered, comment: comment))
    }

    private func save(_ settings: KeySettings) {
        fileError = nil
        Task { await model.setKeySettings(serial: serial, slot: key.slot, settings: settings) }
    }
}

/// Saves a file where the user says.
@MainActor
enum KeyFiles {
    /// Shows a save panel and writes the file. Returns what went wrong, or nil when the file was
    /// written or the panel was canceled.
    static func save(_ text: String, named name: String, in directory: URL?, message: String) -> String? {
        save(Data(text.utf8), named: name, in: directory, message: message)
    }

    static func save(_ contents: Data, named name: String, in directory: URL?, message: String) -> String? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.message = message
        panel.canCreateDirectories = true
        if let directory, FileManager.default.fileExists(atPath: directory.path) {
            panel.directoryURL = directory
        }
        NSApp.activate()
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        do {
            try contents.write(to: url, options: .atomic)
            return nil
        } catch {
            return "Couldn't save \(url.lastPathComponent): \(error.localizedDescription)"
        }
    }
}

extension SlotSummary {
    /// When the key asks for Touch ID, which stands in for the PIN its PIV policy speaks of.
    var touchIDRule: String {
        Self.touchIDRule(effectivePINPolicy)
    }

    /// When the key waits for a touch.
    var touchRule: String {
        Self.touchRule(effectiveTouchPolicy)
    }

    static func touchIDRule(_ policy: PINPolicy) -> String {
        switch policy {
        case .never: "Never"
        case .always, .matchAlways: "For every signature"
        case .once, .matchOnce, .defaultPolicy: "Once, when the YubiKey connects"
        }
    }

    static func touchRule(_ policy: TouchPolicy) -> String {
        switch policy {
        case .always: "For every signature"
        case .cached: "For a signature, then not again for 15 seconds"
        case .never, .defaultPolicy: "Never"
        }
    }
}

extension PairingModel.Token {
    /// Whether the YubiKey's firmware is at least `major.minor`. One whose firmware was not read
    /// is taken to be, and the YubiKey refuses what it cannot do.
    func hasFirmware(_ major: Int, _ minor: Int) -> Bool {
        guard let firmware else { return true }
        let version = firmware.split(separator: ".").compactMap { Int($0) }
        guard version.count >= 2 else { return true }
        return !version.lexicographicallyPrecedes([major, minor])
    }
}
