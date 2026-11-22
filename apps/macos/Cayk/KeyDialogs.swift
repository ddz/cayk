import CaykXPC
import SwiftUI

/// Asks what key to make on an owned YubiKey, and where. It opens on the slot it was asked for, or
/// the first empty one, with that slot's Touch ID and touch rules, which can be changed before the
/// YubiKey fixes them. The Keys window shows the progress and the result.
struct GenerateKeyDialog: View {
    let serial: UInt
    let model: PairingModel
    let emptySlots: [UInt8]
    let hasFirmware57: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var slot: UInt8
    @State private var algorithm = KeyAlgorithm.ecP256
    @State private var pinPolicy: SlotSummary.PINPolicy
    @State private var touchPolicy: SlotSummary.TouchPolicy
    @State private var comment = ""
    @State private var offersToSSH = true

    init(serial: UInt, model: PairingModel, emptySlots: [UInt8], slot: UInt8?, hasFirmware57: Bool) {
        self.serial = serial
        self.model = model
        self.emptySlots = emptySlots
        self.hasFirmware57 = hasFirmware57
        let slot = slot ?? emptySlots.first ?? PIVSlots.signature
        let defaults = PIVSlots.defaultPolicies(slot)
        _slot = State(initialValue: slot)
        _pinPolicy = State(initialValue: defaults.pin)
        _touchPolicy = State(initialValue: defaults.touch)
    }

    private var usesDefaults: Bool {
        let defaults = PIVSlots.defaultPolicies(slot)
        return pinPolicy == defaults.pin && touchPolicy == defaults.touch
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Generate a key on YubiKey \(String(serial))")
                .font(.headline)
            Text("The key is made on the YubiKey and can't be copied off it.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Picker("Slot", selection: $slot) {
                ForEach(emptySlots, id: \.self) { slot in
                    Text(
                        PIVSlots.standard.contains(slot)
                            ? "\(PIVSlots.number(slot)) · \(PIVSlots.name(slot))" : PIVSlots.name(slot)
                    )
                    .tag(slot)
                }
            }
            .fixedSize()
            Picker("Algorithm", selection: $algorithm) {
                ForEach(KeyAlgorithm.allCases.filter { hasFirmware57 || !$0.needsFirmware57 }, id: \.self) {
                    Text($0.name).tag($0)
                }
            }
            .fixedSize()
            Picker("Touch ID", selection: $pinPolicy) {
                ForEach([SlotSummary.PINPolicy.once, .always, .never], id: \.self) {
                    Text(SlotSummary.touchIDRule($0)).tag($0)
                }
            }
            .fixedSize()
            Picker("Touch", selection: $touchPolicy) {
                ForEach([SlotSummary.TouchPolicy.cached, .always, .never], id: \.self) {
                    Text(SlotSummary.touchRule($0)).tag($0)
                }
            }
            .fixedSize()
            Text(
                (usesDefaults ? "These are slot \(PIVSlots.number(slot))'s defaults. A YubiKey fixes them" : "A YubiKey fixes these")
                    + " when the key is made, so changing them later means replacing the key."
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            HStack {
                Text("Comment").foregroundStyle(.secondary)
                TextField(PIVSlots.defaultComment(slot: slot, serial: serial), text: $comment)
                    .textFieldStyle(.roundedBorder)
            }
            Toggle("Offer this key to SSH", isOn: $offersToSSH)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Generate") {
                    let request = KeyRequest(
                        slot: slot,
                        algorithm: algorithm,
                        pinPolicy: pinPolicy,
                        touchPolicy: touchPolicy,
                        settings: KeySettings(offersToSSH: offersToSSH, comment: comment)
                    )
                    Task { await model.generateKey(serial: serial, request: request) }
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(!emptySlots.contains(slot))
            }
        }
        .padding(20)
        .frame(width: 420)
        .onChange(of: slot) { _, slot in
            // Another slot brings its own rules, as the first did.
            let defaults = PIVSlots.defaultPolicies(slot)
            pinPolicy = defaults.pin
            touchPolicy = defaults.touch
        }
    }
}

/// Confirms replacing a key with a new one that has the same rules. Cancel is the default button.
struct ReplaceKeyDialog: View {
    let serial: UInt
    let model: PairingModel
    let key: SlotSummary
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let number = PIVSlots.number(key.slot)
        VStack(alignment: .leading, spacing: 10) {
            Text("Replace the key in slot \(number)?")
                .font(.headline)
            Text("The YubiKey makes a new \(KeyAlgorithm(named: key.algorithm).name) key in slot \(number) with the same Touch ID and touch rules, and the current key is destroyed. Every server and service that trusts it must be given the new public key before you can sign in to it again. Confirm with Touch ID. This cannot be undone.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Replace", role: .destructive) {
                    let request = KeyRequest(
                        slot: key.slot,
                        algorithm: KeyAlgorithm(named: key.algorithm),
                        pinPolicy: key.effectivePINPolicy,
                        touchPolicy: key.effectiveTouchPolicy,
                        replaces: true
                    )
                    Task { await model.generateKey(serial: serial, request: request) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

/// Confirms destroying a key. Cancel is the default button.
struct DeleteKeyDialog: View {
    let serial: UInt
    let model: PairingModel
    let key: SlotSummary
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Delete the key in slot \(PIVSlots.number(key.slot))?")
                .font(.headline)
            Text("The key and any certificate stored with it are destroyed, and nothing can sign as \(key.comment) again. The YubiKey's other keys are kept. Confirm with Touch ID. This cannot be undone.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Delete", role: .destructive) {
                    Task { await model.deleteKey(serial: serial, slot: key.slot) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

extension KeyAlgorithm {
    /// The algorithm a key of the type named `name` is replaced with: its own when Cayk generates
    /// that type, and P-256 for any other, such as Ed25519.
    init(named name: String?) {
        self = Self.allCases.first { $0.name == name } ?? .ecP256
    }
}
