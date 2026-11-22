import SwiftUI

/// Asks for a YubiKey's PIN and pairs it. Stays open on an error so the PIN is corrected in place.
/// Says so beforehand when the YubiKey's firmware is too old for a secure channel.
struct PairDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var error: String?
    @State private var isPairing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Pair YubiKey \(String(serial))")
                .font(.headline)
            Text("Enter its PIV PIN once. Cayk stores the PIN protected by Touch ID, and Touch ID stands in for it from then on. Nothing on the YubiKey changes.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let reason = model.tokens.first(where: { $0.serial == serial })?.noChannelReason {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                    Text("\(reason) now and each time it connects. Taking ownership encrypts it.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            SecureField("PIV PIN", text: $pin)
                .textFieldStyle(.roundedBorder)
                .onSubmit(pair)
                .disabled(isPairing)
            if let error {
                Text(error)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(action: pair) {
                    if isPairing {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("Pair")
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(pin.isEmpty || isPairing)
            }
        }
        .padding(20)
        .frame(width: 380)
    }

    private func pair() {
        guard !pin.isEmpty, !isPairing else { return }
        let entered = pin
        pin = ""
        isPairing = true
        Task {
            error = await model.pair(serial: serial, pin: entered)
            isPairing = false
            if error == nil {
                dismiss()
            }
        }
    }
}

/// Confirms forgetting a YubiKey, which deletes its stored PIN and leaves the YubiKey as it is.
/// Cancel is the default button.
struct ForgetDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Forget YubiKey \(String(serial))?")
                .font(.headline)
            Text("Its stored PIN is deleted from this Mac and its keys stop being offered to SSH until you pair it again. Nothing on the YubiKey changes.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Forget", role: .destructive) {
                    // The card shows the result; the dialog has nothing more to say.
                    Task { await model.forget(serial: serial) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 380)
    }
}


/// Confirms erasing a YubiKey and taking ownership of it, and asks whether to keep recovery.
/// Cancel is the default button. The Manage window shows the progress and the result.
struct TakeOwnershipDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss
    @State private var recoverable = true

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Erase YubiKey \(String(serial)) and take ownership?")
                .font(.headline)
            Text("Every key and certificate in its PIV applet is deleted, and its Security Domain is reset, which ends its pairing with other computers. Cayk then sets a random PIN, PUK and management key, which it keeps on this Mac and never shows, and creates an SSH key in slot 9A. From then on its PIV keys work only through Cayk on this Mac. Other applets, such as FIDO and OATH, are untouched. This cannot be undone.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 3) {
                Toggle("Allow recovery with this Mac's password", isOn: $recoverable)
                Text(
                    recoverable
                        ? "If this Mac's fingerprints change, the stored PIN is lost, and the PUK Cayk keeps can set a new one."
                        : "Cayk discards the PUK. If this Mac's fingerprints change, the YubiKey must be erased, and its SSH key with it. Recovery can't be turned on later without erasing the YubiKey."
                )
                .font(.caption)
                .foregroundStyle(recoverable ? Color.secondary : Color.orange)
                .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Erase and Take Ownership", role: .destructive) {
                    let recoverable = recoverable
                    Task { await model.takeOwnership(serial: serial, recoverable: recoverable) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 440)
    }
}

/// Confirms forgetting an owned YubiKey, which erases it. Cancel is the default button.
struct ForgetAndEraseDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Forget and erase YubiKey \(String(serial))?")
                .font(.headline)
            Text("Every key and certificate in its PIV applet is deleted, including the SSH key in slot 9A, and its Security Domain is reset. The PIN, PUK and management key return to their factory values, and Cayk deletes everything it keeps for the YubiKey. This cannot be undone.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Forget and Erase", role: .destructive) {
                    Task { await model.forget(serial: serial, erase: true) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 400)
    }
}

/// Confirms forgetting an owned YubiKey that is not plugged in, which cannot erase it and so
/// leaves it unusable. Cancel is the default button.
struct ForgetUnerasedDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Forget YubiKey \(String(serial)) without erasing it?")
                .font(.headline)
            Text("It isn't plugged in, so it can't be erased. Cayk deletes the PIN, PUK and keys it keeps for it, and nothing will be able to use or manage its PIV applet until someone erases it, by taking ownership of it again or with ykman. This cannot be undone.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Forget", role: .destructive) {
                    Task { await model.forget(serial: serial, erase: false) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 400)
    }
}

/// Confirms setting a new PIN on an owned YubiKey whose stored PIN was lost. Recover is the
/// default button, since nothing is destroyed. Touch ID or the Mac's password follows.
struct RecoverDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Set a new PIN for YubiKey \(String(serial))?")
                .font(.headline)
            Text("This Mac's fingerprints changed, so the stored PIN was lost. Cayk uses the PUK it keeps to set a new random PIN and stores it under the current fingerprints. The YubiKey's keys are kept. Confirm with Touch ID or this Mac's password.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Recover") {
                    Task { await model.recover(serial: serial) }
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 400)
    }
}

/// Confirms deleting the PUK kept for an owned YubiKey, which cannot be undone. Cancel is the
/// default button.
struct RecoveryOffDialog: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Turn off recovery for YubiKey \(String(serial))?")
                .font(.headline)
            Text("Cayk deletes the PUK it keeps. If this Mac's fingerprints change afterwards, the YubiKey must be erased, and its SSH key with it. Recovery can't be turned back on without erasing the YubiKey.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Turn Off Recovery", role: .destructive) {
                    Task { await model.turnOffRecovery(serial: serial) }
                    dismiss()
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 400)
    }
}
