import AppKit
import CaykXPC
import SwiftUI

/// One YubiKey's keys, and what is done to it: connecting, pairing and forgetting, which change
/// nothing on it, and taking ownership and giving it up, which erase it. Opened from the card's
/// Manage… button.
///
/// The window reads the status the panel already holds and never asks `caykd` to read the YubiKey.
/// A paired or owned YubiKey that is not plugged in can still be forgotten here.
struct ManageView: View {
    let serial: UInt
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openWindow) private var openWindow
    @State private var sheet: Sheet?

    private enum Sheet: Identifiable {
        case pair, forget, takeOwnership, forgetAndErase, forgetUnerased, recover, recoveryOff

        var id: Self { self }
    }

    private var token: PairingModel.Token? {
        model.tokens.first { $0.serial == serial }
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
                } else if let token, token.isMine, !token.hasLostPIN, case .attested(_, let isConnected) = token.state {
                    Button(isConnected ? "Disconnect" : "Connect") {
                        Task {
                            if isConnected {
                                await model.disconnect(serial: serial)
                            } else {
                                await model.connect(serial: serial)
                            }
                        }
                    }
                    .disabled(model.isWorking)
                }
            }

            if let token {
                GroupBox("Status") {
                    StatusRows(token: token)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                if case .attested(let slots, _) = token.state {
                    GroupBox("Keys") {
                        VStack(alignment: .leading, spacing: 8) {
                            if slots.isEmpty {
                                Text("None")
                                    .foregroundStyle(.secondary)
                            } else {
                                SlotList(slots: slots)
                            }
                            // The Keys window is for a YubiKey this Mac has settings to keep for.
                            if token.isMine {
                                Divider()
                                ActionRow(
                                    text: token.relationship.isUsableOwnership
                                        ? "Public keys and attestations, which keys SSH is offered, and making or deleting keys."
                                        : "Public keys and attestations, and which keys SSH is offered."
                                ) {
                                    Button("Manage Keys…") { openWindow(id: Dialog.keys, value: serial) }
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                if !token.isOwned {
                    GroupBox("Pairing") {
                        pairing(for: token)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                if token.relationship == .owned(recoverable: true) || token.relationship == .needsRecovery {
                    GroupBox("Recovery") {
                        recovery(for: token)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                if token.isOwned || token.state != .unplugged {
                    GroupBox("Ownership") {
                        ownership(for: token)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            } else {
                Text("Not plugged in. Plug the YubiKey in to manage it.")
                    .foregroundStyle(.secondary)
            }

            if let error = model.errors[serial] {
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
        .frame(width: 440)
        .onAppear(perform: showRequestedPairing)
        .onChange(of: model.pairRequest) { showRequestedPairing() }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .pair:
                PairDialog(serial: serial, model: model)
            case .forget:
                ForgetDialog(serial: serial, model: model)
            case .takeOwnership:
                TakeOwnershipDialog(serial: serial, model: model)
            case .forgetAndErase:
                ForgetAndEraseDialog(serial: serial, model: model)
            case .forgetUnerased:
                ForgetUnerasedDialog(serial: serial, model: model)
            case .recover:
                RecoverDialog(serial: serial, model: model)
            case .recoveryOff:
                RecoveryOffDialog(serial: serial, model: model)
            }
        }
    }

    /// Shows the Pair sheet when the card's Pair… button opened this window.
    private func showRequestedPairing() {
        guard model.pairRequest == serial else { return }
        model.pairRequest = nil
        sheet = .pair
    }

    /// Pair or Forget, whichever the YubiKey's state allows. A YubiKey that cannot be verified
    /// cannot be paired either, so the row says so.
    @ViewBuilder
    private func pairing(for token: PairingModel.Token) -> some View {
        if token.isMine {
            ActionRow(
                text: "Deletes the stored PIN from this Mac. Its keys stop being offered to SSH until you pair it again. Nothing on the YubiKey changes."
            ) {
                Button("Forget…", role: .destructive) { sheet = .forget }
                    .disabled(model.isWorking)
            }
        } else if case .unverified = token.state {
            Text("A YubiKey that can't be verified can't be paired. Taking ownership erases it and sets it up.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            ActionRow(
                text: "Enter its PIV PIN once. Cayk stores the PIN protected by Touch ID, and Touch ID stands in for it from then on. Nothing on the YubiKey changes."
            ) {
                Button("Pair…") { sheet = .pair }
                    .disabled(model.isWorking)
            }
        }
    }

    /// Recover for an owned YubiKey whose stored PIN was lost, which needs it plugged in, and Turn
    /// Off for one that is in order.
    @ViewBuilder
    private func recovery(for token: PairingModel.Token) -> some View {
        if token.relationship == .needsRecovery {
            if token.state == .unplugged {
                Text("Plug the YubiKey in to set a new PIN with the PUK Cayk keeps.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ActionRow(
                    text: "Sets a new random PIN with the PUK Cayk keeps, after Touch ID or this Mac's password. The YubiKey's keys are kept."
                ) {
                    Button("Recover…") { sheet = .recover }
                        .disabled(model.isWorking)
                }
            }
        } else {
            ActionRow(
                text: "If this Mac's fingerprints change, the stored PIN is lost, and Cayk sets a new one with the PUK it keeps, after Touch ID or this Mac's password."
            ) {
                Button("Turn Off…", role: .destructive) { sheet = .recoveryOff }
                    .disabled(model.isWorking)
            }
        }
    }

    /// Take Ownership for a YubiKey this Mac does not own, and the ways to give it up for one it
    /// does. An owned YubiKey that cannot be used, because its Security Domain was reset elsewhere
    /// or its stored PIN is lost with no PUK kept, is repaired by taking ownership again.
    @ViewBuilder
    private func ownership(for token: PairingModel.Token) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if token.isOwned, token.state == .unplugged {
                ActionRow(
                    text: "Deletes everything this Mac keeps for it. It can't be erased while it isn't plugged in, so it is left unusable until someone erases it."
                ) {
                    Button("Forget…", role: .destructive) { sheet = .forgetUnerased }
                        .disabled(model.isWorking)
                }
            } else if token.isOwned {
                if token.needsOwnershipAgain {
                    ActionRow(text: "Erases the YubiKey and sets it up again with a new PIN and a new SSH key.") {
                        Button("Erase and Take Ownership…", role: .destructive) { sheet = .takeOwnership }
                            .disabled(model.isWorking)
                    }
                    Divider()
                }
                ActionRow(
                    text: "Erases the YubiKey's PIV applet and Security Domain, and deletes everything this Mac keeps for it."
                ) {
                    Button("Forget and Erase…", role: .destructive) { sheet = .forgetAndErase }
                        .disabled(model.isWorking)
                }
            } else {
                ActionRow(
                    text: "Erases the YubiKey's PIV applet and Security Domain, then Cayk sets its PIN, PUK, management key and SSH key and looks after them. Its keys then work only through Cayk on this Mac."
                ) {
                    Button("Take Ownership…", role: .destructive) { sheet = .takeOwnership }
                        .disabled(model.isWorking)
                }
            }
        }
    }
}

/// The YubiKey as the panel knows it: what it is to this Mac, whether it is connected, how its
/// sessions are protected, and whether it was verified. A paired YubiKey's channel is SCP11b when
/// its Security Domain key was pinned, and none when its firmware has no such key.
private struct StatusRows: View {
    let token: PairingModel.Token

    var body: some View {
        // A value that wraps takes all the width its label leaves; otherwise the grid gives it
        // about half and breaks its lines early.
        Grid(alignment: .topLeading, horizontalSpacing: 12, verticalSpacing: 4) {
            GridRow {
                Text("Pairing").foregroundStyle(.secondary)
                if token.relationship == .ownershipLost {
                    Text("Ownership lost. This Mac's fingerprints changed, so the stored PIN was lost, and recovery is off for this YubiKey.")
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    Text(token.isOwned ? "Owned by this Mac" : token.isMine ? "Paired" : "Not paired")
                }
            }
            if token.isMine {
                GridRow {
                    Text("Connection").foregroundStyle(.secondary)
                    if token.state == .unplugged {
                        Text("Not plugged in")
                    } else if token.relationship == .needsRecovery {
                        Text("Can't connect. This Mac's fingerprints changed, so the stored PIN was lost.")
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        Text(token.isConnected ? "Connected" : "Not connected")
                    }
                }
            }
            switch token.relationship {
            case .unknown:
                EmptyView()
            case .paired:
                GridRow {
                    Text("Secure channel").foregroundStyle(.secondary)
                    switch token.channel {
                    case .scp11b(verified: true), .scp03:
                        Text("SCP11b")
                    case .scp11b(verified: false):
                        Text("SCP11b, with a key Yubico did not certify")
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    case .none:
                        Text("None. \(token.noChannelReason ?? "Its PIN crosses USB unencrypted") each time it connects.")
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            case .owned, .needsRecovery, .ownershipLost:
                GridRow {
                    Text("Secure channel").foregroundStyle(.secondary)
                    Text("SCP03")
                }
                GridRow {
                    Text("Recovery").foregroundStyle(.secondary)
                    Text(token.keepsPUK ? "This Mac's password" : "None")
                }
            }
            switch token.state {
            case .unplugged:
                EmptyView()
            case .attested:
                GridRow {
                    Text("Attestation").foregroundStyle(.secondary)
                    Text("Verified by Yubico")
                }
            case .unverified(let problem):
                GridRow {
                    Text("Attestation").foregroundStyle(.secondary)
                    Text(problem)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }
}

extension PairingModel.Token {
    /// Whether the PUK is kept for this owned YubiKey.
    fileprivate var keepsPUK: Bool {
        relationship == .owned(recoverable: true) || relationship == .needsRecovery
    }

    /// Whether this owned YubiKey can only be used again by erasing it and taking ownership anew.
    fileprivate var needsOwnershipAgain: Bool {
        if relationship == .ownershipLost { return true }
        if case .unverified = state { return true }
        return false
    }
}

/// The keys on a YubiKey: each slot and its PIV name, and a note for a key SSH is not offered.
private struct SlotList: View {
    let slots: [SlotSummary]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(slots, id: \.slot) { slot in
                HStack(alignment: .firstTextBaseline) {
                    Text(PIVSlots.number(slot.slot))
                        .monospaced()
                    Text(slot.name)
                    Spacer()
                    if !slot.isOffered {
                        Text("Not offered to SSH")
                            .foregroundStyle(.secondary)
                            .help(
                                slot.isSupported
                                    ? "Turned off in Manage Keys."
                                    : "Ed25519 and X25519 keys are not offered to SSH yet."
                            )
                    }
                }
            }
        }
    }
}

/// A sentence saying what a button does, with the button at the right.
struct ActionRow<Button: View>: View {
    let text: String
    @ViewBuilder let button: Button

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            button
        }
    }
}

extension YubiKeyStatus.Relationship {
    /// Whether this Mac owns the YubiKey and still has its PIN, which managing its keys needs.
    var isUsableOwnership: Bool {
        if case .owned = self { true } else { false }
    }
}
