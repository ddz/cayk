import AppKit
import CaykXPC
import SwiftUI

struct PairingView: View {
    let model: PairingModel
    let touch: TouchModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if model.tokens.isEmpty {
                NoTokenCard(isServiceReachable: model.service == .running)
            } else {
                TokenGroup(title: "My YubiKeys", tokens: model.tokens.filter(\.isMine), model: model, touch: touch)
                TokenGroup(title: "Other YubiKeys", tokens: model.tokens.filter { !$0.isMine }, model: model, touch: touch)
            }

            if let message = model.message {
                Text(message)
                    .foregroundStyle(.red)
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                Button("Settings…") {
                    openWindow(id: Dialog.settings)
                    NSApplication.shared.activate()
                }
                Button("Quit Cayk") {
                    NSApplication.shared.terminate(nil)
                }
            }
            .buttonStyle(.borderless)
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(14)
        .frame(width: 320)
        // While a YubiKey waits for a touch, caykd answers nothing else about YubiKeys, so a
        // refresh would wait with it and keep the panel, Details… included, disabled.
        .disabled(model.isWorking && touch.pending == nil)
        .task { await refreshUnlessWaiting() }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            Task { await refreshUnlessWaiting() }
        }
        .onChange(of: touch.pending == nil) { _, isIdle in
            // What was skipped, and the touch may have changed whether the YubiKey is connected.
            if isIdle {
                Task { await model.refresh() }
            }
        }
    }

    private func refreshUnlessWaiting() async {
        guard touch.pending == nil else { return }
        await model.refresh()
    }
}

/// The cards of the YubiKeys this Mac has a relationship with, or of the others, under a heading,
/// as Bluetooth settings lists My Devices and Nearby Devices. Nothing when there are none.
private struct TokenGroup: View {
    let title: String
    let tokens: [PairingModel.Token]
    let model: PairingModel
    let touch: TouchModel

    var body: some View {
        if !tokens.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ForEach(tokens) { token in
                    TokenCard(token: token, model: model, touch: touch)
                }
            }
        }
    }
}

/// One YubiKey, as one row: its product name over a line saying what it is to this Mac, the one
/// verb that applies now, and Manage…, which opens the Manage window with its keys and everything
/// else. Hovering the name shows the serial number. A paired or owned YubiKey's verb connects or
/// disconnects it; an unknown one's opens the Manage window on its Pair sheet, since the panel
/// holds no field. One that fails attestation, or is owned and has lost its stored PIN, has a
/// warning glyph whose help tag says why, and no verb. One that is not plugged in is dimmed.
/// While it holds a signature until it is touched, its status says so, a spinner stands in for the
/// verb, and the card names who asked, with Details… to see everything about them.
private struct TokenCard: View {
    let token: PairingModel.Token
    let model: PairingModel
    let touch: TouchModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 6) {
                    if case .unverified(let problem) = token.state {
                        Image(systemName: "exclamationmark.triangle")
                            .frame(width: 16, height: 16)
                            .foregroundStyle(.orange)
                            .help(problem)
                            .accessibilityLabel("Not verified")
                    } else if token.hasLostPIN {
                        Image(systemName: "exclamationmark.triangle")
                            .frame(width: 16, height: 16)
                            .foregroundStyle(.orange)
                            .help("This Mac's fingerprints changed, so the stored PIN was lost. Click Manage to see what can be done.")
                            .accessibilityLabel("Stored PIN lost")
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        // The name is kept short enough to fit; see YubiKeyName.
                        Text(token.name)
                            .font(.headline)
                            .foregroundStyle(token.state == .unplugged ? .secondary : .primary)
                            .lineLimit(1)
                            // Beside Disconnect, the widest verb, the longest name is a little too wide.
                            .minimumScaleFactor(0.85)
                            .help("Serial number \(String(token.serial))")
                        Text(status)
                            .font(.caption)
                            .foregroundStyle(token.hasLostPIN ? Color.orange : waiting != nil ? Color.accentColor : Color.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    // Manage, which is rare and leads to what erases, sits inside. The verb used
                    // every day sits at the edge, where it is easiest to hit.
                    Button("Manage…", action: manage)
                    if waiting != nil {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        verb
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                if let waiting {
                    Divider()
                    HStack(alignment: .top) {
                        RequesterSummary(touch: waiting, isCompact: true)
                        Spacer()
                        Button("Details…") {
                            touch.showDetailsPanel()
                            // The prompt opens where the menu is, so the menu makes way for it.
                            dismiss()
                        }
                            .buttonStyle(.borderless)
                            .controlSize(.small)
                    }
                }
                if let error = model.errors[token.serial] {
                    Text(error)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// The signature this YubiKey is holding until it is touched, if any.
    private var waiting: PendingTouch? {
        touch.pending?.serial == token.serial ? touch.pending : nil
    }

    /// What the YubiKey is to this Mac, then how it stands now.
    private var status: String {
        guard token.isMine else {
            return if case .unverified = token.state { "Can't be paired" } else { "Not paired" }
        }
        if waiting != nil {
            return "\(token.isOwned ? "Owned" : "Paired") · Touch it to sign"
        }
        switch token.relationship {
        case .needsRecovery: return "Owned · Needs recovery"
        case .ownershipLost: return "Ownership lost"
        case .unknown, .paired, .owned: break
        }
        let relationship = token.isOwned ? "Owned" : "Paired"
        return switch token.state {
        case .attested(_, isConnected: true): "\(relationship) · Connected"
        case .attested(_, isConnected: false): "\(relationship) · Not connected"
        case .unplugged: "\(relationship) · Not plugged in"
        case .unverified: "\(relationship) · Can't be verified"
        }
    }

    @ViewBuilder
    private var verb: some View {
        if case .attested(_, let isConnected) = token.state, !token.hasLostPIN {
            if token.isMine {
                Button {
                    Task {
                        if isConnected {
                            await model.disconnect(serial: token.serial)
                        } else {
                            await model.connect(serial: token.serial)
                        }
                    }
                } label: {
                    if model.activity?.serial == token.serial {
                        ProgressView()
                            .controlSize(.mini)
                    } else {
                        Text(isConnected ? "Disconnect" : "Connect")
                    }
                }
                .help(isConnected ? "Ends the session. The next use asks for Touch ID." : "Connects with Touch ID.")
            } else {
                Button("Pair…") {
                    model.pairRequest = token.serial
                    manage()
                }
            }
        }
    }

    private func manage() {
        openWindow(id: Dialog.manage, value: token.serial)
        NSApplication.shared.activate()
    }
}

/// The only card when there is no YubiKey to show. When `caykd` cannot be reached there is no status to
/// show, so the card says so and points at Settings, which explains why and has the buttons.
private struct NoTokenCard: View {
    let isServiceReachable: Bool

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 2) {
                Text("No YubiKey plugged in")
                    .font(.headline)
                Text(isServiceReachable ? "Plug in a YubiKey to pair it or take ownership of it." : "Can't reach Cayk's background service. See Settings.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
