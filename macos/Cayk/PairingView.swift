import AppKit
import CaykXPC
import SwiftUI

struct PairingView: View {
    let model: PairingModel
    let touch: TouchModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if model.tokens.isEmpty {
                NoTokenCard(isServiceReachable: model.service == .running)
                    .padding(.horizontal, Panel.inset)
                    .padding(.top, Panel.inset)
            } else {
                TokenGroup(title: "My YubiKeys", tokens: model.tokens.filter(\.isMine), model: model, touch: touch)
                TokenGroup(title: "Other YubiKeys", tokens: model.tokens.filter { !$0.isMine }, model: model, touch: touch)
            }

            if let message = model.message {
                Text(message)
                    .foregroundStyle(.red)
                    .padding(.horizontal, Panel.inset)
            }

            Divider()
                .padding(.horizontal, Panel.inset)

            // Menu rows, as the commands under a system panel are: the text colour, a highlight
            // under the pointer, and the shortcut at the edge.
            VStack(spacing: 0) {
                Button {
                    openWindow(id: Dialog.settings)
                    NSApplication.shared.activate()
                    // As a menu closes when an item is chosen.
                    dismiss()
                } label: {
                    MenuRowLabel(title: "Settings…", shortcut: "⌘,")
                }
                .keyboardShortcut(",")
                Button {
                    NSApplication.shared.terminate(nil)
                } label: {
                    MenuRowLabel(title: "Quit Cayk", shortcut: "⌘Q")
                }
                .keyboardShortcut("q")
            }
            .buttonStyle(RowButtonStyle(verticalPadding: 4))
        }
        .fixedSize(horizontal: false, vertical: true)
        // A row pads itself by `Panel.inset`, so its highlight stops short of the panel's edge and
        // its text sits 14 points in.
        .padding(Panel.edge)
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

/// The panel's measures. Everything that can be clicked highlights under the pointer, and a
/// highlight runs to `edge` from the panel's side, with its content `inset` further in.
private enum Panel {
    static let edge: CGFloat = 6
    static let inset: CGFloat = 8
    static let glyph: CGFloat = 26
    /// Where a row's text starts, for what sits under it.
    static let textInset = inset + glyph + 8
}

/// The rows of the YubiKeys this Mac has a relationship with, or of the others, under a heading,
/// as Bluetooth settings lists My Devices and Nearby Devices. Nothing when there are none.
private struct TokenGroup: View {
    let title: String
    let tokens: [PairingModel.Token]
    let model: PairingModel
    let touch: TouchModel

    var body: some View {
        if !tokens.isEmpty {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, Panel.inset)
                ForEach(tokens) { token in
                    TokenRow(token: token, model: model, touch: touch)
                }
            }
        }
    }
}

/// One YubiKey, as one row, as a device is in the Bluetooth menu: a round glyph, filled with the
/// accent colour while it is connected, and its product name over a line saying what it is to this
/// Mac. The row highlights under the pointer, and a click does the one verb that applies now: it
/// connects or disconnects a paired or owned YubiKey, and opens the Manage window on its Pair
/// sheet for an unknown one, since the panel holds no field. Its help tag says which, with the
/// serial number. Manage…, at the end of the row, opens the Manage window with its keys and
/// everything else, and has a highlight of its own, for which the row's makes way. A YubiKey with
/// no verb does not highlight: one that fails attestation, or is owned and has lost its stored
/// PIN, has a warning for a glyph whose help tag says why, and one that is not plugged in is
/// dimmed. While a request is out a spinner is the glyph. While it holds a signature until it is
/// touched, its status says so, and the requester sits under the row, with Details… to see
/// everything about them.
private struct TokenRow: View {
    let token: PairingModel.Token
    let model: PairingModel
    let touch: TouchModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss
    @State private var isOverManage = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            // Manage… lies over the row rather than in it: a button inside a button's label gets
            // no clicks of its own.
            ZStack(alignment: .trailing) {
                if let verb {
                    Button(action: verb.action) { summary }
                        .buttonStyle(RowButtonStyle(isYielding: isOverManage))
                        .help("\(verb.help) Serial number \(String(token.serial)).")
                        .accessibilityHint(verb.title)
                } else {
                    summary
                        .padding(.horizontal, Panel.inset)
                        .padding(.vertical, 6)
                }
                Button("Manage…", action: manage)
                    .buttonStyle(QuietButtonStyle())
                    .onHover { isOverManage = $0 }
                    .padding(.trailing, Panel.inset)
            }
            if let waiting {
                HStack(alignment: .center) {
                    RequesterSummary(touch: waiting, isCompact: true)
                    Spacer()
                    Button("Details…") {
                        touch.showDetailsPanel()
                        // The prompt opens where the menu is, so the menu makes way for it.
                        dismiss()
                    }
                    .buttonStyle(QuietButtonStyle())
                }
                .padding(.leading, Panel.textInset)
                .padding(.trailing, Panel.inset)
                .padding(.bottom, 4)
            }
            if let error = model.errors[token.serial] {
                Text(error)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, Panel.textInset)
                    .padding(.trailing, Panel.inset)
                    .padding(.bottom, 4)
            }
        }
    }

    /// The glyph and the two lines, with room kept at the end for Manage….
    private var summary: some View {
        HStack(alignment: .center, spacing: 8) {
            Group {
                glyph
                VStack(alignment: .leading, spacing: 1) {
                    // The name is kept short enough to fit; see YubiKeyName.
                    Text(token.name)
                        .font(.headline)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                    Text(status)
                        .font(.caption)
                        .foregroundStyle(token.hasLostPIN ? Color.orange : waiting != nil ? Color.accentColor : Color.secondary)
                        .lineLimit(1)
                }
                // A row with a verb says the serial number in its own help tag.
                .help("Serial number \(String(token.serial))")
            }
            // Dimmed as a disabled menu item is. Manage… is not: it still works.
            .opacity(token.state == .unplugged ? 0.45 : 1)
            Spacer(minLength: 0)
            Text("Manage…")
                .font(.caption)
                .padding(.horizontal, 8)
                .hidden()
        }
    }

    @ViewBuilder
    private var glyph: some View {
        ZStack {
            Circle()
                .fill(isConnected ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.primary.opacity(0.12)))
            if waiting != nil || model.activity?.serial == token.serial {
                ProgressView()
                    .controlSize(.small)
            } else if case .unverified(let problem) = token.state {
                Image(systemName: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                    .help(problem)
                    .accessibilityLabel("Not verified")
            } else if token.hasLostPIN {
                Image(systemName: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                    .help("This Mac's fingerprints changed, so the stored PIN was lost. Click Manage to see what can be done.")
                    .accessibilityLabel("Stored PIN lost")
            } else {
                Image(systemName: "mediastick")
                    .foregroundStyle(isConnected ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
                    .accessibilityHidden(true)
            }
        }
        .font(.system(size: 13))
        .frame(width: Panel.glyph, height: Panel.glyph)
    }

    /// Whether the glyph is filled: connected, and not busy with something that hides it.
    private var isConnected: Bool {
        guard waiting == nil, model.activity?.serial != token.serial, !token.hasLostPIN,
              case .attested(_, isConnected: true) = token.state else { return false }
        return true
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

    /// What a click on the row does.
    private struct Verb {
        let title: String
        let help: String
        let action: () -> Void
    }

    /// The one verb that applies now, or none: while the YubiKey waits for a touch, is not plugged
    /// in, fails attestation, or has lost its stored PIN.
    private var verb: Verb? {
        guard waiting == nil, case .attested(_, let isConnected) = token.state, !token.hasLostPIN else {
            return nil
        }
        guard token.isMine else {
            return Verb(title: "Pair", help: "Opens the Manage window to pair it.") {
                model.pairRequest = token.serial
                manage()
            }
        }
        if isConnected {
            return Verb(title: "Disconnect", help: "Ends the session. The next use asks for Touch ID.") {
                Task { await model.disconnect(serial: token.serial) }
            }
        }
        return Verb(title: "Connect", help: "Connects with Touch ID.") {
            Task { await model.connect(serial: token.serial) }
        }
    }

    private func manage() {
        openWindow(id: Dialog.manage, value: token.serial)
        NSApplication.shared.activate()
        // As a menu closes when an item is chosen.
        dismiss()
    }
}

/// A command under the panel's rows: its title, and its shortcut at the edge.
private struct MenuRowLabel: View {
    let title: String
    let shortcut: String

    var body: some View {
        HStack {
            Text(title)
            Spacer()
            Text(shortcut)
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
        }
    }
}

/// A full-width row that highlights under the pointer, as a row of a system panel does: a rounded
/// fill of the text colour, a little darker while pressed. `isYielding` drops it while the pointer
/// is over a button that lies on the row, so it is plain which of the two a click reaches.
private struct RowButtonStyle: ButtonStyle {
    var verticalPadding: CGFloat = 6
    var isYielding = false

    func makeBody(configuration: Configuration) -> some View {
        HoverHighlight(shape: RoundedRectangle(cornerRadius: 7, style: .continuous), isPressed: configuration.isPressed,
                       isYielding: isYielding) { _ in
            configuration.label
                .padding(.horizontal, Panel.inset)
                .padding(.vertical, verticalPadding)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// A small text button on or under a row, such as Manage…: secondary text, and under the pointer
/// the text colour on a capsule.
private struct QuietButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        HoverHighlight(shape: Capsule(), isPressed: configuration.isPressed, isYielding: false) { isHovered in
            configuration.label
                .font(.caption)
                .foregroundStyle(isHovered ? .primary : .secondary)
                .padding(.horizontal, 8)
                .frame(height: 20)
        }
    }
}

/// The highlight both styles share. A style cannot hold state, so this view does.
private struct HoverHighlight<Outline: Shape, Content: View>: View {
    let shape: Outline
    let isPressed: Bool
    let isYielding: Bool
    @ViewBuilder let content: (_ isHovered: Bool) -> Content
    @State private var isHovered = false
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        content(isHovered && isEnabled)
            .background(shape.fill(.primary.opacity(opacity)))
            .contentShape(shape)
            .onHover { isHovered = $0 }
    }

    private var opacity: Double {
        guard isEnabled, !isYielding else { return 0 }
        return isPressed ? 0.16 : isHovered ? 0.1 : 0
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
