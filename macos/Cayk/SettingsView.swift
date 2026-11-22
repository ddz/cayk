import CaykXPC
import SwiftUI

/// Everything that is not about one YubiKey: when they disconnect, how the app says one needs a
/// touch, and the background service.
struct SettingsView: View {
    let model: PairingModel
    let touch: TouchModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("Use keys with") {
                VStack(alignment: .leading, spacing: 6) {
                    // Each method's window takes the place of this one; its Done comes back here.
                    MethodRow(title: "SSH agent", status: agentStatus) {
                        openWindow(id: Dialog.agent)
                        dismiss()
                    }
                    Divider()
                    MethodRow(title: "PKCS#11 module", status: moduleStatus) {
                        openWindow(id: Dialog.module)
                        dismiss()
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            GroupBox("Disconnecting") {
                DisconnectSettingsView(settings: model.disconnectSettings) { changed in
                    Task { await model.setDisconnectSettings(changed) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            GroupBox("Touching") {
                TouchSettingsView(touch: touch)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            GroupBox("Background service") {
                ServiceRow(model: model)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            Task { await model.refresh() }
        }
    }

    private var agentStatus: String {
        switch model.agentSocketPath {
        case .none: ""
        case .some(.none): "No socket"
        case .some(.some): "On"
        }
    }

    /// About the copy in `/usr/local/lib`, since the copy in the bundle always works.
    private var moduleStatus: String {
        switch model.agentDylib {
        case .notInstalled: "Not installed"
        case .current: "Installed"
        case .outdated: "Update available"
        }
    }
}

/// One way keys are used, with a short status. The whole row opens the method's window.
struct MethodRow: View {
    let title: String
    let status: String
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            HStack {
                Text(title)
                Spacer()
                Text(status)
                    .foregroundStyle(.secondary)
                Image(systemName: "chevron.right")
                    .foregroundStyle(.tertiary)
                    .font(.caption)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// Mirrors the keychain's lock settings. Disabled until `caykd` has reported them.
private struct DisconnectSettingsView: View {
    private static let minutes = [1, 5, 15, 30, 60]

    let settings: DisconnectSettings?
    let change: (DisconnectSettings) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Touch ID connects a YubiKey, and ssh can then use it without asking again. Once it disconnects, the next use asks for Touch ID.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 2) {
                Picker("Disconnect after", selection: binding(\.disconnectAfterMinutes, default: 15)) {
                    ForEach(Self.minutes, id: \.self) { minutes in
                        Text(minutes == 1 ? "1 minute" : "\(minutes) minutes").tag(Int?.some(minutes))
                    }
                    Text("Never").tag(Int?.none)
                }
                Text(
                    settings?.disconnectAfterMinutes == nil
                        ? "A connected YubiKey stays connected until you disconnect it or the Mac sleeps."
                        : "This long without ssh using it. Applies to every YubiKey."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            Toggle("Disconnect when sleeping", isOn: binding(\.disconnectOnSleep, default: true))
        }
        .disabled(settings == nil)
    }

    private func binding<Value>(_ keyPath: WritableKeyPath<DisconnectSettings, Value>, default fallback: Value) -> Binding<Value> {
        Binding(
            get: { settings?[keyPath: keyPath] ?? fallback },
            set: { value in
                guard var changed = settings else { return }
                changed[keyPath: keyPath] = value
                change(changed)
            }
        )
    }
}

/// How the app says a YubiKey is holding a signature until it is touched. The card in the menu
/// always does; the panel and the notification are each a choice.
private struct TouchSettingsView: View {
    let touch: TouchModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("A key that needs a touch signs once you touch its YubiKey. Its card in the menu says which program is asking. Cayk can also say so where you'll see it.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Toggle("Show a panel on screen", isOn: Binding(get: { touch.showsPanel }, set: touch.setShowsPanel))
            VStack(alignment: .leading, spacing: 2) {
                Toggle("Send a notification", isOn: Binding(get: { touch.sendsNotification }, set: touch.setSendsNotification))
                if let problem = touch.notificationProblem {
                    Text(problem)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

/// The three states of `caykd`, each with the button that helps.
private struct ServiceRow: View {
    let model: PairingModel

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                switch model.service {
                case .running:
                    Text("Running")
                    Text("Starts at login and when ssh connects.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                case .needsApproval:
                    Label("Needs approval", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                    Text("Allow Cayk in Login Items to use your YubiKey.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                case .unavailable(let detail):
                    Text("Not responding")
                        .foregroundStyle(.red)
                    Text("\(detail) Quit and reopen Cayk if this keeps happening.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer()
            switch model.service {
            case .running, .needsApproval:
                Button("Open Login Items…") { model.openLoginItems() }
            case .unavailable:
                Button("Try again") {
                    Task { await model.refresh(clearingMessage: true) }
                }
            }
        }
    }
}
