import AppKit
import CaykXPC
import SwiftUI

/// Cayk's own SSH agent. Nothing to install: this is about pointing ssh at the socket.
struct AgentView: View {
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openWindow) private var openWindow

    private static let exportLine = "export SSH_AUTH_SOCK=$(launchctl getenv \(Daemon.agentSocketVariable))"
    private static let confirmLine = "SSH_AUTH_SOCK=$(launchctl getenv \(Daemon.agentSocketVariable)) ssh-add -c -s cayk"

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Offers the keys of paired YubiKeys to ssh. Touch ID connects a YubiKey on first use.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            GroupBox("Status") {
                VStack(alignment: .leading, spacing: 8) {
                    switch model.agentSocketPath {
                    case .none:
                        Text("Asking Cayk's background service…")
                            .foregroundStyle(.secondary)
                    case .some(.none):
                        Text("No socket")
                            .foregroundStyle(.red)
                        Text("launchd gave Cayk's service no socket, so only the PKCS#11 module serves ssh. Quit and reopen Cayk.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    case .some(.some(let path)):
                        Text("On. launchd starts Cayk's service when ssh first connects.")
                        Divider()
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Socket")
                            CommandRow(command: path)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Group {
                GroupBox("In a shell") {
                    VStack(alignment: .leading, spacing: 4) {
                        CommandRow(command: Self.exportLine)
                        Text("Put it in your shell's profile. launchctl getenv also works in shells that started before Cayk was registered.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox("In ~/.ssh/config") {
                    VStack(alignment: .leading, spacing: 4) {
                        CommandRow(command: model.identityAgentLines)
                        Text("Add it yourself, with the hosts that should use Cayk's agent in place of the *. The variable, not the path: launchd puts the socket under a new directory each login. ssh-add still uses SSH_AUTH_SOCK.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox("Touch ID on every signature") {
                    VStack(alignment: .leading, spacing: 4) {
                        CommandRow(command: Self.confirmLine)
                        Text("Press Return at \"Enter passphrase for PKCS#11:\". Never type the PIV PIN there. The constraint lasts until Cayk's service restarts.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .disabled(model.agentSocketPath == .some(.none))

            HStack {
                Spacer()
                Button("Done") {
                    dismiss()
                    openWindow(id: Dialog.settings)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}

/// A command or path to copy, shown in full.
struct CommandRow: View {
    let command: String

    var body: some View {
        HStack(alignment: .top) {
            Text(command)
                .font(.callout.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            CopyButton(text: command, title: "Copy")
        }
    }
}
