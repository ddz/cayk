import AppKit
import CaykInstall
import SwiftUI

/// The PKCS#11 module: where it is, and the copy the macOS `ssh-agent` needs.
struct ModuleView: View {
    let model: PairingModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("For ssh -I, ssh-keygen -D and the macOS ssh-agent. Each loads the module itself.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            GroupBox("Module") {
                VStack(alignment: .leading, spacing: 6) {
                    PathRow(path: model.modulePath)
                    Text("A host with IdentitiesOnly also needs -i with the key's public key file.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            GroupBox("macOS ssh-agent") {
                VStack(alignment: .leading, spacing: 8) {
                    InstallRow(model: model)
                    if let error = model.installError {
                        Text(error)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if model.agentDylib != .notInstalled {
                        Divider()
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Then load it into the agent:")
                            CommandRow(command: "SSH_AUTH_SOCK=$(launchctl getenv SSH_AUTH_SOCK) ssh-add -s \(model.installedModulePath)")
                            Text("Press Return at \"Enter passphrase for PKCS#11:\". Never type the PIV PIN there. The keys stay loaded until ssh-add -e or the agent restarts.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            GroupBox("In ~/.ssh/config") {
                VStack(alignment: .leading, spacing: 4) {
                    CommandRow(command: model.pkcs11ProviderLines)
                    Text("Add it yourself, with the hosts that should use the module in place of the *.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if model.agentDylib != .current {
                        Text("Uses the module in the app, so moving Cayk breaks it. Install the copy above for a path that stays put.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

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
        .disabled(model.isWorking)
    }
}

/// The copy in `/usr/local/lib`: whether it is there, and the button that puts it there.
private struct InstallRow: View {
    let model: PairingModel

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Copy in \(URL(fileURLWithPath: model.installedModulePath).deletingLastPathComponent().path)")
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            // Once it is current there is nothing to do, and the line under the name says so, as
            // a config row says "Set."
            switch model.agentDylib {
            case .notInstalled:
                installButton("Install…")
            case .outdated:
                installButton("Update…")
            case .current:
                EmptyView()
            }
        }
    }

    private var detail: String {
        switch model.agentDylib {
        case .notInstalled: "The macOS ssh-agent only loads providers from here. Installing asks for an administrator's name and password."
        case .outdated: "Older than this Cayk. Updating asks for an administrator's name and password."
        case .current: "Installed. The same module as in this Cayk."
        }
    }

    private func installButton(_ title: String) -> some View {
        Button(title) {
            Task { await model.installAgentDylib() }
        }
    }
}

private struct PathRow: View {
    let path: String

    var body: some View {
        HStack(alignment: .top) {
            Text(path)
                .font(.callout.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            CopyButton(text: path, title: "Copy path")
        }
    }
}

/// Copies `text` and says so for a moment.
struct CopyButton: View {
    let text: String
    let title: String
    @State private var copied = false

    var body: some View {
        Button(copied ? "Copied" : title) {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            copied = true
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                copied = false
            }
        }
        .frame(minWidth: 80)
    }
}
