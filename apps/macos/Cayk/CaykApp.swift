import SwiftUI

@main
struct CaykApp: App {
    // Owned here so that a request in progress outlives the menu window, which closes for Touch ID.
    @State private var model = PairingModel()
    // Owned here too, so the app hears that a YubiKey waits for a touch with the menu closed.
    @State private var touch = TouchModel()

    var body: some Scene {
        MenuBarExtra {
            PairingView(model: model, touch: touch)
        } label: {
            // The icon says so while a YubiKey waits for a touch.
            if touch.pending == nil {
                Image("MenuBarIcon")
                    .accessibilityLabel("Cayk")
            } else {
                Image(systemName: "hand.tap.fill")
                    .accessibilityLabel("Cayk: touch your YubiKey")
            }
        }
        .menuBarExtraStyle(.window)

        // Manage is a window of its own: the menu window closes as soon as anything else takes
        // focus, so a sheet on it would close under the user. Pair and Forget are sheets on the
        // Manage window, which is a real window and stays put.
        WindowGroup("Manage YubiKey", id: Dialog.manage, for: UInt.self) { $serial in
            if let serial {
                ManageView(serial: serial, model: model)
            }
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        // Keys is a window too, beside Manage, since it has sheets of its own.
        WindowGroup("Keys", id: Dialog.keys, for: UInt.self) { $serial in
            if let serial {
                KeysView(serial: serial, model: model)
            }
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Window("Cayk Settings", id: Dialog.settings) {
            SettingsView(model: model, touch: touch)
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Window("PKCS#11 Module", id: Dialog.module) {
            ModuleView(model: model)
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Window("SSH Agent", id: Dialog.agent) {
            AgentView(model: model)
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)
    }
}

/// The identifiers of the windows the menu opens. Manage and Keys take a YubiKey's serial number.
enum Dialog {
    static let manage = "manage"
    static let keys = "keys"
    static let settings = "settings"
    static let module = "module"
    static let agent = "agent"
}
