import AppKit
import CaykXPC
import Foundation
import Observation
import UserNotifications

/// Whether a YubiKey is holding a signature until it is touched, and the ways the app says so:
/// always on the YubiKey's card in the menu, and, as Settings has it, in a panel on screen and in
/// a notification.
///
/// `caykd` knows; the app asks it and is answered when the state changes, then asks again.
@MainActor
@Observable
final class TouchModel {
    private enum Key {
        static let panel = "touchPanel"
        static let notification = "touchNotification"
    }

    /// The signature being held, or nil.
    private(set) var pending: PendingTouch?
    /// Whether the panel shows the requester's signature, the process tree and what is signed.
    var showsDetails = false
    /// Whether a panel appears on screen while a YubiKey waits. On unless turned off.
    private(set) var showsPanel: Bool
    /// Whether a notification is sent when a YubiKey starts to wait. Off unless turned on.
    private(set) var sendsNotification: Bool
    /// Why no notification will appear although they are turned on, which Settings then says:
    /// macOS has yet to be answered, or refuses them.
    private(set) var notificationProblem: String?

    @ObservationIgnored private var notedFailure: String?
    private let daemon: DaemonClient<any PairingService>
    private let defaults = UserDefaults.standard
    private let panel = TouchPanelController()
    private let notifications = UNUserNotificationCenter.current()
    private let notificationDelegate = TouchNotificationDelegate()

    init() {
        let team = CodeSigning.currentTeamIdentifier() ?? ""
        daemon = DaemonClient(service: Daemon.appService, interface: PairingService.self, team: team)
        showsPanel = defaults.object(forKey: Key.panel) as? Bool ?? true
        sendsNotification = defaults.bool(forKey: Key.notification)

        notificationDelegate.opened = { [weak self] in self?.showDetailsPanel() }
        notifications.delegate = notificationDelegate
        Task {
            if sendsNotification {
                await readNotificationPermission()
            }
            await watch()
        }
    }

    func setShowsPanel(_ shows: Bool) {
        showsPanel = shows
        defaults.set(shows, forKey: Key.panel)
        if !shows {
            panel.close()
        } else if pending != nil {
            panel.show(self)
        }
    }

    func setSendsNotification(_ sends: Bool) {
        sendsNotification = sends
        defaults.set(sends, forKey: Key.notification)
        guard sends else {
            notificationProblem = nil
            return
        }
        Task {
            await readNotificationPermission()
            // Asks the first time, and answers only once the user has; afterwards it reports what
            // they chose.
            do {
                _ = try await notifications.requestAuthorization(options: [.alert])
            } catch {
                Self.log("notification permission: \(String(reflecting: error))")
            }
            await readNotificationPermission()
        }
    }

    /// Opens the panel with its details shown, whatever Settings says: the user asked for it, from
    /// the card or the notification.
    func showDetailsPanel() {
        guard pending != nil else { return }
        showsDetails = true
        panel.show(self)
    }

    /// Gives up on the signature. `caykd` refuses the requester at once; the state it then reports
    /// is what closes the panel.
    func cancel() {
        guard let id = pending?.id else { return }
        Task {
            let _: Bool? = try? await daemon.call { $0.cancelTouch(id: id, reply: $1) }
        }
    }

    private func watch() async {
        var generation: UInt64 = 0
        while !Task.isCancelled {
            do {
                let state: TouchState = try await daemon.call { [generation] in $0.touchState(after: generation, reply: $1) }
                generation = state.generation
                show(state.pending)
                note(state.lastFailure)
            } catch {
                // caykd is out of reach, so nothing is being signed through it.
                show(nil)
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    private func show(_ touch: PendingTouch?) {
        guard touch != pending else { return }
        if let old = pending {
            withdrawNotification(for: old)
        }
        pending = touch
        guard let touch else {
            panel.close()
            return
        }
        showsDetails = false
        if showsPanel {
            panel.show(self)
        }
        if sendsNotification {
            sendNotification(for: touch)
        }
    }

    /// Appends a signing failure caykd reports to `signing-failures.log` in the app's caches, once
    /// each. Sandboxed caykd cannot write where a developer can read, and the system log needs
    /// an administrator.
    private func note(_ failure: String?) {
        guard let failure, failure != notedFailure else { return }
        notedFailure = failure
        Self.log(failure)
    }

    /// One line for a developer, in `signing-failures.log` in the app's caches.
    private nonisolated static func log(_ text: String) {
        guard let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else { return }
        let directory = caches.appendingPathComponent(Daemon.appIdentifier)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("signing-failures.log")
        let line = Data((text + "\n").utf8)
        if let handle = try? FileHandle(forWritingTo: file) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: line)
        } else {
            try? line.write(to: file)
        }
    }

    private func readNotificationPermission() async {
        guard sendsNotification else { return }
        notificationProblem =
            switch await notifications.notificationSettings().authorizationStatus {
            case .notDetermined: "macOS asks whether to allow notifications from Cayk. Until you allow them, none appear."
            case .denied: "Notifications are turned off for Cayk in System Settings."
            default: nil
            }
    }

    private func sendNotification(for touch: PendingTouch) {
        let content = UNMutableNotificationContent()
        content.title = "Touch your YubiKey to sign"
        content.body = touch.sentence
        notifications.add(UNNotificationRequest(identifier: Self.notificationID(touch), content: content, trigger: nil)) { error in
            if let error {
                Self.log("notification not sent: \(String(reflecting: error))")
            }
        }
    }

    /// A notification about a touch that is over would only mislead.
    private func withdrawNotification(for touch: PendingTouch) {
        let id = [Self.notificationID(touch)]
        notifications.removePendingNotificationRequests(withIdentifiers: id)
        notifications.removeDeliveredNotifications(withIdentifiers: id)
    }

    private static func notificationID(_ touch: PendingTouch) -> String {
        "touch-\(touch.id)"
    }
}

/// Shows the notification even while Cayk is frontmost, and opens the panel when it is clicked.
private final class TouchNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    /// Set once, before the delegate is installed.
    var opened: (@MainActor () -> Void)?

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let opened = opened
        Task { @MainActor in opened?() }
        completionHandler()
    }
}

extension RequesterProcess {
    /// Who signed it, without the kind of certificate: "Anthropic, PBC (ABCDE12345)" for a
    /// Developer ID, where the details give the certificate's whole name.
    var shortAuthority: String? {
        guard case .signed(_, let authority) = signature else { return nil }
        for prefix in ["Developer ID Application: ", "Apple Development: ", "Apple Distribution: ", "Mac Developer: "]
        where authority.hasPrefix(prefix) {
            return String(authority.dropFirst(prefix.count))
        }
        return authority
    }

    /// `signer`, with the short authority.
    var shortSigner: String {
        if path == nil, !isSignedByCertificate { return "Not identified" }
        return shortAuthority.map { "Signed by \($0)" } ?? signer
    }
}

/// How a held signature is put into words, shared by the card, the panel and the notification.
extension PendingTouch {
    var yubiKey: String { yubiKeyName ?? "YubiKey" }

    /// What a touch approves, which depends on the slot: one signature, or with a cached touch
    /// policy every signature asked of the key for the next 15 seconds, by any program.
    var approval: String {
        cachesTouch
            ? "Touching it approves this signature, and any other asked of this key in the next 15 seconds."
            : "Touching it approves this one signature."
    }

    var requesterName: String {
        context?.requester?.name ?? "An unidentified program"
    }

    /// "Terminal › zsh › git", or nil when launchd started the requester or nothing is known.
    var startedBy: String? {
        guard let names = context?.startedBy.map(\.name), !names.isEmpty else { return nil }
        return names.joined(separator: " › ")
    }

    /// Says so when the requester, or anything that started it, has no certificate behind its
    /// signature, so there is nobody to name.
    var warning: String? {
        guard let process = context?.unvouchedProcess else { return nil }
        // No path means it could not be looked up at all, which says nothing about its signature.
        guard process.path != nil else {
            let part = process == context?.requester ? "asked for this signature" : "helped start this"
            return "Cayk couldn't identify \(process.name), which \(part). If you don't know what started it, don't touch the YubiKey."
        }
        let problem =
            switch process.signature {
            case .unsigned: "isn't signed"
            case .adHoc: "is only ad hoc signed"
            case .signed: ""
            }
        return "\(process.name) \(problem), so Cayk can't tell who made it. If you don't recognize it, don't touch the YubiKey."
    }

    /// What is being signed for, when the request is an SSH sign-in.
    var purpose: String? {
        guard let context else { return nil }
        var parts: [String] = []
        if let user = context.user {
            parts.append("Sign in as \(user)" + (context.destination.map { " to \($0)" } ?? ""))
        } else if let destination = context.destination {
            parts.append("Sign in to \(destination)")
        }
        if context.isForwarded {
            parts.append("Forwarded from another host")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// The whole request in one sentence or two, for the notification.
    var sentence: String {
        var text: String
        if let requester = context?.requester {
            let signer = requester.shortSigner.prefix(1).lowercased() + requester.shortSigner.dropFirst()
            text = "\(requester.name), \(signer), wants a signature from \(yubiKey)."
        } else {
            text = "\(requesterName) wants a signature from \(yubiKey)."
        }
        if let startedBy {
            text += " Started by \(startedBy)."
        }
        return text
    }
}
