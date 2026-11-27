import AppKit
import CaykInstall
import CaykXPC
import Foundation
import Observation
import ServiceManagement

/// The menu's view of the YubiKeys: those plugged in, and the paired and owned ones that are not.
/// Everything that touches a YubiKey happens in `caykd`, which the app reaches over XPC.
@MainActor
@Observable
final class PairingModel {
    /// One YubiKey, as its card shows it.
    struct Token: Identifiable, Equatable {
        /// What was read from the YubiKey, apart from what it is to this Mac.
        enum State: Equatable {
            case attested(slots: [SlotSummary], isConnected: Bool)
            /// Not plugged in, which only a paired or owned YubiKey is listed as.
            case unplugged
            /// The YubiKey's serial number is known, but its attestation failed. For an owned
            /// YubiKey that includes a secure channel that would not open.
            case unverified(problem: String)
        }

        let serial: UInt
        /// The product name, "YubiKey 5C Nano", or just "YubiKey" when attestation failed.
        let name: String
        let relationship: YubiKeyStatus.Relationship
        let channel: YubiKeyStatus.Channel
        /// The firmware version, "5.7.1", when it was read.
        let firmware: String?
        let state: State

        var id: UInt { serial }

        /// Why pairing this YubiKey gives it no secure channel, as the start of a sentence that
        /// ends with when its PIN crosses USB, or nil when its firmware has SCP11b or is unknown.
        var noChannelReason: String? {
            guard let firmware else { return nil }
            let version = firmware.split(separator: ".").compactMap { Int($0) }
            guard version.count == 3, version.lexicographicallyPrecedes([5, 7, 2]) else { return nil }
            return "Firmware \(firmware) has no secure channel that works without changing the YubiKey, so its PIN crosses USB unencrypted"
        }

        /// Whether this Mac has a relationship with the YubiKey, which puts it under My YubiKeys.
        var isMine: Bool { relationship != .unknown }

        /// Whether this Mac owns the YubiKey, usable or not.
        var isOwned: Bool {
            switch relationship {
            case .owned, .needsRecovery, .ownershipLost: true
            case .unknown, .paired: false
            }
        }

        /// Whether the YubiKey is owned but its stored PIN is gone, so it cannot connect.
        var hasLostPIN: Bool {
            relationship == .needsRecovery || relationship == .ownershipLost
        }

        var isConnected: Bool {
            if case .attested(_, isConnected: true) = state { true } else { false }
        }
    }

    /// A request to `caykd` in flight for one token, with the word its card shows meanwhile.
    struct Activity: Equatable {
        let serial: UInt
        let label: String
    }

    /// Whether `caykd` can be reached. Settings explains the two problems; the panel only says
    /// the service cannot be reached.
    enum ServiceState: Equatable {
        case running
        /// The user turned `caykd` off in Login Items, or has yet to allow it.
        case needsApproval
        case unavailable(String)
    }

    private(set) var tokens: [Token] = []
    /// The YubiKey whose card asked to be paired, until its Manage window shows the Pair sheet.
    var pairRequest: UInt?
    /// What went wrong with the last action on each token, until the next action on it.
    private(set) var errors: [UInt: String] = [:]
    /// What went wrong reading the YubiKeys, other than `caykd` being out of reach.
    private(set) var message: String?
    /// Whether an action the user asked for is in flight, which disables the controls. Reading
    /// the YubiKeys when the menu opens does not count: the cards from the last look stay up,
    /// and usable, until the new ones arrive.
    private(set) var isWorking = false
    /// Whether a refresh is in flight, and whether another was asked for meanwhile.
    @ObservationIgnored private var isRefreshing = false
    @ObservationIgnored private var refreshAgain = false
    /// Counts the actions started, so a refresh that an action overtook shows nothing: what it
    /// read is from before the action, and the action shows its own result.
    @ObservationIgnored private var actions = 0
    private(set) var activity: Activity?
    private(set) var agentDylib = DylibInstallState.notInstalled
    /// What went wrong with the last install, until the next one. A cancelled dialog sets nothing.
    private(set) var installError: String?
    private(set) var service = ServiceState.running
    /// Where Cayk's SSH agent listens: nil until `caykd` has answered, or `.some(nil)` when launchd
    /// handed it no socket.
    private(set) var agentSocketPath: String??
    /// Nil until `caykd` has answered.
    private(set) var disconnectSettings: DisconnectSettings?

    private let agent = SMAppService.agent(plistName: Daemon.launchAgentPlist)
    private let daemon: DaemonClient<any PairingService>
    private let installer: DylibInstaller

    init() {
        let team = CodeSigning.currentTeamIdentifier() ?? ""
        daemon = DaemonClient(service: Daemon.appService, interface: PairingService.self, team: team)
        installer = DylibInstaller(
            source: Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/cayk-pkcs11.dylib"),
            team: team
        )
        // Register caykd as soon as the app runs, not when the menu is first opened: the agent
        // socket must exist before any ssh client asks for it.
        Task { await refresh() }
    }

    /// Runs whenever the menu opens, so it leaves a message from a failed refresh in place. It
    /// does not disable the panel, since caykd may take a moment over each YubiKey. A refresh
    /// asked for while one is in flight runs after it; one asked for during an action is dropped,
    /// as the action shows its own result.
    func refresh(clearingMessage: Bool = false) async {
        guard !isWorking else { return }
        if clearingMessage {
            message = nil
        }
        guard !isRefreshing else {
            refreshAgain = true
            return
        }
        isRefreshing = true
        defer { isRefreshing = false }
        repeat {
            refreshAgain = false
            await refreshOnce()
        } while refreshAgain && !isWorking
    }

    private func refreshOnce() async {
        let started = actions
        agentDylib = installer.state()

        do {
            try registerDaemon()
        } catch {
            service = .unavailable(Self.describe(error))
            tokens = []
            return
        }
        guard service != .needsApproval else {
            tokens = []
            return
        }
        do {
            let statuses: [YubiKeyStatus] = try await daemon.call { $0.statuses(reply: $1) }
            guard actions == started else { return }
            show(statuses)
            let settings: DisconnectSettings = try await daemon.call { $0.disconnectSettings(reply: $1) }
            let socketPath: String? = try await daemon.call { $0.agentSocketPath(reply: $1) }
            guard actions == started else { return }
            disconnectSettings = settings
            agentSocketPath = .some(socketPath)
            service = .running
        } catch DaemonError.unavailable {
            guard actions == started else { return }
            service = .unavailable(Self.describe(DaemonError.unavailable))
            tokens = []
        } catch {
            guard actions == started else { return }
            message = Self.describe(error)
        }
    }

    func disconnect(serial: UInt) async {
        await perform(for: serial, label: "Disconnecting…") {
            let statuses: [YubiKeyStatus] = try await self.daemon.call { $0.disconnect(serial: UInt64(serial), reply: $1) }
            self.show(statuses)
        }
    }

    func connect(serial: UInt) async {
        await perform(for: serial, label: "Connecting…") {
            let statuses: [YubiKeyStatus] = try await self.daemon.call { $0.connect(serial: UInt64(serial), reply: $1) }
            self.show(statuses)
        }
    }

    /// Pairs the YubiKey with `pin`. Returns what went wrong, for the dialog to show, or nil once
    /// the YubiKey is paired. The PIN goes to `caykd` and is kept nowhere here.
    func pair(serial: UInt, pin: String) async -> String? {
        await perform(for: serial, label: "Pairing…") {
            let status: YubiKeyStatus = try await self.daemon.call { $0.pair(serial: UInt64(serial), pin: pin, reply: $1) }
            self.show(self.tokens, replacing: status)
        }
        return errors[serial]
    }

    /// Forgets the YubiKey. With `erase`, an owned one is erased first, which needs it plugged in.
    func forget(serial: UInt, erase: Bool = false) async {
        await perform(for: serial, label: erase ? "Erasing…" : "Forgetting…") {
            let statuses: [YubiKeyStatus] = try await self.daemon.call {
                $0.unpair(serial: UInt64(serial), erase: erase, reply: $1)
            }
            self.show(statuses)
        }
    }

    /// Sets a new PIN on an owned YubiKey whose stored PIN was lost, with the PUK kept for it.
    func recover(serial: UInt) async {
        await perform(for: serial, label: "Recovering…") {
            let statuses: [YubiKeyStatus] = try await self.daemon.call { $0.recover(serial: UInt64(serial), reply: $1) }
            self.show(statuses)
        }
    }

    /// Deletes the PUK kept for an owned YubiKey, for good.
    func turnOffRecovery(serial: UInt) async {
        await perform(for: serial, label: "Turning off recovery…") {
            let statuses: [YubiKeyStatus] = try await self.daemon.call {
                $0.turnOffRecovery(serial: UInt64(serial), reply: $1)
            }
            self.show(statuses)
        }
    }

    /// Erases the YubiKey and sets it up as owned. Its error, if any, lands under its card.
    func takeOwnership(serial: UInt, recoverable: Bool) async {
        await perform(for: serial, label: "Taking ownership…") {
            let status: YubiKeyStatus = try await self.daemon.call {
                $0.takeOwnership(serial: UInt64(serial), recoverable: recoverable, reply: $1)
            }
            self.show(self.tokens, replacing: status)
        }
        // Ownership changes what the other cards may say too, as when a pairing became ownership.
        await refresh()
    }

    /// Keeps whether SSH is offered a key, and its comment, on this Mac.
    func setKeySettings(serial: UInt, slot: UInt8, settings: KeySettings) async {
        await perform(for: serial, label: "Saving…") {
            let encoded = try JSONEncoder().encode(settings)
            let statuses: [YubiKeyStatus] = try await self.daemon.call {
                $0.setKeySettings(serial: UInt64(serial), slot: slot, settings: encoded, reply: $1)
            }
            self.show(statuses)
        }
    }

    /// Generates a key on an owned YubiKey, or replaces one. Its error, if any, lands in the Keys
    /// window.
    func generateKey(serial: UInt, request: KeyRequest) async {
        await perform(for: serial, label: request.replaces ? "Replacing the key…" : "Generating a key…") {
            let encoded = try JSONEncoder().encode(request)
            let statuses: [YubiKeyStatus] = try await self.daemon.call {
                $0.generateKey(serial: UInt64(serial), request: encoded, reply: $1)
            }
            self.show(statuses)
        }
    }

    /// Destroys a key on an owned YubiKey.
    func deleteKey(serial: UInt, slot: UInt8) async {
        await perform(for: serial, label: "Deleting the key…") {
            let statuses: [YubiKeyStatus] = try await self.daemon.call {
                $0.deleteKey(serial: UInt64(serial), slot: slot, reply: $1)
            }
            self.show(statuses)
        }
    }

    /// What a certificate authority needs to certify a key, or nil with the error under the
    /// YubiKey's card.
    func certificateRequest(serial: UInt, slot: UInt8) async -> CertificateRequest? {
        var request: CertificateRequest?
        await perform(for: serial, label: "Making the request…") {
            request = try await self.daemon.call { $0.certificateRequest(serial: UInt64(serial), slot: slot, reply: $1) }
        }
        return request
    }

    func setDisconnectSettings(_ settings: DisconnectSettings) async {
        await perform {
            let encoded = try JSONEncoder().encode(settings)
            self.disconnectSettings = try await self.daemon.call { $0.setDisconnectSettings(encoded, reply: $1) }
        }
    }

    func openLoginItems() {
        SMAppService.openSystemSettingsLoginItems()
    }

    /// The module in the app bundle, for `ssh -I` and `ssh-keygen -D`.
    var modulePath: String { installer.source.path }
    /// The copy the macOS `ssh-agent` loads, once installed.
    var installedModulePath: String { installer.destination }

    /// The lines for `~/.ssh/config` that point ssh at Cayk's agent. They name the variable
    /// launchd puts the socket's path in, never the path: launchd puts the socket under a new
    /// directory each login. Cayk shows them to copy and never writes to the config.
    var identityAgentLines: String { "Host *\n    IdentityAgent $\(Daemon.agentSocketVariable)" }
    /// The lines that make ssh load the module. They use the installed copy when it is current,
    /// since that path survives the app moving, and the bundle otherwise.
    var pkcs11ProviderLines: String {
        "Host *\n    PKCS11Provider \(agentDylib == .current ? installedModulePath : modulePath)"
    }

    func installAgentDylib() async {
        installError = nil
        isWorking = true
        // The administrator dialog is another process's, as Touch ID's is.
        let window = Self.holdWindowInUse()
        defer {
            isWorking = false
            Self.release(window)
        }
        do {
            try await installer.install()
        } catch DylibInstallError.canceled {
        } catch {
            installError = Self.describe(error)
        }
        agentDylib = installer.state()
    }

    /// Registers `caykd` with launchd, which starts it when a client first connects.
    private func registerDaemon() throws {
        // Registering again submits the plist in this build, which an update may have changed, and
        // loads a daemon that was booted out. Only a service awaiting the user's approval is left
        // alone, since registering it again would not help.
        if agent.status != .requiresApproval {
            try agent.register()
        }
        if agent.status == .requiresApproval {
            service = .needsApproval
        } else if service == .needsApproval {
            service = .running
        }
    }

    private func show(_ statuses: [YubiKeyStatus]) {
        tokens = statuses.map(Token.init)
    }

    /// Shows `tokens`, with the token for `status` replaced by it. Pairing answers with one status,
    /// not the list, and the other cards need no change.
    private func show(_ tokens: [Token], replacing status: YubiKeyStatus) {
        self.tokens = tokens.map { $0.serial == status.serial ? Token(status) : $0 }
    }

    /// Runs `work` for one token. Its error, if any, lands under that token's card.
    private func perform(for serial: UInt, label: String, _ work: () async throws -> Void) async {
        activity = Activity(serial: serial, label: label)
        errors[serial] = nil
        let window = Self.holdWindowInUse()
        defer {
            activity = nil
            Self.release(window)
        }
        await perform(clearingMessage: false) {
            do {
                try await work()
            } catch {
                self.errors[serial] = Self.describe(error)
            }
        }
    }

    private func perform(clearingMessage: Bool = true, _ work: () async throws -> Void) async {
        isWorking = true
        actions += 1
        if clearingMessage {
            message = nil
        }
        defer { isWorking = false }
        do {
            try await work()
        } catch {
            message = Self.describe(error)
        }
    }

    /// The window a request was made from, kept above other apps' windows while the request is
    /// out: the key window, or the window under it when that is a sheet, which closes as its
    /// button is clicked. Nil for the menu's own window, a panel that closes whenever Cayk loses
    /// focus and is not to be reopened.
    ///
    /// Touch ID's dialog, like the administrator's, belongs to another process. When it goes away
    /// macOS activates the app that was in front before Cayk, whose windows then cover Cayk's,
    /// and Cayk is a menu bar app with no Dock icon to find its window by. A floating window stays
    /// above them meanwhile.
    private static func holdWindowInUse() -> NSWindow? {
        guard let key = NSApp.keyWindow else { return nil }
        let window = key.sheetParent ?? key
        guard !(window is NSPanel) else { return nil }
        window.level = .floating
        return window
    }

    /// Lets `window` go back among ordinary windows, at the front of them, once a request is over
    /// and focus has settled. Cayk cannot count on being made active again, since another app is
    /// by then, so the window is ordered front whether or not it is. A window that was closed
    /// meanwhile stays closed.
    private static func release(_ window: NSWindow?) {
        guard let window else { return }
        Task { @MainActor in
            // The dialog is still leaving when the answer arrives, and focus moves after it.
            try? await Task.sleep(for: .milliseconds(700))
            window.level = .normal
            guard window.isVisible else { return }
            window.orderFrontRegardless()
            NSApp.activate()
            window.makeKey()
        }
    }

    static func describe(_ error: Error) -> String {
        switch error {
        case DaemonError.unavailable:
            "Cayk's background service isn't responding."
        case DaemonError.noYubiKey:
            "That YubiKey is no longer plugged in."
        case DaemonError.notPaired:
            "This YubiKey isn't paired."
        case DaemonError.serialMismatch(let piv, let management):
            "This YubiKey reports two serial numbers, \(piv) and \(management), so it can't be trusted."
        case DaemonError.attestedSerialMismatch(let slot, let attested, let reported):
            "The attestation for slot \(hex(slot)) is for serial \(attested), not \(reported)."
        case DaemonError.policyMismatch(let slot):
            "The attested PIN or touch settings for slot \(hex(slot)) don't match what the YubiKey reports."
        case DaemonError.publicKeyMismatch(let slot):
            "The attestation for slot \(hex(slot)) is for a different key."
        case DaemonError.untrustedChain(let slot):
            "The attestation for slot \(hex(slot)) isn't signed by Yubico's PIV root."
        case DaemonError.malformedCertificate(let slot):
            "The attestation for slot \(hex(slot)) can't be read."
        case DaemonError.noAttestableKeys:
            "This YubiKey has no key generated on it, so there's nothing to attest and it can't be paired."
        case DaemonError.wrongPIN(let retries):
            "Wrong PIN. \(retries) attempts remain before this YubiKey locks."
        case DaemonError.pinLocked:
            "This YubiKey's PIN is locked. Unblock it with the PUK, then pair it again."
        case DaemonError.storedPINRejected(let retries):
            "The YubiKey rejected its stored PIN, which has been deleted. \(retries) attempts remain. Pair it again with the new PIN, or recover it if this Mac owns it."
        case DaemonError.tooFewRetries:
            "This YubiKey has one PIN attempt left, so Cayk won't try its stored PIN. Unblock the PIN with the PUK first."
        case DaemonError.serialUnavailable:
            "Pairing needs a YubiKey that reports its serial number (YubiKey 5 or later)."
        case DaemonError.slotOccupied(let slot):
            "Slot \(hex(slot)) already holds a key."
        case DaemonError.wrongPUK(let retries):
            "Wrong PUK. \(retries) attempts remain before the PUK locks."
        case DaemonError.storedPINLost:
            "This YubiKey's stored PIN was lost, as happens when this Mac's fingerprints change. Open Manage to see what can be done."
        case DaemonError.tooFewPUKRetries:
            "This YubiKey has one PUK attempt left, so Cayk won't try its stored PUK. Erase it and take ownership again."
        case DaemonError.pukLocked:
            "This YubiKey's PUK is locked. Only a reset can recover it."
        case DaemonError.managementKeyRequired:
            "This YubiKey's management key isn't the factory one and isn't stored on it, so enter it."
        case DaemonError.managementKeyRejected:
            "The YubiKey rejected that management key."
        case DaemonError.securityDomainClaimed:
            "This YubiKey's secure channel keys were set by another computer or tool, so Cayk couldn't give it its own. Take ownership of it again."
        case DaemonError.channelKeySetMissing:
            "This YubiKey no longer has the secure channel keys Cayk gave it, so its Security Domain was reset elsewhere. Erase it and take ownership again."
        case DaemonError.channelKeySetRejected:
            "This YubiKey's secure channel keys aren't the ones Cayk gave it, so it can't be trusted. Erase it and take ownership again."
        case DaemonError.securityDomainKeyChanged:
            "This YubiKey doesn't answer to the Security Domain key Cayk pinned when it was paired, so its Security Domain was reset or another device is answering. Forget it, then pair it again."
        case DaemonError.notOwned:
            "Cayk makes and deletes keys only on a YubiKey this Mac owns."
        case DaemonError.slotEmpty(let slot):
            "Slot \(hex(slot)) holds no key."
        case DaemonError.lastGeneratedKey(let slot):
            "The key in slot \(hex(slot)) is this YubiKey's only key, and a YubiKey needs one to be verified, so it can be replaced but not deleted."
        case DaemonError.notAttestable(let slot):
            "The key in slot \(hex(slot)) was imported, so the YubiKey can't attest it."
        case DaemonError.unsupportedByFirmware:
            "This YubiKey's firmware can't do that. Deleting a key, and RSA 3072 and 4096, need firmware 5.7."
        case DaemonError.touchNotGiven:
            "The YubiKey wasn't touched in time."
        case DaemonError.appAttestUnsupported:
            "Apple's App Attest isn't available to Cayk on this Mac, so it can't vouch for a request."
        case DaemonError.appAttestUnreachable:
            "Apple's App Attest servers couldn't be reached. The first request Cayk makes on a Mac needs the internet; later ones don't."
        case DaemonError.canceledByUser:
            "Touch ID was canceled."
        case DaemonError.biometryUnavailable:
            "Touch ID is unavailable. Open the lid or enroll a fingerprint, then try again."
        case DaemonError.authenticationFailed:
            "Touch ID didn't recognize your fingerprint."
        case DaemonError.keychain(errSecMissingEntitlement):
            "caykd is missing its keychain entitlement. Sign it with a provisioning profile."
        case DaemonError.keychain(let status):
            "The keychain failed with error \(status)."
        case DaemonError.other(let description):
            description
        default:
            error.localizedDescription
        }
    }

    private static func hex(_ slot: UInt8) -> String {
        PIVSlots.number(slot)
    }
}

extension PairingModel.Token {
    @MainActor
    init(_ status: YubiKeyStatus) {
        let state: State =
            switch status.verification {
            case .attested(let slots):
                .attested(slots: slots, isConnected: status.isConnected)
            case .failed(let problem):
                .unverified(problem: PairingModel.describe(problem))
            case nil:
                .unplugged
            }
        self.init(
            serial: status.serial,
            name: status.name ?? "YubiKey",
            relationship: status.relationship,
            channel: status.channel,
            firmware: status.firmware,
            state: state
        )
    }
}
