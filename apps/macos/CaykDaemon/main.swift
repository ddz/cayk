import AppKit
import CaykAgent
import CaykKit
import CaykXPC
import os

typealias Service = KeyService<KeychainPINVault, YubicoKeyAttestor, USBYubiKeyConnector>

/// Hands each request to the service, which runs card operations one at a time.
class Handler: NSObject {
    let service: Service

    init(service: Service) {
        self.service = service
    }

    func respond<Value: Codable & Sendable>(
        _ reply: @escaping @Sendable (Data) -> Void,
        _ work: @escaping @Sendable () async throws -> Value
    ) {
        Task { reply(await Reply.capture({ DaemonError($0) }) { try await work() }.encoded()) }
    }
}

/// Answers the PKCS#11 module.
final class SSHHandler: Handler, SSHKeyService {
    func listKeys(reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.keys() }
    }

    func sign(_ data: Data, keyID: Data, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        // The caller already met the listener's requirement, so it is one of Apple's OpenSSH
        // binaries; what the user wants to know is what started it.
        let caller = NSXPCConnection.current().map { AgentPeer(pid: $0.processIdentifier) }
        respond(reply) { try await service.sign(data, keyID: keyID, context: caller.map { SigningContext(peer: $0) }) }
    }
}

/// Answers the menu bar app. The PIN it sends for pairing is never logged or kept, except in the
/// vault.
final class PairingHandler: Handler, PairingService {
    /// Where the agent listens, or nil when launchd handed over no socket.
    let agentSocketPath: String?
    let appAttestor = AppAttestor()

    init(service: Service, agentSocketPath: String?) {
        self.agentSocketPath = agentSocketPath
        super.init(service: service)
    }

    func agentSocketPath(reply: @escaping @Sendable (Data) -> Void) {
        let path = agentSocketPath
        respond(reply) { path }
    }

    func statuses(reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.statuses() }
    }

    func pair(serial: UInt64, pin: String, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.pair(serial: UInt(serial), pin: pin) }
    }

    func unpair(serial: UInt64, erase: Bool, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.unpair(serial: UInt(serial), erase: erase) }
    }

    func recover(serial: UInt64, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.recover(serial: UInt(serial)) }
    }

    func turnOffRecovery(serial: UInt64, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.turnOffRecovery(serial: UInt(serial)) }
    }

    func takeOwnership(serial: UInt64, recoverable: Bool, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.takeOwnership(serial: UInt(serial), recoverable: recoverable) }
    }

    func setKeySettings(serial: UInt64, slot: UInt8, settings: Data, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) {
            try await service.setKeySettings(
                serial: UInt(serial),
                slot: slot,
                settings: try JSONDecoder().decode(KeySettings.self, from: settings)
            )
        }
    }

    func generateKey(serial: UInt64, request: Data, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) {
            try await service.generateKey(serial: UInt(serial), request: try JSONDecoder().decode(KeyRequest.self, from: request))
        }
    }

    func deleteKey(serial: UInt64, slot: UInt8, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.deleteKey(serial: UInt(serial), slot: slot) }
    }

    func certificateRequest(serial: UInt64, slot: UInt8, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        let appAttestor = appAttestor
        respond(reply) {
            // One attestation makes all three files: a YubiKey signs a new certificate each time
            // it is asked, and the assertion is over this one.
            let key = try await service.attestedKey(serial: UInt(serial), slot: slot)
            let appAttest = try await appAttestor.attestation(
                over: AppAttestation.clientDataHash(ofAttestation: key.attestation)
            )
            return CertificateRequest(publicKey: key.publicKey, attestation: key.attestation, appAttest: appAttest)
        }
    }

    func connect(serial: UInt64, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.connect(serial: UInt(serial)) }
    }

    func disconnect(serial: UInt64, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { try await service.disconnect(serial: UInt(serial)) }
    }

    func disconnectSettings(reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) { await service.disconnectSettings() }
    }

    func setDisconnectSettings(_ settings: Data, reply: @escaping @Sendable (Data) -> Void) {
        let service = service
        respond(reply) {
            await service.setDisconnectSettings(try JSONDecoder().decode(DisconnectSettings.self, from: settings))
        }
    }

    func touchState(after generation: UInt64, reply: @escaping @Sendable (Data) -> Void) {
        let touches = service.touches
        // Shorter than a minute, so the app hears back before anything between gives up on it.
        respond(reply) { await touches.state(after: generation, timeout: .seconds(50)) }
    }

    func cancelTouch(id: UInt64, reply: @escaping @Sendable (Data) -> Void) {
        let touches = service.touches
        respond(reply) { await touches.cancel(id: id) }
    }
}

/// Exports one handler to each connection, whose messages are refused unless its peer meets
/// `requirement`. The check is made per connection: setting it on a listener has crashed before.
final class Listener: NSObject, NSXPCListenerDelegate {
    private let interface: Protocol
    private let handler: NSObject
    private let requirement: String

    init(interface: Protocol, handler: NSObject, requirement: String) {
        self.interface = interface
        self.handler = handler
        self.requirement = requirement
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: interface)
        connection.exportedObject = handler
        connection.resume()
        return true
    }
}

let log = Logger(subsystem: Daemon.identifier, category: "daemon")

// Clients must be signed by the team that signed caykd, so an unsigned or re-signed copy serves no one.
guard let team = CodeSigning.currentTeamIdentifier() else {
    log.fault("caykd has no team identifier in its signature")
    exit(EXIT_FAILURE)
}

let service = Service(
    vault: KeychainPINVault(),
    attestor: YubicoKeyAttestor(),
    connector: USBYubiKeyConnector(),
    channelKeys: KeychainChannelKeyStore(),
    managementKeys: KeychainManagementKeyStore(),
    puks: KeychainPUKStore(),
    securityDomainKeys: YubicoSecurityDomainKeyReader(),
    relationships: KeychainRelationshipStore(),
    settings: DefaultsDisconnectSettingsStore()
)

// The SSH agent's sockets, which launchd made and names in CAYK_AUTH_SOCK. launchd starts caykd
// for the first connection, so the socket outlives the daemon. The path is read from the socket
// itself, with the variable as a fallback, so the app can show it.
let agentSockets = launchdSockets(named: Daemon.agentListeners)
let agentSocketPath =
    agentSockets.isEmpty
    ? nil
    : agentSockets.lazy.compactMap(socketPath(of:)).first
        ?? ProcessInfo.processInfo.environment[Daemon.agentSocketVariable]

// Listeners hold their delegates weakly, so these stay referenced for the life of the process.
let listeners: [(NSXPCListener, Listener)] = [
    (
        NSXPCListener(machServiceName: Daemon.appService),
        Listener(
            interface: PairingService.self,
            handler: PairingHandler(service: service, agentSocketPath: agentSocketPath),
            requirement: CodeSigning.requirement(identifier: Daemon.appIdentifier, team: team)
        )
    ),
    (
        NSXPCListener(machServiceName: Daemon.sshService),
        Listener(
            interface: SSHKeyService.self,
            handler: SSHHandler(service: service),
            requirement: CodeSigning.appleRequirement(identifiers: Daemon.sshIdentifiers)
        )
    ),
]
for (listener, delegate) in listeners {
    listener.delegate = delegate
    listener.resume()
}

let agent = Agent(backend: KeyServiceAgentBackend(service: service), isProvider: isCaykProvider)
let agentServers = agentSockets.map { socket in
    AgentServer(agent: agent, listeningSocket: socket, log: Logger(subsystem: Daemon.identifier, category: "agent"))
}
if agentServers.isEmpty {
    log.error("launchd handed over no agent socket, so only the PKCS#11 module serves ssh")
}
for server in agentServers {
    server.start()
}

// Workspace notifications arrive through the main run loop, which also drains the main queue.
let sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
    forName: NSWorkspace.willSleepNotification,
    object: nil,
    queue: .main
) { [service] _ in
    Task { await service.systemWillSleep() }
}

RunLoop.main.run()
