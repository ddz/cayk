import Foundation
import os

/// Serves ``Agent`` on a listening Unix socket. Connections from other users are refused;
/// anything else about the peer is left to the agent and its backend.
public final class AgentServer: @unchecked Sendable {
    private let agent: Agent
    private let listeningSocket: Int32
    private let log: Logger
    private let queue = DispatchQueue(label: "org.theta44.cayk.agent")
    private var acceptSource: (any DispatchSourceRead)?

    /// `listeningSocket` is already bound and listening, as launchd hands it over. The server
    /// does not close it.
    public init(agent: Agent, listeningSocket: Int32, log: Logger) {
        self.agent = agent
        self.listeningSocket = listeningSocket
        self.log = log
    }

    public func start() {
        let flags = fcntl(listeningSocket, F_GETFL)
        _ = fcntl(listeningSocket, F_SETFL, flags | O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: listeningSocket, queue: queue)
        source.setEventHandler { [weak self] in self?.acceptPending() }
        source.resume()
        queue.sync { acceptSource = source }
    }

    /// Stops accepting. Connections already open run on until their client closes them.
    public func stop() {
        queue.sync {
            acceptSource?.cancel()
            acceptSource = nil
        }
    }

    private func acceptPending() {
        while true {
            let fd = accept(listeningSocket, nil, nil)
            guard fd >= 0 else { return }
            guard Self.peerIsThisUser(fd) else {
                log.error("refused an agent connection from another user")
                close(fd)
                continue
            }
            let peer = AgentPeer(socket: fd)
            Task { await self.serve(fd, peer: peer) }
        }
    }

    private static func peerIsThisUser(_ fd: Int32) -> Bool {
        var uid = uid_t()
        var gid = gid_t()
        guard getpeereid(fd, &uid, &gid) == 0 else { return false }
        return uid == getuid()
    }

    private func serve(_ fd: Int32, peer: AgentPeer) async {
        let pid = peer.pid
        log.info("agent connection from pid \(pid): \(peer.description, privacy: .public)")
        let connection = SocketConnection(fd: fd, queue: queue)
        let session = await agent.open(peer: peer)
        var buffer = Data()

        receiving: for await chunk in connection.chunks {
            buffer.append(chunk)
            while buffer.count >= 4 {
                let length = Int(buffer.prefix(4).reduce(0) { $0 << 8 | UInt32($1) })
                guard length > 0, length <= Agent.maxMessageLength else {
                    log.error("agent request of \(length) bytes from pid \(pid) refused")
                    break receiving
                }
                guard buffer.count >= 4 + length else { break }
                let request = buffer.subdata(in: 4..<4 + length)
                buffer.removeSubrange(0..<4 + length)

                let reply = await agent.handle(request, session: session)
                var framed = WireWriter()
                framed.uint32(UInt32(reply.count))
                framed.raw(reply)
                guard await connection.write(framed.data) else { break receiving }
            }
        }

        await agent.close(session)
        connection.close()
    }
}

/// A connected socket read as a stream of chunks and written to in whole messages.
private final class SocketConnection: @unchecked Sendable {
    private let channel: DispatchIO
    private let queue: DispatchQueue

    init(fd: Int32, queue: DispatchQueue) {
        self.queue = queue
        channel = DispatchIO(type: .stream, fileDescriptor: fd, queue: queue) { _ in Darwin.close(fd) }
        // Deliver whatever has arrived rather than waiting to fill a buffer.
        channel.setLimit(lowWater: 1)
    }

    /// Ends at EOF or on an error.
    var chunks: AsyncStream<Data> {
        AsyncStream { continuation in
            channel.read(offset: 0, length: Int.max, queue: queue) { done, data, _ in
                if let data, !data.isEmpty {
                    continuation.yield(Data(data))
                }
                if done {
                    continuation.finish()
                }
            }
        }
    }

    func write(_ data: Data) async -> Bool {
        await withCheckedContinuation { continuation in
            let dispatchData = data.withUnsafeBytes { DispatchData(bytes: $0) }
            channel.write(offset: 0, data: dispatchData, queue: queue) { done, _, error in
                if done {
                    continuation.resume(returning: error == 0)
                }
            }
        }
    }

    func close() {
        channel.close(flags: [])
    }
}
