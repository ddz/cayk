import CaykXPC
import Foundation

/// Knows whether a YubiKey is holding a signature until it is touched, and tells whoever asks
/// when that changes. ``KeyService`` reports each wait; `caykd` answers the app from here.
///
/// Card operations run one at a time, so at most one touch is waited for.
public actor TouchMonitor {
    private struct Wait {
        let pending: PendingTouch
        let cancel: @Sendable () -> Void
    }

    /// Starts at random, so a client that outlived a restart of `caykd` never mistakes the new
    /// monitor's state for the one it last saw.
    private var generation = UInt64.random(in: 1...UInt64.max / 2)
    private var nextID: UInt64 = 1
    /// Waits begun but not yet shown, since a cached touch policy may need no touch at all.
    private var scheduled: [UInt64: Wait] = [:]
    private var shown: (id: UInt64, wait: Wait)?
    private var waiters: [UUID: CheckedContinuation<TouchState, Never>] = [:]
    private var lastFailure: String?

    public init() {}

    public var state: TouchState {
        TouchState(generation: generation, pending: shown?.wait.pending, lastFailure: lastFailure)
    }

    /// Notes why a signature failed, for whoever is watching.
    public func record(failure: Error) {
        lastFailure = "\(Date().formatted(.iso8601)) \(String(reflecting: failure))"
        changed()
    }

    /// The state once its generation is not `generation`, or as it stands after `timeout`.
    public func state(after generation: UInt64, timeout: Duration) async -> TouchState {
        guard generation == self.generation else { return state }
        let waiter = UUID()
        let expiry = Task {
            try? await Task.sleep(for: timeout)
            self.resume(waiter)
        }
        let state = await withCheckedContinuation { waiters[waiter] = $0 }
        expiry.cancel()
        return state
    }

    /// Reports that a signature now waits for a touch, and returns what to pass to ``end(_:)``
    /// once it no longer does. The wait is shown after `delay`, if it has not ended by then.
    /// `cancel` runs if the user gives up on it.
    func begin(
        after delay: Duration = .zero,
        cancel: @escaping @Sendable () -> Void,
        _ describe: (UInt64) -> PendingTouch
    ) -> UInt64 {
        let id = nextID
        nextID += 1
        scheduled[id] = Wait(pending: describe(id), cancel: cancel)
        if delay == .zero {
            show(id)
        } else {
            Task {
                try? await Task.sleep(for: delay)
                self.show(id)
            }
        }
        return id
    }

    func end(_ id: UInt64) {
        scheduled[id] = nil
        guard shown?.id == id else { return }
        shown = nil
        changed()
    }

    /// Gives up on the touch with `id`. False when it is not the one being waited for.
    public func cancel(id: UInt64) -> Bool {
        guard let shown, shown.id == id else { return false }
        shown.wait.cancel()
        end(id)
        return true
    }

    private func show(_ id: UInt64) {
        guard let wait = scheduled.removeValue(forKey: id) else { return }
        shown = (id, wait)
        changed()
    }

    private func changed() {
        generation += 1
        let state = state
        for continuation in waiters.values {
            continuation.resume(returning: state)
        }
        waiters = [:]
    }

    private func resume(_ waiter: UUID) {
        waiters.removeValue(forKey: waiter)?.resume(returning: state)
    }
}

/// The answer to one signature request, which is given once: by the card operation when it ends,
/// or sooner by the user giving up on a touch, after which the operation's own answer is dropped.
final class SignatureAnswer: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private var isResolved = false

    init(_ continuation: CheckedContinuation<Data, Error>) {
        self.continuation = continuation
    }

    /// Whether the requester already has its answer, so nothing more should be asked of the user.
    var isGiven: Bool { lock.withLock { isResolved } }

    func resolve(_ result: Result<Data, Error>) {
        let continuation: CheckedContinuation<Data, Error>? = lock.withLock {
            guard !isResolved else { return nil }
            isResolved = true
            defer { self.continuation = nil }
            return self.continuation
        }
        continuation?.resume(with: result)
    }
}
