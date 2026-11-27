import CaykXPC
import DeviceCheck
import Foundation

/// Vouches, with Apple's App Attest, that this `caykd` made a certificate request.
///
/// `caykd` has one App Attest key, made and attested the first time a request is asked for, which
/// needs Apple's servers once. Each request then gets an assertion, which the Mac makes by
/// itself. The key's identifier and attestation are public, so they are kept in `caykd`'s
/// defaults; the private key is the Secure Enclave's.
actor AppAttestor {
    private static let keyIDDefault = "AppAttestKeyID"
    private static let attestationDefault = "AppAttestAttestationObject"

    private let defaults = UserDefaults.standard

    /// The key's identifier and attestation, with an assertion over `clientDataHash`.
    func attestation(over clientDataHash: Data) async throws -> AppAttestation {
        try await waitUntilSupported()
        do {
            return try await assertion(over: clientDataHash, with: try await key())
        } catch DCError.invalidKey {
            // The key went with an earlier install of caykd, so a new one is made, once.
            forgetKey()
            return try await assertion(over: clientDataHash, with: try await key())
        }
    }

    private func assertion(
        over clientDataHash: Data,
        with key: (id: String, attestation: Data)
    ) async throws -> AppAttestation {
        let assertion = try await translating {
            try await DCAppAttestService.shared.generateAssertion(key.id, clientDataHash: clientDataHash)
        }
        return AppAttestation(keyId: key.id, attestationObject: key.attestation, assertionObject: assertion)
    }

    /// The stored key, or a new one, attested by Apple and stored only once that succeeded.
    private func key() async throws -> (id: String, attestation: Data) {
        if let id = defaults.string(forKey: Self.keyIDDefault),
            let attestation = defaults.data(forKey: Self.attestationDefault)
        {
            return (id, attestation)
        }
        return try await translating {
            let id = try await DCAppAttestService.shared.generateKey()
            let attestation = try await DCAppAttestService.shared.attestKey(
                id,
                clientDataHash: AppAttestation.keyAttestationClientDataHash
            )
            self.defaults.set(id, forKey: Self.keyIDDefault)
            self.defaults.set(attestation, forKey: Self.attestationDefault)
            return (id, attestation)
        }
    }

    private func forgetKey() {
        defaults.removeObject(forKey: Self.keyIDDefault)
        defaults.removeObject(forKey: Self.attestationDefault)
    }

    /// App Attest has reported itself unsupported for a second or two after a fresh build was
    /// first started, so no is asked again before it is believed.
    private func waitUntilSupported() async throws {
        for _ in 0..<10 {
            if DCAppAttestService.shared.isSupported { return }
            try await Task.sleep(for: .milliseconds(300))
        }
        throw DaemonError.appAttestUnsupported
    }

    /// Runs `body`, naming the failures the app describes. An invalid key is left for the caller.
    private func translating<Value>(_ body: () async throws -> Value) async throws -> Value {
        do {
            return try await body()
        } catch DCError.featureUnsupported {
            throw DaemonError.appAttestUnsupported
        } catch DCError.serverUnavailable {
            throw DaemonError.appAttestUnreachable
        }
    }
}
