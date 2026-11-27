import CPKCS11
import Foundation

private let ckrOK: CK_RV = 0x00
private let ckrSlotIDInvalid: CK_RV = 0x03
private let ckrGeneralError: CK_RV = 0x05
private let ckrArgumentsBad: CK_RV = 0x07
private let ckrAttributeTypeInvalid: CK_RV = 0x12
private let ckrDeviceRemoved: CK_RV = 0x32
private let ckrFunctionCanceled: CK_RV = 0x50
private let ckrFunctionNotSupported: CK_RV = 0x54
private let ckrKeyHandleInvalid: CK_RV = 0x60
private let ckrMechanismInvalid: CK_RV = 0x70
private let ckrObjectHandleInvalid: CK_RV = 0x82
private let ckrOperationActive: CK_RV = 0x90
private let ckrOperationNotInitialized: CK_RV = 0x91
private let ckrBufferTooSmall: CK_RV = 0x150
private let ckrCryptokiNotInitialized: CK_RV = 0x190
private let ckrCryptokiAlreadyInitialized: CK_RV = 0x191

private let ckaClass: CK_ATTRIBUTE_TYPE = 0x000
private let ckaToken: CK_ATTRIBUTE_TYPE = 0x001
private let ckaPrivate: CK_ATTRIBUTE_TYPE = 0x002
private let ckaLabel: CK_ATTRIBUTE_TYPE = 0x003
private let ckaKeyType: CK_ATTRIBUTE_TYPE = 0x100
private let ckaID: CK_ATTRIBUTE_TYPE = 0x102
private let ckaSensitive: CK_ATTRIBUTE_TYPE = 0x103
private let ckaDecrypt: CK_ATTRIBUTE_TYPE = 0x105
private let ckaSign: CK_ATTRIBUTE_TYPE = 0x108
private let ckaVerify: CK_ATTRIBUTE_TYPE = 0x10A
private let ckaModulus: CK_ATTRIBUTE_TYPE = 0x120
private let ckaModulusBits: CK_ATTRIBUTE_TYPE = 0x121
private let ckaPublicExponent: CK_ATTRIBUTE_TYPE = 0x122
private let ckaExtractable: CK_ATTRIBUTE_TYPE = 0x162
private let ckaECParams: CK_ATTRIBUTE_TYPE = 0x180
private let ckaECPoint: CK_ATTRIBUTE_TYPE = 0x181
private let ckaAlwaysAuthenticate: CK_ATTRIBUTE_TYPE = 0x202

private let ckoPublicKey: CK_ULONG = 2
private let ckoPrivateKey: CK_ULONG = 3
private let ckkRSA: CK_ULONG = 0
private let ckkEC: CK_ULONG = 3

private let ckmRSAPKCS: CK_MECHANISM_TYPE = 0x0001
private let ckmECDSA: CK_MECHANISM_TYPE = 0x1041
private let ckfSign: CK_FLAGS = 0x800
private let ckfHardware: CK_FLAGS = 0x001

private let ckfTokenPresent: CK_FLAGS = 0x01
private let ckfRemovableDevice: CK_FLAGS = 0x02
private let ckfHardwareSlot: CK_FLAGS = 0x04
private let ckfTokenInitialized: CK_FLAGS = 0x400
private let ckfSerialSession: CK_FLAGS = 0x04

/// The state behind the module's C ABI.
///
/// There is one slot holding every key from every paired YubiKey. The token never asks for a login:
/// clients would otherwise prompt for a PIN, while `caykd` authorizes each use itself.
public final class PKCS11Module: @unchecked Sendable {
    public static let shared = PKCS11Module()

    private static let slotID: CK_SLOT_ID = 1
    private static let sessionHandle: CK_SESSION_HANDLE = 1

    private let lock = NSRecursiveLock()
    private var source: KeySource = DaemonKeySource()
    private var isInitialized = false

    /// Handles stay valid for the life of the process: a key's private object is `base + 1`.
    private var baseHandles: [Data: CK_OBJECT_HANDLE] = [:]
    private var nextBaseHandle: CK_OBJECT_HANDLE = 2

    private var knownKeys: [CK_OBJECT_HANDLE: ModuleKey] = [:]
    private var pendingResults: [CK_OBJECT_HANDLE]?
    private var signingKey: ModuleKey?

    init() {}

    /// Replaces where keys come from. The default is `caykd`.
    public func use(_ source: KeySource) {
        lock.withLock { self.source = source }
    }

    /// The table returned by `C_GetFunctionList`. Built once and never written again.
    public nonisolated(unsafe) static let functionList: UnsafeMutablePointer<CK_FUNCTION_LIST> = {
        let list = UnsafeMutablePointer<CK_FUNCTION_LIST>.allocate(capacity: 1)

        // Every entry after the version is a function pointer of the same size.
        let unsupported: CK_UNSUPPORTED = { 0x54 }
        let raw = UnsafeMutableRawPointer(list)
        let firstEntry = MemoryLayout<CK_FUNCTION_LIST>.offset(of: \.C_Initialize)!
        let entries = (MemoryLayout<CK_FUNCTION_LIST>.size - firstEntry) / MemoryLayout<CK_UNSUPPORTED>.size
        for index in 0..<entries {
            (raw + firstEntry).assumingMemoryBound(to: CK_UNSUPPORTED?.self)[index] = unsupported
        }

        list.pointee.version = CK_VERSION(major: 2, minor: 40)
        list.pointee.C_Initialize = { _ in shared.initialize() }
        list.pointee.C_Finalize = { _ in shared.finalize() }
        list.pointee.C_GetInfo = { shared.getInfo($0) }
        list.pointee.C_GetFunctionList = { output in
            guard let output else { return ckrArgumentsBad }
            output.pointee = PKCS11Module.functionList
            return ckrOK
        }
        list.pointee.C_GetSlotList = { shared.getSlotList($1, $2) }
        list.pointee.C_GetSlotInfo = { shared.getSlotInfo($0, $1) }
        list.pointee.C_GetTokenInfo = { shared.getTokenInfo($0, $1) }
        list.pointee.C_GetMechanismList = { shared.getMechanismList($0, $1, $2) }
        list.pointee.C_GetMechanismInfo = { shared.getMechanismInfo($0, $1, $2) }
        list.pointee.C_OpenSession = { slot, _, _, _, session in shared.openSession(slot, session) }
        list.pointee.C_CloseSession = { _ in shared.resetOperations() }
        list.pointee.C_CloseAllSessions = { _ in shared.resetOperations() }
        list.pointee.C_GetSessionInfo = { shared.getSessionInfo($1) }
        list.pointee.C_Login = { _, _, _, _ in ckrOK }
        list.pointee.C_Logout = { _ in ckrOK }
        list.pointee.C_GetAttributeValue = { shared.getAttributeValue($1, $2, $3) }
        list.pointee.C_FindObjectsInit = { shared.findObjectsInit($1, $2) }
        list.pointee.C_FindObjects = { shared.findObjects($1, $2, $3) }
        list.pointee.C_FindObjectsFinal = { _ in shared.findObjectsFinal() }
        list.pointee.C_SignInit = { shared.signInit($1, $2) }
        list.pointee.C_Sign = { shared.sign($1, $2, $3, $4) }
        return list
    }()

    private func initialize() -> CK_RV {
        lock.withLock {
            guard !isInitialized else { return ckrCryptokiAlreadyInitialized }
            isInitialized = true
            return ckrOK
        }
    }

    private func finalize() -> CK_RV {
        lock.withLock {
            guard isInitialized else { return ckrCryptokiNotInitialized }
            isInitialized = false
            knownKeys = [:]
            pendingResults = nil
            signingKey = nil
            return ckrOK
        }
    }

    private func getInfo(_ info: UnsafeMutablePointer<CK_INFO>?) -> CK_RV {
        guard let info else { return ckrArgumentsBad }
        var result = CK_INFO()
        result.cryptokiVersion = CK_VERSION(major: 2, minor: 40)
        result.libraryVersion = CK_VERSION(major: 0, minor: 1)
        Self.pad("Cayk", into: &result.manufacturerID)
        Self.pad("Cayk YubiKey PIV", into: &result.libraryDescription)
        info.pointee = result
        return ckrOK
    }

    private func getSlotList(_ list: UnsafeMutablePointer<CK_SLOT_ID>?, _ count: UnsafeMutablePointer<CK_ULONG>?)
        -> CK_RV
    {
        guard let count else { return ckrArgumentsBad }
        defer { count.pointee = 1 }
        guard let list else { return ckrOK }
        guard count.pointee >= 1 else { return ckrBufferTooSmall }
        list.pointee = Self.slotID
        return ckrOK
    }

    private func getSlotInfo(_ slot: CK_SLOT_ID, _ info: UnsafeMutablePointer<CK_SLOT_INFO>?) -> CK_RV {
        guard slot == Self.slotID else { return ckrSlotIDInvalid }
        guard let info else { return ckrArgumentsBad }
        var result = CK_SLOT_INFO()
        Self.pad("Cayk", into: &result.slotDescription)
        Self.pad("Cayk", into: &result.manufacturerID)
        result.flags = ckfTokenPresent | ckfRemovableDevice | ckfHardwareSlot
        info.pointee = result
        return ckrOK
    }

    private func getTokenInfo(_ slot: CK_SLOT_ID, _ info: UnsafeMutablePointer<CK_TOKEN_INFO>?) -> CK_RV {
        guard slot == Self.slotID else { return ckrSlotIDInvalid }
        guard let info else { return ckrArgumentsBad }
        var result = CK_TOKEN_INFO()
        Self.pad("Cayk", into: &result.label)
        Self.pad("Cayk", into: &result.manufacturerID)
        Self.pad("YubiKey PIV", into: &result.model)
        Self.pad("0", into: &result.serialNumber)
        Self.pad("", into: &result.utcTime)
        result.flags = ckfTokenInitialized
        info.pointee = result
        return ckrOK
    }

    private func getMechanismList(
        _ slot: CK_SLOT_ID,
        _ list: UnsafeMutablePointer<CK_MECHANISM_TYPE>?,
        _ count: UnsafeMutablePointer<CK_ULONG>?
    ) -> CK_RV {
        guard slot == Self.slotID else { return ckrSlotIDInvalid }
        guard let count else { return ckrArgumentsBad }
        defer { count.pointee = 2 }
        guard let list else { return ckrOK }
        guard count.pointee >= 2 else { return ckrBufferTooSmall }
        list[0] = ckmRSAPKCS
        list[1] = ckmECDSA
        return ckrOK
    }

    private func getMechanismInfo(
        _ slot: CK_SLOT_ID,
        _ type: CK_MECHANISM_TYPE,
        _ info: UnsafeMutablePointer<CK_MECHANISM_INFO>?
    ) -> CK_RV {
        guard slot == Self.slotID else { return ckrSlotIDInvalid }
        guard let info else { return ckrArgumentsBad }
        switch type {
        case ckmRSAPKCS:
            info.pointee = CK_MECHANISM_INFO(ulMinKeySize: 2048, ulMaxKeySize: 4096, flags: ckfHardware | ckfSign)
        case ckmECDSA:
            info.pointee = CK_MECHANISM_INFO(ulMinKeySize: 256, ulMaxKeySize: 384, flags: ckfHardware | ckfSign)
        default:
            return ckrMechanismInvalid
        }
        return ckrOK
    }

    private func openSession(_ slot: CK_SLOT_ID, _ session: UnsafeMutablePointer<CK_SESSION_HANDLE>?) -> CK_RV {
        guard slot == Self.slotID else { return ckrSlotIDInvalid }
        guard let session else { return ckrArgumentsBad }
        session.pointee = Self.sessionHandle
        return ckrOK
    }

    private func getSessionInfo(_ info: UnsafeMutablePointer<CK_SESSION_INFO>?) -> CK_RV {
        guard let info else { return ckrArgumentsBad }
        info.pointee = CK_SESSION_INFO(slotID: Self.slotID, state: 0, flags: ckfSerialSession, ulDeviceError: 0)
        return ckrOK
    }

    private func resetOperations() -> CK_RV {
        lock.withLock {
            pendingResults = nil
            signingKey = nil
            return ckrOK
        }
    }

    private func getAttributeValue(
        _ object: CK_OBJECT_HANDLE,
        _ template: UnsafeMutablePointer<CK_ATTRIBUTE>?,
        _ count: CK_ULONG
    ) -> CK_RV {
        lock.withLock {
            guard let template else { return ckrArgumentsBad }
            guard let key = knownKeys[object] else { return ckrObjectHandleInvalid }

            var result = ckrOK
            for index in 0..<Int(count) {
                guard let value = Self.attribute(template[index].type, of: key, handle: object) else {
                    template[index].ulValueLen = CK_ULONG.max
                    result = ckrAttributeTypeInvalid
                    continue
                }
                if let output = template[index].pValue {
                    guard template[index].ulValueLen >= value.count else {
                        template[index].ulValueLen = CK_ULONG.max
                        result = ckrBufferTooSmall
                        continue
                    }
                    value.copyBytes(to: output.assumingMemoryBound(to: UInt8.self), count: value.count)
                }
                template[index].ulValueLen = CK_ULONG(value.count)
            }
            return result
        }
    }

    private func findObjectsInit(_ template: UnsafeMutablePointer<CK_ATTRIBUTE>?, _ count: CK_ULONG) -> CK_RV {
        lock.withLock {
            guard pendingResults == nil else { return ckrOperationActive }
            guard let keys = try? source.keys() else { return ckrGeneralError }

            knownKeys = [:]
            var matches: [CK_OBJECT_HANDLE] = []
            // A key can appear once per keychain item that refers to it.
            var seen = Set<Data>()
            for key in keys where seen.insert(key.id).inserted {
                let base = baseHandle(for: key)
                for handle in [base, base + 1] {
                    knownKeys[handle] = key
                    if Self.matches(template, count, key, handle) {
                        matches.append(handle)
                    }
                }
            }
            pendingResults = matches
            return ckrOK
        }
    }

    private func findObjects(
        _ objects: UnsafeMutablePointer<CK_OBJECT_HANDLE>?,
        _ capacity: CK_ULONG,
        _ count: UnsafeMutablePointer<CK_ULONG>?
    ) -> CK_RV {
        lock.withLock {
            guard let objects, let count else { return ckrArgumentsBad }
            guard var remaining = pendingResults else { return ckrOperationNotInitialized }

            let returned = remaining.prefix(Int(capacity))
            for (index, handle) in returned.enumerated() {
                objects[index] = handle
            }
            count.pointee = CK_ULONG(returned.count)
            remaining.removeFirst(returned.count)
            pendingResults = remaining
            return ckrOK
        }
    }

    private func findObjectsFinal() -> CK_RV {
        lock.withLock {
            guard pendingResults != nil else { return ckrOperationNotInitialized }
            pendingResults = nil
            return ckrOK
        }
    }

    private func signInit(_ mechanism: UnsafeMutablePointer<CK_MECHANISM>?, _ handle: CK_OBJECT_HANDLE) -> CK_RV {
        lock.withLock {
            guard let mechanism else { return ckrArgumentsBad }
            guard signingKey == nil else { return ckrOperationActive }
            guard let key = knownKeys[handle], Self.isPrivate(handle) else { return ckrKeyHandleInvalid }

            switch (mechanism.pointee.mechanism, key.publicKey) {
            case (ckmECDSA, .ec), (ckmRSAPKCS, .rsa):
                signingKey = key
                return ckrOK
            default:
                return ckrMechanismInvalid
            }
        }
    }

    private func sign(
        _ data: UnsafeMutablePointer<CK_BYTE>?,
        _ length: CK_ULONG,
        _ signature: UnsafeMutablePointer<CK_BYTE>?,
        _ signatureLength: UnsafeMutablePointer<CK_ULONG>?
    ) -> CK_RV {
        lock.withLock {
            guard let signatureLength, data != nil || length == 0 else { return ckrArgumentsBad }
            guard let key = signingKey else { return ckrOperationNotInitialized }

            // Both of these leave the operation active, as the standard requires of a size query.
            let needed = CK_ULONG(key.signatureLength)
            guard let signature else {
                signatureLength.pointee = needed
                return ckrOK
            }
            guard signatureLength.pointee >= needed else {
                signatureLength.pointee = needed
                return ckrBufferTooSmall
            }

            signingKey = nil
            do {
                let input = Data(bytes: data!, count: Int(length))
                let result = try source.sign(input, keyID: key.id)
                guard result.count <= Int(needed) else { return ckrGeneralError }
                result.copyBytes(to: signature, count: result.count)
                signatureLength.pointee = CK_ULONG(result.count)
                return ckrOK
            } catch KeySourceError.keyNotFound {
                return ckrDeviceRemoved
            } catch KeySourceError.canceledByUser {
                return ckrFunctionCanceled
            } catch {
                return ckrGeneralError
            }
        }
    }

    private func baseHandle(for key: ModuleKey) -> CK_OBJECT_HANDLE {
        if let base = baseHandles[key.id] {
            return base
        }
        let base = nextBaseHandle
        baseHandles[key.id] = base
        nextBaseHandle += 2
        return base
    }

    private static func isPrivate(_ handle: CK_OBJECT_HANDLE) -> Bool {
        handle % 2 == 1
    }

    private static func matches(
        _ template: UnsafeMutablePointer<CK_ATTRIBUTE>?,
        _ count: CK_ULONG,
        _ key: ModuleKey,
        _ handle: CK_OBJECT_HANDLE
    ) -> Bool {
        (0..<Int(count)).allSatisfy { index in
            guard let wanted = template?[index], let value = attribute(wanted.type, of: key, handle: handle)
            else { return false }
            guard value.count == Int(wanted.ulValueLen), let bytes = wanted.pValue else { return false }
            return value == Data(bytes: bytes, count: value.count)
        }
    }

    private static func attribute(_ type: CK_ATTRIBUTE_TYPE, of key: ModuleKey, handle: CK_OBJECT_HANDLE) -> Data? {
        let isPrivate = isPrivate(handle)

        switch (type, key.publicKey) {
        case (ckaClass, _): return encode(isPrivate ? ckoPrivateKey : ckoPublicKey)
        case (ckaToken, _): return encode(true)
        case (ckaPrivate, _), (ckaSign, _), (ckaSensitive, _): return encode(isPrivate)
        case (ckaVerify, _): return encode(!isPrivate)
        case (ckaDecrypt, _), (ckaExtractable, _), (ckaAlwaysAuthenticate, _): return encode(false)
        case (ckaLabel, _): return Data(key.label.utf8)
        case (ckaID, _): return key.id
        case (ckaKeyType, .ec): return encode(ckkEC)
        case (ckaKeyType, .rsa): return encode(ckkRSA)
        case (ckaECParams, .ec(let point)): return ECCurve(pointLength: point.count)?.parameters
        case (ckaECPoint, .ec(let point)) where !isPrivate: return ECCurve.encodedPoint(point)
        case (ckaModulus, .rsa(let modulus, _)): return modulus
        case (ckaModulusBits, .rsa(let modulus, _)): return encode(CK_ULONG(modulus.count * 8))
        case (ckaPublicExponent, .rsa(_, let exponent)): return exponent
        default: return nil
        }
    }

    private static func encode(_ value: CK_ULONG) -> Data {
        withUnsafeBytes(of: value) { Data($0) }
    }

    private static func encode(_ value: Bool) -> Data {
        Data([value ? 1 : 0])
    }

    /// Fills a fixed-width PKCS#11 string field, which is space padded rather than terminated.
    private static func pad<Field>(_ text: String, into field: inout Field) {
        withUnsafeMutableBytes(of: &field) { buffer in
            buffer.initializeMemory(as: UInt8.self, repeating: 0x20)
            buffer.copyBytes(from: text.utf8.prefix(buffer.count))
        }
    }
}
