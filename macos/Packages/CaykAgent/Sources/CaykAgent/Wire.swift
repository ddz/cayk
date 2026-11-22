import Foundation

/// A message that does not follow the SSH wire format, RFC 4251 section 5.
public enum WireError: Error, Equatable, Sendable {
    case truncated
    case malformed(String)
    case trailingData
}

/// Reads the SSH wire format from a message.
public struct WireReader {
    private let data: Data
    private var index: Data.Index

    public init(_ data: Data) {
        self.data = data
        index = data.startIndex
    }

    public var isAtEnd: Bool { index == data.endIndex }
    public var remainingCount: Int { data.endIndex - index }

    public mutating func byte() throws -> UInt8 {
        guard remainingCount >= 1 else { throw WireError.truncated }
        defer { index += 1 }
        return data[index]
    }

    public mutating func bool() throws -> Bool {
        try byte() != 0
    }

    /// How much of the message has been read.
    public var offset: Int { index - data.startIndex }

    public mutating func uint32() throws -> UInt32 {
        try bytes(4).reduce(0) { $0 << 8 | UInt32($1) }
    }

    public mutating func uint64() throws -> UInt64 {
        try bytes(8).reduce(0) { $0 << 8 | UInt64($1) }
    }

    public mutating func bytes(_ count: Int) throws -> Data {
        guard count >= 0, remainingCount >= count else { throw WireError.truncated }
        defer { index += count }
        return Data(data[index..<index + count])
    }

    public mutating func string() throws -> Data {
        let length = try uint32()
        guard length <= UInt32(clamping: remainingCount) else { throw WireError.truncated }
        return try bytes(Int(length))
    }

    public mutating func text() throws -> String {
        guard let text = String(data: try string(), encoding: .utf8) else {
            throw WireError.malformed("string is not UTF-8")
        }
        return text
    }

    /// A non-negative multiple-precision integer, as its big-endian magnitude without leading zeros.
    public mutating func mpint() throws -> Data {
        let value = try string()
        if let first = value.first, first & 0x80 != 0 { throw WireError.malformed("negative mpint") }
        return Data(value.drop { $0 == 0 })
    }

    /// Everything that is left.
    public mutating func rest() -> Data {
        defer { index = data.endIndex }
        return Data(data[index...])
    }

    /// Fails unless the whole message was read.
    public func finish() throws {
        guard isAtEnd else { throw WireError.trailingData }
    }
}

/// Writes the SSH wire format.
public struct WireWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func byte(_ value: UInt8) {
        data.append(value)
    }

    public mutating func bool(_ value: Bool) {
        byte(value ? 1 : 0)
    }

    public mutating func uint32(_ value: UInt32) {
        data.append(contentsOf: (0..<4).map { UInt8(truncatingIfNeeded: value >> (24 - 8 * $0)) })
    }

    public mutating func uint64(_ value: UInt64) {
        data.append(contentsOf: (0..<8).map { UInt8(truncatingIfNeeded: value >> (56 - 8 * $0)) })
    }

    public mutating func string(_ value: Data) {
        uint32(UInt32(value.count))
        data.append(value)
    }

    public mutating func text(_ value: String) {
        string(Data(value.utf8))
    }

    /// Writes a non-negative integer from its big-endian magnitude.
    public mutating func mpint(_ magnitude: Data) {
        let digits = magnitude.drop { $0 == 0 }
        if let first = digits.first, first & 0x80 != 0 {
            string(Data([0]) + digits)
        } else {
            string(Data(digits))
        }
    }

    public mutating func raw(_ value: Data) {
        data.append(value)
    }
}
