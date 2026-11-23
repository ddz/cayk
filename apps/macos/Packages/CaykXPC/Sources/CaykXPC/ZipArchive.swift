import Foundation

/// Writes a zip archive of a few small files, stored without compression.
///
/// Enough of the format (PKWARE's APPNOTE) for `unzip`, Archive Utility and every zip library to
/// read: no compression, no encryption, no Zip64, so at most 65,535 files and 4 GB.
public struct ZipArchive {
    private struct Entry {
        let name: Data
        let crc: UInt32
        let size: UInt32
        let offset: UInt32
    }

    private var entries: [Entry] = []
    private var body = Data()
    private let time: UInt16
    private let date: UInt16

    private static let versionNeeded: UInt16 = 10
    /// Made on Unix, by version 3.0 of the format, so the external attributes are a file mode.
    private static let versionMadeBy: UInt16 = 0x031E
    /// Names are UTF-8.
    private static let flags: UInt16 = 0x0800
    private static let stored: UInt16 = 0
    /// A regular file, readable by all and writable by its owner.
    private static let mode: UInt32 = 0o100644 << 16

    /// Every file in the archive is dated `modified`, to the two seconds the format keeps.
    public init(modified: Date = .now) {
        let parts = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute, .second], from: modified)
        // The format's dates begin in 1980 and end in 2107.
        let year = min(max((parts.year ?? 1980) - 1980, 0), 127)
        date = UInt16(year << 9 | (parts.month ?? 1) << 5 | (parts.day ?? 1))
        time = UInt16((parts.hour ?? 0) << 11 | (parts.minute ?? 0) << 5 | (parts.second ?? 0) / 2)
    }

    public mutating func add(_ contents: Data, named name: String) {
        let entry = Entry(
            name: Data(name.utf8),
            crc: Self.crc32(contents),
            size: UInt32(contents.count),
            offset: UInt32(body.count)
        )
        body += Self.uint32(0x0403_4B50)
        body += Self.uint16(Self.versionNeeded) + Self.uint16(Self.flags) + Self.uint16(Self.stored)
        body += Self.uint16(time) + Self.uint16(date)
        body += Self.uint32(entry.crc) + Self.uint32(entry.size) + Self.uint32(entry.size)
        body += Self.uint16(UInt16(entry.name.count)) + Self.uint16(0)
        body += entry.name
        body += contents
        entries.append(entry)
    }

    /// The archive: the files, then the directory of them.
    public var data: Data {
        var directory = Data()
        for entry in entries {
            directory += Self.uint32(0x0201_4B50)
            directory += Self.uint16(Self.versionMadeBy) + Self.uint16(Self.versionNeeded)
            directory += Self.uint16(Self.flags) + Self.uint16(Self.stored)
            directory += Self.uint16(time) + Self.uint16(date)
            directory += Self.uint32(entry.crc) + Self.uint32(entry.size) + Self.uint32(entry.size)
            // No extra field, no comment, on disk 0, with no internal attributes.
            directory += Self.uint16(UInt16(entry.name.count)) + Self.uint16(0) + Self.uint16(0)
            directory += Self.uint16(0) + Self.uint16(0)
            directory += Self.uint32(Self.mode) + Self.uint32(entry.offset)
            directory += entry.name
        }
        var end = Self.uint32(0x0605_4B50)
        end += Self.uint16(0) + Self.uint16(0)
        end += Self.uint16(UInt16(entries.count)) + Self.uint16(UInt16(entries.count))
        end += Self.uint32(UInt32(directory.count)) + Self.uint32(UInt32(body.count))
        end += Self.uint16(0)
        return body + directory + end
    }

    private static func uint16(_ value: UInt16) -> Data {
        withUnsafeBytes(of: value.littleEndian) { Data($0) }
    }

    private static func uint32(_ value: UInt32) -> Data {
        withUnsafeBytes(of: value.littleEndian) { Data($0) }
    }

    /// CRC-32 as zip, gzip and PNG compute it.
    static func crc32(_ data: Data) -> UInt32 {
        ~data.reduce(~UInt32(0)) { crc, byte in table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8) }
    }

    private static let table: [UInt32] = (0..<256).map { index in
        (0..<8).reduce(UInt32(index)) { value, _ in value & 1 == 1 ? 0xEDB8_8320 ^ (value >> 1) : value >> 1 }
    }
}
