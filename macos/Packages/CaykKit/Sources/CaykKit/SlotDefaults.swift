import CaykXPC
import YubiKit

/// The PIN and touch policies of a key, which a YubiKey fixes when the key is generated.
public struct SlotPolicy: Equatable, Sendable {
    public let pin: PIV.PinPolicy
    public let touch: PIV.TouchPolicy

    public init(pin: PIV.PinPolicy, touch: PIV.TouchPolicy) {
        self.pin = pin
        self.touch = touch
    }
}

extension PIV.Slot {
    /// The policies Cayk gives a key it generates in this slot, by what the slot is for. See
    /// ``PIVSlots/defaultPolicies(_:)``, which the app shows them from.
    public var generationPolicy: SlotPolicy {
        let defaults = PIVSlots.defaultPolicies(rawValue)
        return SlotPolicy(pin: PIV.PinPolicy(defaults.pin), touch: PIV.TouchPolicy(defaults.touch))
    }

    /// The slot as an SSH key's comment names it: its PIV name and its number,
    /// "Authentication 9A". A retired slot's name already ends in its number.
    var commentName: String {
        PIVSlots.commentName(rawValue)
    }
}

extension PIV.PinPolicy {
    init(_ policy: SlotSummary.PINPolicy) {
        self =
            switch policy {
            case .defaultPolicy: .defaultPolicy
            case .never: .never
            case .once: .once
            case .always: .always
            case .matchOnce: .matchOnce
            case .matchAlways: .matchAlways
            }
    }
}

extension PIV.TouchPolicy {
    init(_ policy: SlotSummary.TouchPolicy) {
        self =
            switch policy {
            case .defaultPolicy: .defaultPolicy
            case .never: .never
            case .always: .always
            case .cached: .cached
            }
    }
}
