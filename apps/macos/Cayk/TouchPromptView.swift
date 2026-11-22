import AppKit
import CaykXPC
import SwiftUI

/// What the panel shows while a YubiKey holds a signature until it is touched: who asked, in a
/// few lines, and on request everything `caykd` could tell about them and the signature. There is
/// no button to approve with. The touch is the approval.
struct TouchPromptView: View {
    let touch: TouchModel

    var body: some View {
        if let pending = touch.pending {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 12) {
                    Image(systemName: "hand.tap")
                        .font(.system(size: 28))
                        .foregroundStyle(.tint)
                        .frame(width: 34)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Touch your YubiKey to sign")
                            .font(.headline)
                        Text("\(pending.yubiKey) is waiting. \(pending.approval)")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                GroupBox {
                    RequesterSummary(touch: pending)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                if touch.showsDetails {
                    TouchDetails(touch: pending)
                }

                HStack {
                    Button(touch.showsDetails ? "Hide Details" : "Show Details…") {
                        touch.showsDetails.toggle()
                    }
                    .buttonStyle(.borderless)
                    Spacer()
                    Button("Cancel") { touch.cancel() }
                        .help("Refuses the request. The YubiKey goes on blinking for up to 15 seconds.")
                }
            }
            .padding(16)
            .frame(width: touch.showsDetails ? 440 : 380)
            // The panel has no frame of its own, so this draws its body.
            .background(Color(nsColor: .windowBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color(nsColor: .separatorColor))
            }
        }
    }
}

/// The requester in three lines: the program and who signed it, what started it, and a warning
/// when any of them has nobody's name behind it. The card in the menu shows the same.
struct RequesterSummary: View {
    let touch: PendingTouch
    /// The card is narrower and already inside a box, so it sets everything smaller.
    var isCompact = false

    var body: some View {
        VStack(alignment: .leading, spacing: isCompact ? 2 : 8) {
            HStack(alignment: .center, spacing: isCompact ? 5 : 8) {
                Image(systemName: "terminal")
                    .font(isCompact ? .caption : .title3)
                if isCompact {
                    Text(touch.requesterName)
                        .font(.caption.weight(.semibold))
                        .lineLimit(1)
                    signer
                } else {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(touch.requesterName)
                            .font(.headline)
                        if let path = touch.context?.requester?.path {
                            Text(path)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .help(path)
                        }
                    }
                    Spacer()
                    signer
                }
            }
            if let startedBy = touch.startedBy {
                if !isCompact {
                    Divider()
                }
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Text("Started by")
                        .foregroundStyle(.secondary)
                    Text(startedBy)
                        .lineLimit(2)
                }
                .font(.caption)
            }
            if let warning = touch.warning {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle")
                    Text(warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .font(.caption)
                .foregroundStyle(.orange)
            }
        }
    }

    @ViewBuilder
    private var signer: some View {
        if let requester = touch.context?.requester {
            Text(requester.shortSigner)
                .font(.caption)
                .foregroundStyle(requester.isSignedByCertificate ? Color.secondary : Color.orange)
                .lineLimit(1)
        }
    }
}

/// Everything known about the request: the requester's code signature, each process from launchd
/// down to it, and what is being signed with which key.
private struct TouchDetails: View {
    let touch: PendingTouch

    var body: some View {
        if let requester = touch.context?.requester {
            GroupBox("Requested by") {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 4) {
                    row("Program", requester.path ?? "Unknown", monospaced: true)
                    row("Signed by", authority(of: requester), isWarning: !requester.isSignedByCertificate)
                    if let identifier = requester.identifier {
                        row("Identifier", identifier, monospaced: true)
                    }
                    row("Process ID", String(requester.pid), monospaced: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if let processes = touch.context?.processes, processes.count > 1 {
            GroupBox("Process tree") {
                VStack(alignment: .leading, spacing: 6) {
                    // Outermost first, each a level deeper, so the requester comes last.
                    ForEach(Array(processes.reversed().enumerated()), id: \.offset) { depth, process in
                        ProcessRow(process: process, isRequester: depth == processes.count - 1)
                            .padding(.leading, CGFloat(depth) * 12)
                    }
                    Text("macOS identifies the requester. The processes above it are as Cayk found them when it asked.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        GroupBox("Signature") {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 4) {
                row("YubiKey", "\(touch.yubiKey) \(String(touch.serial))")
                row("Key", "\(PIVSlots.number(touch.slot)) · \(touch.slotName) · \(touch.keyType)")
                row("Touch", touch.cachesTouch ? "Stands for 15 seconds" : "Needed for every signature")
                if let fingerprint = touch.context?.keyFingerprint {
                    row("Fingerprint", fingerprint, monospaced: true, isSmall: true)
                }
                if let purpose = touch.purpose {
                    row("Purpose", purpose)
                }
                if let hostKey = touch.context?.hostKeyFingerprint {
                    row("Server key", hostKey, monospaced: true, isSmall: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func authority(of process: RequesterProcess) -> String {
        switch process.signature {
        // No path means it could not be looked up, which says nothing about its signature.
        case .unsigned: process.path == nil ? "Not identified" : "Not signed"
        case .adHoc: "Nobody. It is ad hoc signed, so the identifier is its own claim."
        case .signed(_, let authority): authority
        }
    }

    private func row(_ label: String, _ value: String, monospaced: Bool = false, isSmall: Bool = false, isWarning: Bool = false) -> some View {
        GridRow {
            Text(label)
                .foregroundStyle(.secondary)
            Text(value)
                .font(isSmall ? .caption : .body)
                .monospaced(monospaced)
                .foregroundStyle(isWarning ? Color.orange : Color.primary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// One process of the tree: its name and process ID, who signed it, and where it is on disk.
private struct ProcessRow: View {
    let process: RequesterProcess
    let isRequester: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(process.name)
                    .fontWeight(isRequester ? .semibold : .regular)
                    .lineLimit(1)
                Text(String(process.pid))
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Spacer()
                Text(signature)
                    .font(.caption)
                    .foregroundStyle(process.isSignedByCertificate ? Color.secondary : Color.orange)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .help(process.identifier ?? "")
            }
            if let path = process.path {
                Text(path)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(path)
            }
        }
    }

    private var signature: String {
        switch process.signature {
        // No path means it could not be looked up, which says nothing about its signature.
        case .unsigned: process.path == nil ? "Not identified" : "Not signed"
        case .adHoc(let identifier): "Ad hoc · \(identifier)"
        case .signed: process.shortAuthority ?? ""
        }
    }
}

/// The panel itself: above every window, on every Space, and never the key window, so it takes no
/// keystroke meant for whatever started the signature.
@MainActor
final class TouchPanelController {
    private var panel: NSPanel?
    /// Where the middle of the panel's top edge stays while details open and close under it.
    private var topCenter = NSPoint.zero
    /// The size the panel was last placed at, which tells a drag from a move that came of resizing.
    private var placedSize = NSSize.zero
    private var observers: [NSObjectProtocol] = []

    func show(_ touch: TouchModel) {
        if panel == nil {
            panel = makePanel(touch)
        }
        panel?.orderFrontRegardless()
    }

    func close() {
        observers.forEach(NotificationCenter.default.removeObserver)
        observers = []
        panel?.orderOut(nil)
        panel = nil
    }

    private func makePanel(_ touch: TouchModel) -> NSPanel {
        let hosting = NSHostingView(rootView: TouchPromptView(touch: touch))
        // The view's size is the window's, which changes when details are shown. The panel is
        // borderless: a hidden title bar still adds its height to a window sized by its content.
        hosting.sizingOptions = [.minSize, .maxSize]

        let panel = NSPanel(
            contentRect: NSRect(origin: .zero, size: hosting.fittingSize),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.contentView = hosting
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.isMovableByWindowBackground = true
        panel.isFloatingPanel = true
        // Above the menu bar's own windows, Cayk's menu among them, which opens in the same corner.
        panel.level = .popUpMenu
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isReleasedWhenClosed = false

        // Under the middle of the menu bar, on the screen the pointer is on: the right corner is
        // where notifications and Cayk's own menu appear, and the panel would cover them.
        let screen = NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main
        let visible = screen?.visibleFrame ?? .zero
        topCenter = NSPoint(x: visible.midX, y: visible.maxY - 12)
        place(panel)

        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: NSWindow.didResizeNotification, object: panel, queue: .main) { [weak self, weak panel] _ in
                MainActor.assumeIsolated {
                    guard let self, let panel else { return }
                    self.place(panel)
                }
            },
            // Dragged somewhere else, it stays there.
            center.addObserver(forName: NSWindow.didMoveNotification, object: panel, queue: .main) { [weak self, weak panel] _ in
                MainActor.assumeIsolated {
                    guard let self, let panel, panel.frame.size == self.placedSize else { return }
                    self.topCenter = NSPoint(x: panel.frame.midX, y: panel.frame.maxY)
                }
            },
        ]
        return panel
    }

    private func place(_ panel: NSPanel) {
        let origin = NSPoint(x: (topCenter.x - panel.frame.width / 2).rounded(), y: topCenter.y - panel.frame.height)
        if origin != panel.frame.origin {
            panel.setFrameOrigin(origin)
        }
        placedSize = panel.frame.size
    }
}
