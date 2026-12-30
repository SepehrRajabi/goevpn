// GoeVPN menu bar app. All the work happens in the bundled `goevpn` command
// and the root helper; this only shows their state and starts them.
//
// Built for macOS 12 with a toolchain that has no Intel concurrency libraries,
// so: no async/await.
import AppKit

struct Status: Decodable {
    var state: String
    var expires_at: Double?
    var addresses: [String]?
    var error: String?
    var helper_version: String?
}

struct Event: Decodable {
    var event: String
    var message: String?
    var url: String?
    var code: String?
    var status: Status?
}

/// A running `goevpn` command whose JSON lines arrive on the main queue.
final class Command {
    private let process = Process()
    private let input = Pipe()
    private var buffer = Data()

    init?(_ args: [String], onEvent: @escaping (Event) -> Void, onExit: @escaping () -> Void) {
        process.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/goevpn")
        process.arguments = args
        let output = Pipe()
        process.standardOutput = output
        process.standardInput = input
        process.standardError = FileHandle.nullDevice
        output.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            DispatchQueue.main.async {
                // End of output, not termination, is what guarantees that
                // every event has been seen.
                if data.isEmpty { onExit(); return }
                self.buffer.append(data)
                while let nl = self.buffer.firstIndex(of: 10) {
                    let line = self.buffer[self.buffer.startIndex..<nl]
                    if let e = try? JSONDecoder().decode(Event.self, from: line) { onEvent(e) }
                    self.buffer.removeSubrange(self.buffer.startIndex...nl)
                }
            }
        }
        do { try process.run() } catch { return nil }
    }

    func cancel() { if process.isRunning { process.terminate() } }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var item: NSStatusItem!    // made after launch: before that, older systems abort
    private let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"

    private var watcher: Command?
    private var action: Command?       // connect, disconnect or logout in progress
    private var actionText = ""
    private var loginURL: URL?
    private var lastError: String?
    private var status: Status?        // nil: the background service is missing
    private var knowsStatus = false
    private var quitting = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.delegate = self
        menu.autoenablesItems = false
        item.menu = menu
        updateIcon()
        watch()
    }

    // MARK: State

    private func watch() {
        watcher = Command(["watch"], onEvent: { [weak self] in self?.statusChanged($0) }, onExit: { [weak self] in
            self?.watcher = nil
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { if self?.quitting == false { self?.watch() } }
        })
    }

    private func statusChanged(_ e: Event) {
        let firstTime = !knowsStatus
        let before = status?.state
        if e.event == "status" {
            status = e.status
        } else if e.code == "no_helper" {
            status = nil
        } else {
            return // a hiccup; the next poll will tell
        }
        knowsStatus = true
        updateIcon()
        if firstTime && status == nil { later { self.welcome() } }
        if status?.state == "expired" && before != nil && before != "expired" && action == nil {
            later {
                if self.ask("Your VPN session has ended.", "The university limits how long a login lasts. Log in again to reconnect.", "Connect", "Not Now") {
                    self.connect()
                }
            }
        }
    }

    private var isUp: Bool { ["connected", "reconnecting"].contains(status?.state ?? "") }

    private var minutesLeft: Int? {
        guard isUp, let t = status?.expires_at, t > 0 else { return nil }
        return max(0, Int(Date(timeIntervalSince1970: t).timeIntervalSinceNow / 60))
    }

    private var headline: String {
        if action != nil { return actionText }
        guard knowsStatus else { return "Starting…" }
        switch status?.state {
        case nil: return "Setup needed"
        case "connected": return "Connected"
        case "reconnecting": return "Reconnecting…"
        case "connecting": return "Connecting…"
        case "expired": return "Session ended"
        default: return "Not connected"
        }
    }

    private func updateIcon() {
        let symbol: String
        if action != nil || status?.state == "connecting" {
            symbol = "ellipsis.circle"
        } else if status?.state == "connected" {
            symbol = (minutesLeft ?? 999) < 30 ? "exclamationmark.shield" : "lock.shield.fill"
        } else if status?.state == "reconnecting" {
            symbol = "exclamationmark.shield"
        } else {
            symbol = "shield.slash"
        }
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "GoeVPN: \(headline)")
        image?.isTemplate = true
        item.button?.image = image
        item.button?.toolTip = "GoeVPN: \(headline)"
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        updateIcon()
        menu.removeAllItems()
        func info(_ s: String) {
            let i = menu.addItem(withTitle: s, action: nil, keyEquivalent: "")
            i.isEnabled = false
        }
        func button(_ s: String, _ a: Selector, _ key: String = "") {
            menu.addItem(withTitle: s, action: a, keyEquivalent: key).target = self
        }
        info(headline)
        if action == nil, let m = minutesLeft, let t = status?.expires_at {
            let f = DateFormatter()
            f.timeStyle = .short
            let left = m >= 60 ? "\(m / 60) h \(m % 60) min" : "\(m) min"
            info("Login valid until \(f.string(from: Date(timeIntervalSince1970: t))) (\(left) left)")
        }
        if action == nil, isUp, let a = status?.addresses?.first { info("Address: \(a)") }
        if action == nil, let e = status?.error ?? lastError {
            info(e.count > 80 ? String(e.prefix(80)) + "…" : e)
        }
        menu.addItem(.separator())
        if action != nil {
            if loginURL != nil { button("Open Login Page Again", #selector(openLogin)) }
            button("Cancel", #selector(cancel))
        } else if isUp {
            button("Disconnect", #selector(disconnect))
            button("Log In Again", #selector(renew))
        } else if knowsStatus {
            button(status == nil ? "Set Up…" : "Connect", status == nil ? #selector(setUp) : #selector(connect))
        }
        menu.addItem(.separator())
        button("Copy Diagnostics", #selector(copyDiagnostics))
        if action == nil && status != nil {
            button("Log Out", #selector(logout))
            button("Remove Background Service…", #selector(removeHelper))
        }
        menu.addItem(.separator())
        info("GoeVPN \(version)")
        button("Quit", #selector(NSApplication.terminate(_:)), "q")
        menu.items.last?.target = NSApp
    }

    // MARK: Actions

    private func run(_ args: [String], _ text: String, then: (() -> Void)? = nil) {
        guard action == nil else { return }
        actionText = text
        lastError = nil
        var failure: Event?
        action = Command(args + ["--json"], onEvent: { [weak self] e in
            guard let self = self else { return }
            switch e.event {
            case "login":
                self.actionText = "Waiting for your login in the browser…"
                self.loginURL = e.url.flatMap(URL.init(string:))
            case "progress":
                self.actionText = e.message ?? ""
                self.loginURL = nil
            case "status":
                self.status = e.status
            case "error":
                failure = e
            default: break
            }
            self.updateIcon()
        }, onExit: { [weak self] in
            guard let self = self else { return }
            self.action = nil
            self.loginURL = nil
            if let f = failure, f.code != "cancelled" {
                self.lastError = f.message
                if f.code == "no_helper" { self.status = nil }
                self.updateIcon()
                if !self.quitting { self.later { self.tell("That did not work.", f.message ?? "Unknown error") } }
            }
            self.updateIcon()
            then?()
        })
        if action == nil { tell("GoeVPN is damaged.", "Please install it again.") }
        updateIcon()
    }

    @objc private func connect() { startConnecting(["connect"]) }
    @objc private func renew() { startConnecting(["connect", "--renew"]) }

    private func startConnecting(_ args: [String]) {
        // After an app update the old background service is still running.
        if let v = status?.helper_version, v != version {
            guard installHelper("GoeVPN was updated and needs to update its background service too.") else { return }
        }
        run(args, "Connecting…")
    }

    @objc private func disconnect() { run(["disconnect"], "Disconnecting…") }
    @objc private func logout() { run(["logout"], "Logging out…") }
    @objc private func cancel() { action?.cancel() }
    @objc private func openLogin() { if let u = loginURL, u.scheme == "https" { NSWorkspace.shared.open(u) } }

    private func welcome() {
        if ask("Set up GoeVPN?", "GoeVPN lives in the menu bar at the top of the screen, behind the shield icon.\n\nA VPN has to change network settings, so it needs a small background service. Your Mac password is needed to install it, just once.", "Set Up", "Later") {
            setUp()
        }
    }

    @objc private func setUp() {
        if installHelper("GoeVPN wants to install its background service.") { run(["connect"], "Connecting…") }
    }

    private func installHelper(_ why: String) -> Bool {
        runHelper("install --uid \(getuid())", why)
    }

    @objc private func removeHelper() {
        if ask("Remove the background service?", "This disconnects the VPN. GoeVPN asks to install the service again if you want to connect later. To remove everything, drag GoeVPN to the Trash afterwards.", "Remove", "Cancel") {
            if runHelper("uninstall", "GoeVPN wants to remove its background service.") { status = nil; updateIcon() }
        }
    }

    /// Runs the bundled helper once as root, with macOS asking for the password.
    private func runHelper(_ args: String, _ why: String) -> Bool {
        func quoted(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        let path = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/goevpn-helper").path
        let source = "do shell script (quoted form of \(quoted(path))) & \(quoted(" " + args)) with prompt \(quoted(why)) with administrator privileges"
        var error: NSDictionary?
        NSApp.activate(ignoringOtherApps: true)
        NSAppleScript(source: source)?.executeAndReturnError(&error)
        guard let e = error else { return true }
        if e[NSAppleScript.errorNumber] as? Int != -128 { // -128: the user cancelled
            tell("That did not work.", e[NSAppleScript.errorMessage] as? String ?? "Unknown error")
        }
        return false
    }

    @objc private func copyDiagnostics() {
        let log = (try? String(contentsOfFile: "/var/log/goevpn-helper.log", encoding: .utf8)) ?? "(no log)"
        let text = """
        GoeVPN \(version), helper \(status?.helper_version ?? "none"), macOS \(ProcessInfo.processInfo.operatingSystemVersionString)
        State: \(headline)
        Last error: \(status?.error ?? lastError ?? "none")

        \(log.split(separator: "\n").suffix(100).joined(separator: "\n"))
        """
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    // MARK: Dialogs

    /// Dialogs run their own event loop. Opened from inside a block on the main
    /// queue, they would keep all other blocks waiting, and with them every
    /// status update.
    private func later(_ block: @escaping () -> Void) { RunLoop.main.perform(block) }

    private func alert(_ title: String, _ text: String, _ buttons: [String]) -> NSApplication.ModalResponse {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        buttons.forEach { a.addButton(withTitle: $0) }
        NSApp.activate(ignoringOtherApps: true)
        return a.runModal()
    }

    private func tell(_ title: String, _ text: String) { _ = alert(title, text, ["OK"]) }

    private func ask(_ title: String, _ text: String, _ yes: String, _ no: String) -> Bool {
        alert(title, text, [yes, no]) == .alertFirstButtonReturn
    }

    // MARK: Quitting

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !quitting, status != nil, isUp || action != nil else { return .terminateNow }
        quitting = true
        // Whatever happens, don't hold up a shutdown for long.
        DispatchQueue.main.asyncAfter(deadline: .now() + 8) { sender.reply(toApplicationShouldTerminate: true) }
        func finish() {
            action = nil
            run(["disconnect"], "Disconnecting…") { sender.reply(toApplicationShouldTerminate: true) }
        }
        if let a = action {
            a.cancel()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { finish() }
        } else {
            finish()
        }
        return .terminateLater
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
