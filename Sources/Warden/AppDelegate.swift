import AppKit
import ServiceManagement
import UserNotifications
import WardenCore

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, UNUserNotificationCenterDelegate {
    private let monitor = Monitor()
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private var scanner: WardenCore.Scanner?
    private var scanStatus = ""
    private var lastScan: String? {
        get { UserDefaults.standard.string(forKey: "lastScan") }
        set { UserDefaults.standard.set(newValue, forKey: "lastScan") }
    }
    private var infected: [(path: String, name: String)] = []
    private weak var scanLine: NSMenuItem?
    private var shownSymbol = ""
    private var activity: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Without this, App Nap can stretch the 10 second check to minutes.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Watching for miners")

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = self
        statusItem.menu = menu
        updateIcon()

        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let kill = UNNotificationAction(identifier: "kill", title: "Kill", options: .destructive)
        let ignore = UNNotificationAction(identifier: "ignore", title: "Ignore")
        center.setNotificationCategories([UNNotificationCategory(identifier: "process", actions: [kill, ignore], intentIdentifiers: [])])
        center.requestAuthorization(options: [.alert, .sound]) { _, error in
            if let error { Log.write("Notifications unavailable: \(error.localizedDescription)") }
        }

        if !UserDefaults.standard.bool(forKey: "loginItemSet") {
            setLoginItem(true)
            UserDefaults.standard.set(true, forKey: "loginItemSet")
        }

        monitor.onChange = { [weak self] in self?.updateIcon() }
        monitor.onAlert = { [weak self] alert in
            var category = ""
            if case .process = alert.kind { category = "process" }
            self?.notify(alert.title, alert.reasons.joined(separator: "\n"), id: alert.id, category: category)
        }
        monitor.start()
    }

    private func updateIcon() {
        let alarm = !monitor.alerts.isEmpty || !infected.isEmpty
        let symbol = alarm ? "exclamationmark.shield.fill" : scanner != nil ? "shield.lefthalf.filled" : "shield"
        guard shownSymbol != symbol else { return }
        shownSymbol = symbol
        statusItem.button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: alarm ? "Warden: needs attention" : "Warden")
        statusItem.button?.contentTintColor = alarm ? .systemRed : nil
    }

    private func notify(_ title: String, _ body: String, id: String = UUID().uuidString, category: String = "") {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.categoryIdentifier = category
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .list, .sound])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler done: @escaping () -> Void) {
        DispatchQueue.main.async {
            if let alert = self.monitor.alerts.first(where: { $0.id == response.notification.request.identifier }) {
                if response.actionIdentifier == "kill" { self.kill(alert) }
                if response.actionIdentifier == "ignore" { self.monitor.ignore(alert) }
            }
            done()
        }
    }

    // MARK: Menu (rebuilt each time it opens, so nothing is kept up to date in the background)

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let problems = monitor.alerts.count + infected.count
        menu.addItem(label(problems == 0 ? "Nothing suspicious running" : "\(problems) thing\(problems == 1 ? "" : "s") to look at"))

        for alert in monitor.alerts { menu.addItem(alertItem(alert)) }
        for file in infected.prefix(20) { menu.addItem(infectedItem(file)) }

        menu.addItem(.separator())
        menu.addItem(label("Busiest right now (100% = one core)"))
        for p in monitor.top {
            let name = p.path.map { ($0 as NSString).lastPathComponent } ?? "pid \(p.pid)"
            let item = label("\(name)   \(Int(p.percent))%")
            item.indentationLevel = 1
            item.toolTip = p.path
            menu.addItem(item)
        }
        if monitor.top.isEmpty { menu.addItem(label("  Measuring…")) }

        menu.addItem(.separator())
        if scanner != nil {
            let line = label(scanStatus)
            scanLine = line
            menu.addItem(line)
            menu.addItem(action("Cancel Scan") { [weak self] in self?.scanner?.cancel() })
        } else {
            menu.addItem(action("Quick Scan") { [weak self] in self?.scan(.quick) })
            menu.addItem(action("Full Scan") { [weak self] in self?.scan(.full) })
            if let lastScan { menu.addItem(label(lastScan)) }
        }
        if FileManager.default.fileExists(atPath: WardenCore.Scanner.lastReport) {
            menu.addItem(action("Open Last Report") { NSWorkspace.shared.open(URL(fileURLWithPath: WardenCore.Scanner.lastReport)) })
        }

        menu.addItem(.separator())
        let login = action("Open at Login") { [weak self] in self?.setLoginItem(SMAppService.mainApp.status != .enabled) }
        login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        menu.addItem(login)
        menu.addItem(action("Quit Warden") { NSApp.terminate(nil) })
    }

    private func alertItem(_ alert: Alert) -> NSMenuItem {
        let item = NSMenuItem(title: alert.title, action: nil, keyEquivalent: "")
        let sub = NSMenu()
        sub.autoenablesItems = false
        for reason in alert.reasons { sub.addItem(label(reason)) }
        sub.addItem(.separator())
        if case .process = alert.kind {
            sub.addItem(action("Kill") { [weak self] in self?.kill(alert) })
            sub.addItem(action("Ignore This Program") { [weak self] in self?.monitor.ignore(alert) })
        } else {
            sub.addItem(action("Dismiss") { [weak self] in self?.monitor.dismiss(alert) })
        }
        sub.addItem(action("Show in Finder") { Self.reveal(alert.path) })
        item.submenu = sub
        return item
    }

    private func infectedItem(_ file: (path: String, name: String)) -> NSMenuItem {
        let item = NSMenuItem(title: "\(file.name): \((file.path as NSString).lastPathComponent)", action: nil, keyEquivalent: "")
        let sub = NSMenu()
        sub.autoenablesItems = false
        sub.addItem(label(file.path))
        sub.addItem(.separator())
        sub.addItem(action("Move to Trash") { [weak self] in
            do {
                try FileManager.default.trashItem(at: URL(fileURLWithPath: file.path), resultingItemURL: nil)
                self?.forget(file.path)
            } catch { self?.warn("Couldn't move it to the Trash", error.localizedDescription) }
        })
        sub.addItem(action("Show in Finder") { Self.reveal(file.path) })
        sub.addItem(action("Dismiss") { [weak self] in self?.forget(file.path) })
        item.submenu = sub
        return item
    }

    private func forget(_ path: String) {
        infected.removeAll { $0.path == path }
        updateIcon()
    }

    private func label(_ text: String) -> NSMenuItem {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    private func action(_ title: String, _ run: @escaping () -> Void) -> NSMenuItem { ActionItem(title, run) }

    private static func reveal(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    private func warn(_ title: String, _ detail: String) {
        let box = NSAlert()
        box.messageText = title
        box.informativeText = detail
        NSApp.activate(ignoringOtherApps: true)
        box.runModal()
    }

    // MARK: Actions

    private func kill(_ alert: Alert) {
        monitor.kill(alert) { [weak self] problem in
            if let problem { self?.warn("Couldn't kill it", problem) }
        }
    }

    private func setLoginItem(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch { Log.write("Login item: \(error.localizedDescription)") }
        if on, SMAppService.mainApp.status != .enabled {
            warn("macOS didn't allow Warden to open at login", "Turn it on in System Settings > General > Login Items.")
        }
    }

    private func scan(_ kind: WardenCore.Scanner.Kind) {
        let scanner = WardenCore.Scanner()
        self.scanner = scanner
        scanStatus = "Starting…"
        infected = []
        updateIcon()
        DispatchQueue.global(qos: .utility).async {
            let report = scanner.run(kind) { text in
                // .common also fires while the menu is open.
                RunLoop.main.perform(inModes: [.common]) { self.scanStatus = text; self.scanLine?.title = text }
            }
            DispatchQueue.main.async {
                self.scanner = nil
                self.infected = report.infected
                self.lastScan = "Last: \(report.headline), \(report.finished.formatted(date: .abbreviated, time: .shortened))"
                self.updateIcon()
                self.notify("\(report.kind) scan finished", "\(report.headline). \(report.filesScanned.formatted()) files checked.")
            }
        }
    }
}

private final class ActionItem: NSMenuItem {
    private let run: () -> Void
    init(_ title: String, _ run: @escaping () -> Void) {
        self.run = run
        super.init(title: title, action: #selector(fire), keyEquivalent: "")
        target = self
    }
    required init(coder: NSCoder) { fatalError("not used") }
    @objc private func fire() { run() }
}
