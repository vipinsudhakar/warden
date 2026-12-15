import CryptoKit
import Foundation

public struct Alert: Identifiable {
    public enum Kind { case process(pid: Int32, started: Double?, uid: uid_t), startup }
    public let id: String
    public let kind: Kind
    public let title: String
    public let path: String
    public let reasons: [String]
}

/// Everything here runs on `queue`; callbacks arrive on the main thread.
public final class Monitor {
    public private(set) var alerts: [Alert] = []          // main thread
    public private(set) var top: [(pid: Int32, path: String?, percent: Double)] = []   // main thread
    public var onAlert: ((Alert) -> Void)?
    public var onChange: (() -> Void)?

    private let queue = DispatchQueue(label: "warden.monitor", qos: .utility)
    private var timer: DispatchSourceTimer?
    private var heat = HeatTracker()
    private var ticks = 0
    private var inspected: [Int32: Double] = [:]
    private var active: [String: Alert] = [:]
    private var notified: [String: Double] = [:]
    private let defaults: UserDefaults

    static let interval = 10
    static let slowEvery = 12   // network and startup checks: every 2 minutes

    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    public func start() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: .seconds(Self.interval), leeway: .seconds(2))
        t.setEventHandler { [weak self] in autoreleasepool { self?.tick() } }
        t.resume()
        timer = t
    }

    private func tick() {
        let now = ProcessInfo.processInfo.systemUptime
        let samples = ProcessTable.sample()
        guard !samples.isEmpty else { return }
        let slow = ticks % Self.slowEvery == 0
        ticks += 1

        var connections: [Int32: [Remote]] = [:]
        if slow { connections = Network.connections().filter { $0.value.contains(where: Detector.isPool) } }

        let me = getpid()
        for s in samples where s.pid > 0 && s.pid != me {
            let path = ProcessTable.path(s.pid)
            let isNew = heat.update(pid: s.pid, path: path, cpu: s.cpuSeconds, now: now)
            if isNew { inspected[s.pid] = nil }
            var look = connections[s.pid] != nil
            if isNew, let path, !isSystem(path) {
                look = look || Detector.looksLikeMiner(path: path, arguments: ProcessTable.arguments(s.pid) ?? [])
            }
            if heat.hotSeconds(s.pid) >= Detector.sustained, now - (inspected[s.pid] ?? -.infinity) > 300 { look = true }
            if look { inspect(s, path: path, now: now, remotes: connections[s.pid]) }
        }

        let alive = Set(samples.map(\.pid))
        heat.keep(only: alive)
        inspected = inspected.filter { alive.contains($0.key) }
        active = active.filter {
            if case .process(let pid, let started, _) = $0.value.kind { return alive.contains(pid) && ProcessTable.startTime(pid) == started }
            return true
        }
        if slow { checkStartup() }
        publish()
    }

    private func isSystem(_ path: String) -> Bool {
        ["/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/"].contains(where: path.hasPrefix)
    }

    private func inspect(_ s: ProcessSample, path: String?, now: Double, remotes: [Remote]?) {
        inspected[s.pid] = now
        let started = ProcessTable.startTime(s.pid)
        guard let verdict = Self.assess(pid: s.pid, path: path, hot: heat.hotSeconds(s.pid), percent: heat.percent(s.pid), remotes: remotes),
              verdict.level != .clear else { return }
        let file = path ?? "unknown program"
        if let path, isIgnored(path) { return }

        let name = (file as NSString).lastPathComponent
        var reasons = verdict.reasons
        if let item = Startup.items().first(where: { $0.program == file }) {
            reasons.append("Starts itself again through \(item.plist)")
        }
        let alert = Alert(id: "\(s.pid)-\(started ?? 0)", kind: .process(pid: s.pid, started: started, uid: s.uid),
                          title: verdict.level == .miner ? "\(name) looks like a crypto miner" : "\(name) is acting suspicious",
                          path: file, reasons: reasons)
        raise(alert, key: file, now: now)
    }

    /// Returns nil when the process has already exited.
    static func assess(pid: Int32, path: String?, hot: Double = 0, percent: Double = 0, remotes: [Remote]? = nil) -> Verdict? {
        guard ProcessTable.startTime(pid) != nil else { return nil }
        let signer = path.map(Signature.check) ?? .missing
        if signer == .apple { return Verdict(score: 0, reasons: []) }
        let args = ProcessTable.arguments(pid)
            ?? Shell.run("/bin/ps", ["-ww", "-o", "args=", "-p", String(pid)]).output.split(whereSeparator: \.isWhitespace).map(String.init)
        return Detector.assess(ProcessFacts(path: path ?? "", arguments: args, signer: signer, hotSeconds: hot, cpuPercent: percent,
                                            remotes: remotes ?? Network.connections(pid: pid)[pid] ?? []))
    }

    private func checkStartup() {
        let items = Startup.items()
        let known = defaults.dictionary(forKey: "startup") as? [String: [String]]
        defaults.set(Dictionary(items.map { ($0.plist, $0.command) }, uniquingKeysWith: { a, _ in a }), forKey: "startup")
        guard let known else { return }   // first run: what's there now is the baseline
        for item in Startup.changes(from: known, to: items) {
            let name = ((item.plist as NSString).lastPathComponent as NSString).deletingPathExtension
            let signer = item.program.map { Signature.check($0).label } ?? "no program listed"
            let sketchy = Startup.sketchy(item.command)
            raise(Alert(id: "startup-\(item.plist)", kind: .startup,
                        title: "\(sketchy == nil ? "New" : "Suspicious new") startup item: \(name)", path: item.plist,
                        reasons: ["Runs: \(item.command.joined(separator: " ").prefix(200))", "Program: \(signer)"]
                            + (sketchy.map { ["Warning: it \($0)"] } ?? [])),
                  key: item.plist + item.command.joined(), now: ProcessInfo.processInfo.systemUptime)
        }
    }

    private func raise(_ alert: Alert, key: String, now: Double) {
        active[alert.id] = alert
        // A miner that keeps restarting gets a new pid each time; don't notify for every one.
        if let last = notified[key], now - last < 600 { return }
        notified[key] = now
        Log.write("\(alert.title) | \(alert.path) | \(alert.reasons.joined(separator: "; "))")
        DispatchQueue.main.async { self.onAlert?(alert) }
    }

    private func publish() {
        let list = active.values.sorted { $0.id < $1.id }
        let busiest = heat.top(5)
        DispatchQueue.main.async {
            self.alerts = list
            self.top = busiest
            self.onChange?()
        }
    }

    // MARK: Actions

    public func dismiss(_ alert: Alert) {
        queue.async { self.active[alert.id] = nil; self.publish() }
    }

    /// Remembers the file's hash, so a different program at the same path still gets flagged.
    public func ignore(_ alert: Alert) {
        queue.async {
            if let hash = Self.hash(alert.path) {
                var ignored = self.defaults.dictionary(forKey: "ignored") as? [String: String] ?? [:]
                ignored[alert.path] = hash
                self.defaults.set(ignored, forKey: "ignored")
            }
            self.active[alert.id] = nil
            self.publish()
        }
    }

    private func isIgnored(_ path: String) -> Bool {
        guard let hash = (defaults.dictionary(forKey: "ignored") as? [String: String])?[path] else { return false }
        return hash == Self.hash(path)
    }

    private static func hash(_ path: String) -> String? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Completion gets nil on success, otherwise what went wrong.
    public func kill(_ alert: Alert, completion: @escaping (String?) -> Void) {
        guard case .process(let pid, let started, let uid) = alert.kind else { return }
        queue.async {
            // The pid may belong to something else by now.
            let same = { ProcessTable.startTime(pid) == started && started != nil }
            var problem: String?
            if same() {
                if uid == getuid() {
                    Darwin.kill(pid, SIGTERM)
                    for _ in 0..<15 where same() { usleep(200_000) }
                    if same() { Darwin.kill(pid, SIGKILL) }
                } else {
                    _ = Shell.run("/usr/bin/osascript", ["-e", "do shell script \"kill -9 \(pid)\" with administrator privileges"], timeout: 120)
                }
                usleep(300_000)
                if same() { problem = "The process is still running." }
            }
            if problem == nil { self.active[alert.id] = nil }
            Log.write("Kill \(alert.path) (\(pid)): \(problem ?? "done")")
            self.publish()
            DispatchQueue.main.async { completion(problem) }
        }
    }
}

public enum Log {
    static var path = Paths.logs + "/alerts.log"

    public static func write(_ text: String) {
        let line = "\(Date().formatted(.iso8601)) \(text)\n"
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile()
            h.write(Data(line.utf8))
            try? h.close()
        } else {
            try? line.write(toFile: path, atomically: true, encoding: .utf8)
        }
    }
}
