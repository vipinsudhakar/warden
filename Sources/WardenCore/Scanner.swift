import Foundation

public struct ScanReport {
    public enum Outcome: Equatable { case clean, threats(Int), incomplete(String) }

    public var kind: String
    public var started = Date()
    public var finished = Date()
    public var filesScanned = 0
    public var unreadable = 0
    public var infected: [(path: String, name: String)] = []
    public var suspicious: [String] = []
    public var startup: [String] = []
    public var problem: String?

    public init(kind: String) { self.kind = kind }

    /// Threats win over an incomplete scan, and an incomplete scan is never called clean.
    public var outcome: Outcome {
        let count = infected.count + suspicious.count
        if count > 0 { return .threats(count) }
        if let problem { return .incomplete(problem) }
        return .clean
    }

    public var headline: String {
        switch outcome {
        case .clean: return "No threats found"
        case .threats(let n): return "\(n) thing\(n == 1 ? "" : "s") to look at"
        case .incomplete(let why): return "Scan incomplete: \(why)"
        }
    }

    public var text: String {
        var out = "WARDEN \(kind.uppercased()) SCAN\n\(started.formatted()) to \(finished.formatted(date: .omitted, time: .standard))\n\n"
        out += "Result: \(headline)\nFiles checked: \(filesScanned)\n"
        if unreadable > 0 { out += "Could not read: \(unreadable) (macOS blocks some folders unless Warden has Full Disk Access)\n" }
        if let problem { out += "Problem: \(problem)\n" }
        func section(_ title: String, _ lines: [String]) {
            out += "\n\(title)\n" + (lines.isEmpty ? "  none\n" : lines.map { "  \($0)\n" }.joined())
        }
        section("INFECTED FILES", infected.map { "\($0.name): \($0.path)" })
        section("SUSPICIOUS PROGRAMS AND STARTUP ITEMS", suspicious)
        section("STARTUP ITEMS (for information)", startup)
        return out
    }
}

public final class Scanner {
    public enum Kind: Equatable {
        case quick, full, path(String)
        public var name: String {
            switch self { case .quick: return "Quick"; case .full: return "Full"; case .path: return "Custom" }
        }
    }

    public static let clamscan = "/opt/homebrew/bin/clamscan"
    static let freshclam = "/opt/homebrew/bin/freshclam"
    static let database = Paths.support + "/db"

    private let lock = NSLock()
    private var process: Process?
    private var cancelled = false

    public init() {}

    public func cancel() {
        lock.lock(); defer { lock.unlock() }
        cancelled = true
        process?.terminate()
    }

    private var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }

    /// Blocks until done. Call from a background queue.
    public func run(_ kind: Kind, progress: @escaping (String) -> Void) -> ScanReport {
        var report = ScanReport(kind: kind.name)

        progress("Checking running programs…")
        let running = Self.runningPrograms()
        for (pid, path) in running where !isCancelled {
            if let v = Monitor.assess(pid: pid, path: path), v.level != .clear {
                report.suspicious.append("\(path) (pid \(pid)): \(v.reasons.joined(separator: "; "))")
            }
        }
        let items = Startup.items()
        report.suspicious += items.compactMap { item in
            Startup.sketchy(item.command).map { "\(item.plist): startup item that \($0): \(item.command.joined(separator: " ").prefix(200))" }
        }
        report.startup = items.map { "\($0.plist) -> \($0.program ?? "?") (\($0.program.map { Signature.check($0).label } ?? "unknown"))" }

        if !isCancelled { report.problem = updateDatabase(progress) }
        if report.problem == nil, !isCancelled {
            progress("Loading signatures…")
            report.problem = clam(Self.targets(kind, running: running.map(\.path), items: items), &report, progress)
        }
        if isCancelled { report.problem = "you cancelled it" }
        report.finished = Date()
        save(report)
        return report
    }

    static func runningPrograms() -> [(pid: Int32, path: String)] {
        ProcessTable.sample().compactMap { s in
            guard s.pid != getpid(), let path = ProcessTable.path(s.pid),
                  !path.hasPrefix("/System/"), !path.hasPrefix("/usr/"), !path.hasPrefix("/bin/"), !path.hasPrefix("/sbin/") else { return nil }
            return (s.pid, path)
        }
    }

    static func targets(_ kind: Kind, running: [String], items: [StartupItem]) -> [String] {
        let home = Paths.home
        var list: [String]
        switch kind {
        case .path(let p): return [p]
        case .full: list = [home]
        case .quick: list = [home + "/Downloads", home + "/Desktop"]
        }
        list += Startup.folders + ["/Users/Shared", "/private/tmp"] + items.compactMap(\.program) + running
        // Programs inside signed apps are scanned, their resources aren't. Anything without a verified developer is scanned whole.
        for app in apps(in: "/Applications") + apps(in: home + "/Applications") {
            list.append(Signature.check(app).isTrusted ? app + "/Contents/MacOS" : app)
        }
        var seen = Set<String>()
        return list.map { ($0 as NSString).resolvingSymlinksInPath }
            .filter { !$0.contains("\n") && FileManager.default.fileExists(atPath: $0) && seen.insert($0).inserted }
    }

    static func apps(in folder: String, depth: Int = 1) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).flatMap { name -> [String] in
            let path = folder + "/" + name
            if name.hasSuffix(".app") { return [path] }
            return depth > 0 ? apps(in: path, depth: depth - 1) : []
        }
    }

    private func updateDatabase(_ progress: (String) -> Void) -> String? {
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: Self.clamscan) else { return "ClamAV isn't installed (brew install clamav)" }
        func newest() -> Date? {
            // An interrupted first download can leave only part of the database.
            guard ["main.cvd", "main.cld"].contains(where: { fm.fileExists(atPath: Self.database + "/" + $0) }) else { return nil }
            return ((try? fm.contentsOfDirectory(atPath: Self.database)) ?? []).filter { $0.hasSuffix(".cvd") || $0.hasSuffix(".cld") }
                .compactMap { try? fm.attributesOfItem(atPath: Self.database + "/" + $0)[.modificationDate] as? Date }.max()
        }
        let stamp = Paths.support + "/last-update"
        let checked = (try? fm.attributesOfItem(atPath: stamp))?[.modificationDate] as? Date
        if newest() == nil || checked == nil || Date().timeIntervalSince(checked!) > 86_400 {
            progress("Updating virus signatures…")
            let conf = Paths.support + "/freshclam.conf"
            try? "DatabaseDirectory \"\(Self.database)\"\nDatabaseMirror database.clamav.net\n".write(toFile: conf, atomically: true, encoding: .utf8)
            if launch(Self.freshclam, ["--config-file=\(conf)", "--stdout"], onLine: { _ in }) == 0 {
                fm.createFile(atPath: stamp, contents: nil)
            }
        }
        guard let date = newest() else { return "couldn't download virus signatures, check your internet" }
        if Date().timeIntervalSince(date) > 14 * 86_400 { return "virus signatures are over two weeks old and couldn't be updated" }
        return nil
    }

    private func clam(_ targets: [String], _ report: inout ScanReport, _ progress: (String) -> Void) -> String? {
        let list = Paths.support + "/targets.txt"
        do { try targets.joined(separator: "\n").write(toFile: list, atomically: true, encoding: .utf8) } catch { return "couldn't write the file list" }
        defer { try? FileManager.default.removeItem(atPath: list) }

        // Cloud folders are skipped because reading them would download every file.
        let skip = ["/Library/Mobile Documents", "/Library/CloudStorage"].map { "--exclude-dir=^" + NSRegularExpression.escapedPattern(for: Paths.home + $0) }
        let db = "--exclude-dir=^" + NSRegularExpression.escapedPattern(for: Paths.support)
        var files = 0, unreadable = 0, infected: [(path: String, name: String)] = [], lastUpdate = Date.distantPast
        let status = launch(Self.clamscan, ["--database=\(Self.database)", "--recursive", "--stdout", "--no-summary",
                                            "--max-filesize=200M", "--max-scansize=400M", "--file-list=\(list)", db] + skip) { line in
            switch Self.parse(line) {
            case .ok: files += 1
            case .infected(let path, let name): files += 1; infected.append((path, name))
            case .unreadable: unreadable += 1
            case .other: break
            }
            if Date().timeIntervalSince(lastUpdate) > 1 { lastUpdate = Date(); progress("Scanning… \(files.formatted()) files") }
        }
        report.filesScanned = files
        report.unreadable = unreadable
        var seen = Set<String>()
        report.infected = infected.filter { seen.insert($0.path).inserted }
        // 0 = clean, 1 = found something, 2 = some errors (normal when a few files can't be read).
        if status == 0 || status == 1 || (status == 2 && files > 0 && unreadable > 0) { return nil }
        return "ClamAV stopped with error \(status)"
    }

    enum Line: Equatable { case ok, infected(String, String), unreadable, other }

    static func parse(_ line: String) -> Line {
        if line.hasSuffix(": OK") || line.hasSuffix(": Empty file") { return .ok }
        if line.hasSuffix(" FOUND"), let colon = line.range(of: ": ", options: .backwards) {
            return .infected(String(line[..<colon.lowerBound]), String(line[colon.upperBound...].dropLast(6)))
        }
        if line.contains("Can't access") || line.contains("Can't open") || line.contains("Access denied") || line.contains("Permission denied") || line.contains("Operation not permitted") {
            return .unreadable
        }
        return .other
    }

    private func launch(_ tool: String, _ args: [String], onLine: (String) -> Void) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/nice")
        p.arguments = ["-n", "10", tool] + args
        p.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        lock.lock()
        if cancelled { lock.unlock(); return -1 }
        do { try p.run() } catch { lock.unlock(); return -1 }
        process = p
        lock.unlock()

        // read() into one reused buffer: FileHandle hands back a new autoreleased chunk per read, which piles up over a long scan.
        var pending = Data()
        var buffer = [UInt8](repeating: 0, count: 65_536)
        let fd = pipe.fileHandleForReading.fileDescriptor
        while true {
            let n = read(fd, &buffer, buffer.count)
            if n < 0, errno == EINTR { continue }
            guard n > 0 else { break }
            autoreleasepool {
                pending.append(contentsOf: buffer[0..<n])
                var start = pending.startIndex
                while let end = pending[start...].firstIndex(of: 10) {
                    onLine(String(decoding: pending[start..<end], as: UTF8.self))
                    start = end + 1
                }
                pending = Data(pending[start...])
            }
        }
        p.waitUntilExit()
        lock.lock(); process = nil; lock.unlock()
        return p.terminationReason == .exit ? p.terminationStatus : -1
    }

    public static let lastReport = Paths.logs + "/last-scan.txt"

    private func save(_ report: ScanReport) {
        try? report.text.write(toFile: Self.lastReport, atomically: true, encoding: .utf8)
    }
}
