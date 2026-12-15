import Foundation

public struct ProcessFacts {
    public var path: String
    public var arguments: [String]
    public var signer: Signer
    public var hotSeconds: Double
    public var cpuPercent: Double
    public var remotes: [Remote]

    public init(path: String, arguments: [String] = [], signer: Signer = .adhoc,
                hotSeconds: Double = 0, cpuPercent: Double = 0, remotes: [Remote] = []) {
        self.path = path
        self.arguments = arguments
        self.signer = signer
        self.hotSeconds = hotSeconds
        self.cpuPercent = cpuPercent
        self.remotes = remotes
    }
}

public enum Level: Int { case clear, suspicious, miner }

public struct Verdict {
    public let score: Int
    public let reasons: [String]
    public var level: Level { score >= 60 ? .miner : score >= 40 ? .suspicious : .clear }
}

public enum Detector {
    /// Seconds of continuous heavy CPU before it counts as evidence.
    public static let sustained = 60.0
    public static let heavyPercent = 60.0

    static let minerNames: Set<String> = [
        "xmrig", "xmrig-notls", "xmr-stak", "xmr-stak-rx", "minerd", "cpuminer", "cpuminer-multi", "cgminer", "bfgminer",
        "ethminer", "nbminer", "lolminer", "t-rex", "teamredminer", "phoenixminer", "gminer", "srbminer", "srbminer-multi",
        "nicehashminer", "wildrig-multi", "cryptonight", "randomx-miner", "kdevtmpfsi", "kinsing", "xmr_linux_amd64",
    ]
    static let poolPorts: Set<Int> = [3333, 4444, 5555, 10128, 10300, 14433, 14444, 20128, 45560, 45700]

    public static func assess(_ f: ProcessFacts) -> Verdict {
        // Apple's own binaries (grep, vim, shells) can mention miners in their arguments without being one.
        if f.signer == .apple { return Verdict(score: 0, reasons: []) }

        var score = 0
        var reasons: [String] = []
        func add(_ points: Int, _ reason: String) { score += points; reasons.append(reason) }

        if hasMinerName(f.path) { add(60, "Named like a known miner (\((f.path as NSString).lastPathComponent))") }
        if hasPoolURL(f.arguments) { add(50, "Started with a mining pool address") }
        if hasMinerFlags(f.arguments) { add(30, "Started with crypto miner options") }
        if let r = f.remotes.first(where: isPool) { add(30, "Connected to \(r.host) on port \(r.port), often used by mining pools") }
        if f.hotSeconds >= sustained {
            add(20, "Using \(Int(f.cpuPercent))% CPU, heavy for \(max(1, Int(f.hotSeconds / 60))) min")
        }
        if let place = oddLocation(f.path) { add(20, "Running from \(place)") }
        if f.signer.isTrusted {
            score = max(0, score - 15)
        } else {
            add(f.signer == .invalid || f.signer == .missing ? 25 : 15, "Code signature: \(f.signer.label)")
        }
        return Verdict(score: score, reasons: reasons)
    }

    /// Cheap enough to run on every new process.
    public static func looksLikeMiner(path: String, arguments: [String]) -> Bool {
        hasMinerName(path) || hasPoolURL(arguments) || hasMinerFlags(arguments)
    }

    static func hasMinerName(_ path: String) -> Bool {
        minerNames.contains((path as NSString).lastPathComponent.lowercased())
    }

    static func hasPoolURL(_ args: [String]) -> Bool {
        args.contains { $0.lowercased().range(of: #"^(-o|--?[a-z-]+=)?(stratum2?\+[a-z]+|daemon\+https?)://"#, options: .regularExpression) != nil }
    }

    static func hasMinerFlags(_ args: [String]) -> Bool {
        let lower = args.map { $0.lowercased() }
        if lower.contains(where: { $0.hasPrefix("--donate-level") || $0.hasPrefix("--randomx-") }) { return true }
        let algos = ["rx/", "cn/", "randomx", "cryptonight", "kawpow", "ethash"]
        return lower.enumerated().contains { i, arg in
            guard arg.hasPrefix("--algo") || arg == "-a" else { return false }
            let value = arg.contains("=") ? String(arg.split(separator: "=").last ?? "") : (i + 1 < lower.count ? lower[i + 1] : "")
            return algos.contains { value.hasPrefix($0) }
        }
    }

    public static func isPool(_ r: Remote) -> Bool { poolPorts.contains(r.port) && !isLocal(r.host) }

    static func isLocal(_ host: String) -> Bool {
        if host == "::1" || host.hasPrefix("fe80:") || host.hasPrefix("fd") { return true }
        let o = host.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4 else { return false }
        return o[0] == 127 || o[0] == 10 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16...31).contains(o[1]))
            || (o[0] == 169 && o[1] == 254)
    }

    static func oddLocation(_ path: String) -> String? {
        if ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/private/var/folders/"].contains(where: path.hasPrefix) {
            return "a temporary folder"
        }
        if path.hasPrefix("/Users/Shared/") { return "the Shared folder" }
        let parts = path.split(separator: "/")
        if parts.last?.hasPrefix(".") == true { return "a hidden file" }
        if let lib = parts.firstIndex(of: "Library"), parts[lib...].contains(where: { $0.hasPrefix(".") }) {
            return "a hidden folder inside Library"
        }
        return nil
    }
}

/// Turns cumulative CPU time into a rate, and tracks how long each process has been running hot.
public struct HeatTracker {
    private struct Entry { var path: String?; var cpu: Double; var time: Double; var hotSince: Double?; var percent = 0.0 }
    private var entries: [Int32: Entry] = [:]

    public init() {}

    /// Returns true if this is a process (or a newly exec'd program) not seen before.
    public mutating func update(pid: Int32, path: String?, cpu: Double, now: Double) -> Bool {
        guard var e = entries[pid], e.path == path, cpu >= e.cpu else {
            entries[pid] = Entry(path: path, cpu: cpu, time: now)
            return true
        }
        let elapsed = now - e.time
        guard elapsed > 0 else { return false }
        e.percent = (cpu - e.cpu) / elapsed * 100
        e.hotSince = e.percent >= Detector.heavyPercent ? (e.hotSince ?? e.time) : nil
        e.cpu = cpu
        e.time = now
        entries[pid] = e
        return false
    }

    public mutating func keep(only pids: Set<Int32>) { entries = entries.filter { pids.contains($0.key) } }
    public func percent(_ pid: Int32) -> Double { entries[pid]?.percent ?? 0 }
    public func hotSeconds(_ pid: Int32) -> Double { entries[pid].flatMap { e in e.hotSince.map { e.time - $0 } } ?? 0 }

    public func top(_ n: Int) -> [(pid: Int32, path: String?, percent: Double)] {
        entries.filter { $0.value.percent >= 1 }.sorted { $0.value.percent > $1.value.percent }.prefix(n)
            .map { ($0.key, $0.value.path, $0.value.percent) }
    }
}
