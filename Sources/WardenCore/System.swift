import Darwin
import Foundation

public enum Paths {
    public static let home = FileManager.default.homeDirectoryForCurrentUser.path
    public static let support = home + "/Library/Application Support/Warden"
    public static let logs = home + "/Library/Logs/Warden"

    public static func prepare() {
        for dir in [support + "/db", logs] {
            try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        }
    }
}

public enum Shell {
    public static func run(_ tool: String, _ args: [String], timeout: TimeInterval = 15) -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = args
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        do { try process.run() } catch { return (-1, "") }
        let killer = DispatchWorkItem { process.terminate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        killer.cancel()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }
}

public struct ProcessSample: Equatable {
    public let pid: Int32
    public let uid: uid_t
    public let cpuSeconds: Double
}

public enum ProcessTable {
    /// `ps` is setuid root, so unlike libproc it reports CPU time for other users' processes too.
    public static func sample() -> [ProcessSample] {
        parse(Shell.run("/bin/ps", ["-Axo", "pid=,uid=,time="]).output)
    }

    public static func parse(_ output: String) -> [ProcessSample] {
        output.split(separator: "\n").compactMap { line in
            let f = line.split(separator: " ", omittingEmptySubsequences: true)
            guard f.count == 3, let pid = Int32(f[0]), let uid = UInt32(f[1]), let t = seconds(f[2]) else { return nil }
            return ProcessSample(pid: pid, uid: uid, cpuSeconds: t)
        }
    }

    static func seconds(_ text: Substring) -> Double? {
        var total = 0.0
        for part in text.split(separator: ":") {
            guard let n = Double(part) else { return nil }
            total = total * 60 + n
        }
        return total
    }

    /// The kernel's idea of the path. argv[0] can be faked by the process itself.
    public static func path(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        return n > 0 ? String(cString: buffer) : nil
    }

    public static func startTime(_ pid: Int32) -> Double? {
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0 else { return nil }
        let t = info.kp_proc.p_un.__p_starttime
        return Double(t.tv_sec) + Double(t.tv_usec) / 1e6
    }

    /// Only works for the current user's processes.
    public static func arguments(_ pid: Int32) -> [String]? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0 else { return nil }
        return parseArguments(Array(buffer.prefix(size)))
    }

    /// Layout: argc, exec path, NUL padding, argv, then the environment. Stops at argc so env is never read.
    static func parseArguments(_ buffer: [UInt8]) -> [String]? {
        guard buffer.count > 4 else { return nil }
        let argc = Int(buffer[0]) | Int(buffer[1]) << 8 | Int(buffer[2]) << 16 | Int(buffer[3]) << 24
        var i = 4
        while i < buffer.count, buffer[i] != 0 { i += 1 }
        while i < buffer.count, buffer[i] == 0 { i += 1 }
        var args: [String] = []
        while args.count < argc, i < buffer.count {
            let start = i
            while i < buffer.count, buffer[i] != 0 { i += 1 }
            args.append(String(decoding: buffer[start..<i], as: UTF8.self))
            i += 1
        }
        return args
    }
}

public struct Remote: Equatable {
    public let host: String
    public let port: Int
}

public enum Network {
    public static func connections(pid: Int32? = nil) -> [Int32: [Remote]] {
        var args = ["-nP", "-w", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"]
        if let pid { args += ["-a", "-p", String(pid)] }
        return parse(Shell.run("/usr/sbin/lsof", args).output)
    }

    static func parse(_ output: String) -> [Int32: [Remote]] {
        var result: [Int32: [Remote]] = [:]
        var pid: Int32?
        for line in output.split(separator: "\n") {
            if line.first == "p" {
                pid = Int32(line.dropFirst())
            } else if line.first == "n", let pid, let arrow = line.range(of: "->") {
                let remote = line[arrow.upperBound...]
                guard let colon = remote.lastIndex(of: ":"), let port = Int(remote[remote.index(after: colon)...]) else { continue }
                let host = remote[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                result[pid, default: []].append(Remote(host: host, port: port))
            }
        }
        return result
    }
}
