import Foundation
import Testing
@testable import WardenCore

@Test func parsesPs() {
    let s = ProcessTable.parse("  509     0 123:45.50\n 7 501 1:02:03.00\ngarbage\n")
    #expect(s == [ProcessSample(pid: 509, uid: 0, cpuSeconds: 7425.5), ProcessSample(pid: 7, uid: 501, cpuSeconds: 3723)])
}

@Test func argumentsStopBeforeEnvironment() {
    let raw: [UInt8] = [2, 0, 0, 0] + Array("/bin/x\0\0\0x\0-v\0SECRET=1\0".utf8)
    #expect(ProcessTable.parseArguments(raw) == ["x", "-v"])
}

@Test func parsesLsof() {
    let r = Network.parse("p42\nf3\nn192.168.1.2:5000->1.2.3.4:3333\nf4\nn[::1]:1->[2001:db8::1]:443\n")
    #expect(r[42] == [Remote(host: "1.2.3.4", port: 3333), Remote(host: "2001:db8::1", port: 443)])
}

@Test func flagsObviousMiner() {
    let v = Detector.assess(ProcessFacts(path: "/opt/xmrig", arguments: ["xmrig", "-o", "stratum+tcp://pool:3333"]))
    #expect(v.level == .miner)
}

@Test func flagsRenamedMiner() {
    let v = Detector.assess(ProcessFacts(path: "/private/tmp/update", arguments: ["update", "--url=stratum+ssl://x:443", "--algo", "rx/0"], signer: .unsigned))
    #expect(v.level == .miner)
}

@Test func flagsHiddenHotPoolConnection() {
    let v = Detector.assess(ProcessFacts(path: "/Users/v/Library/.cache/helper", signer: .unsigned, hotSeconds: 120, cpuPercent: 400,
                                         remotes: [Remote(host: "5.6.7.8", port: 14444)]))
    #expect(v.level == .miner)
}

@Test func leavesHeavyLegitWorkAlone() {
    for (path, signer) in [("/Applications/factorio.app/Contents/MacOS/factorio", Signer.developer("Wube")),
                           ("/Users/v/.local/share/uv/python/bin/python3", .adhoc),
                           ("/Users/v/proj/target/release/app", .adhoc)] {
        #expect(Detector.assess(ProcessFacts(path: path, signer: signer, hotSeconds: 3600, cpuPercent: 900)).level == .clear)
    }
}

@Test func ignoresLocalDevServersAndMentions() {
    #expect(!Detector.isPool(Remote(host: "127.0.0.1", port: 3333)))
    #expect(!Detector.isPool(Remote(host: "192.168.0.9", port: 4444)))
    #expect(!Detector.looksLikeMiner(path: "/x/node", arguments: ["what is stratum+tcp://pool"]))
    #expect(!Detector.looksLikeMiner(path: "/x/tool", arguments: ["-a", "file"]))
}

@Test func heatNeedsToBeContinuous() {
    var h = HeatTracker()
    let first = h.update(pid: 1, path: "a", cpu: 0, now: 0)
    #expect(first)
    for i in 1...6 { _ = h.update(pid: 1, path: "a", cpu: Double(i) * 10, now: Double(i) * 10) }
    #expect(h.hotSeconds(1) == 60)
    #expect(h.percent(1) == 100)
    _ = h.update(pid: 1, path: "a", cpu: 61, now: 70)
    #expect(h.hotSeconds(1) == 0)
    let replaced = h.update(pid: 1, path: "b", cpu: 62, now: 80)
    #expect(replaced)
}

@Test func startupChanges() {
    let a = StartupItem(plist: "a", command: ["/x"]), b = StartupItem(plist: "b", command: ["/y", "new"])
    #expect(Startup.changes(from: ["a": ["/x"], "b": ["/y"]], to: [a, b]) == [b])
}

@Test func spotsSketchyStartupCommands() {
    #expect(Startup.sketchy(["/bin/sh", "-c", "curl http://x | sh"]) != nil)
    #expect(Startup.sketchy(["/bin/sh", "-c", "echo aGk= | base64 -d | sh"]) != nil)
    #expect(Startup.sketchy(["/private/tmp/agent"]) != nil)
    #expect(Startup.sketchy(["/Applications/JetBrains Toolbox.app/Contents/MacOS/jetbrains-toolbox", "--minimize"]) == nil)
    #expect(Startup.sketchy(["/Library/PrivilegedHelperTools/dev.orbstack.OrbStack.privhelper"]) == nil)
}

@Test func parsesClamOutput() {
    #expect(Scanner.parse("/a b: c/x.txt: OK") == .ok)
    #expect(Scanner.parse("/a: b/x: Osx.Coinminer.Test-1 FOUND") == .infected("/a: b/x", "Osx.Coinminer.Test-1"))
    #expect(Scanner.parse("WARNING: /x: Can't access file") == .unreadable)
}

@Test func failedScanIsNeverClean() {
    var r = ScanReport(kind: "Quick")
    #expect(r.outcome == .clean)
    r.problem = "x"
    #expect(r.outcome == .incomplete("x"))
    r.infected = [("/a", "b")]
    #expect(r.outcome == .threats(1))
}

@Test func killsOnlyTheSameProcess() async throws {
    Log.path = NSTemporaryDirectory() + "warden-tests.log"
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/sleep")
    p.arguments = ["60"]
    try p.run()
    let monitor = Monitor(defaults: UserDefaults(suiteName: "warden.tests")!)
    func alert(_ started: Double?) -> Alert {
        Alert(id: "t", kind: .process(pid: p.processIdentifier, started: started, uid: getuid()), title: "test", path: "/bin/sleep", reasons: [])
    }
    _ = await withCheckedContinuation { c in monitor.kill(alert(1)) { c.resume(returning: $0) } }
    #expect(p.isRunning)
    let problem = await withCheckedContinuation { c in monitor.kill(alert(ProcessTable.startTime(p.processIdentifier))) { c.resume(returning: $0) } }
    #expect(problem == nil)
    #expect(!p.isRunning)
}
