import AppKit
import WardenCore

Paths.prepare()

// `Warden --scan quick|full|<path>` runs one scan in the terminal.
let arguments = CommandLine.arguments
if let i = arguments.firstIndex(of: "--scan"), i + 1 < arguments.count {
    let target = arguments[i + 1]
    let kind: WardenCore.Scanner.Kind = target == "quick" ? .quick : target == "full" ? .full : .path(URL(fileURLWithPath: target).path)
    let report = WardenCore.Scanner().run(kind) { FileHandle.standardError.write(Data(($0 + "\n").utf8)) }
    print(report.text)
    switch report.outcome { case .clean: exit(0); case .threats: exit(1); case .incomplete: exit(2) }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
