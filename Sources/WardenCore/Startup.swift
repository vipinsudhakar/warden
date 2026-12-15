import Foundation

public struct StartupItem: Equatable {
    public let plist: String
    public let command: [String]
    public var program: String? { command.first }
}

public enum Startup {
    public static let folders = [Paths.home + "/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]

    public static func items(in folders: [String] = folders) -> [StartupItem] {
        folders.flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).filter { $0.hasSuffix(".plist") }.sorted().map { name in
                let path = folder + "/" + name
                let plist = NSDictionary(contentsOfFile: path)
                var command = plist?["ProgramArguments"] as? [String] ?? []
                if let program = plist?["Program"] as? String { command = [program] + command.dropFirst() }
                return StartupItem(plist: path, command: command)
            }
        }
    }

    /// Things legit apps rarely put in a startup item, but malware droppers often do.
    public static func sketchy(_ command: [String]) -> String? {
        let text = command.joined(separator: " ").lowercased()
        if text.range(of: #"(^|[\s/;|&"'(])(curl|wget)\s"#, options: .regularExpression) != nil { return "downloads something from the internet" }
        if text.range(of: #"\bbase64\b"#, options: .regularExpression) != nil { return "runs encoded (hidden) commands" }
        if text.range(of: #"\bosascript\b|\bpython[\d.]* -c\b"#, options: .regularExpression) != nil { return "runs an inline script" }
        if text.range(of: #"(^|[\s"'=])(/private)?(/var)?/tmp/"#, options: .regularExpression) != nil { return "uses a temporary folder" }
        return nil
    }

    /// Compares commands rather than file contents: updaters rewrite their plists all the time.
    public static func changes(from known: [String: [String]], to items: [StartupItem]) -> [StartupItem] {
        items.filter { known[$0.plist] != $0.command }
    }
}
