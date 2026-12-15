import Foundation
import Security

public enum Signer: Equatable {
    case apple
    case developer(String)
    case adhoc
    case unsigned
    case invalid
    case missing

    public var isTrusted: Bool {
        switch self {
        case .apple, .developer: return true
        default: return false
        }
    }

    public var label: String {
        switch self {
        case .apple: return "signed by Apple"
        case .developer(let name): return "signed by \(name)"
        case .adhoc: return "no verified developer"
        case .unsigned: return "not signed"
        case .invalid: return "signature is broken (modified or revoked)"
        case .missing: return "program file is missing"
        }
    }
}

public enum Signature {
    public static func check(_ path: String) -> Signer {
        guard FileManager.default.fileExists(atPath: path) else { return .missing }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return .unsigned }

        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        let status = SecStaticCodeCheckValidity(code, flags, nil)
        if status == errSecCSUnsigned { return .unsigned }
        if status != errSecSuccess { return .invalid }
        if satisfies(code, "anchor apple", flags) { return .apple }
        guard satisfies(code, "anchor apple generic", flags) else { return .adhoc }

        var info: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        let certs = (info as? [String: Any])?[kSecCodeInfoCertificates as String] as? [SecCertificate]
        let name = certs?.first.flatMap { SecCertificateCopySubjectSummary($0) as String? }
        return .developer(name ?? "a registered developer")
    }

    private static func satisfies(_ code: SecStaticCode, _ text: String, _ flags: SecCSFlags) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess else { return false }
        return SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
    }
}
