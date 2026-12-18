import CryptoKit
import Darwin
import Foundation
import Security

public let scwSignedTarget = "/opt/av/scw/2.69.0-av.1/scw"
public let scwLauncher = "/usr/local/bin/scw"
public let scwLauncherStub = "#!/usr/local/bin/av __scw\n"

private let scwReleaseDigests: Set<String> = [
    "4cd2ddece93a24599510325ad4586755688a2129793b836a885e72116fb2ea47",
]

public func scwReleaseBinaryValid(path: String) -> Bool {
    guard let attributes = try? FileManager.default.attributesOfItem(atPath: path),
          let size = attributes[.size] as? NSNumber, size.uint64Value <= 64 * 1024 * 1024,
          let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
          scwReleaseDigests.contains(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
    else { return false }
    let requirementText = "identifier \"scw\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"ZU76A67LGU\""
    var code: SecStaticCode?
    var requirement: SecRequirement?
    guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
          let code,
          SecRequirementCreateWithString(requirementText as CFString, [], &requirement) == errSecSuccess,
          SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess
    else { return false }
    // The complete digest pins Hardened Runtime, empty entitlements and system-only dependencies.
    return true
}

public func scwInstalledReleaseValid() -> Bool {
    let directories = ["/", "/opt", "/opt/av", "/opt/av/scw", "/opt/av/scw/2.69.0-av.1", "/usr", "/usr/local", "/usr/local/bin"]
    guard directories.allSatisfy({ doctlProtectedEntry($0, directory: true) }),
          doctlProtectedEntry(scwSignedTarget, directory: false),
          doctlProtectedEntry(scwLauncher, directory: false),
          readProtectedAWSStub(path: scwLauncher) == scwLauncherStub
    else { return false }
    return scwReleaseBinaryValid(path: scwSignedTarget)
}

// Mirrors scw::routes. Compare the original arguments before normalization.
public func scwOperation(_ arguments: [String]) -> SecretGateRequestClassification {
    var args = arguments
    if let last = args.last, last.wholeMatch(of: /zone=(fr-par|nl-ams|pl-waw|it-mil)-[123]/) != nil {
        args.removeLast()
    }
    if args == ["instance", "server", "list"] { return .readOnly }
    guard args.count == 4, args.starts(with: ["instance", "server"]),
          args[3].wholeMatch(of: /[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}/) != nil
    else { return .unknown }
    switch args[2] {
    case "get": return .readOnly
    case "delete": return .mutating
    default: return .unknown
    }
}
