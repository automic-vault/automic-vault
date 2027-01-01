import Foundation

// Adapted from IrnBru's CloudCommandPolicy.google. Reviewed against SDK 594.0.1.
// Match the entire invocation. Only the listed commands accept trailing options.
public func gcloudRequestClassification(_ args: [String]) -> SecretGateRequestClassification {
    guard !args.isEmpty, args.count <= 11,
          args.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 270 && $0.utf8.allSatisfy { $0 < 128 } })
    else { return .unknown }

    let words = args.prefix { !$0.hasPrefix("-") }
    let options = args.dropFirst(words.count)
    switch Array(words) {
    case ["projects", "list"], ["compute", "regions", "list"], ["compute", "zones", "list"],
         ["compute", "instances", "list"], ["compute", "networks", "list"],
         ["compute", "networks", "subnets", "list"], ["iam", "service-accounts", "list"],
         ["run", "services", "list"], ["services", "list"]:
        return gcloudListOptions(options, command: Array(words)) ? .readOnly : .unknown
    case ["storage", "buckets", "list"], ["functions", "list"], ["container", "clusters", "list"],
         ["secrets", "list"]:
        return options.isEmpty ? .readOnly : .unknown
    case ["auth", "revoke"]:
        return options.isEmpty ? .mutating : .unknown
    case ["auth", "print-access-token"], ["auth", "print-identity-token"]:
        return options.isEmpty ? .secretDump : .unknown
    default:
        break
    }

    guard let operand = words.last, gcloudIdentifier(operand) else { return .unknown }
    switch Array(words.dropLast()) {
    case ["projects", "describe"], ["secrets", "versions", "list"]:
        return options.isEmpty ? .readOnly : .unknown
    case ["projects", "create"], ["projects", "delete"], ["services", "enable"],
         ["services", "disable"], ["secrets", "delete"]:
        return options.isEmpty ? .mutating : .unknown
    case ["services", "api-keys", "get-key-string"]:
        return options.isEmpty ? .secretDump : .unknown
    default:
        break
    }

    guard options.count == 2, let value = options.last, gcloudIdentifier(value) else { return .unknown }
    switch Array(words.dropLast()) {
    case ["compute", "instances", "start"], ["compute", "instances", "stop"]:
        return options.first == "--zone" ? .mutating : .unknown
    case ["container", "clusters", "get-credentials"]:
        return options.first == "--region" || options.first == "--zone" ? .secretDump : .unknown
    case ["secrets", "versions", "access"]:
        return options.first == "--secret" && (operand == "latest" || gcloudNumber(operand)) ? .secretDump : .unknown
    default:
        return .unknown
    }
}

private func gcloudIdentifier(_ value: String) -> Bool {
    value.utf8.count <= 255 && value.wholeMatch(of: /[a-zA-Z0-9_][a-zA-Z0-9._-]*/) != nil
}

private func gcloudNumber(_ value: String) -> Bool {
    value.wholeMatch(of: /[0-9]{1,16}/) != nil
}

private func gcloudListOptions(_ options: ArraySlice<String>, command: [String]) -> Bool {
    var rest = options
    var seen = Set<String>()
    while let argument = rest.popFirst() {
        let parts = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        let name = String(parts[0])
        guard seen.insert(name).inserted,
              let value = parts.count == 2 ? String(parts[1]) : rest.popFirst() else { return false }
        switch name {
        case "--project":
            guard gcloudIdentifier(value) else { return false }
        case "--region":
            guard command == ["run", "services", "list"], gcloudIdentifier(value) else { return false }
        case "--limit", "--page-size":
            guard name != "--page-size" || command != ["iam", "service-accounts", "list"],
                  gcloudNumber(value) else { return false }
        case "--format":
            guard [["projects", "list"], ["compute", "zones", "list"], ["compute", "regions", "list"],
                   ["services", "list"]].contains(command) else { return false }
            guard ["json", "yaml", "table", "text"].contains(value)
                || (command == ["projects", "list"] && ["value(projectId)", "value(name)"].contains(value))
            else { return false }
        default:
            return false
        }
    }
    return true
}
