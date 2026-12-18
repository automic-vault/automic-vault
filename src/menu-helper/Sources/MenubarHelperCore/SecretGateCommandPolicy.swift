private struct SecretGateCommandPolicy: Sendable {
    let readOnly: Set<String>
    let mutating: Set<String>
    let secretDump: Set<String>

    init(_ readOnly: String, _ mutating: String, secretDump: String = "") {
        self.readOnly = Self.commands(readOnly)
        self.mutating = Self.commands(mutating)
        self.secretDump = Self.commands(secretDump)
    }

    static func commands(_ value: String) -> Set<String> {
        Set(value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) })
    }
}

public func genericSecretGateRequestClassification(
    gateID: String,
    arguments: [String]
) -> SecretGateRequestClassification {
    if gateID == "scw" { return scwOperation(arguments) }
    if gateID == "cloudsmith-cli" { return cloudsmithRequestClassification(arguments) }
    if gateID == "composer" { return composerRequestClassification(arguments) }
    if gateID == "transifex-cli" { return transifexRequestClassification(arguments) }
    if gateID == "travis" { return travisRequestClassification(arguments) }
    if gateID == "vault" { return vaultRequestClassification(arguments) }
    if gateID == "argocd" { return argocdRequestClassification(arguments) }
    if gateID == "ast-cli" { return astCLIRequestClassification(arguments) }
    let arguments = gateID == "doctl" && arguments.starts(with: doctlRequiredArguments)
        ? Array(arguments.dropFirst(doctlRequiredArguments.count)) : arguments
    var words = arguments.map { $0.lowercased() }
    guard !words.isEmpty else { return .unknown }
    if gateID == "civo" { return civoRequestClassification(words) }
    if gateID == "circleci" { return circleCIRequestClassification(words) }
    if gateID == "checkov" { return checkovRequestClassification(words) }
    if gateID == "censys" { return censysRequestClassification(words) }
    if gateID == "buf" { return bufRequestClassification(words) }
    if gateID == "algolia" { return algoliaRequestClassification(words) }
    if gateID == "akamai" { return akamaiRequestClassification(words) }
    if gateID == "wsk" { return wskRequestClassification(words) }
    if gateID == "vultr" { return vultrRequestClassification(words) }
    if gateID == "virustotal-cli" { return virustotalRequestClassification(words) }
    if gateID == "stripe" { return stripeRequestClassification(words) }
    if gateID == "netlify-cli" { return netlifyRequestClassification(words) }
    if gateID == "node" { return npmRequestClassification(arguments) }
    if gateID == "sentry-cli" { return sentryCLIRequestClassification(words) }
    if gateID == "snowflake-cli" { return snowflakeCLIRequestClassification(words) }
    if gateID == "snyk" { return snykRequestClassification(words) }
    if gateID == "runpodctl" {
        guard let normalized = runpodctlCommandWords(words) else { return .unknown }
        words = normalized
    }
    if gateID == "pulumi" { return pulumiRequestClassification(arguments) }
    if gateID == "pnpm", words.first == "audit" {
        if words.dropFirst().contains(where: { $0 == "--fix" || $0.hasPrefix("--fix=") }) {
            return .mutating
        }
        if words.dropFirst().contains(where: { !$0.hasPrefix("-") && $0 != "signatures" }) {
            return .unknown
        }
        return .readOnly
    }
    if gateID == "k6" { return k6RequestClassification(words) }
    if gateID == "twine" { return twineRequestClassification(words) }
    if gateID == "vagrant" { return vagrantRequestClassification(words) }
    if words == ["help"] || words == ["--help"] || words == ["version"] || words == ["--version"] {
        return .readOnly
    }
    if gateID == "doctl", doctlAuthDisclosure(words) { return .secretDump }
    if gateID == "hcloud" {
        let commandArguments = Array(words.prefix { $0 != "--" })
        guard let normalized = hcloudArgumentsWithoutPersistentFlags(commandArguments) else { return .unknown }
        words = normalized
        if words.contains("--help") || words.contains("-h") || words.first == "version" { return .readOnly }
        let positionals = words.filter { !$0.hasPrefix("-") }
        if hcloudFlagEnabled(words, "--allow-sensitive")
            && (positionals.starts(with: ["config", "list"])
                || positionals.starts(with: ["config", "get", "token"]))
        {
            return .secretDump
        }
        if hcloudFlagEnabled(words, "--token-from-env")
            && positionals.starts(with: ["context", "create"])
        {
            // Upstream writes the protected token into plaintext cli.toml.
            return .secretDump
        }
        if positionals.starts(with: ["server", "ssh"]) || positionals.starts(with: ["servers", "ssh"]) {
            // The SSH child inherits HCLOUD_TOKEN; command execution requires Approval.
            return .unknown
        }
    }
    guard let policy = secretGateCommandPolicies[gateID] else { return .unknown }
    return commandPolicyClassification(policy, words)
}

private func doctlAuthDisclosure(_ arguments: [String]) -> Bool {
    let valueOptions = ["--access-token", "-t", "--api-url", "-u", "--config", "-c", "--context", "--output", "-o", "--http-retry-max", "--http-retry-wait-max", "--http-retry-wait-min"]
    let booleanOptions = ["--interactive", "--trace", "--verbose", "-v"]
    var words: [String] = []
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if valueOptions.contains(argument) {
            guard index + 1 < arguments.count, !arguments[index + 1].hasPrefix("-") else { return false }
            index += 2
            continue
        }
        if (valueOptions + booleanOptions).contains(where: { argument.hasPrefix($0 + "=") })
            || booleanOptions.contains(argument)
            || ["-t", "-u", "-c", "-o"].contains(where: { argument.hasPrefix($0) && argument.count > 2 }) {
            index += 1
            continue
        }
        guard !argument.hasPrefix("-") else { return false }
        words.append(argument)
        if words.count == 2 { return words[0] == "auth" && ["init", "token", "t"].contains(words[1]) }
        index += 1
    }
    return false
}

private func commandPolicyClassification(
    _ policy: SecretGateCommandPolicy,
    _ words: some Collection<String>
) -> SecretGateRequestClassification {
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if policy.secretDump.contains(candidate) { return .secretDump }
        if policy.readOnly.contains(candidate) { return .readOnly }
        if policy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func npmRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let booleanShortOptions = "DEOPSadfglpqsy"
    let booleanOptions: Set<String> = [
        "--all", "--dry-run", "--force", "--fund", "--global", "--ignore-scripts",
        "--include-workspace-root", "--json", "--local", "--long", "--offline", "--parseable",
        "--prefer-offline", "--prefer-online", "--quiet", "--readonly", "--silent", "--timing",
        "--verbose", "--workspaces", "--yes", "-D", "-E", "-O", "-P", "-S", "-a", "-d",
        "-dd", "-ddd", "-f", "-g", "-l", "-p", "-q", "-s", "-y",
    ]
    let valueOptions: Set<String> = [
        "--cache", "--call", "--location", "--loglevel", "--otp", "--prefix", "--reg",
        "--registry", "--scope", "--tag", "--userconfig", "--workspace", "-C", "-L", "-c", "-m", "-w",
    ]
    let valueShortOptions = ["-C", "-L", "-c", "-m", "-w"]
    let optionArguments = arguments.prefix { $0 != "--" }
    if optionArguments.contains(where: { ["--help", "-h", "-H", "-?"].contains($0) }) {
        return .readOnly
    }
    if optionArguments.contains(where: { ["--version", "--versions", "-v"].contains($0) }) {
        return .readOnly
    }
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if !argument.hasPrefix("-") { break }
        let shortOptions = argument.dropFirst()
        let isBooleanShortCluster = shortOptions.count > 1
            && shortOptions.allSatisfy { booleanShortOptions.contains($0) }
        let hasAttachedShortValue = valueShortOptions.contains {
            argument.hasPrefix($0) && argument.count > $0.count
        }
        if argument.contains("=") || argument.hasPrefix("--no-")
            || booleanOptions.contains(argument) || isBooleanShortCluster || hasAttachedShortValue
        {
            index += 1
        } else if valueOptions.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else {
            return .unknown
        }
    }
    guard index < arguments.count, let policy = secretGateCommandPolicies["node"] else { return .unknown }
    return commandPolicyClassification(policy, arguments[index...].map { $0.lowercased() })
}

private func pulumiRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let booleanOptions: Set<String> = [
        "--disable-integrity-checking", "--emoji", "--fully-qualify-stack-names", "--help",
        "--logflow", "--logtostderr", "--non-interactive", "--version", "-Q", "-e", "-h",
    ]
    let valueOptions: Set<String> = [
        "--color", "--cwd", "--memprofilerate", "--otel-traces", "--profiling",
        "--tracing", "--tracing-header", "--verbose", "-C", "-v",
    ]
    let optionArguments = arguments.prefix { $0 != "--" }
    if optionArguments.contains(where: {
        ["--help", "-h", "--version", "--help=true", "-h=true", "--version=true"].contains($0)
    }) {
        return .readOnly
    }

    var index = 0
    while index < optionArguments.count {
        let argument = optionArguments[index]
        if !argument.hasPrefix("-") { break }
        let hasAttachedShortValue = ["-C", "-v"].contains {
            argument.hasPrefix($0) && argument.count > $0.count
        }
        let optionName = argument.split(separator: "=", maxSplits: 1).first.map(String.init)
        let hasKnownInlineValue = argument.contains("=") && (optionName.map {
            booleanOptions.contains($0) || valueOptions.contains($0)
        } ?? false)
        if booleanOptions.contains(argument) || hasKnownInlineValue || hasAttachedShortValue
        {
            index += 1
        } else if valueOptions.contains(argument) {
            guard index + 1 < optionArguments.count else { return .unknown }
            index += 2
        } else {
            return .unknown
        }
    }
    guard index < optionArguments.count else { return .unknown }
    let words = optionArguments[index...].map { $0.lowercased() }

    if words.count == 1 && [
        "api", "deployment", "env", "insights", "org", "package", "plugin",
        "policy", "project", "schema", "state", "template",
    ].contains(words[0]) {
        return .readOnly
    }

    if words.starts(with: ["about", "env"])
        || words.starts(with: ["plugin", "list"])
        || words.starts(with: ["plugin", "ls"])
    {
        return .readOnly
    }
    if words.starts(with: ["stack", "unselect"])
        || words.starts(with: ["plugin", "remove"])
        || words.starts(with: ["plugin", "rm"])
        || words.starts(with: ["plugin", "delete"])
        || words.starts(with: ["package", "new"])
        || words.starts(with: ["package", "create"])
        || words.starts(with: ["package", "setup"])
        || words.starts(with: ["policy", "new"])
        || words.starts(with: ["policy", "create"])
        || words.starts(with: ["policy", "setup"])
        || words.first == "logout"
    {
        return .mutating
    }

    guard let policy = secretGateCommandPolicies["pulumi"] else { return .unknown }
    return commandPolicyClassification(policy, words)
}

// Keep global-option handling aligned with runpodctl 2.8.0 so the prompt can
// describe gated API commands without treating their output format as a verb.
private func runpodctlCommandWords(_ arguments: [String]) -> [String]? {
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if argument == "--output" || argument == "-o" {
            guard index + 1 < arguments.count else { return nil }
            index += 2
        } else if argument.hasPrefix("--output=") || argument.hasPrefix("-o=")
            || (argument.hasPrefix("-o") && argument.count > 2)
        {
            index += 1
        } else if ["--help", "-h", "--help=true", "-h=true", "--version", "-v", "--version=true", "-v=true"].contains(argument) {
            return ["help"]
        } else if argument == "--help=false" || argument == "-h=false" {
            index += 1
        } else if argument.hasPrefix("-") {
            return nil
        } else {
            return Array(arguments[index...])
        }
    }
    return []
}

private func sentryCLIRequestClassification(
    _ arguments: [String]
) -> SecretGateRequestClassification {
    let optionsWithValues = ["--auth-token", "--header", "--log-level", "--url"]
    var words: [String] = []
    var index = 0
    while index < arguments.count, words.count < 3 {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            if argument == "--auth-token" { return .secretDump }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") }) {
            if argument.hasPrefix("--auth-token=") { return .secretDump }
            index += 1
        } else if ["--help", "-h", "--version", "-v"].contains(argument) {
            return .readOnly
        } else if ["--quiet", "--silent", "--allow-failure"].contains(argument) {
            index += 1
        } else if argument == "--" || argument.hasPrefix("-") {
            return .unknown
        } else {
            words.append(argument)
            index += 1
        }
    }
    guard !words.isEmpty, let policy = secretGateCommandPolicies["sentry-cli"] else {
        return .unknown
    }
    let candidates = (1...words.count).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if policy.readOnly.contains(candidate) { return .readOnly }
        if policy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func snowflakeCLIRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let optionsWithValues = [
        "--config-file", "--pycharm-debug-library-path", "--pycharm-debug-server-host",
        "--pycharm-debug-server-port",
    ]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") })
            || ["--disable-external-command-plugins", "--commands-registration"].contains(argument)
        {
            index += 1
        } else if ["--help", "-h", "--version", "--info", "--docs", "--structure",
                   "--install-completion", "--show-completion"].contains(argument)
        {
            return .readOnly
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count else { return .unknown }
    let words = Array(arguments[index...])
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if snowflakeCLICommandPolicy.secretDump.contains(candidate) { return .secretDump }
        if snowflakeCLICommandPolicy.readOnly.contains(candidate) { return .readOnly }
        if snowflakeCLICommandPolicy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

// Reviewed against Snowflake CLI v3.26.0's built-in command structure. SQL,
// dbt passthrough, external plugins, and future commands remain Unknown.
private let snowflakeCLICommandPolicy = SecretGateCommandPolicy(
    """
    app diff,app open,app validate,app events,app version list,app release-directive list,
    app release-channel list,connection test,cortex search,cortex complete,cortex extract-answer,
    cortex sentiment,cortex summarize,cortex translate,dbt list,dbt describe,dcm list,dcm plan,
    dcm raw-analyze,dcm describe,dcm list-deployments,dcm preview,dcm test,git list,git describe,
    git list-branches,git list-tags,git list-files,logs,notebook get-url,notebook open,object list,
    object describe,snowpark list,snowpark describe,snowpark package lookup,
    spcs compute-pool list,spcs compute-pool describe,spcs compute-pool status,spcs service list,
    spcs service describe,spcs service status,spcs service logs,spcs service events,
    spcs service metrics,spcs service list-endpoints,spcs service list-instances,
    spcs service list-containers,spcs service list-roles,spcs service remote-build-status,
    spcs service remote-build-history,spcs image-registry url,spcs image-repository list,
    spcs image-repository list-images,spcs image-repository list-tags,
    spcs image-repository url,stage list,stage describe,stage list-files,stage diff,streamlit list,
    streamlit describe,streamlit get-url,streamlit logs,ws version list
    """,
    """
    app setup,app run,app teardown,app deploy,app publish,app version create,app version drop,
    app release-directive set,app release-directive unset,app release-directive add-accounts,
    app release-directive remove-accounts,app release-channel add-accounts,
    app release-channel remove-accounts,app release-channel set-accounts,
    app release-channel add-version,app release-channel remove-version,dbt drop,dbt copy,dbt deploy,
    dcm deploy,dcm purge,dcm create,dcm drop,dcm drop-deployment,dcm refresh,git drop,git setup,
    git fetch,git copy,git execute,notebook execute,notebook create,notebook deploy,object drop,
    object create,snowpark deploy,snowpark build,snowpark execute,snowpark drop,
    snowpark package upload,snowpark package create,spcs compute-pool drop,
    spcs compute-pool create,spcs compute-pool deploy,spcs compute-pool stop-all,
    spcs compute-pool suspend,spcs compute-pool resume,spcs compute-pool set,
    spcs compute-pool unset,spcs service drop,spcs service create,spcs service deploy,
    spcs service execute-job,spcs service upgrade,spcs service suspend,spcs service resume,
    spcs service set,spcs service unset,spcs service build-image,spcs service remote-build,
    spcs image-registry login,spcs image-repository drop,spcs image-repository create,
    spcs image-repository deploy,stage drop,stage copy,stage create,stage remove,stage execute,
    streamlit drop,streamlit execute,streamlit share,streamlit deploy,ws bundle,ws deploy,ws drop,
    ws validate,ws version create,ws version drop
    """,
    secretDump: "spcs image-registry token"
)

private func snykRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let optionsWithValues = [
        "--integration-name", "--json-file-output", "--log-level", "--max-attempts", "--org",
        "--sarif-file-output", "--severity-threshold",
    ]
    let flags = [
        "--disable_analytics", "--debug", "-d", "--include-ignores", "--insecure", "--json",
        "--proxy-noauth", "--sarif",
    ]
    var words: [String] = []
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if argument == "--" { break }
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") })
            || flags.contains(argument)
        {
            index += 1
        } else if ["--help", "-h", "--version", "-v", "--about"].contains(argument) {
            return .readOnly
        } else if argument.hasPrefix("-") {
            if words.isEmpty { return .unknown }
            index += 1
        } else {
            words.append(argument)
            index += 1
        }
    }
    guard let command = words.first else { return .unknown }

    if snykAlias(command, "test", minimum: 1) { return .readOnly }
    if snykAlias(command, "monitor", minimum: 1)
        || snykAlias(command, "fix", minimum: 1)
        || snykAlias(command, "ignore", minimum: 1)
    {
        return .mutating
    }

    switch command {
    case "whoami", "doctor", "aibom", "agent-scan", "mcp-scan", "language-server":
        return .readOnly
    case "sbom":
        return words.dropFirst().first == "monitor" ? .mutating : .readOnly
    case "mcp":
        return .mutating
    case "apps", "app", "ap":
        return words.dropFirst().first == "create" ? .mutating : .unknown
    case "container":
        guard let subcommand = words.dropFirst().first else { return .unknown }
        if snykAlias(subcommand, "monitor", minimum: 1) { return .mutating }
        return snykAlias(subcommand, "test", minimum: 1) || subcommand == "sbom"
            ? .readOnly : .unknown
    case "unmanaged":
        guard let subcommand = words.dropFirst().first else { return .unknown }
        if snykAlias(subcommand, "monitor", minimum: 1) { return .mutating }
        return snykAlias(subcommand, "test", minimum: 1) ? .readOnly : .unknown
    case "code":
        return words.dropFirst().first.map { snykAlias($0, "test", minimum: 1) } == true
            ? .readOnly : .unknown
    case "iac":
        guard let subcommand = words.dropFirst().first else { return .unknown }
        if snykAlias(subcommand, "test", minimum: 1)
            || snykAlias(subcommand, "describe", minimum: 1)
        {
            return .readOnly
        }
        return .mutating
    case "secrets":
        guard words.dropFirst().first == "test" else { return .unknown }
        return arguments.contains(where: { $0 == "--report" || $0.hasPrefix("--report=") })
            ? .mutating : .readOnly
    case "tools":
        return words.dropFirst().first == "connectivity-check" ? .readOnly : .unknown
    case "agent":
        switch words.dropFirst().first {
        case "test": return .readOnly
        case "feedback": return .mutating
        default: return .unknown
        }
    case "cos":
        let path = words.prefix(3).joined(separator: " ")
        if [
            "cos finding get", "cos finding list", "cos scan list", "cos scan report",
            "cos scan status", "cos target dump", "cos target get", "cos target list",
        ].contains(path) {
            return .readOnly
        }
        if [
            "cos scan cancel", "cos scan start", "cos target create", "cos target delete",
            "cos target update",
        ].contains(path) {
            return .mutating
        }
        return .unknown
    default:
        return .unknown
    }
}

private func snykAlias(_ argument: String, _ command: String, minimum: Int) -> Bool {
    argument.count >= minimum && command.hasPrefix(argument)
}

private func transifexRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let words = Array(arguments.prefix { $0 != "--" })
    if words.contains(where: { ["--help", "-h", "--version", "-v"].contains($0) }) {
        return .readOnly
    }

    let optionsWithValues = ["--root-config", "--config", "-c", "--token", "-t", "--hostname", "-H", "--cacert"]
    let optionsWithJoinedValues = ["--root-config=", "--config=", "-c=", "--token=", "--hostname=", "-H=", "--cacert="]
    var index = 0
    while index < words.count {
        let argument = words[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < words.count else { return .unknown }
            index += 2
        } else if optionsWithJoinedValues.contains(where: { argument.hasPrefix($0) }) {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < words.count else { return .unknown }

    switch words[index].lowercased() {
    case "status":
        return .readOnly
    case "merge", "push", "pull", "delete":
        return .mutating
    case "add", "a":
        return transifexAddRequestClassification(Array(words.dropFirst(index + 1)))
    default:
        return .unknown
    }
}

private func transifexAddRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let localOptions = ["--organization", "--project", "--resource", "--file-filter", "--type"]
    var index = 0
    var hasLocalOption = false
    var firstPositional: String?
    while index < arguments.count {
        let argument = arguments[index]
        if localOptions.contains(argument) || argument == "--resource-name" {
            hasLocalOption = hasLocalOption || localOptions.contains(argument)
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if localOptions.contains(where: { argument.hasPrefix("\($0)=") })
            || argument.hasPrefix("--resource-name=")
        {
            hasLocalOption = hasLocalOption || !argument.hasPrefix("--resource-name=")
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            if firstPositional == nil { firstPositional = argument.lowercased() }
            index += 1
        }
    }
    return firstPositional == "remote" || !hasLocalOption ? .mutating : .unknown
}

private func travisRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    guard let first = arguments.first else { return .unknown }
    let command = (first.hasPrefix("--") ? String(first.dropFirst(2)) : first).lowercased()
    let options = arguments.dropFirst().prefix { $0 != "--" }
    if options.contains("--debug-http") { return .secretDump }
    if ["help", "version", "-h", "-?", "-v"].contains(command)
        || options.contains(where: { ["-h", "--help"].contains($0) })
    {
        return .readOnly
    }

    switch command {
    case "accounts", "branches", "history", "lint", "logs", "monitor", "open", "pubkey", "raw",
         "repos", "requests", "show", "status", "whatsup", "whoami":
        return .readOnly
    case "cancel", "console", "disable", "enable", "encrypt", "encrypt-file", "init", "restart",
         "setup", "sync":
        return .mutating
    case "token":
        return .secretDump
    case "cache":
        return options.contains("-d") || options.contains("--delete") ? .mutating : .readOnly
    case "env":
        if !Set(options).isDisjoint(with: ["set", "unset", "copy", "clear"]) { return .mutating }
        return options.contains("list") ? .readOnly : .unknown
    case "settings":
        return options.contains(where: {
            ["-t", "--enable", "-f", "--disable", "-s", "--set", "-c", "--configure"].contains($0)
                || $0.hasPrefix("--set=")
        }) ? .mutating : .readOnly
    case "sshkey":
        return options.contains(where: {
            ["-D", "--delete", "-u", "--upload", "-s", "--stdin", "-g", "--generate"].contains($0)
                || $0.hasPrefix("--upload=")
        }) ? .mutating : .readOnly
    default:
        return .unknown
    }
}

// Reviewed against Vault v2.1.0. New commands remain Unknown until their
// authority and output sensitivity are reviewed.
private func vaultRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let words = arguments.prefix { $0 != "--" }.map { $0.lowercased() }
    guard let command = words.first else { return .unknown }
    if words.contains(where: { ["-h", "-help", "--help"].contains($0) })
        || vaultFlagIsEnabled(words, "output-curl-string")
        || vaultFlagIsEnabled(words, "output-policy")
    {
        return .readOnly
    }
    if vaultFlagIsEnabled(words, "autocomplete-install")
        || vaultFlagIsEnabled(words, "autocomplete-uninstall")
    {
        return .localWrite
    }

    let subcommand = words.dropFirst().first
    switch command {
    case "help", "version", "--version", "-version", "-v", "status", "list", "path-help", "version-history":
        return .readOnly
    case "read", "debug", "monitor", "ssh", "unwrap", "login":
        return .secretDump
    case "write", "delete", "patch":
        return .mutating
    case "agent":
        return subcommand == "generate-config" ? .localWrite : .unknown
    case "events":
        return subcommand == "subscribe" ? .secretDump : .unknown
    case "audit":
        if subcommand == "list" { return .readOnly }
        return ["disable", "enable"].contains(subcommand) ? .mutating : .unknown
    case "auth":
        if ["help", "list"].contains(subcommand) { return .readOnly }
        return ["disable", "enable", "move", "tune"].contains(subcommand) ? .mutating : .unknown
    case "lease":
        if subcommand == "lookup" { return .readOnly }
        return ["renew", "revoke"].contains(subcommand) ? .mutating : .unknown
    case "namespace":
        if ["list", "lookup"].contains(subcommand) { return .readOnly }
        return ["create", "delete", "lock", "patch", "unlock"].contains(subcommand) ? .mutating : .unknown
    case "operator":
        return vaultOperatorRequestClassification(Array(words.dropFirst()))
    case "pki":
        if ["health-check", "list-intermediates", "verify-sign"].contains(subcommand) { return .readOnly }
        return ["issue", "reissue"].contains(subcommand) ? .secretDump : .unknown
    case "plugin":
        if subcommand == "runtime" {
            let operation = words.dropFirst(2).first
            if ["info", "list"].contains(operation) { return .readOnly }
            return ["deregister", "register"].contains(operation) ? .mutating : .unknown
        }
        if ["info", "list", "reload-status"].contains(subcommand) { return .readOnly }
        return ["deregister", "register", "reload"].contains(subcommand) ? .mutating : .unknown
    case "policy":
        if ["list", "read"].contains(subcommand) { return .readOnly }
        if subcommand == "fmt" { return .localWrite }
        return ["delete", "write"].contains(subcommand) ? .mutating : .unknown
    case "print":
        return subcommand == "token" ? .secretDump : .unknown
    case "secrets":
        if subcommand == "list" { return .readOnly }
        return ["disable", "enable", "move", "tune"].contains(subcommand) ? .mutating : .unknown
    case "transform", "transit":
        return ["import", "import-version"].contains(subcommand) ? .mutating : .unknown
    case "token":
        if ["capabilities", "lookup"].contains(subcommand) { return .readOnly }
        if subcommand == "create" { return .secretDump }
        return ["renew", "revoke"].contains(subcommand) ? .mutating : .unknown
    case "kv":
        return vaultKVRequestClassification(Array(words.dropFirst()))
    default:
        return .unknown
    }
}

private func vaultOperatorRequestClassification(_ words: [String]) -> SecretGateRequestClassification {
    guard let command = words.first else { return .unknown }
    if ["key-status", "members", "usage", "utilization"].contains(command) { return .readOnly }
    if command == "generate-root" {
        if vaultFlagIsEnabled(words, "status") { return .readOnly }
        if vaultFlagIsEnabled(words, "cancel") { return .mutating }
        return .secretDump
    }
    if ["diagnose", "init"].contains(command) { return .secretDump }
    if ["migrate", "rotate", "seal", "step-down", "unseal"].contains(command) { return .mutating }
    if command == "rekey" {
        if vaultFlagIsEnabled(words, "status") { return .readOnly }
        if vaultFlagIsEnabled(words, "cancel") || vaultFlagIsEnabled(words, "backup-delete")
        {
            return .mutating
        }
        return .secretDump
    }
    guard command == "raft", let operation = words.dropFirst().first else { return .unknown }
    if ["join", "remove-peer"].contains(operation) { return .mutating }
    if operation == "list-peers" { return .readOnly }
    let nested = words.dropFirst(2).first
    if operation == "autopilot" {
        if ["get-config", "state"].contains(nested) { return .readOnly }
        return nested == "set-config" ? .mutating : .unknown
    }
    if operation == "snapshot" {
        if nested == "inspect" { return .readOnly }
        if nested == "save" { return .secretDump }
        return nested == "restore" ? .mutating : .unknown
    }
    return .unknown
}

private func vaultFlagIsEnabled(_ words: [String], _ name: String) -> Bool {
    words.contains { word in
        for flag in ["-\(name)", "--\(name)"] {
            if word == flag { return true }
            if word.hasPrefix("\(flag)=")
                && ["1", "t", "true"].contains(String(word.dropFirst(flag.count + 1)))
            {
                return true
            }
        }
        return false
    }
}

private func vaultKVRequestClassification(_ words: [String]) -> SecretGateRequestClassification {
    guard let command = words.first else { return .unknown }
    if command == "get" || (command == "metadata" && words.dropFirst().first == "get") {
        return .secretDump
    }
    if command == "list" { return .readOnly }
    if command == "metadata" {
        return ["delete", "patch", "put"].contains(words.dropFirst().first) ? .mutating : .unknown
    }
    return ["delete", "destroy", "enable-versioning", "patch", "put", "rollback", "undelete"].contains(command)
        ? .mutating : .unknown
}

// Reviewed against vt-cli v1.3.1. New top-level commands remain Unknown until
// their authority and output behavior are reviewed.
private func virustotalRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let arguments = Array(arguments.prefix { $0 != "--" })
    if arguments.contains(where: { ["-h", "--help"].contains($0) }) { return .readOnly }
    if arguments.contains(where: virustotalVerboseFlagIsEnabled) { return .secretDump }
    if virustotalInvocationSelectsCustomHost(arguments) { return .secretDump }

    let optionsWithValues = ["--apikey", "-k", "--format", "--host", "--proxy"]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") })
            || (argument.hasPrefix("-k") && argument.count > 2)
            || virustotalBooleanFlagIsRecognized(argument)
        {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count else { return .unknown }
    let words = Array(arguments[index...])

    switch words[0] {
    case "completion", "version":
        return .readOnly
    case "gendoc", "init", "download", "dl":
        return .localWrite
    case "analysis", "an", "domain", "file", "ip", "meta", "search", "url":
        return .readOnly
    case "scan":
        return .mutating
    case "collection":
        return ["create", "rename", "update", "remove", "delete"].contains(words.dropFirst().first) ? .mutating : .readOnly
    case "group", "user":
        guard words.dropFirst().first == "privileges" else { return .readOnly }
        return ["grant", "revoke"].contains(words.dropFirst(2).first) ? .mutating : .unknown
    case "iocstream", "is":
        return words.dropFirst().first == "delete" ? .mutating : .readOnly
    case "retrohunt", "rh":
        return ["start", "abort", "delete", "del", "rm"].contains(words.dropFirst().first) ? .mutating : .readOnly
    case "monitor":
        if words.dropFirst().first == "download" { return .localWrite }
        return ["upload", "delete", "deletedetails", "setdetails"].contains(words.dropFirst().first) ? .mutating : .readOnly
    case "monitorpartner":
        return words.dropFirst().first == "download" ? .localWrite : .readOnly
    case "threatprofile":
        return ["create", "update", "delete"].contains(words.dropFirst().first) ? .mutating : .readOnly
    case "hunting", "ht":
        guard let area = words.dropFirst().first else { return .unknown }
        if ["notification", "nt"].contains(area) {
            return words.dropFirst(2).first == "delete" ? .mutating : .readOnly
        }
        guard ["ruleset", "rs"].contains(area) else { return .unknown }
        return ["add", "delete", "del", "rm", "disable", "enable", "notification_emails", "rename", "setlimit", "update"]
            .contains(words.dropFirst(2).first) ? .mutating : .readOnly
    default:
        return .unknown
    }
}

private func virustotalVerboseFlagIsEnabled(_ argument: String) -> Bool {
    let parts = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
    let flag = parts[0]
    let isVerbose = flag == "--verbose"
        || flag == "-v"
        || (flag.hasPrefix("-") && flag.dropFirst().allSatisfy { ["s", "v"].contains($0) } && flag.contains("v"))
    guard isVerbose else { return false }
    guard parts.count == 2 else { return true }
    return !["0", "f", "false"].contains(parts[1].lowercased())
}

private func virustotalBooleanFlagIsRecognized(_ argument: String) -> Bool {
    let flag = argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[0]
    if ["--silent", "--verbose"].contains(flag) { return true }
    let shortFlags = flag.dropFirst()
    return flag.hasPrefix("-") && !shortFlags.isEmpty && shortFlags.allSatisfy { ["s", "v"].contains($0) }
}

private func virustotalInvocationSelectsCustomHost(_ arguments: [String]) -> Bool {
    arguments.enumerated().contains { index, argument in
        let host = argument == "--host"
            ? arguments.dropFirst(index + 1).first
            : argument.hasPrefix("--host=") ? String(argument.dropFirst("--host=".count)) : nil
        return host.map { !$0.isEmpty && $0.caseInsensitiveCompare("www.virustotal.com") != .orderedSame } ?? false
    }
}

// Reviewed against vultr-cli v3.11.0. New command paths remain Unknown until
// their authority and response fields are reviewed.
private func vultrRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let arguments = Array(arguments.prefix { $0 != "--" })

    let optionsWithValues = ["--config", "--output", "-o"]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if ["-h", "--help"].contains(argument) {
            return .readOnly
        } else if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") })
            || (argument.hasPrefix("-o") && argument.count > 2)
        {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count else { return .unknown }
    let root = vultrCanonicalRoot(arguments[index])
    let path = Array(arguments.dropFirst(index + 1))
    if vultrPublicRoots.contains(root) { return .readOnly }
    guard vultrAuthenticatedRoots.contains(root), let commandPath = vultrCommandPath(root: root, path: path),
          let operation = commandPath.last
    else {
        return .unknown
    }

    if vultrUsesOrReturnsSecret(root: root, commandPath: commandPath, arguments: path) { return .secretDump }
    if vultrReadOnlyOperations.contains(operation) { return .readOnly }
    if vultrMutatingOperations.contains(operation) { return .mutating }
    return .unknown
}

private func vultrCanonicalRoot(_ root: String) -> String {
    switch root {
    case "a", "app", "application", "applications": "apps"
    case "b", "backup": "backups"
    case "bm": "bare-metal"
    case "bs": "block-storage"
    case "cr": "container-registry"
    case "fw": "firewall"
    case "k": "kubernetes"
    case "log": "logs"
    case "o": "os"
    case "p", "plan": "plans"
    case "r", "region": "regions"
    case "rip": "reserved-ip"
    case "sn": "snapshot"
    case "ss", "startup-script": "script"
    case "ssh", "ssh-keys", "sshkeys": "ssh-key"
    case "u", "users": "user"
    case "v": "version"
    default: root
    }
}

private func vultrCommandPath(root: String, path: [String]) -> [String]? {
    var commandPath: [String] = []
    var index = 0
    while index < path.count {
        let word = path[index]
        if ["--config", "--output", "-o"].contains(word) {
            guard index + 1 < path.count else { return nil }
            index += 2
            continue
        }
        if word.hasPrefix("--config=") || word.hasPrefix("--output=") || (word.hasPrefix("-o") && word.count > 2) {
            index += 1
            continue
        }
        if root == "bare-metal" && ["ipv4", "ipv6"].contains(word) { return commandPath + [word] }
        if vultrReadOnlyOperations.contains(word) || vultrMutatingOperations.contains(word) {
            return commandPath + [word]
        }
        guard vultrCommandGroups.contains(word) else { return nil }
        commandPath.append(word)
        index += 1
    }
    return nil
}

private func vultrUsesOrReturnsSecret(root: String, commandPath: [String], arguments: [String]) -> Bool {
    guard let operation = commandPath.last else { return false }
    if root == "kubernetes" && commandPath == ["config"] { return true }
    if root == "cdn" && commandPath == ["push", "create-endpoint"] { return true }
    if root == "container-registry" {
        return ["create", "get", "list"].contains(commandPath.first)
            || commandPath == ["credentials", "docker"]
    }
    if root == "object-storage" {
        return ["create", "get", "list", "regenerate-keys"].contains(commandPath.first)
    }
    if root == "inference" {
        return ["create", "get", "list", "update"].contains(commandPath.first)
    }
    if ["bare-metal", "instance"].contains(root) {
        return ["create", "get", "list"].contains(commandPath.first)
            || commandPath == ["user-data", "get"]
            || commandPath == ["user-data", "set"]
            || root == "bare-metal" && commandPath == ["vnc"]
    }
    if root == "database" {
        return ["create", "get", "list", "update"].contains(commandPath.first)
            || commandPath.first == "user" && ["create", "get", "list", "update"].contains(operation)
            || commandPath.first == "migration" && ["get", "start"].contains(operation)
            || commandPath.first == "connector" && ["create", "get", "list", "update"].contains(operation)
            || commandPath == ["read-replica", "create"]
            || commandPath == ["backup", "fork"]
    }
    if root == "script" && ["create", "get", "list", "update"].contains(commandPath.first) { return true }
    if root == "load-balancer" && commandPath == ["ssl", "set-certificate"] { return true }
    if root == "load-balancer" && commandPath == ["create"]
        && vultrHasAnyOption(arguments, ["--private-key", "--private-key-b64"])
    { return true }
    if root == "user" && ["create", "update"].contains(commandPath.first)
        && vultrHasAnyOption(arguments, ["--password", "-p"])
    { return true }
    return false
}

private func vultrHasAnyOption(_ arguments: [String], _ options: Set<String>) -> Bool {
    arguments.contains { argument in
        options.contains(argument) || options.contains { argument.hasPrefix("\($0)=") }
    }
}

private let vultrPublicRoots = SecretGateCommandPolicy.commands("apps,completion,help,marketplace,os,plans,regions,version")
private let vultrAuthenticatedRoots = SecretGateCommandPolicy.commands("account,backups,bare-metal,billing,block-storage,cdn,container-registry,database,dns,firewall,inference,instance,iso,kubernetes,load-balancer,logs,object-storage,reserved-ip,script,snapshot,ssh-key,user,vpc")
private let vultrCommandGroups = SecretGateCommandPolicy.commands("acl,advanced-option,alert,app,artifact,available-connector,backup,cluster,connection-pool,connector,credentials,db,domain,firewall,firewall-rule,forwarding,group,history,image,invoice,ipv4,ipv6,iso,kafka-connect,kafka-rest,maintenance,migration,nat-gateway,node,node-pool,os,plan,port-forwarding-rule,pull,push,quota,read-replica,record,repository,reverse-dns,rule,schema-registry,ssl,tier,topic,upgrades,usage,user,user-data,version,vpc")
private let vultrReadOnlyOperations = SecretGateCommandPolicy.commands("bandwidth,dnssec-info,get,get-file,get-schema,get-status,info,items,list,list-files,list-ipv6,plans,public,regions,soa-info,status,tags,tiers,versions,vnc,ipv4,ipv6")
private let vultrMutatingOperations = SecretGateCommandPolicy.commands("attach,change,config,convert,create,create-endpoint,create-url,default-ipv4,delete,delete-file,delete-ipv6,destroy,detach,disable-auto-ssl,dnssec,docker,fork,halt,label,pause,promote,purge,reboot,recycle,regenerate-keys,reinstall,resize,restart,restart-task,restore,resume,set,set-auto-ssl,set-certificate,set-ipv4,set-ipv6,soa-update,start,stop,update,update-firewall-group,upgrade")

// Reviewed against Apache OpenWhisk CLI 1.2.0 (7c47ef1). Unknown commands
// remain Unknown until their authority is reviewed.
private func wskRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    var index = 0
    while index < arguments.count {
        if ["help", "--help", "-h", "version", "--version"].contains(arguments[index]) {
            return .readOnly
        }
        guard let next = wskIndexAfterGlobalOption(arguments, index) else { break }
        index = next
    }
    guard index < arguments.count else { return .unknown }
    let root = arguments[index]
    guard !root.hasPrefix("-") else { return .unknown }
    index += 1
    if root == "list" { return .readOnly }

    while index < arguments.count, let next = wskIndexAfterGlobalOption(arguments, index) {
        index = next
    }
    guard index < arguments.count else { return .unknown }
    let operation = arguments[index]
    if ["help", "--help", "-h"].contains(operation) { return .readOnly }
    index += 1
    if index < arguments.count, ["help", "--help", "-h"].contains(arguments[index]) {
        return .readOnly
    }
    let command = "\(root) \(operation)"
    let trailing = Array(arguments.dropFirst(index))

    switch command {
    case "action get", "package get", "trigger get":
        return trailing.contains("--summary") || trailing.contains("-s") ? .readOnly : .secretDump
    case "activation get", "activation logs", "activation poll", "activation result":
        return .secretDump
    case "activation list":
        return trailing.contains("--full") || trailing.contains("-f") ? .secretDump : .readOnly
    case "action invoke":
        return trailing.contains("--result") || trailing.contains("-r") ? .secretDump : .mutating
    case "property get":
        return wskPropertyGetClassification(trailing)
    case "property set", "property unset", "sdk install", "project export":
        return .localWrite
    case "action list", "api get", "api list", "namespace get", "namespace list", "package list",
         "rule get", "rule list", "rule status", "trigger list":
        return .readOnly
    case "action create", "action delete", "action update", "api create", "api delete", "package bind",
         "package create", "package delete", "package refresh", "package update", "project deploy",
         "project sync", "project undeploy", "rule create", "rule delete", "rule disable", "rule enable",
         "rule update", "trigger create", "trigger delete", "trigger fire", "trigger update":
        return .mutating
    default:
        return .unknown
    }
}

private func wskIndexAfterGlobalOption(_ arguments: [String], _ index: Int) -> Int? {
    let argument = arguments[index]
    if ["--debug", "-d", "--insecure", "-i", "--verbose", "-v"].contains(argument) {
        return index + 1
    }
    if ["--cert", "--key", "--auth", "-u", "--apihost", "--apiversion"].contains(argument) {
        return index + 1 < arguments.count ? index + 2 : nil
    }
    if ["--cert=", "--key=", "--auth=", "--apihost=", "--apiversion="].contains(where: {
        argument.hasPrefix($0)
    }) || argument.hasPrefix("-u") && argument.count > 2 {
        return index + 1
    }
    return nil
}

private func wskPropertyGetClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    guard !arguments.isEmpty else { return .secretDump }
    var selectedProperty = false
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if ["--auth", "--all"].contains(argument)
            || ["--auth=", "--all="].contains(where: { argument.hasPrefix($0) })
        {
            return .secretDump
        }
        if argument == "--namespace" || argument.hasPrefix("--namespace=") {
            selectedProperty = true
            index += 1
            continue
        }
        if ["--cert", "--key", "--apihost", "--apiversion", "--apibuild", "--apibuildno", "--cliversion"]
            .contains(argument)
        {
            selectedProperty = true
            index += 1
            continue
        }
        if ["--debug", "-d", "--insecure", "-i", "--verbose", "-v"].contains(argument) {
            index += 1
            continue
        }
        if ["--output", "-o"].contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
            continue
        }
        if argument.hasPrefix("--output=") {
            index += 1
            continue
        }
        return .unknown
    }
    return selectedProperty ? .readOnly : .secretDump
}

// Reviewed against Akamai CLI 2.0.5 (cae602d). Installed package commands
// remain Unknown because each package defines its own authority.
private func akamaiRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if ["--help", "-h", "--version"].contains(argument) { return .readOnly }
        if argument == "--" {
            index += 1
            break
        }
        if ["--bash", "--zsh", "--generate-bash-completion"].contains(argument) {
            index += 1
            continue
        }
        if ["--edgerc", "-e", "--section", "-s", "--accountkey", "--account-key", "--proxy"]
            .contains(argument)
        {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
            continue
        }
        if ["--edgerc=", "-e=", "--section=", "-s=", "--accountkey=", "--account-key=", "--proxy="]
            .contains(where: { argument.hasPrefix($0) })
        {
            index += 1
            continue
        }
        if argument == "--daemon" || argument.hasPrefix("-") { return .unknown }
        break
    }
    guard index < arguments.count else { return .readOnly }
    let command = arguments[index]
    let trailing = Array(arguments.dropFirst(index + 1))
    if trailing.first.map({ ["help", "--help", "-h", "--version"].contains($0) }) == true {
        return .readOnly
    }
    switch command {
    case "help", "list", "search":
        return .readOnly
    case "get", "install", "uninstall", "update", "upgrade":
        return .localWrite
    case "config":
        guard let operation = trailing.first else { return .unknown }
        if ["get", "list"].contains(operation) { return .readOnly }
        return ["set", "unset", "rm"].contains(operation) ? .localWrite : .unknown
    default:
        return .unknown
    }
}

private func algoliaRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    for (index, argument) in arguments.prefix(while: { $0 != "--" }).enumerated() {
        if ["--help", "-h", "--version", "-v"].contains(argument),
           index == 0 || !arguments[index - 1].hasPrefix("-") {
            return .readOnly
        }
    }

    let optionsWithValues = ["--profile", "-p", "--application-id", "--api-key", "--admin-api-key", "--search-hosts"]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") }) {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count,
          let policy = secretGateCommandPolicies["algolia"] else { return .unknown }
    let words = Array(arguments[index...])
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if policy.secretDump.contains(candidate) { return .secretDump }
        if policy.readOnly.contains(candidate) { return .readOnly }
        if policy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func argocdRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let arguments = arguments.map { $0 == "-H" ? "-H" : $0.lowercased() }
    guard !arguments.isEmpty else { return .unknown }
    for (index, argument) in arguments.prefix(while: { $0 != "--" }).enumerated() {
        if ["--help", "-h", "--version"].contains(argument),
           index == 0 || !arguments[index - 1].hasPrefix("-") {
            return .readOnly
        }
    }

    let optionsWithValues = [
        "--config", "--server", "--server-crt", "--client-crt", "--client-crt-key",
        "--auth-token", "--grpc-web-root-path", "--logformat", "--loglevel", "--header", "-H",
        "--port-forward-namespace", "--http-retry-max", "--argocd-context", "--server-name",
        "--controller-name", "--redis-haproxy-name", "--redis-name", "--repo-server-name",
        "--redis-compress", "--kube-context",
    ]
    let booleanOptions = [
        "--plaintext", "--insecure", "--grpc-web", "--port-forward", "--core", "--prompts-enabled",
    ]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") })
            || booleanOptions.contains(argument)
            || booleanOptions.contains(where: { argument.hasPrefix("\($0)=") })
        {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count,
          let policy = secretGateCommandPolicies["argocd"] else { return .unknown }
    var words = Array(arguments[index...])
    if words[0] == "project" { words[0] = "proj" }
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if policy.secretDump.contains(candidate) { return .secretDump }
        if policy.readOnly.contains(candidate) { return .readOnly }
        if policy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func astCLIRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let arguments = arguments.map { $0.lowercased() }
    guard !arguments.isEmpty else { return .unknown }
    for (index, argument) in arguments.prefix(while: { $0 != "--" }).enumerated() {
        if ["--help", "-h", "--version"].contains(argument),
           index == 0 || !arguments[index - 1].hasPrefix("-") {
            return .readOnly
        }
    }

    let optionsWithValues = [
        "--client-id", "--client-secret", "--proxy", "--proxy-auth-type",
        "--proxy-ntlm-domain", "--proxy-kerberos-spn", "--proxy-kerberos-krb5-conf",
        "--proxy-kerberos-ccache", "--timeout", "--base-uri", "--base-auth-uri",
        "--apikey", "--agent", "--tenant", "--retry", "--retry-delay",
        "--config-file-path", "--optional-flags", "--log-file", "--log-file-console",
    ]
    let booleanOptions = ["--debug", "--insecure", "--ignore-proxy", "--apikey-override"]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") })
            || booleanOptions.contains(argument)
            || booleanOptions.contains(where: { argument.hasPrefix("\($0)=") })
        {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count else { return .unknown }
    let words = Array(arguments[index...])

    if words[0] == "mcp" {
        return words.count == 1 || words.dropFirst().first == "bridge" ? .mutating : .unknown
    }
    if words[0] == "ignore-vulnerability" { return .localWrite }
    if words[0] == "version" || words[0] == "completion" { return .readOnly }
    if words[0] == "configure" {
        return words.dropFirst().first == "show" ? .secretDump : .localWrite
    }
    if words.starts(with: ["auth", "register"]) { return .secretDump }
    if words.starts(with: ["auth", "login"]) || words.starts(with: ["auth", "logout"]) {
        return .localWrite
    }
    if words.starts(with: ["utils", "env"]) { return .secretDump }
    if words.starts(with: ["utils", "completion"])
        || words.starts(with: ["utils", "contributor-count"])
        || words.starts(with: ["utils", "mask"])
        || words.starts(with: ["hooks", "pre-commit", "secrets-help"])
        || words.starts(with: ["hooks", "pre-receive", "secrets-scan"])
    {
        return .readOnly
    }
    if words.starts(with: ["utils", "remediation"])
        || words.starts(with: ["hooks", "agenthooks", "install"])
        || words.starts(with: ["hooks", "pre-commit", "secrets-uninstall-git-hook"])
    {
        return .localWrite
    }

    guard let policy = secretGateCommandPolicies["ast-cli"] else { return .unknown }
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if policy.secretDump.contains(candidate) { return .secretDump }
        if policy.readOnly.contains(candidate) { return .readOnly }
        if policy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func bufRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    if arguments.prefix(while: { $0 != "--" }).contains(where: {
        ["--help", "-h", "--help-tree", "--version"].contains($0)
    }) {
        return .readOnly
    }
    if arguments.contains("--") { return .unknown }
    let words = bufCommandWords(arguments)

    if words.starts(with: ["registry", "whoami"])
        || words.starts(with: ["registry", "sdk", "info"])
        || words.starts(with: ["registry", "sdk", "version"])
        || words.starts(with: ["alpha", "registry", "token", "get"])
        || words.starts(with: ["alpha", "registry", "token", "list"])
        || words.starts(with: ["beta", "registry", "webhook", "list"])
    {
        return .readOnly
    }
    if words.starts(with: ["registry", "commit"])
        || words.starts(with: ["registry", "label"])
    {
        return bufRegistryLeafClassification(words.dropFirst(2).first)
    }
    if words.starts(with: ["registry", "organization"]) {
        return bufRegistryLeafClassification(words.dropFirst(2).first)
    }
    if words.count >= 3,
       words[0] == "registry",
       ["module", "plugin", "policy"].contains(words[1])
    {
        if ["commit", "label", "settings"].contains(words[2]) {
            return bufRegistryLeafClassification(words.dropFirst(3).first)
        }
        return bufRegistryLeafClassification(words[2])
    }
    if words.starts(with: ["alpha", "registry", "token", "delete"])
        || words.starts(with: ["beta", "registry", "plugin", "delete"])
        || words.starts(with: ["beta", "registry", "plugin", "push"])
        || words.starts(with: ["beta", "registry", "webhook", "create"])
        || words.starts(with: ["beta", "registry", "webhook", "delete"])
        || words.first == "push"
        || words.starts(with: ["plugin", "push"])
        || words.starts(with: ["policy", "push"])
    {
        return .mutating
    }
    if words.first == "export"
        || words.starts(with: ["source", "edit", "deprecate"])
        || words.starts(with: ["dep", "prune"])
        || words.starts(with: ["dep", "update"])
        || words.starts(with: ["mod", "prune"])
        || words.starts(with: ["mod", "update"])
        || words.starts(with: ["plugin", "update"])
        || words.starts(with: ["policy", "update"])
    {
        return .localWrite
    }
    if words.first == "format" {
        return arguments.contains(where: { ["--write", "-w"].contains($0) || $0.hasPrefix("--write=") || $0.hasPrefix("-w=") })
            ? .localWrite : .readOnly
    }
    if ["build", "breaking", "convert", "lint", "ls-files", "stats"].contains(words.first)
        || words.starts(with: ["dep", "graph"])
        || words.starts(with: ["config", "ls-breaking-rules"])
        || words.starts(with: ["config", "ls-lint-rules"])
        || words.starts(with: ["mod", "ls-breaking-rules"])
        || words.starts(with: ["mod", "ls-lint-rules"])
        || words.starts(with: ["beta", "price"])
    {
        return .readOnly
    }
    // buf curl can invoke an arbitrary RPC and remains Unknown even when a BSR
    // schema caused the launcher to request BUF_TOKEN.
    return .unknown
}

private func bufRegistryLeafClassification(_ operation: String?) -> SecretGateRequestClassification {
    guard let operation else { return .unknown }
    if ["info", "list", "resolve"].contains(operation) { return .readOnly }
    if ["add-label", "archive", "create", "delete", "deprecate", "unarchive", "undeprecate", "update"].contains(operation) {
        return .mutating
    }
    return .unknown
}

private func bufCommandWords(_ arguments: [String]) -> [String] {
    var words: [String] = []
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if argument == "--" { break }
        if ["--log-format", "--timeout"].contains(argument) {
            index += 2
            continue
        }
        if ["--debug", "--debug=true", "--debug=false"].contains(argument)
            || argument.hasPrefix("--log-format=")
            || argument.hasPrefix("--timeout=")
        {
            index += 1
            continue
        }
        if argument.hasPrefix("-") { break }
        words.append(argument)
        index += 1
    }
    return words
}

// The protected CENSYS_* variables belong to the legacy Python CLI. The
// current Go CLI uses its own credential store and never reaches this gate.
private func censysRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    if arguments.contains("--help") || arguments.contains("-h")
        || ["--version", "-v"].contains(arguments[0])
    {
        return .readOnly
    }
    switch arguments[0] {
    case "account", "hnri", "search", "subdomains", "view":
        return .readOnly
    case "config":
        return .mutating
    case "asm":
        guard arguments.count > 1 else { return .unknown }
        switch arguments[1] {
        case "list-seeds", "list-saved-queries", "get-saved-query-by-id",
             "execute-saved-query-by-name", "execute-saved-query-by-id", "search":
            return .readOnly
        case "config", "add-seeds", "delete-seeds", "delete-all-seeds",
             "delete-labeled-seeds", "replace-labeled-seeds", "add-saved-query",
             "edit-saved-query-by-id", "delete-saved-query-by-id":
            return .mutating
        default:
            return .unknown
        }
    default:
        return .unknown
    }
}

private func checkovRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    if arguments.contains("--") { return .unknown }
    if arguments.contains("--help") || arguments.contains("-h")
        || arguments.contains("--version") || arguments.contains("-v")
        || arguments.contains("--show-config")
    {
        return .readOnly
    }
    if arguments.contains("--support") { return .mutating }
    let hasRepository = arguments.contains("--repo-id")
        || arguments.contains(where: { $0.hasPrefix("--repo-id=") })
    if hasRepository {
        let hasScanTarget = arguments.contains(where: {
            ["-d", "--directory", "-f", "--file", "--docker-image", "--image"].contains($0)
                || $0.hasPrefix("--directory=") || $0.hasPrefix("--file=")
                || $0.hasPrefix("--docker-image=") || $0.hasPrefix("--image=")
        })
        return arguments.contains("--skip-results-upload") || !hasScanTarget ? .readOnly : .mutating
    }
    if arguments.contains("--list") || arguments.contains("-l") { return .readOnly }
    return .unknown
}

private func circleCIRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    if arguments.contains("--") { return .unknown }
    if arguments.contains(where: { ["--help", "-h", "--version", "-v"].contains($0) }) {
        return .readOnly
    }

    let optionsWithValues = [
        "--config", "-c", "--endpoint", "--github-api", "--host", "--mock-telemetry", "--theme", "--token",
    ]
    let flags = [
        "--debug", "--insecure-storage", "--json", "--no-color", "--quiet", "--skip-update-check", "--trace",
    ]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") }) || flags.contains(argument) {
            index += 1
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count else { return .unknown }
    let words = Array(arguments[index...])
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if circleCICommandPolicy.secretDump.contains(candidate) { return .secretDump }
        if circleCICommandPolicy.readOnly.contains(candidate) { return .readOnly }
        if circleCICommandPolicy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

// Reviewed against circleci-cli v1.0.49592 and v0.1.47860. Arbitrary legacy
// plugins, v1 extensions, MCP tools, and raw API calls stay Unknown.
private let circleCICommandPolicy = SecretGateCommandPolicy(
    """
    auth me,artifact,certificate get,component-version,config process,config validate,context get,context list,context open,deploy list,deploy open,deploy settings,deploy version,diagnostic,dlc,follow,info,job artifacts,job get,job open,job output,job resource-usage,my runs,namespace get,orb diff,orb get,orb info,orb list,orb list-categories,orb process,orb source,orb validate,org list,org settings get,pipeline list,policy decide,policy diff,policy eval,policy fetch,policy logs,policy settings get,policy test,project get,project list,project open,project settings get,query,runner instance list,runner resource-class list,runner token list,signing-config get,signing-config list,test-result get,test-result list,workflow get,workflow list,workflow open
    """,
    """
    context create,context delete,context restriction create,context restriction delete,context secret delete,context secret store,context store-secret,deploy component create,deploy component delete,deploy environment create,deploy environment delete,deploy rollback,namespace create,namespace delete,namespace rename,orb add-to-category,orb create,orb init,orb publish,orb remove-from-category,orb unlist,pipeline create,pipeline run,policy push,policy settings set,project create,project env delete,project env set,project follow,project settings set,project trigger,runner instance delete,runner resource-class create,runner resource-class delete,runner token create,runner token delete,signing-config create,signing-config delete,workflow cancel,workflow rerun
    """
)

private func civoRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    if arguments.contains("--") { return .unknown }
    if [["--version"], ["-v"], ["version"]].contains(arguments) {
        return .readOnly
    }

    let optionsWithValues = ["--config", "--fields", "-f", "--output", "-o", "--region"]
    let inlineOptions = ["--config=", "--fields=", "--output=", "--region=", "-f", "-o"]
    var words: [String] = []
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if ["--help", "-h"].contains(argument) {
            return .readOnly
        } else if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if inlineOptions.contains(where: { argument.hasPrefix($0) })
            || ["--pretty", "--yes", "-y"].contains(argument)
            || argument.hasPrefix("--pretty=")
            || argument.hasPrefix("--yes=")
        {
            index += 1
        } else {
            words.append(argument)
            index += 1
        }
    }
    guard !words.isEmpty else { return .unknown }

    if civoInvocationLaunchesChild(words: words, arguments: arguments) { return .unknown }
    let candidates = (1...min(4, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if civoCommandPolicy.secretDump.contains(candidate) { return .secretDump }
        if civoCommandPolicy.readOnly.contains(candidate) { return .readOnly }
        if civoCommandPolicy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func civoInvocationLaunchesChild(words: [String], arguments: [String]) -> Bool {
    if words.starts(with: ["instance", "console"])
        && !words.starts(with: ["instance", "console", "status"])
        && !words.starts(with: ["instance", "console", "stop"])
    {
        return true
    }
    if words.starts(with: ["kubernetes", "applications", "remove"])
        || words.starts(with: ["kubernetes", "update-kubeconfig"])
    {
        return true
    }
    let has = { (names: Set<String>) in
        arguments.contains { argument in
            names.contains(argument) || names.contains { name in
                argument.hasPrefix("\(name)=") && !argument.hasSuffix("=false")
            }
        }
    }
    return words.starts(with: ["kubernetes", "config"])
            && has(["--save", "-s"]) && !has(["--overwrite", "-w"])
        || words.starts(with: ["kubernetes", "create"])
            && has(["--save"]) && has(["--merge", "-m"])
        || words.starts(with: ["kubernetes", "remove"])
            && has(["--delete-kubeconfig-context", "-d"])
}

// Reviewed against civo v1.5.4 (6a367adf). New command paths remain Unknown
// until their API authority and output are reviewed.
private let civoCommandPolicy = SecretGateCommandPolicy(
    """
    database ls,database show,database size,database engine,database versions,database backup ls,database backup show,diskimage ls,diskimage show,domain ls,domain record ls,domain record show,firewall ls,firewall rule ls,instance ls,instance list,instance size,instance recovery-status,instance snapshot list,instance snapshot show,ip ls,kubernetes ls,kubernetes size,kubernetes versions,kubernetes applications ls,kubernetes applications show,kubernetes node-pool ls,kubernetes node-pool instance-ls,loadbalancer ls,loadbalancer show,network ls,network show,objectstore ls,objectstore show,objectstore credential ls,permissions ls,region ls,resource-snapshot list,resource-snapshot show,size ls,snapshot schedule list,snapshot schedule show,sshkey ls,sshkey find,teams ls,volume ls,volumetypes ls,vpc network ls,vpc network show,vpc subnet ls,vpc subnet show,vpc firewall ls,vpc firewall show,vpc firewall rule ls,vpc loadbalancer ls,vpc loadbalancer show,vpc ip ls,vpc ip show,quota
    """,
    """
    database create,database update,database delete,database restore,database backup create,database backup update,database backup delete,diskimage create,diskimage delete,domain create,domain remove,domain record create,domain record remove,firewall create,firewall update,firewall remove,firewall rule create,firewall rule remove,instance create,instance update,instance remove,instance reboot,instance soft-reboot,instance stop,instance start,instance upgrade,instance firewall,instance public-ip,instance tag,instance recovery,instance allowed-ips-update,instance bandwidth-update,instance snapshot create,instance snapshot update,instance snapshot delete,instance snapshot restore,instance console stop,ip reserve,ip rename,ip delete,ip assign,ip unassign,kubernetes create,kubernetes rename,kubernetes upgrade,kubernetes remove,kubernetes recycle,kubernetes update,kubernetes applications add,kubernetes node-pool create,kubernetes node-pool delete,kubernetes node-pool scale,kubernetes node-pool instance-delete,network create,network update,network remove,network connect,objectstore create,objectstore resize,objectstore delete,objectstore credential create,objectstore credential update,objectstore credential delete,region current,resource-snapshot update,resource-snapshot delete,resource-snapshot restore,snapshot schedule create,snapshot schedule update,snapshot schedule delete,sshkey create,sshkey update,sshkey remove,teams create,teams rename,teams delete,volume create,volume remove,volume resize,volume attach,volume detach,vpc network create,vpc network update,vpc network remove,vpc subnet create,vpc subnet remove,vpc subnet attach,vpc subnet detach,vpc firewall create,vpc firewall update,vpc firewall remove,vpc firewall rule create,vpc firewall rule remove,vpc loadbalancer create,vpc loadbalancer update,vpc loadbalancer remove,vpc ip reserve,vpc ip update,vpc ip assign,vpc ip unassign,vpc ip delete
    """,
    secretDump: "apikey show,database credential,instance show,instance password,instance console status,kubernetes show,kubernetes config,objectstore credential secret,objectstore credential export"
)

// Reviewed against cloudsmith-cli v1.26.0 (aac8c040). Unknown command paths
// stay Unknown so temporary authority cannot broaden when the CLI grows.
private func cloudsmithRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    guard let parsed = cloudsmithCommandWords(arguments) else { return .unknown }
    let words = parsed.map { $0.lowercased() }
    guard let root = words.first else {
        return .unknown
    }
    let action = words.dropFirst().first
    let showsEntitlementTokens = arguments.contains("--show-tokens")

    switch root {
    case "help", "version": return .readOnly
    case "docs": return .unknown // launches a browser
    case "authenticate", "auth", "login", "token": return .secretDump
    case "logout": return .mutating
    case "copy", "cp", "delete", "rm", "move", "mv", "promote", "resync": return .mutating
    case "dependencies", "deps", "download", "status", "vulnerabilities", "whoami": return .readOnly
    case "check": return action.map { $0 == "service" || $0 == "rates" || $0 == "limits" ? .readOnly : .unknown } ?? .unknown
    case "domains", "domain": return ["list", "ls"].contains(action) ? .readOnly : .unknown
    case "entitlements", "ents":
        guard let action else { return .unknown }
        let known = ["create", "new", "delete", "rm", "list", "ls", "refresh", "restrict", "sync", "update", "set"]
        guard known.contains(action) else { return .unknown }
        if showsEntitlementTokens { return .secretDump }
        return ["list", "ls"].contains(action) ? .readOnly : .mutating
    case "list", "ls":
        guard let action else { return .unknown }
        if ["dependencies", "deps", "distros", "packages", "pkgs", "repos"].contains(action) { return .readOnly }
        if ["entitlements", "ents"].contains(action) { return showsEntitlementTokens ? .secretDump : .readOnly }
        return .unknown
    case "mcp":
        if action == "configure" { return .mutating }
        if ["list_groups", "list_tools"].contains(action) { return .readOnly }
        return .unknown
    case "metadata": return cloudsmithSimpleEffect(action, reads: ["list", "ls"], writes: ["add", "remove", "rm", "update"])
    case "metrics": return ["entitlements", "ents", "tokens", "packages", "pkgs"].contains(action) ? .readOnly : .unknown
    case "policy": return cloudsmithPolicyEffect(words)
    case "push", "upload", "deploy": return cloudsmithPushFormats.contains(action ?? "") ? .mutating : .unknown
    case "quarantine", "block": return ["add", "remove", "rm", "restore"].contains(action) ? .mutating : .unknown
    case "quota": return ["history", "limits"].contains(action) ? .readOnly : .unknown
    case "repositories", "repos": return cloudsmithRepositoryEffect(words)
    case "tags", "tag": return cloudsmithSimpleEffect(action, reads: ["list", "ls"], writes: ["add", "clear", "remove", "rm", "replace"])
    case "tokens": return ["create", "list", "ls", "refresh"].contains(action) ? .secretDump : .unknown
    case "upstream": return cloudsmithUpstreamEffect(words)
    case "credential-helper": return cloudsmithCredentialHelperEffect(words)
    default: return .unknown
    }
}

private func cloudsmithCommandWords(_ arguments: [String]) -> [String]? {
    let valued = Set([
        "--credentials-file", "-P", "--profile", "-k", "--api-key", "-C", "--config-file",
        "-F", "--output-format", "--api-host", "--api-proxy", "--api-user-agent", "--api-headers",
        "--allowed-api-host-suffixes", "--allowed-api-proxy-suffixes", "--oidc-audience", "-w",
        "--workspace", "--org", "--organization", "--oidc-org", "-o", "--owner",
        "--oidc-service-slug", "--oidc-detector-order", "--rate-limit-warning", "--error-retry-max",
        "--error-retry-backoff", "--error-retry-codes",
    ])
    let booleans = Set(["-d", "--debug", "-v", "--verbose", "-S", "--without-api-ssl-verify", "-R", "--without-rate-limit", "--oidc-discovery-disabled"])
    let longValued = valued.filter { $0.hasPrefix("--") }
    let shortValued = valued.filter { $0.hasPrefix("-") && !$0.hasPrefix("--") }
    var words: [String] = []
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if ["--help", "-h"].contains(argument) { return ["help"] }
        if ["--version", "-V"].contains(argument) { return ["version"] }
        if valued.contains(argument) {
            guard index + 1 < arguments.count else { return nil }
            index += 2
        } else if longValued.contains(where: { argument.hasPrefix("\($0)=") })
            || shortValued.contains(where: { argument.hasPrefix($0) && argument.count > $0.count })
            || booleans.contains(argument)
            || booleans.contains(where: { argument.hasPrefix("\($0)=") })
        {
            index += 1
        } else {
            words.append(argument)
            index += 1
        }
    }
    return words
}

private func cloudsmithSimpleEffect(
    _ action: String?, reads: Set<String>, writes: Set<String>
) -> SecretGateRequestClassification {
    guard let action else { return .unknown }
    if reads.contains(action) { return .readOnly }
    if writes.contains(action) { return .mutating }
    return .unknown
}

private func cloudsmithPolicyEffect(_ words: [String]) -> SecretGateRequestClassification {
    guard words.count >= 3 else { return .unknown }
    switch words[1] {
    case "deny": return cloudsmithSimpleEffect(words[2], reads: ["get", "list", "ls"], writes: ["create", "new", "delete", "rm", "update", "set"])
    case "license", "vulnerability": return cloudsmithSimpleEffect(words[2], reads: ["list", "ls"], writes: ["create", "new", "delete", "rm", "update"])
    default: return .unknown
    }
}

private func cloudsmithRepositoryEffect(_ words: [String]) -> SecretGateRequestClassification {
    guard words.count >= 2 else { return .unknown }
    if ["get", "list", "ls"].contains(words[1]) { return .readOnly }
    if ["create", "new", "delete", "rm", "update"].contains(words[1]) { return .mutating }
    guard words.count >= 3 else { return .unknown }
    if words[1] == "gpg" {
        return cloudsmithSimpleEffect(words[2], reads: ["get", "list", "ls"], writes: ["regenerate", "regen", "upload", "set"])
    }
    if ["privileges", "privilege"].contains(words[1]) {
        return cloudsmithSimpleEffect(words[2], reads: ["list", "ls", "get"], writes: ["replace", "revoke", "set"])
    }
    return .unknown
}

private func cloudsmithUpstreamEffect(_ words: [String]) -> SecretGateRequestClassification {
    guard words.count >= 3, cloudsmithUpstreamFormats.contains(words[1]) else { return .unknown }
    return cloudsmithSimpleEffect(words[2], reads: ["list", "ls"], writes: ["create", "new", "delete", "rm", "update"])
}

private func cloudsmithCredentialHelperEffect(_ words: [String]) -> SecretGateRequestClassification {
    guard words.count >= 2 else { return .unknown }
    if ["cargo", "generic", "pnpm"].contains(words[1]) { return .secretDump }
    if words[1] == "docker" {
        if words.count == 2 || words[2] == "get" { return .secretDump }
        if ["store", "erase"].contains(words[2]) { return .mutating }
        return words[2] == "list" ? .readOnly : .unknown
    }
    if words[1] == "list" { return .readOnly }
    if ["install", "uninstall"].contains(words[1]) { return .mutating }
    return .unknown
}

private let cloudsmithPushFormats = SecretGateCommandPolicy.commands("""
alpine,cargo,cocoapods,composer,conan,conda,cran,dart,deb,docker,generic,go,helm,hex,huggingface,luarocks,maven,mcp,nix,npm,nuget,p2,python,raw,rpm,ruby,swift,terraform,vagrant,vsx
""")

private let cloudsmithUpstreamFormats = SecretGateCommandPolicy.commands("""
alpine,cargo,conda,cran,dart,deb,docker,generic,go,helm,hex,huggingface,maven,nix,npm,nuget,python,rpm,ruby,swift
""")

private func k6RequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    // Mirrors the wrapper's positive catalog so future forms stay Unknown.
    if arguments.contains(where: { $0 == "--help" || $0 == "-h" })
        || arguments == ["--version"]
    {
        return .readOnly
    }
    guard let command = k6CommandIndex(arguments, from: 0) else { return .unknown }
    switch arguments[command] {
    case "inspect", "version":
        return .readOnly
    case "run":
        return k6RunUsesCloudOutput(Array(arguments.dropFirst(command + 1))) ? .mutating : .unknown
    case "cloud":
        guard let subcommand = k6CommandIndex(arguments, from: command + 1) else { return .unknown }
        switch arguments[subcommand] {
        case "run", "upload":
            return .mutating
        case "project", "load-zone", "test":
            guard let operation = k6CommandIndex(arguments, from: subcommand + 1) else { return .unknown }
            return arguments[operation] == "list" ? .readOnly : .unknown
        default:
            return .unknown
        }
    default:
        return .unknown
    }
}

private func k6CommandIndex(_ arguments: [String], from start: Int) -> Int? {
    let flags = ["--no-color", "--log-ns-timestamps", "--verbose", "-v", "--quiet", "-q", "--profiling-enabled"]
    let booleanOptions = ["--no-color=", "--log-ns-timestamps=", "--verbose=", "--quiet=", "--profiling-enabled="]
    let options = ["--secret-source", "--log-output", "--log-format", "--config", "-c", "--address", "-a"]
    var index = start
    while index < arguments.count {
        let argument = arguments[index]
        if flags.contains(argument) {
            index += 1
        } else if options.contains(argument) {
            guard index + 1 < arguments.count else { return nil }
            index += 2
        } else if booleanOptions.contains(where: { argument.hasPrefix($0) })
            || options.contains(where: { argument.hasPrefix("\($0)=") })
            || ((argument.hasPrefix("-c") || argument.hasPrefix("-a")) && argument.count > 2)
        {
            index += 1
        } else if argument.hasPrefix("-") {
            return nil
        } else {
            return index
        }
    }
    return nil
}

private func k6RunUsesCloudOutput(_ arguments: [String]) -> Bool {
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if argument == "--" { return false }
        if argument == "--out" || argument == "-o" {
            if index + 1 < arguments.count, k6CloudOutput(arguments[index + 1]) { return true }
            index += 2
            continue
        }
        if argument.hasPrefix("--out=") {
            if k6CloudOutput(String(argument.dropFirst("--out=".count))) { return true }
        } else if argument.hasPrefix("-o") {
            let value = argument.dropFirst(2)
            if k6CloudOutput(String(value.first == "=" ? value.dropFirst() : value)) { return true }
        }
        index += 1
    }
    return false
}

private func k6CloudOutput(_ value: String) -> Bool {
    value == "cloud" || value.hasPrefix("cloud=")
}

private func twineRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    if arguments.contains(where: { $0 == "--help" || $0 == "-h" })
        || arguments == ["--version"]
    {
        return .readOnly
    }
    var index = 0
    while index < arguments.count, arguments[index] == "--no-color" { index += 1 }
    if index < arguments.count, arguments[index] == "--" { index += 1 }
    let command = index < arguments.count ? arguments[index] : nil
    switch command {
    case "check": return .readOnly
    case "upload": return .mutating
    default: return .unknown
    }
}

private func vagrantRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let separator = arguments.firstIndex(of: "--") ?? arguments.endIndex
    if arguments[..<separator].contains(where: { ["--help", "-h", "--version", "-v"].contains($0) }) {
        return .readOnly
    }
    let globalFlags = Set(["--color", "--no-color", "--machine-readable", "--debug", "--timestamp", "--debug-timestamp", "--no-tty"])
    let words = arguments.enumerated().compactMap { index, argument in
        index < separator && globalFlags.contains(argument) ? nil : argument
    }
    guard let commandIndex = words.firstIndex(where: { !$0.hasPrefix("-") }) else { return .unknown }
    let command = words[commandIndex]
    let arguments = Array(words.dropFirst(commandIndex + 1))

    switch command {
    case "login": return .readOnly
    case "up", "reload", "resume": return .mutating
    case "snapshot":
        guard let subcommand = arguments.first(where: { !$0.hasPrefix("-") }) else { return .unknown }
        return ["restore", "pop"].contains(subcommand) ? .mutating : .unknown
    case "box":
        guard let subcommand = arguments.first(where: { !$0.hasPrefix("-") }) else { return .unknown }
        if subcommand == "outdated" { return .readOnly }
        return ["add", "update"].contains(subcommand) ? .mutating : .unknown
    case "cloud": return vagrantCloudRequestClassification(arguments)
    default: return .unknown
    }
}

private func vagrantCloudRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    guard let commandIndex = arguments.firstIndex(where: { !$0.hasPrefix("-") }) else { return .unknown }
    let command = arguments[commandIndex]
    let arguments = Array(arguments.dropFirst(commandIndex + 1))
    let subcommand = arguments.first(where: { !$0.hasPrefix("-") })

    switch command {
    case "auth":
        guard let subcommand else { return .unknown }
        return ["login", "whoami"].contains(subcommand) ? .readOnly : .unknown
    case "box":
        guard let subcommand else { return .unknown }
        if subcommand == "show" { return .readOnly }
        return ["create", "delete", "update"].contains(subcommand) ? .mutating : .unknown
    case "provider":
        guard let subcommand else { return .unknown }
        return ["create", "delete", "update", "upload"].contains(subcommand) ? .mutating : .unknown
    case "publish": return .mutating
    case "search": return .readOnly
    case "version":
        guard let subcommand else { return .unknown }
        return ["create", "delete", "release", "revoke", "update"].contains(subcommand) ? .mutating : .unknown
    default: return .unknown
    }
}

private func composerRequestClassification(
    _ arguments: [String],
    inheritedNonInteractive: Bool = false
) -> SecretGateRequestClassification {
    let separator = arguments.firstIndex(of: "--") ?? arguments.endIndex
    let optionArguments = Array(arguments[..<separator])
    if optionArguments.contains(where: { ["--help", "-h", "--version", "-V"].contains($0) }) {
        return .readOnly
    }
    let nonInteractive = inheritedNonInteractive
        || optionArguments.contains(where: { ["--no-interaction", "-n"].contains($0) })
    guard let (command, commandArguments) = composerCommandAndArguments(arguments) else { return .unknown }

    switch command {
    case "install", "create-project", "update", "reinstall":
        return .mutating
    case "require":
        if nonInteractive && commandArguments.contains("--no-update") {
            let packages = composerPositionals(
                commandArguments,
                optionsWithValues: [
                    "--working-dir", "-d", "--prefer-install", "--audit-format",
                    "--ignore-platform-req", "--apcu-autoloader-prefix",
                ]
            )
            return packages.contains(where: {
                !$0.contains(":") && !$0.contains("=") && !$0.contains(" ")
            }) ? .mutating : .unknown
        }
        return .mutating
    case "remove":
        return commandArguments.contains("--no-update") ? .unknown : .mutating
    case "search", "audit", "outdated", "fund", "diagnose", "prohibits":
        return .readOnly
    case "archive":
        return composerHasPositional(commandArguments) ? .mutating : .unknown
    case "browse":
        return composerHasPositional(commandArguments) ? .readOnly : .unknown
    case "config":
        return composerConfigReadsAuth(commandArguments) ? .secretDump : .unknown
    case "global":
        return composerRequestClassification(commandArguments, inheritedNonInteractive: nonInteractive)
    case "init":
        return !nonInteractive && commandArguments.contains(where: {
            $0 == "--repository" || $0.hasPrefix("--repository=")
        }) ? .mutating : .unknown
    case "show":
        let optionEnd = commandArguments.firstIndex(of: "--") ?? commandArguments.endIndex
        return commandArguments[..<optionEnd].contains(where: {
            ["--all", "--available", "-a", "--latest", "-l", "--outdated", "-o"].contains($0)
        }) ? .readOnly : .unknown
    default:
        return .unknown
    }
}

private func composerCommandAndArguments(_ arguments: [String]) -> (String, [String])? {
    let flags = Set([
        "--profile", "--no-plugins", "--no-scripts", "--no-cache", "--quiet", "-q",
        "--verbose", "-v", "-vv", "-vvv", "--ansi", "--no-ansi", "--no-interaction", "-n",
    ])
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if flags.contains(argument) {
            index += 1
        } else if ["--working-dir", "-d"].contains(argument) {
            guard index + 1 < arguments.count else { return nil }
            index += 2
        } else if argument.hasPrefix("--working-dir=") || (argument.hasPrefix("-d") && argument.count > 2) {
            index += 1
        } else if argument.hasPrefix("-") {
            return nil
        } else {
            guard let command = composerCommand(argument) else { return nil }
            return (command, Array(arguments.dropFirst(index + 1)))
        }
    }
    return nil
}

private func composerCommand(_ argument: String) -> String? {
    if composerCommands.contains(argument) { return argument }
    if let command = composerAliases[argument] { return command }
    let candidates = Set(
        composerCommands.filter { $0.hasPrefix(argument) }
            + composerAliases.compactMap { alias, command in alias.hasPrefix(argument) ? command : nil }
    )
    return candidates.count == 1 ? candidates.first : nil
}

private func composerHasPositional(_ arguments: [String]) -> Bool {
    !composerPositionals(
        arguments,
        optionsWithValues: ["--working-dir", "-d", "--format", "-f", "--dir", "--file"]
    ).isEmpty
}

private func composerPositionals(_ arguments: [String], optionsWithValues: Set<String>) -> [String] {
    var positionals: [String] = []
    var skipValue = false
    var optionsEnded = false
    for argument in arguments {
        if skipValue {
            skipValue = false
        } else if argument == "--" {
            optionsEnded = true
        } else if optionsWithValues.contains(argument) {
            skipValue = true
        } else if optionsEnded || !argument.hasPrefix("-") {
            positionals.append(argument)
        }
    }
    return positionals
}

private func composerConfigReadsAuth(_ arguments: [String]) -> Bool {
    if arguments.contains(where: { ["--list", "-l"].contains($0) }) { return true }
    if arguments.contains(where: { ["--editor", "-e", "--unset"].contains($0) }) {
        return false
    }
    let positionals = composerPositionals(
        arguments,
        optionsWithValues: ["--working-dir", "-d", "--file", "-f"]
    )
    guard positionals.count == 1, let root = positionals[0].split(separator: ".").first else { return false }
    return composerAuthConfigRoots.contains(String(root))
}

private let composerCommands = SecretGateCommandPolicy.commands("""
about,archive,audit,browse,bump,check-platform-reqs,clear-cache,completion,config,create-project,depends,diagnose,dump-autoload,exec,fund,global,help,init,install,licenses,list,outdated,policy,prohibits,reinstall,remove,repository,require,run-script,search,self-update,show,status,suggests,update,validate
""")

private let composerAliases = [
    "_complete": "completion", "cc": "clear-cache", "clearcache": "clear-cache",
    "dumpautoload": "dump-autoload", "home": "browse", "i": "install", "info": "show",
    "r": "require", "repo": "repository", "rm": "remove", "run": "run-script",
    "selfupdate": "self-update", "u": "update", "uninstall": "remove", "upgrade": "update",
    "why": "depends", "why-not": "prohibits",
]

private let composerAuthConfigRoots = Set([
    "bitbucket-oauth", "github-oauth", "gitlab-oauth", "gitlab-token", "http-basic",
    "custom-headers", "bearer", "client-certificate", "forgejo-token",
])

private func hcloudArgumentsWithoutPersistentFlags(_ arguments: [String]) -> [String]? {
    let valueFlags = [
        "--config", "--context", "--debug-file", "--endpoint", "--hetzner-endpoint", "--http-timeout",
        "--poll-interval",
    ]
    let booleanFlags = ["--debug", "--no-experimental-warnings", "--quiet"]
    var result: [String] = []
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if valueFlags.contains(argument) {
            guard index + 1 < arguments.count else { return nil }
            index += 2
        } else if valueFlags.contains(where: { argument.hasPrefix("\($0)=") })
            || booleanFlags.contains(argument)
            || booleanFlags.contains(where: { argument.hasPrefix("\($0)=") })
        {
            index += 1
        } else {
            result.append(argument)
            index += 1
        }
    }
    return result
}

private func hcloudFlagEnabled(_ arguments: [String], _ flag: String) -> Bool {
    arguments.contains(flag) || arguments.contains { argument in
        guard argument.hasPrefix("\(flag)=") else { return false }
        return ["1", "t", "true"].contains(argument.dropFirst(flag.count + 1).lowercased())
    }
}

private func netlifyRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let words = arguments.drop(while: { $0 == "--verbose" })
    guard !words.isEmpty else { return .unknown }
    if ["help", "--help", "version", "--version", "-v"].contains(words.first!) {
        return .readOnly
    }
    if (words.starts(with: ["database", "status"]) || words.starts(with: ["db", "status"]))
        && words.contains("--show-credentials")
    {
        return .secretDump
    }
    if words.first == "recipes"
        && (words.contains("blobs-migrate") || words.contains("--name=blobs-migrate"))
    {
        return .mutating
    }
    guard let policy = secretGateCommandPolicies["netlify-cli"] else { return .unknown }
    let candidates = (1...min(3, words.count)).reversed().map {
        words.prefix($0).joined(separator: " ")
    }
    for candidate in candidates {
        if policy.secretDump.contains(candidate) { return .secretDump }
        if policy.readOnly.contains(candidate) { return .readOnly }
        if policy.mutating.contains(candidate) { return .mutating }
    }
    return .unknown
}

private func stripeRequestClassification(_ arguments: [String]) -> SecretGateRequestClassification {
    let optionsWithValues = ["--api-key", "--color", "--config", "--device-name", "--log-level", "--project-name", "-p"]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        if optionsWithValues.contains(argument) {
            guard index + 1 < arguments.count else { return .unknown }
            index += 2
        } else if optionsWithValues.contains(where: { argument.hasPrefix("\($0)=") }) {
            index += 1
        } else if ["--help", "-h", "--version", "-v"].contains(argument)
            || argument == "--map" || argument.hasPrefix("--map=")
        {
            // Stripe handles --map before command execution and returns after printing the map.
            return .readOnly
        } else if argument.hasPrefix("-") {
            return .unknown
        } else {
            break
        }
    }
    guard index < arguments.count else { return .unknown }
    let words = Array(arguments[index...])

    switch words[0] {
    case "completion", "community", "get", "open", "resources", "serve", "version", "whoami":
        return .readOnly
    case "feedback", "fixtures", "logout", "post", "delete", "reauth", "trigger":
        return .mutating
    case "config", "listen":
        return .secretDump
    case "agent":
        guard words.dropFirst().first == "setup" else { return .unknown }
        return words.contains("--status") ? .readOnly : .mutating
    case "data":
        return words.starts(with: ["data", "metrics", "run"]) ? .readOnly : .unknown
    case "docs":
        if words.starts(with: ["docs", "prefs", "set"]) || words.starts(with: ["docs", "prefs", "unset"]) {
            return .mutating
        }
        return .readOnly
    case "keys":
        return words.starts(with: ["keys", "permissions"]) ? .readOnly : .unknown
    case "login":
        return words.starts(with: ["login", "list"]) ? .readOnly : .mutating
    case "logs":
        return words.starts(with: ["logs", "tail"]) ? .readOnly : .unknown
    case "reporting":
        if words.starts(with: ["reporting", "query-runs", "retrieve"]) { return .readOnly }
        if words.starts(with: ["reporting", "query-runs", "create"]) { return .mutating }
    case "samples":
        if words.starts(with: ["samples", "list"]) { return .readOnly }
        if words.starts(with: ["samples", "create"]) { return .mutating }
        return .unknown
    case "sandbox":
        if words.starts(with: ["sandbox", "create"]) { return .secretDump }
        if words.starts(with: ["sandbox", "claim"]) { return .mutating }
        return .unknown
    case "switch":
        return words.starts(with: ["switch", "context"]) ? .mutating : .unknown
    default:
        break
    }

    guard stripeResourceRoots.contains(words[0]) else { return .unknown }
    for word in words.dropFirst() {
        if stripeReadOnlyOperations.contains(word) { return .readOnly }
        if stripeMutatingOperations.contains(word) { return .mutating }
        if word.hasPrefix("-") { return .unknown }
    }
    return .unknown
}

// Reviewed against Stripe CLI v1.50.6's generated command map. New roots and
// operation names remain Unknown until their authority is reviewed.
private let stripeResourceRoots = SecretGateCommandPolicy.commands("""
account_links,account_sessions,accounts,apple_pay_domains,application_fees,balance,balance_settings,balance_transactions,bank_accounts,billing,billing_portal,capabilities,cards,cash_balances,charges,checkout,climate,confirmation_tokens,country_specs,coupons,credit_note_line_items,credit_notes,customer_balance_transactions,customer_cash_balance_transactions,customer_sessions,customers,disputes,entitlements,ephemeral_keys,events,exchange_rates,external_accounts,fee_refunds,file_links,files,financial_connections,forwarding,identity,invoice_line_items,invoice_payments,invoice_rendering_templates,invoiceitems,invoices,issuing,login_links,mandates,payment_attempt_records,payment_intent_amount_details_line_items,payment_intents,payment_links,payment_method_configurations,payment_method_domains,payment_methods,payment_records,payment_sources,payouts,persons,plans,preview,prices,product_features,products,promotion_codes,quotes,radar,refunds,reporting,reviews,scheduled_query_runs,setup_attempts,setup_intents,shipping_rates,sources,subscription_items,subscription_schedules,subscriptions,tax,tax_codes,tax_ids,tax_rates,terminal,test_helpers,tokens,topups,transfer_reversals,transfers,treasury,v2,webhook_endpoints
""")

private let stripeReadOnlyOperations = SecretGateCommandPolicy.commands("""
balance_transactions,capabilities,find,get,list,list_computed_upfront_line_items,list_line_items,list_owners,list_payment_methods,me,pdf,persons,preview,preview_lines,retrieve,retrieve_features,retrieve_payment_method,search,show,source_transactions
""")

private let stripeMutatingOperations = SecretGateCommandPolicy.commands("""
accept,acknowledge_confirmation_of_payee,activate,add_lines,advance,apply_customer_balance,approve,archive,attach,attach_payment,cancel,cancel_action,capture,close,collect_inputs,collect_payment_method,confirm,confirm_microdeposits,confirm_payment_intent,create,create_force_capture,create_from_calculation,create_funding_instructions,create_preview,create_reversal,create_unlinked_refund,credit,deactivate,delete,delete_discount,delete_where,deliver_card,detach,disable,disconnect,enable,expire,fail,fail_card,finalize_amount,finalize_invoice,finalize_quote,fund_cash_balance,generate_microdeposits,increment,increment_authorization,initiate_confirmation_of_payee,invoke,mark_uncollectible,migrate,pay,ping,post,present_payment_method,process_payment_intent,process_setup_intent,quickstart,reactivate,redact,refresh,refund,refund_payment,reject,release,remove_lines,report_payment,report_payment_attempt,report_payment_attempt_canceled,report_payment_attempt_failed,report_payment_attempt_guaranteed,report_payment_attempt_informational,report_refund,resend,respond,resume,return_card,return_inbound_transfer,return_outbound_payment,return_outbound_transfer,reverse,send_invoice,send_microdeposits,set_reader_display,ship_card,submit,submit_card,subscribe,succeed,succeed_input_collection,terminate,timeout_input_collection,unarchive,unreject,unsubscribe,update,update_features,update_lines,validate,verify,verify_microdeposits,void_credit_note,void_grant,void_invoice
""")

private let secretGateCommandPolicies: [String: SecretGateCommandPolicy] = [
    "akamai": .init("", ""),
    "algolia": .init(
        "search,indices list,index list,indices analyze,index analyze,indices config export,index config export,objects browse,records browse,settings get,rules browse,rule browse,synonyms browse,synonym browse,dictionary entries browse,dictionaries entries browse,dict entries browse,dictionary settings get,dictionaries settings get,dict settings get,events tail,crawler list,crawlers list,crawler get,crawlers get,crawler stats,crawlers stats,crawler test,crawlers test,compositions list,compositions get,compositions search,compositions rules list,compositions rules get,auth status,completion,describe,schema,open,profile list,profiles list,application list,app list,application current,app current,application plans,app plans",
        "indices clear,index clear,indices copy,index copy,indices delete,index delete,indices move,index move,indices config import,index config import,objects import,records import,objects delete,records delete,objects update,records update,objects operations,records operations,apikeys create,api-key create,api-keys create,apikey create,apikeys delete,api-key delete,api-keys delete,apikey delete,apikeys rotate,api-key rotate,api-keys rotate,apikey rotate,settings set,settings import,rules import,rule import,rules delete,rule delete,synonyms import,synonym import,synonyms delete,synonym delete,synonyms save,synonym save,dictionary entries clear,dictionaries entries clear,dict entries clear,dictionary entries delete,dictionaries entries delete,dict entries delete,dictionary entries import,dictionaries entries import,dict entries import,dictionary settings set,dictionaries settings set,dict settings set,crawler crawl,crawlers crawl,crawler create,crawlers create,crawler pause,crawlers pause,crawler reindex,crawlers reindex,crawler run,crawlers run,crawler unblock,crawlers unblock,compositions delete,compositions upsert,compositions sorting-strategy,compositions rules delete,compositions rules upsert,profile add,profiles add,profile remove,profiles remove,profile setdefault,profiles setdefault,application create,app create,application select,app select,application update,app update,application upgrade,app upgrade,application downgrade,app downgrade",
        secretDump: "apikeys list,api-key list,api-keys list,apikey list,apikeys get,api-key get,api-keys get,apikey get,auth get --with-access-token"
    ),
    "argocd": .init(
        "version,app get,app list,app diff,app history,app logs,app manifests,app resources,app wait,appset get,appset list,cluster get,cluster list,repo get,repo list,repocreds list,proj get,proj list,account get-user-info,account whoami,account can-i,account list,account get,cert list,gpg list",
        "app create,app set,app sync,app delete,app rollback,app terminate-op,app edit,app patch,app unset,app add-source,app remove-source,app confirm-deletion,app actions run,appset create,appset delete,cluster add,cluster set,cluster rm,cluster rotate-auth,repo add,repo rm,repocreds add,repocreds rm,proj create,proj delete,proj set,proj edit,proj add-destination,proj remove-destination,proj add-source,proj remove-source,proj role create,proj role delete,proj role add-policy,proj role remove-policy,proj role delete-token,account update-password,account delete-token,cert add-tls,cert add-ssh,cert rm,gpg add,gpg rm",
        secretDump: "account generate-token,account session-token,proj role create-token"
    ),
    "ast-cli": .init(
        "auth validate,chat kics,chat sast,dast-environments list,project branches,project list,project show,project tags,results bfl,results codebashing,results exit-code,results risk-management,results show,scan kics-realtime,scan list,scan logs,scan sca-realtime,scan show,scan tags,scan workflow,triage get-states,triage show,utils learn-more,utils tenant,hooks check-auth,hooks pre-commit secrets-scan,hooks pre-receive validate",
        "project create,project delete,scan cancel,scan create,scan delete,telemetry ai,triage update,utils import,utils pr azure,utils pr bitbucket,utils pr github,utils pr gitlab,hooks pre-commit secrets-ignore,hooks pre-commit secrets-install-git-hook,hooks pre-commit secrets-update-git-hook,hooks claude-stop,hooks claude-pre-tool-use,hooks claude-pre-file-write,hooks claude-user-prompt-submit,hooks cursor-stop,hooks cursor-before-shell,hooks cursor-before-mcp,hooks cursor-before-file-write,hooks cursor-before-file-read,hooks cursor-after-file-edit,hooks cursor-before-submit-prompt,hooks windsurf-pre-run-command,hooks windsurf-pre-mcp-tool-use,hooks windsurf-pre-user-prompt,hooks windsurf-pre-write-code,hooks windsurf-post-cascade-response,hooks droid-stop,hooks droid-pre-tool-use,hooks droid-pre-file-write,hooks droid-user-prompt-submit,hooks gemini-before-agent,hooks gemini-before-tool,hooks gemini-before-file-tool,hooks gemini-after-agent,hooks copilot-cli-stop,hooks copilot-cli-pre-tool-use,hooks copilot-cli-pre-file-write,hooks copilot-cli-user-prompt-submit"
    ),
    "buf": .init("", ""),
    "censys": .init("", ""),
    "checkov": .init("", ""),
    "circleci": .init("", ""),
    "civo": .init("", ""),
    "cloudsmith-cli": .init("", ""),
    "composer": .init("", ""),
    "doctl": .init("account get,compute droplet list,compute droplet get,kubernetes cluster list,kubernetes cluster get", "compute droplet create,compute droplet delete,kubernetes cluster create,kubernetes cluster delete", secretDump: "auth token,auth t,auth init"),
    "flyctl": .init("status,apps list,machine list,machine status,secrets list,auth whoami", "deploy,scale,apps create,apps destroy,machine run,machine destroy,secrets set,secrets unset,secrets import,auth logout", secretDump: "auth token"),
    "glab": .init(
        "repo view,repo list,issue list,issue view,mr list,mr view,ci list,ci view,pipeline list,pipeline view,auth status",
        "repo create,repo delete,issue create,mr create,ci run,pipeline run",
        secretDump: "auth status --show-token,auth credential-helper,auth git-credential get,auth docker-helper get,auth dpop-gen,config get token,config get gitlab_token,config get oauth_token,artifact-registry get-token"
    ),
    "gotify": .init("version", "push,watch"),
    "gptcommit": .init(
        "config keys,config get",
        "install,uninstall,config set,config delete,prepare-commit-msg",
        secretDump: "config list,config get openai.api_key"
    ),
    "grafanactl": .init(
        "config current-context,config list-contexts,config check,config view,resources get,resources list,resources pull,resources validate",
        "config set,config unset,config use-context,config use,resources delete,resources edit,resources push,resources serve",
        secretDump: "config view --raw"
    ),
    "heroku": .init(
        "apps,apps:info,info,ps,addons,status,auth:whoami,whoami,regions,releases,logs,pg:info,pg,webhooks",
        "apps:create,create,apps:destroy,destroy,auth:logout,logout,config:set,config:unset,ps:scale,scale,run,container:push,container:release",
        secretDump: "auth:token,config,config:get,git:credentials"
    ),
    "hcloud": .init(
        "all list,server list,server describe,network list,network describe,datacenter list,location list",
        "server create,server delete,network create,network delete,context create",
        secretDump: "config get token,config list --allow-sensitive"
    ),
    "huggingface-cli": .init(
        "auth whoami,cache verify,env,download,buckets list,buckets ls,buckets info,collections list,collections ls,collections info,datasets list,datasets ls,datasets leaderboard,datasets info,datasets parquet,datasets sql,datasets card,discussions list,discussions ls,discussions info,discussions diff,endpoints list,endpoints ls,endpoints hardware,endpoints describe,endpoints catalog list,endpoints catalog ls,endpoints list-catalog,jobs logs,jobs stats,jobs list,jobs ls,jobs ps,jobs hardware,jobs inspect,jobs wait,jobs scheduled list,jobs scheduled ls,jobs scheduled ps,jobs scheduled inspect,models list,models ls,models info,models card,papers list,papers ls,papers search,papers info,papers read,repo list,repo ls,repos list,repos ls,repo tag list,repo tag ls,repos tag list,repos tag ls,sandbox pool ls,sandbox pool list,sandbox process ls,sandbox process list,spaces list,spaces ls,spaces info,spaces card,spaces templates,spaces search,spaces wait,spaces hardware,spaces logs,spaces volumes list,spaces volumes ls,spaces secrets list,spaces secrets ls,spaces variables list,spaces variables ls,webhooks list,webhooks ls,webhooks info",
        "upload,upload-large-folder,buckets create,buckets delete,buckets remove,buckets rm,buckets move,buckets settings,buckets sync,collections create,collections update,collections delete,collections add-item,collections update-item,collections delete-item,discussions create,discussions comment,discussions edit,discussions close,discussions reopen,discussions rename,discussions merge,endpoints deploy,endpoints catalog deploy,endpoints update,endpoints delete,endpoints pause,endpoints resume,endpoints scale-to-zero,jobs run,jobs cancel,jobs labels,jobs ssh,jobs uv run,jobs scheduled run,jobs scheduled delete,jobs scheduled suspend,jobs scheduled resume,jobs scheduled trigger,jobs scheduled labels,jobs scheduled uv,repo create,repo duplicate,repo delete,repo move,repo settings,repo delete-files,repo branch create,repo branch delete,repo tag create,repo tag delete,repos create,repos duplicate,repos delete,repos move,repos settings,repos delete-files,repos branch create,repos branch delete,repos tag create,repos tag delete,repo-files delete,sandbox create,sandbox exec,sandbox spawn,sandbox cp,sandbox kill,sandbox pool create,sandbox pool delete,sandbox pool rm,sandbox process kill,spaces dev-mode,spaces ssh,spaces pause,spaces restart,spaces settings,spaces hot-reload,spaces volumes set,spaces volumes delete,spaces secrets add,spaces secrets delete,spaces variables add,spaces variables delete,webhooks create,webhooks update,webhooks enable,webhooks disable,webhooks delete",
        secretDump: "auth token"
    ),
    "jfrog-cli": .init(
        "rt search,rt ping,pl status,worker list,apptrust ping,stats",
        "rt upload,rt delete,rt build-publish,worker deploy,apptrust app-create,release-bundle-create",
        secretDump: "access-token-create,rt access-token-create"
    ),
    "k6": .init("", ""),
    "luarocks": .init("", "upload"),
    "minio-mc": .init("ls,stat,find,du,tree,ping,ready", "cp,mv,rm,mb,rb,mirror,put", secretDump: "alias list,alias ls"),
    "netlify-cli": .init(
        "agents:list,agents:show,blob:list,blobs:list,database status,database migrations pull,db status,db migrations pull,log,logs,open,open:admin,open:site,sites:list,sites:search,status,status:hooks,teams:list,watch",
        "agents:create,agents:run,agents:stop,blob:delete,blob:set,blobs:delete,blobs:set,build,claim,clone,create,deploy,env:clone,env:delete,env:import,env:migrate,env:remove,env:set,env:unset,init,link,sites:create,sites:delete",
        secretDump: "blob:get,blobs:get,env:get,env:list"
    ),
    "node": .init(
        "access list,access get,audit,audit signatures,diff,dist-tag ls,doctor,org ls,outdated,owner ls,ping,profile get,search,find,s,se,stage list,stage view,stars,team ls,token list,trust list,view,info,show,v,whoami",
        "access,audit fix,ci,clean-install,ic,install-clean,isntall-clean,deprecate,dist-tag,dist-tags,install,add,i,in,ins,inst,insta,instal,isnt,isnta,isntal,isntall,install-ci-test,cit,clean-install-test,sit,install-test,it,logout,org,ogr,owner,author,profile,publish,stage,star,team,token,trust,undeprecate,unpublish,unstar,update,u,up,upgrade,udpate",
        secretDump: "config get"
    ),
    "pnpm": .init(
        "view,info,show,v,search,s,se,find,outdated,why,list,ls,dist-tag ls,dist-tags ls,stage list,stage view,whoami,ping,stars",
        "publish,unpublish,deprecate,undeprecate,add,remove,update,up,upgrade,dist-tag add,dist-tag rm,dist-tags add,dist-tags rm,stage publish,stage approve,stage reject,star,unstar",
        secretDump: "config get"
    ),
    "pulumi": .init("whoami,stack list,stack ls,preview,about,config get", "up,destroy,refresh,import,cancel", secretDump: "config get --show-secrets,stack export --show-secrets"),
    // Qwen has no `chat` command and treats arbitrary positionals (including
    // "chat" and "run") as agent prompts whose authority cannot be inferred.
    "qwen-code": .init("", ""),
    "runpodctl": .init(
        "pod list,pod get,pods list,pods get,serverless list,serverless get,sls list,sls get,template list,template search,template get,tpl list,tpl search,tpl get,templates list,templates search,templates get,model list,model ls,network-volume list,network-volume get,nv list,nv get,registry list,registry get,reg list,reg get,hub list,hub search,hub get,gpu list,gpus list,datacenter list,dc list,datacenters list,billing pods,billing serverless,billing sls,billing endpoints,billing network-volume,billing nv,user,account,me,ssh list-keys,ssh info,ssh connect,get cloud,get pod,get models,get model",
        "pod create,pod update,pod start,pod stop,pod restart,pod reset,pod delete,pod rm,pod remove,pods create,pods update,pods start,pods stop,pods restart,pods reset,pods delete,pods rm,pods remove,serverless create,serverless update,serverless delete,serverless rm,serverless remove,sls create,sls update,sls delete,sls rm,sls remove,template create,template update,template delete,template rm,template remove,tpl create,tpl update,tpl delete,tpl rm,tpl remove,templates create,templates update,templates delete,templates rm,templates remove,model add,model remove,model rm,model delete,network-volume create,network-volume update,network-volume delete,network-volume rm,network-volume remove,nv create,nv update,nv delete,nv rm,nv remove,registry create,registry delete,registry rm,registry remove,reg create,reg delete,reg rm,reg remove,ssh add-key,ssh remove-key,doctor,exec python,project dev,project start,project deploy,create pod,create pods,create model,remove pod,remove pods,remove model,start pod,stop pod"
    ),
    "s3cmd": .init(
        "ls,la,du,info,multipart,listmp,gettagging,ws-info,getlifecycle,getnotification,cflist,cfinfo,cfinvalinfo",
        "mb,rb,put,get,del,rm,restore,sync,cp,modify,mv,setacl,setversioning,setownership,setblockpublicaccess,setobjectlegalhold,setobjectretention,setpolicy,delpolicy,setcors,delcors,payer,abortmp,accesslog,signurl,fixbucket,settagging,deltagging,ws-create,ws-delete,expire,setlifecycle,dellifecycle,setnotification,delnotification,cfcreate,cfdelete,cfmodify,cfinval",
        secretDump: "sign,--configure,--dump-config"
    ),
    "sentry-cli": .init(
        "build download,deploys list,events list,info,issues list,logs list,monitors list,organizations list,projects list,releases info,releases list,releases deploys list,repos list,snapshots download",
        "build upload,build snapshots,code-mappings upload,dart-symbol-map upload,debug-files upload,dif upload,difutil upload,deploys new,issues mute,issues resolve,issues unresolve,proguard upload,react-native gradle,react-native xcode,releases archive,releases delete,releases finalize,releases new,releases restore,releases set-commits,releases deploys new,snapshots upload,sourcemaps upload,upload-dif,upload-dsym,upload-proguard"
    ),
    "snowflake-cli": .init("", ""),
    "snyk": .init("", ""),
    "transifex-cli": .init("", ""),
    "travis": .init("", ""),
    "twine": .init("", ""),
    "vagrant": .init("", ""),
    "vault": .init("", ""),
    "virustotal-cli": .init("", ""),
    "vultr": .init("", ""),
    "wsk": .init("", ""),
    "scw": .init("", ""),
    "stripe": .init("", ""),
    "supabase": .init("projects list,functions list,status,inspect", "link,unlink,db push,db reset,functions deploy,secrets set,secrets unset"),
]

let genericSecretGatePolicyIDs: Set<String> = Set(secretGateCommandPolicies.keys)
