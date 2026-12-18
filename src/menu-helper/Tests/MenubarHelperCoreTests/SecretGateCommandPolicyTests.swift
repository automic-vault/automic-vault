import Testing
@testable import MenubarHelperCore

@Test func everyGenericHardenerClassifiesAReadOnlyCommand() {
    let commands: [String: [String]] = [
        "akamai": ["config", "list"],
        "algolia": ["profile", "list"],
        "argocd": ["app", "get", "example"],
        "ast-cli": ["scan", "list"],
        "buf": ["registry", "module", "info", "buf.build/acme/petapis"],
        "censys": ["search", "example"],
        "checkov": ["--list"],
        "circleci": ["pipeline", "list"],
        "civo": ["instance", "list"],
        "cloudsmith-cli": ["list", "packages"],
        "composer": ["audit"],
        "scw": ["instance", "server", "list"],
        "doctl": ["account", "get"],
        "flyctl": ["apps", "list"],
        "glab": ["repo", "view"],
        "gotify": ["version"],
        "gptcommit": ["config", "keys"],
        "grafanactl": ["resources", "list"],
        "heroku": ["apps"],
        "hcloud": ["server", "list"],
        "huggingface-cli": ["auth", "whoami"],
        "jfrog-cli": ["rt", "ping"],
        "k6": ["inspect", "script.js"],
        "luarocks": ["--version"],
        "minio-mc": ["ls", "alias/bucket"],
        "netlify-cli": ["sites:list"],
        "node": ["view", "example"],
        "pnpm": ["view", "example"],
        "pulumi": ["stack", "ls"],
        "qwen-code": ["--version"],
        "runpodctl": ["pod", "list"],
        "s3cmd": ["ls", "s3://bucket"],
        "sentry-cli": ["projects", "list"],
        "snowflake-cli": ["object", "list"],
        "snyk": ["--version"],
        "transifex-cli": ["status"],
        "travis": ["whoami"],
        "twine": ["check", "dist/*"],
        "vagrant": ["box", "outdated"],
        "vault": ["token", "lookup"],
        "virustotal-cli": ["domain", "example.com"],
        "vultr": ["account", "info"],
        "wsk": ["action", "list"],
        "stripe": ["customers", "list"],
        "supabase": ["projects", "list"],
    ]

    #expect(commands.count == 45)
    #expect(Set(commands.keys) == genericSecretGatePolicyIDs)
    for (gateID, arguments) in commands {
        #expect(
            genericSecretGateRequestClassification(gateID: gateID, arguments: arguments) == .readOnly,
            "missing read-only policy for \(gateID)"
        )
    }
}

@Test func vultrPolicyClassifiesReviewedCommands() {
    let readOnly = [
        ["regions", "list"],
        ["--output", "json", "apps", "list"],
        ["account", "info"],
        ["dns", "domain", "list"],
        ["fw", "group", "list"],
        ["--config=/tmp/vultr.yaml", "billing", "history", "list"],
        ["--help"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "vultr", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["instance", "start", "instance-id"],
        ["dns", "record", "create", "example.com"],
        ["--config", "/tmp/vultr.yaml", "instance", "stop", "instance-id"],
        ["load-balancer", "create", "--region", "ewr"],
        ["user", "update", "user-id", "--name", "-h"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "vultr", arguments: arguments) == .mutating)
    }

    let secretDump = [
        ["instance", "get", "instance-id"],
        ["bm", "vnc", "bare-metal-id"],
        ["k", "config", "cluster-id"],
        ["object-storage", "get", "storage-id"],
        ["object-storage", "regenerate-keys", "storage-id"],
        ["container-registry", "credentials", "docker", "registry-id"],
        ["database", "user", "list", "database-id"],
        ["database", "connector", "get", "database-id", "connector-id"],
        ["script", "get", "script-id"],
        ["instance", "user-data", "get", "instance-id"],
        ["load-balancer", "ssl", "set-certificate", "load-balancer-id"],
        ["load-balancer", "create", "--private-key=/tmp/key.pem"],
        ["user", "create", "--password", "-h"],
    ]
    for arguments in secretDump {
        #expect(genericSecretGateRequestClassification(gateID: "vultr", arguments: arguments) == .secretDump)
    }

    let unknown = [
        ["future-command"],
        ["instance", "future-command"],
        ["dns", "domain"],
    ]
    for arguments in unknown {
        #expect(genericSecretGateRequestClassification(gateID: "vultr", arguments: arguments) == .unknown)
    }
    #expect(genericSecretGateRequestClassification(
        gateID: "vultr",
        arguments: ["instance", "list", "--", "ignored"]
    ) == .secretDump)
}

@Test func akamaiPolicyClassifiesBuiltInsAndLeavesPluginsUnknown() {
    for arguments in [
        ["help"],
        ["list"],
        ["search", "property"],
        ["config", "get", "cli.cache-path"],
        ["config", "list"],
        ["--section", "prod", "list"],
        ["--edgerc=/tmp/caller.edgerc", "--help"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "akamai", arguments: arguments) == .readOnly)
    }
    for arguments in [
        ["get", "property-manager"],
        ["install", "property-manager"],
        ["uninstall", "property-manager"],
        ["update", "property-manager"],
        ["upgrade"],
        ["config", "set", "cli.color", "true"],
        ["config", "unset", "cli.color"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "akamai", arguments: arguments) == .localWrite)
    }
    #expect(genericSecretGateRequestClassification(
        gateID: "akamai", arguments: ["property-manager", "--help"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "akamai", arguments: ["property-manager", "list"]
    ) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "akamai", arguments: ["future-command"]
    ) == .unknown)
}

@Test func algoliaPolicyMatchesVersion116CommandAuthority() {
    let readOnly = [
        ["search", "INDEX"],
        ["index", "analyze", "INDEX"],
        ["records", "browse", "INDEX"],
        ["dictionary", "entries", "browse"],
        ["compositions", "rules", "get", "rule-id"],
        ["crawler", "test", "crawler-id", "--url", "https://example.com"],
        ["auth", "status"],
        ["--profile", "work", "indices", "list"],
        ["--application-id=APP", "--api-key=caller-key", "settings", "get", "INDEX"],
        ["describe", "objects", "browse"],
        ["objects", "delete", "--help"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["indices", "delete", "INDEX"],
        ["objects", "operations", "INDEX"],
        ["objects", "delete", "INDEX", "--output", "--help"],
        ["--api-key", "--help", "objects", "delete", "INDEX"],
        ["api-keys", "rotate"],
        ["dictionary", "settings", "set"],
        ["crawler", "run", "crawler-id"],
        ["compositions", "rules", "upsert", "rule-id"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: ["apikeys", "list"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: ["api-key", "get", "key"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: ["future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: ["indices", "future-operation"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "algolia", arguments: ["--future-global", "indices", "list"]) == .unknown)
}

@Test func argocdPolicyMatchesVersion352CommandAuthority() {
    let readOnly = [
        ["version"],
        ["app", "get", "example"],
        ["app", "resources", "example"],
        ["appset", "list"],
        ["cluster", "get", "in-cluster"],
        ["repo", "list"],
        ["project", "list"],
        ["account", "can-i", "get", "applications", "'*'"],
        ["cert", "list"],
        ["--config", "/tmp/config", "--server=argocd.example.com", "app", "list"],
        ["-H", "X-Forwarded-For: example", "cluster", "list"],
        ["app", "delete", "--help"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["app", "create", "example"],
        ["app", "actions", "run", "example", "restart"],
        ["appset", "delete", "example"],
        ["cluster", "rotate-auth", "in-cluster"],
        ["repo", "add", "https://example.com/repo.git"],
        ["proj", "role", "add-policy", "example", "reader"],
        ["account", "delete-token", "token-id"],
        ["--auth-token", "--help", "app", "delete", "example"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: ["account", "generate-token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: ["account", "session-token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: ["proj", "role", "create-token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: ["future-plugin"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: ["app", "future-operation"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "argocd", arguments: ["--future-global", "app", "list"]) == .unknown)
}

@Test func astCLIPolicyMatchesVersion2363CommandAuthority() {
    let readOnly = [
        ["auth", "validate"],
        ["project", "list"],
        ["results", "show"],
        ["scan", "logs"],
        ["triage", "get-states"],
        ["utils", "tenant"],
        ["hooks", "check-auth"],
        ["--debug", "--base-uri", "https://example.invalid", "scan", "list"],
        ["scan", "create", "--help"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["scan", "create"],
        ["project", "delete"],
        ["triage", "update"],
        ["utils", "import"],
        ["utils", "pr", "github"],
        ["hooks", "pre-commit", "secrets-ignore"],
        ["hooks", "claude-pre-tool-use"],
        ["mcp"],
        ["mcp", "bridge"],
        ["--apikey", "--help", "scan", "create"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["auth", "login"]) == .localWrite)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["configure", "set"]) == .localWrite)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["utils", "remediation", "sca"]) == .localWrite)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["configure", "show"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["utils", "env"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["auth", "register"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["scan", "future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "ast-cli", arguments: ["mcp", "future-command"]) == .unknown)
}

@Test func bufPolicyTracksTheCurrentRegistryTreeAndLocalEffects() {
    let readOnly = [
        ["build", "buf.build/acme/petapis"],
        ["format", "buf.build/acme/petapis"],
        ["dep", "graph"],
        ["registry", "whoami"],
        ["registry", "organization", "info", "buf.build/acme"],
        ["registry", "module", "commit", "list", "buf.build/acme/petapis"],
        ["registry", "plugin", "label", "info", "buf.build/acme/check:main"],
        ["registry", "policy", "info", "buf.build/acme/policy"],
        ["--log-format", "json", "--timeout=5s", "registry", "sdk", "version"],
        ["beta", "registry", "webhook", "list"],
        ["alpha", "registry", "token", "get", "buf.build"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "buf", arguments: arguments) == .readOnly)
    }

    let localWrite = [
        ["export", "buf.build/acme/petapis", "--output", "gen"],
        ["format", "--write", "buf.build/acme/petapis"],
        ["source", "edit", "deprecate", "."],
        ["dep", "update"],
        ["plugin", "update"],
    ]
    for arguments in localWrite {
        #expect(genericSecretGateRequestClassification(gateID: "buf", arguments: arguments) == .localWrite)
    }

    let mutating = [
        ["push"],
        ["plugin", "push", "buf.build/acme/check"],
        ["registry", "organization", "create", "buf.build/acme"],
        ["registry", "module", "settings", "update", "buf.build/acme/petapis"],
        ["registry", "plugin", "commit", "add-label", "buf.build/acme/check"],
        ["registry", "policy", "label", "archive", "buf.build/acme/policy:main"],
        ["beta", "registry", "webhook", "delete"],
        ["alpha", "registry", "token", "delete", "buf.build"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "buf", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["curl", "--schema", "buf.build/acme/petapis", "https://example.com/acme.v1.API/Get"],
        ["generate", "--template", "buf.gen.yaml"],
        ["registry", "future-command"],
        ["--future-flag", "registry", "whoami"],
        ["registry", "whoami", "--", "--help"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "buf", arguments: arguments) == .unknown)
    }
    #expect(genericSecretGateRequestClassification(
        gateID: "buf",
        arguments: ["registry", "module", "delete", "buf.build/acme/petapis", "--help"]
    ) == .readOnly)
}

@Test func censysPolicyTracksTheLegacyPythonAPITree() {
    for arguments in [
        ["account"],
        ["hnri"],
        ["search", "services.service_name: SSH"],
        ["subdomains", "example.com"],
        ["view", "8.8.8.8"],
        ["asm", "list-seeds"],
        ["asm", "list-saved-queries"],
        ["asm", "get-saved-query-by-id"],
        ["asm", "execute-saved-query-by-name"],
        ["asm", "execute-saved-query-by-id"],
        ["asm", "search"],
        ["search", "--help"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "censys", arguments: arguments) == .readOnly)
    }

    for arguments in [
        ["config"],
        ["asm", "config"],
        ["asm", "add-seeds"],
        ["asm", "delete-seeds"],
        ["asm", "delete-all-seeds"],
        ["asm", "delete-labeled-seeds"],
        ["asm", "replace-labeled-seeds"],
        ["asm", "add-saved-query"],
        ["asm", "edit-saved-query-by-id"],
        ["asm", "delete-saved-query-by-id"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "censys", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["auth", "login"],
        ["completion", "zsh"],
        ["aggregate", "host.location.country"],
        ["asm"],
        ["asm", "future-command"],
        ["future-command"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "censys", arguments: arguments) == .unknown)
    }
}

@Test func checkovPolicyClassifiesPlatformEffects() {
    for arguments in [
        ["--list"],
        ["-l", "--prisma-api-url", "https://api.prismacloud.io"],
        ["--show-config"],
        ["--repo-id", "owner/repo", "--list"],
        ["--repo-id", "owner/repo", "--skip-results-upload", "--directory", "."],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "checkov", arguments: arguments) == .readOnly)
    }

    for arguments in [
        ["--repo-id", "owner/repo", "--directory", "."],
        ["--repo-id=owner/repo", "--file", "main.tf"],
        ["--list", "--support"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "checkov", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["--directory", "."],
        ["--framework", "terraform"],
        ["--external-checks-dir", "checks"],
        ["--", "--repo-id", "owner/repo"],
        ["--future-option"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "checkov", arguments: arguments) == .unknown)
    }
}

@Test func circleCIPolicyClassifiesReviewedAPIEffects() {
    let readOnly = [
        ["pipeline", "list"],
        ["--host", "https://circleci.example", "--json", "project", "list"],
        ["config", "validate", "--org", "gh/example"],
        ["context", "list"],
        ["auth", "me"],
        ["orb", "validate", "orb.yml"],
        ["policy", "eval", "policies", "--input", "config.yml"],
        ["workflow", "list"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "circleci", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["pipeline", "run", "main"],
        ["context", "create", "production"],
        ["context", "secret", "store", "production", "TOKEN"],
        ["context", "store-secret", "production", "TOKEN"],
        ["orb", "publish", "orb.yml", "example/orb@dev:first"],
        ["policy", "push", "policies", "--org", "gh/example"],
        ["project", "create"],
        ["workflow", "cancel", "workflow-id"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "circleci", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["api", "get", "/api/v2/me"],
        ["run", "arbitrary-plugin"],
        ["extension", "example"],
        ["mcp", "start"],
        ["future-command"],
        ["pipeline", "list", "--", "anything"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "circleci", arguments: arguments) == .unknown)
    }
}

@Test func civoPolicyClassifiesReviewedAPIEffects() {
    let readOnly = [
        ["instance", "ls"],
        ["--config", "/tmp/civo.json", "--region=NYC1", "kubernetes", "ls"],
        ["database", "backup", "show", "backup-id"],
        ["objectstore", "credential", "ls"],
        ["vpc", "firewall", "rule", "ls"],
        ["quota"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "civo", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["instance", "create", "example"],
        ["database", "backup", "delete", "backup-id"],
        ["kubernetes", "node-pool", "scale", "cluster"],
        ["objectstore", "credential", "create", "example"],
        ["vpc", "subnet", "attach", "subnet-id"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "civo", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["apikey", "show"],
        ["database", "credential", "example"],
        ["instance", "show", "example"],
        ["instance", "password", "example"],
        ["kubernetes", "show", "example"],
        ["kubernetes", "config", "example"],
        ["objectstore", "credential", "export", "--access-key", "key"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "civo", arguments: arguments) == .secretDump)
    }

    for arguments in [
        ["future-command"],
        ["instance", "future-command"],
        ["instance", "console", "example"],
        ["kubernetes", "applications", "remove", "grafana"],
        ["kubernetes", "config", "example", "--save"],
        ["kubernetes", "update-kubeconfig", "example"],
        ["kubernetes", "create", "example", "--save", "--merge"],
        ["kubernetes", "remove", "example", "--delete-kubeconfig-context"],
        ["instance", "list", "--", "anything"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "civo", arguments: arguments) == .unknown)
    }
}

@Test func netlifyPolicyClassifiesCurrentCommandsAndLeadingOptions() {
    let readOnly = [
        ["sites:list"],
        ["--verbose", "agents:show", "agent-id"],
        ["database", "status", "--branch", "preview"],
        ["db", "migrations", "pull"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "netlify-cli", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["agents:run", "fix the build"],
        ["env:set", "KEY", "value"],
        ["recipes", "blobs-migrate", "store"],
        ["recipes", "--name=blobs-migrate", "store"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "netlify-cli", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(
        gateID: "netlify-cli",
        arguments: ["database", "status", "--branch", "preview", "--show-credentials"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "netlify-cli",
        arguments: ["blobs:get", "store", "key"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "netlify-cli",
        arguments: ["api", "getSite"]
    ) == .unknown)
}

@Test func runpodctlPolicyUsesNounVerbCommandsAndLeadingOutputOptions() {
    for arguments in [
        ["pod", "list"],
        ["--output", "yaml", "pod", "get", "pod-id"],
        ["-oyaml", "ssh", "info", "pod-id"],
        ["get", "models"],
        ["me"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "runpodctl", arguments: arguments) == .readOnly)
    }

    for arguments in [
        ["pod", "create", "--image", "runpod/base"],
        ["--output=json", "serverless", "delete", "endpoint-id"],
        ["ssh", "add-key", "--key-file", "id.pub"],
        ["exec", "python", "script.py"],
        ["project", "deploy"],
        ["remove", "model"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "runpodctl", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "runpodctl", arguments: ["config", "view"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "runpodctl", arguments: ["registry", "update"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "runpodctl", arguments: ["--future", "pod", "list"]) == .unknown)
}

@Test func genericPoliciesClassifyMutationsSecretsAndUnknowns() {
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["deploy"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["auth", "token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "stripe",
        arguments: ["sandbox", "create", "--from-git", "--non-interactive", "--config", "/tmp/config.toml"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: ["sandbox", "claim"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "future-hardener", arguments: ["list"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: []) == .unknown)
}

@Test func gptcommitPolicyClassifiesReviewedCommands() {
    #expect(genericSecretGateRequestClassification(gateID: "gptcommit", arguments: ["config", "keys"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "gptcommit", arguments: ["install"]) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "gptcommit",
        arguments: ["prepare-commit-msg", "--commit-msg-file", "/tmp/message", "--commit-source", ""]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "gptcommit",
        arguments: ["config", "get", "openai.api_key"]
    ) == .secretDump)
}

@Test func grafanactlPolicyClassifiesReviewedCommands() {
    #expect(genericSecretGateRequestClassification(gateID: "grafanactl", arguments: ["config", "check"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "grafanactl", arguments: ["resources", "pull"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "grafanactl", arguments: ["resources", "push"]) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "grafanactl",
        arguments: ["config", "view", "--raw"]
    ) == .secretDump)
}

@Test func herokuPolicyClassifiesColonCommandsAndSecretOutput() {
    #expect(genericSecretGateRequestClassification(gateID: "heroku", arguments: ["status"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "heroku", arguments: ["apps:info", "example"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "heroku", arguments: ["apps:create", "example"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "heroku", arguments: ["auth:token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "heroku", arguments: ["config:get", "DATABASE_URL"]) == .secretDump)
}

@Test func hcloudPolicyClassifiesApiAndExplicitSecretCommands() {
    #expect(genericSecretGateRequestClassification(gateID: "hcloud", arguments: ["server", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "hcloud",
        arguments: ["--context", "prod", "server", "list"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "hcloud", arguments: ["server", "create"]) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "hcloud",
        arguments: ["server", "create", "--", "--help"]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "hcloud",
        arguments: ["context", "create", "--token-from-env", "dev"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "hcloud", arguments: ["server", "ssh", "prod", "--", "sh"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "hcloud", arguments: ["servers", "ssh", "prod"]) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "hcloud",
        arguments: ["--quiet", "config", "get", "--allow-sensitive", "token"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "hcloud",
        arguments: ["config", "list", "--json", "--allow-sensitive"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "hcloud",
        arguments: ["config", "list", "--allow-sensitive=false"]
    ) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "hcloud", arguments: ["server", "future"]) == .unknown)
}

@Test func s3cmdPolicyCoversTheReviewedCommandCatalog() {
    for command in ["ls", "multipart", "gettagging", "ws-info", "getlifecycle", "cflist", "cfinvalinfo"] {
        #expect(genericSecretGateRequestClassification(gateID: "s3cmd", arguments: [command]) == .readOnly)
    }
    for command in ["put", "get", "restore", "modify", "setpolicy", "abortmp", "signurl", "fixbucket", "cfmodify"] {
        #expect(genericSecretGateRequestClassification(gateID: "s3cmd", arguments: [command]) == .mutating)
    }
    for command in ["sign", "--configure", "--dump-config"] {
        #expect(genericSecretGateRequestClassification(gateID: "s3cmd", arguments: [command]) == .secretDump)
    }
    #expect(genericSecretGateRequestClassification(gateID: "s3cmd", arguments: ["future-command"]) == .unknown)
}

@Test func snykPolicyClassifiesAuditedCredentialUses() {
    let readOnly = [
        ["test"],
        ["t", "--all-projects"],
        ["--org", "example", "whoami"],
        ["doctor", "--live"],
        ["sbom", "test", "bom.json"],
        ["aibom", "test"],
        ["container", "test", "alpine:latest"],
        ["code", "t"],
        ["iac", "describe"],
        ["secrets", "test"],
        ["tools", "connectivity-check"],
        ["agent", "test"],
        ["cos", "finding", "list"],
        ["cos", "scan", "report"],
        ["cos", "target", "dump"],
        ["agent-scan"],
        ["language-server"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "snyk", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["monitor"],
        ["mo"],
        ["fix", "--dry-run"],
        ["ignore", "--id", "SNYK-JS-EXAMPLE"],
        ["apps", "create", "--experimental"],
        ["sbom", "monitor", "bom.json"],
        ["container", "monitor", "alpine:latest"],
        ["iac", "capture"],
        ["iac", "update-exclude-policy"],
        ["iac", "rules", "push"],
        ["secrets", "test", "--report"],
        ["mcp"],
        ["agent", "feedback"],
        ["cos", "scan", "start"],
        ["cos", "target", "create"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "snyk", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "snyk", arguments: ["--help"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "snyk", arguments: ["future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "snyk", arguments: ["agent", "setup"]) == .unknown)
}

@Test func travisPolicyClassifiesReviewedCommandShapes() {
    for arguments in [
        ["accounts"],
        ["whoami", "--skip-version-check"],
        ["cache", "--branch", "main"],
        ["env", "-r", "owner/repo", "list"],
        ["settings", "--keys"],
        ["sshkey", "-d", "deployment key"],
        ["restart", "--help"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "travis", arguments: arguments) == .readOnly)
    }

    for arguments in [
        ["restart"],
        ["cache", "--delete", "--force"],
        ["env", "-r", "owner/repo", "set", "NAME", "value"],
        ["settings", "--set=2", "maximum_number_of_builds"],
        ["sshkey", "-D"],
        ["sshkey", "--upload", "key.pem"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "travis", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "travis", arguments: ["token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "travis",
        arguments: ["whoami", "--debug-http"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "travis", arguments: ["plugin-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "travis", arguments: []) == .unknown)
}

@Test func stripePolicyClassifiesGeneratedBuiltInAndPluginCommands() {
    let readOnly = [
        ["customers", "list"],
        ["billing", "alerts", "retrieve", "al_123"],
        ["climate", "commitment", "show"],
        ["v2", "core", "account_persons", "retrieve", "acct_123"],
        ["--config", "/tmp/config.toml", "payment_intents", "search", "--query", "status:'succeeded'"],
        ["--config", "/tmp/config.toml", "--help"],
        ["--config", "/tmp/config.toml", "--version"],
        ["--config", "/tmp/config.toml", "--map=json", "customers", "create", "--name", "Jenny"],
        ["keys", "permissions", "GET /v1/customers"],
        ["agent", "setup", "--status"],
        ["login", "list"],
        ["reporting", "query-runs", "retrieve", "sqr_123"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["customers", "create", "--name", "Jenny"],
        ["customers", "create", "--name", "-h"],
        ["billing", "alerts", "archive", "al_123"],
        ["events", "resend", "evt_123"],
        ["terminal", "quickstart"],
        ["v2", "core", "account_persons", "delete", "acct_123"],
        ["post", "/v1/customers"],
        ["samples", "create", "accept-a-payment"],
        ["reporting", "query-runs", "create", "--sql", "select 1"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: ["listen"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: ["config", "--list"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: ["projects", "add", "database"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: ["customers", "future-operation"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "stripe", arguments: ["future-resource", "list"]) == .unknown)
}

@Test func cloudsmithPolicyClassifiesReviewedCommandEffects() {
    let readOnly = [
        ["-V"],
        ["help"],
        ["check", "service"],
        ["check", "rates"],
        ["dependencies", "workspace/repo/package"],
        ["domains", "list"],
        ["download", "workspace/repo", "package"],
        ["list", "packages", "workspace/repo"],
        ["entitlements", "list", "workspace/repo"],
        ["metadata", "list", "workspace/repo/package"],
        ["metrics", "packages", "workspace/repo"],
        ["policy", "deny", "get", "workspace", "policy"],
        ["quota", "history", "workspace"],
        ["repositories", "gpg", "get", "workspace/repo"],
        ["repositories", "privileges", "list", "workspace/repo"],
        ["tags", "list", "workspace/repo/package"],
        ["upstream", "python", "list", "workspace/repo"],
        ["vulnerabilities", "workspace/repo/package"],
        ["whoami"],
        ["-F", "json", "-Pprod", "repositories", "list"],
        ["credential-helper", "list"],
        ["credential-helper", "docker", "list"],
        ["mcp", "list_tools"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "cloudsmith-cli", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["copy", "workspace/repo/package", "workspace/other"],
        ["delete", "workspace/repo/package"],
        ["entitlements", "refresh", "workspace/repo/token"],
        ["metadata", "add", "workspace/repo/package"],
        ["policy", "license", "create", "workspace"],
        ["push", "npm", "workspace/repo", "package.tgz"],
        ["push", "npm", "--api-key", "-h", "workspace/repo", "package.tgz"],
        ["quarantine", "add", "workspace/repo/package"],
        ["repositories", "privileges", "set", "workspace/repo"],
        ["tags", "replace", "workspace/repo/package"],
        ["upstream", "ruby", "delete", "workspace/repo/upstream"],
        ["credential-helper", "install", "pnpm"],
        ["credential-helper", "docker", "store"],
        ["credential-helper", "docker", "erase"],
        ["mcp", "configure"],
        ["logout"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "cloudsmith-cli", arguments: arguments) == .mutating)
    }

    let secretDump = [
        ["authenticate", "--request-api-key"],
        ["login"],
        ["tokens", "list"],
        ["tokens", "create"],
        ["entitlements", "list", "workspace/repo", "--show-tokens"],
        ["entitlements", "refresh", "workspace/repo/token", "--show-tokens"],
        ["credential-helper", "cargo"],
        ["credential-helper", "docker"],
        ["credential-helper", "docker", "get"],
        ["credential-helper", "generic"],
        ["credential-helper", "pnpm"],
    ]
    for arguments in secretDump {
        #expect(genericSecretGateRequestClassification(gateID: "cloudsmith-cli", arguments: arguments) == .secretDump)
    }

    for arguments in [
        ["docs"],
        ["mcp", "start"],
        ["future-command"],
        ["repositories", "future-command"],
        ["push", "future-format"],
        ["policy", "license", "get"],
        ["credential-helper", "docker", "future-operation"],
        ["--credentials-file"],
        ["-v"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "cloudsmith-cli", arguments: arguments) == .unknown)
    }
}

@Test func npmPolicyUsesSpecificSubcommandsBeforeBroadFallbacks() {
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["access", "list", "packages"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["access", "grant", "read-only"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["audit"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["audit", "signatures"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["audit", "fix"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["stage", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["stage", "publish"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "node", arguments: ["ls"]) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["--global", "install"]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["--registry", "https://registry.npmjs.org", "view", "example"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["install", "--version"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["--cache", "install", "run", "build"]
    ) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["-gq", "install"]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["-C/tmp", "view", "example"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "node",
        arguments: ["install", "--", "--version"]
    ) == .mutating)
}

@Test func pnpmPolicyKeepsCompoundOperationsNarrow() {
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["audit"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["audit", "signatures"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["audit", "--fix"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["audit", "--fix=override"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["audit", "future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["dist-tag", "ls"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["dist-tag", "add"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["stage", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["stage", "download"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["stage", "approve"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["install"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "pnpm", arguments: ["config", "get", "//registry.example/:_authToken"]) == .secretDump)
}

@Test func k6PolicyKeepsCloudCredentialRoutingNarrow() {
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["cloud", "project", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["--quiet", "cloud", "test", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["--quiet=false", "cloud", "test", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["cloud", "run", "script.js"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["cloud", "upload", "script.js"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["run", "--out", "cloud", "script.js"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["run", "-ocloud", "script.js"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["run", "script.js"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["run", "--out", "json", "script.js"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["cloud", "login"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["cloud", "future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "k6", arguments: ["--future-option", "cloud", "run"]) == .unknown)
}

@Test func twinePolicyRecognizesOnlyBuiltInCommands() {
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["check", "dist/package.whl"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["upload", "dist/package.whl"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["--no-color", "check", "dist/package.whl"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["--no-color", "upload", "dist/package.whl"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["--", "upload", "dist/package.whl"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["--", "--no-color", "upload"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["--", "--", "upload"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["register", "dist/package.whl"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["plugin-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "twine", arguments: ["--future-option", "upload"]) == .unknown)
}

@Test func vagrantPolicyRecognizesOnlyCommandsThatCanUseCloudCredentials() {
    let readOnly = [
        ["login"],
        ["box", "outdated"],
        ["cloud", "search", "private-box"],
        ["cloud", "box", "show", "owner/private-box"],
        ["cloud", "auth", "whoami"],
        ["--debug", "cloud", "search", "private-box"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "vagrant", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["up"],
        ["reload"],
        ["resume"],
        ["snapshot", "restore", "before-upgrade"],
        ["box", "add", "owner/private-box"],
        ["box", "update"],
        ["cloud", "publish", "owner/box"],
        ["cloud", "provider", "upload", "owner/box"],
        ["--machine-readable", "cloud", "box", "create", "owner/box"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "vagrant", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["destroy"],
        ["halt"],
        ["suspend"],
        ["ssh"],
        ["plugin-command"],
        ["future-command"],
        ["cloud", "future-command"],
        ["box", "list"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "vagrant", arguments: arguments) == .unknown)
    }
}

@Test func huggingFacePolicyClassifiesReviewedHubCommands() {
    for arguments in [
        ["auth", "whoami"],
        ["cache", "verify", "private/repo"],
        ["download", "private/repo"],
        ["datasets", "info", "private/repo"],
        ["jobs", "scheduled", "inspect", "job-id"],
        ["repos", "tag", "list", "private/repo"],
        ["spaces", "secrets", "list", "private/space"],
    ] {
        #expect(genericSecretGateRequestClassification(
            gateID: "huggingface-cli",
            arguments: arguments
        ) == .readOnly)
    }

    for arguments in [
        ["upload", "private/repo", "."],
        ["collections", "add-item", "owner/collection"],
        ["endpoints", "catalog", "deploy"],
        ["jobs", "scheduled", "uv", "run", "script.py"],
        ["repo", "branch", "create", "private/repo", "new"],
        ["sandbox", "exec", "sandbox-id", "--", "command"],
        ["webhooks", "delete", "webhook-id"],
    ] {
        #expect(genericSecretGateRequestClassification(
            gateID: "huggingface-cli",
            arguments: arguments
        ) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(
        gateID: "huggingface-cli",
        arguments: ["auth", "token"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "huggingface-cli",
        arguments: ["cp", "hf://private/repo/file", "."]
    ) == .unknown)
}

@Test func composerPolicyClassifiesOnlyCredentialedBuiltIns() {
    for arguments in [
        ["audit"],
        ["dia"],
        ["search", "private"],
        ["why-not", "private/package", "2"],
        ["show", "--latest"],
        ["browse", "private/package"],
    ] {
        #expect(genericSecretGateRequestClassification(
            gateID: "composer",
            arguments: arguments
        ) == .readOnly)
    }

    for arguments in [
        ["install"],
        ["ins"],
        ["req", "private/package:^1"],
        ["archive", "private/package"],
        ["archive", "--", "private/package"],
        ["init", "--repository", "https://private.example.invalid/packages.json"],
        ["global", "require", "private/package:^1"],
        ["--profile", "-d", "/tmp", "update"],
    ] {
        #expect(genericSecretGateRequestClassification(
            gateID: "composer",
            arguments: arguments
        ) == .mutating)
    }

    for arguments in [
        ["config", "http-basic.private.example"],
        ["config", "client-certificate.private.example"],
        ["config", "--list"],
    ] {
        #expect(genericSecretGateRequestClassification(
            gateID: "composer",
            arguments: arguments
        ) == .secretDump)
    }

    for arguments in [
        ["show", "private/package"],
        ["show", "--", "--available"],
        ["config", "http-basic.private.example", "user", "replacement"],
        ["-n", "init"],
        ["init"],
        ["-n", "require", "--no-update", "private/package:^1"],
        ["remove", "--no-update", "private/package"],
        ["exec", "vendor/bin/tool", "install"],
        ["run-script", "deploy"],
        ["plugin-command", "install"],
    ] {
        #expect(genericSecretGateRequestClassification(
            gateID: "composer",
            arguments: arguments
        ) == .unknown)
    }

    #expect(genericSecretGateRequestClassification(
        gateID: "composer",
        arguments: ["install", "--help"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "composer",
        arguments: ["-V"]
    ) == .readOnly)
}

@Test func doctlPolicySeparatesLocalAndCredentialedCommands() {
    for words in [["auth", "init"], ["auth", "t"], ["--output", "json", "auth", "init"], ["auth", "--context", "default", "token"], ["auth", "--context=default", "t"]] {
        #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: words) == .secretDump)
    }
    for words in [["compute", "droplet", "ssh", "123"], ["registry", "login"], ["compute", "plugin", "run", "example"], ["serverless", "deploy"]] {
        #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: words) == .unknown)
    }
    #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: ["account", "get"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: ["compute", "droplet", "create"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: ["auth", "token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: ["auth", "list"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "doctl", arguments: ["version"]) == .readOnly)
}

@Test func flyctlPolicySeparatesLocalAndCredentialedCommands() {
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["apps", "list"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["deploy"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["auth", "logout"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["auth", "token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["docs"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "flyctl", arguments: ["version"]) == .readOnly)
}

@Test func glabPolicyClassifiesCredentialDisplays() {
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["auth", "status"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["auth", "status", "--show-token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["auth", "credential-helper"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["auth", "git-credential", "get"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["auth", "docker-helper", "get"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["auth", "dpop-gen"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["config", "get", "token"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "glab", arguments: ["artifact-registry", "get-token"]) == .secretDump)
}

@Test func gotifyPolicyClassifiesWatchAsMutating() {
    #expect(genericSecretGateRequestClassification(gateID: "gotify", arguments: ["watch", "date"]) == .mutating)
}

@Test func jfrogPolicyClassifiesOnlyRequestsThatReachItsAuthorizationGate() {
    #expect(genericSecretGateRequestClassification(gateID: "jfrog-cli", arguments: ["rt", "search"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "jfrog-cli", arguments: ["worker", "deploy"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "jfrog-cli", arguments: ["rt", "access-token-create"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "jfrog-cli", arguments: ["config", "show"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "jfrog-cli", arguments: ["config", "export"]) == .unknown)
}

@Test func minioPolicyTreatsAliasListingAsASecretDump() {
    #expect(genericSecretGateRequestClassification(gateID: "minio-mc", arguments: ["alias", "list"]) == .secretDump)
    #expect(genericSecretGateRequestClassification(gateID: "minio-mc", arguments: ["ls", "private/bucket"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "minio-mc", arguments: ["put", "file", "private/bucket"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "minio-mc", arguments: ["alias", "export", "private"]) == .unknown)
}

@Test func luarocksPolicyOnlyClassifiesUploadBecauseOtherCommandsAreTokenless() {
    #expect(genericSecretGateRequestClassification(gateID: "luarocks", arguments: ["upload", "example.rockspec"]) == .mutating)
    #expect(genericSecretGateRequestClassification(gateID: "luarocks", arguments: ["install", "example"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "luarocks", arguments: ["search", "example"]) == .unknown)
}

@Test func pulumiPolicyUnderstandsRootOptionsAndLocalCommands() {
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["--cwd", "/tmp", "stack", "list"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["--color=never", "up"]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["config", "get", "--show-secrets"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["up", "--help"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["up", "--help=true"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["up", "--help=false"]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["about", "env"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["plugin"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["stack", "unselect"]
    ) == .mutating)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["--future-option", "up"]
    ) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "pulumi",
        arguments: ["--future-option=true", "up"]
    ) == .unknown)
}

@Test func qwenAgentPromptsRemainUnknown() {
    #expect(genericSecretGateRequestClassification(gateID: "qwen-code", arguments: ["--version"]) == .readOnly)
    #expect(genericSecretGateRequestClassification(gateID: "qwen-code", arguments: ["chat"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "qwen-code", arguments: ["run"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "qwen-code", arguments: ["review", "run"]) == .unknown)
}

@Test func sentryCLIPolicyCoversEveryTokenRequiringCommandShape() {
    let readOnly = [
        ["build", "download"],
        ["deploys", "list"],
        ["events", "--quiet", "list"],
        ["info"],
        ["issues", "list"],
        ["logs", "list"],
        ["monitors", "list"],
        ["organizations", "list"],
        ["projects", "list"],
        ["--url", "https://sentry.example", "releases", "list"],
        ["releases", "info", "1.2.3"],
        ["releases", "deploys", "list", "1.2.3"],
        ["repos", "list"],
        ["snapshots", "download"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(
            gateID: "sentry-cli", arguments: arguments
        ) == .readOnly)
    }

    let mutating = [
        ["build", "upload"],
        ["build", "snapshots"],
        ["code-mappings", "upload"],
        ["dart-symbol-map", "upload"],
        ["--header=X-Test:value", "debug-files", "upload", "example.dSYM"],
        ["dif", "upload", "example.dSYM"],
        ["difutil", "upload", "example.dSYM"],
        ["deploys", "new"],
        ["issues", "mute", "123"],
        ["issues", "resolve", "123"],
        ["issues", "unresolve", "123"],
        ["proguard", "upload", "mapping.txt"],
        ["react-native", "gradle"],
        ["react-native", "xcode"],
        ["releases", "archive", "1.2.3"],
        ["releases", "delete", "1.2.3"],
        ["releases", "finalize", "1.2.3"],
        ["releases", "new", "1.2.3"],
        ["releases", "restore", "1.2.3"],
        ["releases", "set-commits", "1.2.3"],
        ["releases", "deploys", "new", "1.2.3"],
        ["snapshots", "upload"],
        ["sourcemaps", "upload", "dist"],
        ["upload-dif", "example.dSYM"],
        ["upload-dsym", "example.dSYM"],
        ["upload-proguard", "mapping.txt"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(
            gateID: "sentry-cli", arguments: arguments
        ) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(
        gateID: "sentry-cli", arguments: ["projects", "list", "--help"]
    ) == .readOnly)
    #expect(genericSecretGateRequestClassification(
        gateID: "sentry-cli", arguments: ["--auth-token=explicit", "projects", "list"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "sentry-cli", arguments: ["future-command"]
    ) == .unknown)
}

@Test func snowflakeCLIPolicyClassifiesAuditedCommandsAndOptions() {
    let readOnly = [
        ["object", "list"],
        ["cortex", "summarize"],
        ["spcs", "service", "remote-build-history"],
        ["--disable-external-command-plugins", "--config-file=/tmp/config.toml", "stage", "list-files"],
        ["--config-file", "/tmp/config.toml", "--version"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "snowflake-cli", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["app", "release-channel", "add-version"],
        ["object", "create"],
        ["spcs", "service", "remote-build"],
        ["stage", "copy"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "snowflake-cli", arguments: arguments) == .mutating)
    }

    #expect(genericSecretGateRequestClassification(
        gateID: "snowflake-cli",
        arguments: ["spcs", "image-registry", "token"]
    ) == .secretDump)
    #expect(genericSecretGateRequestClassification(
        gateID: "snowflake-cli",
        arguments: ["dbt", "execute", "project", "run", "--help"]
    ) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "snowflake-cli",
        arguments: ["sql", "-q", "select 1"]
    ) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "snowflake-cli",
        arguments: ["external-plugin", "deploy"]
    ) == .unknown)
}

@Test func transifexPolicyClassifiesOnlyRequestsThatReceiveTheMigratedToken() {
    let readOnly = [
        ["status"],
        ["--config", ".tx/config", "status"],
        ["-H", "https://rest.api.transifex.com", "status"],
        ["push", "--help"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "transifex-cli", arguments: arguments) == .readOnly)
    }

    let mutating = [
        ["merge", "project.resource"],
        ["--hostname=https://rest.api.transifex.com", "push"],
        ["pull"],
        ["delete", "project.resource"],
        ["add"],
        ["a", "messages.po"],
        ["add", "--organization", "example", "remote"],
        ["add", "remote", "https://app.transifex.com/o/p/dashboard/"],
        ["push", "--", "--help"],
    ]
    for arguments in mutating {
        #expect(genericSecretGateRequestClassification(gateID: "transifex-cli", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["init"],
        ["update", "--check"],
        ["migrate"],
        ["add", "messages.po", "--organization", "example"],
        ["future-command"],
        ["--future-option", "push"],
        ["--", "push"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "transifex-cli", arguments: arguments) == .unknown)
    }
}

@Test func vaultPolicyClassifiesReviewedCommandShapes() {
    for arguments in [
        ["status"],
        ["list", "secret/"],
        ["operator", "raft", "list-peers"],
        ["plugin", "runtime", "info", "container"],
        ["read", "-output-policy", "secret/example"],
        ["read", "-output-policy=true", "secret/example"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "vault", arguments: arguments) == .readOnly)
    }

    for arguments in [
        ["write", "secret/example", "value=x"],
        ["write", "-output-policy=false", "secret/example", "value=x"],
        ["namespace", "lock"],
        ["operator", "raft", "snapshot", "restore", "snapshot.snap"],
        ["kv", "metadata", "patch", "secret/example"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "vault", arguments: arguments) == .mutating)
    }

    for arguments in [
        ["read", "secret/example"],
        ["unwrap"],
        ["operator", "raft", "snapshot", "save", "snapshot.snap"],
        ["pki", "issue", "role", "common_name=example.com"],
        ["print", "token"],
        ["kv", "metadata", "get", "secret/example"],
    ] {
        #expect(genericSecretGateRequestClassification(gateID: "vault", arguments: arguments) == .secretDump)
    }

    #expect(genericSecretGateRequestClassification(gateID: "vault", arguments: ["policy", "fmt", "policy.hcl"]) == .localWrite)
    #expect(genericSecretGateRequestClassification(
        gateID: "vault",
        arguments: ["agent", "generate-config", "-type=env-template", "secret/example"]
    ) == .localWrite)
    #expect(genericSecretGateRequestClassification(gateID: "vault", arguments: ["future-command"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "vault", arguments: []) == .unknown)
}

@Test func virustotalPolicyClassifiesReviewedCommandsFlagsAndAliases() {
    let classify = { genericSecretGateRequestClassification(gateID: "virustotal-cli", arguments: $0) }

    #expect(classify(["version"]) == .readOnly)
    #expect(classify(["--format", "json", "file", "hash"]) == .readOnly)
    #expect(classify(["collection", "create", "ioc"]) == .mutating)
    #expect(classify(["ht", "ruleset", "enable", "id"]) == .mutating)
    #expect(classify(["rh", "matches", "id"]) == .readOnly)
    #expect(classify(["download", "hash"]) == .localWrite)
    #expect(classify(["monitor", "download", "id"]) == .localWrite)
    #expect(classify(["-sv", "file", "hash"]) == .secretDump)
    #expect(classify(["file", "hash", "--verbose"]) == .secretDump)
    #expect(classify(["file", "hash", "--host=private.example"]) == .secretDump)
    #expect(classify(["--verbose=false", "file", "hash"]) == .readOnly)
    #expect(classify(["-sv=false", "file", "hash"]) == .readOnly)
    #expect(classify(["--verbose", "file", "--help"]) == .readOnly)
    #expect(classify(["future-command"]) == .unknown)
}

@Test func wskPolicyClassifiesItsReviewedCommandMap() {
    let readOnly = [
        ["list"],
        ["action", "list"],
        ["action", "get", "example", "--summary"],
        ["activation", "list"],
        ["api", "get"],
        ["namespace", "get"],
        ["package", "get", "example", "-s"],
        ["property", "get", "--namespace"],
        ["property", "get", "--cliversion"],
        ["rule", "status"],
        ["trigger", "get", "example", "--summary"],
        ["--debug", "action", "list"],
        ["action", "--insecure", "list"],
        ["action", "list", "--help"],
    ]
    for arguments in readOnly {
        #expect(genericSecretGateRequestClassification(gateID: "wsk", arguments: arguments) == .readOnly)
    }

    let localWrites = [
        ["sdk", "install", "docker"],
        ["property", "set", "--auth", "caller"],
        ["property", "unset", "--auth"],
        ["project", "export"],
    ]
    for arguments in localWrites {
        #expect(genericSecretGateRequestClassification(gateID: "wsk", arguments: arguments) == .localWrite)
    }

    let mutations = [
        ["action", "create"],
        ["action", "invoke"],
        ["api", "delete"],
        ["package", "bind"],
        ["project", "deploy"],
        ["rule", "enable"],
        ["trigger", "fire"],
        ["action", "create", "name", "--param", "key", "-h"],
    ]
    for arguments in mutations {
        #expect(genericSecretGateRequestClassification(gateID: "wsk", arguments: arguments) == .mutating)
    }

    let secretDisclosures = [
        ["action", "get", "example"],
        ["activation", "get", "id"],
        ["activation", "list", "--full"],
        ["action", "invoke", "example", "--result"],
        ["package", "get", "example"],
        ["property", "get"],
        ["property", "get", "--all"],
        ["property", "get", "--auth"],
        ["trigger", "get", "example"],
    ]
    for arguments in secretDisclosures {
        #expect(genericSecretGateRequestClassification(gateID: "wsk", arguments: arguments) == .secretDump)
    }

    #expect(genericSecretGateRequestClassification(gateID: "wsk", arguments: ["action"]) == .unknown)
    #expect(genericSecretGateRequestClassification(gateID: "wsk", arguments: ["action", "future"]) == .unknown)
    #expect(genericSecretGateRequestClassification(
        gateID: "wsk", arguments: ["property", "get", "--future"]
    ) == .unknown)
}
