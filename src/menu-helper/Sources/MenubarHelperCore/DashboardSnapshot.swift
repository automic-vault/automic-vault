import CryptoKit
import Darwin
import Foundation
import os
import Security

public let automicVaultKeychainService = "com.automicvault.isotope"
public let secretGatePoliciesKeychainService = "com.automicvault.gate-policies"
public let secretGatePoliciesKeychainAccount = "SecretGatePoliciesV2"
public let secretNameAccessKeychainService = "com.automicvault.secret-name-access"
public let secretNameAccessKeychainAccount = "SecretNameAccessV1"
public let authorizationHistoryAccessKeychainService = "com.automicvault.authorization-history-access"
public let authorizationHistoryAccessKeychainAccount = "AuthorizationHistoryAccessV1"
public let directAccessKeychainService = "com.automicvault.direct-secret-access"
public let directAccessKeychainAccount = "DirectAccessRulesV1"
public let touchIDApprovalKeychainService = "com.automicvault.touch-id-approval"
public let touchIDApprovalKeychainAccount = "TouchIDApprovalV1"
public let accessRequestLogDefaultsKey = "AccessRequestLog"
public let accessRequestLogKeychainService = "com.automicvault.access-log"
public let authorizationHistoryEncryptionKeychainService = "com.automicvault.authorization-history-storage"
public let authorizationHistoryEncryptionKeychainAccount = "AuthorizationHistoryEncryptionKeyV1"
private let secretMutationKeychainService = "com.automicvault.secret-mutations"
private let secretMutationKeychainAccount = "PendingSecretMutationV1"
private let secretMutationLock = NSLock()
private let secretGatePolicyLock = NSRecursiveLock()
private let accessRequestLogLock = NSLock()
private let canonicalKeychainAccessGroup = "ZU76A67LGU.com.automicvault"

public struct DashboardSnapshot: Equatable, Sendable {
    public var detectors: [DetectorMetadata]
    public var detectorFindings: [DetectorFinding]
    public var hardenedTools: [HardenedTool]
    public var hardeners: [HardenerMetadata]
    public var secretGates: [SecretGate]
    public var blessedScripts: [BlessedScript]
    public var secretNameAccessApps: [BlessedScriptLauncher]
    public var authorizationHistoryAccessApps: [BlessedScriptLauncher]
    public var secrets: [StoredSecret]
    public var accessRequests: [AccessRequestRecord]
    public var packages: [PackageStatus]
    public var doctorIssues: [DoctorIssue]

    public init(
        detectors: [DetectorMetadata],
        detectorFindings: [DetectorFinding],
        hardenedTools: [HardenedTool],
        hardeners: [HardenerMetadata] = [],
        secretGates: [SecretGate],
        blessedScripts: [BlessedScript] = [],
        secretNameAccessApps: [BlessedScriptLauncher] = [],
        authorizationHistoryAccessApps: [BlessedScriptLauncher] = [],
        secrets: [StoredSecret],
        accessRequests: [AccessRequestRecord] = [],
        packages: [PackageStatus] = [],
        doctorIssues: [DoctorIssue] = []
    ) {
        self.detectors = detectors
        self.detectorFindings = detectorFindings
        self.hardenedTools = hardenedTools
        self.hardeners = hardeners
        self.secretGates = secretGates
        self.blessedScripts = blessedScripts
        self.secretNameAccessApps = secretNameAccessApps
        self.authorizationHistoryAccessApps = authorizationHistoryAccessApps
        self.secrets = secrets
        self.accessRequests = accessRequests
        self.packages = packages
        self.doctorIssues = doctorIssues
    }

    public static let empty = DashboardSnapshot(
        detectors: [],
        detectorFindings: [],
        hardenedTools: [],
        hardeners: [],
        secretGates: [],
        blessedScripts: [],
        secretNameAccessApps: [],
        authorizationHistoryAccessApps: [],
        secrets: [],
        accessRequests: [],
        doctorIssues: []
    )

    public var flaggedDetectorCount: Int {
        Set(detectorFindings.flatMap(\.detectors)).count
    }

    public var detectorDisplayCount: Int {
        flaggedDetectorCount == 0 ? detectors.count : flaggedDetectorCount
    }

    public static func load(
        avExecutableURL: URL = defaultAVExecutableURL(),
        stubDirectory: URL = URL(fileURLWithPath: "/usr/local/bin", isDirectory: true),
        ghCLIURL: URL? = URL(fileURLWithPath: "/opt/homebrew/opt/gh-cli/bin/gh"),
        policyService: String = secretGatePoliciesKeychainService
    ) -> DashboardSnapshot {
        _ = resumePendingSecretMutation()
        let hardening = loadDashboardHardening(avExecutableURL: avExecutableURL)
        var snapshot = loadAuthorization(
            hardeners: hardening.hardeners, catalog: hardening.secretGates,
            policyService: policyService
        )
        snapshot.detectors = hardening.detectors
        snapshot.hardeners = hardening.hardeners
        snapshot.hardenedTools = loadHardenedTools(
            in: stubDirectory, ghCLIURL: ghCLIURL, metadata: hardening.hardeners
        )
        snapshot.packages = hardening.packages
        snapshot.doctorIssues = hardening.doctorIssues
        return snapshot
    }

    /// Local authorization data does not wait for package or Doctor checks.
    public static func loadAuthorization(
        avExecutableURL: URL = defaultAVExecutableURL()
    ) -> DashboardSnapshot {
        _ = resumePendingSecretMutation()
        return loadAuthorization(
            hardeners: loadHardenerMetadata(avExecutableURL: avExecutableURL),
            catalog: (try? loadSecretGateDescriptors(avExecutableURL: avExecutableURL)) ?? [],
            policyService: secretGatePoliciesKeychainService
        )
    }

    private static func loadAuthorization(
        hardeners: [HardenerMetadata], catalog: [SecretGateDescriptor], policyService: String
    ) -> DashboardSnapshot {
        let secrets = loadStoredSecrets(directAccessRules: loadDirectAccessRules())
        let descriptors = dashboardSecretGateDescriptors(
            hardeners: hardeners, catalog: catalog, storedSecretNames: Set(secrets.map(\.account))
        )
        _ = initializeSecretGatePolicies(descriptors: descriptors, service: policyService)
        var snapshot = DashboardSnapshot.empty
        snapshot.secretGates = loadSecretGates(descriptors: descriptors, service: policyService)
        snapshot.blessedScripts = loadBlessedScripts()
        snapshot.secretNameAccessApps = loadSecretNameAccessApps()
        snapshot.authorizationHistoryAccessApps = loadAuthorizationHistoryAccessApps()
        snapshot.secrets = secrets
        return snapshot
    }
}

public struct PackageStatus: Codable, Equatable, Sendable, Identifiable {
    public let name: String
    public let installation: String
    public let update: String
    public let detail: String
    public let targetPath: String
    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, installation, update, detail
        case targetPath = "target_path"
    }
}

public struct DoctorIssue: Equatable, Sendable, Identifiable {
    public let hardener: String
    public let kind: String
    public let command: String?
    public let message: String
    public let remediation: String
    public let stubPath: String?
    public let targetPath: String?
    public let resolvedPath: String?

    public var id: String {
        [hardener, command, kind, message, stubPath, targetPath, resolvedPath]
            .compactMap(\.self)
            .joined(separator: "\u{1f}")
    }

    public init(
        hardener: String,
        kind: String,
        command: String? = nil,
        message: String,
        remediation: String,
        stubPath: String? = nil,
        targetPath: String? = nil,
        resolvedPath: String? = nil
    ) {
        self.hardener = hardener
        self.kind = kind
        self.command = command
        self.message = message
        self.remediation = remediation
        self.stubPath = stubPath
        self.targetPath = targetPath
        self.resolvedPath = resolvedPath
    }
}

public struct DetectorMetadata: Codable, Equatable, Sendable {
    public let name: String
    public let homepage: String
    public let docsURL: String
    public let documentation: String
    public let watchScopes: [DetectorWatchScope]
    public let requiresPeriodicScan: Bool

    public var displayName: DetectorDisplayName {
        detectorDisplayName(name)
    }

    public init(
        name: String,
        homepage: String,
        docsURL: String,
        documentation: String = "",
        watchScopes: [DetectorWatchScope] = [],
        requiresPeriodicScan: Bool = false
    ) {
        self.name = name
        self.homepage = homepage
        self.docsURL = docsURL
        self.documentation = documentation
        self.watchScopes = watchScopes
        self.requiresPeriodicScan = requiresPeriodicScan
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try container.decode(String.self, forKey: .name)
        self.homepage = try container.decode(String.self, forKey: .homepage)
        self.docsURL = try container.decode(String.self, forKey: .docsURL)
        self.documentation = try container.decodeIfPresent(String.self, forKey: .documentation) ?? ""
        self.watchScopes = try container.decodeIfPresent([DetectorWatchScope].self, forKey: .watchScopes) ?? []
        self.requiresPeriodicScan = try container.decodeIfPresent(Bool.self, forKey: .requiresPeriodicScan) ?? false
    }

    enum CodingKeys: String, CodingKey {
        case name
        case homepage
        case docsURL = "docs_url"
        case documentation
        case watchScopes = "watch_scopes"
        case requiresPeriodicScan = "requires_periodic_scan"
    }
}

public struct DetectorWatchScope: Codable, Equatable, Sendable {
    public let path: String
    public let recursive: Bool

    public init(path: String, recursive: Bool) {
        self.path = path
        self.recursive = recursive
    }
}

public struct DetectorDisplayName: Equatable, Sendable {
    public let packageName: String
    public let kind: String?

    public init(packageName: String, kind: String? = nil) {
        self.packageName = packageName
        self.kind = kind
    }
}

public func detectorDisplayName(_ name: String) -> DetectorDisplayName {
    splitDetectorDisplayNames[name] ?? DetectorDisplayName(packageName: name, kind: "plaintext secret")
}

private let splitDetectorDisplayNames: [String: DetectorDisplayName] = [
    "macOS": DetectorDisplayName(packageName: "Vulnerable PATH", kind: "PATH ordering"),
    "aws-cli-credentials-file": DetectorDisplayName(packageName: "aws-cli", kind: "credentials file"),
    "aws-cli-legacy-plugins": DetectorDisplayName(packageName: "aws-cli", kind: "legacy plugins"),
    "aws-cli-login-cache": DetectorDisplayName(packageName: "aws-cli", kind: "login cache"),
    "cariddi-persisted-output": DetectorDisplayName(packageName: "cariddi", kind: "persisted output"),
    "cariddi-shell-history": DetectorDisplayName(packageName: "cariddi", kind: "shell history"),
    "docker-credential-helpers": DetectorDisplayName(packageName: "docker", kind: "credential helpers"),
    "docker-registry-credentials": DetectorDisplayName(packageName: "docker", kind: "registry credentials"),
    "gh-cli-hosts-token": DetectorDisplayName(packageName: "gh-cli", kind: "hosts token"),
    "gh-cli-keychain-access": DetectorDisplayName(packageName: "gh-cli", kind: "keychain access"),
    "git-credential-fill": DetectorDisplayName(packageName: "git", kind: "credential fill"),
    "git-credential-oauth": DetectorDisplayName(packageName: "git", kind: "credential oauth"),
    "git-credentials-file": DetectorDisplayName(packageName: "git", kind: "credentials file"),
    "homebrew": DetectorDisplayName(packageName: "homebrew", kind: "mutable"),
    "pnpm-auth-token": DetectorDisplayName(packageName: "pnpm", kind: "auth token"),
    "pnpm-minimum-release-age": DetectorDisplayName(packageName: "pnpm", kind: "minimum release age"),
    "secretlint-persisted-report": DetectorDisplayName(packageName: "secretlint", kind: "persisted report"),
    "secretlint-shell-history": DetectorDisplayName(packageName: "secretlint", kind: "shell history"),
    "sip": DetectorDisplayName(packageName: "SIP", kind: "system integrity"),
    "emudhra": DetectorDisplayName(packageName: "eMudhra", kind: "TLS trust"),
    "sudo": DetectorDisplayName(packageName: "sudo", kind: "system integrity"),
]

public struct DetectorFinding: Codable, Equatable, Sendable {
    public let source: String
    public let severity: String
    public let homepage: String?
    public let explanation: String?
    public let solution: String?
    public let affected: [AffectedFile]
    public let docsURL: String?
    public let detectors: [String]

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        source = try container.decode(String.self, forKey: .source)
        severity = try container.decode(String.self, forKey: .severity)
        homepage = try container.decodeIfPresent(String.self, forKey: .homepage)
        explanation = try container.decodeIfPresent(String.self, forKey: .explanation)
        solution = try container.decodeIfPresent(String.self, forKey: .solution)
        affected = try container.decodeIfPresent([AffectedFile].self, forKey: .affected) ?? []
        docsURL = try container.decodeIfPresent(String.self, forKey: .docsURL)
        detectors = try container.decodeIfPresent([String].self, forKey: .detectors) ?? [source]
    }

    enum CodingKeys: String, CodingKey {
        case source
        case severity
        case homepage
        case explanation
        case solution
        case affected
        case docsURL = "docs_url"
        case detectors
    }
}

public struct AffectedFile: Codable, Equatable, Sendable {
    public let path: String
    public let line: Int?
}

public struct HardenedTool: Equatable, Sendable {
    public let name: String
    public let stubPath: String?
    public let targetPath: String?
    public let documentation: String

    public init(name: String, stubPath: String? = nil, targetPath: String?, documentation: String = "") {
        self.name = name
        self.stubPath = stubPath
        self.targetPath = targetPath
        self.documentation = documentation
    }
}

public struct HardenerMetadata: Codable, Equatable, Sendable {
    public let name: String
    public let documentation: String
    public let hardened: Bool
    public let stubPath: String?
    public let targetPath: String?
    public let secretGate: SecretGateDescriptor?

    public init(
        name: String,
        documentation: String = "",
        hardened: Bool = false,
        stubPath: String? = nil,
        targetPath: String? = nil,
        secretGate: SecretGateDescriptor? = nil
    ) {
        self.name = name
        self.documentation = documentation
        self.hardened = hardened
        self.stubPath = stubPath
        self.targetPath = targetPath
        self.secretGate = secretGate
    }

    enum CodingKeys: String, CodingKey {
        case name
        case documentation
        case hardened
        case stubPath = "stub_path"
        case targetPath = "target_path"
        case secretGate = "secret_gate"
    }
}

public struct SecretGateDescriptor: Codable, Equatable, Sendable {
    public let id: String
    public let keyPatterns: [String]
    public let routes: [SecretGateRoute]

    public init(id: String, keyPatterns: [String], routes: [SecretGateRoute]) {
        self.id = id
        self.keyPatterns = keyPatterns
        self.routes = routes
    }

    enum CodingKeys: String, CodingKey {
        case id
        case keyPatterns = "key_patterns"
        case routes
    }
}

public struct SecretGateRoute: Codable, Equatable, Sendable {
    public let operation: String
    public let scriptPath: String?
    public let targetPath: String
    public let callerIdentifiers: [String]
    public let keyPatterns: [String]
    public let replaceExistingEnv: Bool
    public let allowMissingKeys: Bool

    public init(
        operation: String,
        scriptPath: String?,
        targetPath: String,
        callerIdentifiers: [String],
        keyPatterns: [String],
        replaceExistingEnv: Bool,
        allowMissingKeys: Bool
    ) {
        self.operation = operation
        self.scriptPath = scriptPath
        self.targetPath = targetPath
        self.callerIdentifiers = callerIdentifiers
        self.keyPatterns = keyPatterns
        self.replaceExistingEnv = replaceExistingEnv
        self.allowMissingKeys = allowMissingKeys
    }

    enum CodingKeys: String, CodingKey {
        case operation
        case scriptPath = "script_path"
        case targetPath = "target_path"
        case callerIdentifiers = "caller_identifiers"
        case keyPatterns = "key_patterns"
        case replaceExistingEnv = "replace_existing_env"
        case allowMissingKeys = "allow_missing_keys"
    }
}

public enum SecretGateProtection: String, Codable, CaseIterable, Hashable, Identifiable, Sendable {
    case noAccess
    case readOnly
    case readOnlyAndLocalWrites
    case readOnlyAndUpdates
    case fullExceptSecretDumps
    case fullIncludingSecretDumps
    // Denial-only value; never grants authority.
    case unknownOnly

    public var id: String { rawValue }

    public func normalized(forGateID gateID: String) -> Self {
        gateID == "brew" && self == .readOnly ? .readOnlyAndUpdates : self
    }

    public var title: String {
        switch self {
        case .unknownOnly: "Unknown only"
        case .noAccess: "Approval Required"
        case .readOnly: "Read Only"
        case .readOnlyAndLocalWrites: "Local Write"
        case .readOnlyAndUpdates: "Read & Update"
        case .fullExceptSecretDumps: "Write Access"
        case .fullIncludingSecretDumps: "Full Access"
        }
    }

    public var subtitle: String {
        switch self {
        case .unknownOnly: "Unclassified operations are denied"
        case .noAccess: "Every operation requires approval"
        case .readOnly: "Recognized read-only operations are automically authorized"
        case .readOnlyAndLocalWrites:
            "Recognized read-only and local-write operations are automically authorized"
        case .readOnlyAndUpdates:
            "Recognized read-only operations and `brew update` are automically authorized; installs and upgrades require approval"
        case .fullExceptSecretDumps:
            "Recognized read and write operations are automically authorized; sensitive secret operations require approval"
        case .fullIncludingSecretDumps:
            "Every recognized operation is automically authorized; unknown operations require approval"
        }
    }

    public func allows(_ classification: SecretGateRequestClassification) -> Bool {
        switch self {
        case .noAccess, .unknownOnly:
            false
        case .readOnly:
            classification == .readOnly
        case .readOnlyAndLocalWrites:
            classification == .readOnly || classification == .localWrite
        case .readOnlyAndUpdates:
            classification == .readOnly || classification == .update
        case .fullExceptSecretDumps:
            classification != .secretDump && classification != .unknown
        case .fullIncludingSecretDumps:
            classification != .unknown
        }
    }
}

public enum SecretGateRequestClassification: CaseIterable, Sendable {
    case readOnly
    case localWrite
    case update
    case mutating
    case secretDump
    case unknown
}

public struct SecretGatePolicy: Equatable, Sendable {
    public let bundleIdentifier: String
    public let requirement: String
    public let protection: SecretGateProtection
    public let denialThreshold: SecretGateProtection?
    public let usesGateDefault: Bool
    public let overridesDescendantRules: Bool
    public let runtimeRequirement: LauncherRuntimeRequirement

    public var requiresHardenedRuntime: Bool { runtimeRequirement != .legacyUnchecked }

    public init(
        bundleIdentifier: String,
        requirement: String,
        protection: SecretGateProtection,
        requiresHardenedRuntime: Bool = false,
        denialThreshold: SecretGateProtection? = nil,
        usesGateDefault: Bool = false,
        overridesDescendantRules: Bool = false
    ) {
        self.init(
            bundleIdentifier: bundleIdentifier,
            requirement: requirement,
            protection: protection,
            runtimeRequirement: requiresHardenedRuntime ? .hardened : .legacyUnchecked,
            denialThreshold: denialThreshold,
            usesGateDefault: usesGateDefault,
            overridesDescendantRules: overridesDescendantRules
        )
    }

    public init(
        bundleIdentifier: String,
        requirement: String,
        protection: SecretGateProtection,
        runtimeRequirement: LauncherRuntimeRequirement,
        denialThreshold: SecretGateProtection? = nil,
        usesGateDefault: Bool = false,
        overridesDescendantRules: Bool = false
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.requirement = requirement
        self.protection = protection
        self.denialThreshold = denialThreshold
        self.usesGateDefault = usesGateDefault
        self.overridesDescendantRules = overridesDescendantRules
        self.runtimeRequirement = runtimeRequirement
    }
}

public enum LauncherRuntimeProtection: Equatable, Sendable {
    case hardened
    case hardenedWithLibraryValidationDisabled
    case hardenedRuntimeMissing
    case unsafeEntitlements([String])

    public var secretGateAdmissionRequirement: LauncherRuntimeRequirement? {
        switch self {
        case .hardened:
            .hardened
        case .hardenedWithLibraryValidationDisabled:
            .hardenedAllowingLibraryValidationDisabled
        case .hardenedRuntimeMissing, .unsafeEntitlements:
            nil
        }
    }

    public var allowsSecretGateAccess: Bool { secretGateAdmissionRequirement != nil }

    public var targetAuthorizationHistoryDescription: String {
        switch self {
        case .hardened:
            "Hardened Runtime"
        case .hardenedWithLibraryValidationDisabled:
            "Hardened Runtime; library validation disabled; third-party code can run inside the Target"
        case .hardenedRuntimeMissing:
            "Hardened Runtime not enabled; Secret may be exposed to debugging or process-memory inspection"
        case .unsafeEntitlements(let entitlements):
            "Hardened Runtime weakened by \(entitlements.joined(separator: ", ")); Secret may be exposed to injected or debugging code"
        }
    }
}

public enum LauncherRuntimeRequirement: String, Codable, Hashable, Sendable {
    case legacyUnchecked
    case hardened
    case hardenedAllowingLibraryValidationDisabled

    public func allows(_ protection: LauncherRuntimeProtection) -> Bool {
        switch self {
        case .legacyUnchecked:
            true
        case .hardened:
            protection == .hardened
        case .hardenedAllowingLibraryValidationDisabled:
            protection == .hardened || protection == .hardenedWithLibraryValidationDisabled
        }
    }
}

private let libraryValidationEntitlement = "com.apple.security.cs.disable-library-validation"

private let blockedLauncherRuntimeEntitlements: Set<String> = [
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.get-task-allow",
]

public func launcherRuntimeProtection(
    signatureFlags: UInt32,
    enabledEntitlements: Set<String>
) -> LauncherRuntimeProtection {
    guard signatureFlags & SecCodeSignatureFlags.runtime.rawValue != 0 else {
        return .hardenedRuntimeMissing
    }
    let blocked = enabledEntitlements.intersection(blockedLauncherRuntimeEntitlements)
    if !blocked.isEmpty {
        let relevant = blocked.union(
            enabledEntitlements.contains(libraryValidationEntitlement)
                ? [libraryValidationEntitlement]
                : []
        )
        return .unsafeEntitlements(relevant.sorted())
    }
    return enabledEntitlements.contains(libraryValidationEntitlement)
        ? .hardenedWithLibraryValidationDisabled
        : .hardened
}

public func launcherRuntimeProtection(
    signingInformation: [CFString: Any]
) -> LauncherRuntimeProtection {
    let liveStatus = signingInformation[kSecCodeInfoStatus] as? NSNumber
    let signatureFlags = liveStatus
        ?? (signingInformation[kSecCodeInfoFlags] as? NSNumber)
    let isPlatformCode = signingInformation[kSecCodeInfoPlatformIdentifier] is NSNumber
        || (liveStatus?.uint32Value ?? 0) & SecCodeStatus.platform.rawValue != 0
    let entitlements = signingInformation[kSecCodeInfoEntitlementsDict] as? [String: Any] ?? [:]
    let enabledEntitlements = Set(entitlements.compactMap { key, value in
        (value as? NSNumber)?.boolValue == true ? key : nil
    })
    return launcherRuntimeProtection(
        signatureFlags: (signatureFlags?.uint32Value ?? 0) |
            (isPlatformCode
                ? SecCodeSignatureFlags.runtime.rawValue
                : 0),
        enabledEntitlements: enabledEntitlements
    )
}

public struct SecretGate: Equatable, Identifiable, Sendable {
    public let id: String
    public let credentialName: String?
    public let keyPatterns: [String]
    public let routes: [SecretGateRoute]
    public let defaultProtection: SecretGateProtection
    public let defaultDenialThreshold: SecretGateProtection?
    public let appPolicies: [SecretGatePolicy]

    public init(
        id: String,
        keyPatterns: [String],
        routes: [SecretGateRoute],
        defaultProtection: SecretGateProtection,
        defaultDenialThreshold: SecretGateProtection? = nil,
        appPolicies: [SecretGatePolicy],
        credentialName: String? = nil
    ) {
        self.id = id
        self.credentialName = credentialName
        self.keyPatterns = keyPatterns
        self.routes = routes
        self.defaultProtection = defaultProtection
        self.defaultDenialThreshold = defaultDenialThreshold
        self.appPolicies = appPolicies
    }

    public var scriptPaths: [String] { routes.compactMap(\.scriptPath).uniqueSorted() }
    public var targetPaths: [String] { routes.map(\.targetPath).uniqueSorted() }
    public var defaultPolicyLabel: String {
        "Default Policy"
    }
    public var displayName: String {
        if isSSHAgentGate {
            return credentialName.map { "SSH · " + $0 } ?? "SSH Agent"
        }
        return id == "node" ? "npm" : id
    }
    public var isSSHAgentGate: Bool { isSSHAgentGateID(id) }
    public var authorizationGateName: String {
        if isSSHAgentGate { return "SSH Agent Authorization Gate" }
        return id == "node" ? "npm Authorization Gate" : "\(id.uppercased()) Authorization Gate"
    }

    public var supportsUnknownDenial: Bool { id != "gpg-signing" && !isSSHAgentGate }

    public var availableDenialThresholds: [SecretGateProtection] {
        availableProtections + (supportsUnknownDenial ? [.unknownOnly] : [])
    }

    public var availableProtections: [SecretGateProtection] {
        if isSSHAgentGate { return [.noAccess, .fullExceptSecretDumps] }
        if id == "gpg-signing" {
            return [.noAccess, .readOnlyAndLocalWrites]
        }
        if id == "brew" {
            return [.noAccess, .readOnlyAndUpdates, .fullExceptSecretDumps]
        }
        if keyPatterns.isEmpty {
            return [.noAccess, .readOnly, .fullExceptSecretDumps]
        }
        if id == "gh" || id == "docker" {
            return [
                .noAccess,
                .readOnly,
                .readOnlyAndLocalWrites,
                .fullExceptSecretDumps,
                .fullIncludingSecretDumps,
            ]
        }
        return [.noAccess, .readOnly, .fullExceptSecretDumps, .fullIncludingSecretDumps]
    }

    public var initialProtection: SecretGateProtection {
        if isSSHAgentGate || id == "gpg-signing" || id == "kubectl" || id == "uv" { return .noAccess }
        return id == "brew" ? .readOnlyAndUpdates : .readOnly
    }

    public func normalizedProtection(_ protection: SecretGateProtection) -> SecretGateProtection {
        if isSSHAgentGate {
            return protection.allows(.mutating) ? .fullExceptSecretDumps : .noAccess
        }
        if id == "gpg-signing" {
            return protection.allows(.localWrite) ? .readOnlyAndLocalWrites : .noAccess
        }
        var protection = protection
        if keyPatterns.isEmpty, protection == .fullIncludingSecretDumps {
            protection = .fullExceptSecretDumps
        }
        if id != "gh" && id != "docker" && id != "gpg-signing",
           protection == .readOnlyAndLocalWrites
        {
            protection = .readOnly
        }
        if !keyPatterns.isEmpty, protection == .readOnlyAndUpdates {
            protection = .readOnly
        }
        return protection.normalized(forGateID: id)
    }

    public func protectionTitle(_ protection: SecretGateProtection) -> String {
        if protection == .unknownOnly { return protection.title }
        let protection = normalizedProtection(protection)
        if isSSHAgentGate {
            return protection == .fullExceptSecretDumps ? "Allow Authentication" : "Approval Required"
        }
        if id == "gpg-signing" {
            return protection == .readOnlyAndLocalWrites ? "Allow Signing" : "Approval Required"
        }
        if protection == .fullIncludingSecretDumps {
            return id == "aws" ? "Elevated Secret Application" : "Secret Disclosure"
        }
        return keyPatterns.isEmpty && protection == .fullExceptSecretDumps ? "Full Access" : protection.title
    }

    public func protectionSubtitle(_ protection: SecretGateProtection) -> String {
        let protection = normalizedProtection(protection)
        if isSSHAgentGate {
            return protection == .fullExceptSecretDumps
                ? "Recognized SSH authentication signatures are automically authorized"
                : "Every SSH authentication signature requires Approval"
        }
        if id == "gpg-signing" {
            return protection == .readOnlyAndLocalWrites
                ? "Recognized GPG signing requests are automically authorized"
                : "Every GPG signing request requires approval"
        }
        return keyPatterns.isEmpty && protection == .fullExceptSecretDumps
            ? "Every recognized operation is automically authorized; unknown operations require approval"
            : protection.subtitle
    }
}

public enum StoredSecretAccessibility: Equatable, Sendable {
    case whenUnlocked
    case afterFirstUnlock

    public var isAvailableWhileLocked: Bool {
        self == .afterFirstUnlock
    }

    fileprivate var keychainValue: CFString {
        switch self {
        case .whenUnlocked: kSecAttrAccessibleWhenUnlocked
        case .afterFirstUnlock: kSecAttrAccessibleAfterFirstUnlock
        }
    }

    fileprivate init(keychainValue: Any?) {
        self = keychainValue as? String == kSecAttrAccessibleAfterFirstUnlock as String
            ? .afterFirstUnlock
            : .whenUnlocked
    }
}

public enum StoredSecretValueSource: Codable, Equatable, Hashable, Sendable {
    case global
    case projectDirectory(String)

    public var displayName: String {
        switch self {
        case .global: "Global Value"
        case .projectDirectory(let path): path
        }
    }
}

public struct StoredSecretValue: Equatable, Identifiable, Sendable {
    public let source: StoredSecretValueSource
    public let keychainAccount: String
    public let accessibility: StoredSecretAccessibility
    public let keychainProperties: [String]
    public let synchronizable: Bool
    public var id: String { keychainAccount }

    public init(
        source: StoredSecretValueSource,
        keychainAccount: String,
        accessibility: StoredSecretAccessibility,
        keychainProperties: [String],
        synchronizable: Bool = false
    ) {
        self.synchronizable = synchronizable
        self.source = source
        self.keychainAccount = keychainAccount
        self.accessibility = accessibility
        self.keychainProperties = keychainProperties
    }
}

public struct StoredSecret: Equatable, Sendable {
    public let account: String
    public let accessibility: StoredSecretAccessibility
    public let keychainProperties: [String]
    public let directAccessLaunchers: [BlessedScriptLauncher]
    public let values: [StoredSecretValue]

    public init(
        account: String,
        accessibility: StoredSecretAccessibility = .whenUnlocked,
        keychainProperties: [String] = [],
        directAccessLaunchers: [BlessedScriptLauncher] = [],
        values: [StoredSecretValue] = []
    ) {
        self.account = account
        self.accessibility = accessibility
        self.keychainProperties = keychainProperties
        self.directAccessLaunchers = directAccessLaunchers
        self.values = values
    }

    public var synchronizable: Bool { values.first?.synchronizable ?? false }

    public var hasConsistentSynchronization: Bool {
        values.allSatisfy { $0.synchronizable == synchronizable }
    }

    public var hasConsistentAccessibility: Bool {
        values.allSatisfy { $0.accessibility == accessibility }
    }

    public var subtitle: String {
        let storage = keychainProperties.isEmpty ? "Keychain secret" : keychainProperties.joined(separator: " • ")
        return values.count > 1 ? "\(values.count) values • \(storage)" : storage
    }
}

public struct AccessRequestRecord: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let date: Date
    public let tool: String
    public let command: String
    public let displayCommand: String?
    public let decision: String
    public let approvalSource: String?
    public let reason: String
    public let launcher: String?
    public let launcherIconPath: String?
    public let launcherRequirement: String?
    public let gateID: String?
    public let temporaryDenialScope: TemporaryLauncherDenialScope?
    public let callerPath: String
    public let target: String
    public let targetRuntimeProtection: String?
    public let cwd: String
    public let keys: [String]
    public let detail: String?
    public let secretValueSources: [String: String]?

    public init(
        id: UUID = UUID(),
        date: Date,
        tool: String,
        command: String,
        displayCommand: String? = nil,
        decision: String,
        approvalSource: String? = nil,
        reason: String,
        launcher: String?,
        launcherIconPath: String? = nil,
        launcherRequirement: String? = nil,
        gateID: String? = nil,
        temporaryDenialScope: TemporaryLauncherDenialScope? = nil,
        callerPath: String,
        target: String,
        targetRuntimeProtection: String? = nil,
        cwd: String,
        keys: [String],
        detail: String?,
        secretValueSources: [String: String]? = nil
    ) {
        self.id = id
        self.date = date
        self.tool = tool
        self.command = command
        self.displayCommand = displayCommand
        self.decision = decision
        self.approvalSource = approvalSource
        self.reason = reason
        self.launcher = launcher
        self.launcherIconPath = launcherIconPath
        self.launcherRequirement = launcherRequirement
        self.gateID = gateID
        self.temporaryDenialScope = temporaryDenialScope
        self.callerPath = callerPath
        self.target = target
        self.targetRuntimeProtection = targetRuntimeProtection
        self.cwd = cwd
        self.keys = keys
        self.detail = detail
        self.secretValueSources = secretValueSources
    }

    /// Navigation metadata only; current code identity must be verified before configuration.
    public var canConfigureLauncher: Bool {
        [gateID, launcherRequirement, launcherIconPath].allSatisfy {
            $0.map { !$0.isEmpty } ?? false
        }
    }

    public var commandForDisplay: String {
        displayCommand ?? "\(tool.isEmpty ? "tool" : tool) <arguments hidden>"
    }

    /// Presentation of recorded policy text only; never infer historical authority from current policy.
    public var accessLevelForDisplay: String? {
        guard decision == "Approved" || decision == "Always Allowed" else { return nil }
        let levels = [
            "Read Only", "Read & Update", "Local Write", "Write Access", "Full Access",
            "Direct Access", "Allow Signing", "Allow Authentication",
            "Secret Disclosure", "Elevated Secret Application",
        ]
        return levels.first { reason == $0 || reason.hasPrefix("\($0) from ") }
    }

    public var redactedForDisclosure: AccessRequestRecord {
        AccessRequestRecord(
            id: id,
            date: date,
            tool: tool,
            command: commandForDisplay,
            displayCommand: displayCommand,
            decision: decision,
            approvalSource: approvalSource,
            reason: reason,
            launcher: launcher,
            launcherIconPath: launcherIconPath,
            launcherRequirement: launcherRequirement,
            gateID: gateID,
            temporaryDenialScope: temporaryDenialScope,
            callerPath: callerPath,
            target: target,
            targetRuntimeProtection: targetRuntimeProtection,
            cwd: cwd,
            keys: keys,
            detail: detail,
            secretValueSources: secretValueSources
        )
    }

    public var approvalSourceLabel: String {
        if let approvalSource, !approvalSource.isEmpty {
            return switch approvalSource.lowercased() {
            case "auto", "automatic", "policy": "Policy"
            case "manual", "human": "Human"
            default: approvalSource
            }
        }
        if reason.localizedCaseInsensitiveContains("auto") || reason.localizedCaseInsensitiveContains("reused") {
            return "Policy"
        }
        if reason.localizedCaseInsensitiveContains("prompt") {
            return "Human"
        }
        return "Unknown"
    }
}

/// Recently approved apps are suggestions only; selection must reverify their identity.
public func recentApprovedLauncherApps(
    in records: [AccessRequestRecord],
    excluding requirements: Set<String>
) -> [AccessRequestRecord] {
    var seen = requirements
    return records.sorted { $0.date > $1.date }.filter { record in
        guard record.decision == "Approved",
              let requirement = record.launcherRequirement, !requirement.isEmpty,
              let path = record.launcherIconPath, path.hasPrefix("/"),
              URL(fileURLWithPath: path).pathExtension.lowercased() == "app"
        else { return false }
        return seen.insert(requirement).inserted
    }
}

public func escapedSecurityPath(_ path: String) -> String {
    var escaped = ""
    escaped.reserveCapacity(path.utf8.count)
    for scalar in path.unicodeScalars {
        switch scalar.value {
        case 0x5C: escaped += #"\\"#
        case 0x09: escaped += #"\t"#
        case 0x0A: escaped += #"\n"#
        case 0x0D: escaped += #"\r"#
        default:
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator:
                escaped += #"\u{"# + String(scalar.value, radix: 16, uppercase: true) + "}"
            default:
                escaped.unicodeScalars.append(scalar)
            }
        }
    }
    return escaped
}

struct ScanReport: Codable {
    let findings: [DetectorFinding]
}

struct DetectorReport: Codable {
    let detectors: [DetectorMetadata]
}

struct HardenerReport: Codable {
    let hardeners: [HardenerMetadata]
}

struct DashboardHardening: Sendable {
    var packages: [PackageStatus] = []
    let hardeners: [HardenerMetadata]
    let detectors: [DetectorMetadata]
    let secretGates: [SecretGateDescriptor]
    let doctorIssues: [DoctorIssue]
}

private struct DashboardHardeningReport: Codable {
    let packages: [PackageStatus]?
    let hardeners: [HardenerMetadata]
    let detectors: [DetectorMetadata]
    let secretGates: [SecretGateDescriptor]
    let results: [DoctorResult]

    private enum CodingKeys: String, CodingKey {
        case packages
        case hardeners
        case detectors
        case secretGates = "secret_gates"
        case results
    }
}

private struct SecretGateReport: Codable {
    let secretGates: [SecretGateDescriptor]

    enum CodingKeys: String, CodingKey {
        case secretGates = "secret_gates"
    }
}

private struct DoctorReport: Codable {
    let results: [DoctorResult]
}

private struct DoctorResult: Codable {
    let name: String
    let issues: [WireDoctorIssue]
}

private struct WireDoctorIssue: Codable {
    let kind: String
    let command: String?
    let message: String
    let remediation: String
    let stubPath: String?
    let targetPath: String?
    let resolvedPath: String?

    enum CodingKeys: String, CodingKey {
        case kind
        case command
        case message
        case remediation
        case stubPath = "stub_path"
        case targetPath = "target_path"
        case resolvedPath = "resolved_path"
    }
}

public func detectorFindings(from scanJSON: Data) throws -> [DetectorFinding] {
    try JSONDecoder().decode(ScanReport.self, from: scanJSON).findings
}

public func detectorMetadata(from detectorsJSON: Data) throws -> [DetectorMetadata] {
    try JSONDecoder().decode(DetectorReport.self, from: detectorsJSON).detectors
}

public func hardenerMetadata(from hardenersJSON: Data) throws -> [HardenerMetadata] {
    try JSONDecoder().decode(HardenerReport.self, from: hardenersJSON).hardeners
}

func dashboardHardening(
    from dashboardJSON: Data,
    loginShellPATHAvailable: Bool = true
) throws -> DashboardHardening {
    let report = try JSONDecoder().decode(DashboardHardeningReport.self, from: dashboardJSON)
    return DashboardHardening(
        packages: report.packages ?? [],
        hardeners: report.hardeners,
        detectors: report.detectors,
        secretGates: try validatedSecretGateDescriptors(report.secretGates),
        doctorIssues: doctorIssues(
            from: report.results,
            loginShellPATHAvailable: loginShellPATHAvailable
        )
    )
}

public func secretGateDescriptors(from secretGatesJSON: Data) throws -> [SecretGateDescriptor] {
    let gates = try JSONDecoder().decode(SecretGateReport.self, from: secretGatesJSON).secretGates
    return try validatedSecretGateDescriptors(gates)
}

private func validatedSecretGateDescriptors(
    _ gates: [SecretGateDescriptor]
) throws -> [SecretGateDescriptor] {
    guard !gates.isEmpty,
          Set(gates.map(\.id)).count == gates.count,
          gates.allSatisfy({ gate in
              !gate.id.isEmpty && !gate.routes.isEmpty && gate.routes.allSatisfy {
                  !$0.operation.isEmpty
                      && $0.targetPath.hasPrefix("/")
                      && !$0.callerIdentifiers.isEmpty
              }
          })
    else {
        throw DecodingError.dataCorrupted(.init(
            codingPath: [],
            debugDescription: "Secret Gate catalog is empty, duplicated, or invalid"
        ))
    }
    return gates
}

public func doctorIssues(from doctorJSON: Data, loginShellPATHAvailable: Bool = true) throws -> [DoctorIssue] {
    let results = try JSONDecoder().decode(DoctorReport.self, from: doctorJSON).results
    return doctorIssues(from: results, loginShellPATHAvailable: loginShellPATHAvailable)
}

private func doctorIssues(
    from results: [DoctorResult],
    loginShellPATHAvailable: Bool
) -> [DoctorIssue] {
    var issues = results.flatMap { result in
        result.issues.map {
            DoctorIssue(
                hardener: result.name,
                kind: $0.kind,
                command: $0.command,
                message: $0.message,
                remediation: $0.remediation,
                stubPath: $0.stubPath,
                targetPath: $0.targetPath,
                resolvedPath: $0.resolvedPath
            )
        }
    }
    guard !loginShellPATHAvailable else { return issues }
    issues.removeAll {
        $0.kind.hasSuffix("_command_shadowed") || [
            "agent_cli_signature_invalid",
            "agent_cli_unavailable",
            "gh_git_adapter_not_first_on_path",
            "isotope_not_first_on_path",
            "launcher_bundle_not_first_on_path",
            "npm_node_mismatch",
            "stub_not_first_on_path",
        ].contains($0.kind)
    }
    return issues
}

public func hardenerNameReferencedByDocumentation(_ documentation: String) -> String? {
    guard let range = documentation.range(
        of: #"av[ \t\r\n]+harden[ \t\r\n]+[A-Za-z0-9_-]+"#,
        options: .regularExpression
    ) else {
        return nil
    }
    return documentation[range].split(whereSeparator: \.isWhitespace).last.map(String.init)
}

public func loadHardenedTools(
    in directory: URL,
    ghCLIURL: URL? = URL(fileURLWithPath: "/opt/homebrew/opt/gh-cli/bin/gh"),
    metadata: [HardenerMetadata] = []
) -> [HardenedTool] {
    _ = directory
    _ = ghCLIURL
    return metadata.filter(\.hardened).map {
        HardenedTool(
            name: $0.name,
            stubPath: $0.stubPath,
            targetPath: $0.targetPath,
            documentation: $0.documentation
        )
    }
        .uniquedByName()
        .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
}

public func loadSecretGates(
    hardeners: [HardenerMetadata] = [],
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> [SecretGate] {
    loadSecretGates(
        descriptors: dashboardSecretGateDescriptors(hardeners: hardeners, catalog: []),
        service: service,
        account: account
    )
}

public func dashboardSecretGateDescriptors(
    hardeners: [HardenerMetadata],
    catalog: [SecretGateDescriptor],
    storedSecretNames: Set<String> = []
) -> [SecretGateDescriptor] {
    let hardenerGateIDs = Set(hardeners.compactMap { $0.secretGate?.id })
    let activeHardenerGates = hardeners.compactMap { hardener -> SecretGateDescriptor? in
        guard let descriptor = hardener.secretGate,
              hardener.hardened || descriptor.routes
                .compactMap(\.scriptPath)
                .contains(where: FileManager.default.fileExists(atPath:))
        else { return nil }
        return descriptor
    }
    return activeHardenerGates + sshAgentGateDescriptors(catalog, configuration: loadSSHAgentConfiguration()).filter {
        !hardenerGateIDs.contains($0.id)
            && (!isSSHAgentGateID($0.id) || $0.keyPatterns.allSatisfy { storedSecretNames.contains($0) })
            && ($0.id != "gpg-signing"
                || storedSecretNames.contains(gpgDefaultPrivateKeySecretName)
                || storedSecretNames.contains(gpgAlternatePrivateKeySecretName))
    }
}

public func loadSecretGates(
    descriptors: [SecretGateDescriptor],
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> [SecretGate] {
    let loadedRecords = loadSecretGatePolicyRecords(service: service, account: account)
    let names = Dictionary(uniqueKeysWithValues: loadSSHAgentConfiguration().credentials.map { ($0.gateID, $0.name) })
    return descriptors.map {
        loadedSecretGate(from: $0, policyRecords: loadedRecords, credentialName: names[$0.id])
    }
    .sorted { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
}

func loadedSecretGate(
    from descriptor: SecretGateDescriptor,
    policyRecords loadedRecords: SecretGatePolicyRecordsLoad,
    credentialName: String? = nil
) -> SecretGate {
    let records: [SecretGatePolicyRecord] = switch loadedRecords {
    case .success(let records): records
    case .failure: []
    }
    let policiesAreReadable = if case .success = loadedRecords { true } else { false }
    let gateRecords = records.filter { $0.gateID == descriptor.id }
    let prototype = SecretGate(
        id: descriptor.id,
        keyPatterns: descriptor.keyPatterns.uniqueSorted(),
        routes: descriptor.routes,
        defaultProtection: .noAccess,
        appPolicies: []
    )
    let defaultProtection = prototype.normalizedProtection(
        gateRecords.last(where: { $0.requirement == nil })?.protection
            ?? (policiesAreReadable ? prototype.initialProtection : .noAccess)
    )
    return SecretGate(
        id: prototype.id,
        keyPatterns: prototype.keyPatterns,
        routes: prototype.routes,
        defaultProtection: defaultProtection,
        defaultDenialThreshold: gateRecords.last(where: { $0.requirement == nil })?.denialThreshold,
        appPolicies: gateRecords.compactMap { record in
            record.requirement.map {
                SecretGatePolicy(
                    bundleIdentifier: appIdentifier(from: $0) ?? "unknown",
                    requirement: $0,
                    protection: record.usesGateDefault == true ? defaultProtection : prototype.normalizedProtection(record.protection),
                    runtimeRequirement: record.resolvedRuntimeRequirement,
                    denialThreshold: record.denialThreshold,
                    usesGateDefault: record.usesGateDefault == true,
                    overridesDescendantRules: record.overridesDescendantRules == true
                )
            }
        }.uniqueSorted(),
        credentialName: credentialName
    )
}

public func reloadSecretGatePolicy(
    for gate: SecretGate,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> SecretGate {
    let descriptor = SecretGateDescriptor(
        id: gate.id,
        keyPatterns: gate.keyPatterns,
        routes: gate.routes
    )
    return loadedSecretGate(
        from: descriptor,
        policyRecords: loadSecretGatePolicyRecords(service: service, account: account),
        credentialName: gate.credentialName
    )
}

public func reloadDashboardAuthorizationState(
    from snapshot: DashboardSnapshot,
    blessedScripts: [BlessedScript] = loadBlessedScripts(),
    secretNameAccessApps: [BlessedScriptLauncher] = loadSecretNameAccessApps(),
    authorizationHistoryAccessApps: [BlessedScriptLauncher] = loadAuthorizationHistoryAccessApps(),
    secrets: [StoredSecret]? = nil,
    reloadGatePolicy: (SecretGate) -> SecretGate = { reloadSecretGatePolicy(for: $0) }
) -> DashboardSnapshot {
    var refreshed = snapshot
    refreshed.blessedScripts = blessedScripts
    refreshed.secretNameAccessApps = secretNameAccessApps
    refreshed.authorizationHistoryAccessApps = authorizationHistoryAccessApps
    refreshed.secrets = secrets ?? loadStoredSecrets(directAccessRules: loadDirectAccessRules())
    refreshed.secretGates = snapshot.secretGates.map(reloadGatePolicy)
    return refreshed
}

public func normalizedExecutablePath(_ path: String) -> String {
    normalizedExecutablePath(path) {
        try? FileManager.default.destinationOfSymbolicLink(atPath: $0)
    }
}

func normalizedExecutablePath(_ path: String, symlinkDestination: (String) -> String?) -> String {
    let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
    if let path = normalizedHomebrewCellarExecutablePath(standardized) {
        return path
    }

    let url = URL(fileURLWithPath: standardized)
    guard url.deletingLastPathComponent().path == "/opt/homebrew/bin",
          let destination = symlinkDestination(standardized)
    else {
        return standardized
    }

    let resolved = destination.hasPrefix("/")
        ? URL(fileURLWithPath: destination).standardizedFileURL.path
        : url.deletingLastPathComponent().appendingPathComponent(destination).standardizedFileURL.path
    guard resolved != standardized else { return standardized }
    return normalizedExecutablePath(resolved, symlinkDestination: symlinkDestination)
}

private func normalizedHomebrewCellarExecutablePath(_ path: String) -> String? {
    let components = URL(fileURLWithPath: path).standardizedFileURL.pathComponents
    guard components.count == 8,
          components[0] == "/",
          components[1] == "opt",
          components[2] == "homebrew",
          components[3] == "Cellar",
          components[6] == "bin"
    else {
        return nil
    }
    return "/opt/homebrew/opt/\(components[4])/bin/\(components[7])"
}

public func setSecretGateDefaultProtection(
    _ protection: SecretGateProtection,
    for gate: SecretGate,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    let protection = gate.normalizedProtection(protection)
    return setSecretGatePolicyRecord(
        SecretGatePolicyRecord(gateID: gate.id, requirement: nil, protection: protection),
        gate: gate,
        service: service,
        account: account
    )
}

public func setSecretGateAppProtection(
    requirement: String,
    protection: SecretGateProtection,
    for gate: SecretGate,
    requiresHardenedRuntime: Bool = true,
    approvedDefaultDenialThreshold: SecretGateProtection? = nil,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    setSecretGateAppProtection(
        requirement: requirement,
        protection: protection,
        for: gate,
        runtimeRequirement: requiresHardenedRuntime ? .hardened : .legacyUnchecked,
        approvedDefaultDenialThreshold: approvedDefaultDenialThreshold,
        service: service,
        account: account
    )
}

public func setSecretGateAppProtection(
    requirement: String,
    protection: SecretGateProtection,
    for gate: SecretGate,
    runtimeRequirement: LauncherRuntimeRequirement,
    approvedDefaultDenialThreshold: SecretGateProtection? = nil,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    let protection = gate.normalizedProtection(protection)
    return setSecretGatePolicyRecord(
        SecretGatePolicyRecord(
            gateID: gate.id,
            requirement: requirement,
            protection: protection,
            runtimeRequirement: runtimeRequirement
        ),
        gate: gate,
        approvedDefaultDenialThreshold: approvedDefaultDenialThreshold,
        service: service,
        account: account
    )
}

/// Both directions require attended authority-change Approval. Do not overwrite a
/// rule that changed while Approval was pending or recreate a removed rule.
public func setSecretGateDescendantOverride(
    _ enabled: Bool, for approvedPolicy: SecretGatePolicy, in gate: SecretGate,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    var records: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let loaded): records = loaded
    case .failure(let status): return status
    }
    let status = updateSecretGateDescendantOverride(enabled, for: approvedPolicy, in: gate, records: &records)
    guard status == errSecSuccess else { return status }
    return saveSecretGatePolicyRecords(records, service: service, account: account)
}

func updateSecretGateDescendantOverride(
    _ enabled: Bool, for approvedPolicy: SecretGatePolicy, in gate: SecretGate,
    records: inout [SecretGatePolicyRecord]
) -> OSStatus {
    guard !approvedPolicy.usesGateDefault,
          let index = records.firstIndex(where: {
              $0.gateID == gate.id && $0.requirement == approvedPolicy.requirement
          }) else { return errSecAuthFailed }
    let current = records[index]
    guard current.usesGateDefault != true, current.matches(approvedPolicy, in: gate)
    else { return errSecAuthFailed }
    records[index].overridesDescendantRules = enabled
    return errSecSuccess
}

/// Only the attended UI may weaken this rule, after authority-change Approval.
/// The approved threshold must still match under the lock; a newer rule needs fresh Approval.
/// A signingAccess selection replaces both fields atomically; its allow expansion also requires Approval.
public func setSecretGateDenialThreshold(
    _ threshold: SecretGateProtection?,
    requirement: String?,
    in gate: SecretGate,
    runtimeRequirement: LauncherRuntimeRequirement,
    approvedDenialThreshold: SecretGateProtection? = nil,
    signingAccess: SigningGateAccess? = nil,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    var didChange = false
    defer {
        if didChange { NotificationCenter.default.post(name: launcherDenialDidChange, object: nil) }
    }
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    var records: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let loaded): records = loaded
    case .failure(let status): return status
    }
    let updateStatus = updateSecretGateDenialThreshold(threshold, requirement: requirement, in: gate,
        runtimeRequirement: runtimeRequirement, approvedDenialThreshold: approvedDenialThreshold, signingAccess: signingAccess, records: &records)
    guard updateStatus == errSecSuccess else { return updateStatus }
    let status = saveSecretGatePolicyRecords(records, service: service, account: account)
    didChange = status == errSecSuccess
    return status
}

func updateSecretGateDenialThreshold(
    _ threshold: SecretGateProtection?, requirement: String?, in gate: SecretGate,
    runtimeRequirement: LauncherRuntimeRequirement,
    approvedDenialThreshold: SecretGateProtection?, signingAccess: SigningGateAccess? = nil, records: inout [SecretGatePolicyRecord]
) -> OSStatus {
    guard requirement?.isEmpty != true,
          threshold.map({ gate.availableDenialThresholds.contains($0) }) ?? true
    else { return errSecParam }
    if let signingAccess {
        guard !gate.supportsUnknownDenial, threshold == signingAccess.denial else { return errSecParam }
    }
    let index = records.firstIndex { $0.gateID == gate.id && $0.requirement == requirement }
    let fallback = records.first { $0.gateID == gate.id && $0.requirement == nil }
    let oldThreshold: SecretGateProtection? = if let index { records[index].denialThreshold }
        else { requirement == nil ? nil : fallback?.denialThreshold }
    guard !gate.weakeningDenial(from: oldThreshold, to: threshold)
        || oldThreshold == approvedDenialThreshold else { return errSecAuthFailed }
    var record = index.map { records[$0] } ?? SecretGatePolicyRecord(
        gateID: gate.id, requirement: requirement,
        protection: requirement == nil ? gate.defaultProtection : .noAccess,
        runtimeRequirement: requirement == nil ? nil : runtimeRequirement
    )
    if index == nil && requirement != nil { record.usesGateDefault = true }
    if let signingAccess {
        // Commit both fields together: clearing denial must never revive a hidden allow rule.
        record.protection = signingAccess.protection(for: gate)
        record.usesGateDefault = nil
    }
    record.denialThreshold = threshold
    if threshold == nil, record.usesGateDefault == true {
        if let index { records.remove(at: index) }
    } else if let index { records[index] = record }
    else { records.append(record) }
    return errSecSuccess
}

/// A policy read failure cannot be interpreted as absence of a denial.
public func secretGateDenial(
    gate: SecretGate,
    classification: SecretGateRequestClassification,
    launcherRequirements: [String],
    defaultPolicyLauncherRequirements: [String]? = nil,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> (reason: String, launcherRequirement: String?)? {
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    let records: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let loaded): records = loaded
    case .failure: return ("Denied because Authorization Policy is unavailable", nil)
    }
    return secretGateDenial(gate: gate, classification: classification,
                           launcherRequirements: launcherRequirements,
                           defaultPolicyLauncherRequirements: defaultPolicyLauncherRequirements, records: records)
}

func secretGateDenial(
    gate: SecretGate, classification: SecretGateRequestClassification,
    launcherRequirements: [String], defaultPolicyLauncherRequirements: [String]? = nil,
    records: [SecretGatePolicyRecord]
) -> (reason: String, launcherRequirement: String?)? {
    let matching = records.filter {
        $0.gateID == gate.id && $0.requirement.map { launcherRequirements.contains($0) } == true
    }
    for record in matching {
        if let threshold = record.denialThreshold, gate.denies(classification, at: threshold) {
            return ("Denied by Launcher rule: \(gate.protectionTitle(threshold)) and above at \(gate.authorizationGateName)", record.requirement)
        }
    }
    // SSH keeps its original nearest-Launcher default-denial boundary even when
    // upper ancestors are collected for explicit overrides and denial vetoes.
    let defaultMatches = defaultPolicyLauncherRequirements.map { requirements in
        matching.filter { $0.requirement.map(requirements.contains) == true }
    } ?? matching
    if defaultMatches.isEmpty,
       let threshold = records.first(where: { $0.gateID == gate.id && $0.requirement == nil })?.denialThreshold,
       gate.denies(classification, at: threshold) {
        return ("Denied by default rule: \(gate.protectionTitle(threshold)) and above at \(gate.authorizationGateName)", launcherRequirements.first)
    }
    return nil
}

public func secretGateDenialReason(
    gate: SecretGate,
    classification: SecretGateRequestClassification,
    launcherRequirements: [String],
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> String? {
    secretGateDenial(gate: gate, classification: classification,
                     launcherRequirements: launcherRequirements, service: service, account: account)?.reason
}

public func removeSecretGateAppPolicy(
    _ policy: SecretGatePolicy,
    from gate: SecretGate,
    approvedDenialThreshold: SecretGateProtection? = nil,
    approvedOverridePolicy: SecretGatePolicy? = nil,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    var didChange = false
    defer {
        if didChange { NotificationCenter.default.post(name: launcherDenialDidChange, object: nil) }
    }
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    let loaded: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let records): loaded = records
    case .failure(let status): return status
    }
    var records = loaded
    let removal = removeSecretGateAppPolicyRecords(policy, from: gate,
        approvedDenialThreshold: approvedDenialThreshold, approvedOverridePolicy: approvedOverridePolicy, records: &records)
    guard removal == errSecSuccess else { return removal }
    let status = saveSecretGatePolicyRecords(records, service: service, account: account)
    didChange = status == errSecSuccess
    return status
}

func removeSecretGateAppPolicyRecords(
    _ policy: SecretGatePolicy, from gate: SecretGate,
    approvedDenialThreshold: SecretGateProtection?, approvedOverridePolicy: SecretGatePolicy?,
    records: inout [SecretGatePolicyRecord]
) -> OSStatus {
    let matching = records.filter { $0.gateID == gate.id && $0.requirement == policy.requirement }
    for record in matching {
        guard record.denialThreshold == nil || record.denialThreshold == approvedDenialThreshold else { return errSecAuthFailed }
        if record.overridesDescendantRules == true || approvedOverridePolicy != nil {
            guard let approved = approvedOverridePolicy, approved == policy,
                  record.matches(approved, in: gate) else { return errSecAuthFailed }
        }
    }
    records.removeAll { $0.gateID == gate.id && $0.requirement == policy.requirement }
    return errSecSuccess
}

@discardableResult
public func removeSecretGatePolicies(
    forLauncherRequirement requirement: String,
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    var didChange = false
    defer {
        if didChange { NotificationCenter.default.post(name: launcherDenialDidChange, object: nil) }
    }
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    var records: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let loaded): records = loaded
    case .failure(let status): return status
    }
    let removal = removeSecretGatePolicyRecords(forLauncherRequirement: requirement, records: &records)
    guard removal == errSecSuccess else { return removal }
    let status = saveSecretGatePolicyRecords(records, service: service, account: account)
    didChange = status == errSecSuccess
    return status
}

func removeSecretGatePolicyRecords(
    forLauncherRequirement requirement: String, records: inout [SecretGatePolicyRecord]
) -> OSStatus {
    // Unattended cleanup cannot remove an enabled restrictive override.
    guard !records.contains(where: {
        $0.requirement == requirement && $0.overridesDescendantRules == true
    }) else { return errSecAuthFailed }
    records = records.compactMap { record in
        guard record.requirement == requirement else { return record }
        guard let threshold = record.denialThreshold else { return nil }
        var denied = SecretGatePolicyRecord(gateID: record.gateID, requirement: requirement,
            protection: .noAccess, runtimeRequirement: record.resolvedRuntimeRequirement)
        // Preserve denial-only inheritance without broadening an explicit allow.
        denied.usesGateDefault = record.usesGateDefault
        denied.denialThreshold = threshold
        return denied
    }
    return errSecSuccess
}

public func secretGateProtection(
    for requirement: String?,
    in gate: SecretGate
) -> (protection: SecretGateProtection, source: String) {
    if let requirement, let policy = gate.appPolicies.first(where: { $0.requirement == requirement && !$0.usesGateDefault }) {
        return (policy.protection, policy.bundleIdentifier)
    }
    return (gate.defaultProtection, gate.defaultPolicyLabel)
}

struct SecretGatePolicyRecord: Codable, Equatable {
    let gateID: String
    let requirement: String?
    var protection: SecretGateProtection
    var usesGateDefault: Bool?
    var overridesDescendantRules: Bool?
    var denialThreshold: SecretGateProtection?
    let requiresHardenedRuntime: Bool?
    let runtimeRequirement: LauncherRuntimeRequirement?

    func matches(_ policy: SecretGatePolicy, in gate: SecretGate) -> Bool {
        gateID == gate.id && requirement == policy.requirement
            && gate.normalizedProtection(protection) == policy.protection
            && denialThreshold == policy.denialThreshold
            && resolvedRuntimeRequirement == policy.runtimeRequirement
            && (usesGateDefault == true) == policy.usesGateDefault
            && (overridesDescendantRules == true) == policy.overridesDescendantRules
    }

    var resolvedRuntimeRequirement: LauncherRuntimeRequirement {
        runtimeRequirement ?? (requiresHardenedRuntime == true ? .hardened : .legacyUnchecked)
    }

    init(
        gateID: String,
        requirement: String?,
        protection: SecretGateProtection,
        runtimeRequirement: LauncherRuntimeRequirement? = nil
    ) {
        self.gateID = gateID
        self.requirement = requirement
        self.protection = protection
        self.requiresHardenedRuntime = runtimeRequirement.map { $0 != .legacyUnchecked }
        self.runtimeRequirement = runtimeRequirement
    }
}

enum SecretGatePolicyRecordsLoad {
    case success([SecretGatePolicyRecord])
    case failure(OSStatus)
}

private func loadSecretGatePolicyRecords(
    service: String,
    account: String
) -> SecretGatePolicyRecordsLoad {
    let data: Data
    switch loadKeychainDataResult(service: service, account: account) {
    case .success(let loaded): data = loaded
    case .notFound: return .success([])
    case .failure(let status): return .failure(status)
    }
    do {
        return .success(try JSONDecoder().decode([SecretGatePolicyRecord].self, from: data))
    } catch {
        return .failure(errSecDecode)
    }
}

@discardableResult
public func initializeSecretGatePolicies(
    hardeners: [HardenerMetadata],
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    initializeSecretGatePolicies(
        descriptors: dashboardSecretGateDescriptors(hardeners: hardeners, catalog: []),
        service: service,
        account: account
    )
}

@discardableResult
public func initializeSecretGatePolicies(
    descriptors: [SecretGateDescriptor],
    service: String = secretGatePoliciesKeychainService,
    account: String = secretGatePoliciesKeychainAccount
) -> OSStatus {
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    var records: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let loaded): records = loaded
    case .failure(let status): return status
    }
    let gates = loadSecretGates(descriptors: descriptors, service: service, account: account)
    for gate in gates where !records.contains(where: { $0.gateID == gate.id && $0.requirement == nil }) {
        records.append(SecretGatePolicyRecord(
            gateID: gate.id,
            requirement: nil,
            protection: gate.initialProtection
        ))
    }
    return saveSecretGatePolicyRecords(records, service: service, account: account)
}

private func saveSecretGatePolicyRecords(
    _ records: [SecretGatePolicyRecord],
    service: String,
    account: String
) -> OSStatus {
    if records.isEmpty {
        let status = deleteKeychainData(service: service, account: account)
        return status == errSecItemNotFound ? errSecSuccess : status
    }
    do {
        let sorted = records.sorted {
            [$0.gateID, $0.requirement ?? ""].joined(separator: "\u{1f}")
                .localizedStandardCompare([$1.gateID, $1.requirement ?? ""].joined(separator: "\u{1f}")) == .orderedAscending
        }
        return saveKeychainData(
            try JSONEncoder().encode(sorted),
            service: service,
            account: account,
            accessibility: .afterFirstUnlock
        )
    } catch {
        return errSecParam
    }
}

private func setSecretGatePolicyRecord(
    _ record: SecretGatePolicyRecord,
    gate: SecretGate,
    approvedDefaultDenialThreshold: SecretGateProtection? = nil,
    service: String,
    account: String
) -> OSStatus {
    secretGatePolicyLock.lock()
    defer { secretGatePolicyLock.unlock() }
    var records: [SecretGatePolicyRecord]
    switch loadSecretGatePolicyRecords(service: service, account: account) {
    case .success(let loaded): records = loaded
    case .failure(let status): return status
    }
    let status = replaceSecretGatePolicyRecord(record, gate: gate,
        approvedDefaultDenialThreshold: approvedDefaultDenialThreshold, records: &records)
    guard status == errSecSuccess else { return status }
    return saveSecretGatePolicyRecords(records, service: service, account: account)
}

func replaceSecretGatePolicyRecord(
    _ record: SecretGatePolicyRecord, gate: SecretGate,
    approvedDefaultDenialThreshold: SecretGateProtection?, records: inout [SecretGatePolicyRecord]
) -> OSStatus {
    guard record.gateID == gate.id, record.requirement?.isEmpty != true,
          gate.availableProtections.contains(record.protection) else { return errSecParam }
    let existing = records.first { $0.gateID == record.gateID && $0.requirement == record.requirement }
    if record.requirement != nil, existing == nil,
       let fallback = records.first(where: { $0.gateID == record.gateID && $0.requirement == nil })?.denialThreshold,
       fallback != approvedDefaultDenialThreshold {
        return errSecAuthFailed
    }
    var record = record
    record.denialThreshold = existing?.denialThreshold
    record.overridesDescendantRules = existing?.overridesDescendantRules
    records.removeAll { $0.gateID == record.gateID && $0.requirement == record.requirement }
    records.append(record)
    return errSecSuccess
}

public func loadSecretNameAccessApps(
    service: String = secretNameAccessKeychainService,
    account: String = secretNameAccessKeychainAccount
) -> [BlessedScriptLauncher] {
    loadLauncherAccessApps(service: service, account: account)
}

public func allowSecretNameAccess(
    _ app: BlessedScriptLauncher,
    service: String = secretNameAccessKeychainService,
    account: String = secretNameAccessKeychainAccount
) -> OSStatus {
    allowLauncherAccess(app, service: service, account: account)
}

public func removeSecretNameAccess(
    _ app: BlessedScriptLauncher,
    service: String = secretNameAccessKeychainService,
    account: String = secretNameAccessKeychainAccount
) -> OSStatus {
    removeLauncherAccess(app, service: service, account: account)
}

public func loadAuthorizationHistoryAccessApps(
    service: String = authorizationHistoryAccessKeychainService,
    account: String = authorizationHistoryAccessKeychainAccount
) -> [BlessedScriptLauncher] {
    loadLauncherAccessApps(service: service, account: account)
}

public func allowAuthorizationHistoryAccess(
    _ app: BlessedScriptLauncher,
    service: String = authorizationHistoryAccessKeychainService,
    account: String = authorizationHistoryAccessKeychainAccount
) -> OSStatus {
    allowLauncherAccess(app, service: service, account: account)
}

public func removeAuthorizationHistoryAccess(
    _ app: BlessedScriptLauncher,
    service: String = authorizationHistoryAccessKeychainService,
    account: String = authorizationHistoryAccessKeychainAccount
) -> OSStatus {
    removeLauncherAccess(app, service: service, account: account)
}

@discardableResult
public func removeAuthorizationHistoryAccess(
    forLauncherRequirement requirement: String,
    service: String = authorizationHistoryAccessKeychainService,
    account: String = authorizationHistoryAccessKeychainAccount
) -> OSStatus {
    removeLauncherAccess(
        forRequirement: requirement,
        service: service,
        account: account
    )
}

@discardableResult
public func removeSecretNameAccess(
    forLauncherRequirement requirement: String,
    service: String = secretNameAccessKeychainService,
    account: String = secretNameAccessKeychainAccount
) -> OSStatus {
    removeLauncherAccess(
        forRequirement: requirement,
        service: service,
        account: account
    )
}

private enum LauncherAccessAppsLoad {
    case success([BlessedScriptLauncher])
    case failure(OSStatus)
}

private func loadLauncherAccessApps(service: String, account: String) -> [BlessedScriptLauncher] {
    guard case .success(let apps) = loadLauncherAccessAppsResult(service: service, account: account)
    else { return [] }
    return apps.sorted { $0.bundleIdentifier.localizedStandardCompare($1.bundleIdentifier) == .orderedAscending }
}

private func allowLauncherAccess(
    _ app: BlessedScriptLauncher,
    service: String,
    account: String
) -> OSStatus {
    var apps: [BlessedScriptLauncher]
    switch loadLauncherAccessAppsResult(service: service, account: account) {
    case .success(let loaded): apps = loaded
    case .failure(let status): return status
    }
    apps.removeAll { $0.requirement == app.requirement }
    apps.append(app)
    return saveLauncherAccessApps(apps, service: service, account: account)
}

private func removeLauncherAccess(
    _ app: BlessedScriptLauncher,
    service: String,
    account: String
) -> OSStatus {
    let apps: [BlessedScriptLauncher]
    switch loadLauncherAccessAppsResult(service: service, account: account) {
    case .success(let loaded): apps = loaded
    case .failure(let status): return status
    }
    return saveLauncherAccessApps(
        apps.filter { $0.requirement != app.requirement },
        service: service,
        account: account
    )
}

private func removeLauncherAccess(
    forRequirement requirement: String,
    service: String,
    account: String
) -> OSStatus {
    let apps: [BlessedScriptLauncher]
    switch loadLauncherAccessAppsResult(service: service, account: account) {
    case .success(let loaded): apps = loaded.filter { $0.requirement != requirement }
    case .failure(let status): return status
    }
    return saveLauncherAccessApps(apps, service: service, account: account)
}

private func loadLauncherAccessAppsResult(
    service: String,
    account: String
) -> LauncherAccessAppsLoad {
    switch loadKeychainDataResult(service: service, account: account) {
    case .notFound:
        return .success([])
    case .failure(let status):
        return .failure(status)
    case .success(let data):
        guard let apps = try? JSONDecoder().decode([BlessedScriptLauncher].self, from: data)
        else { return .failure(errSecDecode) }
        return .success(apps)
    }
}

private func saveLauncherAccessApps(
    _ apps: [BlessedScriptLauncher],
    service: String,
    account: String
) -> OSStatus {
    if apps.isEmpty {
        let status = deleteKeychainData(service: service, account: account)
        return status == errSecItemNotFound ? errSecSuccess : status
    }
    guard let data = try? JSONEncoder().encode(apps.sorted {
        $0.bundleIdentifier.localizedStandardCompare($1.bundleIdentifier) == .orderedAscending
    }) else { return errSecParam }
    return saveKeychainData(
        data,
        service: service,
        account: account,
        accessibility: .afterFirstUnlock
    )
}

private enum AccessRequestRecordsLoad {
    case success([AccessRequestRecord])
    case failure(OSStatus)
}

private func loadAccessRequestRecordsResult(
    defaults: UserDefaults? = nil,
    key: String = accessRequestLogDefaultsKey,
    service: String = accessRequestLogKeychainService
) -> AccessRequestRecordsLoad {
    if let defaults {
        return decodeAccessRequestRecords(defaults.data(forKey: key))
    }
    if key == accessRequestLogDefaultsKey, service == accessRequestLogKeychainService {
        guard let records = loadAccessRequestRecordsForDisclosure(limit: 50) else {
            return .failure(errSecDecode)
        }
        return .success(records)
    }
    switch loadKeychainDataResult(service: service, account: key) {
    case .success(let data):
        return decodeAccessRequestRecords(data)
    case .failure(let status):
        return .failure(status)
    case .notFound:
        guard case .success(let legacy) = decodeAccessRequestRecords(
            UserDefaults.standard.data(forKey: key)
        ) else { return .failure(errSecDecode) }
        guard !legacy.isEmpty,
              let data = try? JSONEncoder().encode(legacy),
              saveKeychainData(
                  data,
                  service: service,
                  account: key,
                  accessibility: .afterFirstUnlock
              ) == errSecSuccess
        else { return .success(legacy) }
        UserDefaults.standard.removeObject(forKey: key)
        _ = UserDefaults.standard.synchronize()
        return .success(legacy)
    }
}

public func loadAccessRequestRecords(
    defaults: UserDefaults? = nil,
    key: String = accessRequestLogDefaultsKey,
    service: String = accessRequestLogKeychainService
) -> [AccessRequestRecord] {
    loadAccessRequestRecordsIfAvailable(defaults: defaults, key: key, service: service) ?? []
}

public func loadAccessRequestRecordsIfAvailable(
    defaults: UserDefaults? = nil,
    key: String = accessRequestLogDefaultsKey,
    service: String = accessRequestLogKeychainService
) -> [AccessRequestRecord]? {
    guard case .success(let records) = loadAccessRequestRecordsResult(
        defaults: defaults,
        key: key,
        service: service
    ) else { return nil }
    return records
}

private func decodeAccessRequestRecords(_ data: Data?) -> AccessRequestRecordsLoad {
    guard let data else { return .success([]) }
    guard let records = try? JSONDecoder().decode([AccessRequestRecord].self, from: data)
    else { return .failure(errSecDecode) }
    return .success(Array(records.prefix(50)))
}

@discardableResult
public func appendAccessRequestRecord(
    _ record: AccessRequestRecord,
    defaults: UserDefaults? = nil,
    key: String = accessRequestLogDefaultsKey,
    service: String = accessRequestLogKeychainService
) -> Bool {
    accessRequestLogLock.lock()
    defer { accessRequestLogLock.unlock() }
    if defaults == nil, key == accessRequestLogDefaultsKey, service == accessRequestLogKeychainService {
        guard let store = productionAuthorizationHistoryStore.get() else { return false }
        let persisted = store.append(record)
        productionAuthorizationHistoryStore.scheduleMaintenanceIfDue(store)
        return persisted
    }
    guard case .success(let existing) = loadAccessRequestRecordsResult(
        defaults: defaults,
        key: key,
        service: service
    ) else { return false }
    let records = Array(([record] + existing).prefix(50))
    guard let data = try? JSONEncoder().encode(records) else { return false }
    if let defaults {
        defaults.set(data, forKey: key)
        guard defaults.synchronize() else { return false }
        return defaults.data(forKey: key) == data
    } else {
        guard saveKeychainData(
            data,
            service: service,
            account: key,
            accessibility: .afterFirstUnlock
        ) == errSecSuccess else {
            return false
        }
        // Verify the complete persisted bytes without decoding the history a second time.
        guard case .success(let persisted) = loadKeychainDataResult(service: service, account: key)
        else { return false }
        return persisted == data
    }
}

public func loadAccessRequestRecordsForDisclosure(
    since: Date? = nil,
    limit: Int? = nil,
    maximumDisclosureBytes: Int? = nil,
    isCanceled: () -> Bool = { false }
) -> [AccessRequestRecord]? {
    guard let store = productionAuthorizationHistoryStore.get() else { return nil }
    let records = try? store.records(
        since: since, limit: limit, maximumDisclosureBytes: maximumDisclosureBytes, isCanceled: isCanceled)
    productionAuthorizationHistoryStore.scheduleMaintenanceIfDue(store)
    return records
}

public func loadAuthorizationHistoryDashboard(
    previous: AuthorizationHistoryDashboard? = nil
) -> AuthorizationHistoryDashboard? {
    guard let store = productionAuthorizationHistoryStore.get() else { return nil }
    let snapshot = try? store.dashboard(previous: previous)
    productionAuthorizationHistoryStore.scheduleMaintenanceIfDue(store)
    return snapshot
}

public func loadAccessRequestRecordsPage(
    beforeSequence: Int64? = nil
) -> AuthorizationHistoryPage? {
    guard let store = productionAuthorizationHistoryStore.get() else { return nil }
    let page = try? store.page(beforeSequence: beforeSequence)
    productionAuthorizationHistoryStore.scheduleMaintenanceIfDue(store)
    return page
}

final class ProductionAuthorizationHistoryStore: @unchecked Sendable {
    private let lock = NSLock()
    private var cached: AuthorizationHistoryStore?
    private var lastMaintenance = Date.distantPast
    private var maintenanceRunning = false
    private var timer: DispatchSourceTimer?
    private let open: () -> AuthorizationHistoryStore?
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard, open: @escaping () -> AuthorizationHistoryStore?) {
        self.defaults = defaults
        self.open = open
    }

    func get() -> AuthorizationHistoryStore? {
        lock.withLock {
            guard let store = cached ?? open() else { return nil }
            cached = store
            do {
                try store.setMaximumEncryptedBytes(
                    Int64(AuthorizationHistoryRetention.configuredSizeMiB(defaults: defaults)) * 1024 * 1024)
                return store
            } catch {
                return nil
            }
        }
    }

    func scheduleMaintenanceIfDue(_ store: AuthorizationHistoryStore) {
        lock.withLock {
            if timer == nil {
                let source = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
                source.schedule(deadline: .now() + 60, repeating: 60, leeway: .seconds(10))
                source.setEventHandler { [weak self] in
                    guard let self, let store = self.get() else { return }
                    self.scheduleMaintenanceIfDue(store)
                }
                timer = source
                source.resume()
            }
            let currentDate = Date()
            let elapsed = currentDate.timeIntervalSince(lastMaintenance)
            guard !maintenanceRunning,
                  elapsed >= 3_600 || (elapsed >= 60 && store.needsMaintenance) else { return }
            maintenanceRunning = true
            lastMaintenance = currentDate
            DispatchQueue.global(qos: .utility).async { [weak self] in
                do { try store.maintain() }
                catch { NSLog("Authorization History maintenance failed; retained history requires attention: %@", String(describing: error)) }
                self?.lock.withLock { self?.maintenanceRunning = false }
            }
        }
    }

    deinit { timer?.cancel() }

    fileprivate static func openProduction() -> AuthorizationHistoryStore? {
        guard let applicationSupport = FileManager.default.urls(
                  for: .applicationSupportDirectory,
                  in: .userDomainMask
              ).first
        else { return nil }
        let url = applicationSupport
            .appendingPathComponent("com.automicvault", isDirectory: true)
            .appendingPathComponent("AuthorizationHistory", isDirectory: true)
            .appendingPathComponent("History-v1.sqlite3")
        guard let key = loadOrCreateAuthorizationHistoryEncryptionKey(
            allowCreation: !FileManager.default.fileExists(atPath: url.path)
        ) else { return nil }
        guard let store = try? AuthorizationHistoryStore(
            url: url, keyData: key,
            retention: AuthorizationHistoryRetention(
                maximumAge: AuthorizationHistoryRetention.standard.maximumAge,
                maximumEncryptedBytes: Int64(AuthorizationHistoryRetention.configuredSizeMiB()) * 1024 * 1024)
        ) else { return nil }
        let legacyKeychainData: Data?
        switch loadKeychainDataResult(
            service: accessRequestLogKeychainService,
            account: accessRequestLogDefaultsKey
        ) {
        case .notFound:
            legacyKeychainData = nil
        case .failure:
            return nil
        case .success(let data):
            legacyKeychainData = data
        }
        let legacyDefaultsData = UserDefaults.standard.data(forKey: accessRequestLogDefaultsKey)
        guard (try? importLegacyAccessRequestRecords(
            keychainData: legacyKeychainData,
            defaultsData: legacyDefaultsData,
            into: store,
            readKeychain: {
                loadKeychainDataResult(
                    service: accessRequestLogKeychainService,
                    account: accessRequestLogDefaultsKey
                )
            },
            readDefaults: { UserDefaults.standard.data(forKey: accessRequestLogDefaultsKey) }
        )) != nil else { return nil }
        return store
    }
}

public func maintainAuthorizationHistoryIfDue() {
    DispatchQueue.global(qos: .utility).async {
        guard let store = productionAuthorizationHistoryStore.get() else { return }
        productionAuthorizationHistoryStore.scheduleMaintenanceIfDue(store)
    }
}

private let productionAuthorizationHistoryStore = ProductionAuthorizationHistoryStore(
    open: ProductionAuthorizationHistoryStore.openProduction)

func importLegacyAccessRequestRecords(
    keychainData: Data?,
    defaultsData: Data?,
    into store: AuthorizationHistoryStore,
    readKeychain: () -> KeychainDataLoad,
    readDefaults: () -> Data?
) throws {
    let decoder = JSONDecoder()
    let keychainRecords = try keychainData.map {
        try decoder.decode([AccessRequestRecord].self, from: $0)
    } ?? []
    let defaultsRecords = try defaultsData.map {
        try decoder.decode([AccessRequestRecord].self, from: $0)
    } ?? []
    let expectedKeychain: KeychainDataLoad = keychainData.map { .success($0) } ?? .notFound
    try store.importRecords(keychainRecords + defaultsRecords) {
        guard readKeychain() == expectedKeychain,
              readDefaults() == defaultsData else {
            throw AuthorizationHistoryStoreError.verificationFailed
        }
    }
}

private func loadOrCreateAuthorizationHistoryEncryptionKey(allowCreation: Bool) -> Data? {
    switch loadKeychainDataResult(
        service: authorizationHistoryEncryptionKeychainService,
        account: authorizationHistoryEncryptionKeychainAccount
    ) {
    case .success(let key):
        return key.count == 32 ? key : nil
    case .failure:
        return nil
    case .notFound:
        guard allowCreation else { return nil }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            return nil
        }
        let generated = Data(bytes)
        let status = saveKeychainDataIfAbsentOrEqual(
            generated,
            service: authorizationHistoryEncryptionKeychainService,
            account: authorizationHistoryEncryptionKeychainAccount,
            accessibility: .afterFirstUnlock
        )
        if status == errSecSuccess { return generated }
        guard status == errSecDuplicateItem,
              case .success(let existing) = loadKeychainDataResult(
                  service: authorizationHistoryEncryptionKeychainService,
                  account: authorizationHistoryEncryptionKeychainAccount
              ),
              existing.count == 32
        else { return nil }
        return existing
    }
}

// Policy and enrollment records are individual local items. Revoking the
// last entry must never depend on Secret inventory or its protection class.
func deleteKeychainData(service: String, account: String) -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: false,
    ]
    addCanonicalAccessGroup(to: &query)
    return SecItemDelete(query as CFDictionary)
}

private let projectValueAccountPrefix = "AVProjectValueV1:"

private struct StoredSecretAccount {
    let secretName: String
    let source: StoredSecretValueSource
}

public func storedSecretKeychainAccount(
    secretName: String,
    source: StoredSecretValueSource
) -> String {
    guard case .projectDirectory(let path) = source else { return secretName }
    return projectValueAccountPrefix
        + Data(secretName.utf8).base64EncodedString()
        + ":"
        + Data(path.utf8).base64EncodedString()
}

private func parseStoredSecretAccount(_ account: String) -> StoredSecretAccount? {
    guard account.hasPrefix(projectValueAccountPrefix) else {
        return StoredSecretAccount(secretName: account, source: .global)
    }
    let encoded = account.dropFirst(projectValueAccountPrefix.count)
    let parts = encoded.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
    guard parts.count == 2,
          let nameData = Data(base64Encoded: String(parts[0])),
          let pathData = Data(base64Encoded: String(parts[1])),
          let name = String(data: nameData, encoding: .utf8),
          let path = String(data: pathData, encoding: .utf8),
          !name.isEmpty,
          path.hasPrefix("/")
    else { return nil }
    return StoredSecretAccount(secretName: name, source: .projectDirectory(path))
}

public func loadStoredSecrets(
    service: String = automicVaultKeychainService,
    directAccessRules: [DirectAccessRule] = []
) -> [StoredSecret] {
    guard case .success(let secrets) = loadStoredSecretsResult(
        service: service,
        directAccessRules: directAccessRules
    ) else { return [] }
    return secrets
}

public enum StoredSecretsLoad: Sendable {
    case success([StoredSecret])
    case failure(OSStatus)
}

// Require the When Unlocked protection class even for an empty inventory or one
// containing only Available While Locked Values. Read data, not just attributes.
// The marker is local, contains no credential, and is outside the Secret service.
private func secretManagementAvailability() -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.automicvault.secret-management",
        kSecAttrAccount as String: "WhenUnlockedV1",
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecAttrSynchronizable as String: false,
    ]
    addCanonicalAccessGroup(to: &query)
    return checkManagementMarker(read: {
        var read = query
        read[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &result)
        guard status == errSecSuccess else { return status }
        return (result as? Data) == Data([1]) ? errSecSuccess : errSecDecode
    }, create: {
        var add = query
        add[kSecValueData as String] = Data([1])
        return SecItemAdd(add as CFDictionary, nil)
    })
}

func checkManagementMarker(read: () -> OSStatus, create: () -> OSStatus) -> OSStatus {
    let status = read()
    guard status == errSecItemNotFound else { return status }
    let added = create()
    guard added == errSecSuccess || added == errSecDuplicateItem else { return added }
    // Also verify a racing creator's item. A missing marker must never mean
    // that a requested Secret is absent.
    let verified = read()
    return verified == errSecItemNotFound ? errSecDecode : verified
}

public func loadStoredSecretsResult(
    service: String = automicVaultKeychainService,
    directAccessRules: [DirectAccessRule] = []
) -> StoredSecretsLoad {
    managementInventory(availability: secretManagementAvailability()) {
        loadStoredSecretsResult(service: service, directAccessRules: directAccessRules, accessibility: nil)
    }
}

func managementInventory(availability: OSStatus, load: () -> StoredSecretsLoad) -> StoredSecretsLoad {
    guard availability == errSecSuccess else { return .failure(availability) }
    return load()
}

public func loadStoredSecretsForUseResult(
    service: String = automicVaultKeychainService,
    directAccessRules: [DirectAccessRule] = [],
    requiredNames: [String] = []
) -> StoredSecretsLoad {
    retryLockedSecretInventory(requiredNames: requiredNames, synchronizedInventory: {
        loadStoredSecretsResult(service: service, directAccessRules: [], accessibility: nil,
            synchronizable: true)
    }) { accessibility in
        loadStoredSecretsResult(
            service: service,
            directAccessRules: directAccessRules,
            accessibility: accessibility
        )
    }
}

func retryLockedSecretInventory(
    requiredNames: [String] = [],
    synchronizedInventory: () -> StoredSecretsLoad,
    diagnostic: (String) -> Void = {
        Logger(subsystem: "com.automicvault", category: "SecretInventory").notice("\($0, privacy: .public)")
    },
    _ load: (StoredSecretAccessibility?) -> StoredSecretsLoad
) -> StoredSecretsLoad {
    let result = load(nil)
    if case .failure(errSecInteractionNotAllowed) = result {
        // Log only fixed labels, status codes, and booleans; never inventory contents.
        var trace = ["AVLockedSecretInventory", "full_status=\(errSecInteractionNotAllowed)"]
        defer { diagnostic(trace.joined(separator: " ")) }
        func status(_ result: StoredSecretsLoad) -> OSStatus {
            if case .failure(let status) = result { return status }
            return errSecSuccess
        }
        let synchronizedResult = synchronizedInventory()
        trace.append("sync_result_status=\(status(synchronizedResult))")
        // Filtering by availability can hide a conflicting synchronized Value.
        guard case .success(let synchronized) = synchronizedResult else {
            trace.append("outcome=sync_query_failed")
            return result
        }
        trace.append("sync_empty=\(synchronized.isEmpty)")
        guard synchronized.isEmpty else {
            trace.append("outcome=sync_present")
            return result
        }
        let available = load(.afterFirstUnlock)
        trace.append("filtered_result_status=\(status(available))")
        if case .success(let secrets) = available,
           secrets.contains(where: { $0.values.contains(where: \.synchronizable) }) {
            trace.append("outcome=sync_arrived")
            return result
        }
        if case .success(let secrets) = available,
           !Set(requiredNames).isSubset(of: Set(secrets.map(\.account))) {
            // A filtered inventory cannot establish that an omitted Secret is absent.
            trace.append("outcome=required_names_missing")
            return result
        }
        trace.append(status(available) == errSecSuccess ? "outcome=fallback_returned" : "outcome=filtered_query_failed")
        return available
    }
    return result
}

private func loadStoredSecretsResult(
    service: String,
    directAccessRules: [DirectAccessRule],
    accessibility: StoredSecretAccessibility?,
    synchronizable: Bool? = nil
) -> StoredSecretsLoad {
    let directAccess = Dictionary(grouping: directAccessRules, by: \.secretName)
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        kSecReturnAttributes as String: true,
        kSecMatchLimit as String: kSecMatchLimitAll,
    ]
    if let synchronizable {
        query[kSecAttrSynchronizable as String] = synchronizable
    }
    if let accessibility {
        query[kSecAttrAccessible as String] = accessibility.keychainValue
    }
    addCanonicalAccessGroup(to: &query)
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return .success([]) }
    guard status == errSecSuccess,
          let items = result as? [[String: Any]]
    else { return .failure(status == errSecSuccess ? errSecDecode : status) }
    var values: [(String, StoredSecretValue)] = []
    for item in items {
        guard let account = item[kSecAttrAccount as String] as? String,
              let parsed = parseStoredSecretAccount(account)
        else { return .failure(errSecDecode) }
        values.append((parsed.secretName, StoredSecretValue(
            source: parsed.source,
            keychainAccount: account,
            accessibility: StoredSecretAccessibility(
                keychainValue: item[kSecAttrAccessible as String]
            ),
            keychainProperties: keychainProperties(for: item, dataProtection: true),
            synchronizable: isSynchronizable(item[kSecAttrSynchronizable as String])
        )))
    }
    let grouped = Dictionary(grouping: values, by: \.0)
    let secrets = grouped.compactMap { account, entries -> StoredSecret? in
        let values = entries.map(\.1).sorted { lhs, rhs in
            switch (lhs.source, rhs.source) {
            case (.global, .projectDirectory): true
            case (.projectDirectory, .global): false
            default: lhs.source.displayName.localizedStandardCompare(rhs.source.displayName) == .orderedAscending
                }
        }
        guard Set(values.map(\.source)).count == values.count else { return nil }
        let first = values[0]
        return StoredSecret(
            account: account,
            accessibility: first.accessibility,
            keychainProperties: first.keychainProperties,
            directAccessLaunchers: (directAccess[account] ?? [])
                .map(\.launcher)
                .sorted {
                    $0.bundleIdentifier.localizedStandardCompare($1.bundleIdentifier) == .orderedAscending
                },
            values: values
        )
    }
    .sorted { $0.account.localizedStandardCompare($1.account) == .orderedAscending }
    guard secrets.count == grouped.count else {
        return .failure(errSecDecode)
    }
    return .success(secrets)
}

public func storedSecretExists(account: String, service: String = automicVaultKeychainService) -> Bool {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    addCanonicalAccessGroup(to: &query)
    return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
}

public enum ProjectDirectoryValidationError: Error, LocalizedError, Equatable {
    case notAbsolute
    case unavailable
    case notDirectory
    case notCanonical(String)
    case filesystemIdentityUnavailable
    case filesystemRoot
    case filesystemCycle

    public var errorDescription: String? {
        switch self {
        case .notAbsolute: "project directory must be absolute"
        case .unavailable: "project directory does not exist"
        case .notDirectory: "project directory must be a directory"
        case .notCanonical(let path): "project directory must be canonical: \(path)"
        case .filesystemIdentityUnavailable: "project directory filesystem is unavailable"
        case .filesystemRoot: "project directory cannot be a filesystem root"
        case .filesystemCycle: "project directory ancestry contains a filesystem cycle"
        }
    }
}

private func canonicalDirectory(_ path: String) throws -> (path: String, device: UInt64) {
    guard path.hasPrefix("/") else { throw ProjectDirectoryValidationError.notAbsolute }
    var resolved = [CChar](repeating: 0, count: Int(PATH_MAX))
    guard realpath(path, &resolved) != nil else { throw ProjectDirectoryValidationError.unavailable }
    let end = resolved.firstIndex(of: 0) ?? resolved.endIndex
    guard let canonical = String(
        data: Data(resolved[..<end].map { UInt8(bitPattern: $0) }),
        encoding: .utf8
    ) else { throw ProjectDirectoryValidationError.unavailable }
    let attributes: [FileAttributeKey: Any]
    do {
        attributes = try FileManager.default.attributesOfItem(atPath: canonical)
    } catch {
        throw ProjectDirectoryValidationError.unavailable
    }
    guard attributes[.type] as? FileAttributeType == .typeDirectory else {
        throw ProjectDirectoryValidationError.notDirectory
    }
    guard let device = attributes[.systemNumber] as? NSNumber else {
        throw ProjectDirectoryValidationError.filesystemIdentityUnavailable
    }
    return (canonical, device.uint64Value)
}

public func validateCanonicalProjectDirectory(_ path: String) throws -> String {
    let directory = try canonicalDirectory(path)
    guard directory.path == path else {
        throw ProjectDirectoryValidationError.notCanonical(directory.path)
    }
    guard path != "/" else { throw ProjectDirectoryValidationError.filesystemRoot }
    let parent = URL(fileURLWithPath: path, isDirectory: true)
        .deletingLastPathComponent().path
    guard parent != path else { throw ProjectDirectoryValidationError.filesystemRoot }
    let parentDirectory = try canonicalDirectory(parent)
    guard parentDirectory.device == directory.device else {
        throw ProjectDirectoryValidationError.filesystemRoot
    }
    return path
}

public func canonicalProjectDirectory(_ path: String) throws -> String {
    let directory = try canonicalDirectory(path)
    _ = try validateCanonicalProjectDirectory(directory.path)
    return directory.path
}

func physicalDirectoryAncestors(
    _ path: String,
    parentPath: (String) -> String = {
        URL(fileURLWithPath: $0, isDirectory: true).deletingLastPathComponent().path
    },
    canonicalize: (String) throws -> (path: String, device: UInt64)
) throws -> [String] {
    let start = try canonicalize(path)
    guard start.path == path else {
        throw ProjectDirectoryValidationError.notCanonical(start.path)
    }
    var result = [start.path]
    var seen = Set(result)
    var current = start.path
    while true {
        guard current != "/" else { break }
        let parent = parentPath(current)
        guard parent != current else { break }
        let parentDirectory = try canonicalize(parent)
        guard parentDirectory.device == start.device else { break }
        guard seen.insert(parentDirectory.path).inserted else {
            throw ProjectDirectoryValidationError.filesystemCycle
        }
        result.append(parentDirectory.path)
        current = parentDirectory.path
    }
    return result
}

public func physicalDirectoryAncestors(_ path: String) throws -> [String] {
    try physicalDirectoryAncestors(path, canonicalize: canonicalDirectory)
}

public enum StoredSecretSelectionError: Error, LocalizedError, Equatable {
    case inconsistentAvailability(String)
    case inconsistentSynchronization(String)

    public var errorDescription: String? {
        switch self {
        case .inconsistentSynchronization(let name):
            "secret \(name) has conflicting iCloud Keychain settings; retry after synchronization completes"
        case .inconsistentAvailability(let name):
            "secret \(name) has inconsistent availability and must be repaired"
        }
    }
}

public func resolveStoredSecretValues(
    names: [String],
    cwd: String,
    secrets: [StoredSecret],
    globalOnly: Bool = false
) throws -> [String: StoredSecretValue] {
    guard !names.isEmpty else { return [:] }
    let rank = globalOnly ? [:] : Dictionary(
        uniqueKeysWithValues: try physicalDirectoryAncestors(cwd).enumerated().map { ($1, $0) }
    )
    let byName = Dictionary(uniqueKeysWithValues: secrets.map { ($0.account, $0) })
    var selected: [String: StoredSecretValue] = [:]
    for name in names {
        guard let secret = byName[name] else { continue }
        guard secret.hasConsistentSynchronization else {
            throw StoredSecretSelectionError.inconsistentSynchronization(name)
        }
        guard secret.hasConsistentAccessibility else {
            throw StoredSecretSelectionError.inconsistentAvailability(name)
        }
        let project = secret.values.compactMap { value -> (Int, StoredSecretValue)? in
            guard case .projectDirectory(let path) = value.source,
                  let rank = rank[path]
            else { return nil }
            return (rank, value)
        }.min { $0.0 < $1.0 }?.1
        selected[name] = project ?? secret.values.first { $0.source == .global }
    }
    return selected
}

private func keychainProperties(for item: [String: Any], dataProtection: Bool) -> [String] {
    [
        dataProtection ? "Data Protection Enabled" : nil,
        isSynchronizable(item[kSecAttrSynchronizable as String]) ? "iCloud On" : "iCloud Off",
        accessibleLabel(item[kSecAttrAccessible as String]),
    ].compactMap(\.self)
}

private func isSynchronizable(_ value: Any?) -> Bool {
    if let value = value as? Bool {
        return value
    }
    if let value = value as? NSNumber {
        return value.boolValue
    }
    return false
}

private func accessibleLabel(_ value: Any?) -> String? {
    guard let value = value as? String else { return nil }
    let whenUnlocked = kSecAttrAccessibleWhenUnlocked as String
    let afterFirstUnlock = kSecAttrAccessibleAfterFirstUnlock as String
    let passcodeSetThisDeviceOnly = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
    let whenUnlockedThisDeviceOnly = kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
    let afterFirstUnlockThisDeviceOnly = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
    return switch value {
    case whenUnlocked:
        "When Unlocked"
    case afterFirstUnlock:
        "After First Unlock"
    case passcodeSetThisDeviceOnly:
        "Passcode Set, This Device Only"
    case whenUnlockedThisDeviceOnly:
        "When Unlocked, This Device Only"
    case afterFirstUnlockThisDeviceOnly:
        "After First Unlock, This Device Only"
    default:
        nil
    }
}

public func saveStoredSecret(
    account: String,
    value: String,
    accessibility: StoredSecretAccessibility? = nil,
    availableWhileLocked: Bool = false,
    source: StoredSecretValueSource = .global,
    service: String = automicVaultKeychainService
) -> OSStatus {
    let secrets: [StoredSecret]
    switch loadStoredSecretsResult(service: service) {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    let existing = secrets.first { $0.account == account }
    guard existing?.hasConsistentSynchronization != false,
          existing?.hasConsistentAccessibility != false else { return errSecDecode }
    let selected: StoredSecretAccessibility
    do {
        selected = availableWhileLocked ? .afterFirstUnlock : try secretSaveAccessibility(
            existing: existing?.accessibility, requested: accessibility
        )
    } catch { return errSecDecode }
    if availableWhileLocked, let existing, existing.accessibility != selected {
        let status = setStoredSecretAccessibility(account: account, accessibility: selected, service: service)
        guard status == errSecSuccess else { return status }
    }
    return saveKeychainData(
        Data(value.utf8),
        service: service,
        account: storedSecretKeychainAccount(secretName: account, source: source),
        accessibility: selected,
        synchronizable: existing?.synchronizable ?? false
    )
}

public func saveStoredSecretIfAbsentOrEqual(
    account: String,
    value: String,
    service: String = automicVaultKeychainService
) -> OSStatus {
    let secrets: [StoredSecret]
    switch loadStoredSecretsResult(service: service) {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    let existing = secrets.first { $0.account == account }
    guard existing?.hasConsistentAccessibility != false,
          existing?.hasConsistentSynchronization != false else { return errSecDecode }
    let accessibility: StoredSecretAccessibility
    do { accessibility = try secretSaveAccessibility(existing: existing?.accessibility) }
    catch { return errSecDecode }
    return saveKeychainDataIfAbsentOrEqual(
        Data(value.utf8),
        service: service,
        account: account,
        accessibility: accessibility,
        synchronizable: existing?.synchronizable ?? false
    )
}

public func secretSynchronizationWarning(_ enabled: Bool) -> String {
    enabled
        ? "All Values of this Secret will enter your iCloud Keychain and may reach your other trusted devices. Updates, availability changes, renames, and deletions can propagate. Concurrent edits are resolved by iCloud; synchronization is eventual. Authorization Policy, Launcher enrollment, Approval, and Authorization History remain local. Existing policy on another Mac may authorize this Secret Name. \n\nProject Values require the same absolute Project Directory path on each Mac, including the username (for example, /Users/alex/src/myproject). Paths are not remapped. If the path differs, that Project Value will not match; another matching Project Value or the Global Value may be used instead."
        : "All Values will become local-only on this Mac. iCloud may propagate removal of the synchronized copies. This cannot revoke Values already received or used on another device."
}

public func setStoredSecretSynchronization(
    _ enabled: Bool,
    expected: StoredSecret,
    service: String = automicVaultKeychainService,
    record: () -> Bool
) -> OSStatus {
    commitSecretSynchronization(enabled, expected: expected,
        load: { loadStoredSecretsResult(service: service) }, record: record,
        write: { accounts in
            beginPendingSecretMutation(.setSynchronization(
                account: expected.account, accounts: accounts, enabled: enabled
            ), service: service)
        })
}

func commitSecretSynchronization(
    _ enabled: Bool,
    expected: StoredSecret,
    load: () -> StoredSecretsLoad,
    record: () -> Bool,
    write: ([String]) -> OSStatus
) -> OSStatus {
    let secrets: [StoredSecret]
    switch load() {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    guard let current = secrets.first(where: { $0.account == expected.account }),
          !current.values.isEmpty, current.values == expected.values,
          current.hasConsistentAccessibility else { return errSecNotAvailable }
    guard !current.values.allSatisfy({ $0.synchronizable == enabled }) else { return errSecSuccess }
    guard record() else { return errSecIO }
    return write(current.values.map(\.keychainAccount))
}

public func setStoredSecretAccessibility(
    account: String,
    accessibility: StoredSecretAccessibility,
    service: String = automicVaultKeychainService
) -> OSStatus {
    let secrets: [StoredSecret]
    switch loadStoredSecretsResult(service: service) {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    guard let secret = secrets.first(where: { $0.account == account }) else { return errSecItemNotFound }
    guard secret.values.count > 1 else {
        return setKeychainAccessibility(
            accessibility,
            service: service,
            account: secret.values[0].keychainAccount,
            synchronizable: secret.values[0].synchronizable
        )
    }
    return beginPendingSecretMutation(
        .setAccessibility(account: account, accessibility: accessibility),
        service: service
    )
}

public func renameStoredSecret(account: String, to newAccount: String, service: String = automicVaultKeychainService) -> OSStatus {
    let secrets: [StoredSecret]
    switch loadStoredSecretsResult(service: service) {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    guard !secrets.contains(where: { $0.account == newAccount }),
          let secret = secrets.first(where: { $0.account == account })
    else { return secrets.contains(where: { $0.account == newAccount }) ? errSecDuplicateItem : errSecItemNotFound }
    guard secret.hasConsistentAccessibility else { return errSecDecode }
    guard secret.values.count > 1 else {
        return renameStoredSecretValue(
            secret.values[0],
            to: newAccount,
            service: service
        )
    }
    return beginPendingSecretMutation(
        .rename(account: account, newAccount: newAccount),
        service: service
    )
}

private enum PendingSecretMutation: Codable, Equatable {
    case rename(account: String, newAccount: String)
    case setAccessibility(account: String, accessibility: StoredSecretAccessibility)
    case setSynchronization(account: String, accounts: [String], enabled: Bool)
    case delete(account: String)

    var affectedNames: Set<String> {
        switch self {
        case .rename(let account, let newAccount): [account, newAccount]
        case .setAccessibility(let account, _): [account]
        case .setSynchronization(let account, _, _): [account]
        case .delete(let account): [account]
        }
    }
}

private enum PendingSecretMutationLoad {
    case none
    case success(PendingSecretMutation)
    case failure(OSStatus)
}

extension StoredSecretAccessibility: Codable {}

// ponytail: one journal serializes rare multi-value mutations; add per-Secret journals only if contention appears.
private func beginPendingSecretMutation(
    _ mutation: PendingSecretMutation,
    service: String
) -> OSStatus {
    secretMutationLock.lock()
    defer { secretMutationLock.unlock() }
    let journalAccount = secretMutationJournalAccount(for: service)
    switch loadPendingSecretMutation(service: service) {
    case .none: break
    case .success: return errSecInteractionNotAllowed
    case .failure(let status): return status
    }
    guard let data = try? JSONEncoder().encode(mutation) else { return errSecParam }
    let status = saveKeychainData(
        data,
        service: secretMutationKeychainService,
        account: journalAccount,
        accessibility: .afterFirstUnlock
    )
    guard status == errSecSuccess else { return status }
    guard case .success(let persisted) = loadPendingSecretMutation(service: service),
          persisted == mutation
    else { return errSecDecode }
    return resumePendingSecretMutationUnlocked(service: service)
}

private func secretMutationJournalAccount(for service: String) -> String {
    guard service != automicVaultKeychainService else { return secretMutationKeychainAccount }
    return secretMutationKeychainAccount + ":" + Data(service.utf8).base64EncodedString()
}

private func loadPendingSecretMutation(service: String) -> PendingSecretMutationLoad {
    switch loadKeychainDataResult(
        service: secretMutationKeychainService,
        account: secretMutationJournalAccount(for: service)
    ) {
    case .notFound:
        return .none
    case .failure(let status):
        return .failure(status)
    case .success(let data):
        guard let mutation = try? JSONDecoder().decode(PendingSecretMutation.self, from: data)
        else { return .failure(errSecDecode) }
        return .success(mutation)
    }
}

public func pendingSecretMutationNames() -> Set<String>? {
    secretMutationLock.lock()
    defer { secretMutationLock.unlock() }
    return switch loadPendingSecretMutation(service: automicVaultKeychainService) {
    case .none: []
    case .success(let mutation): mutation.affectedNames
    case .failure: nil
    }
}

@discardableResult
public func resumePendingSecretMutation(
    service: String = automicVaultKeychainService
) -> OSStatus {
    secretMutationLock.lock()
    defer { secretMutationLock.unlock() }
    return resumePendingSecretMutationUnlocked(service: service)
}

private func resumePendingSecretMutationUnlocked(service: String) -> OSStatus {
    let journalAccount = secretMutationJournalAccount(for: service)
    let mutation: PendingSecretMutation
    switch loadPendingSecretMutation(service: service) {
    case .none: return errSecSuccess
    case .success(let loaded): mutation = loaded
    case .failure(let status): return status
    }

    let status: OSStatus
    switch mutation {
    case .setSynchronization(let account, let accounts, let enabled):
        status = resumeSecretSynchronization(account: account, accounts: accounts, enabled: enabled,
            load: { loadStoredSecretsResult(service: service, directAccessRules: [], accessibility: nil) },
            update: { value in
                var query: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: service,
                    kSecAttrAccount as String: value.keychainAccount,
                    kSecUseDataProtectionKeychain as String: true,
                    kSecAttrSynchronizable as String: value.synchronizable,
                ]
                addCanonicalAccessGroup(to: &query)
                return SecItemUpdate(query as CFDictionary,
                    [kSecAttrSynchronizable as String: enabled] as CFDictionary)
            })
    case .setAccessibility(let account, let accessibility):
        status = resumeSecretAccessibility(account: account, accessibility: accessibility,
            load: { loadStoredSecretsResult(service: service, directAccessRules: [], accessibility: nil) },
            update: { value in
                setKeychainAccessibility(accessibility, service: service,
                    account: value.keychainAccount, synchronizable: value.synchronizable)
            })
    case .rename(let account, let newAccount):
        let secrets: [StoredSecret]
        switch loadStoredSecretsResult(service: service, directAccessRules: [], accessibility: nil) {
        case .success(let loaded): secrets = loaded
        case .failure(let status): return status
        }
        let old = secrets.first { $0.account == account }
        let newSources = Set(
            secrets.first(where: { $0.account == newAccount })?.values.map(\.source) ?? []
        )
        guard old?.values.contains(where: { newSources.contains($0.source) }) != true else {
            return errSecDuplicateItem
        }
        status = old?.values.reduce(errSecSuccess) { result, value in
            guard result == errSecSuccess else { return result }
            return renameStoredSecretValue(value, to: newAccount, service: service)
        } ?? errSecSuccess
    case .delete(let account):
        let secrets: [StoredSecret]
        switch loadStoredSecretsResult(service: service, directAccessRules: [], accessibility: nil) {
        case .success(let loaded): secrets = loaded
        case .failure(let status): return status
        }
        status = secrets.first(where: { $0.account == account })
            .map { deleteStoredSecretValues($0, service: service) } ?? errSecSuccess
    }
    guard status == errSecSuccess else { return status }
    return deleteStoredSecretValue(
        secretName: journalAccount,
        source: .global,
        service: secretMutationKeychainService
    )
}

func resumeSecretAccessibility(
    account: String,
    accessibility: StoredSecretAccessibility,
    load: () -> StoredSecretsLoad,
    update: (StoredSecretValue) -> OSStatus
) -> OSStatus {
    let secrets: [StoredSecret]
    switch load() {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    // A synchronized deletion completes repair without recreating any Values.
    let values = secrets.first(where: { $0.account == account })?.values ?? []
    for value in values where value.accessibility != accessibility {
        let status = update(value)
        guard status == errSecSuccess else { return status }
    }
    return errSecSuccess
}

func resumeSecretSynchronization(
    account: String,
    accounts: [String],
    enabled: Bool,
    load: () -> StoredSecretsLoad,
    update: (StoredSecretValue) -> OSStatus
) -> OSStatus {
    let secrets: [StoredSecret]
    switch load() {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    // Sync may add or remove sources while this Mac repairs its reviewed mutation.
    let reviewedValues = secrets.first(where: { $0.account == account })?.values
        .filter { accounts.contains($0.keychainAccount) } ?? []
    for value in reviewedValues where value.synchronizable != enabled {
        let status = update(value)
        guard status == errSecSuccess else { return status }
    }
    switch load() {
    case .failure(let status): return status
    case .success(let verified):
        let remaining = verified.first(where: { $0.account == account })?.values
            .filter { accounts.contains($0.keychainAccount) } ?? []
        return remaining.allSatisfy { $0.synchronizable == enabled } ? errSecSuccess : errSecDecode
    }
}

private func renameStoredSecretValue(
    _ value: StoredSecretValue,
    to newAccount: String,
    service: String
) -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: value.keychainAccount,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: value.synchronizable,
    ]
    addCanonicalAccessGroup(to: &query)
    return SecItemUpdate(
        query as CFDictionary,
        [kSecAttrAccount as String: storedSecretKeychainAccount(
            secretName: newAccount,
            source: value.source
        )] as CFDictionary
    )
}

public func renameStoredSecretRevokingDirectAccess(
    account: String,
    to newAccount: String,
    service: String = automicVaultKeychainService,
    directAccessService: String = directAccessKeychainService,
    directAccessAccount: String = directAccessKeychainAccount
) -> OSStatus {
    let availability = secretManagementAvailability()
    guard availability == errSecSuccess else { return availability }
    let status = revokeDirectAccess(
        to: account,
        service: directAccessService,
        account: directAccessAccount
    )
    guard status == errSecSuccess else { return status }
    return renameStoredSecret(account: account, to: newAccount, service: service)
}

public func deleteStoredSecret(account: String, service: String = automicVaultKeychainService) -> OSStatus {
    let secrets: [StoredSecret]
    switch loadStoredSecretsResult(service: service) {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    guard let secret = secrets.first(where: { $0.account == account }) else { return errSecItemNotFound }
    guard secret.values.count > 1 else {
        return deleteStoredSecretValue(
            secretName: account,
            source: secret.values[0].source,
            service: service
        )
    }
    return beginPendingSecretMutation(.delete(account: account), service: service)
}

private func deleteStoredSecretValues(_ secret: StoredSecret, service: String) -> OSStatus {
    for value in secret.values {
        let status = deleteStoredSecretValue(
            secretName: secret.account,
            source: value.source,
            service: service
        )
        guard status == errSecSuccess else { return status }
    }
    return errSecSuccess
}

public func deleteStoredSecretValue(
    secretName: String,
    source: StoredSecretValueSource,
    service: String = automicVaultKeychainService
) -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: storedSecretKeychainAccount(secretName: secretName, source: source),
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    ]
    addCanonicalAccessGroup(to: &query)
    return SecItemDelete(query as CFDictionary)
}

public func deleteStoredSecretValueRevokingDirectAccessIfLast(
    secretName: String,
    source: StoredSecretValueSource,
    service: String = automicVaultKeychainService,
    directAccessService: String = directAccessKeychainService,
    directAccessAccount: String = directAccessKeychainAccount
) -> OSStatus {
    let secrets: [StoredSecret]
    switch loadStoredSecretsResult(service: service) {
    case .success(let loaded): secrets = loaded
    case .failure(let status): return status
    }
    guard let secret = secrets.first(where: { $0.account == secretName }),
          secret.values.contains(where: { $0.source == source })
    else { return errSecItemNotFound }
    if secret.values.count == 1 {
        let status = revokeDirectAccess(
            to: secretName,
            service: directAccessService,
            account: directAccessAccount
        )
        guard status == errSecSuccess else { return status }
    }
    return deleteStoredSecretValue(secretName: secretName, source: source, service: service)
}

public func deleteStoredSecretRevokingDirectAccess(
    account: String,
    service: String = automicVaultKeychainService,
    directAccessService: String = directAccessKeychainService,
    directAccessAccount: String = directAccessKeychainAccount
) -> OSStatus {
    let availability = secretManagementAvailability()
    guard availability == errSecSuccess else { return availability }
    let status = revokeDirectAccess(
        to: account,
        service: directAccessService,
        account: directAccessAccount
    )
    guard status == errSecSuccess else { return status }
    return deleteStoredSecret(account: account, service: service)
}

public func loadStoredSecret(
    account: String,
    source: StoredSecretValueSource = .global,
    service: String = automicVaultKeychainService
) -> String? {
    guard case .success(let secrets) = loadStoredSecretsResult(service: service),
          let secret = secrets.first(where: { $0.account == account }),
          secret.hasConsistentSynchronization, secret.hasConsistentAccessibility,
          let selected = secret.values.first(where: { $0.source == source }),
          case .success(let value) = loadStoredSecretValue(selected, service: service)
    else { return nil }
    return value
}

public enum StoredSecretValueLoad: Equatable, Sendable {
    case success(String)
    case notFound
    case failure(OSStatus)
    case invalidUTF8
}

public func loadStoredSecretValue(
    _ value: StoredSecretValue,
    service: String = automicVaultKeychainService
) -> StoredSecretValueLoad {
    switch loadKeychainDataResult(service: service, account: value.keychainAccount, synchronizable: value.synchronizable) {
    case .success(let data):
        guard let text = String(data: data, encoding: .utf8) else { return .invalidUTF8 }
        return .success(text)
    case .notFound:
        return .notFound
    case .failure(let status):
        return .failure(status)
    }
}

enum KeychainDataLoad: Equatable {
    case success(Data)
    case notFound
    case failure(OSStatus)
}

func loadKeychainDataResult(service: String, account: String, synchronizable: Bool = false) -> KeychainDataLoad {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecReturnData as String: true,
        kSecAttrSynchronizable as String: synchronizable,
    ]
    addCanonicalAccessGroup(to: &query)
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return .notFound }
    guard status == errSecSuccess, let data = result as? Data else { return .failure(status) }
    return .success(data)
}

// This preference cannot enable Touch ID Approval itself.
public func embeddedTouchIDApprovalIsEnabled() -> Bool {
    embeddedTouchIDApprovalIsEnabled(loadKeychainDataResult(
        service: touchIDApprovalKeychainService, account: "EmbeddedTouchIDV1"
    ))
}

func embeddedTouchIDApprovalIsEnabled(_ result: KeychainDataLoad) -> Bool {
    switch result {
    case .notFound: true
    case .success(let data): data == Data([1])
    case .failure: false
    }
}

public func setEmbeddedTouchIDApprovalEnabled(_ enabled: Bool) -> OSStatus {
    saveKeychainData(
        Data([enabled ? 1 : 0]), service: touchIDApprovalKeychainService,
        account: "EmbeddedTouchIDV1", accessibility: .afterFirstUnlock
    )
}

public func touchIDApprovalIsEnabled(
    service: String = touchIDApprovalKeychainService,
    account: String = touchIDApprovalKeychainAccount
) -> Bool {
    guard case .success(let data) = loadKeychainDataResult(service: service, account: account)
    else { return false }
    return data == Data([1])
}

@discardableResult
public func setTouchIDApprovalEnabled(
    _ enabled: Bool,
    service: String = touchIDApprovalKeychainService,
    account: String = touchIDApprovalKeychainAccount
) -> OSStatus {
    if enabled {
        return saveKeychainData(
            Data([1]),
            service: service,
            account: account,
            accessibility: .afterFirstUnlock
        )
    }
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
    ]
    addCanonicalAccessGroup(to: &query)
    let status = SecItemDelete(query as CFDictionary)
    return status == errSecItemNotFound ? errSecSuccess : status
}

@discardableResult
public func migrateBackgroundKeychainItems(
    policyService: String = secretGatePoliciesKeychainService,
    policyAccount: String = secretGatePoliciesKeychainAccount,
    accessLogService: String = accessRequestLogKeychainService,
    accessLogAccount: String = accessRequestLogDefaultsKey,
    secretNameAccessService: String = secretNameAccessKeychainService,
    secretNameAccessAccount: String = secretNameAccessKeychainAccount,
    authorizationHistoryAccessService: String = authorizationHistoryAccessKeychainService,
    authorizationHistoryAccessAccount: String = authorizationHistoryAccessKeychainAccount,
    authorizationHistoryEncryptionService: String = authorizationHistoryEncryptionKeychainService,
    authorizationHistoryEncryptionAccount: String = authorizationHistoryEncryptionKeychainAccount,
    directAccessService: String = directAccessKeychainService,
    directAccessAccount: String = directAccessKeychainAccount,
    gpgSigningService: String = gpgSigningConfigurationService,
    gpgSigningAccount: String = gpgSigningConfigurationAccount
) -> OSStatus {
    for (service, account) in [
        (policyService, policyAccount),
        (accessLogService, accessLogAccount),
        (secretNameAccessService, secretNameAccessAccount),
        (authorizationHistoryAccessService, authorizationHistoryAccessAccount),
        (authorizationHistoryEncryptionService, authorizationHistoryEncryptionAccount),
        (directAccessService, directAccessAccount),
        (gpgSigningService, gpgSigningAccount),
    ] {
        let status = setKeychainAccessibility(.afterFirstUnlock, service: service, account: account)
        if status != errSecSuccess && status != errSecItemNotFound {
            return status
        }
    }
    return errSecSuccess
}

public struct DirectAccessRule: Codable, Equatable, Sendable {
    public let secretName: String
    public let launcher: BlessedScriptLauncher
    public let runtimeRequirement: LauncherRuntimeRequirement

    public init(
        secretName: String,
        launcher: BlessedScriptLauncher,
        runtimeRequirement: LauncherRuntimeRequirement = .hardened
    ) {
        self.secretName = secretName
        self.launcher = launcher
        self.runtimeRequirement = runtimeRequirement
    }

    private enum CodingKeys: String, CodingKey {
        case secretName
        case launcher
        case runtimeRequirement
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        secretName = try container.decode(String.self, forKey: .secretName)
        launcher = try container.decode(BlessedScriptLauncher.self, forKey: .launcher)
        runtimeRequirement = try container.decodeIfPresent(
            LauncherRuntimeRequirement.self,
            forKey: .runtimeRequirement
        ) ?? .hardened
    }
}

public func loadDirectAccessRules(
    service: String = directAccessKeychainService,
    account: String = directAccessKeychainAccount
) -> [DirectAccessRule] {
    guard case .success(let rules) = loadDirectAccessRulesResult(service: service, account: account)
    else { return [] }
    return rules.sorted(by: directAccessRulePrecedes)
}

public func allowDirectAccess(
    to secretName: String,
    for launcher: BlessedScriptLauncher,
    runtimeRequirement: LauncherRuntimeRequirement = .hardened,
    service: String = directAccessKeychainService,
    account: String = directAccessKeychainAccount
) -> OSStatus {
    guard !secretName.isEmpty, !launcher.requirement.isEmpty else { return errSecParam }
    var rules: [DirectAccessRule]
    switch loadDirectAccessRulesResult(service: service, account: account) {
    case .success(let loaded): rules = loaded
    case .failure(let status): return status
    }
    rules.removeAll {
        $0.secretName == secretName && $0.launcher.requirement == launcher.requirement
    }
    rules.append(DirectAccessRule(
        secretName: secretName,
        launcher: launcher,
        runtimeRequirement: runtimeRequirement
    ))
    return saveDirectAccessRules(rules, service: service, account: account)
}

public func removeDirectAccess(
    to secretName: String,
    for launcher: BlessedScriptLauncher,
    service: String = directAccessKeychainService,
    account: String = directAccessKeychainAccount
) -> OSStatus {
    mutateDirectAccessRules(service: service, account: account) { rules in
        rules.removeAll { rule in
            rule.secretName == secretName && rule.launcher.requirement == launcher.requirement
        }
    }
}

public func revokeDirectAccess(
    to secretName: String,
    service: String = directAccessKeychainService,
    account: String = directAccessKeychainAccount
) -> OSStatus {
    mutateDirectAccessRules(service: service, account: account) { rules in
        rules.removeAll { $0.secretName == secretName }
    }
}

@discardableResult
public func removeDirectAccess(
    forLauncherRequirement requirement: String,
    service: String = directAccessKeychainService,
    account: String = directAccessKeychainAccount
) -> OSStatus {
    mutateDirectAccessRules(service: service, account: account) { rules in
        rules.removeAll { $0.launcher.requirement == requirement }
    }
}

public func directAccessAllows(
    secretNames: [String],
    launcherRequirement: String,
    runtimeProtection: LauncherRuntimeProtection,
    rules: [DirectAccessRule]
) -> Bool {
    guard !secretNames.isEmpty, !launcherRequirement.isEmpty else { return false }
    return Set(secretNames).allSatisfy { secretName in
        rules.contains {
            $0.secretName == secretName
                && $0.launcher.requirement == launcherRequirement
                && $0.runtimeRequirement.allows(runtimeProtection)
        }
    }
}

public enum DirectAccessRulesLoad {
    case success([DirectAccessRule])
    case failure(OSStatus)
}

public func loadDirectAccessRulesResult(
    service: String = directAccessKeychainService,
    account: String = directAccessKeychainAccount
) -> DirectAccessRulesLoad {
    switch loadKeychainDataResult(service: service, account: account) {
    case .notFound:
        return .success([])
    case .failure(let status):
        return .failure(status)
    case .success(let data):
        do {
            return .success(try JSONDecoder().decode([DirectAccessRule].self, from: data))
        } catch {
            return .failure(errSecDecode)
        }
    }
}

private func mutateDirectAccessRules(
    service: String,
    account: String,
    mutate: (inout [DirectAccessRule]) -> Void
) -> OSStatus {
    var rules: [DirectAccessRule]
    switch loadDirectAccessRulesResult(service: service, account: account) {
    case .success(let loaded): rules = loaded
    case .failure(let status): return status
    }
    mutate(&rules)
    return saveDirectAccessRules(rules, service: service, account: account)
}

private func saveDirectAccessRules(
    _ rules: [DirectAccessRule],
    service: String,
    account: String
) -> OSStatus {
    if rules.isEmpty {
        let status = deleteKeychainData(service: service, account: account)
        return status == errSecItemNotFound ? errSecSuccess : status
    }
    do {
        return saveKeychainData(
            try JSONEncoder().encode(rules.sorted(by: directAccessRulePrecedes)),
            service: service,
            account: account,
            accessibility: .afterFirstUnlock
        )
    } catch {
        return errSecParam
    }
}

private func directAccessRulePrecedes(_ lhs: DirectAccessRule, _ rhs: DirectAccessRule) -> Bool {
    [lhs.secretName, lhs.launcher.bundleIdentifier, lhs.launcher.requirement]
        .joined(separator: "\u{1f}")
        .localizedStandardCompare(
            [rhs.secretName, rhs.launcher.bundleIdentifier, rhs.launcher.requirement]
                .joined(separator: "\u{1f}")
        ) == .orderedAscending
}

private func setKeychainAccessibility(
    _ accessibility: StoredSecretAccessibility,
    service: String,
    account: String,
    synchronizable: Bool = false
) -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: synchronizable,
    ]
    addCanonicalAccessGroup(to: &query)
    return SecItemUpdate(
        query as CFDictionary,
        [kSecAttrAccessible as String: accessibility.keychainValue] as CFDictionary
    )
}

func saveKeychainData(
    _ data: Data,
    service: String,
    account: String,
    accessibility: StoredSecretAccessibility = .whenUnlocked,
    synchronizable: Bool = false
) -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: synchronizable,
    ]
    addCanonicalAccessGroup(to: &query)
    let attributes: [String: Any] = [
        kSecValueData as String: data,
        kSecAttrAccessible as String: accessibility.keychainValue,
    ]
    let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    if status != errSecItemNotFound {
        return status
    }
    var addQuery = query
    addQuery[kSecValueData as String] = data
    addQuery[kSecAttrAccessible as String] = accessibility.keychainValue
    return SecItemAdd(addQuery as CFDictionary, nil)
}

func saveKeychainDataIfAbsentOrEqual(
    _ data: Data,
    service: String,
    account: String,
    accessibility: StoredSecretAccessibility = .whenUnlocked,
    synchronizable: Bool = false
) -> OSStatus {
    var query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: synchronizable,
        kSecValueData as String: data,
        kSecAttrAccessible as String: accessibility.keychainValue,
    ]
    addCanonicalAccessGroup(to: &query)
    return verifyKeychainDataAfterConditionalAdd(
        status: SecItemAdd(query as CFDictionary, nil),
        expected: data
    ) {
        loadKeychainDataResult(service: service, account: account, synchronizable: synchronizable)
    }
}

func verifyKeychainDataAfterConditionalAdd(
    status: OSStatus,
    expected: Data,
    load: () -> KeychainDataLoad
) -> OSStatus {
    guard status == errSecSuccess || status == errSecDuplicateItem else { return status }
    // A successful add is not sufficient: mutation success means the final stored bytes were verified.
    switch load() {
    case .success(let existing):
        return existing == expected ? errSecSuccess : errSecDuplicateItem
    case .notFound:
        return errSecItemNotFound
    case .failure(let status):
        return status
    }
}

private func addCanonicalAccessGroup(to query: inout [String: Any]) {
    // Swift package tests are not signed as the app and cannot claim its group.
    guard Bundle.main.bundleIdentifier == "com.automicvault" else { return }
    query[kSecAttrAccessGroup as String] = canonicalKeychainAccessGroup
}

func appIdentifier(from requirement: String) -> String? {
    guard let range = requirement.range(of: "identifier ") else { return nil }
    let rest = requirement[range.upperBound...]
    if rest.first == "\"" {
        let quoted = rest.dropFirst()
        guard let end = quoted.firstIndex(of: "\"") else { return nil }
        return String(quoted[..<end])
    }
    let identifier = rest.prefix { !$0.isWhitespace }
    return identifier.isEmpty ? nil : String(identifier)
}

public func codeSigningTeamIdentifier(from requirement: String) -> String? {
    guard let range = requirement.range(of: "certificate leaf[subject.OU] = ") else { return nil }
    let rest = requirement[range.upperBound...].drop(while: { $0.isWhitespace })
    if rest.first == "\"" {
        let quoted = rest.dropFirst()
        guard let end = quoted.firstIndex(of: "\"") else { return nil }
        return quoted[..<end].isEmpty ? nil : String(quoted[..<end])
    }
    let team = rest.prefix { $0.isASCII && ($0.isLetter || $0.isNumber) }
    guard !team.isEmpty else { return nil }
    if let next = rest.dropFirst(team.count).first, !next.isWhitespace && next != ")" { return nil }
    return String(team)
}

private extension Array where Element == HardenedTool {
    func uniquedByName() -> [HardenedTool] {
        var seen = Set<String>()
        return filter { seen.insert($0.name).inserted }
    }
}

private extension Array where Element == String {
    func uniqueSorted() -> [String] {
        Array(Set(self)).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }
}

private extension Array where Element == SecretGatePolicy {
    func uniqueSorted() -> [SecretGatePolicy] {
        var seen = Set<String>()
        return filter { seen.insert($0.requirement).inserted }
            .sorted {
                [$0.bundleIdentifier, $0.requirement].joined(separator: "\u{1f}")
                    .localizedStandardCompare([$1.bundleIdentifier, $1.requirement].joined(separator: "\u{1f}")) == .orderedAscending
            }
    }
}

public func loadDetectorMetadata(avExecutableURL: URL) -> [DetectorMetadata] {
    loadJSON(avExecutableURL: avExecutableURL, arguments: ["detectors", "--json"])
        .flatMap { try? detectorMetadata(from: $0) } ?? []
}

public func loadHardenerMetadata(avExecutableURL: URL) -> [HardenerMetadata] {
    loadJSON(avExecutableURL: avExecutableURL, arguments: ["hardeners", "--json"])
        .flatMap { try? hardenerMetadata(from: $0) } ?? []
}

func loadDashboardHardening(avExecutableURL: URL) -> DashboardHardening {
    if let data = loadJSON(
        avExecutableURL: avExecutableURL,
        arguments: ["__dashboard-hardening-json"]
    ), let report = try? dashboardHardening(from: data, loginShellPATHAvailable: false) {
        return report
    }
    let hardeners = loadHardenerMetadata(avExecutableURL: avExecutableURL)
    let secretGates = (try? loadSecretGateDescriptors(avExecutableURL: avExecutableURL)) ?? []
    let detectors = loadDetectorMetadata(avExecutableURL: avExecutableURL)
    let doctorIssues = loadDoctorIssues(avExecutableURL: avExecutableURL)
    return DashboardHardening(
        hardeners: hardeners,
        detectors: detectors,
        secretGates: secretGates,
        doctorIssues: doctorIssues
    )
}

public func loadSecretGateDescriptors(avExecutableURL: URL) throws -> [SecretGateDescriptor] {
    guard let data = loadJSON(avExecutableURL: avExecutableURL, arguments: ["__secret-gates-json"]) else {
        throw DecodingError.dataCorrupted(.init(
            codingPath: [],
            debugDescription: "Secret Gate catalog is unavailable"
        ))
    }
    return try secretGateDescriptors(from: data)
}

// Presentation data shared by the status menu and dashboard; never used for authorization.
public struct ToolStatusSnapshot: Sendable {
    public let hardenedTools: [HardenedTool]
    public let hardeners: [HardenerMetadata]
    public let packages: [PackageStatus]
    public let doctorIssues: [DoctorIssue]

    public init(snapshot: DashboardSnapshot) {
        hardenedTools = snapshot.hardenedTools
        hardeners = snapshot.hardeners
        packages = snapshot.packages
        doctorIssues = snapshot.doctorIssues
    }

    public var outdatedCount: Int {
        let hardened = Set(hardenedTools.map(\.name))
        return packages.filter { hardened.contains($0.name) && $0.update == "Update available" }.count
    }

    public func apply(to snapshot: inout DashboardSnapshot) {
        snapshot.hardenedTools = hardenedTools
        snapshot.hardeners = hardeners
        snapshot.packages = packages
        snapshot.doctorIssues = doctorIssues
    }
}

public func loadToolStatusSnapshot(avExecutableURL: URL) -> ToolStatusSnapshot {
    let report = loadDashboardHardening(avExecutableURL: avExecutableURL)
    var snapshot = DashboardSnapshot.empty
    snapshot.hardenedTools = loadHardenedTools(
        in: URL(fileURLWithPath: "/usr/local/bin"), metadata: report.hardeners)
    snapshot.hardeners = report.hardeners
    snapshot.packages = report.packages
    snapshot.doctorIssues = report.doctorIssues
    return ToolStatusSnapshot(snapshot: snapshot)
}

public func loadDoctorIssues(avExecutableURL: URL) -> [DoctorIssue] {
    let data = loadJSON(
        avExecutableURL: avExecutableURL,
        arguments: ["doctor", "--json"],
        acceptedTerminationStatuses: [0, 1]
    )
    return data.flatMap {
        try? doctorIssues(from: $0, loginShellPATHAvailable: false)
    } ?? [DoctorIssue(
        hardener: "Doctor",
        kind: "doctor_unavailable",
        message: "Doctor results are unavailable",
        remediation: "Run `av doctor` in Terminal to inspect the failure."
    )]
}

func loadJSON(
    avExecutableURL: URL,
    arguments: [String],
    acceptedTerminationStatuses: Set<Int32> = [0]
) -> Data? {
    let process = Process()
    process.executableURL = avExecutableURL
    process.arguments = arguments
    let output = Pipe()
    process.standardOutput = output
    process.standardError = Pipe()

    do {
        try process.run()
    } catch {
        return nil
    }

    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard acceptedTerminationStatuses.contains(process.terminationStatus) else { return nil }
    return data
}

public func defaultAVExecutableURL() -> URL {
    if let bundled = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("av"),
       FileManager.default.isExecutableFile(atPath: bundled.path)
    {
        return bundled
    }
    return URL(fileURLWithPath: "/usr/local/bin/av")
}
