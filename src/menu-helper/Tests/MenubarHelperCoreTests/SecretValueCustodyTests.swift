import Foundation
import Security
import Testing
@testable import MenubarHelperCore

private struct InMemorySecretValueCustodyAdapter: SecretValueCustodyAdapter {
    let repairStatus: OSStatus
    let pendingNames: Set<String>?
    let inventoryResult: StoredSecretsLoad
    let loadedValues: [String: StoredSecretValueLoad]

    init(
        repairStatus: OSStatus = errSecSuccess,
        pendingNames: Set<String>? = [],
        secrets: [StoredSecret],
        loadedValues: [String: StoredSecretValueLoad]
    ) {
        self.repairStatus = repairStatus
        self.pendingNames = pendingNames
        self.inventoryResult = .success(secrets)
        self.loadedValues = loadedValues
    }

    init(inventoryFailure: OSStatus) {
        repairStatus = errSecSuccess
        pendingNames = []
        inventoryResult = .failure(inventoryFailure)
        loadedValues = [:]
    }

    func repairPendingMutation() -> OSStatus { repairStatus }
    func pendingMutationNames() -> Set<String>? { pendingNames }
    func inventory(requiredNames: [String]) -> StoredSecretsLoad { inventoryResult }
    func load(_ value: StoredSecretValue) -> StoredSecretValueLoad {
        loadedValues[value.keychainAccount] ?? .notFound
    }
}

@Test func secretValueCustodyBindsAndLoadsTheNearestProjectValue() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("av-custody-\(UUID().uuidString)", isDirectory: true)
    let project = root.appendingPathComponent("project", isDirectory: true)
    let workingDirectory = project.appendingPathComponent("Sources", isDirectory: true)
    try FileManager.default.createDirectory(at: workingDirectory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }

    let projectPath = try canonicalProjectDirectory(project.path)
    let cwd = try canonicalProjectDirectory(workingDirectory.path)
    let global = storedValue(source: .global, account: "global")
    let projectValue = storedValue(source: .projectDirectory(projectPath), account: "project")
    let adapter = InMemorySecretValueCustodyAdapter(
        secrets: [StoredSecret(account: "API_TOKEN", values: [global, projectValue])],
        loadedValues: ["global": .success("global-secret"), "project": .success("project-secret")]
    )
    let custody = SecretValueCustody(adapter: adapter)

    let selected = try custody.bind(names: ["API_TOKEN"], cwd: cwd)

    #expect(selected.source(for: "API_TOKEN") == .projectDirectory(projectPath))
    #expect(selected.sourceDisplayNames == ["API_TOKEN": projectPath])
    #expect(try custody.load(selected, names: ["API_TOKEN"]) == ["API_TOKEN": "project-secret"])
}

@Test func secretValueCustodyNeverFallsBackAfterBinding() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let global = storedValue(source: .global, account: "global")
    let project = storedValue(source: .projectDirectory(cwd), account: "project")
    let adapter = InMemorySecretValueCustodyAdapter(
        secrets: [StoredSecret(account: "API_TOKEN", values: [global, project])],
        loadedValues: ["global": .success("global-secret"), "project": .notFound]
    )
    let custody = SecretValueCustody(adapter: adapter)
    let selected = try custody.bind(names: ["API_TOKEN"], cwd: cwd)

    #expect(throws: SecretValueCustodyError.selectedValueMissing("API_TOKEN")) {
        try custody.load(selected, names: ["API_TOKEN"])
    }
}

@Test func secretValueCustodyRejectsEmptySelectedValue() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let global = storedValue(source: .global, account: "global")
    let adapter = InMemorySecretValueCustodyAdapter(
        secrets: [StoredSecret(account: "API_TOKEN", values: [global])],
        loadedValues: ["global": .success("")]
    )
    let custody = SecretValueCustody(adapter: adapter)
    let selected = try custody.bind(names: ["API_TOKEN"], cwd: cwd)

    #expect(throws: SecretValueCustodyError.selectedValueEmpty("API_TOKEN")) {
        try custody.load(selected, names: ["API_TOKEN"])
    }
}

@Test func secretValueCustodyFailsClosedBeforeBindingWhenRepairFails() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let adapter = InMemorySecretValueCustodyAdapter(
        repairStatus: errSecDecode,
        pendingNames: ["API_TOKEN"],
        secrets: [],
        loadedValues: [:]
    )

    #expect(throws: SecretValueCustodyError.repairFailed(errSecDecode)) {
        try SecretValueCustody(adapter: adapter).bind(names: ["API_TOKEN"], cwd: cwd)
    }
}

@Test func secretValueCustodyAllowsUnaffectedSecretsWhileRepairIsPending() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let global = storedValue(source: .global, account: "other")
    let adapter = InMemorySecretValueCustodyAdapter(
        repairStatus: errSecDecode,
        pendingNames: ["BROKEN_TOKEN"],
        secrets: [StoredSecret(account: "API_TOKEN", values: [global])],
        loadedValues: ["other": .success("secret")]
    )
    let custody = SecretValueCustody(adapter: adapter)

    let selected = try custody.bind(names: ["API_TOKEN"], cwd: cwd)

    #expect(try custody.load(selected, names: ["API_TOKEN"]) == ["API_TOKEN": "secret"])
}

@Test func secretValueCustodyFailsClosedWhenInventoryIsUnavailable() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)

    #expect(throws: SecretValueCustodyError.inventoryUnavailable(errSecNotAvailable)) {
        try SecretValueCustody(
            adapter: InMemorySecretValueCustodyAdapter(inventoryFailure: errSecNotAvailable)
        ).bind(names: ["API_TOKEN"], cwd: cwd)
    }
}

@Test func lockedSecretUseRetriesWithAvailableWhileLockedInventory() {
    var requestedAccessibility: [StoredSecretAccessibility?] = []

    let result = retryLockedSecretInventory(synchronizedInventory: { .success([]) }) { accessibility in
        requestedAccessibility.append(accessibility)
        return accessibility == nil
            ? .failure(errSecInteractionNotAllowed)
            : .success([StoredSecret(account: "AVAILABLE")])
    }

    #expect(requestedAccessibility == [nil, .afterFirstUnlock])
    guard case .success(let secrets) = result else {
        Issue.record("available locked inventory was not returned")
        return
    }
    #expect(secrets.map(\.account) == ["AVAILABLE"])

    requestedAccessibility.removeAll()
    let unrelatedFailure = retryLockedSecretInventory(synchronizedInventory: { .success([]) }) { accessibility in
        requestedAccessibility.append(accessibility)
        return .failure(errSecAuthFailed)
    }
    #expect(requestedAccessibility == [nil])
    guard case .failure(errSecAuthFailed) = unrelatedFailure else {
        Issue.record("an unrelated inventory failure was retried")
        return
    }
}

@Test func lockedInventoryDiagnosticsContainOnlyStatusesAndFixedOutcomes() {
    let name = "PRIVATE_SECRET_NAME"
    let source = StoredSecretValueSource.projectDirectory("/private/project/path")
    let synchronized = StoredSecret(account: name, values: [StoredSecretValue(
        source: source, keychainAccount: "PRIVATE_ACCOUNT", accessibility: .afterFirstUnlock,
        keychainProperties: ["PRIVATE_METADATA"], synchronizable: true)])
    let available = StoredSecret(account: name)
    let cases: [(StoredSecretsLoad, StoredSecretsLoad, String)] = [
        (.failure(errSecInteractionNotAllowed), .success([]),
         "sync_result_status=-25308 outcome=sync_query_failed"),
        (.failure(errSecDecode), .success([]),
         "sync_result_status=-26275 outcome=sync_query_failed"),
        (.success([synchronized]), .success([]),
         "sync_result_status=0 sync_empty=false outcome=sync_present"),
        (.success([]), .failure(errSecInteractionNotAllowed),
         "sync_result_status=0 sync_empty=true filtered_result_status=-25308 outcome=filtered_query_failed"),
        (.success([]), .success([synchronized]),
         "sync_result_status=0 sync_empty=true filtered_result_status=0 outcome=sync_arrived"),
        (.success([]), .success([]),
         "sync_result_status=0 sync_empty=true filtered_result_status=0 outcome=required_names_missing"),
        (.success([]), .success([available]),
         "sync_result_status=0 sync_empty=true filtered_result_status=0 outcome=fallback_returned"),
    ]
    for (sync, filtered, expected) in cases {
        var messages: [String] = []
        _ = retryLockedSecretInventory(requiredNames: [name], synchronizedInventory: { sync },
            diagnostic: { messages.append($0) }) { accessibility in
                accessibility == nil ? .failure(errSecInteractionNotAllowed) : filtered
            }
        #expect(messages == ["AVLockedSecretInventory full_status=-25308 " + expected])
    }
    for initial: StoredSecretsLoad in [.success([available]), .failure(errSecAuthFailed)] {
        _ = retryLockedSecretInventory(synchronizedInventory: {
            Issue.record("Non-locked results must not query synchronized inventory")
            return .success([])
        }, diagnostic: { _ in Issue.record("Non-locked results must not log locked diagnostics") }) { _ in initial }
    }
}

private func storedValue(
    source: StoredSecretValueSource,
    account: String,
    accessibility: StoredSecretAccessibility = .whenUnlocked
) -> StoredSecretValue {
    StoredSecretValue(
        source: source,
        keychainAccount: account,
        accessibility: accessibility,
        keychainProperties: []
    )
}

private struct LockedInventoryCustodyAdapter: SecretValueCustodyAdapter {
    let available: [StoredSecret]

    func repairPendingMutation() -> OSStatus { errSecSuccess }
    func pendingMutationNames() -> Set<String>? { [] }
    func inventory(requiredNames: [String]) -> StoredSecretsLoad {
        retryLockedSecretInventory(requiredNames: requiredNames, synchronizedInventory: { .success([]) }) { accessibility in
            accessibility == nil ? .failure(errSecInteractionNotAllowed) : .success(available)
        }
    }
    func load(_ value: StoredSecretValue) -> StoredSecretValueLoad { .success("test-secret") }
}

@Test(arguments: [false, true])
func lockedSecretIsUnavailableRatherThanMissing(hasOtherAvailableSecret: Bool) throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let other = StoredSecret(account: "OTHER_TOKEN", accessibility: .afterFirstUnlock, values: [
        storedValue(source: .global, account: "OTHER_TOKEN", accessibility: .afterFirstUnlock),
    ])
    let custody = SecretValueCustody(adapter: LockedInventoryCustodyAdapter(
        available: hasOtherAvailableSecret ? [other] : []
    ))

    #expect(throws: SecretValueCustodyError.inventoryUnavailable(errSecInteractionNotAllowed)) {
        let selected = try custody.bind(names: ["GH_TOKEN_GITHUB_COM"], cwd: cwd)
        _ = try custody.load(selected, names: ["GH_TOKEN_GITHUB_COM"])
    }
}

@Test(arguments: [
    SecretValueCustodyError.inventoryUnavailable(errSecInteractionNotAllowed),
    .selectedValueUnavailable("GH_TOKEN_GITHUB_COM", errSecInteractionNotAllowed),
])
func unavailableSecretExplainsAvailabilitySetting(error: SecretValueCustodyError) {
    #expect(error.localizedDescription.contains("Unlock the Mac and retry"))
    #expect(error.localizedDescription.contains("enable Available While Locked"))
    #expect(error.localizedDescription.contains("Automic Vault app"))
    #expect(error.localizedDescription.contains("allow Automic Vault to access"))
    #expect(error.localizedDescription.contains("Authorization is still required"))
    #expect(error.localizedDescription.contains("Login and credential changes may still require unlocking"))
    if case .selectedValueUnavailable(let name, _) = error {
        #expect(error.localizedDescription.contains("Secret \(name) is unavailable"))
    }
    #expect(!SecretValueCustodyError.inventoryUnavailable(errSecNotAvailable)
        .localizedDescription.contains("Available While Locked"))
}

@Test func availableWhileLockedSecretRemainsUsable() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let secret = StoredSecret(account: "GH_TOKEN_GITHUB_COM", accessibility: .afterFirstUnlock, values: [
        storedValue(source: .global, account: "GH_TOKEN_GITHUB_COM", accessibility: .afterFirstUnlock),
    ])
    let custody = SecretValueCustody(adapter: LockedInventoryCustodyAdapter(available: [secret]))
    let selected = try custody.bind(names: [secret.account], cwd: cwd)

    #expect(try custody.load(selected, names: [secret.account]) == [secret.account: "test-secret"])
    #expect(throws: SecretValueCustodyError.inventoryUnavailable(errSecInteractionNotAllowed)) {
        _ = try custody.bind(names: [secret.account, "LOCKED_TOKEN"], cwd: cwd)
    }
}

@Test func completeInventoryStillReportsAnAbsentSecretAsMissing() throws {
    let cwd = try canonicalProjectDirectory(FileManager.default.temporaryDirectory.path)
    let custody = SecretValueCustody(adapter: InMemorySecretValueCustodyAdapter(secrets: [], loadedValues: [:]))
    let selected = try custody.bind(names: ["ABSENT_TOKEN"], cwd: cwd)

    #expect(throws: SecretValueCustodyError.secretMissing("ABSENT_TOKEN")) {
        _ = try custody.load(selected, names: ["ABSENT_TOKEN"])
    }
}

@Test func secretMutationFailureMessageNamesUnavailableKeychain() {
    let message = secretMutationFailureMessage(
        action: "store",
        account: "FM_VAULT_PROBE",
        status: errSecInteractionNotAllowed
    )

    #expect(message.hasPrefix("failed to store secret FM_VAULT_PROBE: the Keychain is unavailable (-25308, errSecInteractionNotAllowed)."))
    #expect(message.contains("quit and reopen Automic Vault"))
}

@Test func secretMutationFailureMessageKeepsStatusCodeForOtherErrors() {
    let message = secretMutationFailureMessage(
        action: "delete",
        account: "GH_TOKEN",
        status: errSecItemNotFound
    )

    #expect(message.hasPrefix("failed to delete secret GH_TOKEN: "))
    #expect(message.contains("(-25300)"))
    #expect(message.contains("could not be found"))
}

@Test func managementRequiresUnlockBeforeReadingEvenAnEmptyInventory() {
    for status in [errSecInteractionNotAllowed, errSecDecode, errSecNotAvailable] {
        let result = managementInventory(availability: status) {
            Issue.record("Locked management must not inspect the inventory")
            return .success([])
        }
        guard case .failure(let failure) = result else { Issue.record("Expected denial"); return }
        #expect(failure == status)
    }
    let result = managementInventory(availability: errSecSuccess) { .failure(errSecInteractionNotAllowed) }
    guard case .failure(let failure) = result else { Issue.record("Expected complete inventory failure"); return }
    #expect(failure == errSecInteractionNotAllowed)
}

@Test func managementMarkerRequiresFreshDataEvenAfterConcurrentCreation() {
    for added in [errSecSuccess, errSecDuplicateItem] {
        for verified in [errSecSuccess, errSecInteractionNotAllowed, errSecItemNotFound] {
            var reads = [errSecItemNotFound, verified]
            let status = checkManagementMarker(read: { reads.removeFirst() }, create: { added })
            #expect(status == (verified == errSecItemNotFound ? errSecDecode : verified))
            #expect(reads.isEmpty)
        }
    }
    let locked = checkManagementMarker(read: { errSecInteractionNotAllowed }) {
        Issue.record("Do not replace an inaccessible marker")
        return errSecSuccess
    }
    #expect(locked == errSecInteractionNotAllowed)
    let failed = checkManagementMarker(read: { errSecItemNotFound }, create: { errSecNotAvailable })
    #expect(failed == errSecNotAvailable)
}

@Test func managementGuidanceDoesNotSuggestChangingAvailabilityOrAssumeApproval() {
    let text = secretManagementFailureMessage(errSecInteractionNotAllowed)
    #expect(text.contains("Unlock the Mac"))
    #expect(text.contains("already unlocked"))
    #expect(text.contains("-25308"))
    #expect(!text.contains("Available While Locked"))
    #expect(!text.contains("Approval"))
}
