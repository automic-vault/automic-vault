import Foundation
import Security

public enum SecretValueCustodyError: Error, Equatable, LocalizedError, Sendable {
    case repairFailed(OSStatus)
    case inventoryUnavailable(OSStatus)
    case secretMissing(String)
    case selectedValueMissing(String)
    case selectedValueUnavailable(String, OSStatus)
    case selectedValueInvalidUTF8(String)
    case selectedValueEmpty(String)

    private static let availabilityGuidance = "Unlock the Mac and retry. You can allow Automic Vault to access the needed Secrets while locked: enable Available While Locked for them in the Automic Vault app. Authorization is still required. Login and credential changes may still require unlocking."

    public var errorDescription: String? {
        switch self {
        case .repairFailed(let status):
            "secret repair must complete before this request: \(status)"
        case .inventoryUnavailable(let status) where status == errSecInteractionNotAllowed:
            "Secrets are unavailable from Keychain. \(Self.availabilityGuidance) (\(status))"
        case .selectedValueUnavailable(let name, let status) where status == errSecInteractionNotAllowed:
            "Secret \(name) is unavailable from Keychain. \(Self.availabilityGuidance) (\(status))"
        case .inventoryUnavailable(let status):
            "failed to inspect stored Secrets: \(status)"
        case .secretMissing(let name):
            "failed to load secret \(name): \(errSecItemNotFound)"
        case .selectedValueMissing(let name):
            "selected value for \(name) no longer exists"
        case .selectedValueUnavailable(let name, let status):
            "failed to load selected value for \(name): \(status)"
        case .selectedValueInvalidUTF8(let name):
            "selected value for \(name) is not valid UTF-8"
        case .selectedValueEmpty(let name):
            "selected value for \(name) is empty"
        }
    }
}

public func secretManagementFailureMessage(_ status: OSStatus) -> String {
    guard status == errSecInteractionNotAllowed else {
        return SecretValueCustodyError.inventoryUnavailable(status).localizedDescription
    }
    return "Secret management requires an unlocked Keychain and a complete inventory (\(status)). Unlock the Mac and retry. If it is already unlocked, quit and reopen Automic Vault or log out and back in."
}

/// Describes a failed Secret mutation for the Gate Client. `errSecInteractionNotAllowed`
/// also arrives on an unlocked Mac when the Data Protection Keychain's key material is
/// unavailable, so name that case instead of returning a bare status code.
public func secretMutationFailureMessage(action: String, account: String, status: OSStatus) -> String {
    let prefix = "failed to \(action) secret \(account):"
    if status == errSecInteractionNotAllowed {
        return "\(prefix) the Keychain is unavailable (\(status), errSecInteractionNotAllowed). Approval was recorded, but the Keychain refused the operation. This happens while the Mac is locked, and occasionally on an unlocked Mac when Keychain key material is unavailable. Unlock the Mac and retry; if it is already unlocked, quit and reopen Automic Vault, or log out and back in, then retry."
    }
    guard let description = SecCopyErrorMessageString(status, nil) as String? else {
        return "\(prefix) \(status)"
    }
    return "\(prefix) \(description) (\(status))"
}

public struct SelectedSecretValues: Equatable, Sendable {
    private let values: [String: StoredSecretValue]

    package init(values: [String: StoredSecretValue]) {
        self.values = values
    }

    public var isEmpty: Bool { values.isEmpty }
    public var names: Set<String> { Set(values.keys) }
    public var sourceDisplayNames: [String: String] {
        values.mapValues { $0.source.displayName }
    }

    public func selecting(names: [String]) -> SelectedSecretValues {
        let requested = Set(names)
        return SelectedSecretValues(values: values.filter { requested.contains($0.key) })
    }

    public func contains(_ name: String) -> Bool {
        values[name] != nil
    }

    public func source(for name: String) -> StoredSecretValueSource? {
        values[name]?.source
    }

    func authorizationIdentity() -> [SelectedSecretValueSourceIdentity] {
        values.map {
            SelectedSecretValueSourceIdentity(name: $0.key, source: $0.value.source)
        }.sorted { lhs, rhs in
            if lhs.name != rhs.name { return lhs.name < rhs.name }
            return String(describing: lhs.source) < String(describing: rhs.source)
        }
    }

    func value(for name: String) -> StoredSecretValue? {
        values[name]
    }
}

struct SelectedSecretValueSourceIdentity: Hashable, Sendable {
    let name: String
    let source: StoredSecretValueSource
}

protocol SecretValueCustodyAdapter: Sendable {
    func repairPendingMutation() -> OSStatus
    func pendingMutationNames() -> Set<String>?
    func inventory(requiredNames: [String]) -> StoredSecretsLoad
    func load(_ value: StoredSecretValue) -> StoredSecretValueLoad
}

private struct KeychainSecretValueCustodyAdapter: SecretValueCustodyAdapter {
    func repairPendingMutation() -> OSStatus {
        resumePendingSecretMutation()
    }

    func pendingMutationNames() -> Set<String>? {
        MenubarHelperCore.pendingSecretMutationNames()
    }

    func inventory(requiredNames: [String]) -> StoredSecretsLoad {
        loadStoredSecretsForUseResult(requiredNames: requiredNames)
    }

    func load(_ value: StoredSecretValue) -> StoredSecretValueLoad {
        loadStoredSecretValue(value)
    }
}

public struct SecretValueCustody: Sendable {
    private let adapter: any SecretValueCustodyAdapter

    public init() {
        adapter = KeychainSecretValueCustodyAdapter()
    }

    init(adapter: any SecretValueCustodyAdapter) {
        self.adapter = adapter
    }

    public func bind(names: [String], cwd: String, globalOnly: Bool = false) throws -> SelectedSecretValues {
        guard !names.isEmpty else { return SelectedSecretValues(values: [:]) }
        let repairStatus = adapter.repairPendingMutation()
        if repairStatus != errSecSuccess {
            let pendingNames = adapter.pendingMutationNames()
            if pendingNames.map({ !Set(names).isDisjoint(with: $0) }) ?? true {
                throw SecretValueCustodyError.repairFailed(repairStatus)
            }
        }
        let secrets: [StoredSecret]
        switch adapter.inventory(requiredNames: names) {
        case .success(let inventory):
            secrets = inventory
        case .failure(let status):
            throw SecretValueCustodyError.inventoryUnavailable(status)
        }
        return SelectedSecretValues(
            values: try resolveStoredSecretValues(names: names, cwd: cwd, secrets: secrets, globalOnly: globalOnly)
        )
    }

    public func load(
        _ selected: SelectedSecretValues,
        names: [String],
        allowMissing: Bool = false
    ) throws -> [String: String] {
        var loaded: [String: String] = [:]
        for name in names {
            guard let value = selected.value(for: name) else {
                if allowMissing { continue }
                throw SecretValueCustodyError.secretMissing(name)
            }
            switch adapter.load(value) {
            case .success(let secret):
                guard !secret.isEmpty else {
                    throw SecretValueCustodyError.selectedValueEmpty(name)
                }
                loaded[name] = secret
            case .notFound:
                throw SecretValueCustodyError.selectedValueMissing(name)
            case .failure(let status):
                throw SecretValueCustodyError.selectedValueUnavailable(name, status)
            case .invalidUTF8:
                throw SecretValueCustodyError.selectedValueInvalidUTF8(name)
            }
        }
        return loaded
    }
}
