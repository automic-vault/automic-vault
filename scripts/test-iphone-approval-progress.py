#!/usr/bin/env python3
"""Run the real response methods with suspended authentication and relay delivery."""
from pathlib import Path
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] /
          "src/ios/ApprovalApp/ApprovalApp.swift").read_text()
methods = source[source.index("    private func respond(to request:"):
                 source.index("    private func subscriptionPermits(")]
methods += source[source.index("    func handleNotificationResponse("):
                  source.index("    private func connect() async")]
methods = methods.replace("private func", "func")
startup_state = source[source.index("    enum ConnectionState:"):
                       source.index("    static var biometricProtectionEnabled:")]
startup_state += source[source.index("    private(set) var isStarting"):
                        source.index("    private(set) var notificationPreferences")]
views = (Path(__file__).resolve().parents[1] /
         "src/ios/ApprovalApp/ApprovalViews.swift").read_text()
# Approval content must outrank the startup gate, which must outrank empty/setup UI.
assert views.index("if let request = notificationRequest") < views.index("else if let ticket")
assert views.index("else if !model.pending.isEmpty") < views.index("model.isStarting || subscription.state == .loading")
assert views.index("model.isStarting || subscription.state == .loading") < views.index("else if model.state == .setup")
history_visibility = views[views.index("    private var showsActivity:"):
                           views.index("    @ViewBuilder\n    private func destination")]
history_visibility = history_visibility.replace("private var", "var").replace("private enum", "enum")
assert 'guard let relay, let deviceToken, await updateNotificationSettings()' in source
assert '.onChange(of: scenePhase)' in views
# Exercise the actual notification navigation reset from another tab/deep route.
navigation_reset = views.split(
    '.onChange(of: model.notificationReviewSequence, initial: true) { _, sequence in', 1
)[1].split('\n        }', 1)[0]
navigation_types = views[views.index('private enum ApprovalRoute:'):
                         views.index('struct ApprovalRootView:')].replace('private enum', 'enum')

notification_methods = source[source.index('    private func updateNotificationSettings()'):source.index('    func enable() async')]
fixture = r'''
import Foundation

enum UNAuthorizationStatus { case authorized, provisional, denied, notDetermined, ephemeral }
enum UNNotificationSetting { case enabled, disabled }
@MainActor final class UNUserNotificationCenter {
    static let shared = UNUserNotificationCenter()
    static func current() -> UNUserNotificationCenter { shared }
    var status = UNAuthorizationStatus.authorized
    var alerts = UNNotificationSetting.enabled
    struct Settings {
        let authorizationStatus: UNAuthorizationStatus
        let alertSetting: UNNotificationSetting
    }
    func notificationSettings() async -> Settings {
        Settings(authorizationStatus: status, alertSetting: alerts)
    }
}
@MainActor final class UIApplication {
    static let shared = UIApplication()
    var registrations = 0
    func registerForRemoteNotifications() { registrations += 1 }
}

enum UIBackgroundFetchResult { case noData, newData }
struct ApprovalNotificationIdentity { let requestID: UUID }
enum PhoneApprovalOutcome {
    case approved, denied, temporaryWriteAccess, temporaryDenial
    var isDenial: Bool { self == .denied || self == .temporaryDenial }
}
struct PhoneApprovalRequest { let id = UUID() }
struct PhoneApprovalTicket {
    let requestID: UUID
    let requestDigest = "digest"
    var requiresFullReview = false
    var canceled = false
}
let UNNotificationDefaultActionIdentifier = "default"
struct UNNotificationResponse {
    let actionIdentifier: String
    let notification = Notification()
    struct Notification { let request = Request() }
    struct Request { let content = Content() }
    struct Content { let userInfo: [AnyHashable: Any] = [:] }
}
struct PhoneApprovalResponse {
    init(request: PhoneApprovalRequest, outcome: PhoneApprovalOutcome, deviceID: String) throws {}
    init(requestID: UUID, requestDigest: String, outcome: PhoneApprovalOutcome, deviceID: String) throws {}
}
struct PhoneApprovalActivity {
    init?(canceled ticket: PhoneApprovalTicket) { if !ticket.canceled { return nil } }
    init(request: PhoneApprovalRequest, outcome: PhoneApprovalOutcome) {}
    init(ticket: PhoneApprovalTicket, outcome: PhoneApprovalOutcome) {}
}
enum ApprovalRelayClientError: Error { case disconnected }
enum Message { case response(PhoneApprovalResponse), sync }
@MainActor final class Relay {
    func notificationIdentity(for requestID: UUID) -> ApprovalNotificationIdentity { .init(requestID: requestID) }
    var sends = 0
    var fails = false
    var onSend: () async -> Void = {}
    func send(_ message: Message) async throws {
        sends += 1
        await onSend()
        if fails { throw ApprovalRelayClientError.disconnected }
    }
}
@MainActor final class Model {
STARTUP_STATE
    var started = true
NOTIFICATION_METHODS
    func setConnectionState(_ value: ConnectionState) { state = value }
    var notificationReviewTicket: PhoneApprovalTicket?
    var notificationReviewRequestID: UUID?
    var notificationReviewSequence: UInt64 = 0
    var incomingTicket: PhoneApprovalTicket?
    var onConnect: () -> Void = {}
    func ticket(from info: [AnyHashable: Any]) async -> (PhoneApprovalTicket, ApprovalNotificationIdentity)? {
        incomingTicket.map { ($0, .init(requestID: $0.requestID)) }
    }
    var respondingRequestIDs: Set<UUID> = []
    var pending: [PhoneApprovalRequest] = []
    var biometricProtectionEnabled = true
    var authenticates = true
    var subscribed = true
    var authentications = 0
    var onAuthenticate: () async -> Void = {}
    var relay: Relay? = Relay()
    var errorMessage: String?
    let deviceID = "fixture"
    func authenticateBiometrically() async -> Bool {
        authentications += 1
        await onAuthenticate()
        return authenticates
    }
    func subscriptionPermits(_ outcome: PhoneApprovalOutcome) async -> Bool {
        outcome.isDenial || subscribed
    }
    func connect() async { onConnect() }
    func recordActivity(_ item: PhoneApprovalActivity) {}
    var removed: [UUID] = []
    func removeDeliveredNotifications(for identity: ApprovalNotificationIdentity) async {
        removed.append(identity.requestID)
    }
METHODS
}
@MainActor struct HistoryVisibility {
    let model: Model
    var subscription = Subscription()
    struct Subscription {
        enum State { case active, inactive, loading }
        var state = State.active
    }
HISTORY_VISIBILITY
}
NAVIGATION_TYPES
struct NavigationReview {
    var selectedTab = ApprovalTab.settings
    var path: [ApprovalRoute] = [.history(UUID())]
    var showingSubscription = true
    var keepsPendingListVisible = true
    mutating func receive(sequence: UInt64) {
NAVIGATION_RESET
    }
}
@main struct Check {
    @MainActor static func main() async {
        var navigation = NavigationReview()
        navigation.receive(sequence: 0)
        assert(navigation.selectedTab == .settings && navigation.path.count == 1)
        assert(navigation.showingSubscription && navigation.keepsPendingListVisible)
        navigation.receive(sequence: 1)
        assert(navigation.selectedTab == .requests && navigation.path.isEmpty)
        assert(!navigation.showingSubscription && !navigation.keepsPendingListVisible)
        let permissions = Model()
        let center = UNUserNotificationCenter.shared
        for status in [UNAuthorizationStatus.denied, .notDetermined, .ephemeral] {
            center.status = status
            await permissions.refreshNotificationSettings()
            assert(permissions.notificationsAreOff)
            assert(permissions.notificationAuthorizationStatus == status)
            var view = HistoryVisibility(model: permissions)
            assert(view.notificationRecovery == (status == .notDetermined ? .request : .settings))
            view.subscription.state = .inactive
            assert(view.notificationRecovery == nil)
            view.subscription.state = .loading
            assert(view.notificationRecovery == nil)
            assert(UIApplication.shared.registrations == 0)
        }
        var permissionConnects = 0
        permissions.onConnect = { permissionConnects += 1 }
        for status in [UNAuthorizationStatus.authorized, .provisional] {
            center.status = status
            await permissions.refreshNotificationSettings()
            assert(!permissions.notificationsAreOff)
            assert(HistoryVisibility(model: permissions).notificationRecovery == nil)
        }
        assert(permissionConnects == 2)
        assert(UIApplication.shared.registrations == 2)
        permissions.setConnectionState(.connected)
        center.alerts = .disabled
        await permissions.refreshNotificationSettings()
        assert(permissions.notificationsAreOff) // Relay health does not hide disabled alerts.
        assert(permissionConnects == 2)
        assert(HistoryVisibility(model: permissions).notificationRecovery == .settings)
        center.status = .denied
        await permissions.refreshNotificationSettings()
        assert(permissions.notificationsAreOff)
        assert(UIApplication.shared.registrations == 3)
        assert(permissions.state == .connected) // Pending Approvals remain accessible.
        for resolved in [Model.ConnectionState.setup, .connected,
                         .unavailable("failure"), .reconnecting("offline")] {
            let startup = Model()
            assert(startup.isStarting)
            assert(HistoryVisibility(model: startup).showsActivity)
            startup.setConnectionState(.connecting)
            assert(startup.isStarting)
            startup.setConnectionState(resolved)
            assert(!startup.isStarting)
            startup.setConnectionState(.connecting)
            assert(!startup.isStarting) // Subsequent retries never restart the gate.
            let history = HistoryVisibility(model: startup)
            assert(history.showsActivity) // Reconnecting must keep the same history screen.
            for state in [Model.ConnectionState.connected, .reconnecting("offline"), .unavailable("failed")] {
                startup.setConnectionState(state)
                assert(history.showsActivity)
            }
            startup.setConnectionState(.setup)
            assert(!history.showsActivity)
        }
        for usesTicket in [false, true] {
            for outcome in [PhoneApprovalOutcome.approved, .temporaryWriteAccess, .denied, .temporaryDenial] {
                let model = Model()
                let request = PhoneApprovalRequest()
                let ticket = PhoneApprovalTicket(requestID: request.id)
                model.pending = [request]
                if outcome.isDenial {
                    model.authenticates = false
                    model.subscribed = false
                }
                let respond: () async -> Void = {
                    if usesTicket { await model.respond(to: ticket, outcome: outcome) }
                    else { await model.respond(to: request, outcome: outcome) }
                }
                let checkBusy: () async -> Void = {
                    assert(model.respondingRequestIDs == [request.id])
                    // Reentrant taps and notification actions cannot send competing responses.
                    await model.respond(to: request, outcome: .approved)
                    await model.respond(to: ticket, outcome: .denied)
                    assert(model.respondingRequestIDs == [request.id])
                }
                model.onAuthenticate = checkBusy
                model.relay!.onSend = checkBusy
                model.relay!.fails = true
                await respond()
                assert(model.respondingRequestIDs.isEmpty)
                assert(model.pending.count == 1 && model.errorMessage != nil)
                assert(model.removed.isEmpty)
                assert(model.relay!.sends == 1)
                assert(model.authentications == (outcome.isDenial ? 0 : 1))

                // Failed delivery clears busy state and allows retry.
                model.relay!.fails = false
                await respond()
                assert(model.respondingRequestIDs.isEmpty && model.pending.isEmpty)
                assert(model.removed == [request.id])
                assert(model.relay!.sends == 2)

                // Canceled authentication and unavailable subscriptions fail closed.
                if !outcome.isDenial {
                    model.pending = [request]
                    model.authenticates = false
                    await respond()
                    assert(model.respondingRequestIDs.isEmpty && model.pending.count == 1)
                    model.authenticates = true
                    model.subscribed = false
                    await respond()
                    assert(model.respondingRequestIDs.isEmpty && model.pending.count == 1)
                    assert(model.relay!.sends == 2)
                }
            }
        }
        let model = Model()
        model.relay = nil
        let id = UUID()
        model.incomingTicket = PhoneApprovalTicket(requestID: id, requiresFullReview: true)
        var connects = 0
        model.onConnect = {
            connects += 1
            // Authenticated summary and routing must be ready before any relay wait.
            assert(model.notificationReviewTicket?.requestID == id)
            assert(model.notificationReviewRequestID == id)
            assert(model.notificationReviewSequence > 0)
            assert(model.isStarting) // Notification review bypasses unresolved startup.
        }
        for action in ["AV_REVIEW", UNNotificationDefaultActionIdentifier] {
            await model.handleNotificationResponse(.init(actionIdentifier: action))
        }
        assert(connects == 2 && model.notificationReviewSequence == 2)
        model.dismissNotificationReview()
        assert(model.notificationReviewTicket == nil && model.notificationReviewRequestID == nil)
        model.incomingTicket = nil
        await model.handleNotificationResponse(.init(actionIdentifier: "AV_REVIEW"))
        assert(model.notificationReviewTicket == nil && connects == 2)
        model.incomingTicket = PhoneApprovalTicket(requestID: id, canceled: true)
        await model.handleNotificationResponse(.init(actionIdentifier: "AV_REVIEW"))
        assert(model.notificationReviewTicket == nil && connects == 2)
        assert(model.removed == [id])
        let offline = Model()
        offline.relay = nil
        let first = PhoneApprovalRequest()
        let second = PhoneApprovalRequest()
        offline.pending = [first, second]
        let unknown = await offline.handleBackgroundNotification([:])
        assert(unknown == .noData && offline.removed.isEmpty)
        offline.incomingTicket = PhoneApprovalTicket(requestID: first.id, canceled: true)
        let canceled = await offline.handleBackgroundNotification([:])
        assert(canceled == .newData && offline.removed == [first.id])
        assert(offline.pending.map(\.id) == [second.id])
        print("iPhone approval progress and notification routing checks passed")
    }
}
'''.replace("NOTIFICATION_METHODS", notification_methods).replace("METHODS", methods).replace("STARTUP_STATE", startup_state).replace("HISTORY_VISIBILITY", history_visibility).replace("NAVIGATION_TYPES", navigation_types).replace("NAVIGATION_RESET", navigation_reset)
with tempfile.TemporaryDirectory(prefix="av-approval-progress-") as directory:
    path = Path(directory)
    (path / "check.swift").write_text(fixture)
    subprocess.run(["xcrun", "swiftc", "-swift-version", "6", "-parse-as-library",
                    str(path / "check.swift"), "-o", str(path / "check")], check=True)
    subprocess.run([str(path / "check")], check=True, timeout=30)
