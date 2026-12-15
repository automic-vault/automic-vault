import Foundation
import os

/// Debug events share a Mac-local nonce, independent of History and relay identifiers.
/// Keep payloads closed over fixed event names. Never log the request or error text.
struct ApprovalTiming: Sendable {
    enum Event: String {
        case automaticApproval, reusedApproval, reusedDenial, temporaryGrant
        case queued, queueCanceled, launcherDenied, reevaluated, macPresented, requestCanceled, presentationAborted
        case phoneQueued, phonePublishStarted, phoneRelayAccepted, phonePublishFailed, phoneSetupFailed
    }

    private static let logger = Logger(subsystem: "com.automicvault.av2.approval", category: "timing")
    private let nonce = UUID()

    func record(_ event: Event) {
        Self.logger.debug("\(nonce.uuidString, privacy: .public) \(event.rawValue, privacy: .public)")
    }

    func resolved(_ decision: ApprovalDecision, source: ApprovalDecisionSource) {
        Self.logger.debug("\(nonce.uuidString, privacy: .public) resolved \(decision.rawValue, privacy: .public) via \(source.rawValue, privacy: .public)")
    }
}
