import Foundation
import Testing
@testable import MenubarHelperCore

@Test func targetChangesRequireComparableExplicitApproval() {
    var comparisons = ApprovalTargetComparisons()
    let original = ApprovalTargetObservation(launcherRequirement: "A", path: "/usr/bin/tool", team: "TEAM")
    let moved = ApprovalTargetObservation(launcherRequirement: "A", path: "/tmp/tool", team: "TEAM")
    #expect(comparisons.changes(for: moved).isEmpty)
    comparisons.rememberApproval(original)
    #expect(comparisons.changes(for: original).isEmpty)
    #expect(comparisons.changes(for: moved).count == 1)
    #expect(comparisons.changes(for: moved).count == 1)
    #expect(comparisons.changes(for: .init(launcherRequirement: "B", path: moved.path, team: "OTHER")).isEmpty)
    #expect(comparisons.changes(for: .init(launcherRequirement: "A", path: original.path, team: "OTHER")).first?.contains("signing team") == true)
    #expect(comparisons.changes(for: .init(launcherRequirement: "A", path: original.path, team: nil)).isEmpty)
    comparisons.rememberApproval(moved)
    #expect(comparisons.changes(for: moved).isEmpty)
}

@Test func targetWritableLocationRemainsVisibleAfterApprovalAndLinkChange() throws {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? fm.removeItem(at: dir) }
    let link = dir.appendingPathComponent("tool")
    try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "/bin/sh")
    let initial = ApprovalTargetObservation(launcherRequirement: "A", path: link.path, team: nil)
    var comparisons = ApprovalTargetComparisons()
    comparisons.rememberApproval(initial)
    #expect(initial.writableLocations.contains(dir.path))
    try fm.removeItem(at: link)
    try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "/bin/zsh")
    let changed = ApprovalTargetObservation(launcherRequirement: "A", path: link.path, team: nil)
    #expect(comparisons.changes(for: changed).count == 1)
    #expect(changed.writableLocations.contains(dir.path))
}

@Test func targetReadOnlyDirectoryCanHaveWritableAncestor() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let bin = root.appendingPathComponent("bin")
    try fm.createDirectory(at: bin, withIntermediateDirectories: true)
    defer {
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: bin.path)
        try? fm.removeItem(at: root)
    }
    let file = bin.appendingPathComponent("tool")
    try Data().write(to: file)
    try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: file.path)
    try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: bin.path)
    guard !fm.isWritableFile(atPath: bin.path) else { return }
    let target = ApprovalTargetObservation(launcherRequirement: "A", path: file.path, team: nil)
    #expect(target.writableLocations.contains(root.path))
}
