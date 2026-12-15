import Foundation

/// Presentation evidence only. A different path can also be an intentional absolute
/// selection. The Mac receives the selected Target, not the invoking shell's PATH.
package struct ApprovalTargetObservation: Equatable {
    package let launcherRequirement: String
    package let path: String
    package let resolvedPath: String
    package let team: String?

    package init(launcherRequirement: String, path: String, team: String?) {
        self.launcherRequirement = launcherRequirement
        self.path = path
        resolvedPath = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        self.team = team
    }

    package var writableLocations: [String] {
        var locations = [String]()
        var seen = Set<Data>()
        for file in [path, resolvedPath] {
            if seen.insert(Data(file.utf8)).inserted, FileManager.default.isWritableFile(atPath: file) {
                locations.append(file)
            }
            // A read-only installation may still sit inside a writable directory.
            // Show the nearest such directory on each path to bound the warning.
            var directory = (file as NSString).deletingLastPathComponent
            while !directory.isEmpty {
                guard seen.insert(Data(directory.utf8)).inserted else { break }
                if FileManager.default.isWritableFile(atPath: directory) {
                    locations.append(directory)
                    break
                }
                let parent = (directory as NSString).deletingLastPathComponent
                guard parent != directory else { break }
                directory = parent
            }
        }
        return locations
    }

    fileprivate func sameScope(as other: Self) -> Bool {
        launcherRequirement.utf8.elementsEqual(other.launcherRequirement.utf8)
            && (path as NSString).lastPathComponent.utf8.elementsEqual((other.path as NSString).lastPathComponent.utf8)
    }
}

/// Limited to the most recent explicit Approval per Launcher and executable
/// name during this run. Never update from automatic decisions or mere sightings.
package struct ApprovalTargetComparisons {
    private var recent: [ApprovalTargetObservation] = []

    package init() {}

    package mutating func rememberApproval(_ target: ApprovalTargetObservation) {
        guard !target.launcherRequirement.isEmpty else { return }
        recent.removeAll { $0.sameScope(as: target) }
        if recent.count >= 32 { recent.removeFirst() }
        recent.append(target)
    }

    package func changes(for target: ApprovalTargetObservation) -> [String] {
        guard let previous = recent.first(where: { $0.sameScope(as: target) }) else { return [] }
        var changes = [String]()
        if !previous.path.utf8.elementsEqual(target.path.utf8)
            || !previous.resolvedPath.utf8.elementsEqual(target.resolvedPath.utf8) {
            changes.append("The location differs from the last Approval for this executable name and Launcher in this session.")
        }
        if let team = target.team, let prior = previous.team, team != prior {
            changes.append("The signing team differs from the last Approval for this executable name and Launcher in this session.")
        }
        return changes
    }
}
