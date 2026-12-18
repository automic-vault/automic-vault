import Foundation
import Testing
@testable import MenubarHelperCore

@Test func scwOperationClassification() {
    let id = "11111111-1111-1111-1111-111111111111"
    func classify(_ args: [String]) -> SecretGateRequestClassification {
        genericSecretGateRequestClassification(gateID: "scw", arguments: args)
    }
    let server = ["instance", "server"]
    #expect(classify(server + ["list"]) == .readOnly)
    #expect(classify(server + ["get", id, "zone=fr-par-1"]) == .readOnly)
    #expect(classify(server + ["delete", id]) == .mutating)
    for args in [[], ["--help"], ["version"], ["config", "get"], ["init"], ["plugin"],
                 ["--profile", "instance", "server", "list"], server + ["delete"],
                 server + ["list", "--debug"], server + ["list", "--"], server + ["future"],
                 server + ["get", "@file"], server + ["list", "zone=invalid"]] {
        #expect(classify(args) == .unknown)
    }
}

@Test func scwBinaryIntegrity() throws {
    #expect(!scwReleaseBinaryValid(path: "/usr/bin/true"))
    guard let path = ProcessInfo.processInfo.environment["AV_SCW_BINARY_FIXTURE"] else { return }
    #expect(scwReleaseBinaryValid(path: path))
    let copy = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.copyItem(atPath: path, toPath: copy.path)
    defer { try? FileManager.default.removeItem(at: copy) }
    let file = try FileHandle(forWritingTo: copy)
    try file.write(contentsOf: Data([0]))
    try file.close()
    #expect(!scwReleaseBinaryValid(path: copy.path))
}
