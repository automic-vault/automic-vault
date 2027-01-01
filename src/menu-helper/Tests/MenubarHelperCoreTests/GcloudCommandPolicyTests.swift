import Testing
@testable import MenubarHelperCore

@Test func gcloudInventoryRequiresAnExactReviewedForm() {
    let inventory = [
        "projects list", "projects describe demo", "compute instances list --format=value(name)", "compute zones list",
        "compute regions list", "compute networks list", "compute networks subnets list",
        "iam service-accounts list", "storage buckets list", "run services list --format value(name)", "functions list --format=value(name)",
        "container clusters list --format value(name)", "services list", "secrets list", "secrets versions list api-key",
        "projects list --limit=5 --format value(projectId)", "compute regions list --format=json",
        "compute instances list --project=demo --limit 10 --format=value(name)", "run services list --format=value(name) --region us-central1",
        "iam service-accounts list --project demo --limit 5", "services list --page-size=10 --format yaml",
    ]
    for command in inventory {
        let args = command.split(separator: " ").map(String.init)
        #expect(gcloudRequestClassification(args) == .readOnly)
        #expect(gcloudRequestClassification(args + ["--future"]) == .unknown)
        #expect(gcloudRequestClassification(args + ["--", "delete"]) == .unknown)
    }
}

@Test func gcloudWritesAndCredentialOutputsRequireDistinctPermissions() {
    for command in [
        "auth revoke", "projects create demo", "projects delete demo", "services enable example.com",
        "services disable example.com", "secrets delete demo",
    ] {
        let risk = gcloudRequestClassification(command.split(separator: " ").map(String.init))
        #expect(risk == .mutating)
        #expect(!SecretGateProtection.readOnly.allows(risk))
        #expect(SecretGateProtection.fullExceptSecretDumps.allows(risk))
    }
    for command in [
        "services api-keys get-key-string 1234", "auth print-access-token", "auth print-identity-token",
        "secrets versions access latest --secret demo", "secrets versions access 2 --secret demo",
        "container clusters get-credentials demo --region us-central1",
        "container clusters get-credentials demo --zone us-central1-a",
    ] {
        let risk = gcloudRequestClassification(command.split(separator: " ").map(String.init))
        #expect(risk == .secretDump)
        #expect(!SecretGateProtection.fullExceptSecretDumps.allows(risk))
    }
}

@Test func gcloudUnreviewedFormsCannotInheritAccess() {
    for command in [
        "", "projects", "new-service list", "alpha projects list", "beta projects list", "preview projects list",
        "--project=demo projects list", "projects --project demo list", "projects list --", "projects list --limit",
        "projects list --limit=lots", "projects list --limit 2 --limit=3", "projects list --format=",
        "projects list --project --format=json", "projects list --account=other", "projects list --configuration=x",
        "projects list --flags-file=settings", "projects list --impersonate-service-account=other",
        "projects list --log-http", "projects list --format value(other)", "compute instances list --format=json",
        "iam service-accounts list --page-size 10", "projects describe --help", "projects describe a/b",
        "compute instances describe vm", "functions describe fn", "run services describe app", "logging read",
        "compute instances start vm --zone us-central1-a", "compute instances stop vm --zone us-central1-a",
        "storage cat gs://bucket/file", "compute ssh host", "compute instances start vm --zone --quiet",
        "secrets versions access latest --secret demo --out-file=x", "services api-keys get-key-string 1234 --format=json",
    ] {
        let risk = gcloudRequestClassification(command.split(separator: " ").map(String.init))
        #expect(risk == .unknown, "Unexpected classification for \(command)")
        #expect(!SecretGateProtection.fullIncludingSecretDumps.allows(risk))
    }
    #expect(gcloudRequestClassification(["projects", "list", "--project", ""]) == .unknown)
    #expect(gcloudRequestClassification(["projects", "list --limit=1"]) == .unknown)
}

@Test func gcloudWorkloadListsCannotInheritConfiguredOutputFormats() {
    for path in ["compute instances list", "run services list", "functions list", "container clusters list"] {
        let args = path.split(separator: " ").map(String.init)
        for suffix in [[], ["--format=json"], ["--format", "value(metadata)"],
                       ["--format=value(name)", "--format=json"], ["--format=json", "--format=value(name)"]] {
            #expect(gcloudRequestClassification(args + suffix) == .unknown)
        }
        #expect(gcloudRequestClassification(args + ["--format=value(name)"]) == .readOnly)
    }
    #expect(gcloudRequestClassification(["compute", "instances", "list", "--limit=1"]) == .unknown)
    #expect(gcloudRequestClassification(["run", "services", "list", "--region=us-central1"]) == .unknown)
}
