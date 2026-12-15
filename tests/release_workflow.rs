use std::process::Command;

const RELEASE_WORKFLOW: &str = include_str!("../.github/workflows/release.yml");
const CI_WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");
const CARGO_MANIFEST: &str = include_str!("../Cargo.toml");
const BUILD_SCRIPT: &str = include_str!("../scripts/build.sh");
const PUBLISH_SCRIPT: &str = include_str!("../scripts/publish.sh");
const HARDENER_SMOKE_SCRIPT: &str = include_str!("../scripts/smoke-test-hardeners.sh");
const NOTARIZE_SCRIPT: &str = include_str!("../scripts/build-notarize-dmg.sh");
const BUILD_SCANNER_SCRIPT: &str = include_str!("../scripts/build-scanner.sh");
const INSTALL_SCRIPT: &str = include_str!("../scripts/dist/install.sh");
const SCANNER_SCRIPT: &str = include_str!("../scripts/dist/scanner.sh");
const PROXY_HELPER_ENTITLEMENTS: &str =
    include_str!("../src/menu-helper/Resources/ProxyHelper.entitlements");
const MENU_HELPER_INFO_PLIST: &str = include_str!("../src/menu-helper/Info.plist");
const ACCENT_COLOR: &str =
    include_str!("../src/menu-helper/Resources/Assets.xcassets/AccentColor.colorset/Contents.json");
const SECRET_PROXY: &str =
    include_str!("../src/menu-helper/Sources/MenubarHelper/SecretProxy.swift");
const MENU_HELPER_SELF_CHECKS: &str = include_str!("../scripts/test-menu-helper-self-checks.sh");

#[test]
fn ci_tests_optimized_and_executable_boundaries() {
    assert!(CARGO_MANIFEST.contains("[profile.test-release]"));
    assert!(CARGO_MANIFEST.contains("inherits = \"release\""));
    assert!(CARGO_MANIFEST.contains("debug-assertions = true"));
    assert!(
        CI_WORKFLOW
            .contains("cargo test --profile test-release --all-targets --all-features --locked")
    );
    assert!(CI_WORKFLOW.contains("scripts/test-menu-helper-self-checks.sh"));
    assert!(CI_WORKFLOW.contains("scripts/test-varlock-plugin-helper.sh"));
}

#[test]
fn signed_release_exercises_keychain_custody() {
    assert!(MENU_HELPER_SELF_CHECKS.contains("--self-check-keychain-persistence"));
    assert!(RELEASE_WORKFLOW.contains("scripts/test-menu-helper-self-checks.sh --signed"));
    assert!(
        RELEASE_WORKFLOW
            .contains("target/swift/Automic Vault.app/Contents/MacOS/AutomicVaultMenubar")
    );
}

#[test]
fn release_workflow_binds_the_dmg_to_reviewed_source() {
    assert!(RELEASE_WORKFLOW.contains("workflow_dispatch:"));
    assert!(RELEASE_WORKFLOW.contains("commit:"));
    assert!(RELEASE_WORKFLOW.contains("notes:"));
    assert!(RELEASE_WORKFLOW.contains("Release notes must not be empty."));
    assert!(RELEASE_WORKFLOW.contains("refs/heads/*"));
    assert!(RELEASE_WORKFLOW.contains("release_branch\" != \"main"));
    assert!(RELEASE_WORKFLOW.contains("^v[0-9]+\\.[0-9]+$"));
    assert!(RELEASE_WORKFLOW.contains("does not belong to maintenance branch"));
    assert!(RELEASE_WORKFLOW.contains("IMMUTABLE_RELEASES_ENABLED"));
    assert!(RELEASE_WORKFLOW.contains("--target \"$GITHUB_SHA\""));
    assert!(RELEASE_WORKFLOW.contains("targetCommitish"));
    assert!(RELEASE_WORKFLOW.contains("actions/attest@f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6"));
    assert_eq!(RELEASE_WORKFLOW.matches("uses: actions/attest@").count(), 2);
    assert!(!RELEASE_WORKFLOW.contains("Isotope-darwin-arm64.tgz"));
    assert!(!RELEASE_WORKFLOW.contains("cosign-installer"));
    assert!(RELEASE_WORKFLOW.contains("sbom-path:"));
    assert!(RELEASE_WORKFLOW.contains("SHA256SUMS"));
    assert!(RELEASE_WORKFLOW.contains("RUST_TOOLCHAIN: 1.96.0"));
    assert!(RELEASE_WORKFLOW.contains("syft-version: v1.49.0"));
    assert!(
        RELEASE_WORKFLOW
            .contains("c50d2bc97c3d6292642bac55f530d247eaf4bf65ee605f26b4caf339383e381c")
    );
}

#[test]
fn release_sbom_generation_is_isolated_from_signing() {
    let (inventory, signing) = RELEASE_WORKFLOW.split_once("\n  release:\n").unwrap();
    assert!(inventory.contains("permissions:\n      contents: read\n    steps:"));
    assert!(!inventory.contains("environment: release"));
    assert!(!inventory.contains("secrets."));
    assert!(inventory.contains("sbom-attest generate --package av --locked"));
    assert!(inventory.contains("uses: anchore/sbom-action@"));
    assert!(inventory.contains("python3 scripts/test-release-sbom.py"));
    assert!(signing.contains("needs: sbom"));
    assert!(signing.contains("- *download-inventory"));
    assert!(signing.contains("- *verify-inventory"));
    assert!(!signing.contains("sbom-attest"));
    assert!(!signing.contains("anchore/sbom-action"));
}

#[test]
fn release_assets_are_immutable_and_never_replaced() {
    assert!(RELEASE_WORKFLOW.contains("--draft"));
    assert!(PUBLISH_SCRIPT.contains(".immutable"));
    assert!(RELEASE_WORKFLOW.contains("Release $VERSION already exists; publish a new version."));
    assert!(!RELEASE_WORKFLOW.contains("--clobber"));
    assert!(!BUILD_SCRIPT.contains("--publish"));
    assert!(!BUILD_SCRIPT.contains("--clobber"));
    assert!(!PUBLISH_SCRIPT.contains("--clobber"));
    assert!(!PUBLISH_SCRIPT.contains("gh release create"));
    assert!(!RELEASE_WORKFLOW.contains("SCANNER_NAME"));
    assert!(!RELEASE_WORKFLOW.contains("scanner.tgz"));
}

#[test]
fn published_release_cannot_resume_publication() {
    let body = PUBLISH_SCRIPT
        .split_once("check_requested_release() {")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    let script = format!(
        "set -euo pipefail\ncheck_requested_release() {{{body}\n}}\n\
         REQUESTED_VERSION=4.9.0\nCURRENT_VERSION=4.9.0\nFINISH_PUBLISHED=$FINISH_PUBLISHED_INPUT\nREPOSITORY=automic-vault/automic-vault\n\
         gh() {{ [[ $GH_FAIL != 1 ]] || return 1; printf '%s\\n' \"$GH_RELEASE_INFO\"; }}\n\
         check_requested_release\nprintf 'resumed=%s\\n' \"${{RESUMED_DRAFT:-0}}\""
    );
    for (release_info, gh_fail, finishing, expected_status, expected_text) in [
        ("false\ttrue\thead\turl", "0", "0", 64, "already published"),
        ("false\tfalse\thead\turl", "0", "0", 64, "already published"),
        ("true\tfalse\thead\turl", "0", "0", 0, "resumed=1"),
        ("", "0", "0", 0, "resumed=0"),
        ("", "1", "0", 1, "cannot check GitHub releases"),
        ("", "0", "1", 64, "does not exist"),
        ("true\tfalse\thead\turl", "0", "1", 64, "still a draft"),
        ("false\tfalse\thead\turl", "0", "1", 64, "immutable release"),
    ] {
        let output = Command::new("bash")
            .arg("-c")
            .arg(&script)
            .env("GH_RELEASE_INFO", release_info)
            .env("GH_FAIL", gh_fail)
            .env("FINISH_PUBLISHED_INPUT", finishing)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected_status));
        assert!(
            String::from_utf8_lossy(&[output.stdout, output.stderr].concat())
                .contains(expected_text),
            "expected {expected_text} for {release_info:?}"
        );
    }
}

#[test]
fn release_builds_are_actions_only_and_fail_closed() {
    assert!(BUILD_SCRIPT.starts_with("#!/bin/bash\n"));
    assert!(!BUILD_SCRIPT.contains("av inject"));
    assert!(PUBLISH_SCRIPT.starts_with(
        "#!/opt/bru/bin/bru run -- /bin/bash\n\
# --- irnbru\n\
# policies:\n\
#   gh: write\n\
#   aws: write\n\
#   gpg-signing: local-write\n\
#   git-ssh: write\n\
# ---\n"
    ));
    assert!(!PUBLISH_SCRIPT.contains("APPLE_PASSWORD"));
    assert!(PUBLISH_SCRIPT.contains("dirname \"${AV_SCRIPT_PATH:-$0}\""));
    assert!(PUBLISH_SCRIPT.contains("Determining release metadata with Codex"));
    assert!(PUBLISH_SCRIPT.contains(
        "Breaking changes confined to the deprecated Homebrew stub have at most minor impact"
    ));
    assert!(PUBLISH_SCRIPT.contains("internalVersionReview"));
    assert!(PUBLISH_SCRIPT.contains("INSTALL_REVISION in src/cli/mod.rs"));
    assert!(PUBLISH_SCRIPT.contains("STUB_VERSION in src/isotopes/hardeners/homebrew.rs"));
    assert!(PUBLISH_SCRIPT.contains("MARKER update in src/brew_stub/main.rs"));
    assert!(PUBLISH_SCRIPT.contains("bumps-required)"));
    assert!(PUBLISH_SCRIPT.contains("exit 64"));
    assert!(PUBLISH_SCRIPT.contains("update_internal_versions \"$INTERNAL_VERSION_METADATA\""));
    assert!(PUBLISH_SCRIPT.contains("next != current + 1"));
    assert!(PUBLISH_SCRIPT.contains("ls-files --error-unmatch"));
    assert!(PUBLISH_SCRIPT.contains("Homebrew stub marker assignment"));
    assert!(PUBLISH_SCRIPT.contains("--sandbox read-only"));
    assert!(PUBLISH_SCRIPT.contains("approval_policy=\\\"never\\\""));
    assert!(PUBLISH_SCRIPT.contains("shell_environment_policy.inherit=\\\"none\\\""));
    assert!(PUBLISH_SCRIPT.contains("git -C \"$ROOT\" commit -m \"Release $VERSION\""));
    assert!(PUBLISH_SCRIPT.contains("RESUME_RELEASE=1"));
    assert!(PUBLISH_SCRIPT.contains("retry with: $0 --version $VERSION"));
    assert!(PUBLISH_SCRIPT.contains("-f notes=\"$(<\"$RELEASE_NOTES\")\""));
    assert!(
        PUBLISH_SCRIPT
            .contains("APP_VERSION=\"$previous_version\" \"$ROOT/scripts/build.sh\" --wmo")
    );
    assert!(RELEASE_WORKFLOW.contains("--notes-file \"$notes\""));
    assert!(!RELEASE_WORKFLOW.contains("--generate-notes"));
    assert!(RELEASE_WORKFLOW.contains(
        "run: /bin/bash scripts/build.sh --release-artifact --wmo --version \"$VERSION\""
    ));
    assert!(BUILD_SCRIPT.contains("--release-artifact"));
    assert!(BUILD_SCRIPT.contains("release artifacts may only be built by GitHub Actions"));
    assert!(BUILD_SCRIPT.contains("release checkout does not match GITHUB_SHA"));
    assert!(BUILD_SCRIPT.contains("cargo build --release --locked"));
    assert!(BUILD_SCRIPT.contains("--disable-automatic-resolution"));
    assert_eq!(
        BUILD_SCRIPT
            .matches("swift build \"${swift_build_args[@]}\"")
            .count(),
        2
    );
    assert!(
        BUILD_SCRIPT
            .contains("cp \"$SWIFT_BIN/AutomicVaultMenubar\" \"$MACOS/AutomicVaultMenubar\"")
    );
    assert!(BUILD_SCRIPT.contains("--arch arm64"));
    assert!(BUILD_SCRIPT.contains("-no-whole-module-optimization"));
    assert!(BUILD_SCRIPT.contains("--universal is for local builds only"));
    assert!(BUILD_SCRIPT.contains("--target x86_64-apple-darwin"));
    assert!(BUILD_SCRIPT.contains("lipo -verify_arch arm64 x86_64"));
    assert!(
        BUILD_SCRIPT.find("lipo -create").unwrap()
            < BUILD_SCRIPT
                .find("--identifier com.automicvault.av ")
                .unwrap()
    );
    assert!(BUILD_SCRIPT.contains(
        "ditto \"$SWIFT_BIN/AppUpdater_AppUpdater.bundle\" \"$RESOURCES/AppUpdater_AppUpdater.bundle\""
    ));
    assert!(BUILD_SCRIPT.contains("requires a Developer ID Application identity"));
    assert!(BUILD_SCRIPT.contains("requires the Developer ID provisioning profile"));
    assert!(!BUILD_SCRIPT.contains("build-scanner.sh"));
    assert!(NOTARIZE_SCRIPT.starts_with("#!/bin/sh\n"));
    assert!(!NOTARIZE_SCRIPT.contains("/usr/local/bin/av"));
    for secret in ["APPLE_USERNAME", "APPLE_PASSWORD", "APPLE_TEAM_ID"] {
        assert!(NOTARIZE_SCRIPT.contains(secret));
    }
    for secret in [
        "MACOS_DEVELOPER_ID_P12_BASE64",
        "MACOS_DEVELOPER_ID_P12_PASSWORD",
        "APPLE_PASSWORD",
    ] {
        assert!(RELEASE_WORKFLOW.contains(&format!("secrets.{secret}")));
    }
    for public_value in [
        "MACOS_PROVISIONING_PROFILE_BASE64",
        "APPLE_USERNAME",
        "APPLE_TEAM_ID",
        "POSTHOG_API_KEY",
    ] {
        assert!(RELEASE_WORKFLOW.contains(&format!("vars.{public_value}")));
        assert!(!RELEASE_WORKFLOW.contains(&format!("secrets.{public_value}")));
    }
}

#[test]
fn hardener_smoke_test_is_blessable_and_uses_the_live_catalog() {
    assert!(HARDENER_SMOKE_SCRIPT.starts_with(
        "#!/usr/local/bin/av inject -- /bin/bash\n\
# --- automic-vault\n\
# capabilities:\n\
#   brew: trusted\n\
# ---\n"
    ));
    assert!(HARDENER_SMOKE_SCRIPT.contains(".hardeners[] | select(.applicable) | .name"));
}

#[test]
fn release_build_asserts_secret_custody_entitlements() {
    assert!(BUILD_SCRIPT.contains("PRIVATE_KEYCHAIN_ACCESS_GROUP=\"ZU76A67LGU.com.automicvault\""));
    assert!(
        BUILD_SCRIPT
            .contains("APPROVAL_KEYCHAIN_ACCESS_GROUP=\"ZU76A67LGU.com.automicvault.approval\"")
    );
    assert!(BUILD_SCRIPT.contains("assert_no_embedded_entitlements \"$MACOS/av\""));
    assert!(BUILD_SCRIPT.contains("assert_no_embedded_entitlements \"$MACOS/av-gpg\""));
    assert!(BUILD_SCRIPT.contains("assert_no_embedded_entitlements \"$MACOS/av-brew-stub\""));
    assert!(BUILD_SCRIPT.contains("assert_private_keychain_entitlement \"$APP\""));
    assert!(BUILD_SCRIPT.contains("menu bar app must not have a wildcard Keychain access group"));
    assert!(
        BUILD_SCRIPT
            .contains("menu bar app must have exactly its Secret and Approval Keychain groups")
    );
}

#[test]
fn macos_app_uses_its_violet_accent() {
    assert!(MENU_HELPER_INFO_PLIST.contains("<key>NSAccentColorName</key>"));
    assert!(MENU_HELPER_INFO_PLIST.contains("<string>AccentColor</string>"));
    for component in [
        "\"blue\" : \"0.929\"",
        "\"green\" : \"0.325\"",
        "\"red\" : \"0.565\"",
        "\"blue\" : \"0.976\"",
        "\"green\" : \"0.384\"",
        "\"red\" : \"0.612\"",
    ] {
        assert!(ACCENT_COLOR.contains(component));
    }
    assert!(ACCENT_COLOR.contains("\"appearance\" : \"luminosity\""));
    assert!(ACCENT_COLOR.contains("\"value\" : \"dark\""));
    assert!(BUILD_SCRIPT.contains("\"$MENU_HELPER/Resources/Assets.xcassets\""));
    assert!(BUILD_SCRIPT.contains("--accent-color AccentColor"));
}

#[test]
fn git_signing_adapter_is_hardened_and_bundled_without_a_privileged_install() {
    assert!(BUILD_SCRIPT.contains("--identifier com.automicvault.av-gpg \"$MACOS/av-gpg\""));
    assert!(BUILD_SCRIPT.contains("cp \"$ROOT/target/release/av-gpg\" \"$MACOS/av-gpg\""));
    assert!(BUILD_SCRIPT.contains("codesign --verify --strict \"$MACOS/av-gpg\""));
    assert!(!INSTALL_SCRIPT.contains("Contents/MacOS/av-gpg"));
}

#[test]
fn proxy_helper_is_sandboxed_signed_inside_out_and_has_no_keychain_authority() {
    assert!(
        BUILD_SCRIPT
            .contains("cp \"$ROOT/target/release/av-proxy-helper\" \"$MACOS/av-proxy-helper\"")
    );
    assert!(BUILD_SCRIPT.contains("--identifier com.automicvault.av-proxy-helper"));
    assert!(BUILD_SCRIPT.contains("--entitlements \"$PROXY_HELPER_ENTITLEMENTS\""));
    assert!(
        BUILD_SCRIPT.contains("codesign_args=(--force --sign \"$identity\" --options runtime)")
    );
    let helper = BUILD_SCRIPT
        .find("--identifier com.automicvault.av-proxy-helper")
        .unwrap();
    let app = BUILD_SCRIPT
        .find("sign_code \"${app_codesign_args[@]}\" \"$APP\"")
        .unwrap();
    assert!(helper < app);
    assert!(BUILD_SCRIPT.contains("codesign --verify --strict \"$MACOS/av-proxy-helper\""));
    assert!(
        BUILD_SCRIPT
            .contains("AV_PROXY_CONTROL=1 \"$MACOS/av-proxy-helper\" </dev/null >/dev/null 2>&1")
    );
    assert!(BUILD_SCRIPT.contains("proxy helper failed its launch probe"));
    assert!(!BUILD_SCRIPT.contains("codesign --verify --deep --strict \"$APP\""));

    for entitlement in [
        "com.apple.security.app-sandbox",
        "com.apple.security.network.client",
        "com.apple.security.network.server",
    ] {
        assert!(PROXY_HELPER_ENTITLEMENTS.contains(entitlement));
    }
    assert!(!PROXY_HELPER_ENTITLEMENTS.contains("keychain-access-groups"));
    assert!(!PROXY_HELPER_ENTITLEMENTS.contains("get-task-allow"));
    assert_eq!(PROXY_HELPER_ENTITLEMENTS.matches("<true/>").count(), 3);
}

#[test]
fn proxy_session_certificate_write_uses_supported_options() {
    assert!(!SECRET_PROXY.contains("options: [.atomic, .withoutOverwriting]"));
    assert!(SECRET_PROXY.contains("options: .withoutOverwriting"));
}

#[test]
fn release_actions_delegate_website_publication_to_the_local_script() {
    assert!(!RELEASE_WORKFLOW.contains("aws-actions/"));
    assert!(!RELEASE_WORKFLOW.contains("aws "));
    assert!(!RELEASE_WORKFLOW.contains("AWS_"));
    assert!(!RELEASE_WORKFLOW.contains("homebrew-isotopes"));
    assert!(!RELEASE_WORKFLOW.contains("HOMEBREW_TAP_TOKEN"));
    assert!(PUBLISH_SCRIPT.contains("release y/n?"));
    assert!(PUBLISH_SCRIPT.contains("read -r -s -n 1 -p"));
    assert!(PUBLISH_SCRIPT.contains("gh release edit"));
    assert!(PUBLISH_SCRIPT.contains("Update Automic Vault cask to $version"));
    assert!(PUBLISH_SCRIPT.contains("Homebrew tap main must match origin/main"));
    assert!(PUBLISH_SCRIPT.contains("publish_website_assets \"$head\""));
    assert!(PUBLISH_SCRIPT.contains("check_requested_release"));
    assert!(PUBLISH_SCRIPT.contains("--finish-version"));
    assert!(PUBLISH_SCRIPT.contains("finishing requires the latest published release"));
    assert!(PUBLISH_SCRIPT.contains("finish_publication \"$VERSION\" \"$head\" \"$release_url\""));
    assert!(PUBLISH_SCRIPT.contains("contains(Aliases.Items, '$WEBSITE_ALIAS')"));
    assert!(!PUBLISH_SCRIPT.contains("contains(join(',', Aliases.Items)"));
    assert!(PUBLISH_SCRIPT.contains("SCANNER_RUST_TOOLCHAIN=\"1.96.0\""));
    assert!(
        PUBLISH_SCRIPT.contains("exactly one Developer ID Application identity for ZU76A67LGU")
    );
    assert!(PUBLISH_SCRIPT.contains("git -C \"$ROOT\" archive \"$expected_head\""));
    assert!(PUBLISH_SCRIPT.contains("$source/scripts/build-scanner.sh"));
    assert!(PUBLISH_SCRIPT.contains("scanner release commit is invalid"));
    assert!(!PUBLISH_SCRIPT.contains("scanner must be built from the clean release commit"));
    assert!(!PUBLISH_SCRIPT.contains("--pattern scanner.tgz"));
    assert!(PUBLISH_SCRIPT.contains("$source/scripts/dist/install.sh"));
    assert!(PUBLISH_SCRIPT.contains("$source/scripts/dist/scanner.sh"));
    assert!(PUBLISH_SCRIPT.contains("s3://$WEBSITE_BUCKET/install.sh"));
    assert!(PUBLISH_SCRIPT.contains("s3://$WEBSITE_BUCKET/scanner.tgz"));
    assert!(PUBLISH_SCRIPT.contains("scanner archive has unexpected contents"));
    assert!(PUBLISH_SCRIPT.contains("codesign --verify --strict -R \"$requirement\" \"$scanner\""));
    assert!(RELEASE_WORKFLOW.contains("DMG_NAME: Automic-Vault-${{ inputs.version }}.dmg"));
    let build = PUBLISH_SCRIPT
        .find("$source/scripts/build-scanner.sh")
        .unwrap();
    let verify = PUBLISH_SCRIPT
        .find("codesign --verify --strict -R \"$requirement\" \"$scanner\"")
        .unwrap();
    let upload = PUBLISH_SCRIPT.find("aws s3 cp \"$archive\"").unwrap();
    assert!(build < verify && verify < upload);
    assert!(PUBLISH_SCRIPT.contains("FINISH_PUBLISHED=1"));
    assert!(PUBLISH_SCRIPT.contains("RESUMED_DRAFT=1"));
    assert!(PUBLISH_SCRIPT.contains("-X GET -F per_page=100"));
    assert!(PUBLISH_SCRIPT.contains("--paginate"));
    assert!(PUBLISH_SCRIPT.contains("--json isDraft,isImmutable,targetCommitish"));
    assert!(PUBLISH_SCRIPT.contains(r#"select(.tag_name == \"$REQUESTED_VERSION\")"#));
    assert!(PUBLISH_SCRIPT.contains("multiple GitHub releases exist for $REQUESTED_VERSION"));
    assert!(PUBLISH_SCRIPT.contains("Resuming draft release $VERSION."));
    assert!(
        PUBLISH_SCRIPT
            .contains("draft release $VERSION does not target a commit on $RELEASE_BRANCH")
    );
    assert!(PUBLISH_SCRIPT.contains(
        "git -C \"$ROOT\" merge-base --is-ancestor \"$DRAFT_HEAD\" \"origin/$RELEASE_BRANCH\""
    ));
    assert!(PUBLISH_SCRIPT.contains("version_matches_release_branch"));
    assert!(PUBLISH_SCRIPT.contains("--ref \"$RELEASE_BRANCH\""));
    assert!(PUBLISH_SCRIPT.contains("if [[ \"$RESUMED_DRAFT\" -eq 0 ]] && ! command -v codex"));
    let resume = PUBLISH_SCRIPT.rfind("\ncheck_requested_release\n").unwrap();
    let codex = PUBLISH_SCRIPT.rfind("command -v codex").unwrap();
    assert!(resume < codex);
    let resumed_draft = PUBLISH_SCRIPT
        .rfind("if [[ \"$RESUMED_DRAFT\" -eq 1 ]]")
        .unwrap();
    let generate = PUBLISH_SCRIPT
        .rfind("generate_release_metadata \"$source_head\"")
        .unwrap();
    assert!(resumed_draft < generate);
}

#[test]
fn publication_requires_the_previous_app_to_accept_the_draft() {
    let verify = PUBLISH_SCRIPT
        .find("verify_draft_update \"$VERSION\" \"$head\"")
        .unwrap();
    let prompt = PUBLISH_SCRIPT.find("release y/n?").unwrap();
    assert!(verify < prompt);
    assert!(PUBLISH_SCRIPT.contains("gh api -X GET -F per_page=30 \"repos/$REPOSITORY/releases\""));
    assert!(
        PUBLISH_SCRIPT.contains("tmp=\"$(mktemp -d \"$ROOT/target/av-update-preflight.XXXXXX\")\"")
    );
    assert!(PUBLISH_SCRIPT.contains("AVUpdatePreflightVersion"));
    assert!(PUBLISH_SCRIPT.contains("--verify-update \"$version\""));
    assert!(PUBLISH_SCRIPT.contains("APP_VERSION=\"$previous_version\""));
    assert!(
        PUBLISH_SCRIPT
            .contains("\"$previous_version\" == \"2.9.0\" || \"$previous_version\" == \"2.10.0\"")
    );
    assert!(PUBLISH_SCRIPT.contains("lacks the updater preflight"));
    assert!(PUBLISH_SCRIPT.contains("downloaded draft DMG does not match GitHub's digest"));
}

#[test]
fn publication_requires_the_draft_app_to_launch_on_macos_14() {
    let updater = PUBLISH_SCRIPT.find("--verify-update \"$version\"").unwrap();
    let launch = PUBLISH_SCRIPT
        .find("verify_macos_14_launch \"$candidate_dmg\" \"$version\"")
        .unwrap();
    let prompt = PUBLISH_SCRIPT.find("release y/n?").unwrap();
    assert!(updater < launch && launch < prompt);

    assert!(PUBLISH_SCRIPT.contains(
        "ghcr.io/cirruslabs/macos-sonoma-base@sha256:41a4a6eef68363b23f9cfcd520fce5db5523aa90e10c0db70e51974bcc7f058c"
    ));
    for requirement in [
        "tart exec --help",
        "--no-graphics",
        "--no-audio",
        "--no-clipboard",
        "--net-softnet-block=0.0.0.0/0",
        "--dir=\"release:$shared_dir:ro\"",
        "TART_NO_AUTO_PRUNE=1 tart clone",
        "SECONDS + 120",
        "/usr/bin/sw_vers -productVersion",
        r#"[[ ! "$product_version" =~ ^14\.([0-9]+)(\.[0-9]+)?$ ]]"#,
        "10#${BASH_REMATCH[1]} < 4",
        "open -n \"$app\"",
        "sleep 5",
        "kill -0 \"$app_pid\"",
        "tart stop \"$vm\" --timeout 10",
        "tart delete \"$vm\"",
    ] {
        assert!(
            PUBLISH_SCRIPT.contains(requirement),
            "missing {requirement}"
        );
    }
    assert!(PUBLISH_SCRIPT.contains("candidate_dir=\"$tmp/candidate\""));

    let tart = PUBLISH_SCRIPT.rfind("if ! command -v tart").unwrap();
    let release_commit = PUBLISH_SCRIPT
        .find("git -C \"$ROOT\" commit -m \"Release $VERSION\"")
        .unwrap();
    assert!(tart < release_commit);
}

#[test]
fn scanner_is_small_signed_and_read_only() {
    assert!(CARGO_MANIFEST.contains("[profile.release.build-override]\nstrip = \"none\""));
    assert!(PUBLISH_SCRIPT.contains(
        "CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none \\\n    \"$source/scripts/build-scanner.sh\""
    ));
    for setting in [
        "CARGO_PROFILE_RELEASE_OPT_LEVEL=z",
        "CARGO_PROFILE_RELEASE_LTO=fat",
        "CARGO_PROFILE_RELEASE_STRIP=symbols",
    ] {
        assert!(BUILD_SCANNER_SCRIPT.contains(setting));
    }
    assert!(BUILD_SCANNER_SCRIPT.contains("rustup run \"$SCANNER_RUST_TOOLCHAIN\" cargo"));
    assert!(SCANNER_SCRIPT.contains("https://www.automicvault.com/scanner.tgz"));
    assert!(SCANNER_SCRIPT.contains("--proto '=https'"));
    assert!(SCANNER_SCRIPT.contains("--proto-redir '=https'"));
    assert!(SCANNER_SCRIPT.contains("--tlsv1.2"));
    assert!(SCANNER_SCRIPT.contains("team_id=\"ZU76A67LGU\""));
    assert!(SCANNER_SCRIPT.contains("identifier=\"com.automicvault.scanner\""));
    assert!(SCANNER_SCRIPT.contains("certificate leaf[subject.OU] = \\\"$team_id\\\""));
    assert!(SCANNER_SCRIPT.contains("and identifier \\\"$identifier\\\""));
    assert!(SCANNER_SCRIPT.contains("(deny default)"));
    assert!(SCANNER_SCRIPT.contains("(allow file-read*)"));
    assert!(SCANNER_SCRIPT.contains("(allow process-info*)"));
    assert!(SCANNER_SCRIPT.contains("(allow sysctl-read)"));
    assert!(
        SCANNER_SCRIPT.find("codesign --verify").unwrap()
            < SCANNER_SCRIPT.rfind("/usr/bin/sandbox-exec").unwrap()
    );
    assert!(SCANNER_SCRIPT.contains("set +x"));
    assert!(SCANNER_SCRIPT.contains("set -x"));
    assert!(SCANNER_SCRIPT.find("set -x").unwrap() < SCANNER_SCRIPT.find("/usr/bin/curl").unwrap());
}

#[test]
fn website_installer_is_transparent_and_verifies_release() {
    assert!(INSTALL_SCRIPT.contains("https://automicvault.com/av.dmg"));
    assert!(INSTALL_SCRIPT.contains("set +x"));
    assert!(INSTALL_SCRIPT.contains("set -x"));
    assert!(INSTALL_SCRIPT.contains("/usr/sbin/spctl -a -vv --type exec \"$app\""));
    assert!(INSTALL_SCRIPT.contains("/usr/bin/codesign --verify --deep --strict \"$app\""));
    assert!(INSTALL_SCRIPT.contains("^TeamIdentifier=${team_id}$"));
    assert!(INSTALL_SCRIPT.contains("$app/Contents/MacOS/av"));
    assert!(INSTALL_SCRIPT.find("set -x").unwrap() < INSTALL_SCRIPT.find("/usr/bin/curl").unwrap());
}

#[test]
fn publish_origin_checks_accept_only_the_expected_repository() {
    for (repository, marker) in [
        (
            "automic-vault",
            "case \"$(git -C \"$ROOT\" remote get-url origin)\" in",
        ),
        ("homebrew-isotopes", "case \"$origin\" in"),
    ] {
        let body = PUBLISH_SCRIPT
            .split_once(marker)
            .unwrap()
            .1
            .split_once("esac")
            .unwrap()
            .0;
        let script = format!(
            "set -eu\nROOT=/unused\norigin=$TEST_ORIGIN\ngit() {{ printf '%s\\n' \"$TEST_ORIGIN\"; }}\n{marker}{body}esac"
        );
        for (origin, expected_status) in [
            (format!("git@github.com:automic-vault/{repository}.git"), 0),
            (
                format!("https://github.com/automic-vault/{repository}.git"),
                0,
            ),
            (
                format!("av::https://github.com/automic-vault/{repository}.git"),
                0,
            ),
            (
                format!("av::http://github.com/automic-vault/{repository}.git"),
                64,
            ),
            (format!("av::https://github.com/other/{repository}.git"), 64),
            (
                format!("av::https://github.com.evil.test/automic-vault/{repository}.git"),
                64,
            ),
            (
                format!("av::https://github.com/automic-vault/{repository}.git/extra"),
                64,
            ),
            (
                format!("av::https://github.com/automic-vault/{repository}.git?query=1"),
                64,
            ),
            ("av::https://github.com/automic-vault/wrong.git".into(), 64),
        ] {
            let output = Command::new("bash")
                .args(["-c", &script])
                .env("TEST_ORIGIN", &origin)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(expected_status),
                "{origin}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn internal_version_updates_handle_repeated_iphone_build_numbers() {
    let updater = PUBLISH_SCRIPT
        .split("<<'RUBY'\n")
        .nth(1)
        .unwrap()
        .split("\nRUBY")
        .next()
        .unwrap();
    let harness = r#"
require 'tmpdir'
require 'fileutils'
updater = STDIN.read
Dir.mktmpdir do |root|
  project = root + '/src/ios/ApprovalApp/AutomicVaultApproval.xcodeproj/project.pbxproj'
  numeric = root + '/version.rs'
  marker = root + '/src/brew_stub/main.rs'
  cases = [
    [project, 'CURRENT_PROJECT_VERSION', "\tCURRENT_PROJECT_VERSION = 11;\n" * 4, true],
    [project, 'CURRENT_PROJECT_VERSION', "CURRENT_PROJECT_VERSION = 11;\n" * 3 + "CURRENT_PROJECT_VERSION = 10;\n", false],
    [project, 'CURRENT_PROJECT_VERSION', "CURRENT_PROJECT_VERSION = 11;\n" * 5, false],
    [project, 'CURRENT_PROJECT_VERSION', "CURRENT_PROJECT_VERSION = 11;\n" * 4 + "CURRENT_PROJECT_VERSION = 10;\n", false],
    [numeric, 'CURRENT_PROJECT_VERSION', "CURRENT_PROJECT_VERSION = 11;\n" * 4, false],
    [project, 'CURRENT_PROJECT_VERSION', "CURRENT_PROJECT_VERSION = 11;\n", false],
    [numeric, 'REVISION', "const REVISION: u32 = 11;\n", true],
    [numeric, 'REVISION', "const REVISION: u32 = 11;\n" * 2, false],
    [numeric, 'REVISION', "const REVISION: u32 = 10;\n", false],
    [marker, 'MARKER', %Q{const MARKER: &str = "AUTOMIC_VAULT_BREW_STUB_V11";\n}, true],
  ]
  cases.each do |path, symbol, before, success|
    FileUtils.mkdir_p(File.dirname(path))
    File.write(path, before)
    ARGV.replace([path, symbol, '11', '12'])
    actual = begin
      eval(updater)
      true
    rescue SystemExit
      false
    end
    raise "unexpected result for #{symbol}: #{before.inspect}" unless actual == success
    expected = success ? before.gsub('11', '12') : before
    raise 'unexpected file change' unless File.read(path) == expected
  end
end
"#;
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("ruby")
        .args(["-e", harness])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(updater.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
