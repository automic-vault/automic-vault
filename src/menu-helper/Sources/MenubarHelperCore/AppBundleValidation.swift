import Darwin
import Foundation
import Security

private typealias ValidateSealedResource = @convention(c) (
    SecStaticCode,
    CFURL,
    UInt32,
    UnsafeMutablePointer<Unmanaged<CFError>?>?
) -> OSStatus

// Resolve the private SPI dynamically and retain strict complete-bundle validation as fallback.
private let validateSealedResource: ValidateSealedResource? = {
    guard let handle = dlopen(nil, RTLD_LAZY),
          let symbol = dlsym(handle, "SecStaticCodeValidateResourceWithErrors")
    else { return nil }
    return unsafeBitCast(symbol, to: ValidateSealedResource.self)
}()

public var targetedAppResourceValidationAvailable: Bool {
    validateSealedResource != nil
}

public func validateAppBundleMainExecutable(
    _ staticCode: SecStaticCode,
    requirement: SecRequirement? = nil
) -> OSStatus {
    var information: CFDictionary?
    let informationStatus = SecCodeCopySigningInformation(staticCode, [], &information)
    guard informationStatus == errSecSuccess else { return informationStatus }
    guard let dictionary = information as? [CFString: Any],
          let executableURL = dictionary[kSecCodeInfoMainExecutable] as? URL
    else { return errSecCSInvalidObjectRef }
    adviseExecutableRead(executableURL)
    return validateAppBundleResource(
        staticCode,
        resourceURL: executableURL,
        requirement: requirement
    )
}

// Security reads signed pages with F_NOCACHE. A bounded read-ahead hint lets
// repeated Launcher checks benefit from the filesystem cache. Never reuse a
// verification result or depend on the hint succeeding.
private func adviseExecutableRead(_ url: URL) {
    let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK)
    guard fd >= 0 else { return }
    defer { close(fd) }
    var file = stat()
    var volume = statfs()
    guard fstat(fd, &file) == 0, file.st_mode & S_IFMT == S_IFREG,
          (16 * 1024 * 1024 ... 512 * 1024 * 1024).contains(file.st_size),
          fstatfs(fd, &volume) == 0, volume.f_flags & UInt32(MNT_LOCAL) != 0
    else { return }
    var advice = radvisory(ra_offset: 0, ra_count: Int32(file.st_size))
    _ = fcntl(fd, F_RDADVISE, &advice)
}

public func validateAppBundleResource(
    _ staticCode: SecStaticCode,
    resourceURL: URL,
    requirement: SecRequirement? = nil
) -> OSStatus {
    let executableFlags = SecCSFlags(
        rawValue: kSecCSCheckAllArchitectures
            | kSecCSDoNotValidateResources
            | kSecCSStrictValidate
    )
    let executableStatus = SecStaticCodeCheckValidity(
        staticCode,
        executableFlags,
        requirement
    )
    guard executableStatus == errSecSuccess else { return executableStatus }

    guard let validateSealedResource else {
        return SecStaticCodeCheckValidity(
            staticCode,
            SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate),
            requirement
        )
    }
    return validateSealedResource(
        staticCode,
        resourceURL as CFURL,
        kSecCSStrictValidate,
        nil
    )
}
