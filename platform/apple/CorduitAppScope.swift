import Foundation

/// Network Extension routes by source application before handing IP packets
/// to the provider. The expected identities travel with the tunnel settings.
struct CorduitAppScope: Codable, Sendable {
    struct Application: Codable, Hashable, Sendable {
        let signingIdentifier: String
        var designatedRequirement: String? = nil
    }

    enum Failure: Error { case invalidApplication, conflictingRules, wrongScope }

    let applications: [Application]
    // Managed profiles can refer to an app-provisioned shared Keychain item
    // by UUID without embedding a device-local persistent reference in MDM.
    var managedProfileID: UUID? = nil

    func validate(requiresSignature: Bool) throws {
        guard !applications.isEmpty else { throw Failure.invalidApplication }
        var identifiers = Set<String>()
        for app in applications {
            let id = app.signingIdentifier
            guard !id.isEmpty, !id.contains("*"),
                  id.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
                  requiresSignature == (app.designatedRequirement != nil) else {
                throw Failure.invalidApplication
            }
            if let requirement = app.designatedRequirement {
                guard !requirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      !requirement.utf8.contains(0) else { throw Failure.invalidApplication }
            }
            guard identifiers.insert(id).inserted else { throw Failure.conflictingRules }
        }
    }

    /// A missing scope is the original destination-based profile format.
    /// An empty or mismatched per-app selection must never widen to that scope.
    static func verify(_ expected: Self?, perApp: Bool, installed: [Application],
                       requiresSignature: Bool) throws {
        guard let expected else {
            guard !perApp, installed.isEmpty else { throw Failure.wrongScope }
            return
        }
        try expected.validate(requiresSignature: requiresSignature)
        guard perApp, expected.applications.count == installed.count,
              Set(expected.applications) == Set(installed) else { throw Failure.wrongScope }
    }
}
