import IWAS

/// Call after sign-in from a foreground task. Cancel it on pause or sign-out.
@MainActor
func observeSavedAccess(
    client: PasspointProvisioner,
    render: (PasspointSnapshot) -> Void
) async throws -> Bool {
    guard let id = try await client.savedEnrollmentID() else { return false }
    let monitor = PasspointLifecycle(provisioner: client, enrollmentID: id)
    try await monitor.observe(render)
    return true
}
