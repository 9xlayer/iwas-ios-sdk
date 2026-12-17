import Foundation
import IWAS
import SwiftUI

@main
struct PasspointDemoApp: App {
    var body: some Scene {
        WindowGroup { DemoView() }
    }
}

private struct DemoView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var monitor: PasspointLifecycle?
    @State private var observation: Task<Void, Never>?
    @State private var configuration: PasspointConfiguration?
    @State private var configurationError: String?
    @State private var account: DemoAccount?
    private var session: PasspointProvisioner? { account?.sdk }
    @State private var issuedHomeSP: String?
    @State private var enrollmentStatus = "Not checked"
    @State private var installationStatus = "Not started"
    private var enforcement: Enforcement? {
        guard let configuration, let account else { return nil }
        return Enforcement(app: configuration.appId, scope: account.scope)
    }
    @State private var enrollmentID: String?
    @State private var message = ""
    @State private var busy = false
    @State private var showsInstallReview = false
    @State private var acceptedInstall = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    Label("IWAS", systemImage: "wifi")
                        .font(.headline.monospaced())
                        .foregroundStyle(Color.accentColor)

                    Text(session == nil ? "Set up Wi-Fi" : "Your Wi-Fi profile")
                        .font(.largeTitle.bold())
                    if let warning = configurationError {
                        Label(warning, systemImage: "exclamationmark.circle")
                    } else if configuration == nil {
                        ProgressView("Loading PasspointConfig.json")
                    }

                    if session != nil {
                        VStack(alignment: .leading, spacing: 12) {
                            Label(installationStatus, systemImage: "wifi")
                                .font(.headline)
                            if let issuedHomeSP { Text(issuedHomeSP).font(.subheadline) }
                            Text("IWAS enrollment: \(enrollmentStatus)")
                            if let enrollmentID {
                                Text("Enrollment ID: \(enrollmentID)")
                                    .font(.footnote.monospaced())
                                    .textSelection(.enabled)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(.thinMaterial)
                    }
                    if let account, let configuration {
                        DemoActions(account: account, appID: configuration.appId, id: enrollmentID,
                                    run: run, select: select)
                            .id(account.scope)
                            .disabled(busy)
                    }
                    if busy { ProgressView("Working…") }
                    if !message.isEmpty {
                        Label(message, systemImage: "info.circle")
                            .accessibilityIdentifier("setup-message")
                    }
                }
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(24)
            }
            .safeAreaInset(edge: .bottom) {
                if let session {
                    VStack(spacing: 12) {
                        Button {
                            acceptedInstall = false
                            showsInstallReview = true
                        } label: {
                            Text("Install Wi-Fi").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Refresh status") { refreshStatus(using: session) }
                            .disabled(enrollmentID == nil && enforcement?.id == nil)
                    }
                    .controlSize(.large)
                    .disabled(busy)
                    .padding(24)
                    .background(.regularMaterial)
                }
            }
        }
        .task { loadConfiguration() }
        .onChange(of: scenePhase) { phase in
            observation?.cancel()
            if phase == .active, let session, !busy { refreshStatus(using: session) }
        }
        .onDisappear { observation?.cancel() }
        .sheet(isPresented: $showsInstallReview) {
            if let session {
                installReview(using: session)
                    .interactiveDismissDisabled(busy)
            }
        }
    }

    private func select(_ next: DemoAccount, _ id: String?, _ note: String) {
        observation?.cancel()
        account = next
        monitor = nil
        enrollmentID = enforcement?.actionable(id)
        enrollmentStatus = "Not checked"
        issuedHomeSP = nil
        installationStatus = "Unverified"
        message = note
        if scenePhase == .active { refreshStatus(using: next.sdk) }
    }

    private func installReview(using session: PasspointProvisioner) -> some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text("Review Wi-Fi setup").font(.title.bold())
                    Text("Install a Passpoint profile for your organization's eligible locations. iOS may ask you to approve adding the Wi-Fi configuration.")
                    Toggle("I agree to install the Wi-Fi profile on this device", isOn: $acceptedInstall)
                    if busy { ProgressView("Installing Wi-Fi…") }
                    if !message.isEmpty { Text(message) }
                    Button("Confirm and install") {
                        run {
                            do {
                                try await installWiFi(using: session)
                                showsInstallReview = false
                            } catch {
                                acceptedInstall = false
                                throw error
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!acceptedInstall || busy)
                }
                .padding(24)
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showsInstallReview = false }
                        .disabled(busy)
                }
            }
        }
    }

    private func refreshStatus(using session: PasspointProvisioner) {
        guard let enrollmentID = enrollmentID ?? enforcement?.id else { return }
        observation?.cancel()
        let current = monitor ?? PasspointLifecycle(provisioner: session, enrollmentID: enrollmentID)
        monitor = current
        observation = Task { @MainActor in
            do {
                try await current.observe { snapshot in
                    guard !Task.isCancelled else { return }
                    if snapshot.enrollment?.state == .revoked {
                        enforcement?.remember(enrollmentID)
                        self.enrollmentID = nil
                    }
                    enrollmentStatus = enforcement?.id == enrollmentID && snapshot.enrollment?.state != .revoked
                        ? "Revocation awaiting confirmation" : snapshot.network.rawValue
                }
            } catch {
                if !Task.isCancelled {
                    enrollmentStatus = current.snapshot.network.rawValue + " (stale)"
                }
            }
        }
    }

    private func loadConfiguration() {
        guard session == nil else { return }
        do {
            let loaded = try PasspointConfiguration.load()
            guard loaded.environment == .sandbox else {
                throw PasspointConfiguration.Error.invalidField("environment (demo requires sandbox)")
            }
            configurationError = nil
            configuration = loaded
            startSession()
        } catch {
            configuration = nil
            configurationError = error.localizedDescription
        }
    }

    private func startSession() {
        do {
            guard configuration != nil else { return }
            let environment = ProcessInfo.processInfo.environment
            guard let accountScope = environment["IWAS_DEMO_ACCOUNT_SCOPE"],
                  !accountScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let loginToken = environment["IWAS_DEMO_SESSION_TOKEN"], !loginToken.isEmpty else {
                message = "Set IWAS_DEMO_ACCOUNT_SCOPE and IWAS_DEMO_SESSION_TOKEN in your local Xcode Run scheme."
                return
            }
            guard let grantEndpoint = environment["IWAS_DEMO_GRANT_URL"] else {
                message = "Set IWAS_DEMO_GRANT_URL in your local Xcode Run scheme."
                return
            }
            let initial = try DemoAccount(endpoint: grantEndpoint, scope: accountScope, token: loginToken)
            account = initial
            run {
                let saved = try await initial.sdk.savedEnrollmentID()
                enrollmentID = enforcement?.actionable(saved)
                if scenePhase == .active { refreshStatus(using: initial.sdk) }
            }
        } catch {
            message = "Check your demo backend URLs, account scope and session token."
        }
    }

    private func installWiFi(using session: PasspointProvisioner) async throws {
        installationStatus = "Preparing…"
        do {
            let result = try await session.setupWiFi()
            if enrollmentID != result.issuance.enrollmentId { monitor = nil }
            enrollmentID = result.issuance.enrollmentId
            refreshStatus(using: session)
            monitor?.installation(result.configuration == .applied ? .applied : .alreadyAssociated)
            issuedHomeSP = result.issuance.profile.homeSp
            switch result.configuration {
            case .applied:
                installationStatus = "Applied. EAP-TLS connection unverified."
            case .alreadyAssociated:
                installationStatus = "Already associated. Credential confirmation pending."
            }
        } catch let failure as PasspointSetupFailure {
            if let id = failure.enrollmentID {
                if enrollmentID != id { monitor = nil }
                enrollmentID = id
                refreshStatus(using: session)
                monitor?.installation(.failed)
            }
            installationStatus = failure.stage == .installation ? failure.localizedDescription : "Not applied"
            throw failure
        } catch {
            installationStatus = "Setup incomplete. Tap Install Wi-Fi to retry."
            throw error
        }
    }

    private func setupMessage(_ failure: PasspointSetupFailure) -> String {
        let prefix = "Setup [\(failure.stage.rawValue)]"
        switch failure.underlyingError {
        case let response as Passpoint.HTTPFailure:
            let trace = response.traceId.map { " Trace ID: \($0)." } ?? ""
            return "\(prefix): IWAS returned HTTP \(response.status).\(trace)"
        case let backend as DemoBackend.Failure:
            return "\(prefix): \(backend.userMessage)"
        case PasspointProvisioner.Error.reconciliationRequired:
            return "\(prefix): Ask your backend to reconcile the previous enrollment."
        default:
            return "\(prefix): \(failure.localizedDescription)"
        }
    }

    private func run(_ operation: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }
        observation?.cancel()
        busy = true
        message = ""
        Task {
            defer { busy = false }
            do {
                try await operation()
            } catch let failure as PasspointSetupFailure {
                message = setupMessage(failure)
            } catch let failure as Passpoint.HTTPFailure {
                let code = failure.code ?? "HTTP_ERROR"
                let trace = failure.traceId.map { " Trace ID: \($0)." } ?? ""
                message = "IWAS returned \(failure.status) (\(code)).\(trace)"
            } catch let failure as DemoActionError {
                message = failure.rawValue
            } catch let failure as DemoBackend.Failure {
                message = failure.userMessage
            } catch PasspointProvisioner.Error.reconciliationRequired {
                message = "If a switch was interrupted, confirm Switch again with the same incoming account. Otherwise ask your backend to reconcile this enrollment."
            } catch {
                message = "The operation could not be completed. Check your connection and session."
            }
        }
    }
}
