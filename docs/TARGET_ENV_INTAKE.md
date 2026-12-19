# Target Environment Intake Questionnaire

Complete this 1-page intake form before onboarding pilot repositories onto the Enterprise CI/CD SBOM Kit. Return the filled checklist to the DevSecOps / Release Engineering onboarding lead.

---

## 1. Organization & Pilot Scope

| Field | Response |
|---|---|
| **Business Unit / Product Line** | `______________________________` |
| **Engineering Owner / Release Lead** | `______________________________` |
| **Security / PSIRT Contact** | `______________________________` |
| **Pilot Repositories (2–3 max)** | `1. ________________  2. ________________  3. ________________` |
| **Language / Package Ecosystem Mix** | `[ ] C/C++ (MSBuild/CMake/Conan/vcpkg)  [ ] .NET  [ ] Java (Maven/Gradle)  [ ] Node/npm  [ ] Python  [ ] Go  [ ] Rust  [ ] Containers` |
| **Target Compliance Regimes** | `[ ] EU CRA  [ ] BSI TR-03183-2 / EVB-IT  [ ] CISA 2026  [ ] US FedRAMP / OMB M-26-05  [ ] Customer Procurement` |

---

## 2. CI/CD Platform & Build Toolchains

| Dimension | Current Environment Details |
|---|---|
| **Primary CI Orchestrator(s)** | `[ ] Jenkins (v________)  [ ] TeamCity (v________)  [ ] Other: ________` |
| **Orbit CLI Version & License Boundary** | `Installed version: ________ (Baseline: 1.43.* ; confirm 1.45+ is NOT required)` |
| **Windows Agent OS & Visual Studio Versions** | `OS: ________  |  VS Versions installed: [ ] VS 2022 (17.x)  [ ] VS 2026 (18.x)  [ ] Other: ____` |
| **MSVC Toolsets (`VCToolsVersion`) Present** | `[ ] v143 (14.30–14.4x)  [ ] v145 (14.50+)  |  Confirm Directory.Build.props / agent labels permitted: [ ] Yes` |
| **Linux / Container Build Agents** | `Distro & Python version (require >= 3.9): ______________________________` |
| **Multi-Executor Shared Host Concurrency** | `[ ] Shared build hosts require file-locked scanner DB/tool caches  [ ] Ephemeral single-job agents` |

---

## 3. Artifact Repository, SCA Scanners & Signing

| Dimension | Current Environment Details |
|---|---|
| **JFrog Artifactory Tier & Version** | `Tier: [ ] Pro  [ ] Enterprise  [ ] Enterprise+  |  Version: ________  |  JFrog CLI (jf): v________` |
| **JFrog Xray Availability** | `[ ] Enabled (licensed)  [ ] Planned  [ ] Not licensed (use Grype/Trivy fallback)` |
| **Licensed / Approved SCA & License Scanners** | `[ ] Syft  [ ] Grype  [ ] Trivy  [ ] Black Duck Detect  [ ] Protex  [ ] cdxgen  [ ] Other: ________` |
| **Signing Key Backend (`cosign v2.5.x`)** | `[ ] AWS KMS  [ ] Azure Key Vault  [ ] GCP KMS  [ ] HashiCorp Vault  [ ] PKCS#11 HSM  [ ] Encrypted CI keyfile` |
| **Transparency Log (Rekor) Policy** | `[ ] Offline (--tlog-upload=false, air-gapped default)  [ ] Internal Rekor  [ ] Public Rekor (requires approval)` |
| **SBOM & Signature Retention Target** | `Artifactory repository path: ______________________  (Minimum 10 years for EU CRA Annex VII)` |

---

## 4. Network, Air-Gap & Rollout Schedule

| Dimension | Current Environment Details |
|---|---|
| **Outbound Internet Access from CI Agents** | `[ ] Fully air-gapped  [ ] Outbound via HTTP/HTTPS proxy (URL: ______________)  [ ] Direct` |
| **Internal Mirror for Pinned CLI Binaries** | `Mirror URL (syft, grype, cyclonedx-cli, cosign 2.5.3): ______________________________` |
| **Vulnerability DB Offline Mirror Cadence** | `[ ] Daily  [ ] Every 12h  [ ] Other: ________  |  DB Cache Path: ______________________` |
| **Gate Rollout Target Dates** | `Phase 1 (Dry-run & Soft Gate): __________  |  Phase 2 (Hard Gate on Release Branches): __________` |
| **Sign-Off (Eng / Security / Legal)** | `Eng: ____________  |  Security: ____________  |  Legal: ____________  |  Date: __________` |
