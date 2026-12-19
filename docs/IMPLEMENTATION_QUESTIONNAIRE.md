# Zero-Questionnaire Auto-Discovery & Optional Overrides

You do **not** need to fill out a long intake questionnaire before onboarding a repository. The kit inspects your CI files, build manifests, toolchains, output directories, and agent tools automatically across **GitHub Actions**, **GitLab CI**, **Azure DevOps**, **CircleCI**, **Bitbucket Pipelines**, **TeamCity**, **Jenkins**, and standalone local repositories.

## 1. Zero-Config Onboarding (Run Directly)

Run static CI/build discovery locally or attach `-Auto` / `--auto` directly to your CI pipeline:

```bash
# Inspect CI files, toolchains, outputs, unreferenced dirs, and generate a draft manifest + CI snippet
python scripts/analyze_ci_build.py --repo-root . --out-md build_sbom/ci-analysis.md --out-manifest .sbom/manifest.draft.json --out-jenkins-snippet build_sbom/Jenkinsfile.sbom.groovy
```

Or run the pipeline orchestrator directly in auto-discovery mode (no `.sbom/manifest.json` required on day 1):

- **Windows (auto-detects CI provider, or specify `-CI`):** `scripts/Invoke-SbomPipeline.ps1 -Auto`
- **Linux / macOS (auto-detects CI provider, or specify `--ci`):** `bash scripts/run_sbom_pipeline.sh --auto` (through bash: a kit from a Windows tree has no execute bit)

Supported `--ci` / `-CI` targets: `auto`, `generic`, `github`, `gitlab`, `azure`, `circleci`, `bitbucket`, `jenkins`, `teamcity`. When `--auto` / `-Auto` is passed without an explicit CI flag, the orchestrator auto-detects the active CI provider from standard CI environment variables.

## 2. Automatic Safe Defaults (Zero Input Required)

| Policy / Behavior | Automatic Default |
|---|---|
| **Gate Mode** | `soft` until an audited `.sbom/manifest.json` is committed (never blocks PRs during initial rollout) |
| **Vulnerability Hard Gate** | `critical` and `high` findings **with an available fix** on release branches/tags |
| **CISA KEV** | Known Exploited Vulnerabilities fail release gates |
| **License Policy** | `LGPL-*` allowed (dynamic link); `GPL-2.0-only`, `GPL-3.0-only`, `AGPL-3.0-only`, `SSPL-1.0` blocked |
| **Version Resolution** | Resolves versions from `VERSION`, `version.txt`, `version.json`, JSONC, `pyproject.toml`, `Cargo.toml`, `.csproj`, and `Directory.Build.props` when such a file really exists (none is invented). Without one, auto mode continues with the marked placeholder version `0.0.0` (`sbomkit:placeholder:version=true`, `WARNING: PLACEHOLDER ...`, `version_placeholder=1` in the run summary); a committed manifest must name a resolvable `product.version_source`, otherwise the run exits `2` |
| **Analysis Completeness** | `analyze_ci_build.py` reports `ANALYSIS_STATUS: complete` or `partial` (`analysis_status` in the run summary): `partial` means C/C++ source files that no build target was assigned to (Unreal, Bazel, Meson and recursive globs are recognised; the rest is listed as `unassigned_source_files`). Check the auto manifest before committing it; the exit code stays `0`, a missing path is exit `2`. |
| **Empty Generator Parts** | A generator part with 0 components is exit `2` also in auto mode (`FATAL_NOTHING_VERIFIED` when no part is usable, `FATAL_EMPTY_PART` next to a completed part); `-AllowEmpty` / `--allow-empty` / `SBOMKIT_ALLOW_EMPTY=1` turns it into a WARNING (soft gate only: refused with `SBOMKIT_GATE_HARD=1`; counted in the run summary as `empty_parts`). A part with only a part root the merge keeps (crate/project without third-party dependencies) is not empty. Next to a completed part the line is `FATAL_EMPTY_PART` (exit `2`); the kit's own whole-repository Syft scan with 0 components is only `WARNING: FALLBACK_SCAN_EMPTY` when another part has components (S86; when it stood in for `covered_by_fallback` roots only with `--allow-partial`, which auto mode sets) |
| **Signing in Auto Mode** | Automatically skips Cosign signing when `COSIGN_KEY` / `-Key` / `--key` is unset under `-Auto` / `--auto` |
| **Toolchain Pin (Windows)** | `Assert-ToolchainPin.ps1` is **opt-in** (`--enforce-toolchain-pin` / `-EnforceToolchainPin` or `toolchain_pin.enforce = true`, checked after the manifest validation; Bash runs it through PowerShell, exit 2 without one; `--skip-toolchain-pin` / `-SkipToolchainPin` skips it visibly); non-C++ / non-Windows / VS2026 repos work out-of-the-box |
| **Exclusions & Test Deps** | Auto-detected unreferenced C/C++ source dirs (`+180d` review SLA) and `googletest` (`verify_binary_absent: true`). A legacy-like directory name alone (`*-old`, `*-legacy`, `*-archive`, ...) excludes nothing in the auto manifest: it is only proposed (`LEGACY_REVIEW` line, `legacy_review.name_only_proposals` in `ci_analysis.json`), and a directory the build references (Cargo/npm/pnpm/Gradle/Maven/.sln/MSBuild/CMake/Meson/Go/Python/Bazel) is never excluded. Of a Cargo build output directory under any name (`target-main`, a nested `rust/target`, `build.target-dir`) only the intermediate directories `<profile>/build`, `deps`, `.fingerprint`, `incremental` are excluded, finished artifacts stay; recognised only with both `CACHEDIR.TAG` written by cargo and `.rustc_info.json` and a profile directory with `.fingerprint` and `deps`; never with files tracked by git (`CARGO_OUTPUT_GIT_CHECK`), an ecosystem marker file, a build reference or a link/junction; reason `CARGO_BUILD_OUTPUT_DIR`, lines `CARGO_OUTPUT_DIR_EXCLUDED` / `_KEPT` / `CARGO_OUTPUT_DIRS: N of M`, run summary `cargo_output_excluded`; the root `target` (distribution candidate) stays untouched (S87). |
| **Scanner & Tooling Handling** | Raw scanner reports (`--xray`, `--blackduck`, `--trivy`, `--mend`, `--grype`) pass directly to `evaluate_gate.py`; `merge_sboms.py` fallback when `cyclonedx-cli` is absent; `--allow-syft-fallback` enabled under auto mode; auxiliary collectors (`vendored_headers`, `upstream_packages`, `bom_api`, `lfs_staging`) never short-circuit ecosystem generation |

## 3. Optional Un-Inferable Overrides (4 Items Only)

Provide only the values below that cannot be inferred from the repository itself:

| # | Override | When Needed | Example / Target Variable |
|---|---|---|---|
| **1** | **Target SBOM Artifactory Repo / Cosign KMS / Dependency-Track URL** | Uploading signed SBOMs/VEX or using KMS signing in Stage 1/2 | `SBOM_REPO=sbom-local`, `COSIGN_KEY=awskms://...`, `DTRACK_URL=https://...` |
| **2** | **CI Shared Library Repo Link** | Only if `analyze_ci_build.py` warns that external shared CI libraries/templates hide build, package, or signing steps | `SHARED_LIB_URL=https://git.example/ci-shared-lib` |
| **3** | **Air-Gapped Tool Mirror URL** | Only if build agents have no outbound internet and fetch pinned CLIs/DBs from an internal mirror | `ARTIFACTORY_TOOL_MIRROR=https://artifactory.example/tools-local` |
| **4** | **Waiver / Exception Approver** | Optional override for default `owner` / `approver` metadata before promoting `.sbom/manifest.json` to `hard` gate | `approver: security-lead` / `owner: team-platform` |
