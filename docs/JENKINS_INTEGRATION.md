# Jenkins (and TeamCity) Integration Without Kit Changes

`templates/Jenkinsfile.sbom` and `templates/teamcity-settings.kts` run the kit unchanged on any
controller. Everything site-specific is configuration; nothing site-specific lives in the kit.

## 1. Layers

| Layer | Owner | What it does |
| :--- | :--- | :--- |
| `templates/Jenkinsfile.sbom` | CI admins | Resolves settings, binds credentials per step, decides soft vs. hard gate (`UNSTABLE` vs. `FAILURE`). No argument mapping, no secrets. |
| `scripts/sbomkit_ci.sh` / `scripts/Invoke-SbomKitCi.ps1` | kit | CI entry points `generate`, `sign`, `publish-jfrog`, `upload-dtrack`, `gate`; read only `SBOMKIT_*` + the standard secret variables. Identical contract on Linux/macOS and Windows (PowerShell 5.1 and 7). |
| `scripts/run_sbom_pipeline.sh` / `scripts/Invoke-SbomPipeline.ps1` | kit | Stage 0-2 orchestrators (validate, compile exclusions, generate, merge, enrich, verify, hygiene, scan, evaluate). |
| `.sbom/manifest.json` | product team | Product identity, version source, exclusions, waivers, gate policy. |

## 2. Setting resolution (Jenkins)

`build parameter` > `SBOM_DEFAULT_<PARAMETER>` environment variable > built-in default.
Set organisation-wide defaults once as *Global properties > Environment variables* (or folder /
agent node properties). Parameters and `SBOM_DEFAULT_*` names differ on purpose: Jenkins exports
build parameters as environment variables, so equal names would let an empty parameter hide the
global default.

| Parameter | Built-in default | Notes |
| :--- | :--- | :--- |
| `AGENT_LABEL` | `sbom` | Any label expression, e.g. `windows && vs2022`, `linux && docker`. |
| `GATE_MODE` | `auto` | `auto` = hard on tags and on branches matching `RELEASE_BRANCH_REGEX`, soft otherwise. Soft = build `UNSTABLE` when hard criteria fail. |
| `RELEASE_BRANCH_REGEX` | `^(main\|master\|release/.+)$` | Uses `BRANCH_NAME` (multibranch). Plain pipeline jobs are soft unless `GATE_MODE=hard`. |
| `KIT_GIT_URL`, `KIT_GIT_REF`, `KIT_GIT_CREDENTIALS_ID` | empty, `main`, none | Kit checked out to `<workspace>@sbomkit` (outside the scanned workspace). Pin a tag for releases. |
| `KIT_DIR` | `tools/sbom-kit` | Used when `KIT_GIT_URL` is empty; relative to the workspace or absolute (agent-installed kit). A kit inside the repository is excluded from all scans automatically. |
| `MANIFEST` | `.sbom/manifest.json` | Missing manifest: onboarding auto mode (soft); refused on hard-gate builds. |
| `BUILD_COMMAND` | empty | Optional product build before SBOM generation (sh / PowerShell). As a build parameter it is refused on builds that bind signing or publishing credentials (`SBOMKIT_BUILD_COMMAND_PARAMETER_REFUSED`, Build permission alone must not run code before the key is bound); set `SBOM_DEFAULT_BUILD_COMMAND` instead. After a product build, sign/publish run from a copy of the kit stashed before it; a process the build leaves running on the agent is not stopped by that - full isolation needs signing on another agent (Fall B). |
| `DIST_DIR` | empty | Final ship content (unpacked installer/ZIP), never intermediate `BuildResults`. Empty = the kit decides (section 4). |
| `RELEASE_ARTIFACT` | auto | Root SHA-512 + attestation target; `none` disables. |
| `PYTHON_BIN` | auto | Python 3.9+ (Windows Store stubs are skipped; order and `py` launcher fallback: README, "Python interpreter selection"). |
| `TOOLS_BIN_DIR` | empty | Pinned tools from `bootstrap_tools.py`, prepended to `PATH`. |
| `ALLOW_SYFT_FALLBACK` | `false` | Allow Syft when a native ecosystem generator is missing. |
| `ALLOW_PARTIAL` | `false` | Tolerate missing generators; **refused on hard-gate builds** (exit `2`, `SBOMKIT_HARD_GATE_SWITCH_REFUSED`). |
| `SBOMKIT_*` switches (environment) | - | `SBOMKIT_GATE_HARD`, `SBOMKIT_ALLOW_*`, `SBOMKIT_GRYPE_OFFLINE_DB`, `SBOMKIT_SKIP_GRYPE`: on = `1`/`true`/`yes`/`on`, off = empty/`0`/`false`/`no`/`off` (case-insensitive, ASCII white space trimmed); any other value is exit `2` in both wrappers (`SBOMKIT_SWITCH_INVALID`). |
| `SBOMKIT_ALLOW_EMPTY` (environment, no build parameter) | `0` | `1` = a generator part with 0 components is a WARNING instead of exit `2` (passed as `--allow-empty` / `-AllowEmpty`); an SBOM without any component still fails. Set it on the agent or job only where an empty part is expected. Soft gate only: with `SBOMKIT_GATE_HARD=1` it is refused with exit `2` (`SBOMKIT_HARD_GATE_SWITCH_REFUSED`, unusable input, nothing runs), like `SBOMKIT_ALLOW_PARTIAL`. The run summary counts the allowed empty parts (`dispatch_jobs`, `empty_parts`, `empty_part_names`). |
| `SBOMKIT_ALLOW_NOTHING_AUDITED` (environment, no build parameter) | `0` | `1` = a repository without a readable CI/build file is a WARNING instead of exit `2` in the audit step (`--allow-nothing-audited`); audit findings stay advisory. Permitted on hard-gate builds. |
| `SBOMKIT_ALLOW_UNCHECKED_CONTAINERS` (environment) | `0` | `1` = a shipped container the hygiene check cannot open (msi, 7z, cab, ...) is named per file (`SHIP_HYGIENE_UNCHECKED_ALLOWED`, run summary `allow_unchecked_containers`) instead of exit `2`; encrypted/broken archives stay exit `2`. Permitted on hard-gate builds. |
| `SBOMKIT_7ZIP` / `SBOMKIT_7ZIP_SHA256` (environment, E4) | empty | 7-Zip for the msi and cab containers in dist (`verify_ship_hygiene.py --sevenzip` / `--sevenzip-sha256`; `generate` passes them as the pipeline options `--sevenzip-bin` / `-SevenZipBin` and `--sevenzip-sha256` / `-SevenZipSha256`, checked before any kit step: not usable, inside the repository or the output directory, another program than the pin = exit `2` `FATAL_SEVENZIP_BIN_UNUSABLE`, else `SEVENZIP_SELECTED`): an absolute path outside the repository and dist; empty = `7z`, `7zz` or `7za` from absolute PATH entries (looked up only when dist has an msi/cab); `off` = none. With it msi/cab are listed (paths, count, size checked first), extracted to a neutral work directory and every file is checked like an archive member, also inside a zip (`SHIP_HYGIENE_7ZIP: <n> msi and <m> cab container(s) opened with 7-Zip <version> (...)`). The pin binds the run to one program (another sha256, a missing explicit program or one inside the repository is exit `2`); without a pin: `SHIP_HYGIENE_7ZIP_UNPINNED` (warning). Without 7-Zip a container can be declared unopened in `waivers.unopened_containers` (name + sha256; `docs/WAIVER_GOVERNANCE.md`). |
| `SBOMKIT_ALLOW_SCANNER_IGNORES` (environment) | `0` | `1` = scanner-side ignores without a kit waiver are notes (`--allow-scanner-ignores`, line `SCANNER_IGNORES_TRUSTED`). **Soft gate only**: with `SBOMKIT_GATE_HARD=1` the wrapper refuses it (exit `2`, `SBOMKIT_HARD_GATE_SWITCH_REFUSED`), `enforce_gate.py --mode hard` rejects such a report (exit `2`, `FATAL_SCANNER_IGNORES_NOT_PERMITTED`); on a soft build the `gate` step evaluates it with `--mode soft` and returns the code of the hard criteria (`GATE_SOFT_BUILD`). |
| `SBOMKIT_NO_FIX_HARD` (environment) | empty | `<scanner>[,<scanner>]` out of `grype`, `xray`, `blackduck`, `trivy`, `mend` (exact lower-case names): with `only_fixed_for_hard_gate=true`, findings of these scanners at a failing severity whose report names no fixed version count as hard breaches (`GATE_NO_FIX_HARD`) instead of advisory (`GATE_NO_FIX_ADVISORY`; Xray violations and Black Duck never report one). Joined with the manifest's `policy.no_fix_hard_scanners`; pipeline option `--no-fix-hard` / `-NoFixHard`; run summary `no_fix_hard`, gate report `no_fix_hard_scanners`. Empty = previous behaviour. An unknown name is exit `2` (`NO_FIX_HARD_INVALID`). |
| `SBOMKIT_SKIP_DELIVER_SBOM` (environment, E6) | `0` | Delivery is the **default** (decisions 2026-12-02): the `deliver-sbom` step (every template runs it after `sign`) puts the product SBOM of the run into the delivery folder of the run (`dist_dir` of the run summary) as `<dist>/sbom/<product>.cdx.json`, with this run's `.sig`, the attestations of shipped files and, with `COSIGN_PUBKEY` (a public key file), `<product>.cdx.json.pubkey.sha256` (SHA-256 of the DER public key, never key material); never in auto mode (`SBOM_DELIVER_SKIPPED`). `1` = skip (`SBOMKIT_DELIVER_SKIPPED`). Orchestrators: default on in manifest mode, `--skip-deliver-sbom` / `-SkipDeliverSbom` to skip; `generate` passes it (it does not sign). Section 5. |
| `SBOMKIT_BUILD_NUMBER` (environment) | empty | Passed by `generate` as `--build-number` / `-BuildNumber` (the orchestrator appends it to the product version). Never taken from the CI system's own number by the kit; each template has a commented line that sets it from `BUILD_NUMBER` / `%build.number%` / `github.run_number` / `CI_PIPELINE_IID` - off by default, so versions of existing projects do not change silently. |
| `SBOMKIT_ALLOW_NO_SCANS` / `SBOMKIT_STRICT_PROJECT_PYTHON` (environment) | `0` | Passed by `generate` as `--allow-no-scans` / `-AllowNoScans` and `--strict-project-python` / `-StrictProjectPython`. Decision 2.2 (09.12.2026): a run in which no scanner report was evaluated ends with exit `2` also on a soft gate (`SOFT_WARN_SCAN_FAILED`); `SBOMKIT_SKIP_GRYPE=1` without another scanner report therefore needs `SBOMKIT_ALLOW_NO_SCANS=1` (the gate then names that nothing was scanned). `SBOMKIT_STRICT_PROJECT_PYTHON=1` keeps a project Python requirement no interpreter fulfils at exit `2` (`FATAL_PROJECT_PYTHON_NOT_FOUND`) also in auto mode, where it is otherwise advisory (`PROJECT_PYTHON_MISMATCH`). |
| `SBOMKIT_ACCEPT_CARGO_INTERMEDIATES` (environment) | `0` | Passed by `generate` as `--accept-cargo-intermediates` / `-AcceptCargoIntermediates`: the operator accepts the files of dist below verified Cargo intermediate directories as "not checked" (counted, `SHIP_HYGIENE_CARGO_INTERMEDIATES_NOT_CHECKED`, run summary `ship_cargo_not_checked` with `accepted by operator`, ship report `cargo_intermediates_accepted_by=operator`). `generate` always runs the pipeline on a soft gate, which accepts them on its own as `soft_gate_default`; the `gate` step with `SBOMKIT_GATE_HARD=1` takes only the operator's acceptance and otherwise ends with exit `2` (`FATAL_SHIP_CARGO_NOT_ACCEPTED`). |
| `SBOMKIT_NON_CODE_CHECK` (environment) | `0` | K2, **experimental - not a guarantee** (review 6, 10.12.2026): `1` switches on the kit's check of a documentation/specification repository, passed by `generate` as `--enable-non-code-check` / `-EnableNonCodeCheck`; any other value than `0`/`1` (and the kit's other spellings of on/off) is exit `2` (`SBOMKIT_SWITCH_INVALID`). The only other way to switch it on is `non_code_check.enabled: true` in a manifest **outside** the repository under test (`SBOMKIT_MANIFEST` pointing there; a JSON manifest - review 8: a YAML manifest with a `non_code_check` section is exit `2`); `enabled: true` in the repository's own `.sbom/manifest.json` does **not** switch it on, also not under another spelling such as `\\localhost\C$\...` or `\\?\C:\...` (review 7/8: the repository is no source of trust, membership is decided by path and by file identity; it is named "given but without effect"; "outside" means outside what the repository's authors control), and `0` means only "no switch from CI". `enabled: false` in a manifest does not switch off `1`. Off (default): the check does not run (`NON_CODE_CHECK: off`, run summary `non_code_check=off` - code repositories show `off` where they showed `not_applicable` before), and a repository without components takes the normal path (exit `2`, `FATAL_NOTHING_VERIFIED`). The two K2 variables below act only when it is on; then the confirmation and acceptances of the repository's own manifest are used as well. Known limits: README and ENTSCHEIDUNGEN.md section 11. |
| `SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS` (environment) | empty | K2 (only with `SBOMKIT_NON_CODE_CHECK=1`): reason text, passed by `generate` as `--confirm-no-software-components` / `-ConfirmNoSoftwareComponents` (also manifest `non_code_check.confirm_no_software_components`). A documentation/specification repository ends green with an SBOM without components only when the kit's own check of the whole tree passes (`PASS: NON_CODE_OR_SPEC_REPO`); with a manifest and on the hard gate (`gate` step with `SBOMKIT_GATE_HARD=1`, checked by `enforce_gate.py`) the confirmation is needed in addition. Never enough alone. |
| `SBOMKIT_ACCEPT_NON_CODE_FINDINGS` (environment) | empty | K2 (only with `SBOMKIT_NON_CODE_CHECK=1`): `<class>=<reason>[;<class>=<reason>]` with the classes `legacy_office` (.doc/.xls/.ppt without macros or embedded objects), `fonts`, `os_metadata` (`.DS_Store`/`Thumbs.db` of a file browser, structure checked), `data_config` (YAML/JSON data with container or job keywords, confirmed as data by the operator) and `pdf` (every PDF; review 5, the user's confirmation is pending); passed by `generate` as `--accept-non-code-finding` / `-AcceptNonCodeFinding` (also manifest `non_code_check.accept_findings`). Default: such files are a finding and the run is not green; accepted ones stay counted and named in the check result, the SBOM property, the gate line and the run summary (`non_code_accepted`), each with its source (`via CI variable`; `generate` also passes `--non-code-input-from-ci` / `-NonCodeInputFromCi`). A reason must be a sentence (placeholders such as `?`, `TODO`, `n/a` and texts under 4 characters are refused). "CI variable" means: set by whoever runs the job - when the job definition (Jenkinsfile, workflow) lies in the repository under test, this is a statement of that repository as well (ENTSCHEIDUNGEN.md section 10). |
| `SBOMKIT_SCAN_GIT_IGNORED` / `SBOMKIT_NO_SDK_SCAN` (environment, E3/E6) | `0` | Passed by `generate` as `--scan-git-ignored` / `-ScanGitIgnored` (auto mode: the git-ignored directories of the top two levels are scanned too) and `--no-sdk-scan` / `-NoSdkScan` (no check of the SDK/package folders for supplier SBOMs). Each run writes its status file `sbom_status.json` into the output directory; all four templates archive it with the other evidence (Jenkins names a missing one: `SBOMKIT_STATUS_FILE_MISSING`). |
| `GRYPE_OFFLINE_DB` | `false` | No DB update; pre-seed `GRYPE_DB_CACHE_DIR` (air-gapped agents). |
| `SCANNER_REPORTS` | empty | `xray=<path>,trivy=<path>,blackduck=<path>,mend=<path>` (reports produced elsewhere). |
| `SIGNING` | `auto` | `auto` = sign when key credentials are configured, **required on hard-gate builds**; `required`; `skip` (logged as warning on hard-gate builds). |
| `COSIGN_KEY_CREDENTIALS_ID` / `COSIGN_PASSWORD_CREDENTIALS_ID` | empty | *Secret file* (cosign private key) / *Secret text* (key password). |
| `PUBLISH_MODE` | `archive` | `jfrog-cli` additionally uploads evidence with `jf rt u` (needs `JF_URL`, `JF_TOKEN_CREDENTIALS_ID`, `JF_TARGET`; no hidden repository default). |
| `DT_URL` / `DT_API_KEY_CREDENTIALS_ID` | empty | Dependency-Track upload (`--wait` for processing) when both are set. `http://` is refused (exit `2`) unless `SBOMKIT_DT_ALLOW_INSECURE_HTTP=1` (the API key then travels unencrypted); the upload counts as done only after HTTP 2xx with a token (`DT_UPLOAD_RESULT: N of N upload(s) confirmed`). |
| `CLEAN_WORKSPACE` | `false` | Delete the workspace in `post { cleanup }`. Stale SBOM outputs are handled independently (section 4). |

Pull requests from forks never get credentials: signing, publishing and Dependency-Track are skipped.

## 3. Credentials

| Secret | Jenkins credential type | Reaches the tool as |
| :--- | :--- | :--- |
| cosign private key | Secret file | `COSIGN_KEY` (path to a temporary file) |
| cosign key password | Secret text | `COSIGN_PASSWORD` (cosign reads it from the environment) |
| JFrog access token | Secret text | `JF_ACCESS_TOKEN` (+ `JF_URL`): JFrog CLI reads both from the environment; no `jf config add --access-token=...` |
| Dependency-Track API key | Secret text | `DT_API_KEY` (`upload_dependency_track.py --api-key-env DT_API_KEY`) |

Dependency-Track team permissions for that API key: `BOM_UPLOAD` (plus `PROJECT_CREATION_UPLOAD` when the
project is auto-created) for the SBOM upload, and additionally `VULNERABILITY_ANALYSIS` for `--vex`
(`PUT /api/v1/vex`); without it the VEX upload fails with HTTP 403 and the script names the missing permission.
Every upload error is exit `2` with a `FATAL_DT_*` line; redirects are refused, and the response must carry
`{"token": <UUID>}` (`DT_UPLOADED ... token=`), otherwise nothing counts as uploaded.

Rules enforced by `tests/test_enterprise_ci_generalization.py`:
* no secret on a command line, no `credentials()` in a pipeline-wide `environment {}` block;
* all `sh`/`powershell` blocks are single-quoted Groovy strings (no Groovy interpolation);
* each credential is bound only around the one step that needs it;
* TeamCity secrets are `password(...)` parameters and never referenced as `%env.SECRET%` in script text.

Anti-patterns seen in real pipelines and how the kit avoids them: tokens embedded in
`git ls-remote https://<token>@host/...` URLs that are then logged, and `curl -H "Authorization: ..."`
inside `bat` steps. Use the Git plugin with a credentials ID (`KIT_GIT_CREDENTIALS_ID`) and
environment-based tools instead.

## 4. Persistent workspaces, parallel builds, idempotency

* `generate` always runs the orchestrator with `--clean`/`-Clean`: kit-owned outputs in
  `build_sbom/` are removed before the run (unrelated files are never touched).
* Without `--clean`, the run marker `build_sbom/.sbom-kit-run.json` lets the next run remove exactly
  the files the previous run produced; an aborted run makes the next run fail closed until `--clean`.
  No part is reused (marker schema 3): every file left in `parts/` is moved to `parts_modified/` and
  reported (`RUN_STATE_PART_UNRECORDED`, `RUN_STATE_PARTS: reused 0 of M part file(s) ...`); a kit output
  versioned in the repository is exit `2` (`RUN_STATE_TRACKED_OUTPUT`); a run whose output directory another
  run took over with `--clean` ends with exit `3` at `finish`.
  The caller's `PYTHONPATH`, `PYTHONINSPECT`, `PYTHONSTARTUP`, `PYTHONBREAKPOINT`, a relative
  `PYTHONUSERBASE`/`PYTHONHOME`, empty or relative `PATH` entries and `SBOM_EXTRA_EXCLUDE_GLOBS` are discarded
  (`<NAME>_IGNORED`); tools are never taken from inside the repository unless given as a path
  (`TOOL_IN_REPO_IGNORED`, `PYTHON_SELECTED`).
* Upstream parts (TeamCity Stage 1a, hybrid case B) are handed over explicitly with
  `--input-parts-dir` / `-InputPartsDir` / `SBOMKIT_INPUT_PARTS_DIR`; an empty hand-off fails.
* `SBOMKIT_DIST_DIR` unset (one decision for both orchestrators, `pipeline_helpers.py select-dist`):
  manifest mode uses only `--dist-dir` or `<repo>/dist`; a missing directory is exit `2`
  (`DIST_DIR_MISSING`). Auto mode searches `detected_output_dirs` of `ci_analysis.json`, then `dist`, `out`,
  `bin/Release`, `target`; more than one candidate with files is exit `2` (`FATAL_DIST_AMBIGUOUS`, all named;
  set `SBOMKIT_DIST_DIR` then). In auto mode a missing or empty dist directory is not fatal: an
  empty staging dir under the output directory is used with `--allow-empty-dist`. The choice is logged as
  `DIST_DIR_SELECTED`.
* Ship hygiene (`verify_ship_hygiene.py`, with `--repo-root`) exits `2` when it could not check everything
  (`FATAL_SHIP_HYGIENE_INCOMPLETE`, coverage line `SHIP_HYGIENE_COVERAGE: N of M files checked`), also for a
  missing or empty dist (`--allow-empty-dist` only for an empty one). Legacy files are recognised by path,
  content hash and name (`--allow-legacy-name-only` makes pure name hits a warning); legacy globs that select
  0 files in the repository are exit `2` unless `SBOMKIT_ALLOW_LEGACY_ABSENT=1` (legacy tree removed; pipeline switch `--allow-legacy-absent` / `-AllowLegacyAbsent`, permitted on hard-gate builds, run summary `allow_legacy_absent`, `legacy_absent`).
* Each subsystem generator (cdxgen, cyclonedx-*, Syft) gets `SBOMKIT_GENERATOR_TIMEOUT` seconds
  (default 1800). A failed or timed-out generator never leaves a 0-byte/truncated part behind.
  A Syft fallback for an ecosystem rooted at the repository root is skipped
  (`covered_by_fallback`) because the final whole-repo Syft scan already covers it.
  That whole-repo scan (`fallback_dir_scan`) with 0 components is `WARNING: FALLBACK_SCAN_EMPTY: ...` (exit `0`,
  no switch, also on a hard gate) when another part has components; when it stood in for `covered_by_fallback`
  roots this needs `SBOMKIT_ALLOW_PARTIAL=1` (the line then names those roots), otherwise exit `2`
  (`FATAL_EMPTY_PART`). Any other empty part stays exit `2` (S86).
* Auto mode excludes the intermediate directories (`<profile>/build`, `deps`, `.fingerprint`, `incremental`) of
  Cargo build output directories under any name (`target-main`, `target-rel`, `build.target-dir` of the
  repository's `.cargo/config.toml`); finished artifacts stay. Recognised only with both `CACHEDIR.TAG` written by
  cargo and `.rustc_info.json` and the profile structure; never with git-tracked files, an ecosystem marker file, a
  build reference or a link/junction; the plain `target` (distribution candidate) stays. Lines
  `CARGO_OUTPUT_DIR_EXCLUDED` / `CARGO_OUTPUT_DIR_KEPT`, `CARGO_OUTPUT_GIT_CHECK` and `CARGO_OUTPUT_DIRS: N of M ...`,
  run summary `cargo_output_excluded` / `cargo_output_excluded_globs` (S87, README "Cargo build output directories").
* `disableConcurrentBuilds()` serialises builds of one job; Jenkins gives concurrent jobs separate
  workspaces (`@2`). Shared tool caches are protected by the file lock in `bootstrap_tools.py`.
  A shared `GRYPE_DB_CACHE_DIR` should be pre-seeded and used with `GRYPE_OFFLINE_DB=true` when several
  executors share one agent (no concurrent DB updates).

## 5. Gate semantics ("nothing verified is never green")

`enforce_gate.py --mode hard` exits:
* `0` only when at least one scanner report was loaded **and** the SBOM has at least one component;
* `1` for unwaived policy breaches;
* `2` for missing, unreadable or foreign-shaped reports (also a report without `loaded_scans`), scanner
  integrity failures, `loaded_scans=0` (`--allow-no-scans`, `--skip-grype` without other reports) or
  `sbom_component_count=0`;
* `2` as well when `enforce_gate.py` itself crashes (`FATAL_GATE_CRASHED: ...`), never `1`: a crash is no breach.

Scanner-side ignores (ignore file, VEX, Xray ignore rule, Black Duck remediation) above the threshold are findings
unless a kit waiver covers them (`SCANNER_SUPPRESSED: N ...`); `SBOMKIT_ALLOW_SCANNER_IGNORES=1` /
`--allow-scanner-ignores` makes them notes (`SCANNER_IGNORES_TRUSTED`) on a soft gate only. Further lines:
`GATE_NO_FIX_ADVISORY` (findings without fix version counted as advisory under `only_fixed_for_hard_gate`; the line
names the setting, `only_fixed_for_hard_gate=true; no_fix_hard=<scanners|none>`), `GATE_NO_FIX_HARD` (only when
`SBOMKIT_NO_FIX_HARD` / `policy.no_fix_hard_scanners` names a scanner: how many findings without fix version of these
scanners count as breach, also `0`), `SHIP_CHECK_UNCHECKED_ALLOWED`, `SHIP_CHECK_PRIVATE_KEYS_WAIVED` (shipped private keys accepted by
`waivers.shipped_private_keys`); `GATE_EVALUATED` ends with `scanner_suppressed=N`. A gate report without the new
fields (`allow_scanner_ignores`, `scanner_suppressed_findings`, `ship_check_unchecked_allowed`,
`ship_check_private_keys_waived`, `advisory_no_fix_findings`) or with contradictions is exit `2` (`FATAL_GATE_REPORT_INVALID`). The
fields `only_fixed_for_hard_gate` and `no_fix_hard_scanners` are optional (a report of an older kit says
`no_fix_hard=not recorded`); when present they are checked, and a finding marked `no_fix_hard` without them is exit `2`. Suppressed findings only
appear in scanner reports produced with Trivy `--show-suppressed` / Xray `include_ignored`.

`generate` itself (`sbomkit_ci.sh` / `Invoke-SbomKitCi.ps1`) exits `2` when a kit step verified nothing and passes
that code through unchanged: manifest without `product.name` or with a missing/unresolvable `product.version_source`,
a generator part with 0 components (unless `SBOMKIT_ALLOW_EMPTY=1`; with another completed part the line is
`FATAL_EMPTY_PART`, the empty fallback scan alone is `FALLBACK_SCAN_EMPTY`, see section 4), an SBOM with 0 components, a missing or
unreadable SBOM/manifest in the compliance step, signing without `cosign` or with an empty SBOM (a step's usage error
is exit `2` as well, then without `FATAL_NOTHING_VERIFIED`); exit `3` (`RUN_STATE_REFUSED`) is passed through too.
`SBOMKIT_ALLOW_PARTIAL`, `SBOMKIT_ALLOW_EMPTY` and `SBOMKIT_ALLOW_SCANNER_IGNORES` with `SBOMKIT_GATE_HARD=1` are
unusable input: `generate` stops with exit `2` before anything runs, one line per switch
(`ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: <SWITCH> is not permitted on hard-gate (release) builds: <reason> (CI: <SWITCH>=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run`;
the pipelines refuse `--allow-partial` / `--allow-empty` / `--allow-scanner-ignores` with `--mode hard` the same
way). These 3 of the 11 `--allow-*` switches of the pipelines are refused; the others are permitted on a hard gate.
The TeamCity
PowerShell steps also exit `2` when the kit entry point is missing or leaves no exit code. The TeamCity sign steps
always run: an empty `env.COSIGN_KEY` on a hard gate or with `env.SBOMKIT_SIGNING=required` is exit `2`
(`SBOMKIT_SIGNING_REQUIRED`); `env.SBOMKIT_SIGNING=skip` is the explicit opt-out (warning on a hard gate).
Every PASS line names its basis, e.g. `SBOM_GATE_PASS (advisory_warnings=0; scanners=1[grype]; sbom_components=5)`.
The pipeline always evaluates the hard criteria; soft builds turn a failure into `UNSTABLE`.

**No signature under "nothing verified" (S97).** An SBOM whose policy gate ends with exit `2` (nothing verified, scan
integrity failure, unusable gate report - every exit-`2` case above) is never signed or attested by the kit's CI
`sign` step or by the orchestrators, on a soft gate as well as on a hard one: to its recipient a signature looks like a
verified SBOM. The rule lives in one place,
`sbom_run_state.py sign-check --out-dir <out> --gate-hard 0|1 [--previous-run-id <id>] [--result-file <file>]`:
* the CI `sign` step of both wrappers runs it before anything is signed; the wrapper command `sign-check` runs it alone
  (no secret needed);
* both orchestrators (`run_sbom_pipeline.sh --key` / `Invoke-SbomPipeline.ps1 -Key`, or `COSIGN_KEY` in the
  environment) no longer sign in Stage 1: they say `SIGN_AFTER_GATE`, and after Stage 2 and `finish` they run the
  check (`--gate-hard 1` with `--mode hard`) and sign the SBOM, the attestations and the companions in one call - or
  nothing. A refusal leaves the exit code of the run as the gate gives it (soft: `0`, hard: `2`), prints the
  `SIGN_REFUSED_*` line and `SKIP_SIGN_COMPANIONS: ... (signing refused: <id>)`, and records `signed=0` and
  `sign_status=refused:<id>` in the run summary (`signed=1`, `sign_status=signed` after signing). They merge these keys
  into the summary (`summary --merge`) and record the signatures on the completed run (`finish --amend`). The run
  summary itself goes to `sbom_run_state.py summary --set-file <file>` (NUL-terminated `key=value` records, written by
  both pipelines into the output directory and removed after the call): a Windows command line holds at most 32767
  characters, the summary of a large repository more (repo round 2, 11.12.2026). A hard-gate
  run whose signature was refused although the gate passed ends with exit `2` (`SBOMKIT_SIGN_REFUSED`).
* the stand-alone signing scripts (`invoke_sbom_signing.sh`, `Invoke-SbomSigning.ps1`) stay tools without a gate: they
  sign what they are given.

**What changes for existing users of `--key` / `-Key` / `COSIGN_KEY` (orchestrators, S97).** The signature files
(`.sig`, `.att.jsonl`, companions) now appear between Stage 2 and Stage 3, no longer in Stage 1; Stage 1 prints the new
line `SIGN_AFTER_GATE`. A run whose gate ends with exit `2` gets no signature: a soft run still ends with exit `0`, so
the refusal shows only in the lines `SIGN_REFUSED_GATE_EXIT_2` and `SKIP_SIGN_COMPANIONS: ... (signing refused: ...)`
and in the run summary (`signed=0`, `sign_status=refused:<id>`) - check `sign_status` where a signature is required;
a hard run ends with exit `2`, also when its gate passed but the signature was refused (`SBOMKIT_SIGN_REFUSED`). A
cosign failure (missing binary, wrong key or password) now shows only at the end of the run, after the scans: the run
removes the signatures that call wrote, records `sign_status=failed:<rc>`, still runs Stage 3 (the gate verdict is
printed) and ends with the higher of the signer's code and the gate's code (`SBOMKIT_SIGN_FAILED ... Stage 3 ended
with exit <n>; the run ends with exit <m>`). The signer's code counts as before in PowerShell and now in bash alike:
hard gate `2`, otherwise `2`/`3` kept and any other failure `1` (bash passed it on unchanged before). With the hashes
of the check (`--expect-sha256` / `-ExpectSha256`, set by the orchestrators and the CI `sign` step) the signing
scripts hash every signed file before and after each cosign call; a change in between - also a file that is gone or
cannot be read - removes that call's output (`SIGN_INPUT_CHANGED`, exit `2`). A file that cannot be removed (held
open by another process) is named, `SIGN_PARTIAL_NOT_REMOVED`, and listed in the run summary key `sign_partial_left`
(the key is in every run summary; empty = nothing left behind); the summary and the run marker are written all the same and `SBOMKIT_SIGN_FAILED` says that not everything was
removed - delete the named files before anything is published. A failed call that overwrote or deleted an earlier
signature (a second `sign`) says that it is lost (`SIGN_PARTIAL_REMOVED ... are lost (...): sign again`). After
signing, `finish --amend` records only what signing writes for this run - the signature, certificate and bundle names
of the SBOM, VEX and gate report, the attestation of each artifact the run summary names, and the run summary; a file
of the run that changed meanwhile keeps its recorded hash (`RUN_STATE_AMEND_KEPT_OLD`), so a later `sign-check`
refuses it (`SIGN_REFUSED_NOT_THIS_RUN`). Any other `*.sig`, `*.cert`, `*.bundle` or `*.att.jsonl` in the output
directory (also in a sub-directory) is not recorded and is named in the `sign` step and the run
(`RUN_STATE_AMEND_SKIPPED_FOREIGN`): an upload that takes `*.sig` by pattern would publish it - remove it first.

The CI `sign` step (both wrappers) records a successful signature like the orchestrators: `signed=1`,
`sign_status=signed` in the run summary and the signature files in the run marker (`finish --amend`), so a second
`sign-check` or `sign` still passes and the next run removes them as the previous run's outputs. It runs
`sbom_run_state.py` with the interpreter the run summary names (`python_exe`, written by `generate`); before S97 the
`sign` step needed no Python. On an agent or image where that path does not exist the step ends with exit `2`
(`FATAL_PYTHON_NOT_FOUND: the interpreter the run summary names ... (run 'generate' on this agent again)`;
`SBOMKIT_PYTHON_BIN` does not replace a recorded interpreter). GitLab: run `sbom:sign` on the same image (the same
interpreter path) as `sbom:generate`.

The check answers with the exit code the `gate` step gives the same report (`--gate-hard 0` and
`allow_scanner_ignores=1` in the run summary: the soft reading of the `gate` step). A refusal is exit `2` with one line
and nothing is signed: `SIGN_REFUSED_GATE_EXIT_2` (the line quotes the gate's reason, e.g. `FATAL_NOTHING_VERIFIED`).
The gate result must be the result of the run whose SBOM is signed, and a missing one is no pass:
`SIGN_REFUSED_NO_KIT_RUN` (no run summary; a run marker that is missing, unreadable, unfinished or without `run_id`),
`SIGN_REFUSED_GATE_RESULT_MISSING` (no `gate-report.json`), `SIGN_REFUSED_NOT_THIS_RUN` (a file that decides or is
signed - gate report, run summary, SBOM and every companion present (`product.vex.json`, `product.cdx.vex.json`) - is
not recorded by that run or changed after it; or the gate report's `sbom_component_count` is not the SBOM's),
`SIGN_REFUSED_EARLIER_BUILD` (the run marker still carries the `run_id` the template read before its generate step,
`SBOMKIT_PREVIOUS_RUN_ID`: this build started no run, so an earlier build's result neither permits nor blocks
signing); `SIGN_REFUSED_CHECK_FAILED` for an unexpected error of the check, also a missing or unusable Python (both
wrappers: exit `2`). Gate exit `0` and `1` sign as before (`SIGN_GATE_CHECK: ... gate exit 0|1 ...`); exit `1` stays
advisory on a soft gate. The SHA-256 the check bound for each signed file goes to the signing script
(`--expect-sha256 <name>=<hex>` / `-ExpectSha256`), which hashes the file again right before cosign reads it
(`SIGN_INPUT_CHANGED`, exit `2`). Limit: these bindings protect against stale, swapped or late files in the output
directory; they are no protection against someone with write access to the workspace, who can rewrite the files and
the run marker together.

The templates keep the build result the `gate` step gives, and **nothing is uploaded when the policy gate of the run
ends with exit `2` - with or without a signature configuration - and nothing after a refused signature, on a soft gate
as on a hard one** (decisions 2026-12-01 and 2026-12-02). The rule lives in the kit, not only in the templates: the
wrapper commands `publish-jfrog` and `upload-dtrack` (both wrappers) run
`sbom_run_state.py publish-check --out-dir <out> --gate-hard 0|1 [--previous-run-id <id>]` before they upload - the
rule of `sign-check` (the same run binding and gate verdict, the same code) with its own lines and exit `2`, nothing
uploaded: `PUBLISH_REFUSED_GATE_EXIT_2` (the line quotes the gate's reason), `PUBLISH_REFUSED_NO_KIT_RUN` (also: no run
summary in the output directory - only the output of a kit run is uploaded), `PUBLISH_REFUSED_GATE_RESULT_MISSING` (a
missing gate result is no pass), `PUBLISH_REFUSED_NOT_THIS_RUN`, `PUBLISH_REFUSED_EARLIER_BUILD` (an earlier build's
result does not count) and `PUBLISH_REFUSED_CHECK_FAILED` (an unexpected error, also no usable Python). Gate exit `0`
and `1` upload as before (`PUBLISH_GATE_CHECK: ... upload permitted`; exit `1` stays advisory on a soft gate). The
wrapper command `publish-check` runs the check alone (no secret needed): Jenkins and TeamCity ask it before the upload,
so a refusal is a named skip (`SBOMKIT_PUBLISH_SKIPPED`) and the build keeps its colour; GitHub and GitLab call the
upload commands directly, whose exit `2` makes the upload step red (the gate step is red on exit `2` there anyway).
The orchestrators upload nothing. The evidence stays archived in the CI system itself (Jenkins `archiveArtifacts`,
TeamCity `publishArtifacts`, the job artifacts of GitHub and GitLab). A build without a signature configuration (last
row) uploads its SBOM unsigned when its gate ends with exit `0` or `1`, as before.

| Signature refused (`sign-check` exit `2`) | soft gate | hard gate |
| :--- | :--- | :--- |
| Jenkins (`Jenkinsfile.sbom`) | stage 4: `SBOMKIT_SIGN_REFUSED`, build `UNSTABLE`; stage 5: no JFrog / Dependency-Track upload (`SBOMKIT_PUBLISH_SKIPPED`), evidence archived; stage 6 runs (`UNSTABLE` on a gate failure). "Restart from Stage" 5: the upload switches come only from stage 0 (no `environment {}` block) - a restart without the env values of the skipped stages uploads nothing | stage 4: `SBOMKIT_SIGN_REFUSED`; stage 5: no upload (`SBOMKIT_PUBLISH_SKIPPED`), evidence archived; stage 6: `FAILURE` - by the gate itself (exit `2`) or, when the gate passed, by `SBOMKIT_SIGN_REFUSED: the policy gate passed, but ...` |
| TeamCity (`teamcity-settings.kts`) | sign step green with a `WARNING` (`SBOMKIT_SIGN_REFUSED`), sets `env.SBOMKIT_SIGN_REFUSED=1`; the upload steps upload nothing and say so (`SBOMKIT_PUBLISH_SKIPPED`, `WARNING`); gate step as usual; evidence published. Each upload step also runs `publish-check` itself and uploads only on exit `0` (exit `2`: `SBOMKIT_PUBLISH_SKIPPED`, step green with a `WARNING`; another code: the step fails) - also when the sign step did not run or no signature is configured | sign step fails with the code of the check (`2`): the build stops there, no upload, no gate step; evidence published (`ALWAYS` step) |
| GitHub Actions (`github-actions-sbom.yml`) | sign step red (exit `2`): the upload steps 6a/6b do not run; job red | the same |
| GitLab CI (`gitlab-ci.sbom.yml`) | `sbom:sign` red (exit `2`): `sbom:publish` needs it and does not run; pipeline red | the same |
| Orchestrators (`run_sbom_pipeline.sh` / `Invoke-SbomPipeline.ps1` with a key) | not signed, exit code of the gate (`0`), `signed=0` | not signed; exit `2` - by the gate, or `SBOMKIT_SIGN_REFUSED` when the gate passed |
| **Gate exit `2`, signature not configured or not reached** (`publish-check` exit `2`, E1) | Jenkins: stage 5 `SBOMKIT_PUBLISH_SKIPPED` after the `PUBLISH_REFUSED_GATE_EXIT_2` line, build `UNSTABLE`, no upload, evidence archived; stage 6 runs (`UNSTABLE` as before). TeamCity: the upload steps upload nothing, green with a `WARNING` (`SBOMKIT_PUBLISH_SKIPPED`); the gate step as before (soft: `WARNING`). GitHub: steps 6a/6b red (exit `2`, `PUBLISH_REFUSED_GATE_EXIT_2`), nothing uploaded; step 8 (gate) runs and is red as before. GitLab: `sbom:publish` red (exit `2`), nothing uploaded; `sbom:gate` red as before | Jenkins: stage 5 `SBOMKIT_PUBLISH_SKIPPED`, no upload; stage 6: `FAILURE` by the gate (exit `2`). TeamCity: the upload steps as on a soft gate; the gate step fails (exit `2`). GitHub/GitLab: as on a soft gate |
| **Signature not configured** (`SIGNING=skip`, or no key on an `auto` build) - no `sign-check` runs, nothing is refused by it | Jenkins: stage 4 skipped, stage 5 uploads the unsigned SBOM when `publish-check` permits it (gate exit `0`/`1`); TeamCity: sign step green (`SBOM signing skipped ...`), the upload steps upload after `publish-check` exit `0`; GitHub: step 5 skipped (`skip`) or green with a notice (no key), steps 6a/6b upload (gate exit `0`/`1`); GitLab: `sbom:sign` green (`SBOM signing skipped ...`), `sbom:publish` uploads (gate exit `0`/`1`) | no key (`auto`/`required`): every template fails before anything is uploaded (`SBOMKIT_SIGNING_REQUIRED` / `SBOM signing is required ...`); `SIGNING=skip`: a `WARNING` line, then the same as on a soft gate - the unsigned SBOM is uploaded |

**Own SBOM into the delivery folder (E6, decisions 2026-12-02; default on in manifest mode).** The convention of the consuming side (a project that
stages this delivery as an SDK folder reads `sbom/<name>.cdx.json` there) is produced by
`sbom_run_state.py deliver --out-dir <out> --gate-hard 0|1 [--previous-run-id <id>] [--pubkey <file>]`: after gate and
signing it copies the product SBOM of the run into `<dist>/sbom/<product>.cdx.json` (`<dist>` = `dist_dir` of the run
summary, the folder the ship hygiene checked; `<product>` = the SBOM's `metadata.component.name` reduced to
`A-Z a-z 0-9 . _ -`), next to it this run's `<product>.cdx.json.sig` (or `.bundle`), the attestations
`<file>.cyclonedx.att.jsonl` of files that lie in the delivery folder and, with `--pubkey`, the fingerprint file
`<product>.cdx.json.pubkey.sha256` - never a private key or a keyless certificate (`SBOM_DELIVER_NOT_INCLUDED` names
what was left out). Each written file is named with its SHA-256 (`SBOM_DELIVER_FILE`), then `SBOM_DELIVERED`; the run
summary records `sbom_delivery` (`delivered` / `refused:<id>`), `sbom_delivered`, `sbom_delivered_sha256`,
`sbom_delivered_files`, `sbom_delivered_signature`, the run marker records the files (`delivered`). The rule of
`sign-check` applies with its own ids (exit `2`, nothing written): `DELIVER_REFUSED_GATE_EXIT_2`,
`DELIVER_REFUSED_NO_KIT_RUN`, `DELIVER_REFUSED_GATE_RESULT_MISSING`, `DELIVER_REFUSED_NOT_THIS_RUN`,
`DELIVER_REFUSED_EARLIER_BUILD`, `DELIVER_REFUSED_CHECK_FAILED`; besides `DELIVER_REFUSED_NO_DIST_DIR` (no delivery
folder, or only the empty staging folder of the output directory), `DELIVER_REFUSED_NO_PRODUCT_NAME`,
`DELIVER_REFUSED_LINK` (the kit never writes through a link or junction) and `DELIVER_REFUSED_OUT_DIR_IN_DIST` (the
output directory lies in the delivery folder: its archive would be shipped and scanned); an unexpected error, or a
file that cannot be moved to the archive without loss, is `DELIVER_FAILED`. **Archive instead of delete (decision
2026-12-02): nothing in `<dist>/sbom` is deleted or overwritten.** Every file under a name the delivery needs (its
targets, the list, the names derived from the SBOM: `.sig`, `.bundle`, `.pubkey.sha256`) - whoever wrote it - and
every file of an earlier kit delivery the run marker or that delivery's list prove (e.g. an attestation of a file no
longer shipped) is moved to `<out-dir>/.sbomkit-archive/<UTC>-<run-id>/` first: `SBOM_DELIVER_ARCHIVED: <name>
sha256=<...> -> <path relative to the out-dir> (reason: earlier kit delivery | name needed by this delivery, origin
not recorded)`, `index.json` there (name, sha256, reason, origin relative to the delivery folder), run summary
`sbom_delivery_archived`, status file `delivery.archived`. A file already holding exactly the bytes to be delivered
stays (CI retry). The old SBOM is moved first and the new SBOM written after its companions, so an abort never
pairs a new SBOM with an old signature. The archive is outside the delivery folder, never recorded by the run marker
(never cleaned, uploaded or signed), excluded from the scans with the output directory and from the CI archiving,
carries its own `.gitignore` (`*`) and `README.txt`, and may be deleted by hand at any time. Gate checks are lines `DELIVER_GATE_RUN` / `DELIVER_GATE_CHECK`. The next `begin` of the same
output directory (with or without `--clean`) moves what the previous run delivered into the archive, when unchanged
(`SBOM_DELIVERY_PREVIOUS_ARCHIVED`, each file `SBOM_DELIVER_ARCHIVED`; a changed file is kept and named,
`SBOM_DELIVERY_PREVIOUS_KEPT`): a delivery folder
never keeps the SBOM of an earlier build, and the next scan does not read it as part of the product (measured: syft
1.57.2 does not read a `*.cdx.json` of a scanned directory as packages by default). `verify_release_sbom --sbom
<dist>/sbom/<product>.cdx.json --signature <...>.sig --dist-dir <dist>` accepts the delivery: SBOM, signature and key
are exempt as before, the attestations are found next to the SBOM, and the fingerprint file is compared with the pinned
fingerprint (`--pubkey-sha256`; equal = exempt, anything else is a finding, `PUBKEY_FINGERPRINT_FILE_MISMATCH`) - it is
never a trust anchor itself. Orchestrators: by default in manifest mode (`--skip-deliver-sbom` / `-SkipDeliverSbom` to skip; never in auto
mode, whose delivery folder is guessed or the kit's empty staging folder: `SBOM_DELIVER_SKIPPED`, run summary
`sbom_delivery=skipped:<why>`), after signing and before Stage 3: gate exit `2` delivers nothing and keeps the run's exit code (a hard gate never ends with `0`), a failed
signing call delivers nothing (`DELIVER_SKIPPED_SIGN_FAILED`), a refused one neither (`SBOM_DELIVER_SKIPPED`,
`sbom_delivery=skipped:sign_refused`; `deliver` itself skips on `sign_status=failed:*` / `refused:*` of the run summary,
so the CI step after a failed `sign` step delivers nothing unsigned either); any other refusal is named after Stage 3
like a refused signature: soft keeps the run's exit code (`SBOMKIT_DELIVER_REFUSED`), hard ends with exit `2`
(`SBOMKIT_DELIVER_FAILED`); a delivery that broke off (`DELIVER_FAILED`) is exit `2` in both modes. CI: wrapper command `deliver-sbom` (default on; `SBOMKIT_SKIP_DELIVER_SBOM=1`:
`SBOMKIT_DELIVER_SKIPPED`, exit `0`); Jenkins stage 5 and the TeamCity steps "SBOM deliver" keep the build colour on a
refusal (`SBOMKIT_DELIVER_REFUSED`: soft `UNSTABLE` / `WARNING`), GitHub step 5b and the GitLab job `sbom:deliver` are
red on exit `2` (GitLab keeps `$SBOMKIT_DIST_DIR/sbom/` as job artifact: set `SBOMKIT_DIST_DIR`). A delivery folder that outlives its output directory (another `--out-dir`, a wiped output directory) keeps the
old files; the next delivery recognises an earlier kit SBOM of the same product by its content (CycloneDX, same
`metadata.component.name`, the kit's `sbom-kit-enricher` in `metadata.tools`) and moves it with its
listed companions into the archive (reason `earlier kit delivery`); any other file of a needed name is archived with
reason `name needed by this delivery, origin not recorded`.

**Uploads take only this run's files (decision 2026-12-02).** `publish-jfrog` (both wrappers) uploads only what
`sbom_run_state.py upload-files --out-dir <out>` lists: the SBOM, VEX, gate report, `*.sig` and
`*.cyclonedx.att.jsonl` of the output directory **recorded by the run marker with unchanged SHA-256**
(`PUBLISH_FILES: N of M ...`); every other matching file - a signature an earlier build or someone else left, a
file changed after the run - is named (`PUBLISH_SKIPPED_FOREIGN`) and not uploaded. The archive inside the CI system
is different on purpose: Jenkins `archiveArtifacts`, TeamCity `publishArtifacts` and the GitHub/GitLab job artifacts
keep the whole output directory as evidence (internal), foreign files included.

Any other code of the check is `FAILURE` in Jenkins stage 4 and fails the TeamCity sign step. A wrapper command whose
interpreter is missing or not executable (the run summary names one that is gone from the agent, or none is found)
ends with exit `2` and `FATAL_PYTHON_NOT_FOUND` (`sign-check`/`sign`: `SIGN_REFUSED_CHECK_FAILED` as well), in bash
and PowerShell alike; a `gate` step whose `enforce_gate.py` ends with a code other than `0`, `1` or `2` is exit `2`
with `FATAL_GATE_CRASHED`.

Checking a delivery on the recipient side (`verify_release_sbom.sh` / `.ps1`: an artifact or `--dist-dir` is
required and the SBOM must carry its SHA-512, which the pipeline writes only when it gets the artifact; the signature
is passed with `--signature`; the cosign option is `--cosign` / `-CosignExe`): README, section "Recipient check after
a kit run", with a tested call per shell.

## 6. Agent requirements

| | Linux/macOS agent | Windows agent |
| :--- | :--- | :--- |
| Shell | bash 4+ | Windows PowerShell 5.1 (Jenkins `powershell` step) or PowerShell 7 |
| Python | 3.9+ (`PYTHON_BIN`) | 3.9+ (`PYTHON_BIN`, else `python3`/`python` on `PATH`, else the `py` launcher; do not rely on a Python inside the product repo) |
| Tools | syft, grype, cosign 2.5.x via `bootstrap_tools.py` (`TOOLS_BIN_DIR`) | same, `windows_amd64` artifacts |
| Network | Grype DB download, or offline DB (`GRYPE_OFFLINE_DB`) | same; `HTTP(S)_PROXY`/`NO_PROXY` are honoured by the tools |
| Optional | JFrog CLI `jf`, cyclonedx-cli, native generators (cdxgen, cyclonedx-npm, ...) | plus VS 2022 Build Tools for `Assert-ToolchainPin.ps1` |

Mixed Windows agents (VS 2022 Build Tools and VS 2026 installed side by side): the toolchain preflight
correctly reports `Visual Studio 2026 (18.x) detected side-by-side` and fails. When the build itself is pinned
to v143 via `vcvars64.bat -vcvars_ver=14.44`, call it as
`Assert-ToolchainPin.ps1 -AllowVS2026SideBySide -ExpectedToolset v143`; the VCToolsVersion check still rejects
an active 14.5x (v145) compiler. Through the pipelines the same options are `-AllowVS2026SideBySide` /
`-ExpectedToolset v143` (`Invoke-SbomPipeline.ps1`) and `--allow-vs2026-side-by-side` / `--expected-toolset v143`
(`run_sbom_pipeline.sh`), and in CI the agent or job variables `SBOMKIT_ALLOW_VS_SIDE_BY_SIDE=1` and
`SBOMKIT_EXPECTED_TOOLSET=v143` (read by `sbomkit_ci.sh` / `Invoke-SbomKitCi.ps1`). They take effect only when the
pin check runs (`toolchain_pin.enforce=true` in the manifest, or `-EnforceToolchainPin` / `--enforce-toolchain-pin`);
the log then shows `TOOLCHAIN_PIN_OPTIONS: ...`, otherwise `WARNING: TOOLCHAIN_PIN_OPTIONS_UNUSED`. A toolset list is
comma-separated (an ASCII letter or digit, then letters, digits, `.`, `_`, `+`, `-`; at most 64 characters each);
anything else is exit `2`.

Portability notes from real runs (Jenkins 2.580.3, Linux agent):
* Kit files checked out from a repository created on Windows carry no executable bit; the kit therefore
  always calls its shell helpers as `bash <script>` (never relies on `+x`).
* The Groovy sandbox rejects subscript access on `env` (`env["NAME"]`); the template uses
  `env.getProperty(name)` and plain `env.NAME = value` assignments, so it runs without script approvals.
* Grype keeps its vulnerability DB (about 3.5 GB unpacked) in `GRYPE_DB_CACHE_DIR`; put it on a
  persistent agent path or volume, and on Docker Desktop hosts cap the VM memory (page cache).

## 7. Shared library

The `sbomKit*` helpers at the bottom of `Jenkinsfile.sbom` keep no state besides `params`/`env`.
To centralise them, move `sbomKitSetting`, `sbomKitFlag`, `sbomKitResolveSettings`, `sbomKitToolPath`,
`sbomKitCi`, `sbomKitRun`, `sbomKitLoadSummary`, `sbomKitRunId` and `sbomKitOutputIsFromThisBuild` into
`vars/sbomKit.groovy` of a shared library and
call them as `sbomKit.ci('generate', ...)` etc. The kit is also compatible with implicitly loaded
platform libraries (see `testbed/jenkins/casc-optional/orbit-mock-lib.yaml`): all helper names carry
the `sbomKit` prefix to avoid clashes with globals such as `signing` or `buildnode`.

## 8. Local verification

`testbed/jenkins/` contains a reproducible Jenkins testbed (pinned images and plugins, JCasC, seed job
running this template unchanged on `examples/demo-polyglot-repo`). See `testbed/jenkins/README.md`.
`up.ps1 -RunDemo` runs two negative jobs on a hard gate: `sbomkit-negative-empty` (no third-party component, stops in
the generate step with `FATAL_NOTHING_VERIFIED`) and `sbomkit-negative-noscan` (the demo product with
`SKIP_GRYPE=true`, fails in the policy gate stage with `FATAL_SCAN_INTEGRITY_FAILED`). It ends with
`DEMO_VERDICT: exit 0` (all builds ran as expected and each negative build failed with its evidence line), `exit 1`
(an expectation failed, e.g. a negative job did not fail on a hard gate) or `exit 2` (nothing verified: a build
without a result, or a negative build that failed without its evidence line in the console log, i.e. for another
reason such as the infrastructure) and returns that exit code.
`down.ps1 -Purge` removes the volumes and `.work` but keeps the evidence of earlier runs (`.work/runs`,
`.work/win-native`); `-PurgeEvidence` (only together with `-Purge`; alone nothing is stopped or deleted) deletes
it too. The fall-b helper `repo.sh` prints `REPO_GET_TREE: N of M asset(s) ... fetched`; no asset below the path
is exit `2`.

## 9. Reading the console log

The CI entry points accept exactly one command (`generate`, `sign`, `sign-check`, `publish-check`, `deliver-sbom`,
`publish-jfrog`, `upload-dtrack`, `gate`); an unknown or missing command or an extra argument is exit `2` with the same
line in both shells:
`ERROR: SBOMKIT_CI_USAGE: unknown command '<x>'; usage: <generate|sign|sign-check|publish-check|deliver-sbom|publish-jfrog|upload-dtrack|gate>`.
`deliver-sbom` puts the SBOM of the run into the delivery folder unless `SBOMKIT_SKIP_DELIVER_SBOM` is on (section 5, E6).
`sign-check` asks whether the SBOM of the run may be signed (section 5, S97); `sign` asks the same before it signs.
`publish-check` asks whether it may be uploaded (section 5, E1); `publish-jfrog` and `upload-dtrack` ask the same
before they upload.

`generate` runs the orchestrator in soft mode without signing, also on hard-gate builds. It says so first
(`GENERATE_STEP_SCOPE: ... (gate=hard|soft)`): the orchestrator's own `==> [Stage 3] Tiered policy gate (mode=soft, ...)`,
any `SOFT_WARN_*` line and `SKIP_SIGN` are expected there and are not the verdict. The `sign` step signs; the `gate` step
runs `enforce_gate.py` with the hard criteria, and its exit code decides (hard gate: `FAILURE`, soft gate: `UNSTABLE`).

What `sign` signs (S20): the SBOM (`product.cdx.json.sig`), one attestation per artifact of the run summary
(`artifact_1..N`; a summary of an older kit: `artifact`), and the kit companions VEX and gate report that `generate`
wrote (`product.vex.json`, `product.cdx.vex.json`, `gate-report.json` -> `<name>.sig`, line `SIGN_COMPANIONS: N of 3`).
In every template (`Jenkinsfile.sbom`, GitLab, GitHub, TeamCity) `generate` runs before `sign` and `gate` after it, and
`gate` only reads the report, so no extra signing step is needed; the evidence upload (`publish-jfrog`) takes the
`*.sig` files with it. Outside CI the orchestrators sign the SBOM, VEX and gate report themselves after Stage 2 and
`finish`, when signing was asked for and `sign-check` permits it (otherwise `SKIP_SIGN_COMPANIONS`; section 5, S97). The recipient check (`verify_release_sbom.sh` / `.ps1`) verifies
these signatures (section "Recipient Verification" in `Instruction_SBOM_Enterprise.md`).

Run summary keys of the generator stage (`sbom-run-summary.json` / `.properties`, both orchestrators): `empty_parts` /
`empty_part_names` (parts with 0 components that `--allow-empty` allowed), `merge_engine` (`cyclonedx-cli`, or
`merge_sboms.py (...)` with the reason: cyclonedx-cli not found, product metadata starts with `@`, or `fallback: cyclonedx
merge exited N`) and `cyclonedx_merge_fallback` (`1` when the cyclonedx-cli merge failed and `merge_sboms.py` merged
instead, `CYCLONEDX_CLI_MERGE_FALLBACK`; review P2-6, counted until the user decides on this fallback), `fallback_scan_empty` (`1` when the kit's
own whole-repository Syft scan was accepted empty, S86 `FALLBACK_SCAN_EMPTY`; it is not counted in `empty_parts`),
`fallback_uncovered_roots` (the ecosystem roots that scan stood in for, described by no part), `stand_in_empty_roots`
(K3 `SYFT_STAND_IN_EMPTY`: roots whose Syft stand-in found nothing; only the fallback scan describes them; they need
`--allow-partial`, H1), `covered_by_fallback` / `covered_by_fallback_roots` (N6: every `covered_by_fallback` root,
always), `static_declarations` / `static_declaration_files` (K1: `N of M` dependency declarations the kit's static
readers read - Conan recipe, CMake FetchContent -, `none` when none ran) and `ecosystems_not_resolved` (K1
`ECOSYSTEM_NOT_RESOLVED`: ecosystems no generator of their own described, with the missing tools), `excluded_dependencies_removed` / `excluded_dependencies_removed_names` (H2: what `enrich_sbom.py
--kit-auto-manifest` removed in auto mode; `0` otherwise), `scanned_git_ignored_components` / `scanned_git_ignored_dirs`
(M3: `N of M` components from git-ignored directories and the directories, or `not_checked: <reason>`),
`auto_test_dirs_excluded` / `auto_test_dirs_excluded_list` (N-A: the test paths the auto manifest excluded, each
with its evidence; `not_run` without an auto manifest),
`cargo_output_excluded` / `cargo_output_excluded_globs` (S87: Cargo intermediates the auto manifest excluded, `not_run`
without an auto manifest), `git_ignored_dirs_excluded` / `git_ignored_dirs_excluded_list` / `scan_git_ignored` (E3),
`sdk_scan`, `declared_components`, `declared_without_id`, `supplier_sbom_missing`, `sbom_maturity` and `sbom_status`
(E5/E6: the run's status file `sbom_status.json`, schema `schema/sbom-status.schema.json`, written by
`pipeline_helpers.py status-file --sbom --out --mode --auto --sdk-scan --version-placeholder`).

Lines that are informational unless the text says otherwise:

| Line | Printed by | Meaning |
| :--- | :--- | :--- |
| `SKIP_TOOLCHAIN_PIN` | both orchestrators | No toolchain pin check was requested (neither `toolchain_pin.enforce=true` nor `-EnforceToolchainPin` / `--enforce-toolchain-pin`); run summary `toolchain_pin=not_requested`. |
| `TOOLCHAIN_PIN_SKIPPED` | both orchestrators | The check was requested but skipped by `-SkipToolchainPin` / `--skip-toolchain-pin`; run summary `toolchain_pin=skipped`. |
| `PSMODULEPATH_ENTRIES_IGNORED` | `SbomKitEnv.ps1`, `Invoke-SbomSigning.ps1`, `verify_release_sbom.ps1` | Empty, `.` or relative `PSModulePath` entries were removed before any module cmdlet ran (they would load modules from the working directory). Same rule as `PATH_ENTRIES_IGNORED`. |
| `SKIP_SIGN` | both orchestrators | Signing inside the orchestrator was skipped (`--skip-sign`); in CI always, because the `sign` step signs. |
| `MERGE_PART_ROOTS_RECORD` | `merge_sboms.py` | The companion file of the part roots this merge kept (bound to the SBOM's serialNumber); only it exempts a part root from the hash requirement (`verify_sbom_compliance.py --part-roots`). |
| `RUN_STATE_INPUT_PARTS` | `sbom_run_state.py` | Number of part files copied from `--input-parts-dir` / `SBOMKIT_INPUT_PARTS_DIR` (hand-off from an upstream build). |
| `RUN_STATE_RUN_ID` | `sbom_run_state.py` | ID of this run in the run marker; `finish` refuses a marker with a different ID (exit `3`). |
| `SBOMKIT_ARCHIVE_SKIPPED` | `Jenkinsfile.sbom`, `teamcity-settings.kts`, `github-actions-sbom.yml` | The build published no evidence from the output directory, because the kit started no new run in it: it was refused or stopped before the generate step (e.g. `SBOMKIT_BUILD_COMMAND_PARAMETER_REFUSED`), or before the kit's own clean-up. The files there belong to an earlier build of a persistent workspace and are never archived as this build's evidence. Jenkins and TeamCity compare the `run_id` of `<out>/.sbom-kit-run.json` before the generate step (`SBOMKIT_PREVIOUS_RUN_ID`) with the one after it; GitHub uploads only when the generate step ran. GitLab needs no check: the runner cleans untracked files before every job (`GIT_STRATEGY: fetch`, default `git clean -ffdx`). Informational, the build result stays as it is. |
| `RUN_STATE_GIT_CHECK` | `sbom_run_state.py` | How many files under the output directory are versioned kit outputs (`git ls-files`), or why this was not checked; a versioned kit output is exit `2` (`RUN_STATE_TRACKED_OUTPUT`). |
| `COSIGN_BINARY_PINNED` | signing and verification scripts | The cosign executable matched `SBOMKIT_COSIGN_SHA256` / `--cosign-sha256`; without a pin `COSIGN_BINARY_UNPINNED`, on a mismatch exit `2`. |
| `PUBKEY_TRUST_ANCHOR` | `verify_release_sbom.*` | The public key matched the required fingerprint (`--pubkey-sha256` / `SBOMKIT_COSIGN_PUBKEY_SHA256`); otherwise `PUBKEY_FINGERPRINT_MISMATCH`, exit `1`. |
| `SOFT_WARN_SCAN_FAILED` | `enforce_gate.py --mode soft` | Soft-mode wording of a scan integrity failure (e.g. no scanner report loaded). Exit `2` since decision 2.2 (09.12.2026), like `FATAL_SCAN_INTEGRITY_FAILED` on the hard gate: a failed scan verified nothing, so the pipeline call ends like the CI gate step. |
| `SHIP_HYGIENE_LEGACY_REFERENCE` | `verify_ship_hygiene.py` | What the legacy comparison is based on: legacy files under the manifest's legacy globs, names unique to legacy, files hashed against dist, source of the product file list. `0 legacy files` without `SBOMKIT_ALLOW_LEGACY_ABSENT=1` is exit `2` (`SHIP_HYGIENE_LEGACY_ABSENT`). |
| `AUDIT_VENDORED_HEADER_COVERAGE` | `audit_build_findings.py` | Coverage of the vendored-header audit: files checked by name, excluded, links not followed, header candidates read. |
| `DISPATCH_RESULT` | `generate_subsystem_sboms.py` | Generator jobs completed / empty / failed / tool unavailable / covered by the final whole-repository Syft scan (`covered`) / read by a static reader with nothing to declare (`nothing_to_declare`, repo round 4: every job is in one count). |
| `SBOM_NOT_SCHEMA_VALIDATED` | both orchestrators | WARNING (review of round 4): cyclonedx-cli was not found, so `product.cdx.json` was not validated against the CycloneDX 1.6 schema; exit code unchanged, run summary `schema_validation=not validated (cyclonedx-cli not found)` (`cyclonedx-cli` when it validated). |
| `FALLBACK_SCAN_EMPTY` | `generate_subsystem_sboms.py` | WARNING (S86): the kit's own whole-repository Syft scan found 0 components while N other part(s) have components (named with their counts); exit `0`, no switch. When the scan stood in for `covered_by_fallback` roots, the line names them (`described by no part`; needs `--allow-partial`). Only the dispatcher's own scan job is exempt. |
| `FATAL_EMPTY_PART` | `generate_subsystem_sboms.py` | Exit `2` (S86): N part(s) with 0 components while M other part(s) completed - not "nothing verified". `--allow-empty` / `SBOMKIT_ALLOW_EMPTY=1` (soft gate only) accepts an expected empty part. |
| `FATAL_SYFT_BIN_UNUSABLE` | both orchestrators (`pipeline_helpers.py syft-bin`), `generate_subsystem_sboms.py` | Exit `2` (S88): `--syft-bin` / `-SyftBin` names no usable executable (one rule: a name on absolute `PATH` entries, an absolute path to a file that runs, Windows: `PATHEXT`; nothing inside the repository or the output directory; also an empty value or `syft` not on `PATH`); configuration error, checked before any kit step, nothing was run (also with `--allow-partial`, in auto mode, with `--skip-subsystem-sbom` and with `--dry-run`). Never replaced by a `syft` from `PATH`. |
| `CARGO_OUTPUT_DIR_EXCLUDED` / `CARGO_OUTPUT_DIR_KEPT` / `CARGO_OUTPUT_GIT_CHECK` / `CARGO_OUTPUT_DIRS` | `analyze_ci_build.py --out-manifest` | S87: per Cargo build output directory (both markers `CACHEDIR.TAG` written by cargo and `.rustc_info.json` plus a profile with `.fingerprint` and `deps`; or named by `build.target-dir`): its intermediate directories excluded by the auto manifest (reason `CARGO_BUILD_OUTPUT_DIR`), or kept with the reason (not recognised, distribution candidate, tracked by git, ecosystem marker file, referenced by the build, link/junction, outside or not entered); the git check (`not possible: ...` without any `.git` names what was not ruled out; `FAILED: ...` with a `.git` and no answer - git missing, exit code, time-out, dubious ownership - excludes nothing); then `N of M` with the number of directories searched. |
| `GENERATE_STEP_SCOPE` | `sbomkit_ci.sh`, `Invoke-SbomKitCi.ps1` | See above: the orchestrator's gate output in `generate` is a preview. |
| `TOOLCHAIN_PIN_OPTIONS` / `TOOLCHAIN_PIN_OPTIONS_UNUSED` | both orchestrators | Options passed to the toolchain pin check (section 6), or given while the check does not run (WARNING). |
| `SBOMKIT_CI_USAGE` | `sbomkit_ci.sh`, `Invoke-SbomKitCi.ps1` | Unknown or missing command, or an extra argument: exit `2`, nothing ran (see above). |
| `SBOMKIT_HARD_GATE_SWITCH_REFUSED` | both wrappers, both orchestrators | `SBOMKIT_ALLOW_PARTIAL` / `_EMPTY` / `_SCANNER_IGNORES` (pipelines: `--allow-partial` / `--allow-empty` / `--allow-scanner-ignores`) on a hard gate: exit `2`, nothing ran (section 5). |
| `NO_FIX_HARD_INVALID` | both orchestrators, `evaluate_gate.py` | `SBOMKIT_NO_FIX_HARD` / `--no-fix-hard` / `-NoFixHard` / `policy.no_fix_hard_scanners` names something other than `grype`, `xray`, `blackduck`, `trivy`, `mend`: exit `2`. |
| `GATE_NO_FIX_HARD` | `evaluate_gate.py`, `enforce_gate.py` | Findings without fixed version counted as breach because their scanner is listed in `no_fix_hard` (the setting is named in the line). |
| `ARTIFACTS` / `ARTIFACT_LIST_SPLIT` | both orchestrators | More than one release artifact, in the given order; a value that is no file but has commas was read as a list (`powershell -File` passes `-Artifact a,b` as one value). |
| `SIGN_GATE_RUN` / `SIGN_GATE_CHECK` | `sbom_run_state.py sign-check` (`sign` and `sign-check` steps) | The kit run whose SBOM is signed, that the files that decide or are signed (gate report, run summary, SBOM, every companion present) are this run's (`N of N` recorded with unchanged SHA-256) and that the gate report counts the SBOM's components and whether `SBOMKIT_PREVIOUS_RUN_ID` was compared; then the gate code that permits signing (`gate exit 0` or `gate exit 1`, with the gate's own line). |
| `SIGN_AFTER_GATE` | both orchestrators | Signing was asked for (`--key` / `-Key` / `COSIGN_KEY`); it runs after Stage 2 and `finish`, only when `sign-check` permits it (section 5, S97). |
| `SIGN_INPUT_CHANGED` | `invoke_sbom_signing.sh`, `Invoke-SbomSigning.ps1` | With `--expect-sha256` / `-ExpectSha256`: a file to sign differs from the SHA-256 the gate check bound - hashed again right before cosign reads it (it is not signed) and right after (the output of that cosign call - signature, certificate, bundle, attestation - is removed): exit `2`. |
| `SBOMKIT_SIGN_FAILED` | both orchestrators, both wrappers (`sign`) | The signing call failed (cosign missing, key/password wrong, `SIGN_INPUT_CHANGED`, ...): the signatures it wrote were removed (`SIGN_PARTIAL_REMOVED`), the run summary says `signed=0`, `sign_status=failed:<rc>`, the run marker is amended; orchestrator: Stage 3 still runs and the run ends with the higher of the signer's code (hard gate `2`; otherwise `2`/`3` kept, any other failure `1`) and the gate's code; wrapper: the step ends with the signer's code. When not every file could be removed the line says so (`NOT all signatures this call wrote could be removed`, see `SIGN_PARTIAL_NOT_REMOVED`). |
| `SIGN_PARTIAL_REMOVED` | `sbom_run_state.py sign-outputs --out-dir <out> --run-id <id> --remove-since <snapshot>` | After a failed signing call: the signer's output files (`*.sig`, `*.cert`, `*.bundle`, `*.att.jsonl`) that call wrote - new or changed since the snapshot taken with `--snapshot <file>` - were removed; every other file is kept; an earlier signature the call overwrote or deleted is named as lost (`sign again`). A snapshot that is unreadable, lacks a field or belongs to another output directory or run removes nothing (`RUN_STATE_ERROR`, exit `2`). |
| `SIGN_PARTIAL_NOT_REMOVED` | `sbom_run_state.py sign-outputs` (`--remove-since`), `invoke_sbom_signing.sh`, `Invoke-SbomSigning.ps1` | A file the failed signing call wrote could not be removed (held open by another process; named with the reason): exit `2`; the run summary key `sign_partial_left` lists it (the key is in every run summary; empty when nothing was left, also after a later successful `sign`). It is no valid signature of the run - delete it before anything is published. |
| `RUN_STATE_AMEND_SKIPPED_FOREIGN` | `sbom_run_state.py finish --amend` (CI `sign` step, both orchestrators) | A `*.sig` / `*.cert` / `*.bundle` / `*.att.jsonl` in the output directory (or a sub-directory) that the signers do not write for this run (their names come from the SBOM, the kit companions and the artifacts of the run summary) was not recorded as an output of the run. An upload that takes `*.sig` by pattern would publish it: remove it. Warning, exit `0`. |
| `RUN_STATE_AMEND_KEPT_OLD` | `sbom_run_state.py finish --amend` | After signing the amend records only signing outputs and the run summary; files of the run that changed or vanished since `finish` keep their recorded hash (named), so a later `sign-check` refuses them (`SIGN_REFUSED_NOT_THIS_RUN`). Warning, exit `0`. |
| `SBOMKIT_SIGN_RECORD_FAILED` | both wrappers (`sign`) | The SBOM was signed, but the run summary (`signed=1`, `sign_status=signed`) or the run marker could not be updated: exit `2`. |
| `SBOMKIT_PUBLISH_SKIPPED` | `Jenkinsfile.sbom` (stage 5), `teamcity-settings.kts` (upload steps) | Build whose SBOM the kit refused to sign, or whose upload `publish-check` refused (gate exit `2`, no gate result of this run; soft or hard gate, with or without a signature): no upload to JFrog or Dependency-Track, the evidence stays archived in the build; the build result stays what the sign and gate stages make it (Jenkins soft: `UNSTABLE`; section 5, table). Another code of `publish-check`: `SBOMKIT_PUBLISH_SKIPPED: publish-check ended with exit <n> ...` (Jenkins `FAILURE` in stage 5, the TeamCity upload step fails). |
| `PUBLISH_GATE_RUN` / `PUBLISH_GATE_CHECK` | `sbom_run_state.py publish-check` (`publish-check`, `publish-jfrog`, `upload-dtrack` of both wrappers) | The kit run whose SBOM is uploaded and the gate exit of that run (`0` or `1`): `... - upload permitted`. The same bindings as `SIGN_GATE_RUN` / `SIGN_GATE_CHECK` (section 5, E1). |
| `PUBLISH_REFUSED_GATE_EXIT_2` | `sbom_run_state.py publish-check`, `publish-jfrog`, `upload-dtrack` | The run's policy gate ends with exit `2` (reason quoted): exit `2`, nothing uploaded - with or without a signature, soft or hard gate (decision 2026-12-02). |
| `PUBLISH_REFUSED_NO_KIT_RUN` / `PUBLISH_REFUSED_GATE_RESULT_MISSING` / `PUBLISH_REFUSED_NOT_THIS_RUN` / `PUBLISH_REFUSED_EARLIER_BUILD` / `PUBLISH_REFUSED_CHECK_FAILED` | `sbom_run_state.py publish-check`, both wrappers (no run summary, no usable Python, unexpected code of the check) | No gate result of the run whose SBOM would be uploaded - the conditions of the `SIGN_REFUSED_*` row below. Each is exit `2`, nothing uploaded. |
| `PUBLISH_REFUSED_SIGN_FAILED` | `sbom_run_state.py publish-check`, `upload-files` (review 02.12.2026) | Signing of the run was requested but failed or was refused (`sign_status=failed:*` / `refused:*` in the run summary): exit `2`, nothing uploaded - an SBOM whose signing was requested is never uploaded unsigned. |
| `SIGN_REFUSED_GATE_EXIT_2` | `sbom_run_state.py sign-check` | The run's policy gate ends with exit `2` (reason quoted, e.g. `FATAL_NOTHING_VERIFIED`, `FATAL_SCAN_INTEGRITY_FAILED`, `FATAL_GATE_REPORT_INVALID`): exit `2`, nothing signed or attested, soft gate as well (section 5, S97). |
| `SIGN_REFUSED_NO_KIT_RUN` / `SIGN_REFUSED_GATE_RESULT_MISSING` / `SIGN_REFUSED_NOT_THIS_RUN` / `SIGN_REFUSED_EARLIER_BUILD` / `SIGN_REFUSED_CHECK_FAILED` | `sbom_run_state.py sign-check`, both wrappers (no run summary, unexpected code of the check) | No gate result of the run whose SBOM is signed: no complete kit run; no gate report; gate report, run summary or SBOM not this run's or changed after it; a run an earlier build left (`SBOMKIT_PREVIOUS_RUN_ID`); the check itself failed. Each is exit `2`, nothing signed or attested. |
| `SBOMKIT_SIGN_REFUSED` | `Jenkinsfile.sbom`, `teamcity-settings.kts` (sign stage/steps), both orchestrators | The template's own line after `sign-check` refused (Jenkins sets the environment variable of that name for stages 5 and 6, TeamCity the parameter `env.SBOMKIT_SIGN_REFUSED=1` for its upload steps): soft gate `UNSTABLE` (Jenkins) or `WARNING` message with step exit `0` (TeamCity); hard gate: Jenkins stage 6 fails the build (also when the gate passes), TeamCity ends the step with the check's exit code; another code of the check: `FAILURE`. Orchestrators: a hard-gate run whose gate passed but whose signature was refused ends with exit `2`. |
| `FATAL_PYTHON_NOT_FOUND` (wrappers) | `sbomkit_ci.sh`, `Invoke-SbomKitCi.ps1` | No interpreter for a kit step: none found, or the one the run summary names (`python_exe`) is missing or not executable on this agent: exit `2` in every command (`sign`/`sign-check` add `SIGN_REFUSED_CHECK_FAILED`; `generate`: when the orchestrator stopped with a set but unusable `SBOMKIT_PYTHON_BIN`, after its own line). |
| `PYTHON_PROBE_TIMEOUT` | `sbomkit_env.sh`, `SbomKitEnv.ps1` (every interpreter probe: orchestrators, wrappers, py launcher) | A Python candidate did not answer `sbomkit_step.py --check-python` within `SBOMKIT_PYTHON_PROBE_TIMEOUT` seconds (environment, `1`-`3600`, default `60`; the probe runs with stdin closed): it is stopped with its child processes and is "not usable" - an explicit interpreter (`--python-bin` / `-PythonExe` / `PYTHON_BIN` / `SBOMKIT_PYTHON_BIN`) then ends the run with exit `2` (`... is not a working Python executable`), otherwise the next candidate is tried. Before, a candidate that waited (installer stub, dialog, a program reading stdin) stopped the run without a time limit. |
| `FATAL_GATE_CRASHED` (gate step) | `sbomkit_ci.sh gate`, `Invoke-SbomKitCi.ps1 gate` | `enforce_gate.py` ended with a code other than `0`, `1` or `2` (e.g. an interpreter that could not run it): no gate result, exit `2`. |
| `SKIP_SIGN_COMPANIONS` | both orchestrators | VEX and gate report of this run were not signed by the orchestrator (the SBOM was not signed in this run; in CI the `sign` step signs them). |
| `SIGN_COMPANIONS` / `SIGNED_COMPANION` / `VERIFIED_COMPANION_SIGNATURE` | `sign` step, signing scripts | How many of the 3 kit companions were found and signed (`<name>.sig`), and their check with `COSIGN_PUBKEY` when set. |
| `COMPANION_SIGNATURE_VERIFIED` / `COMPANION_SIGNATURE_MISSING` / `COMPANION_SIGNATURE_INVALID` / `COMPANION_SIGNATURES` | `verify_release_sbom.*` | Signature of VEX / gate report checked; not signed (delivery of an older kit, named); signature failed (exit `1`, also with `--allow-unverified-companions`); `N of M` kit outputs next to the SBOM with a verified signature. |
| `PATH_MSYS_FORM` | PowerShell wrapper and pipeline | An explicit interpreter (`SBOMKIT_PYTHON_BIN`, `-PythonExe`, `PYTHON_BIN`) written as `/c/dir/python.exe` was read as `C:\dir\python.exe`, as the bash scripts read it. |
| `PYTHON_FROM_REPOSITORY` | both orchestrators | The kit runs with the interpreter from `<repo>/.venv` (default without an explicit interpreter); names the clearer settings. Summary: `python_from_repo=1`. |
| `PROJECT_PYTHON_REQUIRES` / `PROJECT_PYTHON_REQUIRES_UNREADABLE` / `PROJECT_PYTHON_SELECTED` | both orchestrators (`project_python.py`) | The Python version the project declares (source named) and the interpreter that fulfils it (kit's, `SBOMKIT_PROJECT_PYTHONS`, `py` launcher list). Summary: `project_python*`. |
| `FATAL_PROJECT_PYTHON_NOT_FOUND` | both orchestrators (`project_python.py`) | No interpreter fulfils the project's requirement: exit `2` before any SBOM step; list a matching one in `SBOMKIT_PROJECT_PYTHONS`. |
| `VERSION_SOURCE_NOT_TOML` | both orchestrators (`product_meta.py`) | The TOML `product.version_source` is not valid TOML; the version was read line by line. Summary: `version_source_note`. |
| `VERSION_SOURCE_NOT_A_VERSION` | `product_meta.py`, `enrich_sbom.py`, `validate_manifest.py` | K1: the reader of `product.version_source` found a value that is no product version (not digit-led, whitespace, quote, bracket, comment character; a `.cdx.json`; bytes that do not decode in the detected encoding, M2, named with it); file, reader and value (shortened, ASCII) named. Manifest mode: exit `2` (`FATAL_NOTHING_VERIFIED`); auto mode: marked placeholder. The intended way is a `VERSION` file the build writes (UTF-8 or UTF-16 as Windows PowerShell 5.1 writes it); for other files `product.version_source` takes `{"file", "pattern"}` (E2, `VERSION_PATTERN_*`). Known false positive: a revision such as `r1234`. |
| `VERSION_SOURCE_CHECKED` / `VERSION_SOURCE_NOT_CHECKED` | `validate_manifest.py` | K1: `product.version_source` read below the repository root (`--repo-root`, else the directory above `<root>/.sbom/`) and its version named; not checked (no repository root, or the auto manifest's version file is not readable yet) is said, never silently valid. An unusable one in a committed manifest is `INVALID_MANIFEST`. |
| `SBOM_COMPONENT_VERSION_WITH_SPACES` | `verify_sbom_compliance.py` | WARNING (K1): component versions with inner spaces (PE FileVersion, jar manifest value), counted (`versions_with_spaces=N` in the PASS line), not a finding; a version with no letter or digit or a control character is a finding, for the product root also whitespace. |
| `SBOM_COMPONENT_LICENSE_UNRECOGNISED` | `verify_sbom_compliance.py` | WARNING (N-B): components whose license expression carries `LicenseRef-sbomkit-unrecognised` (a file hash replaced by merge/enrich/ingest); counted (`unrecognised_licenses=N` in the PASS line), not a finding. |
| `GATE_LICENSE_UNRECOGNISED_TERM` | `evaluate_gate.py` | N-B: license findings whose verdict depends on `LicenseRef-sbomkit-unrecognised` (e.g. `GPL-3.0-only OR` the placeholder with `GPL-3.0-only` prohibited): never counted as allowed, advisory (reason `license_unrecognised_term`); a breach stays a breach. |
| `PRODUCT_VERSION_BUILD` / `BUILD_NUMBER_NOT_APPLIED` / `BUILD_NUMBER_INVALID` / `BUILD_NUMBER_FIFTH_PART` | both pipelines, `product_meta.py` | Build number (`--build-number` / `-BuildNumber`, only when given): appended to the version read from `product.version_source` in the form `product.version_build_format` (`{version}.{build}` -> `1.0.7.42`, `{version}+{build}`, `{version}-{build}`; no free pattern; not set: the dot form, named in the line). The line names base version, build number, form and result; `product_meta.py` computes it once, every step uses the result (root version and bom-ref, file names, gate, run summary `product_version` with `product_version_base` and `build_number`, status file). The root carries `sbomkit:version:base` and `sbomkit:version:build_number` (`<n> (switch)`), written by `enrich_sbom.py --version-base <base> --build-number <n>` (the pipelines pass both only when the number was appended). `BUILD_NUMBER_INVALID` (exit 2 before any kit step in both pipelines): not ASCII letters/digits/`.`, edge or double dot, longer than 32, or a result that is no product version; `BUILD_NUMBER_FIFTH_PART` (exit 2): the dot form would give more than four parts. Auto mode with the placeholder `0.0.0`: not appended (`BUILD_NUMBER_NOT_APPLIED`). |
| `VERSION_PATTERN_NO_MATCH` / `VERSION_PATTERN_AMBIGUOUS` / `VERSION_PATTERN_INVALID` | `enrich_sbom.py`, `product_meta.py`, `validate_manifest.py` | E2: `product.version_source` as `{"file", "pattern"}`: the pattern (one capture group, at most 200 characters, no back-reference, no quantified group holding a quantifier) matches no line, gives several different values (each with its line number), or is unusable / the file is larger than 1 MiB. Exit 2 (the auto mode writes the marked placeholder version instead). A value of the wrong shape is `VERSION_SOURCE_NOT_A_VERSION`. Lines longer than 2000 characters are not matched (counted). |
| `VERSION_PATTERN_TIMEOUT` | `enrich_sbom.py`, `product_meta.py` (review 02.12.2026) | The shape rules do not bound every backtracking pattern, so the pattern runs in a child interpreter (`python -I`) with a hard limit of 10 s for the whole file; a pattern that does not finish (or the child fails) is exit `2`, nothing read. A repeated group with an alternation (`(?:a\|ab)*`) is refused early as `VERSION_PATTERN_INVALID`. |
| `AUTO_VERSION_SOURCE_SUGGESTION` | `analyze_ci_build.py --out-manifest` | E2: auto mode without a version file: the kit's patterns on the build scripts at the repository root (`[string]$Version = '...'`, `$Version = '...'`, `VERSION=...`, CMake `project(... VERSION ...)`, K5: `conanfile.py` `version = "1.2.3"` / `"v1.2.3"`, digits only); exactly one file/value is written as a proposal to `auto-manifest.json` `suggestions.version_source` (+ `version_source_found`: value, line) and is NOT used - the version stays `0.0.0`, marked. Several candidates or none: named, no proposal. O1/N3 (03.12.2026): auto mode takes `product.version_source` only from a file at the repository root that has a readable version (VERSION, version.txt/json, package.json, pyproject.toml, Cargo.toml, Directory.Build.props, setup.cfg, build.gradle, pom.xml, a root `*.csproj`) or from a version file the project's own CI scripts read outside foreign folders (SDK/package/vendor/tools containers, folders with a version in their name); a declaration file in a subfolder is never the source - the shallowest one with a version is named here as NOT used. A file without a readable version is never written into the auto manifest. A checked-in manifest's `version_source` is read wherever it lies. |
| `CMAKE_FIND_PACKAGE_HINTS` | `analyze_ci_build.py --out-manifest` | K1: `find_package()` names of the CMake files (no version, no source: never a component), each with file:line and a minimum version; prepared as `suggestions.declared_components` entries (`TODO` values) and listed in `suggestions.declared_components_find_package`; CMake helper modules (`Threads`, `PkgConfig`) skipped and named. |
| `CONAN_RECIPE_STATIC` / `CMAKE_DECLARED_STATIC` / `STATIC_PART_WRITTEN` | `generate_subsystem_sboms.py` (`recipe_static_to_cdx.py --kind conan\|cmake --file F --repo-root R --out PART [--report JSON] [--product-name N]`) | K1: what the static reader read from a Conan recipe (never executed) or from CMake FetchContent/ExternalProject: `N of M` declarations, conditional ones, each unreadable one with line and reason; the components are marked `sbomkit:source` (`conan-recipe-static` / `cmake-static`), `sbomkit:declaration:*`, `sbom:upstream_sbom:status=missing`. A resolved Conan graph or a cdxgen part with components wins. |
| `ECOSYSTEM_NOT_RESOLVED` | `generate_subsystem_sboms.py` | WARNING (K1): an ecosystem whose roots no generator of their own described (`covered_by_fallback` / `tool_unavailable`): declaration files, missing tools, what the fallback scan found, what it means (C/C++: dependencies only when declared, read statically or shipped as binaries). Run summary `ecosystems_not_resolved`. |
| `NOTHING_VERIFIED_NEXT_STEPS` | `generate_subsystem_sboms.py`, both pipelines (auto mode) | K2: after `FATAL_NOTHING_VERIFIED` (exit `2` stays): the recognised ecosystems with their missing generators and the two ways on - `declared_components` in the manifest (the prepared `auto-manifest.json` is named) or `--allow-empty` / `-AllowEmpty` / `SBOMKIT_ALLOW_EMPTY=1`. |
| `SBOM_STATICALLY_READ_COMPONENTS` / `SBOM_STATICALLY_READ` | `evaluate_gate.py`, `enforce_gate.py` / `enrich_sbom.py` | K1: notice on every gate, never a finding: components read statically from a dependency declaration, not resolved (up to 20 names; gate report `sbom_statically_read_components` / `sbom_statically_read_names`; PASS line `statically_read=N`). `enrich_sbom.py` gives them `compositions` aggregate `unknown`. |
| `GIT_IGNORED_DIRS_NOT_EVALUATED` | `analyze_ci_build.py --out-manifest` | K3: git answers but says nothing about the project (no tracked file below the repository root, or the root ignored by the enclosing work tree): E3 is skipped, nothing is excluded; run summary `git_ignored_dirs_excluded` = `not_evaluated: <why>`. |
| `AUTO_SDK_DIRS_PREPARED` | `analyze_ci_build.py --out-manifest` | E6: SDK/package folders prepared as `declared_components` entries (values `TODO`, refused by the validation until filled in) in `auto-manifest.json` `suggestions.declared_components`; not effective. |
| `GIT_IGNORED_DIR_EXCLUDED` / `GIT_IGNORED_DIR_KEPT` / `GIT_IGNORED_DIRS` / `GIT_IGNORED_DIRS_NOT_CHECKED` | `analyze_ci_build.py --out-manifest` | E3: auto mode only. Git-ignored directories of the top two levels (one `git check-ignore`) are excluded from every scan (`exclude_paths` reason `GIT_IGNORED_DIR`, `verify_not_shipped: true`), each with its file count; KEPT (named with the reason) are glob-unsafe names, distribution candidates, MSBuild output directories (`<OutDir>`/`<IntDir>`/`<OutputPath>`...) and generic output names, dependency directory names (`node_modules`, `packages`, `vendor`, `third_party`, ...), directories holding a file tracked by git, ecosystem marker files or a build reference. Deeper levels are not checked. Without git, a work tree or an answer: nothing excluded (`..._NOT_CHECKED`). Switch off: `--scan-git-ignored` / `-ScanGitIgnored` (`analyze_ci_build.py --no-exclude-git-ignored`). Run summary `git_ignored_dirs_excluded` (`N`, `off`, `not_checked: <why>`, `not_run`) / `_list`, `scan_git_ignored`. |
| `DECLARED_COMPONENT_FILE_MISSING` / `DECLARED_COMPONENT_HASH_MISMATCH` | `enrich_sbom.py` | E5: a `declared_components` entry anchored by `path` whose file is missing (or reached only through a link leading out) or whose `sha256`/`sha512` differs: exit 2, nothing written. |
| `SBOM_DECLARED_COMPONENTS` | `verify_sbom_compliance.py` | E5: `N of M components declared in the manifest`; `K without purl and cpe` are not checkable by a vulnerability scanner and the gate counts nothing for them (PASS fields `declared`, `declared_without_id`). A component marked `sbomkit:manifest-declared` that the manifest does not declare is a finding. |
| `SUPPLIER_SBOM_MISSING` | `verify_sbom_compliance.py` | E6: WARNING, components marked `sbom:upstream_sbom:status=missing` (PASS field `supplier_sbom_missing`); never a stop. |
| `SBOM_MATURITY` / `SBOM_NEXT_LEVEL` | `enrich_sbom.py` | E6: maturity level 0 (auto), 1 (manifest, supplier SBOMs missing), 2 (manifest, none missing) with the product `compositions` aggregate (`unknown`, `incomplete_first_party_only`, `incomplete`) and what the next level needs. Run summary `sbom_maturity`, `supplier_sbom_missing`, `declared_components`, `declared_without_id`. |
| `SDK_PACKAGES` / `SDK_DIR_COVERED_BY_DECLARATION` / `SDK_SCAN_FAILED` | `ingest_upstream_sboms.py --sdk-root` | E6: both modes, when no `--staging-dir` is given (switch off: `--no-sdk-scan` / `-NoSdkScan`; run summary `sdk_scan` = `on`/`off`/`staging`): the packages of the SDK containers (`dependencies`, `third_party`, `vendor`, `external`, `packages`, `deps`, `sdk`, ... at any depth up to 8 levels and inside each other; below the top two levels test, build output, kit and excluded folders are not entered, a found package is never searched again, links are not followed); a supplier SBOM in the folder (`*.cdx.json`, `*.spdx.json`, `bom.json`, `sbom.json`, e.g. `sbom/<name>.cdx.json`) is read (`unverified`), otherwise the package is marked missing. A package a declared component stands for (its path inside, or the same name) is not added twice. An unreadable supplier SBOM is a WARNING here, never a stop. Nothing is excluded from any scan. A package folder without supplier SBOM names its static/import libraries (`*.lib`, `*.a`: `sbomkit:sdk:static_libraries` count, `sbomkit:sdk:static_libraries:names` up to 20); no component is guessed from them. |
| `SDK_CONTAINER_SEARCH_LIMIT` | `ingest_upstream_sboms.py --sdk-root` | L3: WARNING when the SDK container search hit a limit: depth 8 (the folders not entered are named) or 200000 folders entered (the search stops; the containers found so far are used). A container beyond the limit is not found: declare it in the manifest (`declared_components`). |
| `SDK_CONTAINER_SEARCH_COVERAGE_SKIPPED` | `ingest_upstream_sboms.py --sdk-root` | Decision 2.4 (09.12.2026): coverage report folders (`coverage`) are never entered by the SDK container search, at any depth; the line counts them and names the first five. Folders named like an SDK container inside a coverage report are no SDK of the product. |
| `PACKAGE_VERSION_AMBIGUOUS` | `ingest_upstream_sboms.py` | N1: a package folder or archive whose name gives no unambiguous version form (more than four numeric parts) and that holds no package description: name = the whole name, version `unknown`. A package description wins over the folder name: `*.nuspec` (in the folder or in its one `*.nupkg`), `package.json`, `*.dist-info/METADATA`, `META-INF/maven/*/*/pom.properties` in a `.jar` (purl `pkg:nuget`/`npm`/`pypi`/`maven`; supplier from `authors`/`author` marked `sbomkit:package:supplier_source`). Every package component carries `sbomkit:package:identity_source` = `package-metadata` or `directory-name`. XML with a DTD is refused, never parsed. |
| `NUGET_DECLARED_STATIC` | `generate_subsystem_sboms.py` (`recipe_static_to_cdx.py --kind nuget`, tool `nuget_static`) | N2: without `dotnet-cyclonedx` (and in MSBuild C/C++ roots after `cdxgen`), `packages.config` (`<package id version targetFramework developmentDependency>`), `<PackageReference Include Version>` of project files and central versions of `Directory.Packages.props` are read statically: `pkg:nuget/<id>@<version>`, `sbomkit:source=nuget-static`, not resolved (transitive dependencies unknown), marked supplier SBOM missing. One component per id/version with every file as occurrence. `developmentDependency="true"` / `PrivateAssets="all"`: scope `excluded`, named. `$(Var)`, ranges and patterns: version `unknown`, named. A file with a DTD is not read (named). A generator result wins. |
| `FILE_ENTRIES_REMOVED` / `SBOM_COMPONENT_BALANCE` / `SBOM_COMPONENT_BALANCE_MISMATCH` | `enrich_sbom.py` | O2: scanner file entries without identity (`type: file`, no purl/cpe/version) are removed, counted and checked against the remaining components' recorded locations (paths that are no location of a remaining component are named; WARNING then). Every run states the balance `merged = product + file entries removed + scanner roots folded + excluded removed - manifest components added - net change by attached supplier SBOMs` (metadata `sbomkit:enrich:component_balance`, run summary `component_balance`); a difference is `SBOM_COMPONENT_BALANCE_MISMATCH` (WARNING). |
| `MERGE_DUPLICATES_FOLDED` / `MERGE_BALANCE_MISMATCH` | `merge_sboms.py` | O2: entries folded into an earlier component of the same identity (purl without location qualifiers, else name and version; never with contradicting hashes), with the balance `input entries + part roots kept = merged + folded` (metadata `sbomkit:merge:folded_duplicates`); a difference is `MERGE_BALANCE_MISMATCH` (WARNING). |
| `FILE_ENTRY_HASHES_TRANSFERRED` | `enrich_sbom.py` | Decision 2.3 (09.12.2026): the SHA-256 of a removed file entry (`FILE_ENTRIES_REMOVED`) goes to the one remaining component that records the same location, only when all file entries at that component's locations give one and the same SHA-256 (a component found in several files of different content is counted as ambiguous and gets none; the result does not depend on the order); never when several components share a location, the location is a manifest/lockfile, or the component has another SHA-256 (conflict, kept). Every case is counted in the line; metadata property `sbomkit:enrich:file_entry_hashes_transferred` = `<transferred>/<with SHA-256>`. |
| `PACKAGE_FILES_NESTED` | `enrich_sbom.py` | O3: a component found in a file inside the folder of a marked package/SDK component (`sbom:upstream_sbom:reference`) without own identity (no purl, no cpe with a version, version unknown) is nested under that package component (hashes and locations kept, counted on every level); one with own identity stays on the top level and gets a dependency edge from the package (metadata `sbomkit:enrich:package_files_nested` = `nested/related`). |
| `VERSION_COMMA_FORM_NORMALIZED` | `enrich_sbom.py` | O4: a component version in the comma form of a Windows version resource (`1, 6, 6, 0`, two to four numbers) is written `1.6.6.0`; the original stays in `sbomkit:version:original` (not when a purl carries the version). Dates and other forms with spaces stay unchanged (`SBOM_COMPONENT_VERSION_WITH_SPACES`). |
| `VERSION_UNKNOWN_UNIFIED` | `enrich_sbom.py` | Decision 2.5 (09.12.2026): a component version in a scanner's spelling of 'unknown' (Syft: `UNKNOWN`) is written as `unknown`, the kit's spelling, so counts and comparisons see one value; the original stays in property `sbomkit:version:original`, a purl version segment in the same spelling follows, and metadata property `sbomkit:enrich:unknown_versions_unified` holds the count. |
| `MSYS_PATH_CONVERSION_RESTORED` | `sbomkit_env.sh` (bash scripts on Windows) | L1: Git Bash only: `MSYS_NO_PATHCONV` / `MSYS2_ARG_CONV_EXCL` are not passed to kit steps (the native Windows programs the kit starts need the MSYS conversion of their path arguments). Paths behind a scheme prefix (`sbom:`, `dir:`, `json=`) are converted by the kit itself (`cygpath -m`); on Linux/macOS nothing changes. |
| `SBOM_STATUS_SUMMARY` / `SBOM_STATUS_NOT_READ` | `summarize_sbom_status.py` | E6: `N of M status file(s) read` over many projects' `sbom_status.json` (Markdown + JSON, ranking of the SDKs without supplier SBOM); 0 read is exit 2. |
| `AUTO_TEST_DIRS_EXCLUDED` / `AUTO_TEST_DIR_NOT_EXCLUDED` | `analyze_ci_build.py --out-manifest` | N-A: every test path of the auto manifest (excluded from every scan) with its evidence (test directory name, a project file naming a test framework, build output of such a project, googletest evidence); a CamelCase name ending in `Test`/`Tests` without evidence stays in the scans and is named. Run summary `auto_test_dirs_excluded` / `_list`. |
| `SBOM_COMPONENT_VERSION_PLACEHOLDER` | `verify_sbom_compliance.py` | WARNING (N3): component versions that are an unresolved build placeholder (`${build.number}`, `$(Version)`, `@VERSION@`), counted (`version_placeholders=N` in the PASS line) and named; no stop, also not in auto mode. |
| `PLACEHOLDER_FIELD` | `enrich_sbom.py` | WARNING (M4): a product value the auto manifest invents (group `com.enterprise.product`, supplier `Enterprise Engineering`, author `Enterprise Product Security`, `LicenseRef-Commercial`). With `--kit-auto-manifest` (auto branch only) marked `sbomkit:placeholder:group|supplier|author|license=true` and counted in `placeholders=N` (`verify_sbom_compliance.py --allow-placeholder-fields`, else a finding); in manifest mode named only (not marked). |
| `EXCLUDED_DEPENDENCY_REMOVED` | `enrich_sbom.py` | WARNING (K3, narrowed by H2): only with `--kit-auto-manifest` (the auto manifest the run wrote itself; the pipelines' auto branch, never a checked-in manifest or a hard gate): components that match its `excluded_dependencies[]` by name/alias or purl prefix (the rule of `verify_sbom_compliance.py`) and have no recorded location in the distribution directory removed with their dependency edges, named and counted (metadata `sbom:enrich:removed_excluded_dependencies`, run summary `excluded_dependencies_removed`, `excluded_removed=N` in the PASS line). In manifest mode nothing is removed: every hit is a finding. |
| `EXCLUDED_DEPENDENCY_KEPT_SHIPPED` | `enrich_sbom.py` | WARNING (H2): such a component lies in the distribution directory (recorded location below it, or a file it holds); it stays and `verify_sbom_compliance.py` reports it (exit `1`). |
| `SCANNED_GIT_IGNORED_DIRS` / `SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED` | `enrich_sbom.py` | M3: `N of M` components with a recorded file location come from git-ignored directories of the top two levels (named with counts; WARNING when N > 0); never excluded - use `exclude_paths` in a checked-in `.sbom/manifest.json` if they are not shipped (auto mode: start from the run's `auto-manifest.json`; `SBOM_EXTRA_EXCLUDE_GLOBS` from the environment is ignored). One read-only `git check-ignore` (kit's safe git call, time limit); the distribution directory is named apart. Without git or a work tree: `..._NOT_CHECKED: <reason>`. Run summary `scanned_git_ignored_components` / `_dirs`. |
| `LICENSE_WITHOUT_STATEMENT_DROPPED` | `merge_sboms.py`, `enrich_sbom.py`, `ingest_upstream_sboms.py` | K4: license values that are a file hash (`sha256:<hex>`, Syft for an unrecognised license file) dropped and counted; a hash term next to real ones in an SPDX expression is replaced by `LicenseRef-sbomkit-unrecognised` (N-B: `MIT AND sha256:<hex>` becomes `MIT AND LicenseRef-sbomkit-unrecognised`, counted apart); the numbers are incoming values (per input part, before the merge de-duplicates); a component left without a license gets `NOASSERTION`. `verify_sbom_compliance.py` reports one that still arrives. |
| `AUTO_GLOB_UNSAFE_PATH` | `analyze_ci_build.py`, `discover_environment.py` (draft) | N-1: a repository path with a glob metacharacter (`* ? [ ] { } \ !`), or a path name starting with `#` or `-` or with whitespace at its edges (N5), is never turned into an automatic exclusion (Cargo intermediates, unreferenced source / test / googletest directories, legacy proposals); it stays in the scans. Manifest globs stay globs. |
| `OUT_DIR_GLOB_UNSAFE` / `KIT_DIR_GLOB_UNSAFE` | both orchestrators (`pipeline_helpers.py out-rel` / `kit-rel`) | N-1: the output or kit directory lies inside the repository and its path has a glob metacharacter or an unsafe name edge (`#`/`-` first, edge whitespace; N5): exit `2` before any step (it would be excluded as a pattern). |
| `SYFT_STAND_IN_EMPTY` | `generate_subsystem_sboms.py` | WARNING (K3): the ecosystem's generator failed and the kit's Syft stand-in for that root found 0 components: `covered_by_fallback` (described by the fallback scan only), run summary `stand_in_empty_roots`. Accepted only with `--allow-partial` (H1; forced in auto mode, refused with a hard gate); without it the dispatcher stops with exit `1`: `ERROR: N subsystem SBOM job(s) could not run (covered_by_fallback: <ecosystem> '<root>' [SYFT_STAND_IN_EMPTY]). ...`. An empty part of the generator itself stays `FATAL_EMPTY_PART`. |
| `SBOMKIT_MANIFEST_RELATIVE_TO_CWD` | `sbomkit_ci.sh`, `Invoke-SbomKitCi.ps1` | A relative `SBOMKIT_MANIFEST` is relative to `SBOMKIT_REPO_ROOT`; the file exists only relative to the working directory (former reading): exit `2`, nothing ran. |
| `OUT_DIR_INSIDE_REPO` | both orchestrators | The output directory lies inside the repository and no default exclusion covers it: excluded from every scan (`SBOM_EXTRA_EXCLUDE_GLOBS`). |
| `RUN_STATE_OUT_DIR_IS_REPO_ROOT` / `RUN_STATE_CLEAN_WITHOUT_MARKER` | `sbom_run_state.py` | Output directory = repository root (or above it): exit `2`. `--clean` without a run marker deletes nothing; parts and kit output files are moved to `parts_modified/`. |
| `TOOLCHAIN_PIN_NOTHING_PINNED` / `ORBIT_VERSION_IGNORED` | `Assert-ToolchainPin.ps1` | The requested pin check compared nothing (no pin in the manifest or the options): exit `2`. `ORBIT_VERSION` from the environment is not an Orbit version (only the CLI or `-OrbitVersionOverride`). |
| `SBOMKIT_SCRIPT_DIR_UNKNOWN` | the bash entry scripts | The script was started without a path and is not in the working directory: its folder is unknown, exit `2`. |
| `UPSTREAM_SBOM_INGESTED` / `UPSTREAM_SBOM_COVERAGE` / `UPSTREAM_SBOM_UNVERIFIED` | `ingest_upstream_sboms.py` | Upstream part written; `N of M` staged packages with a supplier SBOM (without one, unreadable, excluded, links not followed); the ingested supplier SBOMs are not verified (no signature or pinned hash; their sha256 is recorded). 0 staged packages is exit `2` unless `--allow-empty` (pipelines: `--allow-empty` / `-AllowEmpty`, CI: `SBOMKIT_ALLOW_EMPTY=1`), then an empty upstream part. |
| `UPSTREAM_SBOM_UNREADABLE` / `UPSTREAM_LINK_NOT_FOLLOWED` | `ingest_upstream_sboms.py` | WARNING: a supplier SBOM candidate of a package that could not be read (named with the reason), or a directory link/junction below a staging directory that was not entered (not inventoried). |
| `UPSTREAM_SBOM_NOT_MATCHED` | `ingest_upstream_sboms.py` (E6, merge seam 02.12.2026) | WARNING: a readable SBOM found for a package (SDK folder, staged package or archive) that ends without supplier SBOM was not taken for it - its root component names another product or version, its file name a longer name, or several candidates and none names the package (ambiguous; never attributed). Names are compared without case, whitespace, `-`, `_`, `.` (`Mini SDK` = `mini_sdk`). Counted in `SDK_PACKAGES` and the status report (`unmatched_sbom_candidates`), named on the component (`sbom:upstream_sbom:unmatched`); the package stays `sbom:upstream_sbom:status=missing`. |
| `MERGE_SECTIONS` / `MERGE_DROPPED_SECTIONS` | `merge_sboms.py` | `services` / `compositions` / `annotations` carried over from the inputs (refs remapped), and input content that is not in the merged SBOM (`<section>=<count>`). Informational. |
| `ENRICH_SPEC_VERSION` | `enrich_sbom.py` | WARNING: the input `specVersion` (1.2 to 1.5 or missing; 1.6 and 1.7 are kept) was written as `1.6` and recorded in a metadata property; a `specVersion` that cannot be written as 1.6 is exit `2` (`FATAL_NOTHING_VERIFIED`). |
| `GATE_LICENSE_REVIEW` | `evaluate_gate.py` | License findings listed in `policy.review_licenses`: a notice on every gate, never a breach (`Instruction_SBOM_Enterprise.md` section 5.4). |
| `TRIVY_IGNORE_NOT_SCOPED` | `compile_exclusions.py` | A `security_vex` waiver whose `purl_prefix` names no single package is left out of `.trivyignore.yaml` (Trivy keeps reporting the CVE; the gate applies the kit waiver). Informational. |
| `WAIVER_TTL_EXCEEDS_GOVERNANCE` / `WAIVER_DUPLICATE` | `validate_manifest.py` | WARNING, the manifest stays valid (exit `0`): a waiver runs longer than `docs/WAIVER_GOVERNANCE.md` allows for its category (180 days `security_vex` / `operational_risks` / `shipped_private_keys`, 365 `licenses`); a second waiver for the same subject (the gate applies the first active one). |
| `PYTHON_NO_LOCK_INPUT` | `generate_subsystem_sboms.py` | WARNING: a Python root without `poetry.lock`, `requirements.txt` or `Pipfile.lock`; `cyclonedx-py` is not run for it (it would describe its own environment), Syft or nothing covers the root. |
| `CONAN_GRAPH_AMBIGUOUS` | `generate_subsystem_sboms.py` | In a `FATAL_NOTHING_VERIFIED` line: `--conan-graph` names one graph but the repository has several Conan roots; nothing runs, exit `2` (generate the graph per root). |
| `BOM_API_HASH_DROPPED` | `build_bom_api_to_cdx.py` | WARNING: a hash algorithm CycloneDX 1.6 does not know (e.g. CRC32) is not written (it used to be passed through). |
| `UNREAL_PROJECT_PLUGINS_ENABLED_BY_DEFAULT` | `unreal_project_to_cdx.py` | Project plugins under `Plugins/` without a `.uproject` entry whose `EnabledByDefault` is not `false`. Informational. |
| `PURL_VENDOR_MISSING` | `rpm_list_to_cdx.py` | WARNING: no `--vendor`; the rpm/deb purls carry no namespace (purl spec: the vendor, e.g. `redhat`, `fedora`, `opensuse`; `debian`, `ubuntu`). `--vendor` is written lower case as the namespace, `--distro` as the `distro` qualifier, an rpm epoch as the `epoch` qualifier. Exit `0`. |
| `SBOM_COMPONENT_SUPPLIER_UNKNOWN` | `verify_sbom_compliance.py` | WARNING, one line: `N of M` components without a known supplier (the documented marker for third-party components without supplier data). |
| `SHIP_HYGIENE_DYNAMIC_DEPS_NOT_INSPECTED` / `SHIP_HYGIENE_LFS_POINTER` | `verify_ship_hygiene.py` | WARNING: binaries whose imports were not checked (no `dumpbin` / `ldd` / ... on `PATH`; the content checks ran). A distribution file that is a Git LFS pointer instead of the file is a finding: exit `1` (`FATAL_SHIP_HYGIENE_FAILED`; run `git lfs pull` before packaging). |
| `SHIP_HYGIENE_7ZIP` / `SHIP_HYGIENE_7ZIP_UNPINNED` | `verify_ship_hygiene.py` (E4) | How many msi and cab containers 7-Zip opened in this run, with the program, its version, source (explicit / PATH) and sha256, and how many it could not open (those stay `SHIP_HYGIENE_UNCHECKED`, exit `2`; one 7-Zip cannot open as a format keeps the text of before and is allowable with `SBOMKIT_ALLOW_UNCHECKED_CONTAINERS` as before; an unsafe member path, a link, a limit, a timeout or an incomplete extraction never is). WARNING `..._UNPINNED`: no `SBOMKIT_7ZIP_SHA256`. A wrong pin or an unusable explicit `SBOMKIT_7ZIP` is `FATAL_NOTHING_VERIFIED: 7-Zip: ...`, exit `2`. |
| `SHIP_HYGIENE_DECLARED_UNOPENED` / `SHIP_HYGIENE_DECLARED_ALSO_OPENED` | `verify_ship_hygiene.py` (E4) | A container left unopened by `waivers.unopened_containers` (name + sha256, ticket, owner, review_date, Authenticode status): contents not checked, counted in the coverage and PASS lines; or one that was opened (or checked) anyway and is declared as well. |
| `SHIP_HYGIENE_DECLARATION_MISMATCH` / `SHIP_HYGIENE_DECLARATION_EXPIRED` / `SHIP_HYGIENE_DECLARED_UNSIGNED` | `verify_ship_hygiene.py` (E4) | The shipped content has another sha256 than every entry of its name, the entry's `review_date` has passed, or `require_signature` without a valid Authenticode signature: exit `2` (`FATAL_SHIP_HYGIENE_INCOMPLETE: ...; <n> declaration problem(s)`). |
| `SHIP_HYGIENE_DECLARATION_UNUSED` | `verify_ship_hygiene.py` (E4) | WARNING: an entry of `waivers.unopened_containers` that no shipped item matched by name. |
| `SBOM_UNSCANNABLE_COMPONENTS` | `evaluate_gate.py`, `enforce_gate.py` (E5) | Notice on every gate: `K of N component(s) have neither purl nor cpe: no vulnerability scanner can match them: <up to 20 names> (+M more)`; gate report `sbom_unscannable_components` / `sbom_unscannable_names`; the PASS line then carries `unscannable=K (no purl/cpe)`. Not a finding, the verdict does not change - unless the manifest sets `policy.max_unscannable_components` (default off): more than that many is one hard breach (category `sbom_coverage`, reason `unscannable_components_over_limit`). |
| `SBOM_SUPPLIER_SBOM_MISSING` | `evaluate_gate.py`, `enforce_gate.py` (E5) | Notice on every gate: components marked `sbom:upstream_sbom:status=missing` (SDK/package without supplier SBOM, manifest-declared components), up to 20 names; gate report `sbom_supplier_sbom_missing` / `sbom_supplier_sbom_missing_names`; PASS line `supplier_sbom_missing=M`. Never a finding. A count that contradicts its names or the SBOM count is `FATAL_GATE_REPORT_INVALID`. |
| `SBOM_DELIVERED` / `SBOM_DELIVER_FILE` / `SBOM_DELIVER_NOT_INCLUDED` | `sbom_run_state.py deliver` (E6) | The product SBOM of the run went into `<dist>/sbom/<product>.cdx.json` (each written file with SHA-256; what was left out and why). Section 5. |
| `DELIVER_REFUSED_*` / `DELIVER_FAILED` / `DELIVER_GATE_RUN` / `DELIVER_GATE_CHECK` | `sbom_run_state.py deliver`, `deliver-sbom` (E6) | Nothing was delivered (exit `2`): the rule of `sign-check` (`DELIVER_REFUSED_GATE_EXIT_2`, `_NO_KIT_RUN`, `_GATE_RESULT_MISSING`, `_NOT_THIS_RUN`, `_EARLIER_BUILD`, `_CHECK_FAILED`) or the delivery folder (`DELIVER_REFUSED_NO_DIST_DIR`, `DELIVER_REFUSED_NO_PRODUCT_NAME`, `DELIVER_REFUSED_LINK`, `DELIVER_REFUSED_OUT_DIR_IN_DIST`). A file under a needed name is archived, never a refusal (decision 2026-12-02). Section 5. |
| `SBOM_DELIVER_FOREIGN_KEPT` / `DELIVERY_LIST_MISMATCH` | `sbom_run_state.py deliver`; `verify_release_sbom.sh` / `.ps1 --dist-dir` (review 02.12.2026) | Next to the SBOM the kit writes its own delivery list `<product>.cdx.json.delivery.json` (name and SHA-256 of each delivered file). A later delivery moves a file under a name it does not need into the archive `<out-dir>/.sbomkit-archive` (never deletes it) only when the run marker, that list or the archive's `index.json` prove it to be the kit's own; any other file in `<dist>/sbom` (a foreign `*.att.jsonl`, `Other.cdx.json`) is kept and named (`SBOM_DELIVER_FOREIGN_KEPT`). The release check accepts the delivery only when the list names the SBOM and every file it names matches (`DELIVERY_LIST_MISMATCH`, exit `2`). |
| `DELIVERY_DIR_EXCLUDED` | `pipeline_helpers.py delivery-rel` (both pipelines, review 02.12.2026) | The delivery folder `<dist>/sbom` lies inside the repository: it is excluded from every scan (`<rel>/**`, with the number of files there now; run summary `delivery_dir_excluded`), or the line names the default exclusion that already covers it. The scanners count what it took away (`SBOM_EXTRA_EXCLUDE_GLOBS_EXCLUDED`). |
| `DECLARED_COMPONENT_REVIEW_EXPIRED` | `enrich_sbom.py` (review 02.12.2026) | A `declared_components` entry with `"evidence": "declared-only"` whose `review_date` has passed: exit `2`, renew the review and the entry. |
| `SUPPLIER_SBOM_ATTACHED` / `SUPPLIER_SBOM_COVER_UNMATCHED` | `enrich_sbom.py` (review 02.12.2026) | A supplier SBOM the ingest step read in an SDK folder that a manifest entry stands for is attached to that entry's component (which is then no longer marked missing); the folder's own package component is dropped (no duplicate). `_COVER_UNMATCHED`: the supplier SBOM was read for a manifest entry this manifest no longer has - the folder's component stays as read, named. |
| `UPSTREAM_SBOM_DELIVERY_LIST_MATCH` / `UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH` / `UPSTREAM_SBOM_DELIVERY_LIST_UNUSABLE` | `ingest_upstream_sboms.py` (SDK folders, staged folders, `--upstream-sbom-dir`; decision 2026-12-02) | A supplier SBOM delivered by the kit lies next to its delivery list `<product>.cdx.json.delivery.json`; the consumer compares the SBOM's sha256 with the list. `_MATCH`: equal, recorded as `sbom:upstream_sbom:delivery_list` ("hash matches delivery list") - no authenticity check, the supplier SBOM stays `unverified`. `_MISMATCH`: the SBOM changed after the supplier's kit delivered it - named, **not read** (the package stays marked missing with that reason). `_UNUSABLE`: the list cannot be read, is no `sbomkit-delivery` list or names no sha256 for it - named, the SBOM is read unverified. The companions of a delivery (`.delivery.json`, `.sig`, `.bundle`, `.pubkey.sha256`, `*.cyclonedx.att.jsonl`) are never SBOM candidates. Not inside archives (zip/tar): there a list next to the chosen SBOM is named, `UPSTREAM_SBOM_DELIVERY_LIST_NOT_CHECKED`, and not compared. |
| `SBOM_MATURITY_CAPPED` | `enrich_sbom.py` (review 02.12.2026) | Level 2 needs evidence: the SDK check ran in this run (`--sdk-scan on` / `staging`, passed by both pipelines), checked at least one component and none misses its supplier SBOM. Otherwise at most level 1 with the reason (`sbomkit:sbom-maturity:note`, `maturity_note` in `sbom_status.json`). |
| `SBOM_DELIVERY_PREVIOUS_ARCHIVED` / `SBOM_DELIVERY_PREVIOUS_KEPT` | `sbom_run_state.py begin` (E6) | The files the previous run of this output directory delivered were moved to the archive `<out-dir>/.sbomkit-archive` (unchanged ones; never deleted) or kept (changed, not a name of the convention, a link). |
| `SBOM_DELIVER_ARCHIVED` | `sbom_run_state.py deliver` and `begin` (decision 2026-12-02) | One file moved out of `<dist>/sbom` into `<out-dir>/.sbomkit-archive/<UTC>-<run-id>/`: name, sha256, archive path relative to the output directory, reason (`earlier kit delivery` / `name needed by this delivery, origin not recorded`); `index.json` there; run summary `sbom_delivery_archived`, `sbom_status.json` `delivery.archived` (also after `DELIVER_FAILED`: `sbom_delivery=failed:DELIVER_FAILED`). Also reason `leftover temporary file of an aborted kit delivery` (a `.<name>.tmp-<pid>` a killed delivery left). The kit never deletes there; the folder may be deleted by hand. |
| `SBOMKIT_DELIVER_SKIPPED` / `SBOMKIT_DELIVER_REFUSED` / `SBOMKIT_DELIVER_FAILED` / `DELIVER_SKIPPED_SIGN_FAILED` | wrappers, templates, orchestrators (E6) | `deliver-sbom` with `SBOMKIT_SKIP_DELIVER_SBOM` on; a template step or a soft orchestrator run that names a refusal (build colour / exit code kept); a hard orchestrator run whose (default) delivery was refused, or any run whose delivery broke off (exit `2`); a run whose signing failed. |
| `SBOM_DELIVER_SKIPPED` | orchestrators, `sbom_run_state.py deliver` (E6) | No delivery in this run (`--skip-deliver-sbom` / `-SkipDeliverSbom`, auto mode, signing requested but refused or failed; run summary `sbom_delivery=skipped:<why>`). |
| `PUBLISH_FILES` / `PUBLISH_SKIPPED_FOREIGN` | `sbom_run_state.py upload-files`, `publish-jfrog` | What the upload takes: only the files of this run (run marker, unchanged SHA-256); every other matching file in the output directory is named and not uploaded (the CI archive keeps it). |
| `FATAL_SEVENZIP_BIN_UNUSABLE` / `SEVENZIP_SELECTED` | orchestrators (`pipeline_helpers.py sevenzip-bin --value <program> --sha256 <pin>`, an internal step of both: `--value` absent when only the pin was given) | `--sevenzip-bin` / `-SevenZipBin` (or `--sevenzip-sha256`) not usable: not found, not 7-Zip, inside the repository or the output directory, another sha256 than the pin - exit `2` before any kit step; otherwise the checked program (passed to the ship hygiene as `SBOMKIT_7ZIP`). |
| `PUBKEY_FINGERPRINT_FILE_MISMATCH` | `verify_release_sbom.sh`, `verify_release_sbom.ps1` (E6) | `<sbom>.pubkey.sha256` next to the SBOM names another key than the pinned `--pubkey-sha256`: not exempt (a finding in `--dist-dir`). Equal: `DIST_EXEMPT ... (public key fingerprint, equal to the pinned --pubkey-sha256)`. |
| `SBOMKIT_STATUS_FILE_MISSING` | `Jenkinsfile.sbom` (E6) | Stage 5 found no `sbom_status.json` of this run (a kit before E6); everything else is archived as before. |
| `SBOM_STATUS_DELIVERY` / `SBOM_STATUS_NOT_UPDATED` | `sbom_run_state.py deliver`, `finish --amend` (E6, merge seam) | The delivery result (`delivered` / `skipped:<why>` / `refused:<id>`, target relative to the delivery folder, sha256) was written into the run's `sbom_status.json` (key `delivery`, schema 1.1) and the file recorded again in the run marker; WARNING `SBOM_STATUS_NOT_UPDATED`: the status file was not recorded by this run, changed after it, missing or unreadable - it is not touched, the run summary (`sbom_delivery`) keeps the result. |
| `SHIP_CHECK_DECLARED_UNOPENED` | `evaluate_gate.py`, `enforce_gate.py` (E4) | Notice on every gate: shipped containers not opened, declared in the manifest (gate report `ship_check_declared_unopened` with an advisory notice `containers_declared_unopened`; a count without its notice is `FATAL_GATE_REPORT_INVALID`). Not a finding. |
| `RUN_STATE_OUTPUT_UNRECORDED` | `sbom_run_state.py` | WARNING: a well-known kit output file the previous run did not record (e.g. a `.sig` of the CI `sign` step, or no run marker) was moved to `parts_modified/`, never used. |
| `TOOLCHAIN_PIN_REPO_ROOT_MISSING` / `TOOLCHAIN_PIN_MANIFEST_MISSING` / `TOOLCHAIN_PIN_MANIFEST_UNREADABLE` | `Assert-ToolchainPin.ps1` | In a `FATAL_NOTHING_VERIFIED` line: `-RepoRoot` is not a directory, `-ManifestPath` does not exist, or the manifest cannot be parsed: nothing checked, exit `2`. A compiler, `conan` or `orbit` below `-RepoRoot` is never run (`TOOL_IN_REPO_IGNORED`). |
| `PREFLIGHT_INFO` | `Assert-ToolchainPin.ps1` | The Orbit version that was read when no Orbit pin is configured to compare it with. |
| `TOOL_PROBE_TIMEOUT` | `discover_environment.py` | In the environment report's warnings: a tool did not answer its version probe within 3 s; its process tree was ended and it counts as not available. |
| `CI_NOT_FOLLOWED` | `analyze_ci_build.py` | CI references that were not read (runners, tags and commands defined there are missing from the analysis). |
| `DT_VEX_WAITS_FOR_BOM` | `upload_dependency_track.py` | The VEX upload waits until Dependency-Track has processed the BOM token. |
| `FATAL_DT_BAD_URL` / `FATAL_DT_INSECURE_URL` / `FATAL_DT_NO_API_KEY` / `FATAL_DT_INPUT` / `FATAL_DT_EMPTY_SBOM` / `FATAL_DT_REDIRECT_REFUSED` / `FATAL_DT_HTTP_ERROR` / `FATAL_DT_NETWORK_ERROR` / `FATAL_DT_UPLOAD_UNCONFIRMED` / `FATAL_DT_POLL_UNCONFIRMED` / `FATAL_DT_POLL_TIMEOUT` | `upload_dependency_track.py` | Every one is exit `2` (section 3): unusable `--dt-url`; `http://` without the opt-in; API key variable empty; missing or unusable SBOM, VEX, project name or version; an SBOM with 0 components on all levels (uploading it would empty the project); a redirect; an HTTP or network error; no confirmed upload token; token poll failed or timed out. |

Interpreter selection (both shells): an explicit interpreter (`--python-bin` / `-PythonExe`, `PYTHON_BIN`,
`SBOMKIT_PYTHON_BIN`) is used as given, also under `...\WindowsApps\`; only candidates found on `PATH` named
`python*` under `WindowsApps` are skipped as store stubs. When the `py` launcher is selected, the launcher itself runs
the steps; `PYTHON_SELECTED` names the interpreter it reported (non-ASCII characters as `\x..` escapes). An explicit
interpreter that does not exist is `... was not found`, one that does not run `... is not a working Python executable`,
both exit `2`.
