# SBOM Exclusion & Waiver Governance Policy

## 1. Purpose & Core Principle

Exclusions and waivers in `.sbom/manifest.json` represent formal **product security, legal, and release-engineering risk decisions**. They MUST NEVER be used to hide shipping components, silence scanner failures, or bypass compliance audits.

Every exclusion or waiver is:
1. **Declarative & Version-Controlled:** Committed in `.sbom/manifest.json` alongside code and reviewed via PR (`templates/PR_TEMPLATE_SBOM_WAIVER.md`).
2. **Traceable & Time-Bound:** Tied to an immutable ticket ID, named owner, named approver, and explicit `expires_at` / `review_date` (`YYYY-MM-DD`).
3. **Mechanically Verified:** Validated by `validate_manifest.py`, `verify_sbom_compliance.py`, `verify_ship_hygiene.py`, and `evaluate_gate.py`.

---

## 2. Governance by Manifest Section

### 2.1 `exclude_paths` (Legacy & Non-Shipping Directories)

Use `exclude_paths` only for directories that exist in Git for historical, tooling, or test purposes and **do not ship** in release artifacts.

- **Mandatory Fields:** `glob`, `reason`, `ticket`, `owner`, `review_date`, `verify_not_shipped`.
- **Mandatory Ship Guard:** Any legacy binary, SDK, or archived code directory MUST set `"verify_not_shipped": true`. `verify_ship_hygiene.py` inspects the packaged `dist/` directory and fails the build if any matching file leaks into shipping artifacts. The globs are resolved in the source repository (`--repo-root`): a dist file with the same content hash, a name that exists only under legacy globs, or a path hit is a finding (`--allow-legacy-name-only` downgrades pure name hits to a warning). Only git-tracked files (without git: files outside build-output directories) count as product files that may share a name or content with legacy; a dropped content hit is named (`SHIP_HYGIENE_LEGACY_CONTENT_SHARED`). Globs that select 0 files in the repository are exit `2` unless `--allow-legacy-absent` / `SBOMKIT_ALLOW_LEGACY_ABSENT=1`. Whatever could not be checked is exit `2`, not green.
- **Prohibited Globs:** Broad wildcards targeting shipping roots (`dist/**`, `bin/**`, `**/*.dll`, `**/*`) are strictly forbidden.
- **Review Cadence:** `review_date` MUST NOT exceed **180 days** from creation or last review.

### 2.2 `excluded_dependencies` (Test-Only Frameworks, e.g., `googletest`)

Use `excluded_dependencies` exclusively for build/test-only libraries (e.g., `googletest`, `gtest`, `gmock`, `assertj-core`) that are compiled/linked only when test flags are enabled.

- **Build Isolation Proof:** Source build definitions (e.g., `CMakeLists.txt` `if(BUILD_TESTING)` or dedicated test `.csproj`/Maven `test` scope) MUST isolate the dependency from release targets.
- **Mandatory Binary Absence Check:** C/C++ and native test dependencies MUST set `"verify_binary_absent": true`. `verify_ship_hygiene.py` scans all shipping `.exe`/`.dll`/`.so`/`.dylib`/`.lib` binaries for filenames, symbol markers (`testing::Test`, `gtest_main`, `gmock_main`), and linker dependents (`dumpbin`/`ldd`).
- **SBOM Leak Check:** `verify_sbom_compliance.py` fails immediately if any excluded dependency name, alias, or PURL appears in the deliverable `.cdx.json`.

### 2.3 Time-Bound `waivers`

| Waiver Category | Approver Role Required | Maximum TTL | Mandatory Evidence |
|---|---|---|---|
| `waivers.security_vex` | **PSIRT / Product Security Lead** | **90 days** (Critical/High/KEV) / **180 days** (Medium/Low) | Valid CycloneDX/OpenVEX status (`not_affected`, `fixed`, `false_positive`), standard VEX `justification`, technical `impact_statement`, `purl_prefix`, and ticket ID. A suppression made only inside a scanner (ignore file, VEX, Xray ignore rule, Black Duck remediation status) is **not** a waiver: it needs this kit waiver, otherwise the finding counts as `scanner_suppressed_without_kit_waiver`. `--allow-scanner-ignores` / `SBOMKIT_ALLOW_SCANNER_IGNORES=1` trusts such ignores on a soft gate only; on a hard gate it is refused. |
| `waivers.licenses` | **Open Source Legal Counsel** | **365 days** | Exact `detected_license`, legal `concluded_license` (e.g., electing `MIT` under `GPL-2.0-only OR MIT`), `purl_prefix`, legal `justification`, and ticket ID. |
| `waivers.operational_risks` | **Engineering Manager / Architect** | **180 days** | Exact `component` + `version`, `risk_level`, `reason`, concrete `remediation_plan` (upgrade target), and ticket ID. |
| `waivers.shipped_private_keys` | **PSIRT / Product Security Lead** | **180 days** | A private key that must ship (e.g. a test key inside a third-party package): exact dist `path` as `verify_ship_hygiene.py` reports it (`!` for archive members) **and** the `sha256` of that item, `justification`, ticket ID, `approver`, `created_at`, `expires_at`. Other content at that path, the same content elsewhere, or an expired entry stays a finding; every applied waiver is printed (`SHIP_HYGIENE_KEY_WAIVED`) and listed in `ship_check.json` (`private_keys_waived`); the gate report shows it as a notice (`ship_check_private_keys_waived`, line `SHIP_CHECK_PRIVATE_KEYS_WAIVED`). |
| `waivers.unopened_containers` (E4) | **Product owner of the installer + PSIRT** | until `review_date` | A shipped container (msi, cab, ...) that this run may leave **unopened** because no 7-Zip is available (`SBOMKIT_7ZIP`, else `7z`/`7zz`/`7za` on PATH; with 7-Zip the kit opens msi and cab itself): its file `name` (the base name, any nesting) **and** the `sha256` of exactly that content, `ticket`, `owner`, `review_date`; optional `path` (one location such as `a.zip!b.msi`), `justification`, `require_signature` (`true`: a valid Authenticode signature is required, read with PowerShell `Get-AuthenticodeSignature`; otherwise it is information only). One entry covers every copy with this name and content (the same msi nested several times). Its contents are **not checked**; every use is printed (`SHIP_HYGIENE_DECLARED_UNOPENED`, authenticode status included) and counted in the coverage line, the PASS line, `ship_check.json` (`declared_unopened`), the gate report (`ship_check_declared_unopened`, line `SHIP_CHECK_DECLARED_UNOPENED`) and the run summary (`ship_declared_unopened`). Another sha256 (`SHIP_HYGIENE_DECLARATION_MISMATCH`), a passed `review_date` (`SHIP_HYGIENE_DECLARATION_EXPIRED`; A passed `review_date` stays exit `2` (`SHIP_HYGIENE_DECLARATION_EXPIRED`, user decision 2026-12-02: never a warning; renew the review and the entry)) or a missing valid signature under `require_signature` (`SHIP_HYGIENE_DECLARED_UNSIGNED`) is exit `2`; an unopened container without an entry stays exit `2`; an entry nothing matches is a warning (`SHIP_HYGIENE_DECLARATION_UNUSED`). |

---

## 3. Automated Expiry & Anti-Abuse Controls

1. **Zero Grace Period on Expiry:** Both `compile_exclusions.py` and `evaluate_gate.py` compare `expires_at` against the evaluation date (`today`). Once `expires_at < today`, the waiver is ignored automatically:
   - `compile_exclusions.py` omits expired VEX entries from `.grype.yaml`.
   - `evaluate_gate.py` records the expired entry in `gate-report.json` (`expired_waivers[]`) and evaluates the underlying finding as unwaived, causing `enforce_gate.py --mode hard` to fail if the finding breaches policy.
2. **Scope Narrowing (Anti-Abuse):**
   - `purl_prefix` MUST identify a specific package/namespace (e.g., `pkg:npm/example-dual-licensed-lib`), never a bare ecosystem prefix (`pkg:npm/` or `pkg:`).
   - `waivers.security_vex` MUST reference a specific `cve` (never wildcards).
   - `verify_ship_hygiene.py` checks `dist/` independently of `exclude_paths` scanner configs, preventing packaging mistakes from being masked by scanner exclusions; unchecked files (unsupported or broken containers, limits) are exit `2`, never a silent pass (`--allow-unchecked-containers` admits only unsupported formats whose header structure was verified, never a zip hidden behind a foreign magic, and names each file).
3. **No Silent Waiver Self-Approval:** Pull requests modifying `.sbom/manifest.json` MUST use `CODEOWNERS` / branch protection requiring sign-off from the corresponding approver role (`security-lead`, `open-source-legal`, or `eng-manager`).

---

## 4. Review Cadence & Audit Trail

- **Quarterly Review:** Product Security, Legal, and Engineering Leads review all active `exclude_paths`, `excluded_dependencies`, and `waivers` each quarter to retire obsolete entries or renew justified waivers with updated remediation plans.
- **Audit Retention:** Every `.sbom/manifest.json` change PR, its linked ticket, generated `.openvex.json`, `gate-report.json`, and signed `.cdx.json` + `.sig` are archived in Artifactory for **>= 10 years** (or product support lifetime) to satisfy EU CRA Annex VII and procurement audits.
