## SBOM Manifest / Waiver Change Request

> **Policy Notice:** All changes to `.sbom/manifest.json` (`exclude_paths`, `excluded_dependencies`, or `waivers`) are auditable compliance decisions. Follow `docs/WAIVER_GOVERNANCE.md`, enforce `<= 180` days max TTL (90d for Critical/High VEX; `<= 180`d max for Medium/Low VEX, `exclude_paths`, and `operational_risks`; up to 365d for Open Source Legal license determinations), and verify with `scripts/validate_manifest.py`.

### 1. Tracking & Scope

- **Tracking Ticket ID** *(required, e.g., `PSIRT-441`, `LEGAL-209`, `ARCH-512`, `SBOM-201`)*: `<!-- TICKET-ID -->`
- **Manifest Section Modified**:
  - [ ] `exclude_paths` (non-shipped directory exclusion)
  - [ ] `excluded_dependencies` (test/build-only dependency, e.g., `googletest`)
  - [ ] `waivers.security_vex` (PSIRT/Security VEX assertion)
  - [ ] `waivers.licenses` (Open Source Legal concluded license)
  - [ ] `waivers.operational_risks` (Architectural / upgrade-plan risk waiver)
- **Required Waiver Fields** *(populate the corresponding object in `.sbom/manifest.json`)*:
  - `cve` / `cve_id` *(for `security_vex`, exact CVE ID — no wildcards)*: `<!-- e.g., CVE-2026-7210 -->`
  - `purl_prefix` *(specific package/namespace prefix, never bare `pkg:npm/` or `pkg:`)*: `<!-- e.g., pkg:generic/cpython -->`
  - `status` *(for `security_vex`: `not_affected`, `fixed`, `false_positive`, `affected`, `under_investigation`)*: `<!-- e.g., not_affected -->`
  - `justification` *(conditional: required ONLY when `status` is `not_affected` — one of `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`)*: `<!-- e.g., vulnerable_code_not_in_execute_path -->`
  - `reason` / `impact_statement` *(technical or legal rationale explaining why the finding is waived or not affected)*: `<!-- Technical/legal impact statement -->`
  - `approved_by` / `approver` *(named approver role/handle matching Section 4)*: `<!-- e.g., security-lead -->`

### 2. Justification & Lifecycle Dates (TTL & Expiry)

- **Technical / Legal Justification & Impact Statement (`reason` / `impact_statement`)**:
  `<!-- Explain why the component is not affected, not shipped, or legally cleared. -->`
- **Remediation Plan** *(required for `operational_risks` and temporary mitigations)*:
  `<!-- Target release/version to remove or upgrade the affected item. -->`
- **`created_at` / `review_date`** (`YYYY-MM-DD`): `<!-- YYYY-MM-DD -->`
- **`expires_at`** (`YYYY-MM-DD`, strictly `<= 180` days max TTL from `created_at` — `<= 90` days for Critical/High/KEV `security_vex`, `<= 180` days for Medium/Low `security_vex`, `exclude_paths`, and `operational_risks`; `<= 365` days only for `licenses` legal determinations): `<!-- YYYY-MM-DD -->`

### 3. Proof That Excluded Items Do Not Ship

- [ ] Verified build definition isolates excluded test/legacy targets (e.g., `if(BUILD_TESTING AND NOT SBOM_RELEASE_SHIP)` in `CMakeLists.txt` or excluded packaging rule).
- [ ] Ran `python scripts/validate_manifest.py --manifest .sbom/manifest.json` (passed).
- [ ] Ran `python scripts/verify_sbom_compliance.py` (zero excluded paths/dependencies in `.cdx.json`).
- [ ] Ran `python scripts/verify_ship_hygiene.py` against `dist/` (`status: "pass"`, zero leaked binaries/symbols/keys; `SHIP_HYGIENE_COVERAGE` shows every file checked — `incomplete` = exit `2`, not a pass; no scanner-side-only ignore, a suppression needs a waiver above).

```text
<!-- Paste verify_sbom_compliance.py / verify_ship_hygiene.py output summary here -->
```

### 4. Required Approver Sign-Off (`approved_by` / `approver`)

- [ ] **Engineering / Component Owner** (`owner`): `@...`
- [ ] **Security / PSIRT Lead** *(required for `security_vex` & `exclude_paths`)*: `@...`
- [ ] **Open Source Legal** *(required for `licenses`)*: `@...`
