# GitLab CI and GitHub Actions Integration

> **E6 (2026-12-02):** both templates run `sbomkit_ci.sh deliver-sbom` after signing (GitHub step 5b, GitLab job
> `sbom:deliver`, which keeps `$SBOMKIT_DIST_DIR/sbom/` as artifact): by default the SBOM of the run goes into
> `<dist>/sbom/<product>.cdx.json` (`SBOMKIT_SKIP_DELIVER_SBOM=1`: `SBOMKIT_DELIVER_SKIPPED`; auto mode: none); exit `2` (`DELIVER_REFUSED_*`) makes the
> step red. Both archive the run's status file `sbom_status.json` with the other evidence. See
> `docs/JENKINS_INTEGRATION.md` section 5.

> **Nutzbarkeit in der Enterprise-Umgebung ungeklärt.**
> The target enterprise runs **Jenkins and TeamCity** (see the testbed paper and
> [JENKINS_INTEGRATION.md](./JENKINS_INTEGRATION.md)). The two templates described here are **not tested
> in that environment** and have never run on a real GitLab or GitHub instance of the target. Use them only
> on demand (for example a supplier or a sub-project that already lives on GitLab/GitHub). Do not plan the
> rollout around them. Everything below is what the templates are designed to do and what was verified
> statically and with local shell tests, nothing more (section 9).

`templates/gitlab-ci.sbom.yml` and `templates/github-actions-sbom.yml` follow the same pattern as
`templates/Jenkinsfile.sbom` and `templates/teamcity-settings.kts`: the CI file only resolves settings into the
`SBOMKIT_*` environment contract, binds secrets per step/job and decides soft vs. hard gate. All SBOM work
is done by the kit's entry points `scripts/sbomkit_ci.sh` (Linux/macOS) and `scripts/Invoke-SbomKitCi.ps1`
(Windows) with the commands `generate | sign | publish-jfrog | upload-dtrack | gate`. No kit change is needed.

## 1. Files

| File | Use |
| :--- | :--- |
| `templates/github-actions-sbom.yml` | Copy to `.github/workflows/sbom.yml`. One job, steps 0-8, Linux runner. |
| `templates/gitlab-ci.sbom.yml` | Copy to `.gitlab-ci.yml` (or `include:` it from a central project, see the file header). Stages `build`, `sbom`, `sign`, `publish`, `gate`. |
| `tests/test_ci_templates_gitlab_github.py` | Guards the mandatory patterns (section 8). |

## 2. Settings: Jenkins parameter, GitHub variable, GitLab variable

Precedence: GitHub = workflow dispatch input > repository/organisation variable `SBOM_DEFAULT_<NAME>` >
built-in default (same names as the Jenkins `SBOM_DEFAULT_*` environment variables). GitLab = project/group/
instance CI/CD variable > `variables:` block in the file (GitLab precedence rules; so the file holds the neutral
defaults and group variables override them).

| Jenkins parameter | GitHub Actions variable | GitLab CI variable | Default |
| :--- | :--- | :--- | :--- |
| `AGENT_LABEL` | `SBOM_DEFAULT_RUNS_ON_JSON` (JSON string or array) | runner `tags:` on a job (not in the template) | `ubuntu-24.04` / any runner |
| `GATE_MODE` | `SBOM_DEFAULT_GATE_MODE`, dispatch input `gate_mode` | `SBOM_GATE_MODE` | `auto` |
| `RELEASE_BRANCH_REGEX` | `SBOM_DEFAULT_RELEASE_BRANCH_REGEX` (bash ERE) | `SBOM_RELEASE_BRANCH_REGEX` (POSIX ERE) | `^(main\|master\|release/.+)$` |
| `KIT_GIT_URL`, `KIT_GIT_REF` | `SBOM_DEFAULT_KIT_REPOSITORY`, `SBOM_DEFAULT_KIT_REF` | kit baked into the image or submodule | kit in `tools/sbom-kit` |
| `KIT_DIR` | `SBOM_DEFAULT_KIT_DIR` | `SBOMKIT_KIT_DIR` | `tools/sbom-kit` (GitLab: `/opt/sbom-kit`) |
| `MANIFEST` | `SBOM_DEFAULT_MANIFEST` | `SBOMKIT_MANIFEST` | `.sbom/manifest.json` |
| `BUILD_COMMAND` | `SBOM_DEFAULT_BUILD_COMMAND`, dispatch input `build_command` | `SBOMKIT_BUILD_COMMAND` | empty (no build step) |
| `DIST_DIR` | `SBOM_DEFAULT_DIST_DIR` | `SBOMKIT_DIST_DIR` | empty = the kit decides (manifest mode: `<repo>/dist`, missing = exit `2` `DIST_DIR_MISSING`; auto mode: search list, several candidates = exit `2` `FATAL_DIST_AMBIGUOUS`; logged as `DIST_DIR_SELECTED`) |
| `RELEASE_ARTIFACT` | `SBOM_DEFAULT_RELEASE_ARTIFACT` | `SBOMKIT_ARTIFACT` | `auto` |
| `PYTHON_BIN` | `SBOM_DEFAULT_PYTHON_BIN` | `SBOMKIT_PYTHON_BIN` | auto-detect |
| `TOOLS_BIN_DIR` | `SBOM_DEFAULT_TOOLS_BIN_DIR` | `SBOMKIT_TOOLS_BIN_DIR` | empty |
| `ALLOW_SYFT_FALLBACK`, `ALLOW_PARTIAL`, `GRYPE_OFFLINE_DB`, `SKIP_GRYPE` | `SBOM_DEFAULT_<NAME>` = `true`/`false` | `SBOMKIT_<NAME>` = `1`/`0` | `false` / `0` |
| `SCANNER_REPORTS` | `SBOM_DEFAULT_XRAY_JSON`, `_TRIVY_JSON`, `_BLACKDUCK_JSON`, `_MEND_JSON` | `SBOMKIT_XRAY_JSON`, ... | empty |
| `SIGNING` | `SBOM_DEFAULT_SIGNING` | `SBOM_SIGNING` | `auto` |
| `PUBLISH_MODE` | `SBOM_DEFAULT_PUBLISH_MODE` | `SBOM_PUBLISH_MODE` | `archive` |
| `JF_URL`, `JF_TARGET` | `SBOM_DEFAULT_JF_URL`, `SBOM_DEFAULT_JF_TARGET` | `JF_URL` (project variable), `SBOMKIT_JF_TARGET` | empty |
| `DT_URL` | `SBOM_DEFAULT_DT_URL` | `SBOMKIT_DT_URL` | empty (`http://` only with `SBOMKIT_DT_ALLOW_INSECURE_HTTP=1`, otherwise exit `2`; upload counts only after HTTP 2xx with token, `DT_UPLOAD_RESULT`) |
| (new) tool mirror | `SBOM_DEFAULT_TOOLS_LOCK`, `_TOOLS_BASE_URL`, `_TOOLS_LOCAL_MIRROR`, `SBOM_DEFAULT_GRYPE_DB_CACHE_DIR` | `SBOMKIT_TOOLS_LOCK`, `_TOOLS_BASE_URL`, `_TOOLS_LOCAL_MIRROR` | empty |

Opt-in variables (empty/unset by default; commented examples are in the templates; set them as plain CI variables,
not as secrets):

| Variable | Effect |
| :--- | :--- |
| `SBOMKIT_ALLOW_NOTHING_AUDITED=1` | Audit step: a repository without a readable CI/build file is a WARNING instead of exit `2`. Permitted on hard-gate builds. |
| `SBOMKIT_ALLOW_UNCHECKED_CONTAINERS=1` | Ship hygiene: shipped containers it cannot open (msi, 7z, cab, ...) are named per file (`SHIP_HYGIENE_UNCHECKED_ALLOWED`) instead of exit `2`. Permitted on hard-gate builds. |
| `SBOMKIT_ALLOW_SCANNER_IGNORES=1` | Scanner-side ignores without a kit waiver become notes (`SCANNER_IGNORES_TRUSTED`). Refused on hard-gate builds (wrapper exit `2`, `SBOMKIT_HARD_GATE_SWITCH_REFUSED`, like `SBOMKIT_ALLOW_PARTIAL` / `SBOMKIT_ALLOW_EMPTY`; `enforce_gate.py --mode hard` exit `2`, `FATAL_SCANNER_IGNORES_NOT_PERMITTED`); on a soft build `gate` evaluates the report with `--mode soft` and returns the code of the hard criteria (`GATE_SOFT_BUILD`), so the table below applies unchanged. |
| `SBOMKIT_COSIGN_SHA256=<hex>` | SHA-256 pin of the cosign executable (signing and release verification); mismatch = exit `2` (`COSIGN_BINARY_SHA256_MISMATCH`). |
| `SBOMKIT_DT_ALLOW_INSECURE_HTTP=1` | Permit an `http://` Dependency-Track URL (API key unencrypted). |
| `SBOMKIT_REQUIRE_ATTESTATION=1` | Release verification: a missing `<file>.cyclonedx.att.jsonl` attestation is a finding (a present, invalid one always is). |
| `SBOMKIT_NO_FIX_HARD=<scanner>[,<scanner>]` | Findings of these scanners (`grype`, `xray`, `blackduck`, `trivy`, `mend`) without a fixed version count as hard under `only_fixed_for_hard_gate` (`GATE_NO_FIX_HARD`); unknown name = exit `2` (`NO_FIX_HARD_INVALID`). |

The gate shows scanner-side ignores as `SCANNER_SUPPRESSED: N ...` and, without a kit waiver above the threshold, fails
them (`scanner_suppressed_without_kit_waiver`); further lines: `GATE_NO_FIX_ADVISORY`, `SHIP_CHECK_UNCHECKED_ALLOWED`, `SHIP_CHECK_PRIVATE_KEYS_WAIVED`,
`GATE_EVALUATED ... scanner_suppressed=N`. Suppressed findings reach the report only with Trivy `--show-suppressed` /
Xray `include_ignored`. Xray Violations and Black Duck findings without a fix version stay advisory under
`only_fixed_for_hard_gate` (`GATE_NO_FIX_ADVISORY`) unless `SBOMKIT_NO_FIX_HARD` / `policy.no_fix_hard_scanners` lists
their scanner. The `sign` step also signs VEX and gate report (`<name>.sig`, `SIGN_COMPANIONS: N of 3`); the recipient
check verifies them (`COMPANION_SIGNATURE_VERIFIED`, unsigned = `COMPANION_SIGNATURE_MISSING`).

Not carried over: `CLEAN_WORKSPACE` (hosted runners start clean; `generate` always runs with `--clean` anyway)
and `KIT_GIT_CREDENTIALS_ID` (replaced by `SBOM_KIT_TOKEN` on GitHub and `CI_JOB_TOKEN` + submodule on GitLab).

## 3. Secrets

| Secret | GitHub Actions | GitLab CI | Reaches the tool as |
| :--- | :--- | :--- | :--- |
| cosign private key | secret `SBOM_COSIGN_KEY` (PEM text) | CI variable `COSIGN_KEY`, type **File**, protected, environment `sbom-signing` | `COSIGN_KEY` (path of a temporary file; on GitHub the step writes it with `umask 077` and removes it on exit) |
| cosign key password | secret `SBOM_COSIGN_PASSWORD` | `COSIGN_PASSWORD`, masked, protected, environment `sbom-signing` | `COSIGN_PASSWORD` (cosign reads it from the environment) |
| JFrog access token | secret `SBOM_JF_ACCESS_TOKEN` | `JF_ACCESS_TOKEN`, masked, protected, environment `sbom-publish` | `JF_ACCESS_TOKEN` + `JF_URL` (JFrog CLI reads both) |
| Dependency-Track API key | secret `SBOM_DT_API_KEY` | `DT_API_KEY`, masked, protected, environment `sbom-publish` | `DT_API_KEY` (`--api-key-env DT_API_KEY`) |
| tool mirror token (optional) | secret `SBOM_MIRROR_TOKEN` | not supported: use an anonymous internal mirror or bake tools into the image | `SBOM_MIRROR_TOKEN`, only when named explicitly with `bootstrap_tools.py --token-env SBOM_MIRROR_TOKEN` (no default for `--source url`; sent only to `https://` URLs, never after a cross-origin redirect; otherwise exit `2`) |
| kit repository token (optional) | secret `SBOM_KIT_TOKEN` (falls back to `github.token`) | submodule via `CI_JOB_TOKEN` | `with: token` of the kit checkout |

Rules (enforced by `tests/test_ci_templates_gitlab_github.py`):

* **GitHub:** a secret appears only as `env:` (or `with:`) of the single step that needs it; never in a workflow-wide or job-wide `env:`, never inside `run:` text (no `${{ }}` in `run:` at all), never on a command line. The cosign key and password are bound in the same single step.
* **GitLab:** no secret is declared in `variables:`; script lines only test presence (`[ -n "${COSIGN_KEY:-}" ]`). A secret is visible only to jobs that declare the matching `environment:` (`action: prepare` creates no deployment record): signing secrets are not visible in `sbom:generate`, `sbom:gate` or `sbom:publish`. Create the variables with **environment scope** `sbom-signing` / `sbom-publish`, flag **Protected** (only protected branches and tags) and **Masked** (the File-type key cannot be masked, it is protected by scope and file permissions instead).
* **Fork pull/merge requests get no secrets** (GitHub `pull_request` from forks, GitLab protected variables). Signing is then skipped on a soft gate and fails on a hard gate; publishing is skipped. `pull_request_target` is deliberately not used (checklist GHA-PPE-01).
* The GitLab Secrets Manager / HashiCorp Vault `secrets:` keyword is a stronger alternative to CI variables; it is not used here because it depends on the instance setup.

## 4. Pipeline flow and decoupled scan

| Step | GitHub Actions | GitLab CI | Kit command |
| :--- | :--- | :--- | :--- |
| Resolve gate | step 0 | `before_script` of every job | none |
| Product build (optional) | step 3 | job `product:build` | none |
| Stage 1 + 2: SBOM and scan | step 4 | `sbom:generate` | `generate` |
| Sign (offline cosign) | step 5 | `sbom:sign` | `sign` |
| Publish (JFrog, Dependency-Track) | steps 6a, 6b | `sbom:publish` | `publish-jfrog`, `upload-dtrack` |
| Evidence artifacts | step 7 (`if: !cancelled()`) | `artifacts: when: always` | none |
| Stage 3: policy gate | step 8 (last) | `sbom:gate` (own, last stage) | `gate` |

`generate` always runs the orchestrator with `--clean` and `--mode soft`: the SBOM, the merged parts, the scanner
reports and `gate-report.json` exist even when the scan or the policy fails. The gate evaluates `gate-report.json`
afterwards in its own step/job, so a failing scan never prevents the artifacts. Archived evidence: `build_sbom/`
(product SBOM, gate report, run summary, signatures).

## 5. Gate semantics: soft / hard, "nothing verified" is red

Mode: `auto` (default) = hard on tags and on branches matching the release regex (not on pull/merge requests),
soft otherwise; `soft` and `hard` force the mode. `ALLOW_PARTIAL` is refused on hard-gate builds, and the kit
refuses a missing manifest on hard-gate builds (`generate`).

`enforce_gate.py --mode hard` (run by `gate`) exits `0` pass, `1` unwaived breach, `2` scan integrity failure
or nothing verified (`loaded_scans=0`, SBOM with zero components, missing/unreadable/foreign-shaped report or a
report without `loaded_scans`). `generate` exits `2` as well when a kit step verified nothing (manifest without
`product.name` or with a missing/unresolvable `product.version_source`, a generator part with 0 components unless
`SBOMKIT_ALLOW_EMPTY=1` (`FATAL_EMPTY_PART` next to a completed part; the kit's own empty fallback scan next to a part
with components is only `FALLBACK_SCAN_EMPTY`), an SBOM with 0 components); the code is passed through unchanged, like exit `3`
(`RUN_STATE_REFUSED`). `SBOMKIT_ALLOW_EMPTY=1` is refused with exit `1` when `SBOMKIT_GATE_HARD=1`. Mapping of the gate:

| Mode | exit 0 | exit 1 (breach) | exit 2 (nothing verified / integrity) |
| :--- | :--- | :--- | :--- |
| hard | green | **red** | **red** |
| soft, GitHub | green | green + `::warning::` annotation + step summary | **red** |
| soft, GitLab | green | job "passed with warnings" (`allow_failure: exit_codes: [77]`, the job exits 77) | **red** |

**Deliberate difference from the Jenkins/TeamCity templates:** there a soft build turns every non-zero gate code
into `UNSTABLE`. Here "nothing verified" stays red also on a soft gate (project requirement: a pipeline that
verified nothing must never look green). If the Jenkins behaviour is wanted instead, change the last branch of
the gate step (GitHub step 8, GitLab job `sbom:gate`) to the same warning handling as exit 1.

**No signature under "nothing verified" (S97).** The kit's `sign` step refuses to sign or attest an SBOM whose policy
gate ends with exit `2`, on a soft gate as well: exit `2` with `SIGN_REFUSED_GATE_EXIT_2` (or, without a gate result of
this run, `SIGN_REFUSED_NO_KIT_RUN` / `SIGN_REFUSED_GATE_RESULT_MISSING` / `SIGN_REFUSED_NOT_THIS_RUN`), nothing
signed. GitHub step 5 and the GitLab job `sbom:sign` pass that code on, so the job is red, as the gate is red for exit
`2` here anyway. After a refused signature nothing is uploaded, soft or hard gate: GitHub skips the upload steps 6a/6b (their `if:`
has no status function, so they need every earlier step green), GitLab does not run `sbom:publish` (it needs
`sbom:sign`); the evidence stays in the job artifacts (GitHub step 7, GitLab `artifacts: when: always`). Gate exit `1`
signs as before. The same rule in Jenkins and TeamCity (`SBOMKIT_PUBLISH_SKIPPED`), table per CI system:
`docs/JENKINS_INTEGRATION.md` section 5.

**No upload under "nothing verified", with or without a signature (E1, decision 2026-12-02).** The upload commands
`publish-jfrog` and `upload-dtrack` run `sbom_run_state.py publish-check` (the rule of `sign-check`) before they upload:
a run whose gate ends with exit `2`, or that has no gate result of this run, is exit `2` with one line
(`PUBLISH_REFUSED_GATE_EXIT_2`, `PUBLISH_REFUSED_NO_KIT_RUN`, `PUBLISH_REFUSED_GATE_RESULT_MISSING`,
`PUBLISH_REFUSED_NOT_THIS_RUN`, `PUBLISH_REFUSED_EARLIER_BUILD`, `PUBLISH_REFUSED_CHECK_FAILED`) and nothing is
uploaded. Without a signature configuration (`SIGNING=skip`, or no key on a soft gate) GitHub steps 6a/6b and the
GitLab job `sbom:publish` therefore turn red on gate exit `2` instead of uploading; the gate step (GitHub step 8, which
runs after a red upload step, GitLab `sbom:gate`, which needs `sbom:sign` only) is red on exit `2` as before, so the
job and pipeline colour does not change. Gate exit `0` and `1` upload the SBOM as before - unsigned without a
signature configuration (last row of that table).

**`sign` needs the interpreter of `generate` (S97).** The `sign` step runs `sbom_run_state.py sign-check` with the
interpreter the run summary names (`python_exe`, recorded by `generate`); it needed no Python before S97. If
`sbom:sign` runs on a different image than `sbom:generate` (GitLab) and that path does not exist there, the job ends
with exit `2` (`FATAL_PYTHON_NOT_FOUND: the interpreter the run summary names ...`) - run both jobs on the same image
(or one with the same interpreter path); `SBOMKIT_PYTHON_BIN` does not replace a recorded interpreter.

## 6. Air gap and pinning

* **Tools (syft, grype, cosign, jf) from an internal mirror with SHA-256.** Two ways:
  1. *Image / runner image* (recommended on GitLab): build the job image from the mirror with
     `scripts/bootstrap_tools.py` (lock file with SHA-256 per artifact, see `templates/tools-lock.example.json`) and bake the kit into
     it; reference the image by digest. On GitHub use a self-hosted runner image the same way and set
     `SBOM_DEFAULT_TOOLS_BIN_DIR`.
  2. *Per job*: set `SBOM_DEFAULT_TOOLS_LOCK` (GitHub) / `SBOMKIT_TOOLS_LOCK` (GitLab) plus
     `..._TOOLS_BASE_URL` (internal Artifactory/HTTP mirror) or `..._TOOLS_LOCAL_MIRROR` (directory). The kit's
     `bootstrap_tools.py` verifies every download against the lock file's SHA-256 and fails closed on a mismatch or
     an unresolved placeholder. There is no internet default.
* The Grype database must be pre-seeded (`SBOMKIT_GRYPE_OFFLINE_DB=1`, `GRYPE_DB_CACHE_DIR` in the image or `SBOM_DEFAULT_GRYPE_DB_CACHE_DIR`).
* **GitHub actions are pinned to full commit SHAs** (`actions/checkout` v7.0.1, `actions/upload-artifact` v7.0.2).
  The two SHAs in the template were resolved from the GitHub API on 2026-11-28 (tag to commit, releases older
  than two weeks, no prereleases). They are not a recommendation beyond that date: re-resolve and review before
  use, and let Dependabot/Renovate maintain them. Where an action is added and no verified SHA is available, write
  `uses: owner/action@<PINNED_SHA> # vX.Y.Z` and resolve it before the first run; a floating tag is never allowed.
  On a GitHub Enterprise Server without internet, mirror the actions to the instance (actions sync) and pin the same SHAs.
* **GitLab image by digest:** `image: <registry>/sbomkit/ci@sha256:<IMAGE_DIGEST>` where `<IMAGE_DIGEST>` is a placeholder
  to replace with the real 64-hex digest of your internal image. The file is syntactically valid with the placeholder but
  the pipeline cannot pull it until it is replaced.
* Optional `include:`/`component:`: the file header shows how to consume the template from a central project
  with a pinned `ref:` or as a CI/CD component. Neither is required and neither was tested.

## 7. Windows runners (not in the templates)

The templates are Linux jobs. For a Windows runner copy the job and replace the shell calls by the PowerShell entry point
(same commands, same `SBOMKIT_*` contract):

```yaml
# GitHub Actions step (runs-on: windows-2022 or a self-hosted label)
- name: 4. SBOM kit - generate
  id: generate
  shell: pwsh
  run: '& "$env:SBOMKIT_KIT_DIR/scripts/Invoke-SbomKitCi.ps1" generate; exit $LASTEXITCODE'
```

```yaml
# GitLab CI job (Windows runner with PowerShell executor)
sbom:generate:windows:
  stage: sbom
  tags: [windows]
  script:
    - '& "$env:SBOMKIT_KIT_DIR/scripts/Invoke-SbomKitCi.ps1" generate; exit $LASTEXITCODE'
```

The gate-mode resolution and the soft/hard exit-code handling of the templates are written in POSIX shell; on Windows run them with
`shell: bash` (Git Bash on GitHub-hosted Windows runners) or port them to PowerShell. This variant is untested.

## 8. Mandatory-pattern tests

`tests/test_ci_templates_gitlab_github.py` checks (static, PyYAML, and by running the embedded shell code against a fake kit
entry point): no secret in `run:`/`script:`, secrets only in the single step/job that needs them, minimal `permissions`,
SHA pinning and `persist-credentials: false`, no `pull_request_target`, untrusted values only via environment, image digest,
gate-mode resolution (tag, release branch, feature branch, PR, override), exit-code mapping of the soft and hard gate
(including "nothing verified = red"), fail-closed signing on hard gates, contract names against `scripts/sbomkit_ci.sh`, and the
status note in this document.

## 9. What is not verified

* No run on GitHub or GitLab at all (neither hosted nor self-hosted). No `actionlint`, `gitlab-ci-lint` or `shellcheck` was available locally; YAML syntax (PyYAML) and the shell logic were checked, the platform semantics (expression contexts, `needs`/`artifacts` handoff, variable expansion in `artifacts:paths`, `environment: action: prepare` with scoped variables, `allow_failure: exit_codes`) follow the vendor documentation but were not exercised.
* GitHub `permissions: contents: read` is enough for checkout and artifact upload; attestations (`actions/attest-build-provenance`) would need `id-token: write` and `attestations: write` on that job and are not part of the template (the kit signs with an offline cosign key).
* The tool-mirror steps, the kit checkout from a second repository and `SBOM_KIT_TOKEN` fallbacks were not run against a real mirror or private kit repository.
* Best-practice check (`ci-best-practices-recherche/werkzeug/bp_check.py`, checklist v2) against copies of both templates: GHA-PIN-01, GHA-PERM-01, GHA-PPE-01, GL-02, GEN-IMG-01, GEN-SBOM-01, GEN-SIGN-01 and GEN-SCA-01 are fulfilled. Remaining findings are about the consuming repository or optional features, not about the templates: `SECURITY.md` and Renovate/Dependabot configuration (GEN-SEC-02, GEN-DEP-01), reproducible build hints (GEN-REPRO-01), Artifactory build-info and direct Dependency-Track API calls (JF-BI-01, DT-01, covered by the kit commands instead), `cosign verify` (COS-01, done by recipients with `scripts/verify_release_sbom.sh`) and the optional GitLab security template/component (GL-01, a hint).
