# Enterprise CI/CD SBOM Kit

A standalone, vendor-neutral, programmatic Software Bill of Materials (SBOM) implementation kit for **GitHub Actions**, **GitLab CI**, **Azure DevOps**, **CircleCI**, **Bitbucket Pipelines**, **Jenkins**, **TeamCity**, **JFrog Artifactory**, and standalone local repositories across multi-language codebases (with optional **Orbit** and **Visual Studio `< 2026` (`v143`)** toolchain pin enforcement).

> **Core Principle:** No AI or LLM ever generates SBOM contents. Every SBOM, hash, VEX document, and compliance gate decision is produced deterministically by pinned, build-time tooling and standard-library scripts.

## Directory Layout

```text
sbom-kit/
├── README.md                          # Overview, directory map, and quickstart
├── Instruction_SBOM_Enterprise.md     # Complete instruction manual for CI engineers & automation
├── docs/
│   ├── IMPLEMENTATION_QUESTIONNAIRE.md # Zero-questionnaire auto-discovery & 4 optional overrides guide
│   ├── JENKINS_INTEGRATION.md         # Jenkins/TeamCity without kit changes: parameters, SBOMKIT_* contract, credentials, gate
│   ├── GITLAB_GITHUB_INTEGRATION.md   # GitLab CI / GitHub Actions templates: SBOMKIT_* mapping, secrets, gate semantics (usability in target environment unclear)
│   ├── TARGET_ENV_INTAKE.md           # 1-page target CI/artifact/scanner intake questionnaire
│   └── WAIVER_GOVERNANCE.md           # Auditable approval & expiry governance policy for exclusions/waivers
├── schema/
│   ├── sbom-manifest.schema.json      # JSON Schema (Draft 2020-12) for per-repo .sbom/manifest.json
│   └── spdx/                          # SPDX License List 3.29.0 (licenses/exceptions, CC0) + ids CycloneDX 1.6 rejects; PROVENANCE.json
├── templates/
│   ├── manifest.example.json          # Example manifest (legacy dirs, googletest, vendored code, waivers)
│   ├── tools-lock.example.json        # Pinned tool versions & SHA-256 lockfile for air-gapped mirrors
│   ├── Directory.Build.props          # Optional MSBuild root pin enforcing PlatformToolset v143 (VS < 2026)
│   ├── Directory.Build.targets        # Optional late MSBuild guard failing per-.vcxproj v145 settings
│   ├── Jenkinsfile.sbom               # Declarative Jenkins template (Linux + Windows agents, parameters/SBOM_DEFAULT_* env, no secrets on CLIs)
│   ├── teamcity-settings.kts          # TeamCity Kotlin DSL template (same SBOMKIT_* contract, password parameters)
│   ├── gitlab-ci.sbom.yml             # GitLab CI template (same SBOMKIT_* contract; untested in target environment)
│   ├── github-actions-sbom.yml        # GitHub Actions template (SHA-pinned actions, minimal permissions; untested in target environment)
│   ├── PR_TEMPLATE_SBOM_WAIVER.md     # Pull-request template for exclusions & time-bound waivers
│   └── cpp/
│       ├── CMakeLists.googletest.cmake
│       ├── vcpkg.example.json
│       ├── conanfile.example.py
│       └── conan_vs2022_v143.profile
├── scripts/
│   ├── sbomkit_ci.sh                  # CI entry point (Linux/macOS): generate | sign | sign-check | publish-check | publish-jfrog | upload-dtrack | gate
│   ├── Invoke-SbomKitCi.ps1           # CI entry point (Windows PowerShell 5.1/7), same SBOMKIT_* contract
│   ├── sbom_run_state.py              # Stale-output guard (run marker, --clean, --input-parts-dir) + run summary hand-off + sign-check (S97: no signature when the run's gate is exit 2) + publish-check (E1: no upload then)
│   ├── sbomkit_step.py                # Starter of every Python step (working directory never on sys.path; --check-python)
│   ├── sbomkit_python.py              # Version guard: every kit script exits 2 below Python 3.9 (FATAL_PYTHON_TOO_OLD)
│   ├── sbomkit_toml.py                # The kit's one TOML reader (its own TOML 1.1 reader on every Python, never tomllib)
│   ├── project_python.py              # Python version the project asks for + an interpreter that fulfils it (PROJECT_PYTHON_*)
│   ├── sbomkit_env.sh / SbomKitEnv.ps1 # Environment hygiene of pipelines/wrappers (PATH, PYTHON*, tool lookup)
│   ├── pipeline_helpers.py            # Shared pipeline helpers for both orchestrators (select-dist: dist choice, run-notes, grype-validate, ...)
│   ├── sbom_common.py                 # Shared stdlib utilities (UTF-8 no-BOM I/O, JSONC, multi-format version resolver, SHA-512)
│   ├── sbom_generator_common.py       # Generator value rules: purl percent-encoding, SPDX license choice, input type checks
│   ├── analyze_ci_build.py            # Static CI/build analyzer -> auto manifest & CI snippet (ANALYSIS_STATUS complete|partial: unassigned C/C++ sources are listed, exit code unchanged)
│   ├── discover_environment.py        # Probes build-agent tools, ecosystems, legacy/test dirs & draft manifest
│   ├── Discover-BuildAgent.ps1        # Windows PowerShell agent + vswhere/VS discovery wrapper
│   ├── bootstrap_tools.py             # File-locked SHA-256 air-gap/Artifactory tool cache bootstrapper (verified archive kept in cache; an old cache without archive is re-downloaded once, offline exit 2)
│   ├── validate_manifest.py           # Strict manifest validator (schema + expiry + audit fields)
│   ├── compile_exclusions.py          # Compiles manifest into .syft.yaml, .grype.yaml, Detect, Protex, cdxgen
│   ├── generate_subsystem_sboms.py    # Multi-language ecosystem resolver dispatcher with fallback chains
│   ├── Invoke-SubsystemSboms.ps1      # Windows wrapper for generate_subsystem_sboms.py
│   ├── conan_graph_to_cdx.py          # Conan 1 & Conan 2 graph -> CycloneDX 1.6 (filters test/build deps)
│   ├── recipe_static_to_cdx.py        # Static reader (never executed): conanfile.py/.txt requirements, CMake FetchContent/ExternalProject -> marked CycloneDX part (K1)
│   ├── build_bom_api_to_cdx.py        # Runtime BOM API JSON export -> CycloneDX 1.6
│   ├── detect_vendored_headers.py     # Scans vendored C/C++ headers for embedded third-party versions (missing/empty input = exit 2, --allow-empty; VENDORED_HEADERS_COVERAGE)
│   ├── scan_lfs_and_staging.py        # Inventories Git-LFS & staging binaries/packages -> CycloneDX 1.6 (missing/empty input = exit 2, --allow-empty; LFS_STAGING_COVERAGE; LFS pointers carry no hash)
│   ├── ingest_upstream_sboms.py       # Ingests package CycloneDX/SPDX SBOMs or marks missing refs
│   ├── audit_build_findings.py        # Deterministic build & version-mismatch findings report (JSON/MD); AUDIT_COVERAGE, 0 audited = exit 2 (--allow-nothing-audited)
│   ├── rpm_list_to_cdx.py             # RPM/DEB CSV package inventory -> CycloneDX 1.6
│   ├── merge_sboms.py                 # Pure-Python CycloneDX 1.6 merger (fallback when cyclonedx-cli absent)
│   ├── enrich_sbom.py                 # Post-merge CycloneDX 1.6 BSI/CISA enricher (SHA-512, suppliers, no vulns)
│   ├── verify_sbom_compliance.py      # Automated compliance & exclusion audit on generated .cdx.json
│   ├── verify_ship_hygiene.py         # Verifies zero legacy files (path/hash/name, --repo-root), private keys, test libs in dist/; not checked = exit 2, --allow-unchecked-containers / --allow-empty-dist / --allow-legacy-name-only / --allow-legacy-absent; key waivers: waivers.shipped_private_keys
│   ├── scanner_adapters.py            # Normalizes Grype, Xray, Black Duck, Trivy, and Mend reports
│   ├── evaluate_gate.py               # Non-blocking scan + waiver/expiry reconciliation -> OpenVEX + gate-report.json
│   ├── enforce_gate.py                # CI-agnostic soft vs. hard gate enforcer (GitHub, GitLab, Azure, CircleCI, Bitbucket, Jenkins, TeamCity)
│   ├── sync_xray_ignores.py           # Syncs active manifest waivers to JFrog Xray ignore rules (+ rescan flag): owner marker (name@hash or --owner) + watch scope, --watch required (or --allow-platform-wide), own stale rules only reported (exit 1) unless --prune / SBOMKIT_XRAY_PRUNE=1
│   ├── upload_dependency_track.py     # Uploads CycloneDX SBOM + CycloneDX VEX to Dependency-Track (http:// only with --allow-insecure-http; confirmed only by 2xx + token; errors exit 2)
│   ├── Assert-ToolchainPin.ps1        # Opt-in VS < 2026 (v143) & Orbit 1.43 preflight guard
│   ├── Invoke-GrypeSafe.ps1           # Fail-closed Grype wrapper (Windows)
│   ├── Invoke-SbomPipeline.ps1        # Full 3-stage Windows CI orchestrator (supports -Auto zero-config)
│   ├── Invoke-SbomSigning.ps1         # Offline cosign v2.5.3 signing & signed DSSE attestation (Windows; -CosignSha256 pins the binary)
│   ├── verify_release_sbom.ps1        # Standalone recipient offline signature & SHA-512 check (Windows; -PubKeySha256 always required, -AllowUnverifiedCompanions, -CosignSha256, -RequireAttestation, attestations verified as signed DSSE envelope, exit 2 = nothing verified)
│   ├── invoke_grype_safe.sh           # Fail-closed Grype wrapper (Linux/macOS Bash)
│   ├── invoke_sbom_signing.sh         # Offline cosign v2.5.3 signing & signed DSSE attestation (Linux/macOS Bash; --cosign-sha256 pins the binary)
│   ├── run_sbom_pipeline.sh           # Full 3-stage Linux/macOS CI orchestrator (supports --auto zero-config)
│   └── verify_release_sbom.sh         # Standalone recipient offline signature & SHA-512 check (Linux/macOS; --pubkey-sha256 always required, --allow-unverified-companions, --cosign-sha256, --require-attestation, attestations verified as signed DSSE envelope, exit 2 = nothing verified)
├── examples/
│   ├── run_local_demo.py              # Zero-dependency end-to-end 3-stage offline dry-run demo
│   └── demo-polyglot-repo/            # Synthetic polyglot repo (CMake+gtest, legacy/, npm, vendor/, dist/)
├── testbed/
│   └── jenkins/                       # Reproducible local Jenkins testbed (pinned images/plugins, JCasC, seed job, up.ps1/down.ps1)
└── tests/
    ├── test_sbom_kit.py               # Core unit/integration suite
    ├── test_sbom_kit_extended.py      # Extended suite for discovery, C++/RPM converters, adapters, demo
    ├── test_ci_auto_discovery.py      # Tests for CI/build static analysis, auto-manifest & -Auto pipelines
    ├── test_enterprise_legacy_and_bom_api.py # Tests for runtime BOM API, LFS/staging, header detection & legacy pins
    ├── test_ci_templates_gitlab_github.py    # GitLab/GitHub templates: no secrets in run/script, permissions, pinning, gate exit codes
    └── test_enterprise_ci_generalization.py  # Stale-output guard, "nothing verified" gate, CI glue, templates, testbed
```

## Enterprise CI in One Paragraph

Copy `templates/Jenkinsfile.sbom` (or `templates/teamcity-settings.kts`) unchanged, point it at the kit
(`KIT_GIT_URL` or `KIT_DIR`), and set organisation-wide defaults as `SBOM_DEFAULT_*` environment
variables. Secrets are Jenkins credentials bound per step (never on a command line). The hard gate is
never green when nothing was verified (`loaded_scans=0`, an SBOM with zero components, or an incomplete or
self-contradicting gate report), and a
persistent workspace can never ship last build's SBOM parts. Details: [docs/JENKINS_INTEGRATION.md](./docs/JENKINS_INTEGRATION.md);
local proof: [testbed/jenkins/README.md](./testbed/jenkins/README.md).

## Prerequisites

- **Python 3.9+** (all kit Python scripts use the Python standard library only; zero third-party `pip` dependencies required;
  tested with 3.9.13, 3.10.11 and 3.14.8; below 3.9 every entry point stops with exit 2 and
  `FATAL_PYTHON_TOO_OLD: the SBOM kit requires Python >= 3.9, found <version> (<interpreter>); ...`)
- **PowerShell 5.1 or 7+** (Windows CI agents) or **Bash 3.2+ / 4+** (Linux/macOS CI agents)
- **Pinned CI CLI tools** (hosted in your internal mirror via `scripts/bootstrap_tools.py` + `templates/tools-lock.example.json`):
  - `syft` (`>= 1.45.x`), `grype`, `cyclonedx-cli` (optional, pure-Python `merge_sboms.py` fallback included), `cosign` (`v2.5.3` pinned for offline `--tlog-upload=false` signing), JFrog CLI (`jf`)
  - Ecosystem plugins as applicable: `conan`, `vcpkg`, `dotnet CycloneDX`, `cyclonedx-maven-plugin`, `org.cyclonedx.bom` (Gradle), `@cyclonedx/cyclonedx-npm`, `cyclonedx-py`, `cyclonedx-gomod`, `cargo-cyclonedx`

### Python interpreter selection

`run_sbom_pipeline.sh` and `Invoke-SbomPipeline.ps1` choose the interpreter the same way and print it as
`PYTHON_SELECTED: <path> (<reason>)`; every candidate is asked by the kit itself (`sbomkit_step.py --check-python`):

1. `--python-bin <path>` / `-PythonExe <path>` (Jenkins/GitLab/GitHub templates: `PYTHON_BIN` ->
   `SBOMKIT_PYTHON_BIN`), then the `PYTHON_BIN` environment variable;
2. the interpreter of the repository's virtual environment: Bash takes `<repo>/.venv/bin/python` only, PowerShell
   takes `<repo>\.venv\Scripts\python.exe` and `<repo>/.venv/bin/python` (so on Windows with a Windows venv
   Bash and PowerShell can select different interpreters; pass `--python-bin` / `-PythonExe` to make them equal);
3. every `python3`, then every `python` on `PATH` (absolute entries outside the repository under test only;
   Microsoft Store `WindowsApps` stubs are skipped);
4. on Windows the `py` launcher (python.org installer default, which puts no `python` on `PATH`): its default
   interpreter is used and named with its real path.

A candidate older than 3.9 stops the run with exit 2 (`FATAL_PYTHON_TOO_OLD`) instead of falling through to the
next one; no usable interpreter is exit 2 with `FATAL_PYTHON_NOT_FOUND`. The CI wrappers (`sbomkit_ci.sh`,
`Invoke-SbomKitCi.ps1`) use the interpreter recorded in the run summary, else `SBOMKIT_PYTHON_BIN`, else the same
search. `verify_release_sbom.sh` (recipient side) takes the first `python3` / `python` on `PATH`, else the `py`
launcher on Windows.

When the interpreter comes from `<repo>/.venv` (step 2), both pipelines say so in every run with the same line and
set `python_from_repo=1` in the run summary (`0` otherwise):
`PYTHON_FROM_REPOSITORY: the kit runs its steps with the interpreter of the repository under test (<repo>/.venv, named in PYTHON_SELECTED); clearer and the same in every shell: name the interpreter with --python-bin <path> (run_sbom_pipeline.sh), -PythonExe <path> (Invoke-SbomPipeline.ps1) or PYTHON_BIN=<path> (CI templates: SBOMKIT_PYTHON_BIN)`.

**Python of the project under test** (`scripts/project_python.py`, run by both pipelines right after
`PYTHON_SELECTED`): the kit reads what the repository root declares - `pyproject.toml` `[project].requires-python`
and `[tool.poetry.dependencies].python`, `setup.cfg` `[options].python_requires`, `setup.py` `python_requires=` (a
string literal only, `setup.py` is never run), `Pipfile` `[requires]`, `.python-version`, `runtime.txt` - and prints
`PROJECT_PYTHON_REQUIRES: '<text>' (<source>)` per requirement (or `none declared at the repository root`), and
`PROJECT_PYTHON_REQUIRES_UNREADABLE: <source> ...; not used for the selection` for one it does not understand
(e.g. `system`, a pre-release specifier, a broken file). Every readable requirement must be fulfilled; version pins
(`.python-version`, `runtime.txt`, `Pipfile`) are compared on major.minor. The interpreter is chosen from, in this
order: the kit's interpreter, the entries of `SBOMKIT_PROJECT_PYTHONS` (interpreter paths separated by `;` on Windows
and `:` elsewhere; keep e.g. 3.9 and 3.12 there), and on Windows the `py` launcher's list (`py -0p`;
`SBOMKIT_PROJECT_PY_LAUNCHER=0` leaves it out). A project interpreter is only asked `--version`, so it may be older
than the kit's 3.9. The choice is printed as `PROJECT_PYTHON_SELECTED: <interpreter> (Python X.Y.Z; <reason>)` and
written to the run summary (`project_python`, `project_python_version`, `project_python_requires`, the latter `none`
without a readable requirement). No interpreter fits: exit 2 before any SBOM step with
`FATAL_PROJECT_PYTHON_NOT_FOUND: no interpreter fulfils the project's Python requirement ...; checked: ...`. No kit
step runs on the project interpreter today (the SBOM generators read lock files, manifests and environments
themselves); the selection makes a missing or wrong project Python visible before the run.

**Product version from a TOML file the reader does not take** (`product.version_source`): the version is still read
line by line, but named in both pipelines and in the run summary (`version_source_note`, empty otherwise):
`VERSION_SOURCE_NOT_TOML: <file>: not valid TOML (sbomkit-toml-1.1, <error>); version '<v>' taken from the line reader (...)`
(or `the line reader found no version either`).

**A product version must look like one** (K1, since 01.12.2026): every reader of `product.version_source` (plain
text: the first line that is no `#`/`//` comment; the version key of JSON, TOML, YAML, Gradle/`.properties`/`.cfg`,
MSBuild/XML) only takes a value that starts with a digit (or `v` and a digit), has at most 128 characters, no
whitespace, no control character and none of ``< > " ' ` ; = ( ) { } [ ] , | \ / * ? ! # $ % & @ ^`` (`1.0.7.0`,
`v2.0.1`, `1.2.3-rc.1+b5`, `2026-12-01`, `1.8.0_504`, `1.0.0~rc1` stay). Known false positive: a revision such as
`r1234` (not digit-led) is rejected too; the intended way is a `VERSION` file the build writes (e.g. `1.0.1234`), and
the `VERSION_SOURCE_NOT_A_VERSION` line says so. The file is read as UTF-8 (with or without BOM) or UTF-16 (with BOM,
or recognised without one; Windows PowerShell 5.1 writes `'1.0.7' > VERSION` as UTF-16 LE, M2); bytes that do not
decode are named with the encoding in that line. A `build.ps1` gave `<#` (the start of a PowerShell block comment) and the SBOM root
became `SampleApp@<#`; now that is `VERSION_SOURCE_NOT_A_VERSION: <file>: the <reader> gave '<value>', which is no product
version (<reason>) ...`, and a CycloneDX document (`*.cdx.json`, its `version` is the BOM revision) gives none at all.
Manifest mode then ends with exit `2` (`FATAL_NOTHING_VERIFIED: product_meta.py: product version not determinable:
... VERSION_SOURCE_NOT_A_VERSION ...`); auto mode continues with the marked placeholder. For other files (a `$Version = '1.0.7'`
line in a `.ps1`, a `#define` in a header) give `product.version_source` as `{"file", "pattern"}` (E2, see "Rollout"
below) or point it at a `VERSION` file or a version key. `validate_manifest.py` reads the file too (`--repo-root`, which both pipelines pass
(N4); default the directory above `<root>/.sbom/manifest.json`): `VERSION_SOURCE_CHECKED: product.version_source '<file>' gives version '<v>'`, an
unusable one is `INVALID_MANIFEST` (auto manifest: a `VERSION_SOURCE_NOT_CHECKED` line), and without a repository root
`VERSION_SOURCE_NOT_CHECKED: ... was not read` says that it was not checked. `verify_sbom_compliance.py` reports a root
version with no letter or digit, a control character or whitespace, and a component version with no letter or digit
or a control character; exotic real versions (`go1.26.3`, `2.20.1-android`, `5080`) pass, a component version with
inner spaces (a PE FileVersion, a jar manifest value) is counted: `SBOM_COMPONENT_VERSION_WITH_SPACES: N of M
components: ...` and `versions_with_spaces=N` in the PASS line.

**What the kit's own scan finds and the manifest excludes** (K3/K4, since 01.12.2026; narrowed after review H2,
02.12.2026): **only in auto mode with the auto manifest the run wrote itself** (`enrich_sbom.py --kit-auto-manifest`,
passed by the pipelines' auto branch only, never with a checked-in manifest or a hard gate) a component that matches
the manifest's `excluded_dependencies[]` (name or alias, purl prefix - the rule of `verify_sbom_compliance.py`, e.g.
the auto manifest's googletest with `gtest`, `gtest_main`, `gtestd`, ...) is removed on every level, with its
dependency edges: `EXCLUDED_DEPENDENCY_REMOVED: N component(s) ... removed ...: <name>@<version> (by name|purl)`
(metadata `sbom:enrich:removed_excluded_dependencies`, run summary `excluded_dependencies_removed` and
`excluded_dependencies_removed_names`, `excluded_removed=N` in the PASS line of `verify_sbom_compliance.py`). One with a recorded
location in the distribution directory is shipped and stays (`EXCLUDED_DEPENDENCY_KEPT_SHIPPED`), and the check
reports it as before. In manifest mode nothing is removed: every hit is a finding of `verify_sbom_compliance.py`
(exit `1`), as before K3. A license value that is a file hash
(`sha256:<hex>`, written by Syft for a license file it did not recognise) states no license: merge, enrich and ingest
drop a value that is only a hash - a hash term next to real ones in an expression is replaced by `LicenseRef-sbomkit-unrecognised`
(after `WITH`: `AdditionRef-sbomkit-unrecognised`), so `MIT AND sha256:<hex>` becomes `MIT AND LicenseRef-sbomkit-unrecognised` and the
expression keeps its structure (final review N-B; counted apart in the line, `unrecognised_licenses=N` in the
PASS line, `SBOM_COMPONENT_LICENSE_UNRECOGNISED`; `evaluate_gate.py` never takes the placeholder as the allowed
choice of an `OR` with a prohibited license: advisory `GATE_LICENSE_UNRECOGNISED_TERM`) -,
`LICENSE_WITHOUT_STATEMENT_DROPPED: N license value(s) of M component(s) dropped by <script> (incoming values: ...)`
(counted per input part before the merge de-duplicates), and a component left without a license gets `NOASSERTION`;
`verify_sbom_compliance.py` reports one that still arrives.
When an ecosystem's generator fails and the kit's Syft stand-in for that root finds 0 components, the root counts as
`covered_by_fallback` (only the kit's fallback scan describes it): `WARNING: SYFT_STAND_IN_EMPTY: <ecosystem>
'<root>': ...`, run summary `stand_in_empty_roots`. **This needs `--allow-partial`** (review H1, 02.12.2026; forced in
auto mode, refused with a hard gate): without it the dispatcher stops like for a missing generator, exit `1`,
`ERROR: N subsystem SBOM job(s) could not run (covered_by_fallback: <ecosystem> '<root>' [SYFT_STAND_IN_EMPTY]). ...`.
An empty part of the generator itself stays `FATAL_EMPTY_PART`. Every `covered_by_fallback` root (also one only Syft
could describe because the generator is missing) is listed in the run summary: `covered_by_fallback`,
`covered_by_fallback_roots` (N6).

**Declarations the kit cannot resolve (auto run 03.12.2026, K1-K5):** an ecosystem the discovery recognises but whose
generator is missing no longer leaves its declared dependencies out without a word.
- **Conan recipe without conan (K1):** `recipe_static_to_cdx.py` (generator `conan_recipe_static` in the chain
  `conan_graph_to_cdx.py` -> `cdxgen` -> `conan_recipe_static` -> `syft`) reads `conanfile.py` with Python's `ast`
  (never imported or executed) and `conanfile.txt`: the class attributes `requires`, `build_requires`,
  `tool_requires`, `test_requires` (string, list, tuple, Conan 1 `("ref", "private")`) and the calls
  `self.requires(...)`, `self.build_requires(...)`, `self.tool_requires(...)`, `self.test_requires(...)`, also in `if`
  branches (`conditional`); `conanfile.txt` sections `[requires]`, `[tool_requires]`, `[build_requires]`,
  `[test_requires]` (a `conanfile.txt` next to a `conanfile.py` is not read: conan uses the `.py`). A reference is read
  when `name/version` is literal (string or f-string); a computed `@user/channel` is kept as text
  (`sbomkit:conan:user_channel_unresolved`, no purl qualifiers); a literal one gives the qualifiers `user`/`channel`
  (the rule of `conan_graph_to_cdx.py`), a revision `#rev` the qualifier `rrev`. A version range `name/[>=1.2 <2]` is no
  version: version `unknown`, the range in `conan:version_range`. Each component carries `sbomkit:source`
  (`conan-recipe-static`), `sbomkit:declaration:kind` (`requires` / `build_requires` / `tool_requires` /
  `test_requires`), `sbomkit:declaration:location` (`<file>:<line>`, repository-relative),
  `sbomkit:declaration:condition` (`conditional` / `unconditional`), `sbomkit:declaration:resolution`
  (`not-resolved: ...`) and the E5/E6 marks `sbom:upstream_sbom:status=missing` /
  `sbom:upstream_sbom:action_required=request_supplier_sbom`; `scope` is `required` for `requires`, `excluded` for
  `tool_requires` / `test_requires`, and left open for `build_requires` (Conan 1 recipes declare real link dependencies
  there; nothing is removed). `enrich_sbom.py` adds `compositions` aggregate `unknown` for them
  (`SBOM_STATICALLY_READ: N component(s) read statically from a dependency declaration (sbomkit:source: <source> <count>,
  ...)` - repo round 4: the sources these components carry, not a fixed list). Every declaration that cannot be read (computed name or version, no
  string, a recipe that does not parse) is counted and named:
  `CONAN_RECIPE_STATIC: <file>: N of M requirement(s) read statically (K conditional, U not readable: <kind> line <n>:
  <text> (<why>); ...); by kind: ...; not resolved (no lockfile/graph): transitive dependencies unknown`. A resolved
  graph wins: with conan (or `--conan-graph` / `conan.graph.json`) `conan_graph_to_cdx.py` describes the root and the
  static reader does not run (no duplicates); a cdxgen part with components wins too. A static reader that reads
  nothing counts as not there (Syft as the only tool left: `covered_by_fallback`; no tool left: `tool_unavailable`).
- **CMake (K1):** the chain of `cpp_cmake` is `cdxgen` -> `cmake_static` -> `syft` (generator ids `CONAN_RECIPE_STATIC_TOOL` /
  `CMAKE_STATIC_TOOL` of `generate_subsystem_sboms.py`). `FetchContent_Declare` /
  `ExternalProject_Add` with a literal `GIT_REPOSITORY` and `GIT_TAG` become components (`pkg:github/<owner>/<repo>@<tag>`
  for github.com, else `pkg:generic/<name>@<tag>?vcs_url=...`; `sbomkit:source` `cmake-static`):
  `CMAKE_DECLARED_STATIC: <file>: N of M FetchContent/ExternalProject declaration(s) read statically (...)` (a URL
  download or a variable is named, not read). `find_package(Name [Version])` states neither version nor source: it is
  no component; `analyze_ci_build.py` names it, `CMAKE_FIND_PACKAGE_HINTS: N package name(s) from find_package() in M
  CMakeLists.txt: Boost (CMakeLists.txt:14, at least 1.70), ...`, and prepares a `suggestions.declared_components`
  entry per name in `auto-manifest.json` (values `TODO`, list `suggestions.declared_components_find_package`; CMake
  helper modules `Threads` and `PkgConfig` are skipped and named).
- **Every unresolved ecosystem is named (K1):** `WARNING: ECOSYSTEM_NOT_RESOLVED: <ecosystem>: N root(s) with M
  declaration file(s) not resolved by a generator (missing: <tools>; ...): <files>; only the kit's fallback directory
  scan describes them (<what it found>); <what that means>` for every ecosystem whose roots ended `covered_by_fallback`
  or `tool_unavailable`. Run summary `static_declarations` (`N of M` declarations read, `none`, `not_run`),
  `static_declaration_files` and `ecosystems_not_resolved` (`<ecosystem> (N root(s); missing: <tools>)`; review of
  round 4: roots whose static reader named open items - installs in `RUN`, an include not followed - add
  `named open items: K of N root(s)`, and `missing: no generator in the kit` stays only for the other roots).
- **Gate:** statically read components are counted on every gate, never a finding:
  `SBOM_STATICALLY_READ_COMPONENTS: N of T component(s) were read statically from a dependency declaration, not
  resolved (...)`, gate report `sbom_statically_read_components` / `sbom_statically_read_names`, PASS line
  `statically_read=N`. **Manifest mode, also with a hard gate:** a recipe the static reader can read completes its job
  (before: no generator = `tool_unavailable`, exit `1` without `--allow-partial`, refused with a hard gate). The
  components are marked, counted in the gate line and as missing their supplier SBOM (maturity level 1 at most); a
  resolved graph is still the way to a complete SBOM. A recipe without a readable declaration stays `tool_unavailable`.
- **Nothing verified (K2):** the exit stays `2`, and the dispatcher says what to do:
  `NOTHING_VERIFIED_NEXT_STEPS: recognised ecosystem(s): cpp_cmake (12 root(s); missing generator: cdxgen); ... Two
  ways on: (1) declare the product's dependencies in the manifest (declared_components; start from the prepared
  manifest '<auto-manifest.json>', check it in as .sbom/manifest.json) or install the missing generator; (2) accept an
  SBOM without components: --allow-empty / -AllowEmpty (CI: SBOMKIT_ALLOW_EMPTY=1) - only for a repository that ships no
  software: scripts and installs the analysis named (...) are software, and an SBOM without them is incomplete`; in auto
  mode the pipelines' final `FATAL_NOTHING_VERIFIED` line names the written `auto-manifest.json` too. Repo round 4: way
  (2) names when it is the wrong way (`SCRIPT_SOURCES_WITHOUT_MANIFEST`, `SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS`,
  `SCRIPT_INSTALLS_NOT_IN_SBOM`, `DOCKER_RUN_INSTALLS_NOT_IN_SBOM`).
- **E3 only when git knows the project (K3):** git-ignored directories are excluded only when at least one file below the
  repository root is tracked and the root itself is not ignored by the enclosing work tree. A project copied as an
  untracked, ignored folder into a foreign repository used to lose its product folders as "git-ignored"; now
  `GIT_IGNORED_DIRS_NOT_EVALUATED: git says nothing about the project: no file below the repository root is tracked by
  git and/or the repository root itself is ignored ...; E3 is skipped`, run summary `git_ignored_dirs_excluded`
  `not_evaluated: <why>`. The same rule holds for the Cargo check (S87: `CARGO_OUTPUT_GIT_CHECK: not possible: ...`,
  the content markers decide alone, as without git) and for `SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED` of the enrich step.
  A subfolder of a monorepo with tracked files works as before.
- **Warnings of the PowerShell scripts (K4):** every warning is one line `WARNING: <text>` in every UI language
  (`Write-SbomKitWarning` in `SbomKitEnv.ps1`; `Write-Warning` printed the localized label, e.g. `WARNUNG:`, and in
  PowerShell 7 color codes). It goes where `Write-Warning` went: process stdout (5.1 and 7), captured by `*>` inside a
  session; `$WarningPreference` no longer hides it. The bash scripts print `WARNING: ` lines unchanged.
- **Version suggestion from a Conan recipe (K5):** `AUTO_VERSION_SOURCE_SUGGESTION` also looks at a `conanfile.py` at the
  repository root (`version = "1.2.3"` or `"v1.2.3"`, class attribute); the pattern captures the digit form only (a
  leading `v` is no part of the version, `"1.2.3-rc1"` gives no suggestion). Only a proposal, as for the other files.

**Review fixes 02.12.2026 (M1, M3, M4, N3, N5; final review N-A..N-F):** a CamelCase name (`SIRFuncTest`,
`CoreUnitTests`: a lower-case letter or digit, then `Test`/`Tests`) is only a candidate - `MemTest`, `SpeedTest`,
`SelfTest` are products. It becomes a test directory of the auto manifest (`test_paths`, excluded from every scan) only
with evidence: a project file in it (`packages.config`, `*.vcxproj`/`*.csproj`, `pom.xml`, `build.gradle`,
`package.json`, `requirements*.txt`, `pyproject.toml`, `CMakeLists.txt`, ...) names a test framework (googletest/gtest/
gmock, NUnit, xUnit, MSTest, Microsoft.NET.Test.Sdk, JUnit, TestNG, pytest, Catch2, doctest, Boost.Test, CppUnit), or it
is the build output of such a project (same directory name, `Sources/Output/Release/x64/SIRFuncTest`); so
`SIRFuncTest.exe` and its gtest DLLs no longer enter the product SBOM. Without evidence:
`AUTO_TEST_DIR_NOT_EXCLUDED: '<dir>': ...; it stays in the scans`. Every automatic test path, also of the older name
rules (`test`, `tests`, `*_test`, googletest), is named with its evidence: `AUTO_TEST_DIRS_EXCLUDED: N
director(y/ies)/glob(s) excluded from every scan as test paths by the auto manifest: <glob> (<evidence>); ...`, run
summary `auto_test_dirs_excluded` / `auto_test_dirs_excluded_list` (`not_run` without an auto manifest). Components whose
recorded location lies in a git-ignored directory of the top two levels are named, never excluded:
`WARNING: SCANNED_GIT_IGNORED_DIRS: N of M component(s) with a recorded file location (of T) come from K git-ignored
director(y/ies): .tools (375), ...; not excluded (...)` (one read-only `git check-ignore` through the kit's safe git
call; the distribution directory is named apart; without git or a work tree `SCANNED_GIT_IGNORED_DIRS_NOT_CHECKED:
<reason>`); run summary `scanned_git_ignored_components` and `scanned_git_ignored_dirs`; exclude such a directory with
`exclude_paths` in a checked-in `.sbom/manifest.json` if it is not shipped (auto mode has none: start from the run's
`auto-manifest.json`; `SBOM_EXTRA_EXCLUDE_GLOBS` from the environment is ignored by both orchestrators). The product values the auto manifest
invents (group `com.enterprise.product`, supplier `Enterprise Engineering`, author `Enterprise Product Security`,
`LicenseRef-Commercial`; the draft manifest of `discover_environment.py` writes supplier `Example Corp` and author
`Example Corp Security Team` - one list, `sbom_common.INVENTED_PRODUCT_VALUES`) are marked like the version (`sbomkit:placeholder:group|supplier|author|license=true`,
`WARNING: PLACEHOLDER_FIELD: ...`, counted in `placeholders=N`; `verify_sbom_compliance.py --allow-placeholder-fields`,
which only the auto branch passes); a checked-in manifest with one of these values gets a `PLACEHOLDER_FIELD` WARNING
only. An unresolved build placeholder as component version (`${build.number}`, `$(Version)`, `@VERSION@`) is counted:
`SBOM_COMPONENT_VERSION_PLACEHOLDER: N of M components ...`, `version_placeholders=N` in the PASS line (no stop). A
path name that starts with `#` or `-` or has whitespace at its edges counts as glob-unsafe like a metacharacter.
Recorded locations are folded lexically before both checks (N-E/N-F): `src/../dist/x` is `dist/x`, an absolute
path is compared with the resolved distribution directory and scan root (without case); one outside the scan
root counts as shipped for the excluded-dependency rule (kept) and is counted, not given to git, for
`SCANNED_GIT_IGNORED_DIRS` (`K recorded location(s) outside the repository ... not checked`).
`dotnet-cyclonedx` counts as available only when `dotnet CycloneDX --version` exits `0` with a version (probed in an
empty directory), not because `dotnet` exists; generator output is decoded once (UTF-8, else the OEM/ANSI code page).

### Notes from a clean build agent (Windows Server 2022, tools from the vendors' release pages)

- **Hash options:** `verify_sbom_compliance.py --require-hashes` requires a hash on *every component*; the
  pipelines never pass it, they pass `--require-root-sha512` when an artifact is given (`--artifact` / `-Artifact`
  or auto-detected), which requires a valid SHA-512 of the *release artifact(s)* on `metadata.component`.
- **Several release files (e.g. wheel + sdist):** `enrich_sbom.py --artifact` may be repeated (one root SHA-512 per
  file, `verify_release_sbom` then reports `DIST_ROOT_SHA512_VERIFIED` for each). The pipelines take several too, in
  the given order: Bash `--artifact a.whl --artifact b.tar.gz`, PowerShell `-Artifact a.whl, b.tar.gz` (with
  `powershell -File` write `-Artifact a.whl,b.tar.gz`: a value that is no file but contains commas is read as a list
  in both shells, line `ARTIFACT_LIST_SPLIT`; `ARTIFACTS: N release artifacts in this order: ...`). Every artifact gets
  its root SHA-512 and its attestation (`<file>.cyclonedx.att.jsonl`); the run summary lists them as `artifact_count`
  and `artifact_1..N` (`artifact` stays the first one), and the CI `sign` step attests all of them.
- **No signature under "nothing verified" (S97):** the CI `sign` step (and the wrapper command `sign-check`) and both
  orchestrators (`--key` / `-Key` / `COSIGN_KEY`; they sign only after Stage 2, line `SIGN_AFTER_GATE`) refuse to sign
  or attest an SBOM whose policy gate ends with exit `2` (nothing verified, scan integrity failure, unusable gate
  report), on a soft gate too: `SIGN_REFUSED_GATE_EXIT_2` (the CI step ends with exit `2`; an orchestrator keeps the
  exit code of its gate and records `signed=0`, `sign_status=refused:<id>` in the run summary; a hard-gate run whose
  signature was refused never ends with exit `0`: `SBOMKIT_SIGN_REFUSED`, exit `2`). The gate result must
  belong to the run whose SBOM and companions are signed; a missing one is no pass (`SIGN_REFUSED_NO_KIT_RUN`,
  `SIGN_REFUSED_GATE_RESULT_MISSING`, `SIGN_REFUSED_NOT_THIS_RUN`, `SIGN_REFUSED_EARLIER_BUILD`). Gate exit `1`
  (unwaived breach) signs as before. The stand-alone signing scripts (`invoke_sbom_signing.sh`,
  `Invoke-SbomSigning.ps1`) remain tools without a gate: they sign what they are given. The Jenkins and TeamCity
  templates keep the build result of a soft gate (`UNSTABLE` / green with a warning) and name the refusal
  (`SBOMKIT_SIGN_REFUSED`). After a refused signature no CI template uploads to JFrog or Dependency-Track, soft or hard
  gate (`SBOMKIT_PUBLISH_SKIPPED`; GitHub/GitLab: the upload steps need the red sign step); the evidence stays archived
  in the CI system. Table per CI system: `docs/JENKINS_INTEGRATION.md` section 5. A wrapper command without a usable
  interpreter ends with exit `2` (`FATAL_PYTHON_NOT_FOUND`), in bash and PowerShell alike.
- **No upload under "nothing verified", signed or not (E1, decision 2026-12-02):** `publish-jfrog` and `upload-dtrack`
  (both wrappers) run `sbom_run_state.py publish-check` - the rule of `sign-check` - before they upload: gate exit `2`
  or no gate result of this run is exit `2` with a `PUBLISH_REFUSED_*` line (`PUBLISH_REFUSED_GATE_EXIT_2`,
  `PUBLISH_REFUSED_NO_KIT_RUN`, `PUBLISH_REFUSED_GATE_RESULT_MISSING`, `PUBLISH_REFUSED_NOT_THIS_RUN`,
  `PUBLISH_REFUSED_EARLIER_BUILD`, `PUBLISH_REFUSED_CHECK_FAILED`), nothing uploaded; gate exit `0` and `1` upload as
  before. The wrapper command `publish-check` runs the check alone; Jenkins and TeamCity ask it first and skip the
  upload visibly (`SBOMKIT_PUBLISH_SKIPPED`, build colour unchanged). The orchestrators upload nothing.
- **msi in the delivery folder (E4, decision 2026-12-02):** with 7-Zip (`SBOMKIT_7ZIP` = absolute path outside the
  repository and dist, else `7z`/`7zz`/`7za` on PATH; optional pin `SBOMKIT_7ZIP_SHA256`, unpinned = warning
  `SHIP_HYGIENE_7ZIP_UNPINNED`; `SBOMKIT_7ZIP=off` = none) `verify_ship_hygiene.py` opens msi (compound file, found by
  its content) and the cab inside it, also an msi inside a zip: listed first (no `..`, absolute paths, links; count and
  size limits), extracted to a neutral work directory with a time limit, every file checked like an archive member
  (`SHIP_HYGIENE_7ZIP: <n> msi and <m> cab container(s) opened with 7-Zip <version> ...`). What is checked are the
  contents: the files inside an msi cab carry the msi File-table keys as names (e.g. `SIRSVCEXE`), so legacy files there
  are found by their SHA-256 and binary markers, not by their names; the import check (`dumpbin`/`ldd`) runs on dist
  files only, as for zip members. A failed extraction stays "not checked" (exit `2`). Without 7-Zip an msi can be
  declared in `waivers.unopened_containers` (file name **and** sha256, `ticket`, `owner`, `review_date`, optional
  `require_signature` for a valid Authenticode signature): counted on its own (`SHIP_HYGIENE_DECLARED_UNOPENED`, PASS
  and coverage lines, gate report `ship_check_declared_unopened`, run summary `ship_declared_unopened`), never silent;
  another sha256 or a passed review date is exit `2` (`docs/WAIVER_GOVERNANCE.md`; **A passed `review_date` stays exit `2`** (`SHIP_HYGIENE_DECLARATION_EXPIRED`, user decision 2026-12-02: never a warning; renew the review and the entry)).
  The pipelines take the program also as `--sevenzip-bin` / `-SevenZipBin` (and `--sevenzip-sha256` /
  `-SevenZipSha256`), checked before any kit step (`FATAL_SEVENZIP_BIN_UNUSABLE`, exit `2`); the CI wrappers pass
  `SBOMKIT_7ZIP` / `SBOMKIT_7ZIP_SHA256` that way.
- **What no scanner could check (E5, decision 2026-12-02, "mark, do not block"):** the gate counts the components
  with neither purl nor cpe and those marked `sbom:upstream_sbom:status=missing` (up to 20 names each): lines
  `SBOM_UNSCANNABLE_COMPONENTS` / `SBOM_SUPPLIER_SBOM_MISSING` in `evaluate_gate.py` and `enforce_gate.py`, gate report
  `sbom_unscannable_components`, `sbom_unscannable_names`, `sbom_supplier_sbom_missing`,
  `sbom_supplier_sbom_missing_names`; a pass says so (`SBOM_GATE_PASS (...; sbom_components=N; unscannable=K (no
  purl/cpe); supplier_sbom_missing=M)`). The verdict does not change; only `policy.max_unscannable_components` (manifest,
  default off) makes more than that many components without purl/cpe one hard breach (`unscannable_components_over_limit`).
  0 components, no scanner report or no gate report stay exit `2`.
- **Own SBOM into the delivery folder (E6, decisions 2026-12-02; default on in manifest mode):** the orchestrators
  (off: `--skip-deliver-sbom` / `-SkipDeliverSbom`; never in auto mode) and the CI step `deliver-sbom` (off:
  `SBOMKIT_SKIP_DELIVER_SBOM=1`) put the signed product SBOM of the run into
  `<dist>/sbom/<product>.cdx.json` (with `.sig`, the attestations of shipped files and `<product>.cdx.json.pubkey.sha256`
  with `--pubkey` / `COSIGN_PUBKEY`) - after gate and signing, never on gate exit `2`, never over a file (one lying under a
  needed name is moved to the archive). Next to it the kit writes its own delivery list `<product>.cdx.json.delivery.json` (each delivered name with
  its sha256): a later delivery moves a file under a name it does not need into the archive only when the run marker
  or that list prove it to be the kit's own; any other file there (e.g. a foreign `*.att.jsonl` or `Other.cdx.json`)
  is kept and named (`SBOM_DELIVER_FOREIGN_KEPT`). The next run moves the kit's files into the archive before anything
  is scanned (`SBOM_DELIVERY_PREVIOUS_ARCHIVED`), and a delivery folder inside the repository is
  excluded from every scan (`DELIVERY_DIR_EXCLUDED`, with the number of files there; run summary
  `delivery_dir_excluded`). `verify_release_sbom --dist-dir` accepts that delivery (the fingerprint file is compared
  with the pinned one; the delivery list must name the SBOM and match every file it names, else
  `DELIVERY_LIST_MISMATCH`). Details: `docs/JENKINS_INTEGRATION.md` section 5.
- **Archive instead of delete (decision 2026-12-02):** the kit deletes and overwrites nothing in `<dist>/sbom`. A file
  that has to make way - the previous delivery of this output directory (next `begin`), an earlier delivery, or any
  file lying under a name the new delivery needs (`<product>.cdx.json` and its `.sig` / `.bundle` / `.pubkey.sha256`
  / `.delivery.json`, the attestations it writes) - is **moved** to `<out-dir>/.sbomkit-archive/<UTC>-<run-id>/`, one
  line per file: `SBOM_DELIVER_ARCHIVED: <name> sha256=<...> -> <archive path relative to the out-dir> (reason:
  earlier kit delivery | name needed by this delivery, origin not recorded)`; `index.json` in that sub-folder lists
  name, sha256, reason and origin (relative to the delivery folder); run summary `sbom_delivery_archived`,
  `sbom_status.json` `delivery.archived` (status schema 1.2). A foreign file under such a name no longer blocks the
  delivery (the former `DELIVER_REFUSED_FOREIGN_FILE` is gone); files under other names stay untouched and named
  (`SBOM_DELIVER_FOREIGN_KEPT`). The archive lies outside the delivery folder (an output directory inside it is
  `DELIVER_REFUSED_OUT_DIR_IN_DIST`, exit `2`), is never recorded by the run marker (so `--clean`, the cleanup of the
  previous run, `upload-files` / `publish-jfrog` and the signers never touch it), is excluded from the scans with the
  output directory and from the CI archiving of the templates, and ignores itself (`.gitignore` with `*`, like
  pytest's cache folder; an existing one is never overwritten) with a `README.txt`. A move never goes through a link,
  never overwrites a file in the archive, and across partitions copies, compares the sha256 of copy and source and
  only then removes the source; a move that fails is `DELIVER_FAILED` (exit `2`), nothing is lost; the run summary
  and the status file then record `sbom_delivery=failed:DELIVER_FAILED` with the files archived so far, and a retry
  finds the rest of the earlier delivery through the archive's `index.json` (an archived SBOM or delivery list of an
  earlier kit delivery with its sha256 proves only the files that list names with the same sha256). The copies are
  prepared in the output directory when it lies on the delivery folder's partition; otherwise the temporary
  `.<name>.tmp-<pid>` in `<dist>/sbom` is removed in any case, and one a killed process left is moved to the archive
  by the next `deliver` or `begin` (reason `leftover temporary file of an aborted kit delivery`). `begin` moves only
  files of the recorded delivery folder (resolved); any other marker entry is named (`SBOM_DELIVERY_PREVIOUS_KEPT`).
  Whether a path lies in the archive is decided on the resolved path (case, `.`, `..`, 8.3 names), never on the
  marker's text. Order: the old
  SBOM goes first and the new SBOM comes after its companions, so an abort never leaves a new SBOM next to an old
  signature. The folder may be deleted by hand at any time. Same approach as rsync `--backup --backup-dir` (kept
  outside the synchronised tree here) and Gradle (only outputs known from its own history are its to remove).
  The consuming side closes the chain: an SDK folder holding such a delivery is read (`sbom/<product>.cdx.json`), its
  sha256 is compared with the delivery list (`UPSTREAM_SBOM_DELIVERY_LIST_MATCH`, property
  `sbom:upstream_sbom:delivery_list`; no authenticity check, the SBOM stays `unverified`); a mismatch is named and the
  SBOM is not read (`UPSTREAM_SBOM_DELIVERY_LIST_MISMATCH`), an unusable list is named
  (`UPSTREAM_SBOM_DELIVERY_LIST_UNUSABLE`); a list inside a zip/tar archive is not compared, only named
  (`UPSTREAM_SBOM_DELIVERY_LIST_NOT_CHECKED`).
  The CI wrappers also pass `SBOMKIT_SCAN_GIT_IGNORED` (`--scan-git-ignored` / `-ScanGitIgnored`) and
  `SBOMKIT_NO_SDK_SCAN` (`--no-sdk-scan` / `-NoSdkScan`); every template archives the run's `sbom_status.json`.
- **What changes for existing users (decisions 2026-12-02):** (1) a manifest-mode run now writes one folder into its
  delivery folder: `<dist>/sbom/<product>.cdx.json` (plus `.sig` / attestations / `.pubkey.sha256` when the run has
  them), named in every run (`SBOM_DELIVER_FILE` / `SBOM_DELIVERED` with target and sha256; run summary
  `sbom_delivery`, `sbom_delivered`, `sbom_delivered_sha256`; run marker `delivered`); the next run removes it before
  anything is scanned (moved to the archive `<out-dir>/.sbomkit-archive`, never deleted); `--skip-deliver-sbom` /
  `-SkipDeliverSbom` / `SBOMKIT_SKIP_DELIVER_SBOM=1` keep the old behaviour. A file of that name the kit did not write
  is moved to that archive (`SBOM_DELIVER_ARCHIVED`), never overwritten; a refused delivery (e.g. a link, or the
  output directory inside the delivery folder), like a refused signature, a soft run keeps its exit code and names it
  (`SBOMKIT_DELIVER_REFUSED`), a hard run ends with exit
  `2` (`SBOMKIT_DELIVER_FAILED`); a delivery that broke off is exit `2` in both modes. An SBOM whose signing was
  requested but failed or was refused is not delivered (`SBOM_DELIVER_SKIPPED`, `sbom_delivery=skipped:sign_refused` /
  `sign_failed`). (2) `publish-jfrog` uploads only the files of this run
  (`PUBLISH_SKIPPED_FOREIGN` for any other `*.sig` / attestation in the output directory). (3) The gate names what
  no scanner could check (E5); the verdict does not change. (4) No build number is taken from the CI system unless
  `SBOMKIT_BUILD_NUMBER` is set (commented line in each template).
- **What changes for existing users of `--key` / `COSIGN_KEY` (S97):** signature files appear between Stage 2 and
  Stage 3 (new line `SIGN_AFTER_GATE` in Stage 1); on gate exit `2` nothing is signed - a soft run still ends with exit
  `0`, visible only in `SIGN_REFUSED_GATE_EXIT_2` / `SKIP_SIGN_COMPANIONS` and `sign_status` in the run summary (check
  it where a signature is required); a hard run with a refused signature ends with exit `2`; a cosign failure shows
  only at the end of the run (`SBOMKIT_SIGN_FAILED`, partial signatures removed, `sign_status=failed:<rc>`; Stage 3
  still runs, the run ends with the higher code). The CI `sign` step now records `signed=1` in the run summary and
  needs the interpreter the run summary names (`generate` on the same agent/image). A build without a signature
  configuration (`SIGNING=skip`, no key on a soft gate) uploads unsigned as before. Details:
  `docs/JENKINS_INTEGRATION.md` section 5.
- **Manifest:** `product.cra_class` (`default`, `class_i`, `class_ii`, `out_of_scope`) and
  `product.lifecycle_phase` are required; a missing one reads `product.cra_class missing (required; one of: ...)`.
- **Tool cache:** there is no ready lockfile; copy `templates/tools-lock.example.json`, enter the versions and the
  SHA-256 of the binaries you mirrored (cyclonedx-cli publishes no checksum file: compute it yourself from the
  downloaded binary and record where it came from). `bootstrap_tools.py --cache-dir <dir>` stores each tool as
  `<dir>/<tool>/<version>/<binary>`; `TOOLS_BIN_DIR` / `SBOMKIT_TOOLS_BIN_DIR` is one directory that is put in
  front of `PATH`. Put the tool directories on `PATH` (or copy/link the binaries into that one directory):
  `generate_subsystem_sboms.py` finds the ecosystem generators on `PATH` only. `--syft-bin` / `-SyftBin` is passed
  to it as `--syft-bin` (its Syft jobs) and used by the pipeline's own fallback scan; `--grype-bin`, `--cosign-bin`,
  `--cyclonedx-bin` by their steps. An explicit Syft that cannot be resolved is never replaced by a `syft` from
  `PATH`; it is a configuration error (S88, since 01.12.2026). One rule in `generate_subsystem_sboms.py --syft-bin`
  and both orchestrators (`pipeline_helpers.py syft-bin --value=<value>`, the dispatcher's own check): a name is looked up on absolute
  `PATH` entries, a path must be absolute (the orchestrators take a relative one from the working directory) and name
  a file that runs (Windows: an extension of `PATHEXT`, so no `.txt`), nothing inside the repository under test or the
  output directory; an empty value and an explicit `--syft-bin syft` / `-SyftBin syft` without `syft` on `PATH` are
  unusable too. The orchestrators check it right after selecting the interpreter (which runs the check) and before
  any kit step - also with `--allow-partial` / `-AllowPartial`, in auto mode, with `--skip-subsystem-sbom` and when the
  run would not need Syft -, the dispatcher before any generator (also with `--dry-run`); all three end with exit `2`
  and the same line `FATAL_SYFT_BIN_UNUSABLE: --syft-bin / -SyftBin '<value>' is not an executable (...);
  configuration error, nothing was run`. Without `--syft-bin` / `-SyftBin` nothing changes. The CI wrappers have no
  Syft setting (`TOOLS_BIN_DIR` / `PATH` decide).
- **Manifest mode without ecosystem generators:** the Python job needs `cyclonedx-py`; without it, pass
  `--allow-syft-fallback` / `-AllowSyftFallback` (auto mode allows the syft fallback by itself).
- **pwsh 7 on an unpatched Windows Server 2022 (20348.169):** pwsh 7.6 did not start there (CET shadow stack);
  what made it run on that agent was `Set-ProcessMitigation -Name pwsh.exe -Disable UserShadowStack` (as
  administrator). Whether a current cumulative update makes this unnecessary was not checked. Windows
  PowerShell 5.1 was not affected.

## Quickstart

### Zero-Config Auto-Discovery (`-Auto` / `--auto`)

Onboard any repository without filling out a questionnaire first:

1. **Analyze existing CI/build files and generate a draft manifest:**
   ```bash
   python scripts/analyze_ci_build.py --repo-root . --out-md build_sbom/ci-analysis.md --out-manifest .sbom/manifest.draft.json --out-jenkins-snippet build_sbom/Jenkinsfile.sbom.groovy
   ```
2. **Run the 3-stage pipeline immediately in zero-config auto mode** (writes `build_sbom/auto-manifest.json` with onboarding defaults (draft values such as supplier/author, to be reviewed), auto-detects the CI provider, resolves `VERSION`/`version.json`/JSONC/`pyproject.toml`/`Cargo.toml`/`.csproj`/`.props` that really exist in the repository (no version file is invented: without one the run continues with the visible, marked placeholder version `0.0.0` (`sbomkit:placeholder:version=true`, `WARNING: PLACEHOLDER ...`, `version_placeholder=1` in the run summary), which a manifest-mode run never accepts), takes the product name from the build files or the repository directory, skips Cosign signing automatically if `COSIGN_KEY` is unset, leaves MSVC/Orbit toolchain pins opt-in via `--enforce-toolchain-pin` / `-EnforceToolchainPin` or `toolchain_pin.enforce=true` in the manifest (checked after the manifest validation in both shells; Bash runs `Assert-ToolchainPin.ps1` through PowerShell and stops with exit 2 `TOOLCHAIN_PIN_UNCHECKABLE` when none is installed; `--skip-toolchain-pin` / `-SkipToolchainPin` skips it visibly), passes raw scanner reports directly to `evaluate_gate.py`, and runs in non-blocking `soft` gate mode until `.sbom/manifest.json` is committed):
   ```powershell
   # Windows (auto-detects GitHub, GitLab, Azure DevOps, Jenkins, TeamCity, or local)
   scripts/Invoke-SbomPipeline.ps1 -Auto
   ```
   ```bash
   # Linux / macOS (auto-detects GitHub, GitLab, Azure DevOps, CircleCI, Bitbucket, Jenkins, TeamCity, or local);
   # through bash: a kit copied or checked out from Windows has no execute bit (direct start = exit 126)
   bash scripts/run_sbom_pipeline.sh --auto
   ```
   See [docs/IMPLEMENTATION_QUESTIONNAIRE.md](./docs/IMPLEMENTATION_QUESTIONNAIRE.md) for the automatic defaults and the 4 optional un-inferable overrides.
   Manifest mode (committed `.sbom/manifest.json`) never fills in a value: a missing `product.name` or a missing/unresolvable `product.version_source` ends the run with exit `2` (`FATAL_NOTHING_VERIFIED`). Exit codes of both orchestrators: `2` when any step exits `2` (it verified nothing - `FATAL_NOTHING_VERIFIED`, repeated by the orchestrator only when the step reported it itself -, an empty part `FATAL_EMPTY_PART`, a configuration error such as `FATAL_SYFT_BIN_UNUSABLE`, or a usage error of the step), `3` when `sbom_run_state.py` refuses the output directory (`RUN_STATE_REFUSED`); both passed through unchanged in PowerShell 5.1/7 and Bash; `1` for any other failed step, otherwise the gate code. A generator part with 0 components and no part root that the merge keeps as a component is exit `2` unless `-AllowEmpty` / `--allow-empty` / `SBOMKIT_ALLOW_EMPTY=1` (a crate or project without third-party dependencies is reported as "0 components, part root only" and is not empty): `FATAL_NOTHING_VERIFIED` when no part is usable, `FATAL_EMPTY_PART: N subsystem SBOM part(s) contain 0 components: ...; M other part(s) completed` when another part completed (something was verified). Exception (S86, since 01.12.2026): the kit's own fallback directory scan (`fallback_dir_scan`, Syft over the whole repository, a part nobody ordered) with 0 components is `WARNING: FALLBACK_SCAN_EMPTY: ...` and exit `0` when another part has components (e.g. the Unreal part of an Unreal project) - also on a hard gate, no switch needed. When that scan stood in for ecosystem roots without their own generator (`covered_by_fallback`), the exception needs `--allow-partial` / `-AllowPartial` (forced in auto mode) and the line names those roots (`it also stood in for ...: those roots are described by no part`); otherwise `FATAL_EMPTY_PART`. Only the job the dispatcher creates for its own scan is exempt (not a part named like it); every part of a discovered ecosystem keeps exit `2`. The run summary counts the empty parts that `--allow-empty` let through (`dispatch_jobs`, `empty_parts`, `empty_part_names`) and names the exempt fallback scan apart: `fallback_scan_empty` (`1` / `0`, `not_run` without the dispatcher) and `fallback_uncovered_roots` (the `covered_by_fallback` roots it stood in for, which no part describes). `SBOMKIT_ALLOW_EMPTY=1` is refused on hard-gate builds (`SBOMKIT_GATE_HARD=1`), like `SBOMKIT_ALLOW_PARTIAL` (exit `2`, `SBOMKIT_HARD_GATE_SWITCH_REFUSED`).

### Standard Manual Verification & Local Demo

1. Read [Instruction_SBOM_Enterprise.md](./Instruction_SBOM_Enterprise.md) and review [docs/IMPLEMENTATION_QUESTIONNAIRE.md](./docs/IMPLEMENTATION_QUESTIONNAIRE.md) (plus [docs/TARGET_ENV_INTAKE.md](./docs/TARGET_ENV_INTAKE.md) if custom registry/KMS overrides are needed).
2. Run the zero-dependency offline demo pipeline end-to-end:
   ```bash
   python examples/run_local_demo.py
   ```
3. Run the full test suite (requires `pytest`):
   ```bash
   python -m pytest tests/ -v
   ```
4. Discover an unfamiliar build agent and generate a draft `.sbom/manifest.json`:
   ```bash
   python scripts/discover_environment.py --repo-root . --out-json env_capabilities.json --out-md env_report.md --out-draft-manifest .sbom/manifest.draft.json
   ```
   A directory with a legacy-type name (`legacy`, `archive`, `deprecated`, `obsolete`) counts as unreferenced only
   when every build file could be read. The kit reads TOML 1.1 (and so TOML 1.0) on every Python with its own reader;
   a broken TOML file (`not valid TOML (sbomkit-toml-1.1, ...)`), a broken
   `package.json`/`lerna.json`, an unreadable file or one over 4 MiB is reported as not readable:
   `BUILD_FILE_UNREADABLE: <path>: <reason>; ... (step: <script>)` once per file and step (also from
   `analyze_ci_build.py`, `audit_build_findings.py` and `generate_subsystem_sboms.py`, which run the same discovery;
   in one pipeline run the line therefore appears up to three times, each naming its step) and
   `unreadable_build_files` in the capabilities. While
   such a file exists, no ecosystem file under a legacy-type name is skipped and no such directory is proposed for
   exclusion (exit code unchanged).
5. Validate a manifest and compile exclusions:
   ```bash
   python scripts/validate_manifest.py --manifest templates/manifest.example.json
   python scripts/compile_exclusions.py --manifest templates/manifest.example.json --out-dir /tmp/sbom_cfg
   ```
6. Pair static CI discovery with runtime/legacy collectors when implicit shared libraries, LFS/staging archives, upstream package SBOMs, or vendored C/C++ headers are present (auxiliary `parts/*.cdx.json` outputs are merged alongside ecosystem SBOMs without short-circuiting `generate_subsystem_sboms.py`):
   ```bash
   python scripts/build_bom_api_to_cdx.py --in bom-api.json --out build_sbom/parts/bom_api.cdx.json   # build parameter values only with --param-allow NAME (decided per single parameter, also inside nested objects and Jenkins name/value lists; credential-like names and secrets inside values stay [REDACTED]); 0 components = exit 2 unless --allow-empty
   python scripts/scan_lfs_and_staging.py --repo-root . --out build_sbom/parts/lfs_staging.cdx.json
   python scripts/ingest_upstream_sboms.py --staging-dir zips --out build_sbom/parts/upstream_packages.cdx.json --out-report build_sbom/upstream_sbom_status.json
   python scripts/detect_vendored_headers.py --repo-root . --out-json build_sbom/vendored_headers.json --out-cdx build_sbom/parts/vendored_headers.cdx.json
   python scripts/audit_build_findings.py --repo-root . --staging-dir zips --upstream-report build_sbom/upstream_sbom_status.json --out-json build_sbom/build_findings.json --out-md build_sbom/build_findings.md
   ```

Exit codes of these collectors: a missing or unreadable input or 0 checked files is exit `2` (`NOTHING_SCANNED`, `INPUT_MISSING`) unless `--allow-empty` (LFS/staging scan, vendored headers); `audit_build_findings.py` exits `2` when it audited no CI/build file unless `--allow-nothing-audited`. Each prints a coverage line (`LFS_STAGING_COVERAGE`, `VENDORED_HEADERS_COVERAGE`, `AUDIT_COVERAGE: N of M CI/build file(s) audited`); binaries are recognised by content, LFS pointers are components without a hash (`LFS_CONTENT_NOT_CHECKED`), links are not followed. With git, the LFS/staging scan asks every work tree below `--repo-root` (checked-out submodules, embedded clones, worktrees; `GIT_*` variables of the caller and the repository's `core.fsmonitor` are ignored): tracked binaries and untracked binaries git does not ignore are recorded (`git:tracked=true|false`, `LFS_UNTRACKED_BINARIES_RECORDED`), untracked binaries git ignores (build output) are named and skipped (`LFS_UNTRACKED_BINARIES_SKIPPED`; `--include-ignored-binaries` records them), submodules that are not checked out are reported as not scanned (`LFS_SUBMODULES_NOT_CHECKED`). The kit's own generators write `license.id` only for SPDX ids the CycloneDX 1.6 schema accepts (other SPDX ids/expressions as `expression`, anything else as `license.name`; data in `schema/spdx/`; `merge_sboms.py`, `enrich_sbom.py` and `ingest_upstream_sboms.py` bring incoming `licenses`/`evidence.licenses` into that form, `MERGE_LICENSE_FORMS_NORMALIZED`, and `verify_sbom_compliance.py` reports any other `license.id`), percent-encode purls the same way and exit `2` on wrongly typed input fields. `generate_subsystem_sboms.py` exits `2` when 0 of N jobs produced a part (also with `--allow-partial`), when a kit generator exited `2`, for an empty part next to a completed one (`FATAL_EMPTY_PART`, see the auto-mode section for the `FALLBACK_SCAN_EMPTY` exception) and for an unusable `--syft-bin` (`FATAL_SYFT_BIN_UNUSABLE`). `analyze_ci_build.py` prints `ANALYSIS_STATUS: complete|partial` (`partial` = C/C++ sources not assigned to any build target; exit code stays `0`, a missing path is exit `2`).

Cargo build output directories (S87, since 01.12.2026, narrowed after review): `analyze_ci_build.py --out-manifest`
excludes only Cargo's **intermediate** directories - `<dir>/<profile>/build`, `deps`, `.fingerprint`, `incremental`
(also `<dir>/<triple>/<profile>/...`) - of a Cargo target directory under any name (`target-main`, `target-rel`, a
nested `rust/target`, `build.target-dir` of the repository's own `.cargo/config.toml` / `.cargo/config`), so
build-script and proc-macro executables no longer enter the SBOM; finished artifacts (`<dir>/<profile>/app.exe`,
files directly in `<dir>`) stay. Every file of the repository under test can be forged, so a directory is recognised
only with **both** content markers - `CACHEDIR.TAG` with the cache directory signature written by cargo **and**
`.rustc_info.json` with `rustc_fingerprint` - **and** a profile directory with `.fingerprint` and `deps` as real
directories; one marker or a name never suffices. Never excluded, also when recognised: an intermediate directory
holding files tracked by git or lying in a git submodule (`git ls-files -s`, read-only through the kit's one safe git
call of `scan_lfs_and_staging.py`: no `GIT_*` of the caller, `core.fsmonitor` off, `protocol.allow=never`; a gitlink
at, above or below the directory counts; on Windows or with `core.ignorecase` compared without case). Fail-closed:
when a `.git` (directory or file, also in a parent directory: monorepo, worktree, submodule) exists and the check does
not answer - git missing, an exit code other than 0, a time-out, or git refusing the repository for "dubious
ownership" (add it to git's `safe.directory`; the kit does not set it) - nothing is excluded and
`CARGO_OUTPUT_GIT_CHECK: FAILED: <real reason>; nothing excluded; fail-closed: ...` says why. Only without any `.git`
at or above the root does `CARGO_OUTPUT_GIT_CHECK: not possible: the repository root is no git work tree (...);
tracked files were NOT ruled out` let the other conditions decide alone. Also never excluded: a path whose name contains
a glob metacharacter (`* ? [ ] { } \ !`), or a path name that starts with `#` or `-` or has whitespace at its edges
(N5: a comment, an option, trimmed by readers of pattern lists): a scanner would read the glob as a pattern (Syft took `ve[n]dor` as a
character class and dropped the checked-in `vendor/`); `AUTO_GLOB_UNSAFE_PATH` names it. The same rule holds for every
glob the kit builds from a repository path (unreferenced source and test directories, googletest directories, legacy
proposals, the draft manifest): such a path stays in the scans and is named; an output or kit directory inside the
repository with such a name stops the run with exit `2` (`OUT_DIR_GLOB_UNSAFE` / `KIT_DIR_GLOB_UNSAFE`). Globs written
in the manifest stay globs. Further never excluded: one holding an ecosystem marker file of the discovery (`package.json`, `requirements.txt`,
`Cargo.toml`, ...), one the build references, a directory that is or overlaps a distribution candidate
(`detected_output_dirs`; on Windows compared without case), anything behind a link or junction (every component of a
`build.target-dir` is checked) and a `build.target-dir` in a directory the analysis does not enter (`node_modules`,
`.venv`, ...), outside the repository or at its root (both sides resolved, so an 8.3 short name such as `ADMINI~1` is
the same path). `CARGO_TARGET_DIR` of the agent is not read. Entries: `exclude_paths` `<intermediate dir>/**`, reason
`CARGO_BUILD_OUTPUT_DIR`, `verify_not_shipped: false`. Lines: `CARGO_OUTPUT_DIR_EXCLUDED: '<dir>/' (...) -> auto
manifest exclude_paths ...`, `CARGO_OUTPUT_DIR_KEPT: ...` with the reason (also for a marked directory that is not
recognised), `CARGO_OUTPUT_GIT_CHECK: ...` and `CARGO_OUTPUT_DIRS: N of M recognised Cargo build output dir(s) ...
(G exclude_paths entries; K marked dir(s) not recognised; searched: D directories, ...)`; run summary
`cargo_output_excluded` (number of entries, `not_run` without an auto manifest) and `cargo_output_excluded_globs`
(read by `pipeline_helpers.py cargo-notes --auto-manifest <file>`).
C/C++ sources generated in an excluded intermediate directory count as `build_output_files` (named in
`ANALYSIS_STATUS`), not as unassigned. "Unreferenced" directories are still decided only under a C/C++ build system.
Open point: the plain `target` at the repository root is a distribution candidate and stays untouched as before, so
its `build`/`deps` executables can still reach the SBOM through the Syft directory scan (exclude them in a committed
manifest if needed).

Pinned tools: a tool cache created by an older kit version is downloaded once more (offline: exit `2`, `FATAL_TOOL_BOOTSTRAP`); every cache hit re-checks the binary against the stored archive (`WARNING: TOOL_CACHE_MISMATCH` = restored).

Known limitations (operator-relevant): a Trivy run with only `--scanners secret`/`license` cannot be told apart from a clean vulnerability run, Trivy KEV is not recognised; Trivy `--ignore-status`/`--severity`/`--ignore-unfixed` drop findings without a trace even with `--show-suppressed` (run Trivy for the gate without these filters); suppressed findings are missing from the report without Trivy `--show-suppressed` / Xray `include_ignored`; Xray Violations and Black Duck findings without a fix version stay advisory under `only_fixed_for_hard_gate` (`GATE_NO_FIX_ADVISORY`) unless their scanner is listed in `policy.no_fix_hard_scanners` / `--no-fix-hard` / `-NoFixHard` / `SBOMKIT_NO_FIX_HARD` (then `GATE_NO_FIX_HARD`, a breach; unknown scanner name = exit `2`, `NO_FIX_HARD_INVALID`); VEX and gate report are signed with the SBOM key (`<name>.sig`, by the orchestrators after Stage 2 or by the CI `sign` step) and checked by `verify_release_sbom` (`COMPANION_SIGNATURE_VERIFIED`; a delivery without them is named `COMPANION_SIGNATURE_MISSING`). `--allow-partial`, `--allow-empty` and `--allow-scanner-ignores` (CI: `SBOMKIT_ALLOW_*`) with a hard gate are exit `2` (`SBOMKIT_HARD_GATE_SWITCH_REFUSED`). Scanner-side ignores need a kit waiver (`--allow-scanner-ignores` / `SBOMKIT_ALLOW_SCANNER_IGNORES=1`, soft gate only). See `Instruction_SBOM_Enterprise.md` section 4.3.

Agent paths: the delivery SBOM (`product.cdx.json`) carries no absolute path of the build agent. `enrich_sbom.py`
folds a scanner's directory root that arrives as a component (cyclonedx-cli `merge --hierarchical` over a Syft part:
`C:\work\p310@unknown`, `pkg:generic/C:%5Cwork%5Cp310@unknown`; `ENRICH_FOLDED_SCANNER_ROOTS`), names a component
that is called by a host path after its last part, and drops `file:` external references
(`sbom:enrich:dropped_local_references`); `verify_sbom_compliance.py` fails an SBOM whose component name, purl,
bom-ref or external reference is an absolute local path (`... is an absolute local path of the build host`, exit
`1`). The run records next to it name agent paths on purpose, for diagnosis, and are not part of the delivery:
`parts/` (raw generator output such as `parts/syft-fallback.cdx.json`, whose root Syft names after the scan path,
and `parts/dispatch_summary.json` with repository, output and tool paths), `merged.cdx.json`, `ci_analysis.*`,
`ship_check.json` and `sbom-run-summary.*`. Do not hand these out; a CI job that archives the whole output directory
(the Jenkins template's `post { always { archiveArtifacts "${SBOMKIT_OUT_DIR}/**", excludes:
"${SBOMKIT_OUT_DIR}/.sbomkit-archive/**" } }`) keeps them inside the CI
system.

### Recipient check after a kit run

`verify_release_sbom.sh` / `verify_release_sbom.ps1` tie the signed SBOM to a shipped file; three things are easy to
miss (behaviour as designed, measured with cosign 2.5.3):
* **An artifact is required.** The check needs `--artifact <file>` / `-Artifact <file>` (or `--dist-dir` /
  `-DistDir`), and the SBOM must carry that file's SHA-512 at its root (`metadata.component.hashes`). The pipeline
  writes it only when it was given the artifact: `run_sbom_pipeline.sh --artifact <file>`,
  `Invoke-SbomPipeline.ps1 -Artifact <file>`, CI wrappers `SBOMKIT_ARTIFACT` (`auto` = detected in
  `SBOMKIT_DIST_DIR`, `none`, or a path). Without an artifact the check ends with exit `2`
  (`FATAL_NOTHING_VERIFIED: neither --artifact nor --dist-dir was given ...`); an SBOM without the root hash fails
  with `ERROR: SBOM metadata.component.hashes is missing SHA-512 digest for artifact: <file>`.
* **The signature is named explicitly.** The pipeline and the CI `sign` step write `<sbom>.sig`; pass it with
  `--signature` / `-Signature` (without it the check looks only for `<sbom>.bundle`).
* **Parameter names differ.** The pipeline takes the cosign binary as `--cosign-bin` / `-CosignBin`, the check as
  `--cosign` / `-CosignExe`. The public key's fingerprint (SHA-256 of the DER key, handed over on a second channel)
  is always required: `--pubkey-sha256` / `-PubKeySha256`.

Run from the folder that holds `cosign.pub`, the delivered `out/` and the shipped `dist/App.txt` (`KIT` = kit folder):

```bash
FPR="$(openssl pkey -pubin -in cosign.pub -outform DER | sha256sum | cut -d' ' -f1)"
bash "$KIT/scripts/verify_release_sbom.sh" --pubkey cosign.pub --pubkey-sha256 "$FPR" --sbom out/product.cdx.json --signature out/product.cdx.json.sig --artifact dist/App.txt --attestation out/App.txt.cyclonedx.att.jsonl --require-attestation --cosign /opt/cosign/cosign
```

```powershell
$fpr = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String(((Get-Content cosign.pub) -notmatch '-----') -join ''))).Replace('-', '').ToLowerInvariant()
& "$env:KIT\scripts\verify_release_sbom.ps1" -PubKey cosign.pub -PubKeySha256 $fpr -Sbom out\product.cdx.json -Signature out\product.cdx.json.sig -Artifact dist\App.txt -Attestation out\App.txt.cyclonedx.att.jsonl -RequireAttestation -CosignExe C:\tools\cosign\cosign.exe
```

Exit `0` with `RELEASE_SBOM_VERIFIED` (and `SIGNATURE_VERIFIED`, `ARTIFACT_SHA512_VERIFIED`, `ATTESTATION_VERIFIED`,
`COMPANION_SIGNATURE_VERIFIED` for VEX and gate report). Both blocks were run as written after a pipeline run with
`--artifact` and real cosign 2.5.3.

## Rollout: in vielen Projekten anfangen (starting in many projects)

The kit is meant to give many projects an SBOM at once and to say, per project, what is still missing. Stages:

| Level | What it takes | What the SBOM says |
|---|---|---|
| 0 auto | nothing: `--auto` / `-Auto` in the CI job | `sbomkit:sbom-maturity` `0 auto`, product `compositions` `unknown`; invented product values and `0.0.0` are marked; SDK folders without a supplier SBOM are marked `sbom:upstream_sbom:status=missing` |
| 1 manifest | a checked-in `.sbom/manifest.json` (start from the run's `auto-manifest.json`: its `suggestions` name the version source and prepare `declared_components` entries for the SDK folders) | `1 manifest`, `incomplete_first_party_only` while components miss their supplier SBOM |
| 2 supplier SBOMs | the supplier SBOM in each SDK folder (`sbom/<name>.cdx.json`; read by the ingest step, recorded `unverified`), and the SDK check ran in this run (`sdk_scan` `on` or `staging`), checked at least one component and none misses its supplier SBOM. Declaring an SDK in `declared_components` does not replace its supplier SBOM: the declaration only takes the place of the folder's package component; a supplier SBOM found in that folder is read and attached to the declared component (`SUPPLIER_SBOM_ATTACHED`), only without one it is marked missing | `2 manifest and supplier SBOMs`, `incomplete` (the kit never claims `complete`); without that evidence at most `1 manifest` with a named reason (`SBOM_MATURITY_CAPPED`, `sbomkit:sbom-maturity:note`, `maturity_note` in `sbom_status.json`) |

Each run writes `sbom_status.json` (schema `schema/sbom-status.schema.json`, version 1.1: product, mode, maturity,
counts, the components without supplier SBOM with repository-relative references, and `delivery` - the result of the
SBOM delivery: `delivered` / `skipped:<why>` / `refused:<id>` with the target relative to the delivery folder and its
sha256, `not_recorded` until the delivery step ran; no absolute paths, no secrets). The status file is written before
the gate; `sbom_run_state.py deliver` (and `finish --amend` after a skipped delivery) adds the delivery result and
records the file again in the run marker (`SBOM_STATUS_DELIVERY`; a status file changed after the run wrote it is
never adopted: `SBOM_STATUS_NOT_UPDATED`, the run summary keeps the result).
`python scripts/summarize_sbom_status.py <dirs or files> --out-md overview.md --out-json overview.json` reads them
(`N of M status file(s) read`, exit 2 when none is readable), shows the gate result (`not recorded`: the status file
of this kit version records none) and the delivery result per project (a `|` in a name is escaped) and ranks the SDKs
without supplier SBOM by the number of projects. The auto mode prints `SBOM_MATURITY` and `SBOM_NEXT_LEVEL` (what the
next level needs).

Own SBOM next to the delivery (convention): `<delivery>/sbom/<product>.cdx.json` (with its signature next to it). A
consuming project that stages the delivery as an SDK folder finds it there (fixed names `*.cdx.json`, `*.spdx.json`,
`bom.json`, `sbom.json`; links are not followed) and records it `unverified` - checking the signature is an open
decision. The producer side is automated (E6, default on in manifest mode): both pipelines and the CI step
`deliver-sbom` put the signed product SBOM there after gate and signing (`--skip-deliver-sbom` / `-SkipDeliverSbom` /
`SBOMKIT_SKIP_DELIVER_SBOM=1` to skip; never in auto mode; see "Own SBOM into the delivery folder" above).

**E2 version from a script:** `product.version_source` may be `{"file": "build.ps1", "pattern":
"^\\s*\\[string\\]\\$Version\\s*=\\s*'([0-9][0-9.]*)'"}` - one capture group, exactly one value in the file (several lines with
the same value count as one), the value has the shape of a product version. A fourth build number is not invented:
the version is what the file says.
**Build number:** `--build-number 42` / `-BuildNumber 42` appends a build number to the version read from
`product.version_source` (only when given; without it nothing changes). The manifest says how:
`product.version_build_format` = `{version}.{build}` (1.0.7.42, the default when not set - named in the
`PRODUCT_VERSION_BUILD` line), `{version}+{build}` or `{version}-{build}`. The auto placeholder `0.0.0` gets none.
**E3:** the auto mode leaves git-ignored build state (`.tools`, caches) of the top two levels out of the scans and
keeps output, distribution and dependency directories and tracked content (`GIT_IGNORED_DIR_*`); `.gitignore` is
repository content, so it can never remove checked-in files or a build output directory from the SBOM.
**E5 `declared_components`:** components without purl (proprietary SDKs, runtimes, servers): `name`, `version`,
`supplier`, `license` (also `LicenseRef-...`), `type`, anchored by `path` + `sha256`/`sha512` (hashed and compared) or
`"evidence": "declared-only"` + `ticket`/`owner`/`review_date`; optional `cpe`, `external_references`, `scope`,
`depends_on`. They carry `sbomkit:manifest-declared=true`, are marked as missing their supplier SBOM and listed in a
`compositions` entry `unknown`; without purl/cpe no vulnerability scanner sees them (`declared_without_id`). A
supplier SBOM for them goes through the ingest step (`--staging-dir`, or the pipeline's directory of supplier SBOM files);
one found in the SDK folder a declaration stands for is attached to the declared component, which is then no longer
marked missing (`SUPPLIER_SBOM_ATTACHED`; read for an entry the manifest no longer has: `SUPPLIER_SBOM_COVER_UNMATCHED`).
A `declared-only` entry whose `review_date` has passed is exit `2` (`DECLARED_COMPONENT_REVIEW_EXPIRED`): renew the
review and the entry.
A `declared-only` entry has no file and so no hash: under a hash requirement (`--require-hashes`, `require_sha512`)
it is a finding like any component without hash. `templates/manifest.example.json` keeps no entry for that reason
(and because an anchored entry needs a real file with its hash; it does name `product.version_build_format` with the
default form):

```json
"declared_components": [
  {"name": "VendorCrypto SDK", "version": "5.2.1.0", "supplier": "Vendor Inc.", "license": "LicenseRef-Vendor-SDK",
   "type": "library", "path": "dependencies/vendor_sdk/bin/vcrypto.dll", "sha256": "<64 hex>",
   "external_references": [{"type": "website", "url": "https://vendor.example/sdk"}], "depends_on": ["Vendor Runtime"]},
  {"name": "Vendor Runtime", "version": "14.50.35717", "supplier": "Vendor Inc.", "license": "LicenseRef-Vendor-Runtime",
   "type": "library", "evidence": "declared-only", "ticket": "SBOM-021", "owner": "team-installer",
   "review_date": "2027-06-01", "scope": "required"}
]
```

## Passing the kit on (export only)

The git history of the kit's repository still holds names of projects the kit was tried on; the leak guard
(`tests/test_leak_guard.py`) keeps them out of the current files only. Pass the kit on **only as an export of one
commit**, never as a clone, a git bundle or a copy of the repository folder:

```bash
SBOMKIT_LEAK_NAMES_FILE=/path/outside/the/repo/leak_names.txt python scripts/export_kit.py --out ../sbom-kit-export.zip
```

`scripts/export_kit.py` writes `git archive --format=zip` of `--ref` (default `HEAD`) for the kit folder
(`EXPORT_WRITTEN`), unpacks it into a temporary folder and runs the leak guard over every file of the export
(`SBOMKIT_LEAK_GUARD_DIR`, names from `SBOMKIT_LEAK_NAMES_FILE` / `SBOMKIT_LEAK_NAMES`, plus the generic patterns and
the agent instruction file check). Exit `0`: `EXPORT_LEAK_GUARD_PASSED: N file(s) ...`. Exit `1`:
`EXPORT_LEAK_GUARD_FAILED`, the archive is removed (`EXPORT_REMOVED`). Exit `2` (`FATAL_NOTHING_VERIFIED`): no name
list (`LEAK_GUARD_NAMES_NOT_CHECKED`), no git work tree, an existing target file (`EXPORT_TARGET_EXISTS`), or the guard did not check (skipped,
pytest missing); no archive is left behind. Uncommitted changes are never exported
(`EXPORT_UNCOMMITTED_CHANGES_NOT_INCLUDED`).

The history itself is not rewritten (decision 09.12.2026): the export above is the only way the kit leaves the repository.

### The hand-over package under dist/ (one command)

```bash
SBOMKIT_LEAK_NAMES_FILE=/path/outside/the/repo/leak_names.txt python scripts/build_kit_dist.py
```

`scripts/build_kit_dist.py` builds the package that is passed on: `dist/sbom-kit-<version>-<commit>/` at the top of the
work tree (`--dist-dir` elsewhere; inside the work tree the folder must be git-ignored, else exit `2`,
`DIST_DIR_NOT_IGNORED`), the ZIP of the same name next to it and `<name>.sha256` (SHA-256 of every file of the folder
and of the ZIP; `sha256sum -c <name>.sha256` in the folder that holds the package). `<version>` is the tool version
the kit writes into every SBOM and gate report (`sbom-kit-enricher` / `sbom-kit-gate`; they
must agree, else `DIST_KIT_VERSION_NOT_DETERMINABLE`); `<commit>` the first 7 hex digits of the exported commit. Steps:

1. **Source guards:** the work tree is clean (`DIST_SOURCE_NOT_CLEAN`) and HEAD is the branch `main`
   (`DIST_SOURCE_NOT_MAIN`). `--allow-dirty` / `--allow-non-main` build a probe package instead: a
   `WARNING: DIST_SOURCE_GUARD_OVERRIDDEN` line, the override in `WEITERGABE.txt` and a name ending with `-probe`.
2. **Name list:** without `SBOMKIT_LEAK_NAMES_FILE` / `SBOMKIT_LEAK_NAMES` nothing is built (`LEAK_GUARD_NAMES_NOT_CHECKED`).
   The list is read first as the leak guard reads it (`DIST_NAME_LIST: N names from ...`); a missing, empty,
   comment-only, non-UTF-8 or unreadable list, or a folder, is exit `2` (`DIST_NAME_LIST_UNUSABLE`), not a leak finding.
   A `--dist-dir` (or a folder above it) that is a file is exit `2` before the build (`DIST_DIR_NOT_A_FOLDER`).
3. **Export:** `scripts/export_kit.py` exports HEAD and runs the leak guard over it (`DIST_EXPORT_FAILED` with its exit code).
   Every unpacked file is then compared with its committed blob (`git ls-tree -r HEAD`): git archive converts line
   ends with `core.autocrlf=true` (the Git for Windows default), and the repository's top-level `.gitattributes` does
   not reach the exported kit folder. A difference is exit `1` (`DIST_EXPORT_NOT_COMMITTED_BYTES`); a difference that
   is exactly a LF to CRLF conversion is marked `(CRLF line ends)`, and only then does the line name `core.autocrlf`
   (`set core.autocrlf=false for this repository`); any other difference (a file left out by `export-ignore` in
   `$GIT_DIR/info/attributes` or `core.attributesFile`, other bytes) is named as such. Known limit: a file that
   already mixes LF and CRLF in the commit and is converted (`eol=crlf`) is no exact LF to CRLF conversion and is
   named an other difference, without the `core.autocrlf` hint (still refused). Before that, every entry of HEAD
   below the kit folder must be a regular file (mode `100644`/`100755`): a symbolic link (`120000`), a submodule
   (`160000`) or any other mode is exit `1` (`DIST_EXPORT_UNSUPPORTED_ENTRY`, each entry named) - a link would ship as
   a text file holding its target, a submodule without its content.
4. **Content that never ships:** `.git`, `_laeufe`, `__pycache__`, `.pytest_cache`, `.work`, `*.pyc`, `.env`, agent
   instruction files (`DIST_FORBIDDEN_CONTENT`, exit `1`).
5. **Smoke test from the staged package, not from the repository** (one `DIST_SMOKE_CHECK: <check>: passed|FAILED`
   line each): `run_sbom_pipeline.sh --help` and `sbomkit_ci.sh` without command in bash, `Get-Help` of
   `Invoke-SbomPipeline.ps1` and `Invoke-SbomKitCi.ps1` in PowerShell 7, `compileall` (compiled files go to a
   `PYTHONPYCACHEPREFIX` outside the package), `bash -n` and the PowerShell parser over every script, LF line ends in
   every shell script, and the offline demo `examples/run_local_demo.py`. The checks do not see the caller's
   `PYTHONPATH`, `PYTHONHOME` or `PYTHONSTARTUP` and no user site (`PYTHONNOUSERSITE=1`): a module the package lacks
   is not found elsewhere. Any failed check is exit `1` (`DIST_SMOKE_FAILED: N of M checks passed`); a
   package that differs after the smoke test is exit `1` (`DIST_SMOKE_CHANGED_PACKAGE`). bash (`--bash`, never the
   WSL launcher on Windows) and PowerShell 7 (`--pwsh`) are required: without them exit `2` (`DIST_TOOL_MISSING`).
6. **`WEITERGABE.txt`** (contents, start, the smoke result "N of M", known limits) is written, and the leak guard runs
   again over every file of the package, `WEITERGABE.txt` included (`DIST_LEAK_GUARD_FAILED`, exit `1`).
7. **Placing:** folder, ZIP (sorted members, commit time on every member, mode `0644` on every member and `0755` on
   shell scripts and files git records as executable) and checksum file are created exclusively and
   compared with the checked package (`DIST_PACKAGE_VERIFY_FAILED`). An existing target is never deleted or
   overwritten (decision E7): exit `2`, `DIST_TARGET_EXISTS`, nothing changed. Files this run created before a failure
   are removed again (`DIST_REMOVED_INCOMPLETE`); one that cannot be removed is named (`DIST_REMOVE_FAILED: could not
   remove <path>`, incomplete, never to be passed on).

Exit `0`: `DIST_PACKAGE_READY: <folder> (...)`. Exit `2` lines start with `FATAL_NOTHING_VERIFIED: `; an unexpected file
system error is one such line (`DIST_IO_ERROR`), not a traceback. The tests are in
`tests/test_build_kit_dist.py`; the decision is section 12 of `ENTSCHEIDUNGEN.md`.

## Confirmed decisions

Decisions confirmed by the kit owner (30.11.2026); each is what the code does today.

- `--skip-toolchain-pin` / `-SkipToolchainPin` also applies with a hard gate (`--mode hard`): the requested pin check
  is skipped visibly (`TOOLCHAIN_PIN_SKIPPED`, run summary `toolchain_pin=skipped`), never refused.
- Bash checks the toolchain pin through PowerShell: `run_sbom_pipeline.sh` runs `Assert-ToolchainPin.ps1` with
  `pwsh`, else `powershell`; a requested check without PowerShell is exit `2` (`TOOLCHAIN_PIN_UNCHECKABLE`).
- An unknown switch value (`SBOMKIT_*` switches other than 1/true/yes/on or empty/0/false/no/off:
  `SBOMKIT_SWITCH_INVALID`) and an unknown CI wrapper command (`SBOMKIT_CI_USAGE`) are exit `2` in Bash, PowerShell
  5.1 and pwsh 7.
- Xray ignore rules are deleted only with `--prune` (`SBOMKIT_XRAY_PRUNE=1`); without it a stale rule is reported
  (`STALE_IGNORE_RULE`, exit `1`) and left in place.
- The `py` launcher is the last interpreter candidate (Windows); the WindowsApps rule (Microsoft Store stubs are
  skipped) applies only to candidates found by the search on `PATH`, never to an interpreter given explicitly.
- Dates are read strictly on every Python: `YYYY-MM-DD`, optionally with `THH:MM[:SS[.fraction]]` and `Z`/`+HH:MM`;
  `T24:00`, the basic form (`20270131T235959Z`) and the week form (`2027-W05-7`) are not readable.
- Stage 3 stays inside the `generate` step of the CI wrapper used by Jenkins (`sbomkit_ci.sh` /
  `Invoke-SbomKitCi.ps1`): it runs in soft mode as a preview (`GENERATE_STEP_SCOPE`), the `gate` step decides.
- A build file that cannot be read (`BUILD_FILE_UNREADABLE`, e.g. a broken TOML file) does not end the run with exit `2`: it
  is reported and makes the legacy detection cautious (no legacy-named directory is skipped or proposed for
  exclusion).

## Generalization & Zero-LLM Static Fallbacks

- **Schema validation (`SBOM_NOT_SCHEMA_VALIDATED`, review of round 4):** both pipelines validate `product.cdx.json` against the CycloneDX 1.6 schema with `cyclonedx-cli validate --fail-on-errors` when cyclonedx-cli is found (run summary `schema_validation=cyclonedx-cli`); without it `WARNING: SBOM_NOT_SCHEMA_VALIDATED: cyclonedx-cli not found; product.cdx.json was not validated against the CycloneDX 1.6 schema (run summary: schema_validation)` and `schema_validation=not validated (cyclonedx-cli not found)` - the exit code is unchanged. The kit writes `metadata.lifecycles[].phase` in the schema's enum (`before build` -> `pre-build`, `after build` -> `post-build`, `build` stays; another value becomes a named lifecycle `{"name": ...}`); the manifest value stays in `cisa:generationContext`.
- **`@scope/pkg` merge bypass (`CYCLONEDX_CLI_AT_PREFIX_FALLBACK`, `CYCLONEDX_CLI_MERGE_FALLBACK`):** When product metadata starts with `@` (or `cyclonedx-cli merge` fails due to `System.CommandLine` response-file parsing), `Invoke-SbomPipeline.ps1` and `run_sbom_pipeline.sh` dispatch directly to `merge_sboms.py` and keep `cyclonedx validate`.
- **Static manifest readers (`recipe_static_to_cdx.py` `--target-dir`, `--exclude-glob`):** Zero-execution, stdlib-only static parsers emit CycloneDX 1.6 components when native tools or lockfiles are unavailable:
  - Python (`PYTHON_DECLARED_STATIC`): `ast.parse` on `setup.py`, `configparser` on `setup.cfg`, TOML on `pyproject.toml`, and `requirements*.txt`. Repo round 4: the extras of a package are read with scope `optional` (`extras_require` of `setup.py` - a value computed when `setup.py` runs is listed as not readable -, `[options.extras_require]` of `setup.cfg`, `[project.optional-dependencies]`, a Poetry dependency with `optional = true`), development groups with scope `excluded` (PEP 735 `[dependency-groups]` - an `{include-group = ...}` entry is listed as not readable -, `[tool.poetry.dev-dependencies]`, `[tool.poetry.group.<name>.dependencies]`); the kind names the group (`extras_require[<extra>]`, `pyproject.project.optional-dependencies[<extra>]`, `pyproject.dependency-groups[<group>]`, `pyproject.poetry.group[<group>]`). A package declared in several places keeps the strongest scope (`required` > `optional` > `excluded`).
  - Java (`MAVEN_DECLARED_STATIC`, `GRADLE_DECLARED_STATIC`): `pom.xml` with `${property}` resolution and `build.gradle`/`build.gradle.kts` (`dependencies {}` + `ext`/`def`/`val`/`gradle.properties`, skipping `test*`). A version catalog reference (`implementation libs.foo.bar`, `libs.bundles.x`, also inside `platform(...)`) is resolved from `gradle/libs.versions.toml` (read through the safe read helper; `module`/`group`+`name`, `version`, `version.ref`, `strictly`/`require`/`prefer`); without a readable catalog each reference is listed as `not readable: version catalog reference (...)`, an alias the catalog does not hold as `version catalog alias not found`, both counted in the `GRADLE_DECLARED_STATIC` line - never dropped silently.
  - Rust (`CARGO_DECLARED_STATIC`), Docker (`DOCKER_DECLARED_STATIC`), and Make/C++ (`MAKE_DECLARED_STATIC`). Repo round 4: in a multi-stage Dockerfile only the last stage and the stages it builds on (`FROM <stage>`) make the image; the base image of every other stage is a builder stage - scope `excluded`, property `sbomkit:docker:stage=builder`, counted in the line (`(K of them in builder stage(s): ...)`). The same image as builder and as runtime base stays without scope (required). What `COPY --from` takes out of a stage is not read, and which stage `docker build --target` builds is not known statically (the last one is assumed).
- **CycloneDX 1.6 `metadata.tools.components[*]` normalization + Go/npm/Python enrichment:** `merge_sboms.py` and `enrich_sbom.py` move legacy `vendor` to `manufacturer` and default missing `type` to `application`; `enrich_sbom.py` performs Go `GOMODCACHE` license lookup (`GO_LICENSE_ENRICHED`), Go root-self folding (`GO_ROOT_SELF_CLEANED`), npm `node_modules` `package.json` license lookup, and root manifest license fallback. The merge identity of a component is its purl (location-only qualifiers dropped) or name, and its version as written - except the spelling of an unknown version: `unknown` and a scanner's `UNKNOWN` are one version for the merge (repo round 4: a static reader's `pkg:maven/x/y` `unknown` and a generator's `UNKNOWN` were two components); every other version keeps its case.
- **Makefile and Dockerfile as ecosystems (`STATIC_NOTHING_TO_DECLARE`):** a Makefile counts as a C/C++ build only when it compiles (`$(CC)`/`$(CXX)`, object rules) or delegates with `-C` to a subdirectory with a Makefile; a Dockerfile counts only with a `FROM` line. A wrapper Makefile (`build: dotnet build`) or a Dockerfile without `FROM` plans no job (listed in the discovery as `marker_files_without_evidence`). When the static reader of such an ecosystem (no generator of its own) reads the file and finds nothing to declare, the job is `nothing_to_declare` and named in one line - no missing tool, no completed part; a run with nothing else stays exit `2`. Repo round 4 (12.12.2026): "nothing to declare" is said only when the reader's report names nothing it left out - a Dockerfile with installs in `RUN`/`ADD` or an entry it could not read (an unresolved base image) is `tool_unavailable` with the reason "read ... but N item(s) it names are not in the part" (`static_open` in `dispatch_summary.json`; `ECOSYSTEM_NOT_RESOLVED` says "named what it could not put into a part").
- **Makefile includes (`MAKE_DECLARED_STATIC`, repo round 4):** the Makefile reader follows `include`, `-include` and `sinclude`: relative to the folder of the Makefile it was given (make's working directory - also for an include inside an included file), inside the repository only (the safe read helper: no link, nothing outside the root), each file once (a cycle ends there), at most 8 levels deep; a glob in the name is expanded inside the repository only (review of round 4: a glob whose fixed part lies outside the root, or with `..` after a glob part, is never expanded - `glob outside the repository (not expanded)`), a make variable only by a plain value assigned before it in the files read; a make function (`$(wildcard ...)`, `$(patsubst ...)`) is not evaluated and is ONE open item (`make function '<name>' not evaluated`; blanks inside `$(...)` do not split it), except an optional include of generated dependency files (`-include $(wildcard *.d)`). Libraries of an included file carry that file and its line as location (line numbers are those of the first line of a continued line). What cannot be followed - an unresolved variable, a missing file (an optional include says "generated at build time?"), a file outside the repository, the depth limit - is listed as `not followed` and in the report's `unreadable` (kind `include`), and then the job is no `nothing_to_declare`. Optional includes of generated dependency files (`-include $(OBJS:.o=.d)`, a variable assigned such a substitution, `*.d`/`*.dep`) are no declaration: only counted. The line: `MAKE_DECLARED_STATIC: <file>: N library reference(s) read statically (includes followed: X of Y[; K optional include(s) of generated dependency files not read])[; M not followed: line L include <name> (<why>); ...]`; the report holds `includes` (`file`, `line`, `target`, `optional`, `status` read / already read / not followed / dependency files, `why`). Search directories of make (`-I`, `/usr/include`) are not searched. System libraries of the C runtime and of Windows (`-lc`, `-lm`, `-lpthread`, `-ldl`, `-lws2_32`, ...) are no component; `-luuid` is the Windows SDK's `uuid.lib` only when the same Makefile (with its includes) links a Windows system library, otherwise it is `libuuid` (util-linux) and a component (repo round 4). A library built from code of this repository is first-party, no component (review of round 4, corrected by its delta review): `-l<name>` when a make target `lib<name>.*` (also `lib<name>.so.N`) builds it - in a file read for this Makefile (the file itself and its includes) or in a Makefile (`Makefile`, `makefile`, `GNUmakefile`, `*.mk`) of an `-L<dir>` inside the repository - and nothing says the code is somebody else's: no folder part `third_party`/`third-party`/`thirdparty`/`3rdparty`, `vendor`/`vendored`, `external`, `deps`, `contrib` or `extern` (any letter case) in the folder of that Makefile, in a folder its rule enters (`-C <dir>`, `cd <dir>`) or in a path of its prerequisites and recipe, and no license file of its own (`LICENSE*`, `COPYING*`) in those folders - also the folders of the prerequisite and recipe paths inside the repository (a central `build/Makefile` with `libz.a: ../libs/zlib/adler32.o` and a `libs/zlib/LICENSE`) - or above them up to the repository root (the root's own license does not count). Final review of round 4: none of these folders may lie under a git submodule (`path =` of the root's `.gitmodules`, read without git; a `.gitmodules` that cannot be read or has a `[submodule]` section without a path makes the submodules unknown: then nothing counts as first-party), and a library of `detect_vendored_headers.py`'s table (its link names: `-lz` zlib, `-lssl`/`-lcrypto` openssl, `-lcurl`, `-lwebsockets`, `-lmosquitto`, `-lpng`, `-lbz2`, `-lsqlite3`, ...) is never first-party. Without a repository root nothing counts as first-party. Named in the line (`first-party library, built in this repository: K of N -l entries (<name>: <evidence>) - no component`; report `library_dirs`, `library_targets`, `first_party` per library). A library FILE in the `-L` folder is no evidence (a checked-in `libssl.a`, an old `libcurl.so.4`): the library stays a component. When a target builds it but a folder part or a license file says "third party", it stays a component with the property `sbomkit:make:built_in_repository` (the evidence and why) and `WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: <file>: K of N -l entries kept as components although a make target in this repository builds them (...)` - the manifest decides (`excluded_dependencies` for code of your own); in doubt the component stays. An `-L` directory outside the repository is no evidence. When an `-L` directory cannot be resolved (a make variable without a plain value) and nothing proves the library first-party, it stays a component and `WARNING: MAKE_LIBRARY_ORIGIN_UNDECIDED: <file>: K of N -l entries kept as components although an -L directory could not be resolved (...)` names it (report `library_dirs_unresolved`, `origin_undecided`). Known limit: a library built by another build system (CMake, a script) is not recognised as first-party.
- **Installs in Dockerfiles (`DOCKER_RUN_INSTALLS_NOT_IN_SBOM`):** software that a `RUN` instruction installs or fetches is not read into the SBOM - the Dockerfile reader names it per file: `DOCKER_RUN_INSTALLS_NOT_IN_SBOM: <file>: N of M RUN instruction(s) install or fetch software [and K ADD instruction(s) download from a URL] (C command(s)): <file>:<line> <tool> <packages>; ...`. Recognised (never executed; line continuations, comment lines inside them, the `# escape=` directive, the exec form `["/bin/sh","-c","..."]`, `--mount`/`--network` flags and here-documents are read): `apt-get`/`apt`/`aptitude install`, `apk add`, `dnf`/`yum`/`microdnf`/`zypper`/`tdnf install`, `pip`/`pip3`/`python -m pip`/`uv pip`/`pipx install` (also `-r <file>` and `-e <path>` as written), `npm`/`pnpm install|i|add` with packages (`-g` named; `npm install`/`npm ci` without packages install what `package.json` declares and are not named), `yarn add`/`yarn global add`, `gem install`, `go install|get`, `cargo install` (also `--git`), `conda`/`mamba install|create`, `choco`/`winget`/`scoop install`, `dpkg -i`, `rpm -i|-U`, a `curl`/`wget` download piped into a shell (`curl | sh`), `git clone`, `curl`/`wget` with a URL, and `ADD <url>`. Packages are shown as written (at most 6 per command, at most 10 commands per line); `${VAR}` is replaced only by an `ARG` default of the same stage (a global `ARG` only when the stage declares it again, as Docker does), otherwise it stays as written. No component is made of a command: a package name in a command proves neither the version nor the repository nor what was installed with it - declare what the image ships in the manifest (`declared_components`). The static reader's report holds `run_instructions` and `run_installs` (`[{line, instruction, tool, packages}]`) per Dockerfile and `run_installs` (count) in its summary; the analysis JSON (`analyze_ci_build.py`) records every Dockerfile it saw (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`), also one no job reads (a checked-in manifest, an excluded folder, another file name), under `install_commands` (`dockerfiles`, `dockerfiles_read`, `run_instructions`, `entries` with `file`, `unreadable`) and adds `<file>:<line> <tool>` to `direct_downloads`. Review of round 4: the analysis prints the `DOCKER_RUN_INSTALLS_NOT_IN_SBOM` line for every Dockerfile with installs (`install_commands.dockerfile_lines`) and lists those files (`install_commands.dockerfiles_named`) - once: in auto mode both pipelines pass the analysis of the same run to the dispatcher (`--ci-analysis`), which does not repeat its Dockerfile reader's line for a file on that list (the line stays in the reader's report and `dispatch_summary.json`) and prints it for every other one - a git-ignored Dockerfile the analysis leaves out, every Dockerfile in manifest mode (delta review of round 4). Final review of round 4: both pipelines pass the run's ID to the analysis (`analyze_ci_build.py --run-id`, written as `run_id` into `ci_analysis.json`) and to the dispatcher (`--run-id`); the list counts only for the same run, so an analysis of an earlier run never suppresses a line. Known limit: a direct call with `--ci-analysis` and without `--run-id` on both sides cannot tell an earlier analysis from this one. An install in a builder stage is marked `(builder stage)` (`stage`: `runtime` / `builder` per entry). Review of round 4: the readers stay linear on hostile input, and a logical line (an instruction with its continuations, a Makefile line, a script line) longer than 65,536 characters (`LOGICAL_LINE_MAX` in `recipe_static_to_cdx.py`) is not read - named `not read: logical line longer than 65536 characters` (Dockerfile and Makefile report `unreadable`, script lines in `install_commands.unreadable` and the `SCRIPT_INSTALLS_NOT_IN_SBOM` line; a `RUN`/`ADD` instruction of a Dockerfile in `install_commands.unreadable` as `<file>:<line> RUN (<why>)` and in its `DOCKER_RUN_INSTALLS_NOT_IN_SBOM` line - `; K RUN/ADD instruction(s) not read: line L (<why>)`, also without any install read, `none read` - delta review of round 4); for the dispatcher it is an open item (no `nothing_to_declare`).
- **Manufacturer and supplier per component (`component_metadata`, `SBOM_COMPONENT_MANUFACTURER_MISSING`):** `vendor` of an old tool format keeps becoming `manufacturer` (tool entries, CycloneDX 1.6). The manifest key `component_metadata` (a list of rules) may in addition set `manufacturer` and/or `supplier` (`name`, optional `url` list) per component: `match` (optional; all given conditions must hold) by `path` (glob against the component's recorded locations), `subsystem` (the manifest subsystem of that name), `name` (glob) and `purl_prefix`; no `match` = every component. Each rule needs a `reason`; a placeholder (`unknown`, `n/a`, `tbd`, ...) is refused by the manifest check. Rules apply in order (a later match wins for the field it sets); a value the generator wrote stays unless the rule says `"override": true` - then the tool's value is kept on the component (`sbomkit:<field>:overridden_tool_value`) and counted (`SBOM_COMPONENT_METADATA_OVERRIDDEN: N tool value(s) replaced ...`). A placeholder a tool wrote (`UNKNOWN`, `NOASSERTION`, `none`, `-`, `?`, ...) is no value: it counts as missing and a rule without `override` fills it. The origin is recorded on the component: `sbomkit:manufacturer:source` / `sbomkit:supplier:source` = `tool` or `configuration: component_metadata[i] (<reason>)`. Nothing is invented: without a value the manufacturer stays empty and is counted (`SBOM_COMPONENT_MANUFACTURER_MISSING: N of M ...`, metadata property `sbomkit:manufacturer_missing`), the supplier keeps the documented marker `unknown provenance` (counted as unknown supplier). The same rule shape is the base for contact data per subproject (phase 2).
- **Documentation/specification repositories (`NON_CODE_CHECK`, `PASS: NON_CODE_OR_SPEC_REPO`, `SBOM_NON_CODE_VERIFIED`):** **experimental - not a guarantee; off by default (review 6, 10.12.2026).** Only the operator switches it on: `--enable-non-code-check` / `-EnableNonCodeCheck`, CI `SBOMKIT_NON_CODE_CHECK=1`, or `non_code_check.enabled: true` in a manifest **outside** the repository (review 7: `enabled: true` in the repository's own manifest - also reached through `..`, a link or a junction, and (review 8) under another spelling of the same place such as `\\localhost\C$\...` or `\\?\C:\...`: membership is decided by file identity as well, and a folder that cannot be stat'ed or has no file id counts as inside, named "membership not provable" - does not switch it on and is named "given but without effect"; "outside" means outside what the authors of the repository under test control: in a monorepo, a sub-folder as root with the manifest elsewhere in the same checkout counts as outside - that is the operator's choice; the command line and CI switch on and `enabled: false` in a manifest does not switch them off, which the switched-on line names; `SBOMKIT_NON_CODE_CHECK=0` only means "no switch from CI"). Without such a switch the check does not run: it reads no file and writes no result, the pipelines print `NON_CODE_CHECK: off - ... did not run, no file was checked` (never "0 findings", and never "nothing verified": that is the wording of `FATAL_NOTHING_VERIFIED`, and in manifest mode the line comes before every step, also before a usage error with exit `2`) for a repository classified `non_code_or_spec`, when something was given in vain or when no analysis can be read (review 8: manifest mode writes none, so every manifest-mode run shows the line; a code repository in auto mode stays quiet), and write `non_code_check=off` to the run summary (code repositories therefore show `off` where they showed `not_applicable` before), and a repository without components takes the normal path as before (exit `2`, `FATAL_NOTHING_VERIFIED`, in auto and manifest mode and through the CI wrappers); a confirmation or acceptance given without the switch has no effect and is named so. A duplicate key in the manifest's `non_code_check` section is exit `2`; the manifest is read as tolerantly as by the kit's manifest reader (JSONC, YAML), but (review 8) the `non_code_check` section is not read from a YAML manifest: exit `2`, use a JSON manifest or the operator switches (after the YAML reader a duplicate key and `yes`/`on` read as `true` cannot be told apart). Switched on, the check prints `NON_CODE_CHECK: switched on via <source> (experimental - not a guarantee)`, the pass text ends with `experimental - not a guarantee`, the confirmation and acceptances of the repository's own manifest stay usable, and the result records `enabled_by`: `enrich_sbom.py`, `verify_sbom_compliance.py` and `evaluate_gate.py` (when it writes the gate report) refuse a result without it; `enforce_gate.py` judges the gate report, not the result file (the trust boundary of ENTSCHEIDUNGEN.md section 10). Known limits found by review 6 with the check switched on (ENTSCHEIDUNGEN.md section 11): F1 lines the reader cannot read as keys are skipped silently (a tab before a comment after `image:`/`apiVersion:`, escapes, a tag or anchor on the key, the value on the next line, line continuation); F2 a top-level `openapi`/`$schema` key exempts a Compose file; F3 structures it does not model (an image in a block scalar of a list, duplicate JSON keys, a remote Compose `include`); F4 declarations under other names (Compose as `.md`/`.cff`/`.raml`/without extension, a Dockerfile as `.txt`); F5 Ansible, Azure `extends`, GitLab `include`, Bake and devcontainer files read as plain data; F6 TOML images (`fly.toml`); F7 Unicode line separators (NEL, LS, PS); F8 a PDF inside ODT/DOCX/EPUB, as `.txt`, as a base64 data URI or without extension; F9 a PDF that is not fully inspected falls under the same `pdf` acceptance as a fully inspected one. Switched on, a repository without software may end green with an SBOM without components - never on the repository's word, only on the kit's own check of the whole tree, `scripts/non_code_check.py --repo-root R --out F [--enable] [--exclude-dir D] [--analysis ci_analysis.json] [--manifest M] [--operator-confirmation <reason>] [--require-confirmation] [--accept-finding <class>=<reason>] [--run-id ID]` (exit 0 pass, 1 software found or incomplete, 3 not applicable, 4 off (not switched on; nothing read), 2 unusable arguments or `ERROR: NON_CODE_CHECK_CRASHED` (an unexpected error; no result, the pipeline stops) or `ERROR: NON_CODE_CHECK_TIMEOUT` (the watchdog ended a hanging check); `--describe-accepted F` prints the run summary value). It is an **allow list** (review 2): every file (`N of M files checked`) must be a known document format, checked by its content - text documents (Markdown, reStructuredText, AsciiDoc, text, CSV, JSON/YAML/XML/TOML data, interface descriptions such as OpenAPI/proto/Avro/GraphQL, diagram sources, HTML/CSS/SVG without script; the whole file is read: no control bytes anywhere, a UTF-16 file must decode to text, no `#!` line, no container image reference), images (the magic bytes must match the extension, no zip archive appended) and PDF (review 5: always the acceptable class `pdf`; an attachment `/EmbeddedFile` or action is software), Office Open XML/OpenDocument/EPUB (the zip content is read: no macros, no embedded objects or ActiveX, no executable/script member, the type matches the extension) and repository metadata (`.gitignore`, `LICENSE`, `README`, `CHANGELOG`, ...). Everything else is a finding: any other extension, source, script, build/package/CI/container/infrastructure declaration, a Git LFS pointer (the kit's LFS rule), a submodule or nested repository, any binary. Review 3: the content checks of the allowed formats are in `scripts/non_code_formats.py` - container references also without `/` (`image: nginx:1.25.3`), Kubernetes (`apiVersion` + `kind`) and Compose (`services` with `image`/`build`) declarations, zip documents only with the zip header at offset 0 and every member checked by content, external templates in OOXML relationships, the OLE directory of legacy Office files (main stream of the format, no installer package, no VBA/Macros/ObjectPool/MBD*/Ole10Native storages, BIFF macro sheets, PPT embedded objects/VBA, encryption), font structure against the file size, data after the end of PNG/GIF/WebP/BMP (JPEG, TIFF, ICO: executable or archive signatures), PDF names with `#xx` escapes and compressed object streams (not unpackable = not fully inspected), HTML/SVG `on*` attributes, prefixed `script`, `iframe`/`object`/`embed`, normalised `javascript:`, external stylesheets, RTF objects, XSLT and Ant/Maven `<project>` in XML, notebooks under `.json`/`.txt`, base64 or data-URI executables in text; allowed in addition: `.po`/`.pot` (text), `CNAME`, `.nojekyll`, `.vale.ini`, `.dtd`, `.asn1`, `.feature`, media with their magic bytes. Review 5 (fail-closed): a YAML/JSON/TOML file with a container or job keyword as a key is a finding unless the reader proves an exception (ENTSCHEIDUNGEN.md section 10) - Kubernetes objects, Compose, image references, image maps and anything the reader does not model (merge keys, anchors, aliases, tags, flow mappings) next to a container keyword are `software`; job keywords and image-like names that cannot be proven harmless are the acceptable class `data_config`; specifications, values that cannot be an image reference, an image path or bare word outside any services/job context and block scalar content stay green. Review 4: YAML/JSON/TOML are read structurally (Compose = a top-level `services` mapping with any `image`/`build` key, whatever the value; `image` with `${...}`/`{{ ... }}`, folded, or as a map with `name`/`repository`; Kubernetes also as JSON and in multi-document YAML; OpenAPI/Swagger/AsyncAPI/JSON Schema files describe images and are not read as declarations; a bare word such as `image: alice` counts only next to job keys like `script`/`command`/`steps`); Jekyll `_config.yml` with `theme`/`plugins` and `antora-playbook.yml` are findings like `mkdocs.yml`. Every file has a time budget (60 s; over it = not checked) and the whole check one (1800 s; the rest = not checked), unpacking is bounded (PDF object streams 64 MiB each, zip members are read only in bounded parts), an error in one file makes that file not checked, and a watchdog ends a check that hangs. Also review 4: one NUL or ^Z at the very end of a text file (RichEdit RTF, DOS text) is tolerated, a TTC 2.0 signature table (DSIG) belongs to the font file, a chart's workbook embedded in a DOCX/PPTX (`*/embeddings/*.xlsx|docx|pptx`, up to 32 MiB) is checked like a document of its own (it may not embed again; OLE embeddings stay findings), a base64 zip in a text counts as a document when it is an allowed zip document, duplicate zip member names are a finding; allowed in addition: `.gitkeep`, `.keep`, `.adr-dir`, `.prettierrc`, `.jsonc`, `.dmn`, `.excalidraw`, the templates `.dotx`/`.xltx`/`.potx`/`.ppsx`/`.ott`/`.ots`/`.otp`/`.otg` like their document formats (macro templates stay findings). Known limits are listed in ENTSCHEIDUNGEN.md sections 10 and 11. Paths git ignores (e.g. a locally built `site/`) are not part of the repository: named (`git-ignored, not part of the repository: N (...)`), not checked, not counted. In a git work tree the index is compared with the disk: a gitlink is a finding, a tracked file missing in the checkout (sparse checkout, skip-worktree) makes the check incomplete. Links and junctions are not followed and, like any unreadable file or folder, make the check incomplete; the kit's own folders inside the repository are named (`not part of the tree: ...`). Five finding classes are acceptable with a reason (decision 09.12.2026; reviews 4 and 5; `pdf` is an anticipation of the coordinator, the user's confirmation is pending): `pdf` (every PDF - never green without an acceptance; an active PDF stays software; one the search cannot fully inspect says 'not fully inspected'), `legacy_office` (.doc/.xls/.ppt/.vsd without macros or embedded objects), `fonts`, `os_metadata` (`.DS_Store`/`Thumbs.db` of a file browser; only the shape is checked - Bud1 header and blocks, a Catalog and JPEG thumbnail streams, no installer/macro mark, no raw program header - not the content of its records: accepting it trusts these files; a file under that name without that shape is software) and `data_config` (YAML/JSON data with container or job keywords the reader cannot prove harmless; never Kubernetes objects or Compose services with images/build) - `--accept-non-code-finding <class>=<reason>` / `-AcceptNonCodeFinding '<class>=<reason>'`, manifest `non_code_check.accept_findings: {"<class>": "<reason>"}`, CI `SBOMKIT_ACCEPT_NON_CODE_FINDINGS="<class>=<reason>;..."`; accepted files stay counted and named in the result, the SBOM property, the gate line (`<class>: N file(s) accepted via <source>: <reason>`, source = `command line`, `CI variable` (the CI wrappers pass `--non-code-input-from-ci` / `-NonCodeInputFromCi`, `non_code_check.py --cli-source`), `manifest <path> outside the repository` or `manifest <path> in the repository (repository self-declared)`) and the run summary (`non_code_accepted=<class>=<n> via <source>`); the confirmation names its source the same way. A reason must be a sentence: placeholders (`?`, `-`, `TODO`, `n/a`, ... as in `component_metadata`) and texts under 4 characters are refused. `non_code_check.py --refuse-in-repo-acceptance` ignores acceptances from a manifest inside the repository (prepared; no pipeline passes it today). Only 0 (unaccepted) findings with N of N files checked is a pass: the SBOM carries `sbomkit:non_code_or_spec_repo` (with the run id) and product compositions `complete`, verify prints `SBOM_NON_CODE_VERIFIED`, the gate report records `non_code_verified` and the gate prints `PASS: NON_CODE_OR_SPEC_REPO - 0 components by verification (N of N files checked ...)`; run summary `non_code_check`. Anything found or not checked keeps the normal path (exit `2`, the finding named). Auto mode with the kit's auto manifest: the check runs for a repository the analysis classified as `non_code_or_spec`. With a manifest and on the hard gate the operator confirmation is needed in addition: `--confirm-no-software-components "<reason>"` / `-ConfirmNoSoftwareComponents "<reason>"`, manifest `non_code_check.confirm_no_software_components`, CI `SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS` (the reason appears in the SBOM and the gate report; never enough alone; `enforce_gate.py --mode hard` checks it itself; the hard gate still needs a scanner report). The pipelines pass the result file of this run as `--non-code-evidence` to `enrich_sbom.py`, `verify_sbom_compliance.py` and `evaluate_gate.py`; they accept it only next to the run marker of the same run, verify and the gate only for an SBOM with 0 components that carries the property with that run id. A passing check and an SBOM with components contradict each other (the generators found what the check missed): `ERROR: NON_CODE_CHECK_CONTRADICTED`, exit `2`.
- **Static readers only in auto mode (`STATIC_READER_AUTO_ONLY`, `STATIC_READER_AUTO_FALLBACK`, `--auto-static-readers`):** decision 2.1 (a statically read declaration counts as generated) is read narrowly until the user decides (review P2-1, 09.12.2026): it covers the Conan recipe reader, with the CMake and NuGet readers that came before it. The readers for Python, Maven, Gradle, Cargo, Dockerfile and Makefile stand in only in auto mode with the kit's auto manifest - the pipelines then pass `--auto-static-readers` to `generate_subsystem_sboms.py` - as a named replacement (`WARNING: STATIC_READER_AUTO_FALLBACK: <ecosystem> root '<r>': N component(s) ...`, job `completeness: incomplete`): declared dependencies, never resolved. With a manifest (also together with `--auto`) and on a hard gate they are not used: the ecosystem's generator decides as before (missing = `tool_unavailable` / Syft stand-in), a Dockerfile or Makefile gets no job, each named once (`STATIC_READER_AUTO_ONLY: <ecosystem>: ...`).
- **Safe reads of the static readers (`STATIC_READ_REFUSED`):** every static reader reads its declaration files and everything they point to (`gradle.properties`, `-r` includes, local version files, workspace manifests) through one helper: a symbolic link, junction or reparse point is not followed, a file that resolves outside the repository root is not read, only regular files are read, and the size is checked before reading (2 MiB). Each refusal is one line and is listed in the reader's report (`refused`). A value taken from properties enters a version only when it looks like a version; otherwise the version is `unknown` and the requirement is kept as written, unresolved (`property_values_refused`).
- **Versions of the static readers: only an exact pin is a version.** `==1.2.3` (Python), `=1.2.3` (Cargo; a bare `"1.0"` means `^1.0`), a fixed Maven/Gradle version (`1.2.3`, Gradle `1.2.3!!`) and a Docker tag other than `latest` or a digest become the component version and the purl version. A range, `~=`, `^`, `1.+`, `1.*`, `latest.release`, `LATEST`/`RELEASE`, `latest` or no version at all gives version `unknown` (counted by the compliance step as `SBOM_COMPONENT_VERSION_UNKNOWN`), the requirement as written stays in `sbom:declared-spec` and the purl carries no version. A path or git dependency (Cargo `path`/`git`, Poetry `git`/`path`/`url`, a PEP 508 direct reference or `#egg=` URL) is no registry package: it gets a `pkg:generic` purl without version and its origin in `sbomkit:declared-source` (a `user:password@` in the URL is removed). A Docker `FROM` whose image name is an unresolved build argument gives no component and is listed as not readable. The Make reader takes `-l<lib>` only from link lines (an assignment to `LDLIBS`, `LIBS`, `LDFLAGS`, `*_LDADD`, ... or a compiler/linker command), so `ls -la` is no library. A `requirements*.txt` is `scope: excluded` only below a whole `test`/`tests`/`testing`/`doc`/`docs` directory or with a dev/test/lint/doc file name (`requirements-dev.txt`, `dev-requirements.txt`); `docker/`, `latest/` or `docs-api/` stay `required`.
- **Static Python reader scope (`PYTHON_STATIC_NO_METADATA`):** the static Python reader runs for a Python root only when it has `setup.py`, `setup.cfg` or `pyproject.toml`; a root with only requirements/lockfiles is left to `cyclonedx-py` or the fallback scan, and the skipped reader is named with this reason.
- **Cargo build output (`SHIP_HYGIENE_CARGO_INTERMEDIATES_SKIPPED`, `CARGO_LICENSE_ENRICHED`):** in a distribution directory that is a content-verified Cargo target root (`CACHEDIR.TAG` with the cache signature and `.rustc_info.json`), the intermediate folders (`.fingerprint`, `deps`, `build`, `incremental` below a profile) are not walked by the ship hygiene check; the line names each skipped folder. One recognition for every step (`sbom_common.cargo_intermediate_rel_prefixes`: both content markers AND a profile folder holding `.fingerprint` and `deps`; the analysis, the header search, the ship check and the release artifact choice use it). Because the markers can be written by the project itself, the files below a skipped folder are counted as **not checked** (decision 09.12.2026): `SHIP_HYGIENE_COVERAGE: C of T files checked (...), U not checked (K in Cargo intermediate directories, ...)` with C + U = T, `WARNING: SHIP_HYGIENE_CARGO_INTERMEDIATES_NOT_CHECKED: K file(s) in N directories not checked (reason): dir (count), ...`, report fields `cargo_intermediates_not_checked`, `cargo_intermediates_not_checked_dirs`, `cargo_intermediates_accepted`, `cargo_intermediates_accepted_by`, run summary `ship_cargo_not_checked` (`K (accepted by operator)` / `K (accepted by soft_gate_default)` / `K (not accepted)`). A linked folder, a special file or an unreadable folder inside such a directory is a gap of its own (named, exit `2`). `verify_ship_hygiene.py --accept-cargo-intermediates` is the operator's acceptance (`accepted_by operator`); on a soft gate the pipelines pass `--cargo-soft-gate-default` instead (`accepted_by soft_gate_default`). The gate report carries `ship_check_cargo_not_checked` and `ship_check_cargo_accepted_by`; `enforce_gate.py --mode hard` takes only the operator's acceptance (`FATAL_SHIP_CARGO_NOT_ACCEPTED`, exit `2`; soft: `SHIP_CHECK_CARGO_NOT_CHECKED`, a notice) - this also holds for the CI `gate` step after a `generate` step that ran soft. A hard gate accepts them only explicitly: `--accept-cargo-intermediates` / `-AcceptCargoIntermediates` (CI: `SBOMKIT_ACCEPT_CARGO_INTERMEDIATES=1`); without it the ship check is incomplete (exit `2`). Cargo crate licenses are read offline from the local registry cache (`CARGO_HOME/registry/src`, `Cargo.toml` `license` / `license-file`) and counted.
- **Vendored-header report reuse (`audit_build_findings.py --vendored-headers-report <json>`):** the audit step reuses the report `detect_vendored_headers.py` wrote in the same run when it is readable, schema-valid and for the same repository root; otherwise it scans again (no finding is taken from a foreign report).
- **Vendored headers and third-party notices (`THIRD_PARTY_NOTICES_NOT_READ`, repo round 4):** `detect_vendored_headers.py` knows the libraries of a fixed table by their header name and version macro (`libraries_known` in its JSON); repo round 4 added `mosquitto` (`mosquitto.h`, `LIBMOSQUITTO_MAJOR/MINOR/REVISION`) and `uthash` (`uthash.h`, `UTHASH_VERSION`), both without an asserted license (`NOASSERTION`: mosquitto changed its license between releases, and a copy may be a modified fork) and, for the same reason, without an asserted supplier (`unknown provenance`, review of round 4). A library outside the table is not found. Files named like a third-party notice (`LICENSE-third-party`, `THIRD-PARTY-NOTICES(.txt)`, `ThirdPartyNotices`, `NOTICE(S)`, `CREDITS`, `ACKNOWLEDGEMENTS`, with `.txt`/`.md`/`.rst`/`.html`/`.adoc`) are listed in `third_party_notices` and named: `THIRD_PARTY_NOTICES_NOT_READ: N of M file(s) checked are named like a third-party notice (...): the kit does not read them - they may list software that is not in the SBOM`; compare them with the SBOM and declare what is missing (`declared_components`).
- **Non-code/spec repositories (`NON_CODE_OR_SPEC_REPO`):** `analyze_ci_build.py` classifies a repository without runtime package manifests, compiled binaries or compiled-language sources as `repo_kind: non_code_or_spec` (analysis JSON) and names it in one line. The classification relaxes nothing: an SBOM with 0 components still ends with exit `2` in dispatch, compliance and the gate (nothing verified is never green); no manifest key switches that off. The name means "no package manifest the kit recognises, no binary, no compiled-language source", not "no code" (repo round 3, 11.12.2026): a repository of scripts in a language with package imports (`.py`/`.pyw`, `.js`/`.mjs`/`.cjs`/`.jsx`, `.ts`/`.tsx`/`.mts`/`.cts`, `.rb`, `.php`, `.pl`/`.pm`, `.lua`; shell, batch and PowerShell scripts are not counted) without a package manifest the kit reads is classified so as well. The analysis JSON then records `script_sources_without_manifest`: `files`, `by_extension`, the first three paths as `examples`, `files_seen` (the files the analysis saw - outside the folders it never walks and without git-ignored paths), `extensions_searched`, `git_ignored` (`compared`, `no git work tree` or why not compared), `git_ignored_scripts_not_counted` and `manifest_candidates_not_read` (files named like a package manifest, chosen by name only: `Pipfile`, `requirements*.txt`/`.in`, `requirements/*.txt`, `environment.yml`, `cpanfile`, `Makefile.PL`, `Build.PL`, `pdm.lock`, `bower.json`, `deno.json`, ... - also a name the ecosystem discovery does read, such as `requirements.txt` or `package.json`, when it lies in a folder the discovery leaves out (`docs/`, `legacy/`, test, example, vendor or build folders), because the repository would not be classified so otherwise; a specification's `requirements/REQ-001.txt` is named as well, the name is no proof that the file lists packages); `files: 0` for a repository without such scripts, the key is absent for a code repository. With at least one such file the line `SCRIPT_SOURCES_WITHOUT_MANIFEST: N of M file(s) seen have the extension of a language with package imports (...) but there is no package manifest the kit recognises` follows, naming the manifest-like files it found: the packages these files may import cannot be determined from the repository and are not in the SBOM - if the named files list packages, declare them in a manifest (`declared_components`); without such files, declare them or add a package manifest the kit reads. With no such file but git-ignored scripts left out, the line says `0 of M file(s) seen ...` and how many were left out; when the git-ignored paths could not be compared (git fails, the kit's `non_code_check.py` is not usable), the line says so and every file is counted. Counting is by file extension only: imports are not read (a TypeScript declaration file `.d.ts` counts like any `.ts`), and a script without an extension (only a `#!` line) is not counted. Git-ignored files (not tracked by git) are not counted, by the same rule as the non-code check (the same functions), and the line names how many scripts that left out (a git-ignored file without a script extension is never counted). Repo round 4: git-ignored is not "not shipped" - git-ignored folders the scans keep (`GIT_IGNORED_DIR_KEPT`) and deeper levels stay in the scans; the record holds `git_ignored_scripts_by_dir` (folders of the top two levels) and `git_ignored_scripts_in_kept_dirs` (`count`, `dirs`, `elsewhere`; review of round 4: counted is every git-ignored script that is NOT in a folder the review excludes - `GIT_IGNORED_DIR_EXCLUDED` or already excluded by the kit's defaults -, because the review excludes only folders of the top two levels: a git-ignored script file or a git-ignored folder further down stays in the scans as well; `dirs` are the kept folders that hold such scripts, `elsewhere` the rest; without the review - no auto manifest - nothing is claimed, `not_checked` says why), and the line adds `- K of them stay in the scans (not in a git-ignored folder the scans exclude; in folder(s) the scans keep, GIT_IGNORED_DIR_KEPT: <dirs>; E elsewhere: a git-ignored file or a folder the review does not list): if they are shipped, these scripts are part of the product and their imports are not in the SBOM`. When switched on, the non-code check does not pass a tree with these files: it counts them as software (not on its document list), and a linked file is not followed and leaves it incomplete. One recognised manifest anywhere makes the whole repository `code`; a script folder without a manifest of its language next to a service with one is named by `SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS` (repo round 4, below).
- **Scripts outside the manifest roots of their language (`SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS`, repo round 4):** in a repository classified `code` the analysis counts every script file whose language no package manifest covers - none of the manifest names of that language in its folder or a folder above it, up to the repository root (Python `requirements*.txt`/`.in`, `requirements/*.txt`, `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile(.lock)`, `poetry.lock`, `uv.lock`, `pdm.lock`, `environment.yml`; JavaScript/TypeScript `package.json`, `deno.json(c)`, `bower.json`; Ruby `Gemfile(.lock)`, `*.gemspec`; PHP `composer.json`; Perl `cpanfile(.snapshot)`, `Makefile.PL`, `Build.PL`; Lua `*.rockspec`; Go `go.mod`, `go.work` - a `.go` file without `go.mod` counts here as well). By extension only, imports are not read; git-ignored files are left out by the same rule as above (the git filter is asked once per file and shared). The analysis JSON records `script_sources_outside_manifest_roots` (`files`, `script_files`, `by_extension`, `examples`, `manifest_dirs` per language, `extensions_searched`, `git_ignored`, `git_ignored_scripts_not_counted`); with at least one such file: `SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS: N of M script file(s) seen have no package manifest of their language in their folder or above (...)`.
- **Installs in scripts (`SCRIPT_INSTALLS_NOT_IN_SBOM`, repo round 4):** shell scripts (`.sh`, `.bash`, `.zsh`, `.ksh`; continuation `\`), PowerShell (`.ps1`, `.psm1`; continuation `` ` ``) and batch files (`.bat`, `.cmd`; continuation `^`, `REM`/`::` lines skipped) are read with the command reader of the Dockerfile reader (same tools, never executed, no component): `SCRIPT_INSTALLS_NOT_IN_SBOM: N of M script file(s) seen install or fetch software (C command(s)): <file>:<line> <tool> <packages>; ...` (at most 10 commands shown); the entries (`instruction: script`) are in `install_commands` (`scripts`, `scripts_read`) and `direct_downloads`. A script without extension (only a `#!` line) and installs in CI files are not read.
- **Auto-mode advisory Python & dist tie-breaker:** `project_python.py --advisory` warns (`PROJECT_PYTHON_MISMATCH`) and falls back to the kit's interpreter in `-Auto`/`--auto` with the auto manifest only, unless `-StrictProjectPython` / `--strict-project-python` is passed; with a manifest (`-ManifestPath` / `--manifest` or `.sbom/manifest.json`) it stays exit `2` (`FATAL_PROJECT_PYTHON_NOT_FOUND`); `pipeline_helpers.py` resolves docs-only vs release-artifact `dist` candidates (`DIST_DIR_TIE_BREAKER`); CI wrappers (`Invoke-SbomKitCi.ps1`, `sbomkit_ci.sh`) default `OutDir` to `<RepoRoot>/build_sbom`.

