# SBOM Kit - Local Jenkins Testbed

Reproducible Jenkins environment that runs `templates/Jenkinsfile.sbom` **unchanged** on
`examples/demo-polyglot-repo`, with pinned images and plugins, Configuration-as-Code and DUMMY
credentials. Basis: `cases/OpenSource_Enterprise_CI_Testbed.md` (research note); deviations are listed
in section 7.

## 1. Components

| Service (container) | Image / build | Pin (recorded 2026-11-28) | Default |
| :--- | :--- | :--- | :--- |
| `jenkins` (`sbomkit-jenkins`) | `controller/Dockerfile` FROM `jenkins/jenkins:2.580.3-lts-jdk21` | `sha256:161ec15b027ea80911256552191034bf2aaede1aa39dd06ca1fef60d9b585be5`; 68 plugins in `controller/plugins.txt` (full closure, `tools/resolve_plugins.py`) | on |
| `agent-linux` (`sbomkit-agent-linux-1`) | `agent-linux/Dockerfile` FROM `jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21` | `sha256:38be636e3564556ded40bf0a1bcac52fd5c10e18e45997094cb4819e7bef6234`; syft 1.57.2, grype 0.122.1, cosign 2.5.3 via the kit's `bootstrap_tools.py` + `agent-linux/tools-lock.testbed.json` (SHA-256) | on |
| `keygen` | agent image, one-shot | generates the DUMMY cosign key pair into volume `sbomkit-secrets` | profile `setup` (run by `up.ps1`) |
| `dtrack-apiserver` / `dtrack-frontend` | `dependencytrack/apiserver:4.14.7` / `frontend:4.14.7` | `sha256:a936a556...cf0e7e` / `sha256:3ca8ca16...bf696` | profile `deptrack` |
| `nexus` | `sonatype/nexus3:3.98.3` | `sha256:53ca1dc9...c26b0` | profile `repo` |
| `gitea` | `gitea/gitea:28.4.0` | `sha256:aa90e8f0...d309` | profile `git` |
| `mock-radar` | `mock-radar/Dockerfile` FROM `python:3.12-slim` | `sha256:191083cd...51b4b`; fastapi 0.165.0, uvicorn 0.54.0 | profile `mocks` |

Full digests are in `docker-compose.yml` and the Dockerfiles. Git repositories are local bare
repositories built by `up.ps1` under `.work/git/` and mounted read-only (`file:///srv/git/...`):
`sbom-kit.git` (this kit), `demo-polyglot-repo.git` (demo + `Jenkinsfile` = byte-identical
copy of `templates/Jenkinsfile.sbom`), `mock-orbit-lib.git` (optional).

## 2. Ports, volumes, RAM

| Port (127.0.0.1 only) | Service | Variable in `.env` |
| :--- | :--- | :--- |
| 18080 | Jenkins UI/API, agents via WebSocket (no inbound TCP port) | `SBOMKIT_JENKINS_PORT` |
| 18081 | Nexus (profile `repo`) | `SBOMKIT_NEXUS_PORT` |
| 18082 / 18083 | Dependency-Track UI / API (profile `deptrack`) | `SBOMKIT_DTRACK_UI_PORT` / `SBOMKIT_DTRACK_API_PORT` |
| 18084 | release-portal stub (profile `mocks`) | `SBOMKIT_RADAR_PORT` |
| 13000 | Gitea (profile `git`) | `SBOMKIT_GITEA_PORT` |

Volumes (kept by `down.ps1`): `sbomkit-jenkins-home`, `sbomkit-agent-work`, `sbomkit-agent-remoting`,
`sbomkit-grype-db`, `sbomkit-secrets`, `sbomkit-dtrack-data`, `sbomkit-nexus-data`, `sbomkit-gitea-data`,
`sbomkit-mock-radar-data`. Network: `sbomkit-net`. `sbomkit-agent-remoting` holds `/home/jenkins/.jenkins`, which the
inbound-agent image declares as `VOLUME`; before it was named, every start left an empty anonymous volume behind
that `down.ps1` did not remove (anonymous volumes of earlier runs carry no project label; remove them by hand with
`docker volume rm <id>` after checking `docker volume inspect <id>` shows the label `com.docker.volume.anonymous`
and no container uses them).

Memory limits: default stack about 3.5 GB worst case (controller 1.5 GB, agent 2 GB; typical use
about 2 GB). `deptrack` +4.25 GB, `repo` +2.5 GB, `git` +0.5 GB, `mocks` +0.25 GB.
Disk: images about 2.5 GB (pinned syft/grype/cosign binaries alone: 326 MB), Grype DB about 3.5 GB
in volume `sbomkit-grype-db` after the first scan (measured 2026-11-28 with grype 0.122.1 on the host).

## 3. Start, stop, clean up

```powershell
cd cases\sbom-kit\testbed\jenkins
.\up.ps1                       # build, generate DUMMY key, start, wait for agent
.\up.ps1 -RunDemo              # ... run the demo job twice (default soft, then GATE_MODE=hard) and both negative jobs (hard)
.\up.ps1 -Profiles deptrack    # with Dependency-Track (needs a real DT API key, see 6.)
.\up.ps1 -PrepareOnly          # only .env + local git repositories (works without Docker)
.\down.ps1                     # stop all testbed containers, keep sbomkit-* volumes
.\down.ps1 -Purge              # also remove sbomkit-* volumes and .work, except the evidence in .work/runs and .work/win-native
.\down.ps1 -Purge -PurgeEvidence  # ... and that evidence as well
```

Both scripts act only on compose project `sbomkit` with this directory's compose file. They never start
Docker Desktop (start it in the signed-in user session first), never log in to or push to a registry.
`-RunDemo` writes console logs and archived artifacts to `.work/runs/<timestamp>/`. It also runs two negative jobs
with `GATE_MODE=hard`: `sbomkit-negative-empty` (product without third-party components; stops in the generate step,
evidence line `FATAL_NOTHING_VERIFIED:`) and `sbomkit-negative-noscan` (the demo product with `SKIP_GRYPE=true`;
fails in the policy gate stage, evidence lines `FATAL_SCAN_INTEGRITY_FAILED:` and `SBOM policy gate FAILED on a
hard-gate build (enforce_gate.py exit 2`). It ends with `DEMO_VERDICT` and its exit code: 0 = all four builds ran,
both negative builds FAILED with their evidence lines in the console log and the hard demo build did not end
UNSTABLE; 1 = one of these expectations failed; 2 = nothing verified: a build ended without a result (ABORTED,
NOT_BUILT, missing) or a negative build FAILED without its evidence line (another cause, e.g. a kit checkout that
failed). Whether the hard demo build passes depends on the Grype database of the day and is reported, not judged.

Login: `http://localhost:18080`, user/password from `.env` (`SBOMKIT_ADMIN_*`, DUMMY values).

## 4. What a demo run checks

Build 1 (defaults, soft gate) and build 2 (`GATE_MODE=hard`) of job `sbomkit-demo-polyglot`:

| # | Check | Evidence in the console log / artifacts |
| :-: | :--- | :--- |
| 1 | Kit fetched from its own git repository outside the workspace | stage `1. Kit checkout`, `<workspace>@sbomkit` |
| 2 | Manifest validation, exclusion compilation (legacy/, googletest) | `GENERATED syft:` ..., `verify_sbom_compliance` |
| 3 | Generation with pinned syft, Python merge fallback, enrichment | `DISPATCH_SUMMARY`, `MERGED_SBOM`, `ENRICHED_SBOM` |
| 4 | CycloneDX 1.6, no vulnerabilities in the delivery SBOM, root SHA-512 of `dist/ExampleApp.exe` | `product.cdx.json` |
| 5 | Ship hygiene on `dist/` | `SHIP_HYGIENE_PASS` |
| 6 | Real Grype scan (DB download on first run, several minutes; kept in `sbomkit-grype-db`) | `GRYPE_SCAN_COMPLETED`, `product.grype.json` |
| 7 | Waiver reconciliation, OpenVEX + CycloneDX VEX | `GATE_EVALUATED ... waived=`, `product.vex.json` |
| 8 | Offline cosign 2.5.3 signature + attestation with DUMMY key from Jenkins credentials | `SIGNED_SBOM`, `ATTESTED_ARTIFACT` |
| 9 | Gate states its basis; hard build fails on breaches / nothing verified | `SBOM_GATE_PASS (...; scanners=1[grype]; sbom_components=N)` |
| 10 | No secret in the log | search the console log for the DUMMY values from `.env` |

## 5. Windows agent (documented option)

Docker Desktop cannot provide a native MSVC v143 agent. For toolchain-pin tests
(`Assert-ToolchainPin.ps1`, research checks 1-2):
1. Copy `casc-optional/windows-agent.yaml` into `casc/`, restart (`.\down.ps1; .\up.ps1`).
2. On a Windows host/VM with Java 17+, Python 3.9+, Git (and VS 2022 Build Tools for pin tests), run
   `windows-agent\connect-windows-agent.ps1 -JenkinsUrl http://<testbed-host>:18080 -Credential (Get-Credential)`.
   Publish port 18080 beyond 127.0.0.1 only on an isolated network.
3. Run the job with `AGENT_LABEL=windows` and `TOOLS_BIN_DIR=C:\ci-tools\sbom-tools\bin`. The Windows node has no
   label `sbom` (the template's default `AGENT_LABEL`), so jobs without `AGENT_LABEL` stay on the Linux agent.

Optional implicit platform library (research section 6.2): copy `casc-optional/orbit-mock-lib.yaml` into
`casc/` to load `mock-orbit-lib` implicitly in every pipeline (no `@Library`).

Without a Windows agent, checks 1, 2 and 6 can be run natively on a Windows host that has VS 2022 Build
Tools (MSVC 14.4x): `vcvars64.bat -vcvars_ver=14.44`, then `Assert-ToolchainPin.ps1` against the demo repo.
The demo manifest pins `toolchain: {compiler: msvc, vs_version: 2022, vctools_version: 14.44}` (J-1), so
`-VCToolsVersionOverride 14.50.0` fails; without a manifest pin, an override 14.5x / v145 fails under
`-ExpectedToolset v143` (or a VS 2022 pin), and with no pin at all nothing is compared: exit 2
(`TOOLCHAIN_PIN_NOTHING_PINNED`). Orbit: put `windows-agent\` on PATH for the testbed-only `orbit.cmd` mock
(`orbit --version` -> 1.43.0, `ORBIT_MOCK_VERSION` overrides; `orbit sign <file>` = Authenticode with an in-memory
throw-away certificate), or pass `-OrbitVersionOverride 1.43.0` (`ORBIT_VERSION` from the environment is ignored,
`ORBIT_VERSION_IGNORED`). A host with VS 2026 side by side needs `-AllowVS2026SideBySide` for check 1
(J-3: also in the Jenkins call on mixed agents). Acceptance run 28.11.2026: evidence under `.work/win-native/`.

## 5a. Fall B (2-job simulation, research 4.6)

Jobs `01-build-sim-teamcity` and `02-release-sim-orbit` (pipelines in `fall-b/`, served by up.ps1 as
`file:///srv/git/fall-b-pipelines.git`). Needs profiles `repo`, `deptrack`, `mocks`:
`.\up.ps1 -Profiles deptrack,repo,mocks`. A one-time setup is still required:
1. **Nexus CE** refuses uploads (HTTP 403) until its EULA is accepted. That is an operator decision; the
   testbed never accepts it on its own. Without acceptance, run with `REPO_MODE=dir` (directory store on the agent,
   `/home/jenkins/agent/sbomkit-repo-store/<repo>/...`, same layout as the Nexus raw repos `sbomkit-staging`
   / `sbomkit-release`).
2. **Dependency-Track:** change the admin password, then give team `Automation` the permissions `BOM_UPLOAD`,
   `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO` **and `VULNERABILITY_ANALYSIS`** (needed for the VEX upload,
   otherwise you get `PUT /api/v1/vex` 403). Put its API key into `.env` as `SBOMKIT_DTRACK_API_KEY`, then re-run `up.ps1`
   (Jenkins is recreated). Permission POSTs need `Content-Type: application/json` (otherwise 415).
3. Trigger `01-build-sim-teamcity` with `REPO_MODE=dir|nexus` (without accepted EULA: `dir`). JCasC re-creates
   the jobs at every controller start and replaces the parameters a Jenkinsfile registered; `casc/jenkins.yaml`
   therefore declares the trigger parameters itself (`REPO_MODE`; `STAGING_BUILD`/`REPO_MODE` of job 2; `GATE_MODE`
   of the two template jobs), so the first trigger after a restart already takes them. All other parameters of
   `templates/Jenkinsfile.sbom` exist again only after its first build (`up.ps1 -RunDemo` starts with defaults).
   Job 2 prints `STAGING_DOWNLOADED`, `ORBIT_SIGN_MOCK` (binary changes), `ROOT_SHA512_AFTER_SIGN_MATCH: True`,
   `SBOM_GATE_PASS` (hard), `RELEASE_REPO_UPLOADED`, `DT_TOKEN_COMPLETE BOM/VEX`, `RADAR_EVENT_SENT`; the
   event lands in `radar_events.jsonl` of `sbomkit-mock-radar`.
RAM: all profiles together fill the 8 GB Docker VM (measured 28.11.2026); run them only with `.wslconfig`
`memory=8GB` and nothing else in Docker.

## 6. Known limits

* Dependency-Track: API keys cannot be pre-provisioned. Create one in the DT UI (team "Automation",
  permissions BOM_UPLOAD, VIEW_PORTFOLIO, PROJECT_CREATION_UPLOAD), replace
  `SBOMKIT_DTRACK_API_KEY` in `.env`, restart, and set `DT_URL=http://sbomkit-dtrack-api:8080` plus
  `DT_API_KEY_CREDENTIALS_ID=sbomkit-dummy-dtrack-api-key` on the job.
* `cdxgen`, `cyclonedx-npm` and `cyclonedx-cli` are not in the agent image; the testbed sets
  `SBOM_DEFAULT_ALLOW_SYFT_FALLBACK=true` (global property) so Syft covers C/C++ and npm.
* JFrog Artifactory/Xray are not part of the testbed (`PUBLISH_MODE=archive`); Nexus (profile `repo`) is a
  plain artifact store for manual upload tests.
* Case B (TeamCity builds, Jenkins releases) is not simulated as two chained jobs yet; the kit side
  (`SBOMKIT_INPUT_PARTS_DIR`) is covered by unit tests.
* The cosign key, admin password and DT key are DUMMY values; never reuse them.
* **Host RAM is dominated by the Docker VM page cache, not by the containers** (measured 2026-11-28 on
  Docker Desktop/WSL2): during the first Grype DB download and import the agent peaked at 861 MiB and the
  controller at 702 MiB, but `vmmemWSL` grew to 11.2 GB and host free memory fell from 15.1 GB to 3.9 GB,
  because WSL2 keeps the written DB (about 3.5 GB) in its page cache. Before running the testbed on a
  shared host, cap the VM (`%UserProfile%\.wslconfig`: `[wsl2]` `memory=8GB`, optionally
  `[experimental]` `autoMemoryReclaim=dropcache`, then `wsl --shutdown`) or set the Docker Desktop
  resource limit. The `sbomkit-grype-db` volume survives `down.ps1`, so the download happens only once.
* Runtime findings fixed after the first real runs: JCasC rejected `crumbIssuer.standard.excludeClientIPFromCrumb`
  (removed in Jenkins 2.580); the script-security sandbox rejects `env["..."]` subscripts
  (`env.getProperty(...)` is used); kit checkouts from Windows-authored repositories have no executable bit,
  so all kit shell helpers are invoked through `bash` (guarded by tests).

## 7. Deviations from the research note

| Research note | Testbed | Reason |
| :--- | :--- | :--- |
| `jenkins/jenkins:lts-jdk17` | `2.580.3-lts-jdk21` + digest | No current JDK 17 LTS tag is published (checked on Docker Hub 2026-11-28); floating tags are not reproducible. |
| `:latest` / minor tags | exact tag + index digest everywhere | Reproducibility. |
| Ports 8080-8084, 3000 on all interfaces | 18080-18084, 13000 on 127.0.0.1 | 8080 is already in use on typical build hosts (also on the authoring host); no exposure beyond localhost. |
| Inbound TCP port 50000 | WebSocket only | One port, simpler firewalling; agent secret read from a file, never on a command line. |
| Gitea + Nexus always on | local bare repositories by default; Gitea, Nexus, Dependency-Track as profiles | RAM budget (about 12 GB free on the authoring host); the pipeline only needs git read access. |
| Setup wizard on | JCasC, wizard off | Reproducible, no manual steps. |
| Mock Orbit CLI (`orbit.cmd`) | testbed only: `windows-agent/orbit.cmd` (J-2) | The real environment uses an implicit Groovy library, not a CLI (research 6.1, `mock-orbit-lib`); the CLI mock only lets checks 1 and 6 run literally on the native Windows agent. Not part of `scripts/`. |
