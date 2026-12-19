import jetbrains.buildServer.configs.kotlin.*
import jetbrains.buildServer.configs.kotlin.buildSteps.*

/*
 * SBOM Enterprise Kit - TeamCity Kotlin DSL template (Linux and Windows agents).
 *
 * Mirrors templates/Jenkinsfile.sbom: all SBOM work is done by the kit's CI entry points
 * (scripts/sbomkit_ci.sh on Linux/macOS, scripts/Invoke-SbomKitCi.ps1 on Windows), which read the
 * SBOMKIT_* environment contract documented in docs/JENKINS_INTEGRATION.md.
 *
 * Site-specific values are parameters with neutral defaults - override them in the project or
 * build configuration, never in the kit. Secrets are TeamCity "password" parameters (store the
 * value as a credentialsJSON token); TeamCity masks them in logs and exposes them to the steps as
 * environment variables only. No step references a secret with %...% in its script text, and no
 * secret is passed on a command line (JFrog CLI reads JF_URL/JF_ACCESS_TOKEN, cosign reads
 * COSIGN_PASSWORD, upload_dependency_track.py reads DT_API_KEY from the environment).
 *
 * Hybrid builds (case B): when TeamCity only compiles, publish build_sbom/parts/*.cdx.json and hand
 * them to the release job via SBOMKIT_INPUT_PARTS_DIR (explicit hand-off, never a stale workspace).
 */
object SbomKitBuild : BuildType({
    name = "SBOM (Enterprise Kit)"

    params {
        // --- kit location and product layout (non-secret) ---
        param("env.SBOMKIT_KIT_DIR", "tools/sbom-kit")
        param("env.SBOMKIT_OUT_DIR", "build_sbom")
        // build number (decision 2026-12-02): appended to the product version by the kit; TeamCity's build number is NOT
        // taken by default (existing versions do not change silently). To use it, remove the comment:
        // param("env.SBOMKIT_BUILD_NUMBER", "%build.number%")
        param("env.SBOMKIT_MANIFEST", ".sbom/manifest.json")
        param("env.SBOMKIT_DIST_DIR", "")              // empty = kit decides (<repo>/dist; auto mode: detection)
        param("env.SBOMKIT_ARTIFACT", "auto")          // auto | none | <path>
        param("env.SBOMKIT_PYTHON_BIN", "")            // empty = auto-detect
        param("env.SBOMKIT_INPUT_PARTS_DIR", "")       // hand-off parts from an upstream build
        param("env.SBOMKIT_CI", "teamcity")
        param("env.SBOMKIT_BUILD_ID", "%build.number%")
        // --- gate: "1" (or true/yes/on) on release configurations (hard gate), "0" (false/no/off) = soft; anything else = exit 2 ---
        param("env.SBOMKIT_GATE_HARD", "0")
        param("env.SBOMKIT_ALLOW_SYFT_FALLBACK", "0")
        param("env.SBOMKIT_ALLOW_PARTIAL", "0")
        param("env.SBOMKIT_GRYPE_OFFLINE_DB", "0")
        param("env.SBOMKIT_XRAY_JSON", "")
        param("env.SBOMKIT_TRIVY_JSON", "")
        param("env.SBOMKIT_BLACKDUCK_JSON", "")
        param("env.SBOMKIT_MEND_JSON", "")
        // optional kit switches (recorded in the run summary), uncomment when needed:
        // param("env.SBOMKIT_ALLOW_NOTHING_AUDITED", "1")       // repo without CI/build file = WARNING (hard gate ok)
        // param("env.SBOMKIT_ALLOW_UNCHECKED_CONTAINERS", "1")  // shipped msi/7z/cab named per file (hard gate ok)
        // param("env.SBOMKIT_ALLOW_SCANNER_IGNORES", "1")       // scanner-side ignores trusted (refused on hard gate)
        // param("env.SBOMKIT_ALLOW_LEGACY_ABSENT", "1")         // legacy globs select 0 files (legacy removed; hard gate ok)
        // param("env.SBOMKIT_COSIGN_SHA256", "<hex>")           // SHA-256 pin of the cosign executable
        // param("env.SBOMKIT_NO_FIX_HARD", "xray,blackduck")    // these scanners: no fixed version = hard (unknown = exit 2)
        // param("env.SBOMKIT_DT_ALLOW_INSECURE_HTTP", "1")      // permit an http:// SBOMKIT_DT_URL
        // --- signing: COSIGN_KEY = key file provisioned on the agent or a KMS URI ---
        // auto = sign when env.COSIGN_KEY is set, required on a hard gate (empty key = exit 2); required; skip (warning on a hard gate)
        param("env.SBOMKIT_SIGNING", "auto")
        param("env.COSIGN_KEY", "")
        password("env.COSIGN_PASSWORD", "", display = ParameterDisplay.HIDDEN)
        // --- optional publishing ---
        param("env.JF_URL", "")
        password("env.JF_ACCESS_TOKEN", "", display = ParameterDisplay.HIDDEN)
        param("env.SBOMKIT_JF_TARGET", "")
        param("env.SBOMKIT_DT_URL", "")
        password("env.DT_API_KEY", "", display = ParameterDisplay.HIDDEN)
        // --- agent selection (regex on the agent OS family; narrow it per project) ---
        param("sbomkit.agent.os.regex", "Linux|Windows|Mac OS")
        // --- set by the first step of every build (R4-F1: evidence of this build only), not a setting ---
        param("env.SBOMKIT_PREVIOUS_RUN_ID", "")
        // --- set to 1 by the sign step when the kit refused to sign (S97); the upload steps then upload nothing ---
        param("env.SBOMKIT_SIGN_REFUSED", "0")
    }

    requirements {
        matches("teamcity.agent.jvm.os.family", "%sbomkit.agent.os.regex%")
    }

    steps {
        // Every kit step ends with exit 2 when the kit entry point is missing or empty (bash: '-s'), and every
        // PowerShell kit step also when the kit leaves no exit code:
        // a bare 'exit $LASTEXITCODE' after a call that never started is 'exit $null' = 0 (green build).
        // 0. R4-F1: remember the run_id of the kit's run marker an earlier build left in the output directory (persistent
        //    checkout directory); the last step publishes the evidence only when this build's kit run replaced it.
        script {
            name = "SBOM evidence: previous run (Linux/macOS)"
            conditions { doesNotEqual("teamcity.agent.jvm.os.family", "Windows") }
            scriptContent = """
                marker="${'$'}{SBOMKIT_OUT_DIR:-build_sbom}/.sbom-kit-run.json"   # env.SBOMKIT_OUT_DIR of this build
                run_id=""
                if [ -f "${'$'}marker" ]; then
                  run_id="${'$'}(sed -n 's/^[[:space:]]*"run_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${'$'}marker" | head -n 1)"
                  case "${'$'}run_id" in *[!A-Za-z0-9_.:-]*) run_id="unreadable" ;; esac
                fi
                echo "##teamcity[setParameter name='env.SBOMKIT_PREVIOUS_RUN_ID' value='${'$'}{run_id:-none}']"
            """.trimIndent()
        }
        powerShell {
            name = "SBOM evidence: previous run (Windows)"
            conditions { equals("teamcity.agent.jvm.os.family", "Windows") }
            scriptMode = script {
                content = """
                    ${'$'}runId = ''
                    ${'$'}out = if (${'$'}env:SBOMKIT_OUT_DIR) { ${'$'}env:SBOMKIT_OUT_DIR } else { 'build_sbom' }   # env.SBOMKIT_OUT_DIR
                    ${'$'}marker = Join-Path ${'$'}out '.sbom-kit-run.json'
                    if (Test-Path -PathType Leaf -LiteralPath ${'$'}marker) {
                        ${'$'}hit = Select-String -LiteralPath ${'$'}marker -Pattern '^\s*"run_id"\s*:\s*"([^"]*)"' | Select-Object -First 1
                        if (${'$'}hit) { ${'$'}runId = ${'$'}hit.Matches[0].Groups[1].Value }
                        if (${'$'}runId -cmatch '[^A-Za-z0-9_.:-]') { ${'$'}runId = 'unreadable' }
                    }
                    if (${'$'}runId -eq '') { ${'$'}runId = 'none' }
                    Write-Output "##teamcity[setParameter name='env.SBOMKIT_PREVIOUS_RUN_ID' value='${'$'}runId']"
                    exit 0
                """.trimIndent()
            }
        }

        // 1. Generate, enrich, verify and evaluate (always soft here; the gate step decides).
        script {
            name = "SBOM generate (Linux/macOS)"
            conditions { doesNotEqual("teamcity.agent.jvm.os.family", "Windows") }
            scriptContent = """
                if [ ! -s "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" ]; then
                  echo "ERROR: SBOM kit entry point missing or empty: %env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh (check env.SBOMKIT_KIT_DIR)" >&2
                  exit 2
                fi
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" generate
            """.trimIndent()
        }
        powerShell {
            name = "SBOM generate (Windows)"
            conditions { equals("teamcity.agent.jvm.os.family", "Windows") }
            scriptMode = script {
                content = """
                    if (-not (Test-Path -PathType Leaf -LiteralPath "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1")) {
                        [Console]::Error.WriteLine("ERROR: SBOM kit entry point not found: %env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1 (check env.SBOMKIT_KIT_DIR)")
                        exit 2
                    }
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" generate
                    if (${'$'}null -eq ${'$'}LASTEXITCODE) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 generate ended without an exit code")
                        exit 2
                    }
                    exit ${'$'}LASTEXITCODE
                """.trimIndent()
            }
        }

        // 2. Offline signing. CR-V04: the steps always run (a condition on env.COSIGN_KEY skipped them silently, also on a
        //    hard gate): no key on a hard gate or with SBOMKIT_SIGNING=required = exit 2; SBOMKIT_SIGNING=skip = opt-out.
        script {
            name = "SBOM sign (Linux/macOS)"
            conditions {
                doesNotEqual("teamcity.agent.jvm.os.family", "Windows")
            }
            scriptContent = """
                if [ ! -s "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" ]; then
                  echo "ERROR: SBOM kit entry point missing or empty: %env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh (check env.SBOMKIT_KIT_DIR)" >&2
                  exit 2
                fi
                # same reading as the policy gate step (1/true/yes/on = hard, 0/false/no/off/empty = soft, anything else exit 2)
                gate_hard_raw="%env.SBOMKIT_GATE_HARD%"
                gate_hard="${'$'}(echo "x${'$'}gate_hard_raw" | LC_ALL=C sed -e 's/^x//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*${'$'}//' | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
                case "${'$'}gate_hard" in
                  1|true|yes|on) gate_hard=1 ;;
                  ""|0|false|no|off) gate_hard=0 ;;
                  *) echo "ERROR: env.SBOMKIT_GATE_HARD='%env.SBOMKIT_GATE_HARD%' is not 1/true/yes/on (hard) or 0/false/no/off (soft)" >&2; exit 2 ;;
                esac
                signing="${'$'}{SBOMKIT_SIGNING:-auto}"
                case "${'$'}signing" in
                  auto|required|skip) ;;
                  *) echo "ERROR: env.SBOMKIT_SIGNING='${'$'}signing' must be auto, required or skip" >&2; exit 2 ;;
                esac
                if [ "${'$'}signing" = "skip" ]; then
                  if [ "${'$'}gate_hard" = "1" ]; then echo "WARNING: SBOM signing explicitly skipped (SBOMKIT_SIGNING=skip) on a hard-gate build." >&2; fi
                  echo "SBOM signing skipped (SBOMKIT_SIGNING=skip)."
                  exit 0
                fi
                if [ -z "${'$'}{COSIGN_KEY:-}" ]; then
                  if [ "${'$'}signing" = "required" ] || [ "${'$'}gate_hard" = "1" ]; then
                    echo "ERROR: SBOMKIT_SIGNING_REQUIRED: SBOM signing is required (hard-gate build or SBOMKIT_SIGNING=required) but env.COSIGN_KEY is empty; nothing was signed" >&2
                    exit 2
                  fi
                  echo "SBOM signing skipped (env.COSIGN_KEY is empty; SBOMKIT_SIGNING=auto on a soft-gate build)."
                  exit 0
                fi
                # S97: the kit never signs an SBOM whose policy gate ends with exit 2 (nothing verified), also on a soft
                # gate; 'sign-check' asks first so that a soft build keeps its result, the refusal stays visible
                check_rc=0
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" sign-check || check_rc=${'$'}?
                if [ "${'$'}check_rc" -ne 0 ]; then
                  # read by the upload steps: nothing unsigned is uploaded (soft or hard gate)
                  echo "##teamcity[setParameter name='env.SBOMKIT_SIGN_REFUSED' value='1']"
                  if [ "${'$'}check_rc" -eq 2 ] && [ "${'$'}gate_hard" = "0" ]; then
                    echo "##teamcity[message text='SBOMKIT_SIGN_REFUSED: the kit refused to sign the SBOM of this build (sign-check exit 2, see the SIGN_REFUSED_ line); nothing was signed or attested' status='WARNING']"
                    exit 0
                  fi
                  echo "ERROR: SBOMKIT_SIGN_REFUSED: the kit refused to sign the SBOM of this build (sign-check exit ${'$'}check_rc, see the SIGN_REFUSED_ line); nothing was signed or attested" >&2
                  exit "${'$'}check_rc"
                fi
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" sign
            """.trimIndent()
        }
        powerShell {
            name = "SBOM sign (Windows)"
            conditions {
                equals("teamcity.agent.jvm.os.family", "Windows")
            }
            scriptMode = script {
                content = """
                    if (-not (Test-Path -PathType Leaf -LiteralPath "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1")) {
                        [Console]::Error.WriteLine("ERROR: SBOM kit entry point not found: %env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1 (check env.SBOMKIT_KIT_DIR)")
                        exit 2
                    }
                    # same reading as the policy gate step (1/true/yes/on = hard, 0/false/no/off/empty = soft, anything else exit 2)
                    ${'$'}gateHard = '%env.SBOMKIT_GATE_HARD%'.Trim([char[]]@([char]32, [char]9, [char]13, [char]10, [char]11, [char]12)).ToLowerInvariant()
                    if (@('1', 'true', 'yes', 'on') -contains ${'$'}gateHard) { ${'$'}gateHard = '1' }
                    elseif (@('', '0', 'false', 'no', 'off') -contains ${'$'}gateHard) { ${'$'}gateHard = '0' }
                    else {
                        [Console]::Error.WriteLine("ERROR: env.SBOMKIT_GATE_HARD='%env.SBOMKIT_GATE_HARD%' is not 1/true/yes/on (hard) or 0/false/no/off (soft)")
                        exit 2
                    }
                    ${'$'}signing = if (${'$'}env:SBOMKIT_SIGNING) { ${'$'}env:SBOMKIT_SIGNING } else { 'auto' }
                    if (@('auto', 'required', 'skip') -cnotcontains ${'$'}signing) {
                        [Console]::Error.WriteLine("ERROR: env.SBOMKIT_SIGNING='" + ${'$'}signing + "' must be auto, required or skip")
                        exit 2
                    }
                    if (${'$'}signing -ceq 'skip') {
                        if (${'$'}gateHard -eq '1') { [Console]::Error.WriteLine('WARNING: SBOM signing explicitly skipped (SBOMKIT_SIGNING=skip) on a hard-gate build.') }
                        Write-Output 'SBOM signing skipped (SBOMKIT_SIGNING=skip).'
                        exit 0
                    }
                    if (-not ${'$'}env:COSIGN_KEY) {
                        if (${'$'}signing -ceq 'required' -or ${'$'}gateHard -eq '1') {
                            [Console]::Error.WriteLine('ERROR: SBOMKIT_SIGNING_REQUIRED: SBOM signing is required (hard-gate build or SBOMKIT_SIGNING=required) but env.COSIGN_KEY is empty; nothing was signed')
                            exit 2
                        }
                        Write-Output 'SBOM signing skipped (env.COSIGN_KEY is empty; SBOMKIT_SIGNING=auto on a soft-gate build).'
                        exit 0
                    }
                    # S97: the kit never signs an SBOM whose policy gate ends with exit 2 (nothing verified), also on a soft
                    # gate; 'sign-check' asks first so that a soft build keeps its result, the refusal stays visible
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" sign-check
                    ${'$'}checkRc = ${'$'}LASTEXITCODE
                    if (${'$'}null -eq ${'$'}checkRc) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 sign-check ended without an exit code")
                        exit 2
                    }
                    if (${'$'}checkRc -ne 0) {
                        # read by the upload steps: nothing unsigned is uploaded (soft or hard gate)
                        Write-Output "##teamcity[setParameter name='env.SBOMKIT_SIGN_REFUSED' value='1']"
                        if (${'$'}checkRc -eq 2 -and ${'$'}gateHard -eq '0') {
                            Write-Output "##teamcity[message text='SBOMKIT_SIGN_REFUSED: the kit refused to sign the SBOM of this build (sign-check exit 2, see the SIGN_REFUSED_ line); nothing was signed or attested' status='WARNING']"
                            exit 0
                        }
                        [Console]::Error.WriteLine("ERROR: SBOMKIT_SIGN_REFUSED: the kit refused to sign the SBOM of this build (sign-check exit " + ${'$'}checkRc + ", see the SIGN_REFUSED_ line); nothing was signed or attested")
                        exit ${'$'}checkRc
                    }
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" sign
                    if (${'$'}null -eq ${'$'}LASTEXITCODE) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 sign ended without an exit code")
                        exit 2
                    }
                    exit ${'$'}LASTEXITCODE
                """.trimIndent()
            }
        }

        // 2b. E6 (decisions 2026-12-02): the SBOM of this run into the delivery folder (<dist>/sbom/<product>.cdx.json),
        //     by default (env.SBOMKIT_SKIP_DELIVER_SBOM=1: SBOMKIT_DELIVER_SKIPPED; auto mode: SBOM_DELIVER_SKIPPED). A refusal (gate exit 2, no
        //     run of this build, a link; a file in the way is archived, never deleted) is a WARNING on a soft gate; on a hard gate the
        //     step fails (S2, review 02.12.2026: like a refused signature - never green, the same in every CI system).
        script {
            name = "SBOM deliver (Linux/macOS)"
            conditions { doesNotEqual("teamcity.agent.jvm.os.family", "Windows") }
            scriptContent = """
                # N10 (merge 02.12.2026): a missing or empty kit entry point is exit 2 here too (before: exit 0, green)
                if [ ! -s "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" ]; then
                  echo "ERROR: SBOM kit entry point missing or empty: %env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh (check env.SBOMKIT_KIT_DIR)" >&2
                  exit 2
                fi
                # S2 (review 02.12.2026): the gate mode decides what a refusal means (same reading as the gate step)
                gate_hard_raw="%env.SBOMKIT_GATE_HARD%"
                gate_hard="${'$'}(echo "x${'$'}gate_hard_raw" | LC_ALL=C sed -e 's/^x//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*${'$'}//' | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
                case "${'$'}gate_hard" in
                  1|true|yes|on) gate_hard=1 ;;
                  ""|0|false|no|off) gate_hard=0 ;;
                  *) echo "ERROR: env.SBOMKIT_GATE_HARD='%env.SBOMKIT_GATE_HARD%' is not 1/true/yes/on (hard) or 0/false/no/off (soft)" >&2; exit 2 ;;
                esac
                deliver_rc=0
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" deliver-sbom || deliver_rc=${'$'}?
                if [ "${'$'}deliver_rc" -eq 2 ]; then
                  echo "SBOMKIT_DELIVER_REFUSED: the SBOM of this build was not put into the delivery folder (deliver-sbom exit 2, DELIVER_REFUSED_ line above)."
                  if [ "${'$'}gate_hard" = "1" ]; then
                    echo "ERROR: SBOMKIT_DELIVER_FAILED: the SBOM of this hard-gate build was not put into the delivery folder (SBOMKIT_DELIVER_REFUSED); exit 2" >&2
                    exit 2
                  fi
                  echo "##teamcity[message text='SBOMKIT_DELIVER_REFUSED: the SBOM of this build was not put into the delivery folder' status='WARNING']"
                  exit 0
                fi
                exit "${'$'}deliver_rc"
            """.trimIndent()
        }
        powerShell {
            name = "SBOM deliver (Windows)"
            conditions { equals("teamcity.agent.jvm.os.family", "Windows") }
            scriptMode = script {
                content = """
                    # S2 (review 02.12.2026): the gate mode decides what a refusal means (same reading as the gate step)
                    ${'$'}gateHard = '%env.SBOMKIT_GATE_HARD%'.Trim([char[]]@([char]32, [char]9, [char]13, [char]10, [char]11, [char]12)).ToLowerInvariant()
                    if (@('1', 'true', 'yes', 'on') -contains ${'$'}gateHard) { ${'$'}gateHard = '1' }
                    elseif (@('', '0', 'false', 'no', 'off') -contains ${'$'}gateHard) { ${'$'}gateHard = '0' }
                    else {
                        [Console]::Error.WriteLine("ERROR: env.SBOMKIT_GATE_HARD='%env.SBOMKIT_GATE_HARD%' is not 1/true/yes/on (hard) or 0/false/no/off (soft)")
                        exit 2
                    }
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" deliver-sbom
                    ${'$'}deliverRc = ${'$'}LASTEXITCODE
                    if (${'$'}null -eq ${'$'}deliverRc) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 deliver-sbom ended without an exit code")
                        exit 2
                    }
                    if (${'$'}deliverRc -eq 2) {
                        Write-Output 'SBOMKIT_DELIVER_REFUSED: the SBOM of this build was not put into the delivery folder (deliver-sbom exit 2, DELIVER_REFUSED_ line above).'
                        if (${'$'}gateHard -eq '1') {
                            [Console]::Error.WriteLine('ERROR: SBOMKIT_DELIVER_FAILED: the SBOM of this hard-gate build was not put into the delivery folder (SBOMKIT_DELIVER_REFUSED); exit 2')
                            exit 2
                        }
                        Write-Output "##teamcity[message text='SBOMKIT_DELIVER_REFUSED: the SBOM of this build was not put into the delivery folder' status='WARNING']"
                        exit 0
                    }
                    exit ${'$'}deliverRc
                """.trimIndent()
            }
        }

        // 3. Optional evidence upload (JFrog CLI) and Dependency-Track upload.
        script {
            name = "SBOM upload JFrog (Linux/macOS)"
            conditions {
                doesNotEqual("teamcity.agent.jvm.os.family", "Windows")
                doesNotEqual("env.SBOMKIT_JF_TARGET", "")
            }
            scriptContent = """
                if [ ! -s "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" ]; then
                  echo "ERROR: SBOM kit entry point missing or empty: %env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh (check env.SBOMKIT_KIT_DIR)" >&2
                  exit 2
                fi
                # S97 (decision 2026-12-01): the sign step refused (env.SBOMKIT_SIGN_REFUSED=1): nothing unsigned is uploaded
                if [ "${'$'}{SBOMKIT_SIGN_REFUSED:-0}" = "1" ]; then
                  echo "SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: the kit refused to sign the SBOM of this build (SBOMKIT_SIGN_REFUSED, sign step); nothing unsigned is published, the evidence stays in the build artifacts."
                  echo "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog (the kit refused to sign the SBOM of this build)' status='WARNING']"
                  exit 0
                fi
                # E1 (decision 2026-12-02): nothing is uploaded when the policy gate of this run ends with exit 2 - with or
                # without a signature; publish-check (no credentials) asks the kit first, so the refusal is a WARNING and the
                # build keeps the result the policy gate step gives it; publish-jfrog checks again itself
                check_rc=0
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" publish-check || check_rc=${'$'}?
                if [ "${'$'}check_rc" -eq 2 ]; then
                  echo "SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: the kit refused the upload of this build (publish-check exit 2, PUBLISH_REFUSED_ line above); nothing was uploaded, the evidence stays in the build artifacts."
                  echo "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog (publish-check refused the SBOM of this build)' status='WARNING']"
                  exit 0
                fi
                if [ "${'$'}check_rc" -ne 0 ]; then
                  echo "ERROR: SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: publish-check ended with exit ${'$'}check_rc; nothing was uploaded" >&2
                  exit "${'$'}check_rc"
                fi
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" publish-jfrog
            """.trimIndent()
        }
        powerShell {
            name = "SBOM upload JFrog (Windows)"
            conditions {
                equals("teamcity.agent.jvm.os.family", "Windows")
                doesNotEqual("env.SBOMKIT_JF_TARGET", "")
            }
            scriptMode = script {
                content = """
                    if (-not (Test-Path -PathType Leaf -LiteralPath "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1")) {
                        [Console]::Error.WriteLine("ERROR: SBOM kit entry point not found: %env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1 (check env.SBOMKIT_KIT_DIR)")
                        exit 2
                    }
                    # S97 (decision 2026-12-01): the sign step refused (env.SBOMKIT_SIGN_REFUSED=1): nothing unsigned is uploaded
                    if (${'$'}env:SBOMKIT_SIGN_REFUSED -ceq '1') {
                        Write-Output 'SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: the kit refused to sign the SBOM of this build (SBOMKIT_SIGN_REFUSED, sign step); nothing unsigned is published, the evidence stays in the build artifacts.'
                        Write-Output "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog (the kit refused to sign the SBOM of this build)' status='WARNING']"
                        exit 0
                    }
                    # E1 (decision 2026-12-02): nothing is uploaded when the policy gate of this run ends with exit 2 - with or
                    # without a signature; publish-check (no credentials) asks the kit first, so the refusal is a WARNING and the
                    # build keeps the result the policy gate step gives it; publish-jfrog checks again itself
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" publish-check
                    ${'$'}checkRc = ${'$'}LASTEXITCODE
                    if (${'$'}null -eq ${'$'}checkRc) {
                        [Console]::Error.WriteLine("ERROR: SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: Invoke-SbomKitCi.ps1 publish-check ended without an exit code; nothing was uploaded")
                        exit 2
                    }
                    if (${'$'}checkRc -eq 2) {
                        Write-Output 'SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: the kit refused the upload of this build (publish-check exit 2, PUBLISH_REFUSED_ line above); nothing was uploaded, the evidence stays in the build artifacts.'
                        Write-Output "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog (publish-check refused the SBOM of this build)' status='WARNING']"
                        exit 0
                    }
                    if (${'$'}checkRc -ne 0) {
                        [Console]::Error.WriteLine("ERROR: SBOMKIT_PUBLISH_SKIPPED: no upload to JFrog: publish-check ended with exit " + ${'$'}checkRc + "; nothing was uploaded")
                        exit ${'$'}checkRc
                    }
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" publish-jfrog
                    if (${'$'}null -eq ${'$'}LASTEXITCODE) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 publish-jfrog ended without an exit code")
                        exit 2
                    }
                    exit ${'$'}LASTEXITCODE
                """.trimIndent()
            }
        }
        script {
            name = "SBOM upload Dependency-Track (Linux/macOS)"
            conditions {
                doesNotEqual("teamcity.agent.jvm.os.family", "Windows")
                doesNotEqual("env.SBOMKIT_DT_URL", "")
            }
            scriptContent = """
                if [ ! -s "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" ]; then
                  echo "ERROR: SBOM kit entry point missing or empty: %env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh (check env.SBOMKIT_KIT_DIR)" >&2
                  exit 2
                fi
                # S97 (decision 2026-12-01): the sign step refused (env.SBOMKIT_SIGN_REFUSED=1): nothing unsigned is uploaded
                if [ "${'$'}{SBOMKIT_SIGN_REFUSED:-0}" = "1" ]; then
                  echo "SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: the kit refused to sign the SBOM of this build (SBOMKIT_SIGN_REFUSED, sign step); nothing unsigned is published, the evidence stays in the build artifacts."
                  echo "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track (the kit refused to sign the SBOM of this build)' status='WARNING']"
                  exit 0
                fi
                # E1 (decision 2026-12-02): nothing is uploaded when the policy gate of this run ends with exit 2 - with or
                # without a signature; publish-check (no credentials) asks the kit first, so the refusal is a WARNING and the
                # build keeps the result the policy gate step gives it; upload-dtrack checks again itself
                check_rc=0
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" publish-check || check_rc=${'$'}?
                if [ "${'$'}check_rc" -eq 2 ]; then
                  echo "SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: the kit refused the upload of this build (publish-check exit 2, PUBLISH_REFUSED_ line above); nothing was uploaded, the evidence stays in the build artifacts."
                  echo "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track (publish-check refused the SBOM of this build)' status='WARNING']"
                  exit 0
                fi
                if [ "${'$'}check_rc" -ne 0 ]; then
                  echo "ERROR: SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: publish-check ended with exit ${'$'}check_rc; nothing was uploaded" >&2
                  exit "${'$'}check_rc"
                fi
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" upload-dtrack
            """.trimIndent()
        }
        powerShell {
            name = "SBOM upload Dependency-Track (Windows)"
            conditions {
                equals("teamcity.agent.jvm.os.family", "Windows")
                doesNotEqual("env.SBOMKIT_DT_URL", "")
            }
            scriptMode = script {
                content = """
                    if (-not (Test-Path -PathType Leaf -LiteralPath "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1")) {
                        [Console]::Error.WriteLine("ERROR: SBOM kit entry point not found: %env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1 (check env.SBOMKIT_KIT_DIR)")
                        exit 2
                    }
                    # S97 (decision 2026-12-01): the sign step refused (env.SBOMKIT_SIGN_REFUSED=1): nothing unsigned is uploaded
                    if (${'$'}env:SBOMKIT_SIGN_REFUSED -ceq '1') {
                        Write-Output 'SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: the kit refused to sign the SBOM of this build (SBOMKIT_SIGN_REFUSED, sign step); nothing unsigned is published, the evidence stays in the build artifacts.'
                        Write-Output "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track (the kit refused to sign the SBOM of this build)' status='WARNING']"
                        exit 0
                    }
                    # E1 (decision 2026-12-02): nothing is uploaded when the policy gate of this run ends with exit 2 - with or
                    # without a signature; publish-check (no credentials) asks the kit first, so the refusal is a WARNING and the
                    # build keeps the result the policy gate step gives it; upload-dtrack checks again itself
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" publish-check
                    ${'$'}checkRc = ${'$'}LASTEXITCODE
                    if (${'$'}null -eq ${'$'}checkRc) {
                        [Console]::Error.WriteLine("ERROR: SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: Invoke-SbomKitCi.ps1 publish-check ended without an exit code; nothing was uploaded")
                        exit 2
                    }
                    if (${'$'}checkRc -eq 2) {
                        Write-Output 'SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: the kit refused the upload of this build (publish-check exit 2, PUBLISH_REFUSED_ line above); nothing was uploaded, the evidence stays in the build artifacts.'
                        Write-Output "##teamcity[message text='SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track (publish-check refused the SBOM of this build)' status='WARNING']"
                        exit 0
                    }
                    if (${'$'}checkRc -ne 0) {
                        [Console]::Error.WriteLine("ERROR: SBOMKIT_PUBLISH_SKIPPED: no upload to Dependency-Track: publish-check ended with exit " + ${'$'}checkRc + "; nothing was uploaded")
                        exit ${'$'}checkRc
                    }
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" upload-dtrack
                    if (${'$'}null -eq ${'$'}LASTEXITCODE) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 upload-dtrack ended without an exit code")
                        exit 2
                    }
                    exit ${'$'}LASTEXITCODE
                """.trimIndent()
            }
        }

        // 4. Policy gate: hard criteria are always evaluated; SBOMKIT_GATE_HARD decides fail vs. warning.
        script {
            name = "SBOM policy gate (Linux/macOS)"
            conditions { doesNotEqual("teamcity.agent.jvm.os.family", "Windows") }
            scriptContent = """
                if [ ! -s "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" ]; then
                  echo "ERROR: SBOM kit entry point missing or empty: %env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh (check env.SBOMKIT_KIT_DIR)" >&2
                  exit 2
                fi
                # same reading as the kit (switch_state / Test-On): 1/true/yes/on = hard, 0/false/no/off/empty = soft, case-insensitive,
                # only ASCII white space trimmed (C locale), anything else exit 2
                # POSIX sh (the step may run under dash): no here-strings; the leading "x" keeps echo away from options
                gate_hard_raw="%env.SBOMKIT_GATE_HARD%"
                gate_hard="${'$'}(echo "x${'$'}gate_hard_raw" | LC_ALL=C sed -e 's/^x//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*${'$'}//' | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
                case "${'$'}gate_hard" in
                  1|true|yes|on) gate_hard=1 ;;
                  ""|0|false|no|off) gate_hard=0 ;;
                  *) echo "ERROR: env.SBOMKIT_GATE_HARD='%env.SBOMKIT_GATE_HARD%' is not 1/true/yes/on (hard) or 0/false/no/off (soft)" >&2; exit 2 ;;
                esac
                rc=0
                bash "%env.SBOMKIT_KIT_DIR%/scripts/sbomkit_ci.sh" gate || rc=${'$'}?
                if [ "${'$'}rc" -ne 0 ]; then
                  if [ "${'$'}gate_hard" = "1" ]; then exit "${'$'}rc"; fi
                  echo "##teamcity[message text='SBOM soft gate: hard criteria not met (exit ${'$'}rc)' status='WARNING']"
                fi
            """.trimIndent()
        }
        powerShell {
            name = "SBOM policy gate (Windows)"
            conditions { equals("teamcity.agent.jvm.os.family", "Windows") }
            scriptMode = script {
                content = """
                    if (-not (Test-Path -PathType Leaf -LiteralPath "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1")) {
                        [Console]::Error.WriteLine("ERROR: SBOM kit entry point not found: %env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1 (check env.SBOMKIT_KIT_DIR)")
                        exit 2
                    }
                    # same reading as the kit (Test-On): 1/true/yes/on = hard, 0/false/no/off/empty = soft, case-insensitive,
                    # only ASCII white space trimmed, anything else exit 2
                    ${'$'}gateHard = '%env.SBOMKIT_GATE_HARD%'.Trim([char[]]@([char]32, [char]9, [char]13, [char]10, [char]11, [char]12)).ToLowerInvariant()
                    if (@('1', 'true', 'yes', 'on') -contains ${'$'}gateHard) { ${'$'}gateHard = '1' }
                    elseif (@('', '0', 'false', 'no', 'off') -contains ${'$'}gateHard) { ${'$'}gateHard = '0' }
                    else {
                        [Console]::Error.WriteLine("ERROR: env.SBOMKIT_GATE_HARD='%env.SBOMKIT_GATE_HARD%' is not 1/true/yes/on (hard) or 0/false/no/off (soft)")
                        exit 2
                    }
                    ${'$'}global:LASTEXITCODE = ${'$'}null
                    & "%env.SBOMKIT_KIT_DIR%/scripts/Invoke-SbomKitCi.ps1" gate
                    ${'$'}rc = ${'$'}LASTEXITCODE
                    if (${'$'}null -eq ${'$'}rc) {
                        [Console]::Error.WriteLine("ERROR: Invoke-SbomKitCi.ps1 gate ended without an exit code (not a gate result)")
                        exit 2
                    }
                    if (${'$'}rc -ne 0) {
                        if (${'$'}gateHard -eq '1') { exit ${'$'}rc }
                        Write-Output "##teamcity[message text='SBOM soft gate: hard criteria not met (exit ${'$'}rc)' status='WARNING']"
                    }
                    exit 0
                """.trimIndent()
            }
        }

        // 5. R4-F1: publish the evidence (always, also after a failed step) - but only when the kit started a new run in
        //    this build. Static artifactRules would publish the files an earlier build left in the persistent checkout
        //    directory when this build stopped before the kit's own clean-up (a refused switch, no Python, no kit).
        script {
            name = "SBOM evidence: publish (Linux/macOS)"
            executionMode = BuildStep.ExecutionMode.ALWAYS
            conditions { doesNotEqual("teamcity.agent.jvm.os.family", "Windows") }
            scriptContent = """
                out="${'$'}{SBOMKIT_OUT_DIR:-build_sbom}"   # env.SBOMKIT_OUT_DIR of this build
                before="${'$'}{SBOMKIT_PREVIOUS_RUN_ID:-}"
                now=""
                if [ -f "${'$'}out/.sbom-kit-run.json" ]; then
                  now="${'$'}(sed -n 's/^[[:space:]]*"run_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${'$'}out/.sbom-kit-run.json" | head -n 1)"
                  case "${'$'}now" in *[!A-Za-z0-9_.:-]*) now="unreadable" ;; esac
                fi
                reason=""
                if [ -z "${'$'}before" ]; then reason="the evidence step at the start of this build did not run"
                elif [ -z "${'$'}now" ]; then reason="the kit wrote no run marker in this build"
                elif [ "${'$'}now" = "unreadable" ]; then reason="the run marker of the kit is unreadable"
                elif [ "${'$'}now" = "${'$'}before" ]; then reason="the kit started no new run in this build (run_id ${'$'}now was left by an earlier build)"
                fi
                if [ -n "${'$'}reason" ]; then
                  echo "SBOMKIT_ARCHIVE_SKIPPED: nothing archived from ${'$'}out: ${'$'}reason; its files would belong to an earlier build"
                  exit 0
                fi
                for rule in "*.json => sbom" "*.sig => sbom" "*.jsonl => sbom" "*.sarif => sbom-reports" \
                            "*.md => sbom-reports" "*.properties => sbom-reports" "parts/*.cdx.json => sbom-parts"; do
                  echo "##teamcity[publishArtifacts '${'$'}out/${'$'}rule']"
                done
            """.trimIndent()
        }
        powerShell {
            name = "SBOM evidence: publish (Windows)"
            executionMode = BuildStep.ExecutionMode.ALWAYS
            conditions { equals("teamcity.agent.jvm.os.family", "Windows") }
            scriptMode = script {
                content = """
                    ${'$'}out = if (${'$'}env:SBOMKIT_OUT_DIR) { ${'$'}env:SBOMKIT_OUT_DIR } else { 'build_sbom' }   # env.SBOMKIT_OUT_DIR
                    ${'$'}before = [string]${'$'}env:SBOMKIT_PREVIOUS_RUN_ID
                    ${'$'}now = ''
                    ${'$'}marker = Join-Path ${'$'}out '.sbom-kit-run.json'
                    if (Test-Path -PathType Leaf -LiteralPath ${'$'}marker) {
                        ${'$'}hit = Select-String -LiteralPath ${'$'}marker -Pattern '^\s*"run_id"\s*:\s*"([^"]*)"' | Select-Object -First 1
                        if (${'$'}hit) { ${'$'}now = ${'$'}hit.Matches[0].Groups[1].Value }
                        if (${'$'}now -cmatch '[^A-Za-z0-9_.:-]') { ${'$'}now = 'unreadable' }
                    }
                    ${'$'}reason = ''
                    if (${'$'}before -eq '') { ${'$'}reason = 'the evidence step at the start of this build did not run' }
                    elseif (${'$'}now -eq '') { ${'$'}reason = 'the kit wrote no run marker in this build' }
                    elseif (${'$'}now -ceq 'unreadable') { ${'$'}reason = 'the run marker of the kit is unreadable' }
                    elseif (${'$'}now -ceq ${'$'}before) { ${'$'}reason = "the kit started no new run in this build (run_id ${'$'}now was left by an earlier build)" }
                    if (${'$'}reason -ne '') {
                        Write-Output "SBOMKIT_ARCHIVE_SKIPPED: nothing archived from ${'$'}{out}: ${'$'}reason; its files would belong to an earlier build"
                        exit 0
                    }
                    foreach (${'$'}rule in @('*.json => sbom', '*.sig => sbom', '*.jsonl => sbom', '*.sarif => sbom-reports',
                                            '*.md => sbom-reports', '*.properties => sbom-reports', 'parts/*.cdx.json => sbom-parts')) {
                        Write-Output "##teamcity[publishArtifacts '${'$'}out/${'$'}rule']"
                    }
                    exit 0
                """.trimIndent()
            }
        }
    }

    failureConditions {
        nonZeroExitCode = true
        errorMessage = false // scanner stderr must not fail builds; exit codes carry the decision
    }

    // No static artifactRules (R4-F1): the steps "SBOM evidence: publish" publish build_sbom/... of this build only.
})
