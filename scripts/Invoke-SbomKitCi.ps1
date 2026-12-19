<#
.SYNOPSIS
    CI glue for Windows agents: maps SBOMKIT_* environment variables onto the kit scripts.
.DESCRIPTION
    Used unchanged by templates/Jenkinsfile.sbom and templates/teamcity-settings.kts so the CI templates
    contain no argument mapping of their own. Same environment contract as scripts/sbomkit_ci.sh
    (see docs/JENKINS_INTEGRATION.md). Secrets (COSIGN_PASSWORD, JF_ACCESS_TOKEN, DT_API_KEY) are read
    from the environment by the called tools; this script never echoes them or puts them on a command line.
    Exit codes: generate/sign/publish-jfrog/upload-dtrack 0 ok, 2 nothing verified (FATAL_NOTHING_VERIFIED of
    a kit step, or a step's usage error; passed through unchanged; S08: also SBOMKIT_ALLOW_PARTIAL / SBOMKIT_ALLOW_EMPTY
    / SBOMKIT_ALLOW_SCANNER_IGNORES on a hard gate, line SBOMKIT_HARD_GATE_SWITCH_REFUSED, nothing is run), 3 run state
    refused (sbom_run_state.py), other != 0 failure; gate = enforce_gate.py code.
    SBOMKIT_NO_FIX_HARD (<scanner>[,<scanner>] of grype, xray, blackduck, trivy, mend; -NoFixHard of the pipeline):
    findings of these scanners without a fixed version count as hard under only_fixed_for_hard_gate; unknown name =
    exit 2 (NO_FIX_HARD_INVALID). 'sign' signs the SBOM, attests every artifact of the run summary (artifact_1..N) and
    signs the kit companions 'generate' wrote (product.vex.json, product.cdx.vex.json, gate-report.json -> <name>.sig;
    line SIGN_COMPANIONS: N of 3), same as sbomkit_ci.sh. S97 (variant A): 'sign' first runs the check of 'sign-check'
    (sbom_run_state.py sign-check, the one place of the rule): exit 2 with one SIGN_REFUSED_* line and nothing signed or
    attested when the run's policy gate ends with exit 2 (SIGN_REFUSED_GATE_EXIT_2, soft gate as well), when no
    complete kit run or gate report of this run exists (SIGN_REFUSED_NO_KIT_RUN, SIGN_REFUSED_GATE_RESULT_MISSING,
    SIGN_REFUSED_NOT_THIS_RUN) or when an earlier build left the run (SBOMKIT_PREVIOUS_RUN_ID,
    SIGN_REFUSED_EARLIER_BUILD); 'sign-check' alone needs no secret (exit 0 and a SIGN_GATE_CHECK line for gate exit 0
    or 1). Same lines and codes as sbomkit_ci.sh. E1 (decision 2026-12-02): 'publish-check' (sbom_run_state.py
    publish-check, the rule of sign-check with its own PUBLISH_REFUSED_* ids) refuses an upload of a run whose gate ends
    with exit 2 or that has no gate result of this build (exit 2), with or without a signature; 'publish-jfrog' and
    'upload-dtrack' run it before they upload.
    E6 (decisions 2026-12-02): 'deliver-sbom' - unless SBOMKIT_SKIP_DELIVER_SBOM is on, the product SBOM of the run (its .sig, the
    attestations of shipped files and, with COSIGN_PUBKEY, <product>.cdx.json.pubkey.sha256) goes into the run's
    delivery folder as <dist>/sbom/<product>.cdx.json (sbom_run_state.py deliver: the rule of sign-check, exit 2 with one
    DELIVER_REFUSED_* line; a file in the way is moved to <out-dir>/.sbomkit-archive, never deleted; auto mode: SBOM_DELIVER_SKIPPED);
    SBOMKIT_SKIP_DELIVER_SBOM on: SBOMKIT_DELIVER_SKIPPED, exit 0; 'generate' passes -SkipDeliverSbom (it does not sign). E3/E6: SBOMKIT_SCAN_GIT_IGNORED (-ScanGitIgnored) and SBOMKIT_NO_SDK_SCAN (-NoSdkScan) for 'generate'.
    Switches of 'generate' besides those of sbomkit_ci.sh's header (same names, same reading):
    SBOMKIT_ALLOW_NOTHING_AUDITED (-AllowNothingAudited; repository without a readable CI/build file = WARNING
    instead of exit 2; audit findings are advisory, permitted on a hard gate), SBOMKIT_ALLOW_UNCHECKED_CONTAINERS
    (-AllowUncheckedContainers; a shipped container the hygiene check cannot open is named per file instead of
    exit 2; permitted on a hard gate), SBOMKIT_ALLOW_SCANNER_IGNORES (-AllowScannerIgnores; soft gate only, refused
    with SBOMKIT_GATE_HARD=1), SBOMKIT_ALLOW_LEGACY_ABSENT (-AllowLegacyAbsent; the manifest's legacy globs select 0
    files in the repository, e.g. the legacy tree was removed: ship hygiene compares only the dist paths instead of
    exit 2; permitted on a hard gate). Each is recorded in the run summary (allow_* keys).
    SBOMKIT_ALLOW_VS_SIDE_BY_SIDE (-AllowVS2026SideBySide) and SBOMKIT_EXPECTED_TOOLSET (<name>[,<name>], e.g.
    v143; -ExpectedToolset) are passed to the toolchain pin check when it runs (toolchain_pin.enforce=true; mixed agents
    with VS 2022 and VS 2026); an unusable toolset value is exit 2.
    An unknown or missing command and extra arguments are exit 2 (SBOMKIT_CI_USAGE, same line as sbomkit_ci.sh).
    Read by the called tools from the environment (passed through unchanged): SBOMKIT_COSIGN_SHA256 (sign: SHA-256
    pin of the cosign executable, mismatch = exit 2 before cosign runs) and SBOMKIT_DT_ALLOW_INSECURE_HTTP
    (upload-dtrack: an http:// SBOMKIT_DT_URL is exit 2 unless set to 1; the API key then travels unencrypted).
    Switches (SBOMKIT_GATE_HARD, SBOMKIT_ALLOW_*, SBOMKIT_GRYPE_OFFLINE_DB, SBOMKIT_SKIP_GRYPE): on = 1/true/yes/on,
    off = empty/0/false/no/off, case-insensitive (ASCII), surrounding ASCII white space ignored; any other value is
    exit 2 (SBOMKIT_SWITCH_INVALID) for every command (G2-pipeline-11, same reading as sbomkit_ci.sh).
    gate: exit 2 also without a run summary. On a soft build (SBOMKIT_GATE_HARD off) whose run allowed scanner-side
    ignores (run summary allow_scanner_ignores=1) 'gate' runs enforce_gate.py --mode soft and returns the code of the
    hard criteria (1 = unwaived breach, 2 = nothing verified or scan integrity failure; GATE_SOFT_BUILD line), because
    --mode hard refuses the allowed switch with exit 2 (G2-pipeline-06).
    Compatible with Windows PowerShell 5.1 (Jenkins 'powershell' step) and PowerShell 7.
#>
[CmdletBinding()]
param(
    # B4 (Jenkins-Nachlauf 2026-11-30): no ValidateSet/Mandatory - a binding error was exit 1 (and Mandatory prompts);
    # the command is checked below with the same line and exit 2 as sbomkit_ci.sh (case-sensitive like bash)
    [Parameter(Position = 0)]
    [string]$Command = '',
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArguments = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:KitCiCommands = @('generate', 'sign', 'sign-check', 'publish-check', 'deliver-sbom', 'publish-jfrog', 'upload-dtrack', 'gate')
$script:KitCiUsage = '<' + ($script:KitCiCommands -join '|') + '>'
if ($script:KitCiCommands -cnotcontains $Command) {
    [Console]::Error.WriteLine("ERROR: SBOMKIT_CI_USAGE: unknown command '$Command'; usage: $($script:KitCiUsage)")
    exit 2
}
if (@($ExtraArguments).Count -gt 0) {
    [Console]::Error.WriteLine("ERROR: SBOMKIT_CI_USAGE: unexpected argument(s) after '$Command'; usage: $($script:KitCiUsage)")
    exit 2
}

# CR-P04 / G2-pipeline-01/-04, same rules as Invoke-SbomPipeline.ps1 and sbomkit_ci.sh: PATH, PYTHON* variables, tool
# resolution, native argument passing; Python steps run through sbomkit_step.py.
# .NET only: a module cmdlet (Join-Path) would be resolved before SbomKitEnv.ps1 cleans PSModulePath
. ([System.IO.Path]::Combine($PSScriptRoot, 'SbomKitEnv.ps1'))
Initialize-SbomKitEnvironment

function Get-EnvOrDefault {
    param([string]$Name, [string]$Default = '')
    $v = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return $v.Trim()
}

# G2-pipeline-11: one reading for every switch, Get-SbomKitSwitchState (SbomKitEnv.ps1), the same as
# sbomkit_switch_state in sbomkit_env.sh (sbomkit_ci.sh, run_sbom_pipeline.sh): only ASCII white space is trimmed and
# only ASCII letters count; on = 1/true/yes/on, off = empty/0/false/no/off, anything else exit 2.
function Test-On {
    param([string]$Name)
    return ((Get-SbomKitSwitchState -Name $Name) -eq 'on')
}

$script:SwitchNames = @('SBOMKIT_GATE_HARD', 'SBOMKIT_ALLOW_SYFT_FALLBACK', 'SBOMKIT_ALLOW_PARTIAL', 'SBOMKIT_ALLOW_EMPTY',
    'SBOMKIT_ALLOW_NOTHING_AUDITED', 'SBOMKIT_ALLOW_UNCHECKED_CONTAINERS', 'SBOMKIT_ALLOW_SCANNER_IGNORES',
    'SBOMKIT_ALLOW_LEGACY_ABSENT', 'SBOMKIT_ALLOW_VS_SIDE_BY_SIDE', 'SBOMKIT_GRYPE_OFFLINE_DB', 'SBOMKIT_SKIP_GRYPE',
    'SBOMKIT_SCAN_GIT_IGNORED', 'SBOMKIT_NO_SDK_SCAN', 'SBOMKIT_SKIP_DELIVER_SBOM', 'SBOMKIT_ALLOW_NO_SCANS',
    'SBOMKIT_STRICT_PROJECT_PYTHON', 'SBOMKIT_ACCEPT_CARGO_INTERMEDIATES', 'SBOMKIT_NON_CODE_CHECK')
foreach ($switchName in $script:SwitchNames) {
    if ((Get-SbomKitSwitchState -Name $switchName) -eq 'invalid') {
        Write-SbomKitSwitchInvalid -Name $switchName
        exit 2
    }
}

$ScriptDir = $PSScriptRoot
$RepoRoot = Get-EnvOrDefault 'SBOMKIT_REPO_ROOT' '.'
$OutDir = Get-EnvOrDefault 'SBOMKIT_OUT_DIR' ([System.IO.Path]::Combine($RepoRoot, 'build_sbom'))
$Manifest = Get-EnvOrDefault 'SBOMKIT_MANIFEST' '.sbom/manifest.json'
# Empty = let the orchestrator decide (manifest mode: <repo>/dist; auto mode: detection). A fixed
# default 'dist' here was relative to the CWD instead of SBOMKIT_REPO_ROOT and disabled auto detection.
$DistDir = Get-EnvOrDefault 'SBOMKIT_DIST_DIR' ''
$ArtifactSetting = Get-EnvOrDefault 'SBOMKIT_ARTIFACT' 'auto'
# S21 (CR-P13): read raw (empty = generic), only A-Z lowered - the same reading as sbomkit_ci.sh ('Jenkins' was exit 2
# in bash and in both 'gate' steps); the orchestrator and enforce_gate.py decide whether the name is known
$CiName = [Environment]::GetEnvironmentVariable('SBOMKIT_CI')
if ([string]::IsNullOrEmpty($CiName)) { $CiName = 'generic' }
$CiName = ConvertTo-SbomKitAsciiLower -Value $CiName
$GateHard = Test-On -Name 'SBOMKIT_GATE_HARD'
$script:StepStarter = Join-Path $ScriptDir 'sbomkit_step.py'
Add-SbomKitForbiddenRoot -PathValue ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RepoRoot))

function Get-RunSummary {
    $file = Join-Path $OutDir 'sbom-run-summary.properties'
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Run summary '$file' not found; run 'generate' first."
    }
    $map = @{}
    foreach ($line in [System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $file).Path)) {
        $eq = $line.IndexOf('=')
        if ($eq -gt 0) { $map[$line.Substring(0, $eq).Trim()] = $line.Substring($eq + 1) }
    }
    return $map
}

function Get-SummaryValue {
    param([hashtable]$Summary, [string]$Key)
    if ($Summary.ContainsKey($Key)) { return [string]$Summary[$Key] }
    return ''
}

# S21: the not-found line names what this wrapper really checks (the pipelines' line in SbomKitEnv.ps1 also names
# <repo>/.venv and the configured interpreter, which this wrapper does not look at); same text as sbomkit_ci.sh
$script:KitCiPythonNotFoundLine = 'FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found (checked: python3, python and on Windows the py launcher; absolute PATH entries outside the repository under test only, WindowsApps stubs skipped; the run summary names no python_exe and SBOMKIT_PYTHON_BIN is unset); pass one with SBOMKIT_PYTHON_BIN'

# S97 (decision 2026-12-01): no usable interpreter is exit 2 with its line in every command; -Throw (sign-check) lets
# the caller add SIGN_REFUSED_CHECK_FAILED, as sbomkit_ci.sh does after the same line
# K7 (review 02.12.2026): the callers' catch tells this exception from any other one by its message
$script:NoStepPythonMessage = 'no usable Python interpreter (see the line above)'
function Stop-NoStepPython {
    param([string]$Line, [switch]$Throw)
    [Console]::Error.WriteLine($Line)
    if ($Throw) { throw $script:NoStepPythonMessage }
    exit 2
}

# SBOMKIT_PYTHON_BIN, resolved and probed: returns the interpreter or ends the step with exit 2 and a named line.
# B7 (S97 review part 2): 'generate' runs it before the orchestrator, so its line is the same as every other command's.
function Get-PythonFromPythonBin {
    param([switch]$Throw)
    $p = ConvertFrom-SbomKitMsysPath -PathValue (Get-EnvOrDefault 'SBOMKIT_PYTHON_BIN' '') -Label 'SBOMKIT_PYTHON_BIN'
    $r = Resolve-SbomKitTool -Name $p
    # R5: not found is unusable input, exit 2 with the same line as sbomkit_ci.sh (was throw, exit 1)
    if (-not $r) {
        Stop-NoStepPython "ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='$p' not found (a name is looked up on PATH outside the repository under test, a path is used as given)" -Throw:$Throw
    }
    $probe = Test-SbomKitPython -CandidatePath $r -StepStarter $script:StepStarter -Explicit
    if ($probe.Rc -eq 0) { return $r }
    if ($probe.Rc -eq 2) { Stop-NoStepPython $probe.TooOld -Throw:$Throw }
    Stop-NoStepPython "ERROR: FATAL_PYTHON_NOT_FOUND: SBOMKIT_PYTHON_BIN='$p' is not a working Python executable" -Throw:$Throw
}

function Get-StepPython {
    param([hashtable]$Summary, [switch]$Throw)
    $p = Get-SummaryValue $Summary 'python_exe'
    if ($p) {
        # S97 (decision 2026-12-01): the interpreter the run summary names must still be there and executable (a call
        # that cannot start threw: exit 1, or 2 on the gate step, with a localized message). Same line as sbomkit_ci.sh.
        $found = @(Get-Command -Name ([System.Management.Automation.WildcardPattern]::Escape($p)) -CommandType Application -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($found -and (Test-SbomKitIsWindows)) {
            # Windows opens any other file with its associated program: only PATHEXT extensions are programs
            $pathExt = @(([string]$env:PATHEXT).Split(';') | Where-Object { $_ })
            if ($pathExt.Count -eq 0) { $pathExt = @('.COM', '.EXE', '.BAT', '.CMD') }
            if ($pathExt -notcontains [System.IO.Path]::GetExtension([string]$found.Source)) { $found = $null }
        }
        if (-not $found) {
            Stop-NoStepPython "FATAL_PYTHON_NOT_FOUND: the interpreter the run summary names (python_exe='$p') is missing or not executable on this agent; nothing was run (run 'generate' on this agent again)" -Throw:$Throw
        }
        return $p
    }
    # F2/F4: SBOMKIT_PYTHON_BIN, else python3, python and on Windows the py launcher, each asked by the kit's starter
    # like in Invoke-SbomPipeline.ps1 (same order as sbomkit_ci.sh): older than Python 3.9 is FATAL_PYTHON_TOO_OLD,
    # none usable FATAL_PYTHON_NOT_FOUND, both exit 2.
    if (Get-EnvOrDefault 'SBOMKIT_PYTHON_BIN' '') { return (Get-PythonFromPythonBin -Throw:$Throw) }
    foreach ($n in @('python3', 'python')) {
        foreach ($cmd in @(Get-Command -Name $n -CommandType Application -All -ErrorAction SilentlyContinue)) {
            $src = [string]$cmd.Source
            if (-not (Test-SbomKitAbsolutePath -PathValue $src)) { continue }
            # R5: named like sbomkit_env.sh (sbomkit_resolve_tool_all) instead of skipped silently
            if (Test-SbomKitUnderForbiddenRoot -PathValue $src) {
                [Console]::Error.WriteLine("TOOL_IN_REPO_IGNORED: '$n' found at '$src' inside the repository under test; not used (pass the full path to use it)")
                continue
            }
            $probe = Test-SbomKitPython -CandidatePath $src -StepStarter $script:StepStarter
            if ($probe.Rc -eq 0) { return $src }
            if ($probe.Rc -eq 2) { Stop-NoStepPython $probe.TooOld -Throw:$Throw }
        }
    }
    if (Test-SbomKitIsWindows) {
        foreach ($cmd in @(Get-Command -Name 'py' -CommandType Application -All -ErrorAction SilentlyContinue)) {
            $src = [string]$cmd.Source
            if (-not (Test-SbomKitAbsolutePath -PathValue $src)) { continue }
            if (Test-SbomKitUnderForbiddenRoot -PathValue $src) {
                [Console]::Error.WriteLine("TOOL_IN_REPO_IGNORED: 'py' found at '$src' inside the repository under test; not used (pass the full path to use it)")
                continue
            }
            $probe = Test-SbomKitPython -CandidatePath $src -StepStarter $script:StepStarter
            # R1: the launcher itself runs the steps (the path it reports is in the ANSI code page under -I)
            if ($probe.Rc -eq 0) { return $src }
            if ($probe.Rc -eq 2) { Stop-NoStepPython $probe.TooOld -Throw:$Throw }
        }
    }
    Stop-NoStepPython $script:KitCiPythonNotFoundLine -Throw:$Throw
}

# Exit code of the last kit/native call. Functions never return values: their (and the called tools')
# output must flow into the CI log instead of being captured by an assignment.
$script:Rc = 1

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    # G2-pipeline-10: Windows PowerShell 5.1 passes '"', a trailing backslash and empty arguments unescaped
    $nativeArgs = Get-SbomKitNativeArguments -Exe $Exe -Arguments $Arguments
    $global:LASTEXITCODE = 0
    & $Exe @nativeArgs
    $script:Rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
}

# S08 (B5, 2026-11-30): a switch that does not apply on a hard gate is unusable input: exit 2 with one line per refused
# switch, before anything runs (was exit 1). Same line as sbomkit_ci.sh and both pipelines (tests/test_k2_gate.py).
function Stop-HardGateSwitches {
    if (-not $GateHard) { return }
    $refused = $false
    if (Test-On -Name 'SBOMKIT_ALLOW_PARTIAL') {
        [Console]::Error.WriteLine('ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_PARTIAL is not permitted on hard-gate (release) builds: an SBOM with missing ecosystems is incomplete (CI: SBOMKIT_ALLOW_PARTIAL=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run')
        $refused = $true
    }
    # Gegenpruefung 2026-11-29 B2: an allowed empty part was only a WARNING line on a release build
    if (Test-On -Name 'SBOMKIT_ALLOW_EMPTY') {
        [Console]::Error.WriteLine('ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_EMPTY is not permitted on hard-gate (release) builds: an SBOM with an empty ecosystem part is incomplete (CI: SBOMKIT_ALLOW_EMPTY=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run')
        $refused = $true
    }
    # the gate step (enforce_gate.py --mode hard) would answer exit 2 anyway; refused here before the pipeline runs
    if (Test-On -Name 'SBOMKIT_ALLOW_SCANNER_IGNORES') {
        [Console]::Error.WriteLine('ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: SBOMKIT_ALLOW_SCANNER_IGNORES is not permitted on hard-gate (release) builds: scanner-side ignores carry no kit ticket, approver or expiry (CI: SBOMKIT_ALLOW_SCANNER_IGNORES=1 with SBOMKIT_GATE_HARD=1); unusable input, nothing was run')
        $refused = $true
    }
    if ($refused) { exit 2 }
}

function Invoke-Generate {
    Stop-HardGateSwitches
    $p = @{
        RepoRoot = $RepoRoot; OutDir = $OutDir; Mode = 'soft'; CI = $CiName; Clean = $true; SkipSign = $true
    }
    if ($DistDir) { $p.DistDir = $DistDir }
    # S21 (CR-P08): a relative SBOMKIT_MANIFEST is relative to SBOMKIT_REPO_ROOT (same path text and rule as
    # sbomkit_ci.sh); a file found only relative to the working directory (the former reading) is exit 2
    if ($RepoRoot -ne '.' -and $Manifest -notmatch '^(?:/|[A-Za-z]:[\\/]|\\\\)') {
        $rootText = if ($RepoRoot.EndsWith('/')) { $RepoRoot.Substring(0, $RepoRoot.Length - 1) } else { $RepoRoot }
        $underRoot = "$rootText/$Manifest"
        if (-not (Test-Path -LiteralPath $underRoot -PathType Leaf) -and (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
            [Console]::Error.WriteLine("ERROR: SBOMKIT_MANIFEST_RELATIVE_TO_CWD: SBOMKIT_MANIFEST='$Manifest' is relative to SBOMKIT_REPO_ROOT='$RepoRoot' and does not exist there; a file of that name exists relative to the working directory only (former reading). Set SBOMKIT_MANIFEST relative to SBOMKIT_REPO_ROOT or as an absolute path; nothing was run")
            exit 2
        }
        $Manifest = $underRoot
    }
    if (Test-Path -LiteralPath $Manifest -PathType Leaf) {
        $p.ManifestPath = $Manifest
    } else {
        if ($GateHard) {
            throw "Hard-gate (release) build without committed manifest '$Manifest': auto mode is onboarding-only."
        }
        Write-Output "SBOMKIT: manifest '$Manifest' not found - onboarding auto mode (draft manifest, soft gate)"
        $p.Auto = $true
    }
    switch ($ArtifactSetting) {
        'auto' { $p.AutoDetectArtifacts = $true }
        'none' { }
        default { $p.Artifact = $ArtifactSetting }
    }
    $py = Get-EnvOrDefault 'SBOMKIT_PYTHON_BIN' ''
    if ($py) { $p.PythonExe = $py }
    if (Test-On -Name 'SBOMKIT_ALLOW_SYFT_FALLBACK') { $p.AllowSyftFallback = $true }
    if (Test-On -Name 'SBOMKIT_ALLOW_PARTIAL') { $p.AllowPartial = $true }
    # a generator part with 0 components: WARNING instead of exit 2 (default strict, also in auto mode; soft gate
    # only, counted and named in the run summary: empty_parts / empty_part_names; an empty kit-own fallback scan (S86,
    # WARNING FALLBACK_SCAN_EMPTY) is not counted there but has its own key fallback_scan_empty=1, next to
    # fallback_uncovered_roots, cargo_output_excluded and cargo_output_excluded_globs)
    if (Test-On -Name 'SBOMKIT_ALLOW_EMPTY') { $p.AllowEmpty = $true }
    if (Test-On -Name 'SBOMKIT_ALLOW_NOTHING_AUDITED') { $p.AllowNothingAudited = $true }
    if (Test-On -Name 'SBOMKIT_ALLOW_UNCHECKED_CONTAINERS') { $p.AllowUncheckedContainers = $true }
    if (Test-On -Name 'SBOMKIT_ALLOW_SCANNER_IGNORES') { $p.AllowScannerIgnores = $true }
    # legacy globs that select 0 files (legacy tree removed from the repository): permitted on a hard gate
    if (Test-On -Name 'SBOMKIT_ALLOW_LEGACY_ABSENT') { $p.AllowLegacyAbsent = $true }
    # B2 (Jenkins-Nachlauf 2026-11-30): toolchain pin options for mixed agents (VS 2022 + VS 2026); read raw (no
    # Unicode trim, same as bash), validated by the orchestrator (exit 2), used only when the pin check runs
    if (Test-On -Name 'SBOMKIT_ALLOW_VS_SIDE_BY_SIDE') { $p.AllowVS2026SideBySide = $true }
    $expectedToolset = [Environment]::GetEnvironmentVariable('SBOMKIT_EXPECTED_TOOLSET')
    if (-not [string]::IsNullOrEmpty($expectedToolset)) { $p.ExpectedToolset = @($expectedToolset) }
    if (Test-On -Name 'SBOMKIT_GRYPE_OFFLINE_DB') { $p.OfflineGrypeDb = $true }
    if (Test-On -Name 'SBOMKIT_SKIP_GRYPE') { $p.SkipGrype = $true }
    # review P2-6 (09.12.2026): decision 2.2 makes a soft gate without any scanner report exit 2; the opt-in and the
    # strict project Python check reach the pipeline from CI as well (same as sbomkit_ci.sh)
    if (Test-On -Name 'SBOMKIT_ALLOW_NO_SCANS') { $p.AllowNoScans = $true }
    if (Test-On -Name 'SBOMKIT_STRICT_PROJECT_PYTHON') { $p.StrictProjectPython = $true }
    # decision 09.12.2026 (night): the hard gate's explicit acceptance of unchecked Cargo intermediates of dist
    if (Test-On -Name 'SBOMKIT_ACCEPT_CARGO_INTERMEDIATES') { $p.AcceptCargoIntermediates = $true }
    # K2 (decision 09.12.2026, late night): the operator confirmation "no software components" (reason text) and the
    # accepted finding classes of the non-code check ('<class>=<reason>;...'); read raw like bash, checked downstream
    $ncConfirm = [Environment]::GetEnvironmentVariable('SBOMKIT_CONFIRM_NO_SOFTWARE_COMPONENTS')
    if (-not [string]::IsNullOrEmpty($ncConfirm)) { $p.ConfirmNoSoftwareComponents = $ncConfirm }
    $ncAccept = [Environment]::GetEnvironmentVariable('SBOMKIT_ACCEPT_NON_CODE_FINDINGS')
    if (-not [string]::IsNullOrEmpty($ncAccept)) { $p.AcceptNonCodeFinding = @($ncAccept) }
    # review 6 (10.12.2026): the non-code check is experimental and off unless switched on (same as sbomkit_ci.sh)
    $ncOn = Test-On -Name 'SBOMKIT_NON_CODE_CHECK'
    if ($ncOn) { $p.EnableNonCodeCheck = $true }
    if (-not [string]::IsNullOrEmpty($ncConfirm) -or -not [string]::IsNullOrEmpty($ncAccept) -or $ncOn) { $p.NonCodeInputFromCi = $true }
    # E3/E6 (decision 2026-12-02): the orchestrator's switches for git-ignored directories (auto mode) and the SDK check
    if (Test-On -Name 'SBOMKIT_SCAN_GIT_IGNORED') { $p.ScanGitIgnored = $true }
    if (Test-On -Name 'SBOMKIT_NO_SDK_SCAN') { $p.NoSdkScan = $true }
    # E4 follow-up (decision 2026-12-02): 7-Zip and its pin named on the pipeline (checked there before any kit step)
    $sevenZip = Get-EnvOrDefault 'SBOMKIT_7ZIP' ''
    if ($sevenZip) { $p.SevenZipBin = $sevenZip }
    $sevenZipSha = Get-EnvOrDefault 'SBOMKIT_7ZIP_SHA256' ''
    if ($sevenZipSha) { $p.SevenZipSha256 = $sevenZipSha }
    # build number (decision 2026-12-02): only SBOMKIT_BUILD_NUMBER, never the CI system's own number (the templates
    # set it on request, off by default); appended to the product version by the orchestrator (-BuildNumber)
    $buildNumber = Get-EnvOrDefault 'SBOMKIT_BUILD_NUMBER' ''
    if ($buildNumber) { $p.BuildNumber = $buildNumber }
    # E6: the delivery into <dist>/sbom is the 'deliver-sbom' step after 'sign' (this step does not sign)
    $p.SkipDeliverSbom = $true
    foreach ($spec in @(@('SBOMKIT_XRAY_JSON', 'XrayJson'), @('SBOMKIT_TRIVY_JSON', 'TrivyJson'),
                        @('SBOMKIT_BLACKDUCK_JSON', 'BlackDuckJson'), @('SBOMKIT_MEND_JSON', 'MendJson'))) {
        $v = Get-EnvOrDefault $spec[0] ''
        if ($v) { $p[$spec[1]] = $v }
    }
    $ipd = Get-EnvOrDefault 'SBOMKIT_INPUT_PARTS_DIR' ''
    if ($ipd) { $p.InputPartsDir = @($ipd) }
    # S10: read raw (no trim, same as bash and SBOMKIT_EXPECTED_TOOLSET); the orchestrator checks the names (exit 2)
    $noFixHard = [Environment]::GetEnvironmentVariable('SBOMKIT_NO_FIX_HARD')
    if (-not [string]::IsNullOrEmpty($noFixHard)) { $p.NoFixHard = @($noFixHard) }
    # B8 (Jenkins-Nachlauf 2026-11-30): same line as sbomkit_ci.sh
    $gateKind = if ($GateHard) { 'hard' } else { 'soft' }
    Write-Output "GENERATE_STEP_SCOPE: the orchestrator runs in soft mode without signing in this step: its Stage 3 lines (mode=soft, SOFT_WARN_*) are a preview and SKIP_SIGN is expected; the 'sign' step signs, the 'gate' step decides (gate=$gateKind)"
    $global:LASTEXITCODE = 0
    & (Join-Path $ScriptDir 'Invoke-SbomPipeline.ps1') @p
    $script:Rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    # B7 (S97 review part 2): a failed run with an SBOMKIT_PYTHON_BIN that is not usable gets the same named line as
    # every other command (exit 2); checked after the orchestrator (same order as sbomkit_ci.sh)
    if ($script:Rc -ne 0 -and (Get-EnvOrDefault 'SBOMKIT_PYTHON_BIN' '')) { $null = Get-PythonFromPythonBin }
}

# S97 (user decision 2026-12-01, variant A): an SBOM of a run whose policy gate ends with exit 2 is never signed or
# attested, also on a soft gate. The rule lives in sbom_run_state.py sign-check; same steps and lines as sign_gate_check
# in sbomkit_ci.sh. A refusal is 'exit 2' (never throw: that would be exit 1).
# N3: the SHA-256 the check bound for each file goes to the signer (-ExpectSha256), which hashes again before cosign.
$script:SignExpectSha256 = @()
$script:SignRunId = ''
$script:SignPy = ''
function Invoke-SignGateCheck {
    $summaryFile = Join-Path $OutDir 'sbom-run-summary.properties'
    if (-not (Test-Path -LiteralPath $summaryFile -PathType Leaf)) {
        [Console]::Error.WriteLine("ERROR: SIGN_REFUSED_NO_KIT_RUN: run summary '$summaryFile' not found: no kit run to sign (run 'generate' first); without a run there is no gate result, and a missing gate result is not a pass; nothing was signed or attested")
        exit 2
    }
    $resultFile = Join-Path $OutDir ".sbom-kit-sign-check.$PID"
    $bound = New-Object System.Collections.Generic.List[string]
    $checkRc = 1
    # N2 (review S97): a missing or unusable interpreter (a native call that cannot start throws) is a refusal with
    # the same line and exit code as in sbomkit_ci.sh, never exit 1
    try {
        if (Test-Path -LiteralPath $resultFile) { Remove-Item -LiteralPath $resultFile -Force }
        $s = Get-RunSummary
        $py = Get-StepPython $s -Throw
        $gateHardArg = if ($GateHard) { '1' } else { '0' }
        $checkArgs = @($script:StepStarter, (Join-Path $ScriptDir 'sbom_run_state.py'), 'sign-check', '--out-dir', $OutDir,
                       '--gate-hard', $gateHardArg, '--result-file', $resultFile)
        # '=' form: a value that starts with '-' stays a value
        $previousRunId = [Environment]::GetEnvironmentVariable('SBOMKIT_PREVIOUS_RUN_ID')
        if (-not [string]::IsNullOrEmpty($previousRunId)) { $checkArgs += @("--previous-run-id=$previousRunId") }
        Invoke-Native -Exe $py -Arguments $checkArgs
        $checkRc = $script:Rc
        if ($checkRc -eq 0 -and (Test-Path -LiteralPath $resultFile -PathType Leaf)) {
            # ASCII key=value lines written by sbom_run_state.py
            foreach ($line in [System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $resultFile).Path)) {
                if ($line -cmatch '\Asha256\.([^=]+)=([0-9a-f]{64})\z') {
                    $bound.Add([System.IO.Path]::GetFileName($Matches[1]) + '=' + $Matches[2])
                } elseif ($line -cmatch '\Arun_id=(.+)\z') {
                    $script:SignRunId = $Matches[1]
                }
            }
        }
        $script:SignPy = $py
    } catch {
        [Console]::Error.WriteLine("ERROR: SIGN_REFUSED_CHECK_FAILED: sbom_run_state.py sign-check could not run ($($_.Exception.Message)); nothing was signed or attested")
        exit 2
    } finally {
        if (Test-Path -LiteralPath $resultFile) { Remove-Item -LiteralPath $resultFile -Force -ErrorAction SilentlyContinue }
    }
    if ($checkRc -eq 0 -and $bound.Count -gt 0) {
        $script:SignExpectSha256 = [string[]]$bound.ToArray()
        return
    }
    if ($checkRc -ne 2) {
        [Console]::Error.WriteLine("ERROR: SIGN_REFUSED_CHECK_FAILED: sbom_run_state.py sign-check ended with exit $checkRc and $($bound.Count) bound file(s); nothing was signed or attested")
    }
    exit 2
}

# E1 (decision 2026-12-02): nothing is uploaded when the gate of the run ends with exit 2 - with or without a
# signature. Same steps and lines as publish_gate_check in sbomkit_ci.sh; a refusal is 'exit 2' (never throw).
function Invoke-PublishGateCheck {
    $summaryFile = Join-Path $OutDir 'sbom-run-summary.properties'
    if (-not (Test-Path -LiteralPath $summaryFile -PathType Leaf)) {
        [Console]::Error.WriteLine("ERROR: PUBLISH_REFUSED_NO_KIT_RUN: run summary '$summaryFile' not found: no kit run to upload (run 'generate' first); without a run there is no gate result, and a missing gate result is not a pass; nothing was uploaded")
        exit 2
    }
    $checkRc = 1
    try {
        $s = Get-RunSummary
        $py = Get-StepPython $s -Throw
        $gateHardArg = if ($GateHard) { '1' } else { '0' }
        $checkArgs = @($script:StepStarter, (Join-Path $ScriptDir 'sbom_run_state.py'), 'publish-check', '--out-dir', $OutDir,
                       '--gate-hard', $gateHardArg)
        # '=' form: a value that starts with '-' stays a value
        $previousRunId = [Environment]::GetEnvironmentVariable('SBOMKIT_PREVIOUS_RUN_ID')
        if (-not [string]::IsNullOrEmpty($previousRunId)) { $checkArgs += @("--previous-run-id=$previousRunId") }
        Invoke-Native -Exe $py -Arguments $checkArgs
        $checkRc = $script:Rc
    } catch {
        # K7 (review 02.12.2026): the real cause - no interpreter (its line is above), else the exception's message
        if ($_.Exception.Message -ceq $script:NoStepPythonMessage) {
            [Console]::Error.WriteLine("ERROR: PUBLISH_REFUSED_CHECK_FAILED: no usable Python interpreter for sbom_run_state.py publish-check (see the line above); nothing was uploaded")
        } else {
            [Console]::Error.WriteLine("ERROR: PUBLISH_REFUSED_CHECK_FAILED: sbom_run_state.py publish-check could not run ($($_.Exception.Message)); nothing was uploaded")
        }
        exit 2
    }
    if ($checkRc -eq 0) {
        $script:Rc = 0
        return
    }
    if ($checkRc -ne 2) {
        [Console]::Error.WriteLine("ERROR: PUBLISH_REFUSED_CHECK_FAILED: sbom_run_state.py publish-check ended with exit $checkRc; nothing was uploaded")
    }
    exit 2
}

# E6 (decision 2026-12-02): same steps, lines and codes as cmd_deliver_sbom in sbomkit_ci.sh; a refusal is 'exit 2'.
function Invoke-DeliverSbom {
    if (Test-On -Name 'SBOMKIT_SKIP_DELIVER_SBOM') {
        Write-Output 'SBOMKIT_DELIVER_SKIPPED: SBOMKIT_SKIP_DELIVER_SBOM is on; nothing was put into the delivery folder'
        $script:Rc = 0
        return
    }
    $summaryFile = Join-Path $OutDir 'sbom-run-summary.properties'
    if (-not (Test-Path -LiteralPath $summaryFile -PathType Leaf)) {
        [Console]::Error.WriteLine("ERROR: DELIVER_REFUSED_NO_KIT_RUN: run summary '$summaryFile' not found: no kit run to deliver (run 'generate' first); nothing was delivered")
        exit 2
    }
    $deliverRc = 1
    try {
        $s = Get-RunSummary
        $py = Get-StepPython $s -Throw
        $gateHardArg = if ($GateHard) { '1' } else { '0' }
        $deliverArgs = @($script:StepStarter, (Join-Path $ScriptDir 'sbom_run_state.py'), 'deliver', '--out-dir', $OutDir,
                         '--gate-hard', $gateHardArg)
        $previousRunId = [Environment]::GetEnvironmentVariable('SBOMKIT_PREVIOUS_RUN_ID')
        if (-not [string]::IsNullOrEmpty($previousRunId)) { $deliverArgs += @("--previous-run-id=$previousRunId") }
        $pubKey = [Environment]::GetEnvironmentVariable('COSIGN_PUBKEY')
        if (-not [string]::IsNullOrEmpty($pubKey) -and (Test-Path -LiteralPath $pubKey -PathType Leaf)) { $deliverArgs += @('--pubkey', $pubKey) }
        Invoke-Native -Exe $py -Arguments $deliverArgs
        $deliverRc = $script:Rc
    } catch {
        # K7 (review 02.12.2026): the real cause - no interpreter (its line is above), else the exception's message
        if ($_.Exception.Message -ceq $script:NoStepPythonMessage) {
            [Console]::Error.WriteLine("ERROR: DELIVER_REFUSED_CHECK_FAILED: no usable Python interpreter for sbom_run_state.py deliver (see the line above); nothing was delivered")
        } else {
            [Console]::Error.WriteLine("ERROR: DELIVER_REFUSED_CHECK_FAILED: sbom_run_state.py deliver could not run ($($_.Exception.Message)); nothing was delivered")
        }
        exit 2
    }
    if ($deliverRc -eq 0) {
        $script:Rc = 0
        return
    }
    if ($deliverRc -ne 2) {
        [Console]::Error.WriteLine("ERROR: DELIVER_FAILED: sbom_run_state.py deliver ended with exit $deliverRc")
    }
    exit 2
}

function Invoke-Sign {
    $key = Get-EnvOrDefault 'COSIGN_KEY' ''
    if (-not $key) { throw 'COSIGN_KEY is not set (bind the key credential into the environment).' }
    # S21: the same case-sensitive rule as Invoke-SbomSigning.ps1 and invoke_sbom_signing.sh (before: any '://')
    $isKms = $key -cmatch '^(?:awskms|gcpkms|azurekms|hashivault)://|^pkcs11:'
    if (-not $isKms -and [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('COSIGN_PASSWORD'))) {
        throw 'COSIGN_PASSWORD is not set.'
    }
    # S97: before the run summary is read for signing; a refusal ends this step with exit 2
    Invoke-SignGateCheck
    $s = Get-RunSummary
    $sbom = Get-SummaryValue $s 'sbom'
    if (-not (Test-Path -LiteralPath $sbom -PathType Leaf)) { throw "Product SBOM '$sbom' from run summary not found." }
    $p = @{ SbomPath = $sbom; OutDir = $OutDir; KeyPath = $key }
    # S14: every artifact of the run (artifact_count / artifact_1..N); a summary of an older kit has only 'artifact'
    $artCount = Get-SummaryValue $s 'artifact_count'
    $arts = New-Object System.Collections.Generic.List[string]
    if ($artCount -cmatch '\A[0-9]+\z') {
        for ($i = 1; $i -le [int]$artCount; $i++) {
            $artValue = Get-SummaryValue $s "artifact_$i"
            if (-not $artValue) { throw "Run summary names $artCount artifact(s) but artifact_$i is empty." }
            $arts.Add($artValue)
        }
    } else {
        $art = Get-SummaryValue $s 'artifact'
        if ($art) { $arts.Add($art) }
    }
    if ($arts.Count -gt 0) { $p.ArtifactPath = [string[]]$arts.ToArray() }
    # S20: VEX and gate report written by 'generate' are signed with the SBOM (<name>.sig next to them); same names as
    # both pipelines and verify_release_sbom.(sh|ps1)
    $companionFound = New-Object System.Collections.Generic.List[string]
    $companionNames = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('product.vex.json', 'product.cdx.vex.json', 'gate-report.json')) {
        $cp = Join-Path $OutDir $name
        if (Test-Path -LiteralPath $cp -PathType Leaf) { $companionFound.Add($cp); $companionNames.Add($name) }
    }
    $shownNames = if ($companionNames.Count -gt 0) { ': ' + ($companionNames -join ', ') } else { '' }
    Write-Output "SIGN_COMPANIONS: $($companionFound.Count) of 3 kit output file(s) found in '$OutDir' and signed with the SBOM$shownNames"
    if ($companionFound.Count -gt 0) { $p.CompanionPath = [string[]]$companionFound.ToArray() }
    $pub = Get-EnvOrDefault 'COSIGN_PUBKEY' ''
    if ($pub) { $p.PublicKeyPath = $pub }
    $p.ExpectSha256 = $script:SignExpectSha256
    # N-6 (S97 re-review): a failed signing call leaves no partial signatures, a run summary that says so
    # (sign_status=failed:<rc>) and a marker that matches the output directory; same steps as sbomkit_ci.sh
    $state = Join-Path $ScriptDir 'sbom_run_state.py'
    $snapshot = Join-Path $OutDir ".sbom-kit-sign-outputs.$PID"
    Invoke-Native -Exe $script:SignPy -Arguments @($script:StepStarter, $state, 'sign-outputs', '--out-dir', $OutDir, '--run-id', $script:SignRunId, '--snapshot', $snapshot)
    if ($script:Rc -ne 0) {
        Remove-SignSnapshot $snapshot
        [Console]::Error.WriteLine("ERROR: SBOMKIT_SIGN_FAILED: sbom_run_state.py sign-outputs --snapshot ended with exit $($script:Rc) (line above); nothing was signed or attested; the step ends with exit 2")
        $script:Rc = 2
        return
    }
    $failure = ''
    $global:LASTEXITCODE = 0
    try {
        & (Join-Path $ScriptDir 'Invoke-SbomSigning.ps1') @p
        $script:Rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } catch {
        # a terminating error of the signing script: exit 1 as before (the wrapper's own catch gave 1)
        $failure = $_.Exception.Message
        [Console]::Error.WriteLine("ERROR: $failure")
        $script:Rc = 1
    }
    if ($script:Rc -ne 0) {
        $signRc = $script:Rc
        # B2 (S97 review part 2): every step runs and says what it left behind; none is skipped because one failed
        Invoke-Native -Exe $script:SignPy -Arguments @($script:StepStarter, $state, 'sign-outputs', '--out-dir', $OutDir, '--run-id', $script:SignRunId, '--remove-since', $snapshot)
        $leftRc = $script:Rc
        Remove-SignSnapshot $snapshot
        Invoke-Native -Exe $script:SignPy -Arguments @($script:StepStarter, $state, 'summary', '--merge', '--out-dir', $OutDir, '--set', 'signed=0', '--set', "sign_status=failed:$signRc")
        $mergeRc = $script:Rc
        Invoke-Native -Exe $script:SignPy -Arguments @($script:StepStarter, $state, 'finish', '--amend', '--out-dir', $OutDir, '--run-id', $script:SignRunId)
        $amendRc = $script:Rc
        $removedText = 'the signatures this call wrote were removed'
        if ($leftRc -ne 0) {
            $removedText = "NOT all signatures this call wrote could be removed (sign-outputs exit $leftRc, line above: delete them before anything is published)"
        }
        if ($mergeRc -ne 0 -or $amendRc -ne 0) {
            $removedText += "; the run summary or run marker could not be updated (summary exit $mergeRc, amend exit $amendRc)"
        }
        [Console]::Error.WriteLine("ERROR: SBOMKIT_SIGN_FAILED: signing ended with exit $signRc (see its output above); $removedText; the run summary says sign_status=failed:$signRc; the step ends with exit $signRc")
        $script:Rc = $signRc
        return
    }
    Remove-SignSnapshot $snapshot
    # B5 (S97 review part 2): a successful sign is recorded like the orchestrators record it - the run summary says
    # signed=1 and the run marker takes the signatures in (the next run treats them as this run's outputs, a second
    # sign-check still passes); same steps as sbomkit_ci.sh
    Invoke-Native -Exe $script:SignPy -Arguments @($script:StepStarter, $state, 'summary', '--merge', '--out-dir', $OutDir, '--set', 'signed=1', '--set', 'sign_status=signed', '--set', 'sign_partial_left=')
    $mergeRc = $script:Rc
    Invoke-Native -Exe $script:SignPy -Arguments @($script:StepStarter, $state, 'finish', '--amend', '--out-dir', $OutDir, '--run-id', $script:SignRunId)
    $amendRc = $script:Rc
    if ($mergeRc -ne 0 -or $amendRc -ne 0) {
        [Console]::Error.WriteLine("ERROR: SBOMKIT_SIGN_RECORD_FAILED: the SBOM was signed, but the run summary or run marker could not be updated (summary exit $mergeRc, amend exit $amendRc, line above); the step ends with exit 2")
        $script:Rc = 2
        return
    }
    $script:Rc = 0
}

function Remove-SignSnapshot([string]$Path) {
    try {
        if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop }
    } catch {
        [Console]::Error.WriteLine("WARNING: the signing snapshot '$Path' could not be removed: $($_.Exception.Message)")
    }
}

function Invoke-PublishJfrog {
    foreach ($n in @('JF_URL', 'JF_ACCESS_TOKEN', 'SBOMKIT_JF_TARGET')) {
        if (-not (Get-EnvOrDefault $n '')) { throw "$n is not set." }
    }
    $jf = Resolve-SbomKitTool -Name 'jf'
    if (-not $jf) { throw "JFrog CLI 'jf' not found on PATH (outside the repository under test)." }
    # E1: before anything is uploaded (gate exit 2, no gate result of this run: exit 2, nothing uploaded)
    Invoke-PublishGateCheck
    [Environment]::SetEnvironmentVariable('CI', 'true', 'Process')
    [Environment]::SetEnvironmentVariable('JFROG_CLI_OFFER_CONFIG', 'false', 'Process')
    [Environment]::SetEnvironmentVariable('JFROG_CLI_AVOID_NEW_VERSION_WARNING', 'true', 'Process')
    $s = Get-RunSummary
    $target = (Get-EnvOrDefault 'SBOMKIT_JF_TARGET' '').TrimEnd('/') + '/' + (Get-EnvOrDefault 'SBOMKIT_BUILD_ID' 'local') + '/'
    $props = "sbom.spec=1.6;sbom.product=$(Get-SummaryValue $s 'product_name');sbom.version=$(Get-SummaryValue $s 'product_version')"
    # user decision 2026-12-02: only the files of this run (sbom_run_state.py upload-files, one place for both wrappers);
    # any other matching file is named (PUBLISH_SKIPPED_FOREIGN) and left out. Same lines as sbomkit_ci.sh.
    $listFile = Join-Path $OutDir ".sbom-kit-upload.$PID"
    if (Test-Path -LiteralPath $listFile) { Remove-Item -LiteralPath $listFile -Force }
    Invoke-Native -Exe (Get-StepPython $s) -Arguments @($script:StepStarter, (Join-Path $ScriptDir 'sbom_run_state.py'),
        'upload-files', '--out-dir', $OutDir, '--result-file', $listFile)
    if ($script:Rc -ne 0) {
        if (Test-Path -LiteralPath $listFile) { Remove-Item -LiteralPath $listFile -Force }
        exit 2
    }
    $files = @()
    foreach ($line in [System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $listFile).Path)) {
        if ($line -cmatch '\Afile=(.+)\z') { $files += Get-Item -LiteralPath (Join-Path $OutDir $Matches[1]) }
    }
    Remove-Item -LiteralPath $listFile -Force
    if ($files.Count -eq 0) { throw "nothing to upload in '$OutDir'" }
    foreach ($f in $files) {
        Invoke-Native -Exe $jf -Arguments @('rt', 'u', $f.FullName, $target, '--flat=true', '--fail-no-op=true', "--target-props=$props")
        if ($script:Rc -ne 0) { return }
    }
    Write-Output "SBOMKIT_UPLOADED: $($files.Count) file(s) to $target"
    $script:Rc = 0
}

function Invoke-UploadDtrack {
    $dtUrl = Get-EnvOrDefault 'SBOMKIT_DT_URL' ''
    if (-not $dtUrl) { throw 'SBOMKIT_DT_URL is not set.' }
    if ([string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('DT_API_KEY'))) {
        throw 'DT_API_KEY is not set (bind the API key credential into the environment).'
    }
    # E1: before anything is uploaded (gate exit 2, no gate result of this run: exit 2, nothing uploaded)
    Invoke-PublishGateCheck
    $s = Get-RunSummary
    $a = @($script:StepStarter, (Join-Path $ScriptDir 'upload_dependency_track.py'), '--sbom', (Get-SummaryValue $s 'sbom'),
           '--project-name', (Get-SummaryValue $s 'product_name'), '--project-version', (Get-SummaryValue $s 'product_version'),
           '--dt-url', $dtUrl, '--api-key-env', 'DT_API_KEY', '--wait')
    $vex = Join-Path $OutDir 'product.cdx.vex.json'
    if (Test-Path -LiteralPath $vex -PathType Leaf) { $a += @('--vex', $vex) }
    Invoke-Native -Exe (Get-StepPython $s) -Arguments $a
}

function Invoke-Gate {
    $s = Get-RunSummary
    $report = Join-Path $OutDir 'gate-report.json'
    $py = Get-StepPython $s
    if (-not $GateHard -and (Get-SummaryValue $s 'allow_scanner_ignores') -eq '1') {
        # G2-pipeline-06: --mode hard refuses an allowed SBOMKIT_ALLOW_SCANNER_IGNORES with exit 2 (never green in the
        # templates); a soft build evaluates the hard criteria with --mode soft and maps its verdict onto the same codes
        $nativeArgs = Get-SbomKitNativeArguments -Exe $py -Arguments @($script:StepStarter, (Join-Path $ScriptDir 'enforce_gate.py'), '--report', $report, '--mode', 'soft', '--ci', $CiName)
        $lines = New-Object System.Collections.Generic.List[string]
        $global:LASTEXITCODE = 0
        & $py @nativeArgs | ForEach-Object {
            $line = [string]$_
            $lines.Add($line)
            $line
        }
        $rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
        if ($rc -eq 0) {
            if (@($lines | Where-Object { $_ -match '^(SOFT_WARN_SCAN_FAILED|SOFT_WARN_NOTHING_VERIFIED):' }).Count -gt 0) {
                $rc = 2
            } elseif (@($lines | Where-Object { $_ -match '^SOFT_WARN_BREACHES:' }).Count -gt 0) {
                $rc = 1
            }
        }
        Write-Output "GATE_SOFT_BUILD: SBOMKIT_GATE_HARD is off and the run allowed scanner-side ignores (allow_scanner_ignores=1); enforce_gate.py --mode soft, exit code of the hard criteria: $rc"
        $script:Rc = $rc
    } else {
        Invoke-Native -Exe $py -Arguments @($script:StepStarter, (Join-Path $ScriptDir 'enforce_gate.py'), '--report', $report, '--mode', 'hard', '--ci', $CiName)
    }
    # S97 (decision 2026-12-01): enforce_gate.py ends with 0, 1 or 2; any other code is no gate result (same rule and
    # line as sbomkit_ci.sh)
    if ($script:Rc -lt 0 -or $script:Rc -gt 2) {
        [Console]::Error.WriteLine("FATAL_GATE_CRASHED: enforce_gate.py ended with exit $($script:Rc) (no gate result: 0 = pass, 1 = unwaived breach, 2 = nothing verified); the gate step ends with exit 2")
        $script:Rc = 2
    }
}

try {
    switch ($Command) {
        'generate' { Invoke-Generate }
        'sign' { Invoke-Sign }
        'sign-check' { Invoke-SignGateCheck; $script:Rc = 0 }
        'publish-check' { Invoke-PublishGateCheck; $script:Rc = 0 }
        'deliver-sbom' { Invoke-DeliverSbom }
        'publish-jfrog' { Invoke-PublishJfrog }
        'upload-dtrack' { Invoke-UploadDtrack }
        'gate' { Invoke-Gate }
    }
} catch {
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    $script:Rc = if ($Command -eq 'gate') { 2 } else { 1 }
}
exit $script:Rc
