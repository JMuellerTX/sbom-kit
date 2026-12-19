<#
.SYNOPSIS
    End-to-end Stages 0->1->2->3 SBOM pipeline orchestrator for Windows/cross-platform CI agents.
.DESCRIPTION
    Exit 2 for an unusable input: unknown argument, unknown -Mode/-CI, missing repository root, manifest or artifact
    (same codes as run_sbom_pipeline.sh; a parameter given without its value is a binding error of PowerShell itself,
    exit 1, before this script runs). Environment: SBOM_EXTRA_EXCLUDE_GLOBS from the caller is ignored
    (SBOM_EXTRA_EXCLUDE_GLOBS_IGNORED; exclusions belong in the manifest's exclude_paths); PYTHONPATH, PYTHONINSPECT,
    PYTHONSTARTUP, PYTHONBREAKPOINT, a relative PYTHONUSERBASE/PYTHONHOME and empty or relative PATH entries are not
    passed to the steps (<NAME>_IGNORED, see SbomKitEnv.ps1). The interpreter is named in PYTHON_SELECTED.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$RepoRoot = '.',
    [string]$ManifestPath = '',
    [string]$OutDir = '',
    [string]$DistDir = '',
    # soft|hard; checked below (exit 2), not by ValidateSet (a binding error would be exit 1)
    [string]$Mode = 'soft',
    # generic, auto, jenkins, teamcity, github(-actions), gitlab(-ci), azure(-devops), circleci, bitbucket(-pipelines)
    [string]$CI = 'generic',
    [switch]$Auto,
    [switch]$AutoDetectArtifacts,
    [switch]$OfflineGrypeDb,
    [Alias('SkipSigning')][switch]$SkipSign,
    [switch]$SkipGrype,
    [switch]$AllowNoScans,
    [switch]$AllowPartial,
    # Pass --allow-empty to generate_subsystem_sboms.py: a generator part with 0 components is a WARNING
    # instead of exit 2 (FATAL_NOTHING_VERIFIED); and to ingest_upstream_sboms.py: -StagingDir without any staged
    # package writes an empty upstream part instead of exit 2. Default strict, also in -Auto. CI: SBOMKIT_ALLOW_EMPTY=1.
    [switch]$AllowEmpty,
    # Pass --allow-nothing-audited to audit_build_findings.py: a repository without a readable CI/build file is a
    # WARNING instead of exit 2. Audit findings are advisory (not part of the gate). CI: SBOMKIT_ALLOW_NOTHING_AUDITED=1.
    [switch]$AllowNothingAudited,
    # E3: auto mode keeps the git-ignored directories of the top two levels in the scans (default: excluded except
    # output/distribution/dependency directories, tracked content and build references; GIT_IGNORED_DIR_* lines).
    [switch]$ScanGitIgnored,
    # E6: do not check the SDK/package folders (dependencies/, third_party/, vendor/, packages/, ...) for a supplier
    # SBOM (default on in both modes when no -StagingDir is given; run summary sdk_scan; status file sbom_status.json).
    [switch]$NoSdkScan,
    # Build number appended to the version read from product.version_source (form: product.version_build_format,
    # default '{version}.{build}', named); ASCII letters/digits/'.', at most 32 characters (BUILD_NUMBER_INVALID).
    [string]$BuildNumber,
    # Pass --allow-unchecked-containers to verify_ship_hygiene.py: a container it cannot open (msi, 7z, rar, cab, ...)
    # is named per file instead of exit 2; not refused on a hard gate. CI: SBOMKIT_ALLOW_UNCHECKED_CONTAINERS=1.
    [switch]$AllowUncheckedContainers,
    # Pass --allow-scanner-ignores to evaluate_gate.py: scanner-side ignores without a kit waiver become advisory;
    # enforce_gate.py refuses such a report on a hard gate (exit 2). CI: SBOMKIT_ALLOW_SCANNER_IGNORES=1.
    [switch]$AllowScannerIgnores,
    # Pass --allow-legacy-absent to verify_ship_hygiene.py: legacy globs of the manifest that select 0 files in the
    # repository (legacy tree removed) are a WARNING instead of exit 2; the dist paths are still compared against them.
    # Permitted on a hard gate. Also SBOMKIT_ALLOW_LEGACY_ABSENT=1 (read here with the strict switch reading: an unknown
    # value is exit 2; the step never reads it). Run summary: allow_legacy_absent, legacy_absent.
    [switch]$AllowLegacyAbsent,
    # Toolchain pin check (Assert-ToolchainPin.ps1, after the manifest validation): -EnforceToolchainPin or
    # toolchain_pin.enforce=true in the manifest requests it, -SkipToolchainPin skips it (TOOLCHAIN_PIN_SKIPPED).
    # Run summary: toolchain_pin = checked / skipped / not_requested. Same switches in run_sbom_pipeline.sh.
    [switch]$SkipToolchainPin,
    [switch]$EnforceToolchainPin,
    [switch]$SkipSubsystemSbom,
    [switch]$AllowSyftFallback,
    [switch]$AllowMissingOrbit,
    # B2 (Jenkins-Nachlauf 2026-11-30): passed to Assert-ToolchainPin.ps1 when the pin check runs (agent with VS 2022 and
    # VS 2026 side by side; an active 14.5x compiler under a v143 expectation still fails). Toolset names: comma-separated,
    # an ASCII letter or digit, then letters, digits, '.', '_', '+', '-' (at most 64 each), otherwise exit 2. Same options
    # in run_sbom_pipeline.sh (--allow-vs2026-side-by-side, --expected-toolset); CI: SBOMKIT_ALLOW_VS_SIDE_BY_SIDE,
    # SBOMKIT_EXPECTED_TOOLSET (Invoke-SbomKitCi.ps1).
    [switch]$AllowVS2026SideBySide,
    [string[]]$ExpectedToolset = @(),
    [Alias('CosignKey')][string]$Key = '',
    [string]$PubKey = '',
    [switch]$AllowRekorTlog,
    # E6 (decisions 2026-12-02): do not put the product SBOM into the distribution directory. Default (manifest mode):
    # after gate and signing it goes to <dist>/sbom/<product>.cdx.json (with its .sig, the attestations of shipped files
    # and, with -PubKey, <product>.cdx.json.pubkey.sha256); never on gate exit 2, never in auto mode; a file in the way
    # is moved to <out-dir>/.sbomkit-archive, never deleted (sbom_run_state.py deliver; same option in run_sbom_pipeline.sh: --skip-deliver-sbom;
    # CI: SBOMKIT_SKIP_DELIVER_SBOM and the 'deliver-sbom' step)
    [switch]$SkipDeliverSbom,
    # S14 (F7): several artifacts as a PowerShell array (-Artifact a.whl, b.tar.gz), used in the given order; an element
    # that is no file but contains a comma is read as a comma-separated list (powershell -File passes '-Artifact a,b'
    # as one value; ARTIFACT_LIST_SPLIT). Same rule as run_sbom_pipeline.sh --artifact (repeatable).
    [string[]]$Artifact = @(),
    [string]$XrayJson = '',
    [string]$BlackDuckJson = '',
    [string]$TrivyJson = '',
    [string]$MendJson = '',
    # S10: with only_fixed_for_hard_gate=true, findings of these scanners at a failing severity without a fixed version
    # count as hard breaches (grype, xray, blackduck, trivy, mend; comma-separated; joined with the manifest's
    # policy.no_fix_hard_scanners); unknown name = exit 2 (NO_FIX_HARD_INVALID). CI: SBOMKIT_NO_FIX_HARD.
    [string[]]$NoFixHard = @(),
    [string]$SyftBin = 'syft',
    # E4 follow-up (decision 2026-12-02): 7-Zip for the msi/cab containers of the ship hygiene and its optional sha256 pin;
    # checked before any kit step (FATAL_SEVENZIP_BIN_UNUSABLE, exit 2); default SBOMKIT_7ZIP / SBOMKIT_7ZIP_SHA256.
    # Same options in run_sbom_pipeline.sh (--sevenzip-bin, --sevenzip-sha256).
    [string]$SevenZipBin = '',
    [string]$SevenZipSha256 = '',
    [string]$CdxgenBin = 'cdxgen',
    [string]$CyclonedxBin = 'cyclonedx-cli',
    [string]$GrypeBin = 'grype',
    [string]$CosignBin = 'cosign',
    [string]$FailOn = 'high',
    [string]$PythonExe = '',
    # S07 / K1: in -Auto mode with the auto manifest a project Python mismatch is advisory, unless -StrictProjectPython
    [switch]$StrictProjectPython,
    # K2 (decision 09.12.2026, night): the operator confirms "no software components" with a reason; needed with a
    # manifest and on the hard gate, never enough alone (non_code_check.py must pass). Same as bash.
    [string]$ConfirmNoSoftwareComponents = $null,
    # decision 09.12.2026 (late night): K2 findings of an acceptable class (legacy_office, fonts, os_metadata,
    # data_config, pdf),
    # '<class>=<reason>';
    # counted and named, never silent. Same as bash --accept-non-code-finding.
    [string[]]$AcceptNonCodeFinding = @(),
    # review 3, N4: set by the CI wrapper: confirmation/acceptance come from CI variables (named in every output)
    [switch]$NonCodeInputFromCi,
    # review 6 (10.12.2026): K2 is experimental - not a guarantee - and off unless switched on (also CI
    # SBOMKIT_NON_CODE_CHECK=1 or non_code_check.enabled = true in a manifest OUTSIDE the repository - review 7: not the
    # repository's own manifest). Off: the check does not run and a repository without components takes the normal
    # path (0 components: exit 2). Same as bash --enable-non-code-check.
    [switch]$EnableNonCodeCheck,
    # decision 09.12.2026 (night): a hard gate accepts files in Cargo intermediate directories of dist as "not checked"
    # only with this switch (a soft gate accepts them on its own as soft_gate_default, which the hard gate step refuses).
    # Same as bash.
    [switch]$AcceptCargoIntermediates,
    [string[]]$StagingDir = @(),
    [string[]]$UpstreamSbomDir = @(),
    # Remove all kit-owned outputs in -OutDir before the run (recommended in CI).
    [switch]$Clean,
    # Upstream *.cdx.json parts (e.g. TeamCity Stage 1a hand-off) copied into parts/ after cleanup.
    [string[]]$InputPartsDir = @(),
    # anything not bound to a parameter above: exit 2 (an unknown argument must not be ignored)
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$UnexpectedArguments = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot

# P2 #5: capture caller's process environment before Initialize-SbomKitEnvironment and restore it in finally.
# .NET and language only, and before the dot-source below: Initialize-SbomKitEnvironment follows the dot-source
# directly (no module cmdlet before SbomKitEnv.ps1 cleans PSModulePath; tests/test_nach2_int3a.py binds this).
$script:SavedProcessEnv = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($sbomkitSavedVar in @(
    'PATH', 'PSModulePath', 'SBOM_EXTRA_EXCLUDE_GLOBS', 'PYTHONIOENCODING',
    'NoDefaultCurrentDirectoryInExePath', 'SBOMKIT_ALLOW_LEGACY_ABSENT',
    'SBOMKIT_7ZIP', 'SBOMKIT_7ZIP_SHA256'
)) {
    $script:SavedProcessEnv[$sbomkitSavedVar] = [Environment]::GetEnvironmentVariable($sbomkitSavedVar, 'Process')
}

try {
# PATH, PYTHON* variables, tool resolution, native argument passing: one rule set with Invoke-SbomKitCi.ps1 and the
# Bash scripts (G2-pipeline-01/-04/-10)
# .NET only: a module cmdlet (Join-Path) would be resolved before SbomKitEnv.ps1 cleans PSModulePath
. ([System.IO.Path]::Combine($ScriptDir, 'SbomKitEnv.ps1'))
Initialize-SbomKitEnvironment

function Stop-UsageError {
    param([string]$Message)
    [Console]::Error.WriteLine("ERROR: $Message")
    exit 2
}

if (@($UnexpectedArguments).Count -gt 0) {
    Stop-UsageError "Unknown argument(s): $(@($UnexpectedArguments) -join ' ')"
}
if (@('soft', 'hard') -notcontains $Mode) {
    Stop-UsageError "-Mode must be 'soft' or 'hard', got '$Mode'."
}
# Build number (02.12.2026): checked before any kit step with the rule of sbom_common.build_number_problem (bound by
# tests/test_build_number.py); product_meta.py appends it to the version read from product.version_source
$buildNumberSet = $PSBoundParameters.ContainsKey('BuildNumber')
if ($buildNumberSet) {
    if ($null -eq $BuildNumber -or $BuildNumber.Length -gt 32 -or $BuildNumber -cnotmatch '\A[0-9A-Za-z]([0-9A-Za-z.]*[0-9A-Za-z])?\z' -or $BuildNumber.Contains('..')) {
        Stop-UsageError "BUILD_NUMBER_INVALID: -BuildNumber '$BuildNumber' is no usable build number (ASCII letters, digits and '.', starting and ending with a letter or digit, no '..', at most 32 characters); unusable input, nothing was run"
    }
}

# S08 (B5, 2026-11-30): a switch that does not apply on a hard gate is unusable input: exit 2 before anything runs, one
# line per refused switch. Same line as run_sbom_pipeline.sh, sbomkit_ci.sh and Invoke-SbomKitCi.ps1 (bound by
# tests/test_k2_gate.py).
if ($Mode -eq 'hard') {
    $hardGateRefused = $false
    foreach ($refusal in @(
        @{ On = $AllowPartial.IsPresent; Var = 'SBOMKIT_ALLOW_PARTIAL'; Flags = '--allow-partial / -AllowPartial'; Why = 'an SBOM with missing ecosystems is incomplete' },
        @{ On = $AllowEmpty.IsPresent; Var = 'SBOMKIT_ALLOW_EMPTY'; Flags = '--allow-empty / -AllowEmpty'; Why = 'an SBOM with an empty ecosystem part is incomplete' },
        @{ On = $AllowScannerIgnores.IsPresent; Var = 'SBOMKIT_ALLOW_SCANNER_IGNORES'; Flags = '--allow-scanner-ignores / -AllowScannerIgnores'; Why = 'scanner-side ignores carry no kit ticket, approver or expiry' }
    )) {
        if ($refusal.On) {
            [Console]::Error.WriteLine("ERROR: SBOMKIT_HARD_GATE_SWITCH_REFUSED: $($refusal.Var) is not permitted on hard-gate (release) builds: $($refusal.Why) (pipeline: $($refusal.Flags) with --mode hard / -Mode hard); unusable input, nothing was run")
            $hardGateRefused = $true
        }
    }
    if ($hardGateRefused) { exit 2 }
}

# S10 (2026-11-30): scanner names for evaluate_gate.py --no-fix-hard, comma-separated, each exactly one of the list
# (same list and line as run_sbom_pipeline.sh and evaluate_gate.KNOWN_SCANNERS); anything else is exit 2
$script:NoFixHardScanners = @('grype', 'xray', 'blackduck', 'trivy', 'mend')
$noFixHardGiven = $PSBoundParameters.ContainsKey('NoFixHard')
$noFixHardText = (@($NoFixHard) | ForEach-Object { [string]$_ }) -join ','
if ($noFixHardGiven) {
    foreach ($noFixItem in $noFixHardText.Split(',')) {
        if ($script:NoFixHardScanners -cnotcontains $noFixItem) {
            Stop-UsageError "NO_FIX_HARD_INVALID: --no-fix-hard / -NoFixHard / SBOMKIT_NO_FIX_HARD '$noFixHardText' is not a usable scanner list (comma-separated, each one of: grype, xray, blackduck, trivy, mend); unusable input, nothing was run"
        }
    }
}

# B2: one comma-separated list (as run_sbom_pipeline.sh passes it); '\z', not '$' (which also matches before a final
# newline); -cmatch with explicit ASCII ranges (ordinal in .NET)
$pinToolsetGiven = $PSBoundParameters.ContainsKey('ExpectedToolset')
$pinToolsetText = (@($ExpectedToolset) | ForEach-Object { [string]$_ }) -join ','
$pinToolsetItems = @()
if ($pinToolsetGiven) {
    $pinToolsetItems = @($pinToolsetText.Split(','))
    foreach ($pinToolsetItem in $pinToolsetItems) {
        if ($pinToolsetItem -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\z') {
            Stop-UsageError "-ExpectedToolset '$pinToolsetText' is not a usable toolset list (comma-separated names: an ASCII letter or digit, then letters, digits, '.', '_', '+', '-'; at most 64 characters each)."
        }
    }
}
$pinOptionsText = ''
if ($AllowVS2026SideBySide) { $pinOptionsText = '-AllowVS2026SideBySide' }
if ($pinToolsetItems.Count -gt 0) { $pinOptionsText = ("$pinOptionsText -ExpectedToolset " + ($pinToolsetItems -join ',')).Trim() }
$knownCI = @('generic', 'auto', 'jenkins', 'teamcity', 'github', 'github-actions', 'gitlab', 'gitlab-ci', 'azure',
             'azure-devops', 'circleci', 'bitbucket', 'bitbucket-pipelines')
# S21 (CR-P13): only A-Z lowered and compared ordinally - the reading of run_sbom_pipeline.sh and both CI wrappers
# (-notcontains compared culture-aware: the Kelvin sign U+212A counted as 'k', bash refused it)
$CI = ConvertTo-SbomKitAsciiLower -Value $CI
if ($knownCI -cnotcontains $CI) {
    Stop-UsageError "-CI must be one of $($knownCI -join ', '); got '$CI'."
}

# G2-hygiene-06: verify_ship_hygiene.py also reads SBOMKIT_ALLOW_LEGACY_ABSENT itself (leniently: an unknown value was
# silently 'off'). The pipeline reads it with the strict switch reading (unknown value exit 2), turns it into
# --allow-legacy-absent and records it in the run summary; the step never sees the variable, so it cannot act past the
# summary. Same rule as run_sbom_pipeline.sh.
$legacyAbsentEnvState = Get-SbomKitSwitchState -Name 'SBOMKIT_ALLOW_LEGACY_ABSENT'
if ($legacyAbsentEnvState -eq 'invalid') {
    Write-SbomKitSwitchInvalid -Name 'SBOMKIT_ALLOW_LEGACY_ABSENT'
    exit 2
}
$effectiveAllowLegacyAbsent = $AllowLegacyAbsent.IsPresent
if ($legacyAbsentEnvState -eq 'on' -and -not $effectiveAllowLegacyAbsent) {
    $effectiveAllowLegacyAbsent = $true
    Write-Output "ALLOW_LEGACY_ABSENT: SBOMKIT_ALLOW_LEGACY_ABSENT='$([Environment]::GetEnvironmentVariable('SBOMKIT_ALLOW_LEGACY_ABSENT'))' from the environment, passed on as --allow-legacy-absent (run summary: allow_legacy_absent=1)"
}
[Environment]::SetEnvironmentVariable('SBOMKIT_ALLOW_LEGACY_ABSENT', [NullString]::Value, 'Process')

# Kit steps print paths and product values. On Windows Python encodes its pipes as cp1252 and a step fails on a
# character outside it (e.g. a repository path with 'L with stroke'): UTF-8 unless the caller chose an encoding
# (Gegenpruefung 2026-11-29, B1; same default as run_sbom_pipeline.sh). Values this script reads back from a step
# (product_meta.py, pipeline_helpers.py) are ASCII only, so the console code page used to decode the pipe does not
# matter.
if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('PYTHONIOENCODING'))) {
    [Environment]::SetEnvironmentVariable('PYTHONIOENCODING', 'utf-8', 'Process')
}
# CR-P04 / G2-pipeline-04: every Python step runs as a script file of this kit through sbomkit_step.py (never
# 'python -c' or stdin). 'python script.py' alone is not enough: from 260 characters of script path on Windows
# sys.path[0] is '' (the working directory, the scanned foreign repository); the starter removes the working directory
# from sys.path before any other import. PYTHONPATH and the other PYTHON* variables that run code from elsewhere were
# dropped by Initialize-SbomKitEnvironment. Not 'python -I/-E' (they also drop PYTHONIOENCODING/PYTHONUTF8) and not
# '-P' (Python 3.11+; the kit supports 3.9). Same rule as run_sbom_pipeline.sh.
$script:StepStarter = Join-Path $ScriptDir 'sbomkit_step.py'
$script:KitPythonExe = ''

# Candidates for a Python name without a directory part: PATH only (absolute entries, never inside the repository
# under test), in PATH order. G2-pipeline-05: a bare 'python.exe' used to be tested with Test-Path relative to the
# working directory first, so <repo>\python.exe won.
function Get-PythonCandidatesOnPath {
    param([string]$Name)
    $result = New-Object System.Collections.Generic.List[string]
    foreach ($c in @(Get-Command -Name $Name -CommandType Application -All -ErrorAction SilentlyContinue)) {
        $src = [string]$c.Source
        if (-not (Test-SbomKitAbsolutePath -PathValue $src)) { continue }
        if (Test-SbomKitUnderForbiddenRoot -PathValue $src) {
            [Console]::Error.WriteLine("TOOL_IN_REPO_IGNORED: '$Name' found at '$src' inside the repository under test; not used (pass the full path to use it)")
            continue
        }
        $result.Add($src)
    }
    # unrolled on purpose: the callers collect the candidates with @()
    return $result.ToArray()
}

# Returns @{ Path = ...; Reason = ... }; exit 2 when a configured interpreter is not usable.
function Resolve-PythonExecutable {
    param(
        [string]$ExplicitPython,
        [string]$ResolvedRepoRoot
    )

    # F2/F4: every candidate is asked by the kit's starter before any step runs (Test-SbomKitPython, SbomKitEnv.ps1):
    # it must run and be Python >= 3.9, else FATAL_PYTHON_TOO_OLD and exit 2. Order and wording as in
    # run_sbom_pipeline.sh: -PythonExe/PYTHON_BIN, <repo>\.venv, every python3, every python on PATH, then (Windows)
    # the py launcher, whose default interpreter is selected and named. None usable: exit 2.
    $envPython = [Environment]::GetEnvironmentVariable('PYTHON_BIN')
    foreach ($explicit in @(
        @{ Label = '-PythonExe'; Value = $ExplicitPython },
        @{ Label = 'PYTHON_BIN'; Value = $envPython }
    )) {
        $val = $explicit.Value
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            $val = ConvertFrom-SbomKitMsysPath -PathValue $val -Label $explicit.Label
            # R5: 'was not found' and 'is not a working' as in run_sbom_pipeline.sh (both exit 2)
            $explicitFound = $false
            if ($val.Contains('\') -or $val.Contains('/')) {
                # an explicit path: used as given (relative to the working directory only because the caller wrote so)
                if (Test-Path -LiteralPath $val -PathType Leaf) {
                    $explicitFound = $true
                    $full = (Resolve-Path -LiteralPath $val).Path
                    $probe = Test-SbomKitPython -CandidatePath $full -StepStarter $script:StepStarter -Explicit
                    if ($probe.Rc -eq 2) { Stop-PythonTooOld -Probe $probe }
                    if ($probe.Rc -eq 0) {
                        return @{ Path = $full; Reason = "$($explicit.Label) '$val'" }
                    }
                }
            } else {
                foreach ($src in @(Get-PythonCandidatesOnPath -Name $val)) {
                    $explicitFound = $true
                    $probe = Test-SbomKitPython -CandidatePath $src -StepStarter $script:StepStarter -Explicit
                    if ($probe.Rc -eq 2) { Stop-PythonTooOld -Probe $probe }
                    if ($probe.Rc -eq 0) {
                        return @{ Path = $src; Reason = "$($explicit.Label) '$val' on PATH" }
                    }
                }
            }
            if (-not $explicitFound) {
                Stop-UsageError "Configured $($explicit.Label)='$val' was not found (a name is looked up on PATH outside the repository, a path is used as given)."
            }
            Stop-UsageError "Configured $($explicit.Label)='$val' is not a working Python executable (a name is looked up on PATH outside the repository, a path is used as given)."
        }
    }

    $venvCandidates = @(
        (Join-Path $ResolvedRepoRoot '.venv\Scripts\python.exe'),
        (Join-Path $ResolvedRepoRoot '.venv/bin/python')
    )
    foreach ($vc in $venvCandidates) {
        if (Test-Path -LiteralPath $vc -PathType Leaf) {
            $probe = Test-SbomKitPython -CandidatePath $vc -StepStarter $script:StepStarter
            if ($probe.Rc -eq 2) { Stop-PythonTooOld -Probe $probe }
            if ($probe.Rc -eq 0) {
                return @{ Path = (Resolve-Path -LiteralPath $vc).Path; Reason = 'interpreter of the repository under test (<repo>\.venv), default when -PythonExe/PYTHON_BIN is unset'; FromRepo = $true }
            }
        }
    }

    foreach ($cmdName in @('python3', 'python')) {
        foreach ($src in @(Get-PythonCandidatesOnPath -Name $cmdName)) {
            $probe = Test-SbomKitPython -CandidatePath $src -StepStarter $script:StepStarter
            if ($probe.Rc -eq 2) { Stop-PythonTooOld -Probe $probe }
            if ($probe.Rc -eq 0) {
                return @{ Path = $src; Reason = "$cmdName on PATH" }
            }
        }
    }

    if (Test-SbomKitIsWindows) {
        foreach ($src in @(Get-PythonCandidatesOnPath -Name 'py')) {
            $probe = Test-SbomKitPython -CandidatePath $src -StepStarter $script:StepStarter
            if ($probe.Rc -eq 2) { Stop-PythonTooOld -Probe $probe }
            if ($probe.Rc -eq 0) {
                # R1: the launcher itself runs the steps; the path it reports (ANSI code page under -I) is only named
                # (PYTHON_SELECTED names that default interpreter, the reason names the launcher that runs it)
                return @{ Path = $src; Shown = $probe.Exe; Reason = "py launcher '$src' runs it as its default interpreter" }
            }
        }
    }

    [Console]::Error.WriteLine($script:SbomKitPythonNotFoundLine)
    exit 2
}

function Stop-PythonTooOld {
    param([hashtable]$Probe)
    [Console]::Error.WriteLine($Probe.TooOld)
    exit 2
}

# G2-pipeline-01: a tool name is looked up on PATH only, never inside the repository under test (SbomKitEnv.ps1).
function Resolve-OptionalCommand {
    param([string]$CommandName)
    return (Resolve-SbomKitTool -Name $CommandName)
}

function Resolve-CycloneDxExe {
    param([string]$Preferred)
    $resolved = Resolve-OptionalCommand -CommandName $Preferred
    if ($resolved) {
        return $resolved
    }
    if ($Preferred -eq 'cyclonedx-cli') {
        return (Resolve-OptionalCommand -CommandName 'cyclonedx')
    }
    return $null
}

function Resolve-EffectiveCI {
    param(
        [string]$RequestedCI,
        [bool]$ExplicitCI,
        [bool]$IsAuto
    )
    $norm = if ([string]::IsNullOrWhiteSpace($RequestedCI)) { 'generic' } else { $RequestedCI.Trim().ToLowerInvariant() }
    if ($norm -ne 'auto' -and ($ExplicitCI -or -not $IsAuto)) {
        return $norm
    }
    if ([Environment]::GetEnvironmentVariable('GITHUB_ACTIONS') -eq 'true') { return 'github' }
    if ([Environment]::GetEnvironmentVariable('GITLAB_CI') -eq 'true') { return 'gitlab' }
    if ([Environment]::GetEnvironmentVariable('TF_BUILD') -eq 'True' -or -not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('SYSTEM_TEAMFOUNDATIONCOLLECTIONURI'))) { return 'azure' }
    if ([Environment]::GetEnvironmentVariable('CIRCLECI') -eq 'true') { return 'circleci' }
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('BITBUCKET_BUILD_NUMBER')) -or -not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('BITBUCKET_PIPELINE_UUID'))) { return 'bitbucket' }
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('TEAMCITY_VERSION'))) { return 'teamcity' }
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('JENKINS_URL')) -or -not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('JENKINS_HOME'))) { return 'jenkins' }
    return 'generic'
}

# Exit code contract. run_sbom_pipeline.sh passes every child exit code on ('set -e'). Here a child's exit 2
# (FATAL_NOTHING_VERIFIED, or an argparse usage error of the step) or exit 3 (RUN_STATE_REFUSED of
# sbom_run_state.py) ends this pipeline with that same code; any other non-zero exit stays a 'throw' (exit 1).
# A 'throw' alone turns 2 and 3 into 1 in Windows PowerShell 5.1 and PowerShell 7; 'exit' also reaches an
# in-process caller (Invoke-SbomKitCi.ps1) as $LASTEXITCODE. FATAL_NOTHING_VERIFIED is repeated only when the step
# printed it itself (-ChildReportedNothingVerified): a usage error is exit 2 too, but no verdict about the input
# (Gegenpruefung 2026-11-29, B5).
$script:PassThroughExitCodes = @(2, 3)
$script:NothingVerifiedMarker = 'FATAL_NOTHING_VERIFIED'

function Stop-OnChildExitCode {
    param(
        [Parameter(Mandatory = $true)][string]$StepName,
        [int]$ExitCode,
        [string]$Hint = '',
        [bool]$ChildReportedNothingVerified = $false
    )
    if ($ExitCode -eq 0) {
        return
    }
    if ($script:PassThroughExitCodes -contains $ExitCode) {
        if ($ExitCode -eq 2 -and $ChildReportedNothingVerified) {
            $msg = "$($script:NothingVerifiedMarker): $StepName exited with code 2 (nothing verified); pipeline stops with exit 2."
            if (-not [string]::IsNullOrWhiteSpace($Hint)) {
                $msg = "$msg $Hint"
            }
        } else {
            $msg = "ERROR: $StepName exited with code $ExitCode (see its output above); pipeline stops with exit $ExitCode."
        }
        [Console]::Error.WriteLine($msg)
        exit $ExitCode
    }
    throw "$StepName failed with exit code $ExitCode"
}

# Runs a native step. Its stdout stays pipeline output (or, with -CaptureStdout, is kept in $script:ChildStdout),
# its stderr lines go to stderr unchanged. Both are scanned for the FATAL_NOTHING_VERIFIED marker. Results:
# $script:ChildExitCode and $script:ChildReportedNothingVerified (a function's output stream is the step's stdout).
function Invoke-NativeStep {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @(),
        [switch]$CaptureStdout
    )
    $script:ChildExitCode = 1
    $script:ChildReportedNothingVerified = $false
    $script:ChildStdout = New-Object System.Collections.Generic.List[string]
    $stepArgs = @($Arguments)
    if (-not [string]::IsNullOrEmpty($script:KitPythonExe) -and $Exe -eq $script:KitPythonExe) {
        # every Python step through the starter (G2-pipeline-04)
        $stepArgs = @($script:StepStarter) + $stepArgs
    }
    # G2-pipeline-10: Windows PowerShell 5.1 passes '"', a trailing backslash and empty arguments unescaped
    $nativeArgs = Get-SbomKitNativeArguments -Exe $Exe -Arguments $stepArgs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        & $Exe @nativeArgs 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $line = [string]$_.Exception.Message
                if ($line.Contains($script:NothingVerifiedMarker)) { $script:ChildReportedNothingVerified = $true }
                [Console]::Error.WriteLine($line)
            } else {
                $line = [string]$_
                if ($line.Contains($script:NothingVerifiedMarker)) { $script:ChildReportedNothingVerified = $true }
                if ($CaptureStdout) { $script:ChildStdout.Add($line) } else { $line }
            }
        }
        $script:ChildExitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

function Invoke-ExternalChecked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @(),
        [string]$StepName = $Exe,
        [string]$Hint = ''
    )
    Invoke-NativeStep -Exe $Exe -Arguments $Arguments
    Stop-OnChildExitCode -StepName $StepName -ExitCode $script:ChildExitCode -Hint $Hint `
        -ChildReportedNothingVerified $script:ChildReportedNothingVerified
}

# Decisions shared with run_sbom_pipeline.sh live in pipeline_helpers.py (distribution directory, release artifact,
# dispatcher counts; CR-P01). stdout is ASCII JSON (\uXXXX escapes); exit 2/3 end this pipeline with that code.
function Invoke-PipelineHelper {
    param(
        [Parameter(Mandatory = $true)][string]$PythonPath,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    $helperArgs = @((Join-Path $ScriptDir 'pipeline_helpers.py')) + $Arguments + @('--format', 'json')
    Invoke-NativeStep -Exe $PythonPath -Arguments $helperArgs -CaptureStdout
    Stop-OnChildExitCode -StepName "pipeline_helpers.py $($Arguments[0])" -ExitCode $script:ChildExitCode `
        -ChildReportedNothingVerified $script:ChildReportedNothingVerified
    $helperJson = ($script:ChildStdout -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($helperJson)) {
        throw "pipeline_helpers.py $($Arguments[0]) returned no result"
    }
    return ($helperJson | ConvertFrom-Json)
}

# Repo round 2 (11.12.2026): the run summary goes to sbom_run_state.py in a file (summary --set-file), not on the
# command line - Windows limits a command line to 32767 characters and the summary of a large repository is longer.
# Takes '--set' 'key=value' pairs and writes one NUL-terminated key=value record per pair (UTF-8 without BOM). Same
# file as sbomkit_write_set_file in run_sbom_pipeline.sh.
function Write-SbomKitSetFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$SetArguments = @()
    )
    $records = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $SetArguments.Count; $i += 2) {
        if ($SetArguments[$i] -cne '--set' -or $i + 1 -ge $SetArguments.Count) {
            throw "internal error: Write-SbomKitSetFile expects '--set' 'key=value' pairs, got '$($SetArguments[$i])'"
        }
        $pair = [string]$SetArguments[$i + 1]
        if ($pair.Contains([string][char]0)) {
            throw "internal error: Write-SbomKitSetFile: a summary value holds a NUL character ('$($pair.Split('=')[0])')"
        }
        [void]$records.Append($pair).Append([char]0)
    }
    [System.IO.File]::WriteAllText($Path, $records.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

# Product name/version/group come from product_meta.py: the same decision as run_sbom_pipeline.sh (CR-P02).
# It never invents a value: exit 2 when the manifest names no product or its version_source is not resolvable;
# only -Auto with the generated auto manifest passes --allow-placeholder-version (marked, visible placeholder).
function Get-ProductMeta {
    param(
        [string]$PythonPath,
        [string]$ManifestFile,
        [string]$RootDir,
        [bool]$AllowPlaceholderVersion,
        [bool]$HasBuildNumber = $false,
        [string]$BuildNumberValue = ''
    )
    $metaArgs = @((Join-Path $ScriptDir 'product_meta.py'), '--manifest', $ManifestFile, '--repo-root', $RootDir)
    if ($AllowPlaceholderVersion) {
        $metaArgs += '--allow-placeholder-version'
    }
    if ($HasBuildNumber) {
        $metaArgs += @('--build-number', $BuildNumberValue)
    }
    # stdout is ASCII JSON (\uXXXX escapes): decoding the pipe with the console code page cannot change a value (B1)
    Invoke-NativeStep -Exe $PythonPath -Arguments $metaArgs -CaptureStdout
    Stop-OnChildExitCode -StepName 'product_meta.py' -ExitCode $script:ChildExitCode `
        -ChildReportedNothingVerified $script:ChildReportedNothingVerified
    $metaJson = ($script:ChildStdout -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($metaJson)) {
        throw "product_meta.py returned no product metadata for manifest '$ManifestFile'"
    }
    return ($metaJson | ConvertFrom-Json)
}

if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    Stop-UsageError "Repository root directory not found: $RepoRoot"
}
$resolvedRepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
# G2-pipeline-01: programs this script starts never come from inside the repository under test (an absolute PATH
# entry into the checkout included); an explicit path (-PythonExe, -SyftBin, ... with a directory part) is used.
Add-SbomKitForbiddenRoot -PathValue $resolvedRepoRoot
$pythonSelection = Resolve-PythonExecutable -ExplicitPython $PythonExe -ResolvedRepoRoot $resolvedRepoRoot
$pythonExeResolved = [string]$pythonSelection.Path
$script:KitPythonExe = $pythonExeResolved
# S88 (01.12.2026): an explicitly named Syft (-SyftBin, also '-SyftBin syft' and an empty value) that is not usable is a
# configuration error: exit 2 FATAL_SYFT_BIN_UNUSABLE before any kit step (only the interpreter was selected, the check
# needs it), also with -AllowPartial and also when this run would not need Syft. ONE rule with run_sbom_pipeline.sh and
# generate_subsystem_sboms.py (pipeline_helpers.py syft-bin = check_explicit_syft): a name on absolute PATH entries, a
# path absolute (a relative one is taken from the current location, as before) and a file that runs (PATHEXT: no
# .txt); nothing inside the repository under test or the output directory. Stop-OnChildExitCode exits 2 (never
# 'throw', which would be exit 1). Without -SyftBin nothing changes.
if ($PSBoundParameters.ContainsKey('SyftBin')) {
    $syftBinChecked = [string]$SyftBin
    if ($syftBinChecked.Contains('\') -or $syftBinChecked.Contains('/')) {
        $syftBinChecked = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($syftBinChecked)
    }
    $syftOutDir = if (-not [string]::IsNullOrWhiteSpace($OutDir)) {
        $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
    } else {
        Join-Path $resolvedRepoRoot 'build_sbom'
    }
    $syftBinCheck = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('syft-bin', "--value=$syftBinChecked", '--repo-root', $resolvedRepoRoot, '--out-dir', $syftOutDir)
    # the checked absolute path is what this script and the subsystem step run (never Get-Command's own choice)
    $SyftBin = [string]$syftBinCheck.syft_bin
}
# E4 follow-up (decision 2026-12-02): -SevenZipBin / -SevenZipSha256 checked before any kit step (pipeline_helpers.py
# sevenzip-bin = verify_ship_hygiene.check_explicit_sevenzip); exit 2 FATAL_SEVENZIP_BIN_UNUSABLE; the checked path and
# the pin reach verify_ship_hygiene.py as SBOMKIT_7ZIP / SBOMKIT_7ZIP_SHA256. Same step as run_sbom_pipeline.sh.
if ($PSBoundParameters.ContainsKey('SevenZipBin') -or -not [string]::IsNullOrEmpty($SevenZipSha256)) {
    $sevenZipArgs = @('sevenzip-bin', '--repo-root', $resolvedRepoRoot, "--sha256=$SevenZipSha256", '--out-dir',
        $(if (-not [string]::IsNullOrWhiteSpace($OutDir)) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir) } else { Join-Path $resolvedRepoRoot 'build_sbom' }))
    if ($PSBoundParameters.ContainsKey('SevenZipBin')) {
        $sevenZipValue = [string]$SevenZipBin
        if ($sevenZipValue.Contains('\') -or $sevenZipValue.Contains('/')) {
            $sevenZipValue = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($sevenZipValue)
        }
        $sevenZipArgs += @("--value=$sevenZipValue")
    }
    $sevenZipCheck = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments $sevenZipArgs
    if ($PSBoundParameters.ContainsKey('SevenZipBin')) { $env:SBOMKIT_7ZIP = [string]$sevenZipCheck.sevenzip_bin }
    if (-not [string]::IsNullOrEmpty($SevenZipSha256)) { $env:SBOMKIT_7ZIP_SHA256 = $SevenZipSha256 }
    Write-Output "SEVENZIP_SELECTED: '$([string]$sevenZipCheck.sevenzip_bin)' (-SevenZipBin / -SevenZipSha256, checked before any kit step)"
}
# R1: for the py launcher PYTHON_SELECTED names its default interpreter (as reported), the launcher runs the steps
$pythonShown = if ($pythonSelection['Shown']) { [string]$pythonSelection['Shown'] } else { $pythonExeResolved }
# One output form in every way (run_sbom_pipeline.sh the same): ASCII, any other character as Python's
# backslashreplace escape (\xfc, \u20ac, \U0001f600); not the console's code page.
function ConvertTo-PythonAsciiEscaped {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        $c = [int]$ch
        if ($c -lt 0x80) {
            [void]$sb.Append($ch)
        } elseif ([char]::IsHighSurrogate($ch) -and $i + 1 -lt $Text.Length -and [char]::IsLowSurrogate($Text[$i + 1])) {
            [void]$sb.Append(('\U{0:x8}' -f [char]::ConvertToUtf32($ch, $Text[$i + 1])))
            $i++
        } elseif ($c -lt 0x100) {
            [void]$sb.Append(('\x{0:x2}' -f $c))
        } else {
            [void]$sb.Append(('\u{0:x4}' -f $c))
        }
    }
    return $sb.ToString()
}
[Console]::Error.WriteLine((ConvertTo-PythonAsciiEscaped -Text "PYTHON_SELECTED: $pythonShown ($($pythonSelection.Reason))"))
# S09 (runde 3): the interpreter from <repo>\.venv stays the default, but every run says so and names the clearer
# settings; the same line as run_sbom_pipeline.sh (PYTHON_FROM_REPOSITORY_LINE), python_from_repo in the summary
$script:PythonFromRepositoryLine = 'PYTHON_FROM_REPOSITORY: the kit runs its steps with the interpreter of the repository under test (<repo>/.venv, named in PYTHON_SELECTED); clearer and the same in every shell: name the interpreter with --python-bin <path> (run_sbom_pipeline.sh), -PythonExe <path> (Invoke-SbomPipeline.ps1) or PYTHON_BIN=<path> (CI templates: SBOMKIT_PYTHON_BIN)'
$pythonFromRepo = [bool]$pythonSelection['FromRepo']
if ($pythonFromRepo) {
    [Console]::Error.WriteLine($script:PythonFromRepositoryLine)
}

# S07 (runde 3): the Python version the project under test asks for and an interpreter that fulfils it (the kit's,
# SBOMKIT_PROJECT_PYTHONS, the py launcher's list); the same step as run_sbom_pipeline.sh. None fits: exit 2 with
# FATAL_PROJECT_PYTHON_NOT_FOUND before any SBOM step. stdout is ASCII JSON (\uXXXX escapes).
# K1 (field run, 06.12.2026): advisory (PROJECT_PYTHON_MISMATCH, kit interpreter) only in -Auto mode with the
# kit's auto manifest; with a manifest (-ManifestPath or .sbom/manifest.json) or -StrictProjectPython it stays exit 2
# (relaxations of the auto mode never apply in manifest mode). Same rule as run_sbom_pipeline.sh.
$projectPythonArgs = @((Join-Path $ScriptDir 'project_python.py'), '--repo-root', $resolvedRepoRoot, '--format', 'json')
if ($Auto.IsPresent -and -not $StrictProjectPython.IsPresent -and [string]::IsNullOrWhiteSpace($ManifestPath) -and
    -not (Test-Path -LiteralPath (Join-Path $resolvedRepoRoot '.sbom\manifest.json') -PathType Leaf)) {
    $projectPythonArgs += '--advisory'
}
Invoke-NativeStep -Exe $pythonExeResolved -Arguments $projectPythonArgs -CaptureStdout
Stop-OnChildExitCode -StepName 'project_python.py' -ExitCode $script:ChildExitCode `
    -ChildReportedNothingVerified $script:ChildReportedNothingVerified
$projectPythonInfo = (($script:ChildStdout -join "`n").Trim()) | ConvertFrom-Json

# G2-pipeline-02: SBOM_EXTRA_EXCLUDE_GLOBS (read by every scanner configuration) is set by this script only, for the
# kit's own directory; a value from the caller's environment would remove product paths from the SBOM without a trace
# in the manifest or the run summary. Product exclusions belong in the manifest (exclude_paths).
$callerExtra = [Environment]::GetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS')
if (-not [string]::IsNullOrEmpty($callerExtra)) {
    [Console]::Error.WriteLine("SBOM_EXTRA_EXCLUDE_GLOBS_IGNORED: '$callerExtra' from the environment is not used (it would exclude product paths from every scan without a trace in the manifest or the run summary; use the manifest's exclude_paths)")
}
[Environment]::SetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS', [NullString]::Value, 'Process')

# A kit vendored inside the scanned repository (e.g. tools\sbom-kit) must never leak its
# own examples/tests fixtures into the product SBOM: exclude it from every scanner configuration.
$kitRootFull = [System.IO.Path]::GetFullPath((Join-Path $ScriptDir '..')).TrimEnd('\', '/')
$repoRootFull = [System.IO.Path]::GetFullPath($resolvedRepoRoot).TrimEnd('\', '/')
if ($kitRootFull.StartsWith($repoRootFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    $kitRel = $kitRootFull.Substring($repoRootFull.Length + 1).Replace('\', '/')
    [Environment]::SetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS', "$kitRel/**", 'Process')
    Write-Output "KIT_INSIDE_REPO: excluding '$kitRel/**' from all SBOM scans"
}

$manifestWasExplicit = -not [string]::IsNullOrWhiteSpace($ManifestPath)
$distDirWasExplicit = -not [string]::IsNullOrWhiteSpace($DistDir)
$ciWasExplicit = $PSBoundParameters.ContainsKey('CI')
$effectiveCI = Resolve-EffectiveCI -RequestedCI $CI -ExplicitCI $ciWasExplicit -IsAuto $Auto.IsPresent
$effectiveAutoDetect = $Auto.IsPresent -or $AutoDetectArtifacts.IsPresent
$effectiveMode = $Mode
# -Auto forces --allow-partial only together with the generated auto manifest (set below), as run_sbom_pipeline.sh
# does; -Auto with a committed manifest stays strict unless -AllowPartial is given.
$effectiveAllowPartial = $AllowPartial.IsPresent
$allowEmptyDist = $false
# True only when -Auto runs with the generated auto manifest (no committed manifest): the one case in which a
# missing product version may become the marked placeholder (enrich --allow-placeholder-version, verify
# --allow-placeholders). The gate is forced to soft in that case.
$usingAutoManifest = $false

$resolvedOutDir = if (-not [string]::IsNullOrWhiteSpace($OutDir)) { $OutDir } else { Join-Path $resolvedRepoRoot 'build_sbom' }
if (-not (Test-Path -LiteralPath $resolvedOutDir -PathType Container)) {
    New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null
}
$resolvedOutDir = (Resolve-Path -LiteralPath $resolvedOutDir).Path
# S21 (CR-P12): an output directory inside the repository is excluded from every scan like a vendored kit (same rule
# and line as run_sbom_pipeline.sh, pipeline_helpers.py out-rel); covered by a default exclusion: nothing added
$outRelSelection = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('out-rel', '--repo-root', $resolvedRepoRoot, '--out-dir', $resolvedOutDir)
$outRelInRepo = [string]$outRelSelection.out_rel
if (-not [string]::IsNullOrEmpty($outRelInRepo)) {
    $prevExtra = [Environment]::GetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS')
    $newExtra = if ([string]::IsNullOrEmpty($prevExtra)) { "$outRelInRepo/**" } else { "$prevExtra;$outRelInRepo/**" }
    [Environment]::SetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS', $newExtra, 'Process')
    Write-Output "OUT_DIR_INSIDE_REPO: excluding '$outRelInRepo/**' from all SBOM scans (the output directory lies inside the repository under test)"
}

# Stale-output guard: removes exactly the files the previous kit run produced (see sbom_run_state.py).
$runStateArgs = New-Object System.Collections.Generic.List[string]
$runStateArgs.Add((Join-Path $ScriptDir 'sbom_run_state.py'))
$runStateArgs.Add('begin')
$runStateArgs.Add('--out-dir')
$runStateArgs.Add($resolvedOutDir)
$runStateArgs.Add('--repo-root')
$runStateArgs.Add($resolvedRepoRoot)
# G2-pipeline-12: the run marker carries this run's id; 'finish' refuses (exit 3) when another run took it over
$runId = [guid]::NewGuid().ToString('N')
$runStateArgs.Add('--run-id')
$runStateArgs.Add($runId)
if ($Clean) {
    $runStateArgs.Add('--clean')
}
foreach ($ipd in @($InputPartsDir)) {
    if (-not [string]::IsNullOrWhiteSpace($ipd)) {
        $runStateArgs.Add('--input-parts-dir')
        $runStateArgs.Add($ipd)
    }
}
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py begin' -Arguments ($runStateArgs.ToArray())

$cfgDir = Join-Path $resolvedOutDir 'cfg'
$partsDir = Join-Path $resolvedOutDir 'parts'
foreach ($d in @($cfgDir, $partsDir)) {
    if (-not (Test-Path -LiteralPath $d -PathType Container)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}

$defaultManifestPath = Join-Path $resolvedRepoRoot '.sbom\manifest.json'
$resolvedManifestPath = if ($manifestWasExplicit) { $ManifestPath } else { $defaultManifestPath }
$ciAnalysisJson = Join-Path $resolvedOutDir 'ci_analysis.json'
$ciAnalysisMd = Join-Path $resolvedOutDir 'ci_analysis.md'
$autoManifestPath = Join-Path $resolvedOutDir 'auto-manifest.json'
$jenkinsSnippetPath = Join-Path $resolvedOutDir 'jenkins_sbom_stage.groovy'

if ($Auto) {
    Write-Output "==> [Auto] Analyzing CI/build configuration under $resolvedRepoRoot"
    $analyzeArgs = @(
        (Join-Path $ScriptDir 'analyze_ci_build.py'),
        '--repo-root', $resolvedRepoRoot,
        '--out-json', $ciAnalysisJson,
        '--out-md', $ciAnalysisMd,
        '--out-manifest', $autoManifestPath,
        '--out-jenkins-snippet', $jenkinsSnippetPath,
        '--run-id', $runId
    )
    if ($ScanGitIgnored) {
        # E3: keep the git-ignored directories of the top two levels in the scans
        $analyzeArgs += '--no-exclude-git-ignored'
    }
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'analyze_ci_build.py' -Arguments $analyzeArgs

    if (-not $manifestWasExplicit -and -not (Test-Path -LiteralPath $defaultManifestPath -PathType Leaf)) {
        $resolvedManifestPath = $autoManifestPath
        $effectiveMode = 'soft'
        $effectiveAllowPartial = $true
        $usingAutoManifest = $true
        Write-Output "AUTO_MODE: .sbom/manifest.json not found; using '$resolvedManifestPath', forcing -Mode soft and -AllowPartial (requested mode='$Mode')"
    }
    # L2 (03.12.2026): the shared-library warning is printed by analyze_ci_build.py for both pipelines.
    # Repo round 2 (11.12.2026): ci_analysis.json is read only by the Python steps (pipeline_helpers.py,
    # non_code_check.py). It is not parsed here: ConvertFrom-Json refuses keys that differ only in case (directory names
    # of a repository, e.g. discovery.build_referenced_dirs 'Common/x' and 'COMMON/x') and ended the run with exit 1.
}

if (-not (Test-Path -LiteralPath $resolvedManifestPath -PathType Leaf)) {
    Stop-UsageError "Manifest file not found: $resolvedManifestPath"
}
# review 8, P3-1: .ProviderPath - for a UNC or '\\?\' path .Path is 'Microsoft.PowerShell.Core\FileSystem::...', which no
# Python step can open (the K2 membership of the manifest is decided by file identity in non_code_check.py)
$resolvedManifestPath = (Resolve-Path -LiteralPath $resolvedManifestPath).ProviderPath

# K2 (decision 09.12.2026, night): a documentation/specification repository may end green with an SBOM without
# components - only on the kit's own check of the whole tree (non_code_check.py: N of N files checked, 0 findings).
# Auto mode with the kit's auto manifest: the check runs when the analysis classified the repository as
# non_code_or_spec. Manifest mode and hard gate: additionally the operator confirmation with a reason (switch, manifest
# key non_code_check.confirm_no_software_components; non_code_check.py -require-confirmation decides). Anything found
# or not checked: the normal path (nothing verified stays exit 2). The result records this run's id (review 2, P3-2).
# Same rule as run_sbom_pipeline.sh.
$confirmNoSoftwareGiven = $PSBoundParameters.ContainsKey('ConfirmNoSoftwareComponents')
if ($confirmNoSoftwareGiven -and [string]::IsNullOrWhiteSpace($ConfirmNoSoftwareComponents)) {
    Stop-UsageError '-ConfirmNoSoftwareComponents needs a reason text'
}
$nonCodeEvidence = ''
$nonCodeCheckSummary = 'not_run'
$nonCodeAcceptedSummary = 'none'
$nonCodeResultPath = Join-Path $resolvedOutDir 'non_code_check.json'
if (Test-Path -LiteralPath $nonCodeResultPath) {
    Remove-Item -LiteralPath $nonCodeResultPath -Force
}
$ncArgs = @((Join-Path $ScriptDir 'non_code_check.py'), '--repo-root', $resolvedRepoRoot, '--out', $nonCodeResultPath,
    '--exclude-dir', $resolvedOutDir, '--exclude-dir', $kitRootFull, '--manifest', $resolvedManifestPath,
    '--analysis', $ciAnalysisJson, '--run-id', $runId)
if ($confirmNoSoftwareGiven) {
    $ncArgs += @('--operator-confirmation', $ConfirmNoSoftwareComponents)
}
if (-not $usingAutoManifest -or $effectiveMode -eq 'hard') {
    $ncArgs += @('--require-confirmation')
}
if ($NonCodeInputFromCi) {
    $ncArgs += @('--cli-source', 'CI variable')
}
if ($EnableNonCodeCheck) {
    $ncArgs += @('--enable')
}
foreach ($ncAccept in @($AcceptNonCodeFinding)) {
    $ncArgs += @('--accept-finding', [string]$ncAccept)
}
Invoke-NativeStep -Exe $pythonExeResolved -Arguments $ncArgs
switch ($script:ChildExitCode) {
    0 {
        $nonCodeEvidence = $nonCodeResultPath
        $nonCodeCheckSummary = 'no_software_expected'
        Invoke-NativeStep -Exe $pythonExeResolved -CaptureStdout -Arguments @((Join-Path $ScriptDir 'non_code_check.py'),
            '--describe-accepted', $nonCodeResultPath)
        $nonCodeAcceptedSummary = (@($script:ChildStdout) -join '').Trim()
    }
    1 { $nonCodeCheckSummary = 'software_found_or_incomplete' }
    3 { $nonCodeCheckSummary = 'not_applicable' }
    4 { $nonCodeCheckSummary = 'off' }  # review 6: experimental, not switched on - nothing checked, no evidence
    default {
        [Console]::Error.WriteLine("ERROR: non_code_check.py exited with code $($script:ChildExitCode); pipeline stops with exit $($script:ChildExitCode).")
        exit $script:ChildExitCode
    }
}

# CR-P01: the distribution directory is chosen by pipeline_helpers.py select-dist, the same rule as
# run_sbom_pipeline.sh. Manifest mode: only -DistDir or <repo-root>\dist (exit 2 when missing; other output
# directories are never searched, also not with -AutoDetectArtifacts); -Auto: one search list, more than one candidate
# with files is exit 2. The helper prints the choice and its reason (DIST_DIR_SELECTED).
$selectDistArgs = @('select-dist', '--repo-root', $resolvedRepoRoot, '--out-dir', $resolvedOutDir)
if ($distDirWasExplicit) {
    $selectDistArgs += @('--dist-dir', $DistDir)
}
if ($Auto) {
    $selectDistArgs += @('--auto', '--ci-analysis', $ciAnalysisJson)
}
$distSelection = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments $selectDistArgs
$resolvedDistDir = [string]$distSelection.dist_dir
$allowEmptyDist = [bool]$distSelection.allow_empty_dist
if ([string]::IsNullOrWhiteSpace($resolvedDistDir)) {
    throw 'pipeline_helpers.py select-dist returned no distribution directory'
}
# Self-reference (review 02.12.2026): the kit's own delivery folder <dist>/sbom (SBOM, signature, attestations of an
# earlier run) is excluded from every scan when it lies inside the repository; the helper names it with the number of
# files there (DELIVERY_DIR_EXCLUDED). Before compile_exclusions and every scanner. Same rule and line as
# run_sbom_pipeline.sh.
$deliveryRelSelection = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('delivery-rel', '--repo-root', $resolvedRepoRoot, '--dist-dir', $resolvedDistDir)
$deliveryRelInRepo = [string]$deliveryRelSelection.delivery_rel
$deliveryDirExcluded = ''
if (-not [string]::IsNullOrEmpty($deliveryRelInRepo)) {
    $deliveryDirExcluded = "$deliveryRelInRepo/**"
    $prevExtra = [Environment]::GetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS')
    $newExtra = if ([string]::IsNullOrEmpty($prevExtra)) { $deliveryDirExcluded } else { "$prevExtra;$deliveryDirExcluded" }
    [Environment]::SetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS', $newExtra, 'Process')
}

# S14 (F7): every -Artifact element in the given order (wheel + sdist: two root SHA-512 and two attestations). An
# element that is no file but contains a comma is read as a comma-separated list (powershell -File passes
# '-Artifact a,b' as one string). Same rule and lines as run_sbom_pipeline.sh; an empty element is "not given".
$artifactList = New-Object System.Collections.Generic.List[string]
foreach ($artIn in @($Artifact)) {
    $artText = [string]$artIn
    if ([string]::IsNullOrEmpty($artText)) { continue }
    if ((Test-Path -LiteralPath $artText -PathType Leaf) -or -not $artText.Contains(',')) {
        $artifactList.Add($artText)
    } else {
        Write-Output "ARTIFACT_LIST_SPLIT: '$artText' is not a file; read as a comma-separated list of artifacts"
        foreach ($artPart in $artText.Split(',')) { $artifactList.Add($artPart) }
    }
}
$effectiveArtifact = if ($artifactList.Count -gt 0) { $artifactList[0] } else { '' }
if ($effectiveAutoDetect -and $artifactList.Count -eq 0) {
    $artifactSelection = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('select-artifact', '--dist-dir', $resolvedDistDir)
    $artifactReason = [string]$artifactSelection.reason
    if (-not [string]::IsNullOrWhiteSpace([string]$artifactSelection.artifact)) {
        $effectiveArtifact = [string]$artifactSelection.artifact
        Write-Output "AUTO_DETECT: Selected release artifact '$effectiveArtifact' ($artifactReason)"
        $artifactList.Add($effectiveArtifact)
    } else {
        Write-Output "AUTO_DETECT: No release artifact (.exe/.msi/.zip/.dll) found in '$resolvedDistDir' ($artifactReason); attestation and root SHA-512 are skipped"
    }
}

for ($artIndex = 0; $artIndex -lt $artifactList.Count; $artIndex++) {
    $artItem = $artifactList[$artIndex]
    if ([string]::IsNullOrEmpty($artItem) -or -not (Test-Path -LiteralPath $artItem -PathType Leaf)) {
        Stop-UsageError "Artifact file not found: $artItem"
    }
    $artifactList[$artIndex] = (Resolve-Path -LiteralPath $artItem).Path
}
$effectiveArtifact = if ($artifactList.Count -gt 0) { $artifactList[0] } else { '' }
if ($artifactList.Count -gt 1) {
    $artShown = (@($artifactList) | ForEach-Object { "'$_'" }) -join ', '
    Write-Output "ARTIFACTS: $($artifactList.Count) release artifacts in this order: $artShown (root SHA-512 and attestation for each)"
}

$manifestMeta = Get-ProductMeta -PythonPath $pythonExeResolved -ManifestFile $resolvedManifestPath -RootDir $resolvedRepoRoot -AllowPlaceholderVersion $usingAutoManifest -HasBuildNumber $buildNumberSet -BuildNumberValue $BuildNumber
$manifestEnforcePin = [bool]$manifestMeta.enforce_toolchain_pin
$productName = [string]$manifestMeta.name
$productVersion = [string]$manifestMeta.version
$productGroup = if ($null -ne $manifestMeta.group) { [string]$manifestMeta.group } else { '' }
$productVersionIsPlaceholder = [bool]$manifestMeta.version_placeholder
$productVersionBase = [string]$manifestMeta.version_base
$buildNumberMeta = [string]$manifestMeta.build_number
$buildNumberApplied = [bool]$manifestMeta.build_applied

Write-Output "==> [Stage 0] Validate manifest and compile scanner exclusions"
$validateArgs = @(
    (Join-Path $ScriptDir 'validate_manifest.py'),
    '--manifest', $resolvedManifestPath,
    # N4: --repo-root, so that version_source is read below the repository also for a manifest outside <repo>/.sbom/
    '--repo-root', $resolvedRepoRoot
)
if ($usingAutoManifest) {
    # the auto manifest leaves version_source out when no version file was detected (never invented, CR-A05)
    $validateArgs += '--allow-missing-version-source'
}
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'validate_manifest.py' -Arguments $validateArgs

# G2-pipeline-09: the toolchain pin check runs after the manifest validation (as in run_sbom_pipeline.sh), with the
# manifest this run uses (-ManifestPath; it used to read <repo>\.sbom\manifest.json also for an explicit -ManifestPath
# or the auto manifest). A violation is exit 1 (PREFLIGHT_FAIL lines above the error).
$toolchainPinSummary = 'not_requested'
if ($EnforceToolchainPin.IsPresent -or $manifestEnforcePin) {
    $pinReason = if ($EnforceToolchainPin.IsPresent) { '-EnforceToolchainPin' } else { "toolchain_pin.enforce=true in manifest '$resolvedManifestPath'" }
    if ($SkipToolchainPin) {
        $toolchainPinSummary = 'skipped'
        Write-Output "TOOLCHAIN_PIN_SKIPPED: the toolchain pin check requested by $pinReason is skipped by -SkipToolchainPin (run summary: toolchain_pin=skipped)"
        if ($pinOptionsText) {
            Write-Output "WARNING: TOOLCHAIN_PIN_OPTIONS_UNUSED: $pinOptionsText given, but the toolchain pin check does not run (skipped)"
        }
    } else {
        Write-Output "==> [Preflight] Checking toolchain pin constraints ($pinReason)"
        $pinParams = @{
            RepoRoot     = $resolvedRepoRoot
            ManifestPath = $resolvedManifestPath
        }
        if ($AllowMissingOrbit -or $Auto) {
            $pinParams['AllowMissingOrbit'] = $true
        }
        # B2: same options and same line as run_sbom_pipeline.sh
        if ($AllowVS2026SideBySide) { $pinParams['AllowVS2026SideBySide'] = $true }
        if ($pinToolsetItems.Count -gt 0) { $pinParams['ExpectedToolset'] = [string[]]$pinToolsetItems }
        if ($pinOptionsText) { Write-Output "TOOLCHAIN_PIN_OPTIONS: $pinOptionsText" }
        $pinScript = Join-Path $ScriptDir 'Assert-ToolchainPin.ps1'
        $global:LASTEXITCODE = 0
        try {
            & $pinScript @pinParams
        } catch {
            [Console]::Error.WriteLine("ERROR: Assert-ToolchainPin.ps1: $($_.Exception.Message)")
            exit 1
        }
        $pinRc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
        Stop-OnChildExitCode -StepName 'Assert-ToolchainPin.ps1' -ExitCode $pinRc
        $toolchainPinSummary = 'checked'
    }
} else {
    Write-Output "SKIP_TOOLCHAIN_PIN: Toolchain pin check is opt-in (pass -EnforceToolchainPin or set toolchain_pin.enforce=true to enable)."
    if ($pinOptionsText) {
        Write-Output "WARNING: TOOLCHAIN_PIN_OPTIONS_UNUSED: $pinOptionsText given, but the toolchain pin check does not run (not requested)"
    }
}

$compileArgs = @(
    (Join-Path $ScriptDir 'compile_exclusions.py'),
    '--manifest', $resolvedManifestPath,
    '--out-dir', $cfgDir
)
if ($OfflineGrypeDb) {
    $compileArgs += '--offline-grype-db'
}
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'compile_exclusions.py' -Arguments $compileArgs

Write-Output "==> [Stage 1] Programmatic SBOM generation, merge, enrichment, compliance, hygiene (signing: after Stage 2)"
$upstreamStatusPath = Join-Path $resolvedOutDir 'upstream_sbom_status.json'
if ($null -ne $StagingDir -and @($StagingDir).Count -gt 0) {
    $ingestArgs = New-Object System.Collections.Generic.List[string]
    $ingestArgs.Add((Join-Path $ScriptDir 'ingest_upstream_sboms.py'))
    foreach ($sd in @($StagingDir)) {
        if (-not [string]::IsNullOrWhiteSpace($sd)) {
            $ingestArgs.Add('--staging-dir')
            $ingestArgs.Add($sd)
        }
    }
    foreach ($ud in @($UpstreamSbomDir)) {
        if (-not [string]::IsNullOrWhiteSpace($ud)) {
            $ingestArgs.Add('--upstream-sbom-dir')
            $ingestArgs.Add($ud)
        }
    }
    $ingestArgs.Add('--manifest')
    $ingestArgs.Add($resolvedManifestPath)
    $ingestArgs.Add('--out')
    $ingestArgs.Add((Join-Path $partsDir 'upstream_packages.cdx.json'))
    $ingestArgs.Add('--out-report')
    $ingestArgs.Add($upstreamStatusPath)
    $ingestArgs.Add('--product-name')
    $ingestArgs.Add($productName)
    $ingestArgs.Add('--product-version')
    $ingestArgs.Add($productVersion)
    if ($AllowEmpty) {
        # S21: an empty staging is exit 2 in the ingest step unless -AllowEmpty (CI: SBOMKIT_ALLOW_EMPTY=1)
        $ingestArgs.Add('--allow-empty')
    }
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'ingest_upstream_sboms.py' -Arguments ($ingestArgs.ToArray())
}
elseif (-not $NoSdkScan) {
    # E6: the repository's SDK/package folders (dependencies/, third_party/, vendor/, packages/, ...): a supplier SBOM
    # is read, otherwise the package is marked as missing it; both modes, never a reason to stop (switch: -NoSdkScan)
    $sdkPartPath = Join-Path $partsDir 'upstream_packages.cdx.json'
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'ingest_upstream_sboms.py' -Arguments @(
        (Join-Path $ScriptDir 'ingest_upstream_sboms.py'),
        '--sdk-root', $resolvedRepoRoot,
        '--manifest', $resolvedManifestPath,
        '--out', $sdkPartPath,
        '--out-report', $upstreamStatusPath,
        '--product-name', $productName,
        '--product-version', $productVersion,
        '--allow-empty'
    )
    $null = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('drop-empty-part', '--path', $sdkPartPath)
}

if ($Auto) {
    $vendoredJsonPath = Join-Path $resolvedOutDir 'vendored_headers.json'
    $vendoredCdxPath = Join-Path $partsDir 'vendored_headers.cdx.json'
    $vendoredMdPath = Join-Path $resolvedOutDir 'vendored_headers.md'
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'detect_vendored_headers.py' -Arguments @(
        (Join-Path $ScriptDir 'detect_vendored_headers.py'),
        '--repo-root', $resolvedRepoRoot,
        '--manifest', $resolvedManifestPath,
        '--out-json', $vendoredJsonPath,
        '--out-cdx', $vendoredCdxPath,
        '--out-md', $vendoredMdPath
    )
    # a vendored-headers part without components is not merged; an unreadable one stops the run (as in Bash)
    $null = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('drop-empty-part', '--path', $vendoredCdxPath)
}

$findingsJsonPath = Join-Path $resolvedOutDir 'build_findings.json'
$findingsMdPath = Join-Path $resolvedOutDir 'build_findings.md'
$auditArgs = New-Object System.Collections.Generic.List[string]
$auditArgs.Add((Join-Path $ScriptDir 'audit_build_findings.py'))
$auditArgs.Add('--repo-root')
$auditArgs.Add($resolvedRepoRoot)
$auditArgs.Add('--manifest')
$auditArgs.Add($resolvedManifestPath)
foreach ($sd in @($StagingDir)) {
    if (-not [string]::IsNullOrWhiteSpace($sd)) {
        $auditArgs.Add('--staging-dir')
        $auditArgs.Add($sd)
    }
}
if (Test-Path -LiteralPath $upstreamStatusPath -PathType Leaf) {
    $auditArgs.Add('--upstream-report')
    $auditArgs.Add($upstreamStatusPath)
}
$vendoredReportPath = Join-Path $resolvedOutDir 'vendored_headers.json'
if (Test-Path -LiteralPath $vendoredReportPath -PathType Leaf) {
    $auditArgs.Add('--vendored-headers-report')
    $auditArgs.Add($vendoredReportPath)
}
$auditArgs.Add('--out-json')
$auditArgs.Add($findingsJsonPath)
$auditArgs.Add('--out-md')
$auditArgs.Add($findingsMdPath)
# A repository without a readable CI/build file is exit 2 (FATAL_NOTHING_VERIFIED) unless explicitly allowed; audit
# findings are advisory (they do not enter the gate), so the switch is also permitted on a hard gate.
if ($AllowNothingAudited -or $nonCodeEvidence) {
    # K2: a verified non-code repository has no CI/build file by definition (the check counts one as a finding)
    $auditArgs.Add('--allow-nothing-audited')
}
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'audit_build_findings.py' -Arguments ($auditArgs.ToArray())

$auxiliaryPartNames = @(
    'upstream_packages.cdx.json',
    'upstream-packages.cdx.json',
    'vendored_headers.cdx.json',
    'vendored-headers.cdx.json',
    'bom_api.cdx.json',
    'bom-api.cdx.json',
    'lfs_staging.cdx.json',
    'lfs-staging.cdx.json'
)

$partFiles = @(Get-ChildItem -LiteralPath $partsDir -Filter '*.cdx.json' -File -ErrorAction SilentlyContinue | Sort-Object -Property FullName | ForEach-Object { $_.FullName })
$subsystemPartFiles = @($partFiles | Where-Object {
    $leaf = [System.IO.Path]::GetFileName($_).ToLowerInvariant()
    $auxiliaryPartNames -notcontains $leaf
})

# Run summary: how many parts the dispatcher produced and which of them are empty (allowed by -AllowEmpty). Stays
# 'not_run' when the dispatcher did not run in this run (input parts, -SkipSubsystemSbom). Gegenpruefung B2.
$dispatchJobsSummary = 'not_run'
$emptyPartsSummary = 'not_run'
$emptyPartNamesSummary = ''
# S86 (N4): the kit's own fallback scan accepted empty (FALLBACK_SCAN_EMPTY) and the covered_by_fallback roots it stood
# in for (described by no part)
$fallbackScanEmptySummary = 'not_run'
$fallbackUncoveredRootsSummary = ''
$standInEmptyRootsSummary = ''
$coveredByFallbackSummary = 'not_run'
$coveredByFallbackRootsSummary = ''
# K1 (auto run 03.12.2026): declarations read by the kit's static readers and ecosystems no generator resolved
$staticDeclarationsSummary = 'not_run'
$staticDeclarationFilesSummary = ''
$ecosystemsNotResolvedSummary = ''

if (-not $SkipSubsystemSbom -and $subsystemPartFiles.Count -eq 0) {
    $genArgs = @(
        (Join-Path $ScriptDir 'generate_subsystem_sboms.py'),
        '--repo-root', $resolvedRepoRoot,
        '--config-dir', $cfgDir,
        '--out-dir', $partsDir,
        '--manifest', $resolvedManifestPath,
        # the part-root decision of merge_sboms.py compares with the product name (Gegenpruefung B3)
        '--product-name', $productName
    )
    if ($effectiveAllowPartial) {
        $genArgs += '--allow-partial'
    }
    if ($Auto.IsPresent -or $AllowSyftFallback.IsPresent) {
        $genArgs += '--allow-syft-fallback'
    }
    if ($AllowEmpty -or $nonCodeEvidence) {
        # K2: in a verified non-code repository the fallback scan is expected to be empty
        $genArgs += '--allow-empty'
    }
    if ($Auto -and $resolvedManifestPath -eq $autoManifestPath) {
        # P2-1 (review 09.12.2026): the kit's static readers for Python/Maven/Gradle/Cargo/Dockerfile/Makefile stand in
        # only in auto mode with the kit's auto manifest (never with a manifest, never on a hard gate). Same as bash.
        $genArgs += '--auto-static-readers'
    }
    if ($Auto) {
        # delta review of round 4 (P2-B): the analysis of THIS run names the Dockerfiles whose installs it printed;
        # the dispatcher does not print those again, every other one it does. Same as bash.
        $genArgs += @('--ci-analysis', $ciAnalysisJson, '--run-id', $runId)
    }
    if ($PSBoundParameters.ContainsKey('SyftBin')) {
        # -SyftBin applies to the Syft jobs of the subsystem step too, not only to the fallback scan below; the step
        # takes the absolute path the S88 check above resolved (pipeline_helpers.py syft-bin)
        $genArgs += @('--syft-bin', $SyftBin)
    }
    $genHint = 'If the part named above is expected to be empty, pass -AllowEmpty (CI: SBOMKIT_ALLOW_EMPTY=1).'
    if ($Auto) {
        # K2 (auto run 03.12.2026): the beginner's way on; the exit stays 2 (NOTHING_VERIFIED_NEXT_STEPS above)
        $genHint += " Auto mode: the prepared manifest is '$autoManifestPath' - check it in as .sbom\manifest.json and declare the product's dependencies there (declared_components), see NOTHING_VERIFIED_NEXT_STEPS above."
    }
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'generate_subsystem_sboms.py' -Arguments $genArgs -Hint $genHint
    $dispatchSummaryPath = Join-Path $partsDir 'dispatch_summary.json'
    # one rule with run_sbom_pipeline.sh (pipeline_helpers.py dispatch-counts; exit 1 when the summary is missing).
    # S86 (N4): the kit's own fallback scan accepted empty is counted apart from the empty parts -AllowEmpty allowed.
    $dispatchCounts = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('dispatch-counts', '--summary', $dispatchSummaryPath)
    $dispatchJobsSummary = [string]$dispatchCounts.jobs
    $emptyPartsSummary = [string]$dispatchCounts.empty
    $emptyPartNamesSummary = [string]$dispatchCounts.empty_names
    $fallbackScanEmptySummary = [string]$dispatchCounts.fallback_scan_empty
    $fallbackUncoveredRootsSummary = [string]$dispatchCounts.fallback_uncovered_roots
    $standInEmptyRootsSummary = [string]$dispatchCounts.stand_in_empty_roots
    $coveredByFallbackSummary = [string]$dispatchCounts.covered_by_fallback
    $coveredByFallbackRootsSummary = [string]$dispatchCounts.covered_by_fallback_roots
    $staticDeclarationsSummary = [string]$dispatchCounts.static_declarations
    $staticDeclarationFilesSummary = [string]$dispatchCounts.static_declaration_files
    $ecosystemsNotResolvedSummary = [string]$dispatchCounts.ecosystems_not_resolved
    $partFiles = @(Get-ChildItem -LiteralPath $partsDir -Filter '*.cdx.json' -File -ErrorAction SilentlyContinue | Sort-Object -Property FullName | ForEach-Object { $_.FullName })
    $subsystemPartFiles = @($partFiles | Where-Object {
        $leaf = [System.IO.Path]::GetFileName($_).ToLowerInvariant()
        $auxiliaryPartNames -notcontains $leaf
    })
}

if (-not $SkipSubsystemSbom -and $subsystemPartFiles.Count -eq 0) {
    $syftResolved = Resolve-OptionalCommand -CommandName $SyftBin
    $cdxgenResolved = Resolve-OptionalCommand -CommandName $CdxgenBin
    $fallbackPart = Join-Path $partsDir 'source.cdx.json'
    if ($syftResolved) {
        Invoke-ExternalChecked -Exe $syftResolved -StepName 'syft scan' -Arguments @(
            'scan', "dir:$resolvedRepoRoot",
            '-c', (Join-Path $cfgDir '.syft.yaml'),
            '-o', "cyclonedx-json@1.6=$fallbackPart"
        )
        $partFiles = @(Get-ChildItem -LiteralPath $partsDir -Filter '*.cdx.json' -File -ErrorAction SilentlyContinue | Sort-Object -Property FullName | ForEach-Object { $_.FullName })
    } elseif ($cdxgenResolved) {
        $cdxgenArgs = New-Object System.Collections.Generic.List[string]
        $cdxgenArgs.Add('-r')
        $cdxgenArgs.Add('--spec-version')
        $cdxgenArgs.Add('1.6')
        $cdxgenArgs.Add('-o')
        $cdxgenArgs.Add($fallbackPart)
        $exclFile = Join-Path $cfgDir 'cdxgen.exclude.txt'
        if (Test-Path -LiteralPath $exclFile -PathType Leaf) {
            $exclLines = Get-Content -LiteralPath $exclFile -Encoding UTF8
            foreach ($line in $exclLines) {
                $pat = $line.Trim()
                if ([string]::IsNullOrWhiteSpace($pat) -or $pat.StartsWith('#')) {
                    continue
                }
                $cdxgenArgs.Add('--exclude')
                $cdxgenArgs.Add($pat)
            }
        }
        $cdxgenArgs.Add($resolvedRepoRoot)
        Invoke-ExternalChecked -Exe $cdxgenResolved -StepName 'cdxgen' -Arguments ($cdxgenArgs.ToArray())
        $partFiles = @(Get-ChildItem -LiteralPath $partsDir -Filter '*.cdx.json' -File -ErrorAction SilentlyContinue | Sort-Object -Property FullName | ForEach-Object { $_.FullName })
    } elseif ($partFiles.Count -eq 0) {
        throw "No subsystem SBOMs in '$partsDir' and neither '$SyftBin' nor '$CdxgenBin' is installed."
    } elseif (-not $effectiveAllowPartial) {
        throw "No ecosystem SBOMs generated in '$partsDir' (only auxiliary parts found) and neither '$SyftBin' nor '$CdxgenBin' is installed."
    } else {
        Write-SbomKitWarning "ALLOW_PARTIAL: No ecosystem SBOMs generated and neither '$SyftBin' nor '$CdxgenBin' is installed; continuing with auxiliary parts only."
    }
}

if ($partFiles.Count -eq 0) {
    throw "No SBOM parts found in '$partsDir'."
}

$mergedSbomPath = Join-Path $resolvedOutDir 'merged.cdx.json'
$productSbomPath = Join-Path $resolvedOutDir 'product.cdx.json'
$cyclonedxResolved = Resolve-CycloneDxExe -Preferred $CyclonedxBin
# G2-gate-03: the part roots merge_sboms.py kept and marked itself are recorded outside the SBOM (part_roots.json);
# verify_sbom_compliance.py exempts a part root from the hash requirement only with this file of THIS merge. A file
# left in the output directory (earlier run, checkout) never reaches the check: removed before the merge, passed only
# when merge_sboms.py ran in this run. The cyclonedx-cli path writes none: part roots need a hash there.
$partRootsFile = Join-Path $resolvedOutDir 'part_roots.json'
$partRootsWritten = $false
if (Test-Path -LiteralPath $partRootsFile) {
    Remove-Item -LiteralPath $partRootsFile -Force
}

$hasAtPrefixMeta = $productName.StartsWith('@') -or $productGroup.StartsWith('@') -or $productVersion.StartsWith('@')
$usePurePythonMerge = (-not $cyclonedxResolved) -or $hasAtPrefixMeta
# P2-6 (review 09.12.2026): which merge ran is a run summary key (merge_engine, cyclonedx_merge_fallback); the fallback
# after a failed cyclonedx-cli merge is counted there, not only a WARNING line. Same keys as run_sbom_pipeline.sh.
$mergeEngineSummary = 'cyclonedx-cli'
$cyclonedxMergeFallbackSummary = '0'
if (-not $cyclonedxResolved) {
    $mergeEngineSummary = 'merge_sboms.py (cyclonedx-cli not found)'
} elseif ($hasAtPrefixMeta) {
    $mergeEngineSummary = 'merge_sboms.py (product metadata starts with @)'
}
if ($cyclonedxResolved -and $hasAtPrefixMeta) {
    Write-SbomKitWarning "CYCLONEDX_CLI_AT_PREFIX_FALLBACK: product metadata starts with '@'; using pure-Python merge_sboms.py instead of cyclonedx-cli merge (System.CommandLine treats '@' as a response file)."
}

if (-not $usePurePythonMerge) {
    $cdxMergeArgs = New-Object System.Collections.Generic.List[string]
    $cdxMergeArgs.Add('merge')
    $cdxMergeArgs.Add('--input-files')
    foreach ($pf in $partFiles) {
        $cdxMergeArgs.Add($pf)
    }
    $cdxMergeArgs.Add('--output-file')
    $cdxMergeArgs.Add($mergedSbomPath)
    $cdxMergeArgs.Add('--output-format')
    $cdxMergeArgs.Add('json')
    $cdxMergeArgs.Add('--output-version')
    $cdxMergeArgs.Add('v1_6')
    $cdxMergeArgs.Add('--hierarchical')
    $cdxMergeArgs.Add('--name')
    $cdxMergeArgs.Add($productName)
    $cdxMergeArgs.Add('--version')
    $cdxMergeArgs.Add($productVersion)
    if (-not [string]::IsNullOrWhiteSpace($productGroup)) {
        $cdxMergeArgs.Add('--group')
        $cdxMergeArgs.Add($productGroup)
    }
    Invoke-NativeStep -Exe $cyclonedxResolved -Arguments ($cdxMergeArgs.ToArray())
    if ($script:ChildExitCode -ne 0) {
        Write-SbomKitWarning "CYCLONEDX_CLI_MERGE_FALLBACK: cyclonedx merge exited $($script:ChildExitCode); falling back to pure-Python merge_sboms.py (run summary: cyclonedx_merge_fallback=1)."
        $usePurePythonMerge = $true
        $mergeEngineSummary = "merge_sboms.py (fallback: cyclonedx merge exited $($script:ChildExitCode))"
        $cyclonedxMergeFallbackSummary = '1'
    }
}

if ($usePurePythonMerge) {
    $mergePyArgs = New-Object System.Collections.Generic.List[string]
    $mergePyArgs.Add((Join-Path $ScriptDir 'merge_sboms.py'))
    $mergePyArgs.Add('--inputs')
    foreach ($pf in $partFiles) {
        $mergePyArgs.Add($pf)
    }
    $mergePyArgs.Add('--out')
    $mergePyArgs.Add($mergedSbomPath)
    $mergePyArgs.Add('--product-name')
    $mergePyArgs.Add($productName)
    $mergePyArgs.Add('--product-version')
    $mergePyArgs.Add($productVersion)
    $mergePyArgs.Add('--part-roots-out')
    $mergePyArgs.Add($partRootsFile)
    if (-not [string]::IsNullOrWhiteSpace($productGroup)) {
        $mergePyArgs.Add('--group')
        $mergePyArgs.Add($productGroup)
    }
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'merge_sboms.py' -Arguments ($mergePyArgs.ToArray())
    $partRootsWritten = $true
}

$enrichArgs = New-Object System.Collections.Generic.List[string]
$enrichArgs.Add((Join-Path $ScriptDir 'enrich_sbom.py'))
$enrichArgs.Add('--in')
$enrichArgs.Add($mergedSbomPath)
$enrichArgs.Add('--manifest')
$enrichArgs.Add($resolvedManifestPath)
$enrichArgs.Add('--scan-root')
$enrichArgs.Add($resolvedRepoRoot)
$enrichArgs.Add('--out')
$enrichArgs.Add($productSbomPath)
if (Test-Path -LiteralPath $resolvedDistDir -PathType Container) {
    $enrichArgs.Add('--dist-dir')
    $enrichArgs.Add($resolvedDistDir)
}
foreach ($artItem in $artifactList) {
    $enrichArgs.Add('--artifact')
    $enrichArgs.Add($artItem)
}
if ($productVersionIsPlaceholder) {
    $enrichArgs.Add('--allow-placeholder-version')
} else {
    # the version product_meta.py resolved: merge, enrich and the run summary use the same one
    $enrichArgs.Add('--version')
    $enrichArgs.Add($productVersion)
}
if ($buildNumberApplied) {
    # build number: enrich records the base version and the switch on the root (the version itself is the result)
    $enrichArgs.Add('--version-base')
    $enrichArgs.Add($productVersionBase)
    $enrichArgs.Add('--build-number')
    $enrichArgs.Add($buildNumberMeta)
}
# H2: excluded dependencies are removed only with the auto manifest this run wrote itself (never a checked-in one)
if ($usingAutoManifest -and $effectiveMode -ne 'hard') {
    $enrichArgs.Add('--kit-auto-manifest')
}
if ($nonCodeEvidence) {
    $enrichArgs.Add('--non-code-evidence')
    $enrichArgs.Add($nonCodeEvidence)
}
# S1 (review 02.12.2026): whether the SDK check ran in this run (the run summary's sdk_scan; staging = -StagingDir)
# decides whether maturity level 2 is possible at all. Same values and place as run_sbom_pipeline.sh.
$sdkScanSummary = if ($null -ne $StagingDir -and @($StagingDir).Count -gt 0) { 'staging' } elseif ($NoSdkScan) { 'off' } else { 'on' }
$enrichArgs.Add('--sdk-scan')
$enrichArgs.Add($sdkScanSummary)
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'enrich_sbom.py' -Arguments ($enrichArgs.ToArray())

# Review of repo round 4 (P2-5): without cyclonedx-cli the SBOM is not schema-validated - said in a WARNING and in
# the run summary (schema_validation), the same in run_sbom_pipeline.sh
$schemaValidationSummary = 'cyclonedx-cli'
if (-not $cyclonedxResolved) {
    $schemaValidationSummary = 'not validated (cyclonedx-cli not found)'
    [Console]::Error.WriteLine('WARNING: SBOM_NOT_SCHEMA_VALIDATED: cyclonedx-cli not found; product.cdx.json was not validated against the CycloneDX 1.6 schema (run summary: schema_validation)')
}
if ($cyclonedxResolved) {
    Invoke-ExternalChecked -Exe $cyclonedxResolved -StepName 'cyclonedx validate' -Arguments @(
        'validate',
        '--input-file', $productSbomPath,
        '--input-format', 'json',
        '--fail-on-errors'
    )
}

$complianceArgs = New-Object System.Collections.Generic.List[string]
$complianceArgs.Add((Join-Path $ScriptDir 'verify_sbom_compliance.py'))
$complianceArgs.Add('--sbom')
$complianceArgs.Add($productSbomPath)
$complianceArgs.Add('--manifest')
$complianceArgs.Add($resolvedManifestPath)
if (-not [string]::IsNullOrWhiteSpace($effectiveArtifact)) {
    $complianceArgs.Add('--require-root-sha512')
}
if ($productVersionIsPlaceholder) {
    $complianceArgs.Add('--allow-placeholders')
}
if ($partRootsWritten -and (Test-Path -LiteralPath $partRootsFile -PathType Leaf)) {
    $complianceArgs.Add('--part-roots')
    $complianceArgs.Add($partRootsFile)
}
if ($usingAutoManifest -and $effectiveMode -ne 'hard') {
    # M4: the product values the auto manifest invented (marked by enrich_sbom.py --kit-auto-manifest) are counted
    $complianceArgs.Add('--allow-placeholder-fields')
}
if ($nonCodeEvidence) {
    $complianceArgs.Add('--non-code-evidence')
    $complianceArgs.Add($nonCodeEvidence)
}
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'verify_sbom_compliance.py' -Arguments ($complianceArgs.ToArray())

$shipCheckPath = Join-Path $resolvedOutDir 'ship_check.json'
$hygieneArgs = New-Object System.Collections.Generic.List[string]
$hygieneArgs.Add((Join-Path $ScriptDir 'verify_ship_hygiene.py'))
$hygieneArgs.Add('--manifest')
$hygieneArgs.Add($resolvedManifestPath)
$hygieneArgs.Add('--dist-dir')
$hygieneArgs.Add($resolvedDistDir)
# --repo-root: the legacy globs are resolved in the scanned repository; without it the check derives the root from
# <repo>\.sbom\manifest.json, which the auto manifest (<out-dir>\auto-manifest.json) and an explicit -ManifestPath
# elsewhere do not have (exit 2 FATAL_SHIP_HYGIENE_INCOMPLETE).
$hygieneArgs.Add('--repo-root')
$hygieneArgs.Add($resolvedRepoRoot)
$hygieneArgs.Add('--out')
$hygieneArgs.Add($shipCheckPath)
if ($allowEmptyDist) {
    $hygieneArgs.Add('--allow-empty-dist')
}
# decision 09.12.2026 (night): counted and named as "not checked"; a hard gate only with -AcceptCargoIntermediates.
# Review 2, P1-A: the soft gate's own acceptance is marked as such (accepted_by soft_gate_default); the CI gate step
# (enforce_gate.py --mode hard) takes only the operator's acceptance.
if ($AcceptCargoIntermediates) {
    $hygieneArgs.Add('--accept-cargo-intermediates')
} elseif ($effectiveMode -ne 'hard') {
    $hygieneArgs.Add('--cargo-soft-gate-default')
}
# Not refused on a hard gate: a product that ships an MSI must be able to pass one; every unchecked file stays named.
if ($AllowUncheckedContainers) {
    $hygieneArgs.Add('--allow-unchecked-containers')
}
# G2-hygiene-06: not refused on a hard gate either: a product whose legacy code was removed from the repository must be
# able to pass one; the dist paths are still compared against the legacy globs
if ($effectiveAllowLegacyAbsent) {
    $hygieneArgs.Add('--allow-legacy-absent')
}
Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'verify_ship_hygiene.py' -Arguments ($hygieneArgs.ToArray())

$sbomSigned = '0'
$signWanted = $false
if (-not $SkipSign) {
    $effectiveKey = if (-not [string]::IsNullOrWhiteSpace($Key)) { $Key } else { [Environment]::GetEnvironmentVariable('COSIGN_KEY') }
    $effectivePubKey = if (-not [string]::IsNullOrWhiteSpace($PubKey)) { $PubKey } else { [Environment]::GetEnvironmentVariable('COSIGN_PUBKEY') }
    if ([string]::IsNullOrWhiteSpace($effectiveKey)) {
        if ($Auto) {
            Write-Output "AUTO_MODE: No -Key/-CosignKey or COSIGN_KEY configured; skipping Cosign SBOM signing."
        } else {
            throw "Signing enabled but no -Key or COSIGN_KEY provided (use -SkipSign to skip)."
        }
    } else {
        # resolved here (never from inside the repository); unresolvable: the name, Invoke-SbomSigning.ps1 reports it
        $cosignResolved = Resolve-SbomKitTool -Name $CosignBin
        if ([string]::IsNullOrWhiteSpace($cosignResolved)) { $cosignResolved = $CosignBin }
        $signParams = @{
            SbomPath  = $productSbomPath
            OutDir    = $resolvedOutDir
            KeyRef    = $effectiveKey
            CosignExe = $cosignResolved
        }
        if (-not [string]::IsNullOrWhiteSpace($effectivePubKey)) {
            $signParams['PublicKeyPath'] = $effectivePubKey
        }
        if ($artifactList.Count -gt 0) {
            $signParams['ArtifactPath'] = [string[]]$artifactList.ToArray()
        }
        if ($AllowRekorTlog) {
            $signParams['AllowRekorTlog'] = $true
        }
        # S97 (review H1): nothing is signed before the policy gate of this run is known; the SBOM, its attestations
        # and the kit companions are signed together after Stage 2 and 'finish' (below), never when the gate ends with
        # exit 2. Same line as run_sbom_pipeline.sh.
        $signWanted = $true
        Write-Output "SIGN_AFTER_GATE: the SBOM, its attestations and the kit companions are signed after the policy gate evaluation of this run (sbom_run_state.py sign-check), not at all when the gate ends with exit 2"
    }
} else {
    Write-Output "SKIP_SIGN: Cosign SBOM signing skipped by -SkipSign"
}

# What the run allowed and what it could not check (audit coverage, CI/build analysis): named in the run summary, not
# only as a WARNING line in the log. Same values as run_sbom_pipeline.sh (pipeline_helpers.py run-notes).
$runNotesArgs = @('run-notes', '--build-findings', $findingsJsonPath, '--ship-check', $shipCheckPath)
if ($Auto) {
    $runNotesArgs += @('--ci-analysis', $ciAnalysisJson)
}
$runNotes = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments $runNotesArgs
# S87: Cargo build intermediates the auto manifest of this run excluded (not_run without an auto manifest in use)
$cargoNotesArgs = @('cargo-notes', '--ship-check', (Join-Path $resolvedOutDir 'ship_check.json'))
if ($usingAutoManifest) {
    $cargoNotesArgs += @('--auto-manifest', $autoManifestPath)
}
$cargoNotes = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments $cargoNotesArgs
# N-A: test paths the auto manifest of this run excluded, each with its evidence (not_run without an auto manifest)
$testDirNotesArgs = @('test-dir-notes')
if ($usingAutoManifest) {
    $testDirNotesArgs += @('--auto-manifest', $autoManifestPath, '--ci-analysis', $ciAnalysisJson)
}
$testDirNotes = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments $testDirNotesArgs
# H2/M3: excluded dependencies enrich removed, components from git-ignored directories (pipeline_helpers.py sbom-notes)
$sbomNotes = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('sbom-notes', '--sbom', $productSbomPath)
# E6: the run's status file (sbom_status.json) for the roll-out overview (summarize_sbom_status.py)
# $sdkScanSummary: set before enrich_sbom.py (S1)
$sbomStatusPath = Join-Path $resolvedOutDir 'sbom_status.json'
$null = Invoke-PipelineHelper -PythonPath $pythonExeResolved -Arguments @('status-file', '--sbom', $productSbomPath,
    '--out', $sbomStatusPath, '--mode', $effectiveMode, '--auto', $(if ($usingAutoManifest) { '1' } else { '0' }),
    '--sdk-scan', $sdkScanSummary, '--version-placeholder', $(if ($productVersionIsPlaceholder) { '1' } else { '0' }))

# Machine-readable hand-off for CI follow-up steps (signing, publishing, Dependency-Track, gate).
$summarySigned = $sbomSigned
# S14: artifact = the first (as before), artifact_count and artifact_1..N = all of them in order (read by the CI 'sign')
$summaryArtifactArgs = @('--set', "artifact_count=$($artifactList.Count)")
for ($artIndex = 0; $artIndex -lt $artifactList.Count; $artIndex++) {
    $summaryArtifactArgs += @('--set', "artifact_$($artIndex + 1)=$($artifactList[$artIndex])")
}
# Repo round 2: the pairs go through a file (Write-SbomKitSetFile), never on the command line
$summarySetArgs = $summaryArtifactArgs + @(
    '--set', "no_fix_hard=$noFixHardText",
    '--set', "product_name=$productName",
    '--set', "product_version=$productVersion",
    '--set', "product_version_base=$productVersionBase",
    '--set', "build_number=$buildNumberMeta",
    '--set', "product_group=$productGroup",
    '--set', "version_placeholder=$(if ($productVersionIsPlaceholder) { '1' } else { '0' })",
    '--set', "manifest=$resolvedManifestPath",
    '--set', "sbom=$productSbomPath",
    '--set', "artifact=$effectiveArtifact",
    '--set', "dist_dir=$resolvedDistDir",
    '--set', "delivery_dir_excluded=$deliveryDirExcluded",
    '--set', "python_exe=$pythonExeResolved",
    '--set', "python_from_repo=$(if ($pythonFromRepo) { '1' } else { '0' })",
    '--set', "project_python=$([string]$projectPythonInfo.project_python)",
    '--set', "project_python_version=$([string]$projectPythonInfo.project_python_version)",
    '--set', "project_python_requires=$([string]$projectPythonInfo.project_python_requires)",
    '--set', "version_source_note=$([string]$manifestMeta.version_source_note)",
    '--set', "mode=$effectiveMode",
    '--set', "ci=$effectiveCI",
    '--set', "auto_mode=$(if ($Auto) { '1' } else { '0' })",
    '--set', "signed=$summarySigned",
    '--set', "kit_dir=$kitRootFull",
    '--set', "dispatch_jobs=$dispatchJobsSummary",
    '--set', "empty_parts=$emptyPartsSummary",
    '--set', "empty_part_names=$emptyPartNamesSummary",
    '--set', "fallback_scan_empty=$fallbackScanEmptySummary",
    '--set', "merge_engine=$mergeEngineSummary",
    '--set', "schema_validation=$schemaValidationSummary",
    '--set', "non_code_check=$nonCodeCheckSummary",
    '--set', "non_code_accepted=$nonCodeAcceptedSummary",
    '--set', "ship_cargo_not_checked=$([string]$cargoNotes.ship_cargo_not_checked)",
    '--set', "cyclonedx_merge_fallback=$cyclonedxMergeFallbackSummary",
    '--set', "fallback_uncovered_roots=$fallbackUncoveredRootsSummary",
    '--set', "stand_in_empty_roots=$standInEmptyRootsSummary",
    '--set', "covered_by_fallback=$coveredByFallbackSummary",
    '--set', "covered_by_fallback_roots=$coveredByFallbackRootsSummary",
    '--set', "static_declarations=$staticDeclarationsSummary",
    '--set', "static_declaration_files=$staticDeclarationFilesSummary",
    '--set', "ecosystems_not_resolved=$ecosystemsNotResolvedSummary",
    '--set', "excluded_dependencies_removed=$([string]$sbomNotes.excluded_dependencies_removed)",
    '--set', "excluded_dependencies_removed_names=$([string]$sbomNotes.excluded_dependencies_removed_names)",
    '--set', "scanned_git_ignored_components=$([string]$sbomNotes.scanned_git_ignored_components)",
    '--set', "scanned_git_ignored_dirs=$([string]$sbomNotes.scanned_git_ignored_dirs)",
    '--set', "auto_test_dirs_excluded=$([string]$testDirNotes.auto_test_dirs_excluded)",
    '--set', "auto_test_dirs_excluded_list=$([string]$testDirNotes.auto_test_dirs_excluded_list)",
    '--set', "git_ignored_dirs_excluded=$([string]$testDirNotes.git_ignored_dirs_excluded)",
    '--set', "git_ignored_dirs_excluded_list=$([string]$testDirNotes.git_ignored_dirs_excluded_list)",
    '--set', "scan_git_ignored=$(if ($ScanGitIgnored) { '1' } else { '0' })",
    '--set', "sdk_scan=$sdkScanSummary",
    '--set', "declared_components=$([string]$sbomNotes.declared_components)",
    '--set', "declared_without_id=$([string]$sbomNotes.declared_without_id)",
    '--set', "supplier_sbom_missing=$([string]$sbomNotes.supplier_sbom_missing)",
    '--set', "component_balance=$([string]$sbomNotes.component_balance)",
    '--set', "sbom_maturity=$([string]$sbomNotes.sbom_maturity)",
    '--set', "sbom_status=$sbomStatusPath",
    '--set', "cargo_output_excluded=$([string]$cargoNotes.cargo_output_excluded)",
    '--set', "cargo_output_excluded_globs=$([string]$cargoNotes.cargo_output_excluded_globs)",
    '--set', "allow_nothing_audited=$(if ($AllowNothingAudited) { '1' } else { '0' })",
    '--set', "audit_status=$([string]$runNotes.audit_status)",
    '--set', "audit_coverage=$([string]$runNotes.audit_coverage)",
    '--set', "allow_unchecked_containers=$(if ($AllowUncheckedContainers) { '1' } else { '0' })",
    '--set', "allow_scanner_ignores=$(if ($AllowScannerIgnores) { '1' } else { '0' })",
    '--set', "analysis_status=$([string]$runNotes.analysis_status)",
    '--set', "unassigned_source_files=$([string]$runNotes.unassigned_source_files)",
    '--set', "allow_legacy_absent=$(if ($effectiveAllowLegacyAbsent) { '1' } else { '0' })",
    '--set', "legacy_absent=$([string]$runNotes.legacy_absent)",
    '--set', "toolchain_pin=$toolchainPinSummary"
)
$summarySetFile = Join-Path $resolvedOutDir ".sbom-kit-summary-set.$PID"
Write-SbomKitSetFile -Path $summarySetFile -SetArguments $summarySetArgs
try {
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py summary' -Arguments @(
        (Join-Path $ScriptDir 'sbom_run_state.py'), 'summary', '--out-dir', $resolvedOutDir, '--set-file', $summarySetFile)
} finally {
    if (Test-Path -LiteralPath $summarySetFile) { Remove-Item -LiteralPath $summarySetFile -Force }
}

Write-Output "==> [Stage 2] Non-blocking scan & waiver reconciliation"
$vexOut = Join-Path $resolvedOutDir 'product.vex.json'
$cdxVexOut = Join-Path $resolvedOutDir 'product.cdx.vex.json'
$gateReportOut = Join-Path $resolvedOutDir 'gate-report.json'
$sarifOut = Join-Path $resolvedOutDir 'gate.sarif'

$evalArgs = New-Object System.Collections.Generic.List[string]
$evalArgs.Add((Join-Path $ScriptDir 'evaluate_gate.py'))
$evalArgs.Add('--manifest')
$evalArgs.Add($resolvedManifestPath)
$evalArgs.Add('--sbom')
$evalArgs.Add($productSbomPath)
$evalArgs.Add('--ship-check')
$evalArgs.Add($shipCheckPath)
$evalArgs.Add('--out-vex')
$evalArgs.Add($vexOut)
$evalArgs.Add('--out-cdx-vex')
$evalArgs.Add($cdxVexOut)
$evalArgs.Add('--out-report')
$evalArgs.Add($gateReportOut)
$evalArgs.Add('--out-sarif')
$evalArgs.Add($sarifOut)
# G2-gate-09: the CycloneDX VEX root is the product, from the same source as merge and enrich (product_meta.py). A
# placeholder version is not passed: evaluate_gate.py then takes it from the SBOM root together with its
# sbomkit:placeholder:version mark (as enrich_sbom.py gets --allow-placeholder-version instead of --version).
$evalArgs.Add('--product-name')
$evalArgs.Add($productName)
if (-not $productVersionIsPlaceholder) {
    $evalArgs.Add('--product-version')
    $evalArgs.Add($productVersion)
}
if ($AllowNoScans) {
    $evalArgs.Add('--allow-no-scans')
}
if ($nonCodeEvidence) {
    $evalArgs.Add('--non-code-evidence')
    $evalArgs.Add($nonCodeEvidence)
}
# recorded in the gate report (allow_scanner_ignores=true); enforce_gate.py refuses it on a hard gate (exit 2)
if ($AllowScannerIgnores) {
    $evalArgs.Add('--allow-scanner-ignores')
}
# S10: recorded in the gate report (no_fix_hard_scanners) and named by GATE_NO_FIX_HARD / GATE_NO_FIX_ADVISORY
if (-not [string]::IsNullOrEmpty($noFixHardText)) {
    $evalArgs.Add('--no-fix-hard')
    $evalArgs.Add($noFixHardText)
}

if (-not $SkipGrype) {
    $grypeSafeScript = Join-Path $ScriptDir 'Invoke-GrypeSafe.ps1'
    $grypeResolved = Resolve-SbomKitTool -Name $GrypeBin
    if ([string]::IsNullOrWhiteSpace($grypeResolved)) { $grypeResolved = $GrypeBin }
    $global:LASTEXITCODE = 0
    & $grypeSafeScript `
        -SbomPath $productSbomPath `
        -Config (Join-Path $cfgDir '.grype.yaml') `
        -OutDir $resolvedOutDir `
        -GrypeExe $grypeResolved `
        -RepoRoot $resolvedRepoRoot `
        -FailOn $FailOn
    $grypeRc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    Stop-OnChildExitCode -StepName 'Invoke-GrypeSafe.ps1' -ExitCode $grypeRc
    $evalArgs.Add('--grype')
    $evalArgs.Add((Join-Path $resolvedOutDir 'product.grype.json'))
} else {
    Write-Output "SKIP_GRYPE: Grype scan skipped by -SkipGrype"
}

$scannerSpecs = @(
    @{ Flag = '--xray'; Input = $XrayJson },
    @{ Flag = '--blackduck'; Input = $BlackDuckJson },
    @{ Flag = '--trivy'; Input = $TrivyJson },
    @{ Flag = '--mend'; Input = $MendJson }
)
foreach ($spec in $scannerSpecs) {
    $rawPath = $spec.Input
    if ([string]::IsNullOrWhiteSpace($rawPath)) {
        continue
    }
    $evalArgs.Add($spec.Flag)
    $evalArgs.Add($rawPath)
}

Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'evaluate_gate.py' -Arguments ($evalArgs.ToArray())

# S20 (2026-11-30): VEX and gate report are signed with the SBOM (same key and cosign, <file>.sig next to each), so that
# verify_release_sbom.(sh|ps1) checks them instead of listing them as unverified companions. Same names as the
# verifiers, the CI 'sign' step and sbom_run_state.py (bound by tests/test_k2_gate.py).
$kitCompanionNames = @('product.vex.json', 'product.cdx.vex.json', 'gate-report.json')

Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py finish' -Arguments @(
    (Join-Path $ScriptDir 'sbom_run_state.py'),
    'finish',
    '--out-dir', $resolvedOutDir,
    '--run-id', $runId
)

# S97 (review H1): signing waits for this run's gate; same steps and lines as run_sbom_pipeline.sh. sign-check refuses
# exit 2 with one SIGN_REFUSED_* line: nothing is signed or attested, the run summary says so (signed=0, sign_status)
# and the exit code stays what the gate gives - except on a hard gate, where a refused signature is never exit 0.
$signRefusedCode = ''
$signFailedRc = $null
$signLeftRc = 0
if ($signWanted) {
    $signGateHard = if ($effectiveMode -eq 'hard') { '1' } else { '0' }
    $signResult = Join-Path $resolvedOutDir ".sbom-kit-sign-check.$PID"
    if (Test-Path -LiteralPath $signResult) { Remove-Item -LiteralPath $signResult -Force }
    Invoke-NativeStep -Exe $pythonExeResolved -Arguments @((Join-Path $ScriptDir 'sbom_run_state.py'), 'sign-check',
        '--out-dir', $resolvedOutDir, '--gate-hard', $signGateHard, '--result-file', $signResult)
    $signCheckRc = $script:ChildExitCode
    $signExpect = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $signResult -PathType Leaf) {
        # ASCII key=value lines written by sbom_run_state.py
        foreach ($signLine in [System.IO.File]::ReadAllLines($signResult)) {
            if ($signLine -cmatch '\Acode=(.+)\z') { $signRefusedCode = $Matches[1] }
            elseif ($signCheckRc -eq 0 -and $signLine -cmatch '\Asha256\.([^=]+)=([0-9a-f]{64})\z') {
                $signExpect.Add([System.IO.Path]::GetFileName($Matches[1]) + '=' + $Matches[2])
            }
        }
        Remove-Item -LiteralPath $signResult -Force
    }
    if ($signCheckRc -eq 0 -and $signExpect.Count -gt 0) {
        $signRefusedCode = ''
        $companionFiles = @($kitCompanionNames | ForEach-Object { Join-Path $resolvedOutDir $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        if ($companionFiles.Count -gt 0) { $signParams['CompanionPath'] = [string[]]$companionFiles }
        $signParams['ExpectSha256'] = [string[]]$signExpect.ToArray()
        # N-6 (S97 re-review): a failed signing call leaves no partial signatures, a run summary that says so and a
        # marker that matches the output directory (same steps as run_sbom_pipeline.sh)
        $signSnapshot = Join-Path $resolvedOutDir ".sbom-kit-sign-outputs.$PID"
        Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py sign-outputs' -Arguments @(
            (Join-Path $ScriptDir 'sbom_run_state.py'), 'sign-outputs', '--out-dir', $resolvedOutDir, '--run-id', $runId,
            '--snapshot', $signSnapshot)
        $global:LASTEXITCODE = 0
        try {
            & (Join-Path $ScriptDir 'Invoke-SbomSigning.ps1') @signParams
            $signRc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
        } catch {
            # a terminating error of the signing script (it throws on most failures): exit 1 as before
            [Console]::Error.WriteLine("ERROR: Invoke-SbomSigning.ps1: $($_.Exception.Message)")
            $signRc = 1
        }
        if ($signRc -eq 0) {
            $sbomSigned = '1'
        } else {
            # B2 (S97 review part 2): a file that cannot be removed is named (SIGN_PARTIAL_NOT_REMOVED, run summary key
            # sign_partial_left); the summary and the marker are written all the same (no Invoke-ExternalChecked here)
            Invoke-NativeStep -Exe $pythonExeResolved -Arguments @(
                (Join-Path $ScriptDir 'sbom_run_state.py'), 'sign-outputs', '--out-dir', $resolvedOutDir, '--run-id', $runId,
                '--remove-since', $signSnapshot)
            $signLeftRc = $script:ChildExitCode
            $signFailedRc = $signRc
        }
        try {
            if (Test-Path -LiteralPath $signSnapshot) { Remove-Item -LiteralPath $signSnapshot -Force -ErrorAction Stop }
        } catch {
            [Console]::Error.WriteLine("WARNING: the signing snapshot '$signSnapshot' could not be removed: $($_.Exception.Message)")
        }
    } else {
        if ($signCheckRc -ne 2 -or -not $signRefusedCode -or $signRefusedCode -ceq 'SIGN_GATE_CHECK') {
            [Console]::Error.WriteLine("ERROR: SIGN_REFUSED_CHECK_FAILED: sbom_run_state.py sign-check ended with exit $signCheckRc and $($signExpect.Count) bound file(s); nothing was signed or attested")
            $signRefusedCode = 'SIGN_REFUSED_CHECK_FAILED'
        }
        Write-Output "SKIP_SIGN_COMPANIONS: product.vex.json, product.cdx.vex.json and gate-report.json of this run are not signed (signing refused: $signRefusedCode)"
    }
    $signStatus = if ($signRefusedCode) { "refused:$signRefusedCode" } else { 'signed' }
    if ($null -ne $signFailedRc) { $signStatus = "failed:$signFailedRc" }
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py summary --merge' -Arguments @(
        (Join-Path $ScriptDir 'sbom_run_state.py'), 'summary', '--merge', '--out-dir', $resolvedOutDir,
        '--set', "signed=$sbomSigned", '--set', "sign_status=$signStatus")
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py finish --amend' -Arguments @(
        (Join-Path $ScriptDir 'sbom_run_state.py'), 'finish', '--amend', '--out-dir', $resolvedOutDir, '--run-id', $runId)
} else {
    Write-Output "SKIP_SIGN_COMPANIONS: product.vex.json, product.cdx.vex.json and gate-report.json of this run are not signed (the SBOM was not signed in this run; the CI 'sign' step signs them with the SBOM)"
}

# E6 (decisions 2026-12-02): by default (manifest mode; off with -SkipDeliverSbom, never in auto mode) the SBOM of this
# run goes into <dist>/sbom/<product>.cdx.json after the gate evaluation and signing (sbom_run_state.py deliver: the run binding and gate verdict of sign-check). Same steps, order, lines
# and exit codes as run_sbom_pipeline.sh: gate exit 2 = nothing delivered, the gate's exit code stays (a hard gate never
# ends with 0); nothing after a failed or refused signing call; any other refusal is named after Stage 3 like a refused
# signature (soft: SBOMKIT_DELIVER_REFUSED, the exit code stays; hard: exit 2); a delivery that broke off is exit 2.
$deliverCode = ''
$deliverSkipWhy = ''
$deliverSkipKey = ''
if ($SkipDeliverSbom) {
    $deliverSkipWhy = '--skip-deliver-sbom / -SkipDeliverSbom'; $deliverSkipKey = 'switch'
} elseif ($Auto) {
    $deliverSkipWhy = "auto mode (the distribution directory was not named by a checked-in manifest: '$resolvedDistDir')"
    $deliverSkipKey = 'auto_mode'
} elseif ($signRefusedCode -and $signRefusedCode -cne 'SIGN_REFUSED_GATE_EXIT_2') {
    $deliverSkipWhy = "signing of this run was refused ($signRefusedCode); an SBOM whose signing was requested is never delivered unsigned"
    $deliverSkipKey = 'sign_refused'
}
if (-not $deliverSkipKey) {
    if ($null -ne $signFailedRc) {
        $deliverCode = 'DELIVER_SKIPPED_SIGN_FAILED'
        [Console]::Error.WriteLine("ERROR: DELIVER_SKIPPED_SIGN_FAILED: signing of this run failed (exit $signFailedRc); nothing was delivered")
        # merge seam (02.12.2026): recorded like the other skips (run summary and, through finish --amend, sbom_status.json)
        Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py summary --merge' -Arguments @(
            (Join-Path $ScriptDir 'sbom_run_state.py'), 'summary', '--merge', '--out-dir', $resolvedOutDir,
            '--set', 'sbom_delivery=skipped:sign_failed') | Out-Null
        Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py finish --amend' -Arguments @(
            (Join-Path $ScriptDir 'sbom_run_state.py'), 'finish', '--amend', '--out-dir', $resolvedOutDir, '--run-id', $runId) | Out-Null
    } else {
        $deliverGateHard = if ($effectiveMode -eq 'hard') { '1' } else { '0' }
        $deliverResult = Join-Path $resolvedOutDir ".sbom-kit-deliver.$PID"
        if (Test-Path -LiteralPath $deliverResult) { Remove-Item -LiteralPath $deliverResult -Force }
        $deliverArgs = @((Join-Path $ScriptDir 'sbom_run_state.py'), 'deliver', '--out-dir', $resolvedOutDir,
            '--gate-hard', $deliverGateHard, '--result-file', $deliverResult)
        $deliverPubKey = if (-not [string]::IsNullOrWhiteSpace($PubKey)) { $PubKey } else { [Environment]::GetEnvironmentVariable('COSIGN_PUBKEY') }
        if (-not [string]::IsNullOrEmpty($deliverPubKey) -and (Test-Path -LiteralPath $deliverPubKey -PathType Leaf)) {
            $deliverArgs += @('--pubkey', $deliverPubKey)
        }
        Invoke-NativeStep -Exe $pythonExeResolved -Arguments $deliverArgs
        $deliverRc = $script:ChildExitCode
        $deliverCode = 'DELIVER_FAILED'
        if (Test-Path -LiteralPath $deliverResult -PathType Leaf) {
            foreach ($deliverLine in [System.IO.File]::ReadAllLines($deliverResult)) {
                if ($deliverLine -cmatch '\Acode=(.+)\z') { $deliverCode = $Matches[1] }
            }
            Remove-Item -LiteralPath $deliverResult -Force
        }
        if ($deliverRc -eq 0 -and $deliverCode -ceq 'SBOM_DELIVERED') { $deliverCode = '' }
    }
} else {
    Write-Output "SBOM_DELIVER_SKIPPED: $deliverSkipWhy; nothing was put into the distribution directory"
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py summary --merge' -Arguments @(
        (Join-Path $ScriptDir 'sbom_run_state.py'), 'summary', '--merge', '--out-dir', $resolvedOutDir,
        '--set', "sbom_delivery=skipped:$deliverSkipKey") | Out-Null
    Invoke-ExternalChecked -Exe $pythonExeResolved -StepName 'sbom_run_state.py finish --amend' -Arguments @(
        (Join-Path $ScriptDir 'sbom_run_state.py'), 'finish', '--amend', '--out-dir', $resolvedOutDir, '--run-id', $runId) | Out-Null
}

Write-Output "==> [Stage 3] Tiered policy gate (mode=$effectiveMode, ci=$effectiveCI)"
$enforceArgs = @(
    $script:StepStarter,
    (Join-Path $ScriptDir 'enforce_gate.py'),
    '--report', $gateReportOut,
    '--mode', $effectiveMode,
    '--ci', $effectiveCI
)
$enforceNativeArgs = Get-SbomKitNativeArguments -Exe $pythonExeResolved -Arguments $enforceArgs
$prevPref = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$gateExitCode = 1
try {
    $global:LASTEXITCODE = 0
    & $pythonExeResolved @enforceNativeArgs
    $gateExitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
} finally {
    $ErrorActionPreference = $prevPref
}

# open point (a) (S97 review part 2): a failed signing call no longer skips Stage 3 - the gate verdict is printed and
# the run ends with the higher of the two codes (hard gate: 2), like run_sbom_pipeline.sh
if ($null -ne $signFailedRc) {
    # signer exit as before: 2 and 3 pass through, any other failure is exit 1; hard gate: 2
    $signExit = if ($effectiveMode -eq 'hard') { 2 } elseif (@(2, 3) -contains $signFailedRc) { $signFailedRc } else { 1 }
    if ($gateExitCode -gt $signExit) { $signExit = $gateExitCode }
    $signRemoved = 'the signatures this call wrote were removed'
    if ($signLeftRc -ne 0) {
        $signRemoved = "NOT all signatures this call wrote could be removed (sign-outputs exit $signLeftRc, line above: delete them before anything is published)"
    }
    [Console]::Error.WriteLine("ERROR: SBOMKIT_SIGN_FAILED: signing ended with exit $signFailedRc (see its output above); $signRemoved; the run summary says sign_status=failed:$signFailedRc; Stage 3 ended with exit $gateExitCode; the run ends with exit $signExit")
    exit $signExit
}

# E6: a delivery that broke off may have left a part in the delivery folder - exit 2 in both modes (same order and
# lines as run_sbom_pipeline.sh)
if ($deliverCode -ceq 'DELIVER_FAILED') {
    [Console]::Error.WriteLine("ERROR: SBOMKIT_DELIVER_FAILED: the delivery of this run's SBOM broke off (DELIVER_FAILED, lines above: the delivery folder may hold a part of it); Stage 3 ended with exit $gateExitCode; the run ends with exit 2")
    exit 2
}
if ($gateExitCode -ne 0) { exit $gateExitCode }
# S97: a hard-gate run whose signature was refused never ends with exit 0 (same line as run_sbom_pipeline.sh)
if ($signRefusedCode -and $effectiveMode -eq 'hard') {
    [Console]::Error.WriteLine("ERROR: SBOMKIT_SIGN_REFUSED: the policy gate passed, but the SBOM of this hard-gate run was not signed ($signRefusedCode, line above); exit 2")
    exit 2
}
if ($deliverCode -and $effectiveMode -eq 'hard') {
    [Console]::Error.WriteLine("ERROR: SBOMKIT_DELIVER_FAILED: the policy gate passed, but the SBOM of this hard-gate run was not delivered ($deliverCode, line above); exit 2")
    exit 2
}
if ($deliverCode -and $deliverCode -cne 'DELIVER_REFUSED_GATE_EXIT_2') {
    [Console]::Error.WriteLine("ERROR: SBOMKIT_DELIVER_REFUSED: the SBOM of this run was not delivered ($deliverCode, line above; delivery is the default, --skip-deliver-sbom / -SkipDeliverSbom skips it); soft gate: the run keeps exit $gateExitCode, like a refused signature")
}
exit $gateExitCode
} finally {
    foreach ($sbomkitSavedEntry in $script:SavedProcessEnv.GetEnumerator()) {
        $sbomkitRestoreVal = if ($null -eq $sbomkitSavedEntry.Value) { [NullString]::Value } else { [string]$sbomkitSavedEntry.Value }
        [Environment]::SetEnvironmentVariable($sbomkitSavedEntry.Key, $sbomkitRestoreVal, 'Process')
    }
}
