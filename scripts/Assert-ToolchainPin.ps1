<#
.SYNOPSIS
    Generic, manifest-driven CI/CD toolchain pin preflight check (MSVC/VS, GCC/Clang, Orbit, and Groovy shared libraries).
#>
[CmdletBinding()]
param(
    [switch]$AllowMissingVisualStudio,
    [switch]$AllowMissingCompiler,
    [switch]$AllowVS2026SideBySide,
    [string]$VCToolsVersionOverride = '',
    [Alias('OrbitVersion')]
    [string]$OrbitVersionOverride = '',
    [string]$RepoRoot = '.',
    [string]$ManifestPath = '',
    [Alias('SkipOrbitCheck')]
    [switch]$AllowMissingOrbit,
    [ValidateSet('auto', 'cli', 'groovy-library', 'skip')]
    [string]$OrbitMode = 'auto',
    [string[]]$AllowedToolsets = @(),
    [string[]]$ExpectedToolset = @(),
    [string]$ExpectedVsVersion = '',
    [string]$ExpectedCompiler = '',
    [string]$ExpectedOrbitVersion = '',
    [string[]]$ExpectedSharedLib = @(),
    [string]$MsbuildLogPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# S21: compiler, conan and orbit are looked up like every other kit tool (Resolve-SbomKitTool): an application from an
# absolute PATH entry, never from below -RepoRoot (TOOL_IN_REPO_IGNORED) - the version probe runs the program.
# .NET only before this line: a module cmdlet (Join-Path) would be resolved before SbomKitEnv.ps1 is loaded
. ([System.IO.Path]::Combine($PSScriptRoot, 'SbomKitEnv.ps1'))

# B2 (Jenkins-Nachlauf 2026-11-30): 'powershell -File' (run_sbom_pipeline.sh) can pass only one string per parameter;
# a comma-separated -ExpectedToolset list is split here, so both pipelines hand over the same set
$ExpectedToolset = [string[]]@(@($ExpectedToolset) | ForEach-Object { ([string]$_).Split(',') } | ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne '' })

$violations = New-Object System.Collections.Generic.List[string]
# S21 (CR-L07): every comparison of a pinned value with this agent counts; 0 checks is exit 2 (nothing verified), never
# PREFLIGHT_PASS. A violation counts as a check.
$script:ChecksRun = 0

function Add-Violation {
    param([string]$Message)
    $script:ChecksRun++
    $violations.Add($Message)
    Write-Output "PREFLIGHT_FAIL: $Message"
}

function Write-PreflightOk {
    param([string]$Message)
    $script:ChecksRun++
    Write-Output "PREFLIGHT_OK: $Message"
}

# S21: input that cannot be used (missing -RepoRoot / -ManifestPath, unreadable manifest) is exit 2, not a violation
function Stop-PreflightUnusable {
    param([string]$Message)
    [Console]::Error.WriteLine("FATAL_NOTHING_VERIFIED: $Message")
    exit 2
}

# S21 (CR-L08/L09): the version a tool reports (first dotted number of its output) and its exit code; a pin matches
# only at a component boundary ('2.1' matches 2.1 and 2.1.5, not 2.11.0; '12' matches 12.2.0, not 120.1).
function Get-ToolReportedVersion {
    param([string]$Exe, [string[]]$Arguments)
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $text = ''
    $rc = 1
    try {
        $global:LASTEXITCODE = 0
        $text = (& $Exe @Arguments 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } catch {
        $text = $_.Exception.Message
        $rc = 1
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $ver = ''
    $m = [regex]::Match($text, '(?<![0-9.])([0-9]+\.[0-9]+(?:\.[0-9]+)*)')
    if ($m.Success) { $ver = $m.Groups[1].Value }
    return @{ Rc = $rc; Text = $text.Trim(); Version = $ver }
}

function Test-VersionPin {
    param([string]$Version, [string]$Pin)
    $p = $Pin.Trim() -replace '\.x$', ''
    if ([string]::IsNullOrEmpty($Version) -or [string]::IsNullOrEmpty($p)) { return $false }
    return ($Version -match ('^' + [regex]::Escape($p) + '(?:\.|$)'))
}

function Get-OptionalProp {
    param(
        [object]$Obj,
        [string]$PropName
    )
    if ($null -eq $Obj) {
        return $null
    }
    if ($Obj.PSObject.Properties.Match($PropName).Count -gt 0) {
        return $Obj.$PropName
    }
    return $null
}

function Strip-JsoncComments {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $Text
    }
    # Remove /* ... */ and // ... outside of JSON strings
    $pattern = '"(?:\\.|[^"\\])*"|/\*[\s\S]*?\*/|//[^\r\n]*'
    $noComments = [regex]::Replace($Text, $pattern, {
        param($m)
        $val = $m.Value
        if ($val.StartsWith('/*') -or $val.StartsWith('//')) {
            return ' '
        }
        return $val
    })
    return [regex]::Replace($noComments, ',\s*([}\]])', '$1')
}

function Test-DirectoryBuildPin {
    param(
        [string]$StartDir,
        [string]$StopDir,
        [string[]]$ValidToolsets
    )
    $current = (Resolve-Path -LiteralPath $StartDir).Path
    $root = (Resolve-Path -LiteralPath $StopDir).Path.TrimEnd('\', '/')
    while ($current) {
        foreach ($propsName in @('Directory.Build.props', 'Directory.Build.targets')) {
            $candidate = Join-Path $current $propsName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $content = Get-Content -LiteralPath $candidate -Raw -ErrorAction SilentlyContinue
                if ($content) {
                    $matches = [regex]::Matches($content, '<PlatformToolset>\s*([^<\s]+)\s*</PlatformToolset>')
                    foreach ($m in $matches) {
                        $ts = $m.Groups[1].Value.Trim()
                        if ($ValidToolsets -contains $ts) {
                            return $true
                        }
                    }
                }
            }
        }
        if ($current.TrimEnd('\', '/') -eq $root) {
            break
        }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) {
            break
        }
        $current = $parent
    }
    return $false
}

function Get-AllowedToolsetsForPin {
    param(
        [string[]]$ExplicitAllowed,
        [string[]]$ExpectedList,
        [string]$VcToolsPin,
        [string]$VsPin
    )
    if (@($ExpectedList).Count -gt 0) {
        return @($ExpectedList | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    if (@($ExplicitAllowed).Count -gt 0) {
        return @($ExplicitAllowed | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $legacyDrivers = @('WindowsKernelModeDriver10.0', 'WindowsApplicationForDrivers10.0')
    $v143Set = @('v143', 'v142', 'v141', 'v140', 'v120', 'v110', 'v100') + $legacyDrivers
    if (-not [string]::IsNullOrWhiteSpace($VcToolsPin)) {
        if ($VcToolsPin -match '^14\.5' -or $VcToolsPin -match '^v145') {
            return @('v145', 'v144') + $v143Set
        }
        if ($VcToolsPin -match '^v144') {
            return @('v144') + $v143Set
        }
        if ($VcToolsPin -match '^14\.[34]' -or $VcToolsPin -match '^v143') {
            return $v143Set
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($VsPin)) {
        if ($VsPin -match '2026|^18') {
            return @('v145', 'v144') + $v143Set
        }
        if ($VsPin -match '2022|^17') {
            return $v143Set
        }
    }
    return @()
}

$resolvedRoot = $null
if (-not [string]::IsNullOrWhiteSpace($RepoRoot) -and (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    $resolvedRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
    Add-SbomKitForbiddenRoot -PathValue $resolvedRoot
} else {
    # S21 (CR-L07): a missing repository root skipped every project-file check and still ended in PREFLIGHT_PASS
    Stop-PreflightUnusable "TOOLCHAIN_PIN_REPO_ROOT_MISSING: -RepoRoot '$RepoRoot' is not a directory; the project files cannot be checked"
}

# 0. Load optional manifest toolchain configuration (if present)
$manifestToolchain = $null
$resolvedManifest = ''
if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        Stop-PreflightUnusable "TOOLCHAIN_PIN_MANIFEST_MISSING: -ManifestPath '$ManifestPath' not found; its pins cannot be checked"
    } else {
        $resolvedManifest = (Resolve-Path -LiteralPath $ManifestPath).Path
    }
} elseif ($null -ne $resolvedRoot) {
    $defaultManifest = Join-Path $resolvedRoot '.sbom\manifest.json'
    if (Test-Path -LiteralPath $defaultManifest -PathType Leaf) {
        $resolvedManifest = $defaultManifest
    }
}

if (-not [string]::IsNullOrWhiteSpace($resolvedManifest)) {
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $mRaw = [System.IO.File]::ReadAllText($resolvedManifest, $utf8NoBom)
        if (-not [string]::IsNullOrWhiteSpace($mRaw)) {
            $mObj = $null
            try {
                $mObj = $mRaw | ConvertFrom-Json
            } catch {
                $mObj = (Strip-JsoncComments -Text $mRaw) | ConvertFrom-Json
            }
            $manifestToolchain = Get-OptionalProp -Obj $mObj -PropName 'toolchain'
        }
    } catch {
        Stop-PreflightUnusable "TOOLCHAIN_PIN_MANIFEST_UNREADABLE: failed to parse manifest '$resolvedManifest': $($_.Exception.Message)"
    }
}

$manifestCompiler = [string](Get-OptionalProp -Obj $manifestToolchain -PropName 'compiler')
$manifestVsVersion = [string](Get-OptionalProp -Obj $manifestToolchain -PropName 'vs_version')
$manifestVcTools = [string](Get-OptionalProp -Obj $manifestToolchain -PropName 'vctools_version')
$manifestOrbitVer = [string](Get-OptionalProp -Obj $manifestToolchain -PropName 'orbit_version')
$manifestConanVer = [string](Get-OptionalProp -Obj $manifestToolchain -PropName 'conan_version')
$manifestWinSdk = [string](Get-OptionalProp -Obj $manifestToolchain -PropName 'windows_sdk')

$effectiveVsPin = if (-not [string]::IsNullOrWhiteSpace($ExpectedVsVersion)) { $ExpectedVsVersion.Trim() } else { $manifestVsVersion.Trim() }
$effectiveCompiler = if (-not [string]::IsNullOrWhiteSpace($ExpectedCompiler)) { $ExpectedCompiler.Trim() } else { $manifestCompiler.Trim() }
$effectiveVcToolsPin = if (-not [string]::IsNullOrWhiteSpace($VCToolsVersionOverride)) { $VCToolsVersionOverride.Trim() } else { $manifestVcTools.Trim() }
$effectiveOrbitPin = if (-not [string]::IsNullOrWhiteSpace($ExpectedOrbitVersion)) { $ExpectedOrbitVersion.Trim() } else { $manifestOrbitVer.Trim() }

$explicitAllowedPassed = $PSBoundParameters.ContainsKey('AllowedToolsets') -and (@($AllowedToolsets).Count -gt 0)
$explicitExpectedPassed = (@($ExpectedToolset).Count -gt 0)
$hasMsvcOrVsPin = (
    $explicitAllowedPassed -or
    $explicitExpectedPassed -or
    (-not [string]::IsNullOrWhiteSpace($effectiveVsPin)) -or
    (-not [string]::IsNullOrWhiteSpace($effectiveVcToolsPin)) -or
    ($effectiveCompiler -match '(?i)^(?:msvc|vs|cl)$')
)

# 1. Visual Studio installation check (only enforced when VS version is explicitly pinned)
if (-not [string]::IsNullOrWhiteSpace($effectiveVsPin) -and -not $AllowMissingVisualStudio) {
    $pf86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    $pf64 = [Environment]::GetEnvironmentVariable('ProgramFiles')
    $vswhereCandidates = @()
    if ($pf86) { $vswhereCandidates += (Join-Path $pf86 'Microsoft Visual Studio\Installer\vswhere.exe') }
    if ($pf64) { $vswhereCandidates += (Join-Path $pf64 'Microsoft Visual Studio\Installer\vswhere.exe') }
    $vswhere = $vswhereCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1

    if (-not $vswhere) {
        Add-Violation "vswhere.exe not found; cannot verify pinned Visual Studio version '$effectiveVsPin'."
    } else {
        $wantMajor = if ($effectiveVsPin -match '2026|^18') { 18 } elseif ($effectiveVsPin -match '2022|^17') { 17 } elseif ($effectiveVsPin -match '2019|^16') { 16 } else { 0 }
        if ($wantMajor -gt 0) {
            $range = "[$wantMajor.0,$($wantMajor + 1).0)"
            $global:LASTEXITCODE = 0
            $vsMatchPaths = @(& $vswhere -products * -version $range -latest `
                -requires 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' `
                -property installationPath 2>$null |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $vswhereExit = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
            if ($vswhereExit -ne 0 -or @($vsMatchPaths).Count -eq 0) {
                Add-Violation "Pinned Visual Studio ($effectiveVsPin / $range) C++ tools not found via vswhere."
            } else {
                Write-PreflightOk "Pinned Visual Studio ($effectiveVsPin) found at '$($vsMatchPaths[0])'"
            }

            if ($wantMajor -lt 18 -and -not $AllowVS2026SideBySide -and [string]::IsNullOrWhiteSpace($VCToolsVersionOverride)) {
                $global:LASTEXITCODE = 0
                $vs2026Paths = @(& $vswhere -products * -version '[18.0,)' `
                    -requires 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' `
                    -property installationPath 2>$null |
                    Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                if (@($vs2026Paths).Count -gt 0) {
                    Add-Violation "Visual Studio 2026 (18.x) detected side-by-side while pinned to VS '$effectiveVsPin' (pass -AllowVS2026SideBySide to allow)."
                }
            }
        }
    }
}

# 2. VCToolsVersion / VisualStudioVersion environment check (only enforced when pinned)
$vsVerEnv = [Environment]::GetEnvironmentVariable('VisualStudioVersion')
if (-not [string]::IsNullOrWhiteSpace($effectiveVsPin) -and -not [string]::IsNullOrWhiteSpace($vsVerEnv)) {
    if (($effectiveVsPin -match '2022|^17') -and ($vsVerEnv -notmatch '^17\.')) {
        Add-Violation "VisualStudioVersion '$vsVerEnv' does not match pinned '$effectiveVsPin'."
    } elseif (($effectiveVsPin -match '2026|^18') -and ($vsVerEnv -notmatch '^18\.')) {
        Add-Violation "VisualStudioVersion '$vsVerEnv' does not match pinned '$effectiveVsPin'."
    } elseif ($effectiveVsPin -match '2022|^17|2026|^18') {
        Write-PreflightOk "VisualStudioVersion '$vsVerEnv' matches pinned '$effectiveVsPin'"
    }
}

$vcToolsActive = if (-not [string]::IsNullOrWhiteSpace($VCToolsVersionOverride)) {
    $VCToolsVersionOverride.Trim()
} else {
    $envVc = [Environment]::GetEnvironmentVariable('VCToolsVersion')
    if ($null -eq $envVc) { '' } else { $envVc.Trim() }
}

if (-not [string]::IsNullOrWhiteSpace($manifestVcTools) -and -not [string]::IsNullOrWhiteSpace($vcToolsActive)) {
    $escapedPin = [regex]::Escape($manifestVcTools.Trim())
    if ($vcToolsActive -notmatch "^$escapedPin") {
        Add-Violation "Active VCToolsVersion '$vcToolsActive' does not match manifest pin '$manifestVcTools'."
    } else {
        Write-PreflightOk "VCToolsVersion='$vcToolsActive' matches manifest pin '$manifestVcTools'"
    }
} elseif (-not [string]::IsNullOrWhiteSpace($vcToolsActive)) {
    # J-1: without a manifest vctools pin the override must not count as its own pin. It is checked
    # against the toolset family the caller expects (-ExpectedToolset/-AllowedToolsets/VS pin):
    # a VS 2026 compiler (14.5x / v145) under a v143 (VS 2022) expectation is a violation.
    $expectSet = @(@($ExpectedToolset) + @($AllowedToolsets) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $expectV143Only = (
        (($expectSet -contains 'v143') -and -not ($expectSet -contains 'v145')) -or
        ((@($expectSet).Count -eq 0) -and ($effectiveVsPin -match '2022|^17'))
    )
    $activeIsV145 = ($vcToolsActive -match '^14\.5' -or $vcToolsActive -match '^v145')
    if ($expectV143Only -and $activeIsV145) {
        Add-Violation "Active VCToolsVersion '$vcToolsActive' is a VS 2026 (v145) compiler, but the expected toolset is v143 (VS 2022)."
    } elseif ($expectV143Only -or @($expectSet).Count -gt 0 -or -not [string]::IsNullOrWhiteSpace($effectiveVsPin)) {
        Write-PreflightOk "VCToolsVersion '$vcToolsActive' fits the expected toolset ($(@($expectSet) -join ', ')$effectiveVsPin)"
    } else {
        Write-Output "PREFLIGHT_WARN: VCToolsVersion '$vcToolsActive' active, but neither the manifest (toolchain.vctools_version) nor -ExpectedToolset/-ExpectedVsVersion pins a toolset; nothing to compare against."
    }
}

# 3. MSBuild / Visual Studio project file checks (only enforced when a toolset/VS/MSVC pin is active)
$effectiveAllowedToolsets = Get-AllowedToolsetsForPin `
    -ExplicitAllowed $AllowedToolsets `
    -ExpectedList $ExpectedToolset `
    -VcToolsPin $effectiveVcToolsPin `
    -VsPin $effectiveVsPin

$isV143FamilyPin = (
    ($effectiveVcToolsPin -match '^14\.[34]') -or
    ($effectiveVsPin -match '2022|^17') -or
    (($effectiveAllowedToolsets -contains 'v143') -and -not ($effectiveAllowedToolsets -contains 'v145'))
)

if ($null -ne $resolvedRoot -and $hasMsvcOrVsPin -and @($effectiveAllowedToolsets).Count -gt 0) {
    $propsFiles = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -Include 'Directory.Build.props', 'Directory.Build.targets' -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]|[\\/]node_modules[\\/]' })
    foreach ($pf in $propsFiles) {
        $pfRaw = Get-Content -LiteralPath $pf.FullName -Raw -ErrorAction SilentlyContinue
        if ($pfRaw) {
            $pfMatches = [regex]::Matches($pfRaw, '<PlatformToolset>\s*([^<\s]+)\s*</PlatformToolset>')
            foreach ($pm in $pfMatches) {
                $pfTs = $pm.Groups[1].Value.Trim()
                if ($pfTs -notmatch '^\$\(' -and -not ($effectiveAllowedToolsets -contains $pfTs)) {
                    Add-Violation "PlatformToolset '$pfTs' in $($pf.FullName) does not match pinned toolsets ($($effectiveAllowedToolsets -join ', '))"
                }
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($effectiveVsPin)) {
        $slnFiles = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -Filter '*.sln' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]|[\\/]node_modules[\\/]' })
        foreach ($sln in $slnFiles) {
            $slnRaw = Get-Content -LiteralPath $sln.FullName -Raw -ErrorAction SilentlyContinue
            if ($slnRaw -and ($effectiveVsPin -match '2022|^17')) {
                if ($slnRaw -match '(?m)^#\s*Visual Studio Version\s+18\b' -or $slnRaw -match '(?m)^VisualStudioVersion\s*=\s*18\.') {
                    Add-Violation "Visual Studio 18 (VS 2026) header in $($sln.FullName) conflicts with pinned VS '$effectiveVsPin'"
                }
            }
        }
    }

    $vcxprojFiles = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -Filter '*.vcxproj' -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]|[\\/]node_modules[\\/]' })
    foreach ($proj in $vcxprojFiles) {
        $projRaw = Get-Content -LiteralPath $proj.FullName -Raw -ErrorAction SilentlyContinue
        if (-not $projRaw) { continue }
        $toolsetMatches = [regex]::Matches($projRaw, '<PlatformToolset>\s*([^<\s]+)\s*</PlatformToolset>')
        $hasAllowedToolset = $false
        $hasBadToolset = $false
        foreach ($m in $toolsetMatches) {
            $tsVal = $m.Groups[1].Value.Trim()
            if ($tsVal -match '^\$\(') { continue }
            if ($effectiveAllowedToolsets -contains $tsVal) {
                $hasAllowedToolset = $true
            } else {
                Add-Violation "Unsupported PlatformToolset '$tsVal' in $($proj.FullName) (pinned: $($effectiveAllowedToolsets -join ', '))"
                $hasBadToolset = $true
            }
        }
        if (-not $hasBadToolset -and -not $hasAllowedToolset -and ($explicitExpectedPassed -or $explicitAllowedPassed)) {
            $dirPinned = Test-DirectoryBuildPin -StartDir $proj.DirectoryName -StopDir $resolvedRoot -ValidToolsets $effectiveAllowedToolsets
            if (-not $dirPinned) {
                Add-Violation "Unpinned .vcxproj lacks expected <PlatformToolset> ($($effectiveAllowedToolsets -join ', ')): $($proj.FullName)"
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($manifestWinSdk)) {
            $sdkMatches = [regex]::Matches($projRaw, '<WindowsTargetPlatformVersion>\s*([^<\s]+)\s*</WindowsTargetPlatformVersion>')
            foreach ($sm in $sdkMatches) {
                $sdkVal = $sm.Groups[1].Value.Trim()
                if ($sdkVal -notmatch '^\$\(' -and $sdkVal -ne $manifestWinSdk.Trim()) {
                    Add-Violation "WindowsTargetPlatformVersion '$sdkVal' in $($proj.FullName) does not match manifest pin '$manifestWinSdk'"
                }
            }
        }
    }
    if (@($vcxprojFiles).Count -gt 0 -and $violations.Count -eq 0) {
        Write-Output "PREFLIGHT_OK: Checked $(@($vcxprojFiles).Count) .vcxproj file(s) against pinned toolsets ($($effectiveAllowedToolsets -join ', '))."
    }
    # S21 (CR-L07): the project files compared with the pinned toolsets count as one check (0 files: nothing compared)
    if ((@($propsFiles).Count + @($vcxprojFiles).Count) -gt 0) { $script:ChecksRun++ }
}

if (-not [string]::IsNullOrWhiteSpace($MsbuildLogPath)) {
    if (-not (Test-Path -LiteralPath $MsbuildLogPath -PathType Leaf)) {
        Add-Violation "MSBuild log not found: $MsbuildLogPath"
    } elseif ($isV143FamilyPin) {
        $logRaw = Get-Content -LiteralPath $MsbuildLogPath -Raw -ErrorAction SilentlyContinue
        if ($logRaw -and $logRaw -match '(?i)\bv14[5-9]\b|\bv1[5-9]\d\b|VCToolsVersion\s*=\s*14\.5\d|VisualStudioVersion\s*=\s*18\.') {
            Add-Violation "Mismatched v145+ / VS 2026 toolset trace found in MSBuild log under v143 pin: $MsbuildLogPath"
        }
    }
}

# 4. Non-MSVC compiler / toolset checks when explicitly requested in manifest or -ExpectedCompiler / -ExpectedToolset
# S21 (CR-L08): '-ExpectedToolset gcc-12' pins gcc version 12 - the version was dropped and only 'gcc on PATH' checked.
# Now the compiler's own report is compared at a component boundary (gcc 12.2.0 fits 12, gcc 13.1.0 and 120.1 do not);
# a failing version query or an answer without a version is a violation.
$compilerCandidates = New-Object System.Collections.Generic.List[object]
if (-not [string]::IsNullOrWhiteSpace($effectiveCompiler) -and $effectiveCompiler -notmatch '(?i)^(?:msvc|vs|cl)$') {
    $compilerCandidates.Add(@{ Cmd = $effectiveCompiler; Ver = '' })
}
foreach ($tsItem in $ExpectedToolset) {
    $tsMatch = [regex]::Match($tsItem, '(?i)^(gcc|g\+\+|clang|clang\+\+|rustc|go|dotnet|javac)(?:[-_]?([0-9][0-9.]*))?$')
    if ($tsMatch.Success) {
        $baseCmd = $tsMatch.Groups[1].Value
        $tsVer = $tsMatch.Groups[2].Value.TrimEnd('.')
        if (@($compilerCandidates | Where-Object { $_.Cmd -eq $baseCmd -and $_.Ver -eq $tsVer }).Count -eq 0) {
            $compilerCandidates.Add(@{ Cmd = $baseCmd; Ver = $tsVer })
        }
    }
}
foreach ($comp in $compilerCandidates) {
    $compCmd = [string]$comp.Cmd
    $foundCmd = Resolve-SbomKitTool -Name $compCmd
    if ($null -eq $foundCmd) {
        if ($AllowMissingCompiler) {
            Write-Output "PREFLIGHT_WARN: Pinned compiler '$compCmd' not found on PATH (allowed by -AllowMissingCompiler)."
        } else {
            Add-Violation "Pinned compiler '$compCmd' not found on PATH."
        }
    } elseif ([string]::IsNullOrEmpty([string]$comp.Ver)) {
        Write-PreflightOk "Pinned compiler '$compCmd' found at '$foundCmd'"
    } else {
        $verArgs = if ($compCmd -ieq 'go') { @('version') } elseif ($compCmd -ieq 'javac') { @('-version') } else { @('--version') }
        $compRep = Get-ToolReportedVersion -Exe $foundCmd -Arguments $verArgs
        if ($compRep.Rc -ne 0) {
            Add-Violation "Pinned compiler '$compCmd' $($verArgs -join ' ') failed with exit code $($compRep.Rc); version $($comp.Ver) cannot be confirmed."
        } elseif (-not $compRep.Version) {
            Add-Violation "Pinned compiler '$compCmd': no version in the output of '$compCmd $($verArgs -join ' ')' ('$($compRep.Text)'); version $($comp.Ver) cannot be confirmed."
        } elseif (-not (Test-VersionPin -Version $compRep.Version -Pin ([string]$comp.Ver))) {
            Add-Violation "Pinned compiler '$compCmd' reports version $($compRep.Version), not the pinned $($comp.Ver) ('$foundCmd')."
        } else {
            Write-PreflightOk "Pinned compiler '$compCmd' $($compRep.Version) matches pin $($comp.Ver) at '$foundCmd'"
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($manifestConanVer)) {
    $conanCmd = Resolve-SbomKitTool -Name 'conan'
    if ($null -eq $conanCmd) {
        Add-Violation "Manifest pins conan_version '$manifestConanVer', but 'conan' CLI was not found on PATH."
    } else {
        # S21 (CR-L09): the pin was a substring of the whole output ('2.1' matched 'Conan version 2.11.0') and the exit
        # code was ignored; now the reported version is compared at a component boundary and a failing call is a violation
        $conanRep = Get-ToolReportedVersion -Exe $conanCmd -Arguments @('--version')
        if ($conanRep.Rc -ne 0) {
            Add-Violation "'conan --version' failed with exit code $($conanRep.Rc) ('$($conanRep.Text)'); manifest pin '$manifestConanVer' cannot be confirmed."
        } elseif (-not (Test-VersionPin -Version $conanRep.Version -Pin $manifestConanVer)) {
            Add-Violation "Conan version '$($conanRep.Text)' does not match manifest pin '$manifestConanVer'."
        } else {
            Write-PreflightOk "Conan $($conanRep.Version) matches manifest pin '$manifestConanVer'"
        }
    }
}

# 5. Generic Groovy Shared Library assertion (only when -ExpectedSharedLib is specified)
if (@($ExpectedSharedLib).Count -gt 0) {
    if ($null -eq $resolvedRoot) {
        Add-Violation "Cannot verify -ExpectedSharedLib because RepoRoot '$RepoRoot' does not exist."
    } else {
        $ciGroovyFiles = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.FullName -notmatch '[\\/]\.git[\\/]|[\\/]node_modules[\\/]' -and
                ($_.Name -match '^Jenkinsfile' -or $_.Extension -ieq '.groovy' -or $_.Extension -ieq '.jenkinsfile')
            })
        $discoveredLibs = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($gf in $ciGroovyFiles) {
            $rawGroovy = Get-Content -LiteralPath $gf.FullName -Raw -ErrorAction SilentlyContinue
            if (-not $rawGroovy) { continue }
            $cleanedGroovy = [regex]::Replace($rawGroovy, '("""[\s\S]*?"""|''''''[\s\S]*?''''''|"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''|/\*[\s\S]*?\*/|//[^\r\n]*)', {
                param($m)
                $tok = $m.Value
                if ($tok.StartsWith('/*') -or $tok.StartsWith('//')) { return ' ' }
                return $tok
            })
            foreach ($lm in [regex]::Matches($cleanedGroovy, '@Library\s*(?:\(([^)]*)\)|([''"][^''"]+[''"]))')) {
                $inner = if ($lm.Groups[1].Success) { $lm.Groups[1].Value } else { $lm.Groups[2].Value }
                foreach ($qm in [regex]::Matches($inner, '[''"]([^''"]+)[''"]')) {
                    $libSpec = $qm.Groups[1].Value.Trim()
                    $libBase = ($libSpec -split '@', 2)[0].Trim()
                    [void]$discoveredLibs.Add($libSpec)
                    [void]$discoveredLibs.Add($libBase)
                }
            }
        }
        foreach ($reqLib in $ExpectedSharedLib) {
            $reqTrim = $reqLib.Trim()
            if ([string]::IsNullOrWhiteSpace($reqTrim)) { continue }
            if (-not $discoveredLibs.Contains($reqTrim)) {
                Add-Violation "Expected Jenkins/Groovy @Library('$reqTrim') not found under '$resolvedRoot'."
            } else {
                Write-PreflightOk "Found expected Groovy shared library '$reqTrim'"
            }
        }
    }
}

# 6. Orbit check (only enforced when pinned in manifest/params, -OrbitMode cli, or override/env provided)
# S21 (CR-L10): ORBIT_VERSION from the environment no longer stands in for the orbit CLI (any job could set it and
# pass the pin without the tool); only the explicit -OrbitVersionOverride does, and is named as not measured.
$envOrbitVer = [Environment]::GetEnvironmentVariable('ORBIT_VERSION')
if (-not [string]::IsNullOrWhiteSpace($envOrbitVer)) {
    Write-Output "PREFLIGHT_WARN: ORBIT_VERSION_IGNORED: ORBIT_VERSION='$envOrbitVer' from the environment is not used; the Orbit version is read from the orbit CLI (-OrbitVersionOverride states it explicitly)."
}
$orbitRequested = (
    (-not [string]::IsNullOrWhiteSpace($OrbitVersionOverride)) -or
    (-not [string]::IsNullOrWhiteSpace($effectiveOrbitPin)) -or
    ($OrbitMode -eq 'cli')
)

if ($OrbitMode -eq 'skip') {
    Write-Output "PREFLIGHT_WARN: Orbit check skipped via -OrbitMode skip."
} elseif (-not $orbitRequested) {
    Write-Output "PREFLIGHT_OK: No Orbit pin configured; skipping Orbit CLI check."
} else {
    $orbitRaw = $null
    $orbitFromOverride = $false
    if (-not [string]::IsNullOrWhiteSpace($OrbitVersionOverride)) {
        $orbitRaw = $OrbitVersionOverride
        $orbitFromOverride = $true
    } else {
        $orbitCmd = Resolve-SbomKitTool -Name 'orbit'
        if ($null -ne $orbitCmd) {
            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                $global:LASTEXITCODE = 0
                $orbitRaw = (& $orbitCmd --version 2>&1) | Out-String
                $orbitExit = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
            } finally {
                $ErrorActionPreference = $prevPref
            }
            # S21: a failing call is a violation also when it printed something (a version in an error text is no answer)
            if ($orbitExit -ne 0) {
                Add-Violation "orbit --version failed with exit code $orbitExit."
                $orbitRaw = $null
            }
        } elseif ($OrbitMode -eq 'groovy-library' -or $AllowMissingOrbit) {
            Write-Output "PREFLIGHT_WARN: orbit CLI not found; skipped via -OrbitMode/-AllowMissingOrbit."
        } else {
            Add-Violation "Orbit CLI not found on PATH while Orbit check was requested (pass -AllowMissingOrbit or -OrbitMode skip/groovy-library)."
        }
    }

    if ($null -ne $orbitRaw) {
        $parsedVerStr = $null
        if ($orbitRaw -match '(?im)(?:orbit(?:[ \t]+(?:cli|tool|sdk))?(?:[ \t]+version)?[ \t]*[:= \t]+v?|^[ \t]*version[ \t]*[:= \t]+v?)(\d+\.\d+(?:\.\d+)?)\b') {
            $parsedVerStr = $Matches[1]
        } elseif ($orbitFromOverride -and $orbitRaw -match '^\s*v?(\d+\.\d+(?:\.\d+)?)\s*$') {
            $parsedVerStr = $Matches[1]
        }

        if (-not $parsedVerStr) {
            Add-Violation "Unable to parse Orbit version from '$($orbitRaw.Trim())'."
        } else {
            $ver = [version]$parsedVerStr
            if ($ver.Major -ge 2000) {
                Add-Violation "Parsed suspicious date-like version '$ver' instead of Orbit version from '$($orbitRaw.Trim())'."
            } elseif (-not [string]::IsNullOrWhiteSpace($effectiveOrbitPin)) {
                $normPin = $effectiveOrbitPin.Trim() -replace '\.x$', ''
                $escOrbit = [regex]::Escape($normPin)
                if ($parsedVerStr -notmatch "^$escOrbit(?:\.|$)") {
                    Add-Violation "Orbit version '$ver' does not match pinned '$effectiveOrbitPin'."
                } else {
                    $orbitSource = if ($orbitFromOverride) { ' (stated by -OrbitVersionOverride, not measured)' } else { '' }
                    Write-PreflightOk "Orbit version '$ver' matches pin '$effectiveOrbitPin'$orbitSource"
                }
            } else {
                Write-Output "PREFLIGHT_INFO: Parsed Orbit version '$ver' (no Orbit pin to compare against)"
            }
        }
    }
}

if ($violations.Count -gt 0) {
    $summary = "PREFLIGHT_FAIL ($($violations.Count) violation(s)): " + ($violations -join ' | ')
    throw $summary
}

# S21 (CR-L07): nothing compared = nothing verified (exit 2), not PREFLIGHT_PASS
if ($script:ChecksRun -eq 0) {
    $manifestShown = if ($resolvedManifest) { "manifest '$resolvedManifest'" } else { 'no manifest' }
    Stop-PreflightUnusable "TOOLCHAIN_PIN_NOTHING_PINNED: 0 toolchain checks ran: neither the toolchain section of the $manifestShown nor -ExpectedToolset / -AllowedToolsets / -ExpectedVsVersion / -ExpectedCompiler / -ExpectedOrbitVersion / -ExpectedSharedLib / -MsbuildLogPath pins anything this agent or repository could be compared against. Pin the toolchain in the manifest (toolchain: vs_version, vctools_version, compiler, conan_version, orbit_version) or skip the check (--skip-toolchain-pin / -SkipToolchainPin)."
}
Write-Output "PREFLIGHT_PASS: Toolchain preflight checks passed ($($script:ChecksRun) check(s))."
exit 0
