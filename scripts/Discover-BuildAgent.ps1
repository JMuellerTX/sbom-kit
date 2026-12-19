<#
.SYNOPSIS
    PowerShell wrapper for discover_environment.py with Windows vswhere.exe, Orbit, Windows SDK, and VCToolsVersion checks.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RepoRoot,
    [Parameter(Mandatory = $true)][string]$OutJson,
    [string]$OutMd,
    [string]$OutDraftManifest,
    [string]$PythonExe = 'python'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# K4: the kit's warning helper (Write-SbomKitWarning: fixed 'WARNING: ' prefix in every UI language)
. ([System.IO.Path]::Combine($PSScriptRoot, 'SbomKitEnv.ps1'))

function Resolve-UnresolvedPath {
    param([Parameter(Mandatory = $true)][string]$PathValue)
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PathValue)
}

function Invoke-NativeCapture {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $rawOutput = & $FilePath @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $lines = @($rawOutput) | ForEach-Object {
        if ($null -ne $_) { $_.ToString() }
    }
    return [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = ($lines -join "`n")
    }
}

function Get-OptionalPropertyValue {
    param(
        [Parameter(Mandatory = $true)]$InputObject,
        [Parameter(Mandatory = $true)][string]$PropertyName,
        [string]$Default = ''
    )
    if ($null -eq $InputObject) { return $Default }
    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $prop -or $null -eq $prop.Value) { return $Default }
    return [string]$prop.Value
}

$resolvedRepoRoot = Resolve-UnresolvedPath $RepoRoot
$resolvedOutJson = Resolve-UnresolvedPath $OutJson
$resolvedOutMd = if ($OutMd) { Resolve-UnresolvedPath $OutMd } else { $null }
$resolvedDraftManifest = if ($OutDraftManifest) { Resolve-UnresolvedPath $OutDraftManifest } else { $null }

$discoverPy = Join-Path $PSScriptRoot 'discover_environment.py'
if (-not (Test-Path $discoverPy)) {
    throw "discover_environment.py not found at: $discoverPy"
}

$pyArgs = @($discoverPy, '--repo-root', $resolvedRepoRoot, '--out-json', $resolvedOutJson)
if ($resolvedOutMd) {
    $pyArgs += @('--out-md', $resolvedOutMd)
}
if ($resolvedDraftManifest) {
    $pyArgs += @('--out-draft-manifest', $resolvedDraftManifest)
}

& $PythonExe @pyArgs
if ($LASTEXITCODE -ne 0) {
    throw "discover_environment.py failed with exit code $LASTEXITCODE"
}

# Probe Windows Visual Studio instances via vswhere.exe
$vswherePath = $null
$progFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
if ($progFilesX86) {
    $candidate = Join-Path $progFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $candidate) {
        $vswherePath = $candidate
    }
}
if (-not $vswherePath) {
    $cmd = Get-Command vswhere.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $vswherePath = $cmd.Source
    }
}

$vsInstances = @()
$vsWarnings = @()
$has17 = $false
$has18 = $false

if ($vswherePath) {
    $vsRes = Invoke-NativeCapture -FilePath $vswherePath -Arguments @('-products', '*', '-all', '-format', 'json')
    if ($vsRes.ExitCode -eq 0 -and $vsRes.Output.Trim()) {
        try {
            $parsed = $vsRes.Output | ConvertFrom-Json
            if ($null -ne $parsed) {
                foreach ($inst in @($parsed)) {
                    if ($null -eq $inst) { continue }
                    $instVer = Get-OptionalPropertyValue $inst 'installationVersion'
                    if ($instVer -match '^17\.') { $has17 = $true }
                    if ($instVer -match '^18\.') { $has18 = $true }
                    $vsInstances += [PSCustomObject]@{
                        displayName         = Get-OptionalPropertyValue $inst 'displayName'
                        installationVersion = $instVer
                        installationPath    = Get-OptionalPropertyValue $inst 'installationPath'
                        channelId           = Get-OptionalPropertyValue $inst 'channelId'
                    }
                }
            }
        } catch {
            $vsWarnings += "Failed to parse vswhere.exe JSON output: $($_.Exception.Message)"
        }
    } elseif ($vsRes.ExitCode -ne 0) {
        $vsWarnings += "vswhere.exe exited with code $($vsRes.ExitCode)."
    }
}

if ($has18) {
    $msg = 'Visual Studio 2026 (18.x) detected via vswhere.exe; verify Orbit 1.43 / v143 compatibility before native builds.'
    $vsWarnings += $msg
    Write-SbomKitWarning $msg
}
if ($vswherePath -and @($vsInstances).Count -gt 0 -and -not $has17) {
    $msg = 'Visual Studio 2022 (17.x) was not found among vswhere.exe instances.'
    $vsWarnings += $msg
    Write-SbomKitWarning $msg
}

$vcTools = [Environment]::GetEnvironmentVariable('VCToolsVersion')
$vcToolsetStatus = 'unset'
if ($vcTools) {
    if ($vcTools -match '^14\.5') {
        $vcToolsetStatus = 'v145_risk'
        $msg = "VCToolsVersion '$vcTools' (14.5* / VS 2026 v145) detected; v143 (14.3x-14.4x) is typically required for pinned native toolchains."
        $vsWarnings += $msg
        Write-SbomKitWarning $msg
    } elseif ($vcTools -match '^14\.[34]') {
        $vcToolsetStatus = 'v143_compatible'
    } else {
        $vcToolsetStatus = 'other'
        $msg = "VCToolsVersion '$vcTools' does not match v143 (14.3x-14.4x)."
        $vsWarnings += $msg
        Write-SbomKitWarning $msg
    }
}

# Probe Orbit CLI version (< 1.45 / 1.43.x constraint)
$orbitCmd = Get-Command orbit -ErrorAction SilentlyContinue
$orbitVersion = $null
$orbitPath = $null
if ($orbitCmd) {
    $orbitPath = $orbitCmd.Source
    $orbitRes = Invoke-NativeCapture -FilePath $orbitPath -Arguments @('--version')
    $orbitOut = $orbitRes.Output.Trim()
    if ($orbitOut -match '(\d+\.\d+(?:\.\d+)?)') {
        $orbitVersion = $Matches[1]
        try {
            $parsedOrbitVer = [version]$orbitVersion
            if ($parsedOrbitVer -ge [version]'1.45.0' -or $parsedOrbitVer.Major -ne 1 -or $parsedOrbitVer.Minor -ne 43) {
                $msg = "Orbit version '$orbitVersion' may violate pinned 1.43.x (< 1.45) toolchain constraint."
                $vsWarnings += $msg
                Write-SbomKitWarning $msg
            }
        } catch {
            $vsWarnings += "Unable to compare parsed Orbit version '$orbitVersion'."
        }
    } elseif ($orbitRes.ExitCode -ne 0) {
        $vsWarnings += "Orbit CLI probe failed (exit $($orbitRes.ExitCode))."
    }
}

# Probe Windows SDK versions from environment and registry
$windowsSdkEnv = [Environment]::GetEnvironmentVariable('WindowsSdkVersion')
$windowsSdkDir = [Environment]::GetEnvironmentVariable('WindowsSdkDir')
$windowsSdkVersions = @()
if ($windowsSdkEnv) {
    $windowsSdkVersions += $windowsSdkEnv.TrimEnd('\')
}
foreach ($regPath in @(
    'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots'
)) {
    if (Test-Path $regPath) {
        try {
            $regItem = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
            if ($null -ne $regItem -and $regItem.PSObject.Properties['KitsRoot10']) {
                $kitsRoot = [string]$regItem.KitsRoot10
                if (-not $windowsSdkDir) { $windowsSdkDir = $kitsRoot }
                $incRoot = Join-Path $kitsRoot 'Include'
                if (Test-Path $incRoot) {
                    $subDirs = @(Get-ChildItem -Path $incRoot -Directory -ErrorAction SilentlyContinue)
                    foreach ($sd in $subDirs) {
                        if ($sd.Name -match '^10\.') {
                            $windowsSdkVersions += $sd.Name
                        }
                    }
                }
            }
        } catch {
            # Ignore inaccessible registry keys
        }
    }
}
$windowsSdkVersions = @($windowsSdkVersions | Select-Object -Unique | Sort-Object)
if (@($windowsSdkVersions).Count -eq 0) {
    $msg = 'No Windows 10/11 SDK versions detected via WindowsSdkVersion or Installed Roots registry.'
    $vsWarnings += $msg
    Write-SbomKitWarning $msg
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (Test-Path $resolvedOutJson) {
    $capRaw = [System.IO.File]::ReadAllText($resolvedOutJson, $utf8NoBom)
    $capObj = $capRaw | ConvertFrom-Json

    $vsSummary = [PSCustomObject]@{
        vswhere_path         = $vswherePath
        has_vs_17_x          = $has17
        has_vs_18_x          = $has18
        vctools_version      = $vcTools
        vctools_status       = $vcToolsetStatus
        orbit_path           = $orbitPath
        orbit_version        = $orbitVersion
        windows_sdk_dir      = $windowsSdkDir
        windows_sdk_versions = @($windowsSdkVersions)
        instances            = @($vsInstances)
        warnings             = @($vsWarnings)
    }

    if ($capObj.PSObject.Properties['windows_visualstudio']) {
        $capObj.windows_visualstudio = $vsSummary
    } else {
        $capObj | Add-Member -MemberType NoteProperty -Name 'windows_visualstudio' -Value $vsSummary
    }

    $updatedJson = ($capObj | ConvertTo-Json -Depth 12) + "`n"
    [System.IO.File]::WriteAllText($resolvedOutJson, $updatedJson, $utf8NoBom)
}

if ($resolvedOutMd -and (Test-Path $resolvedOutMd)) {
    $mdRaw = [System.IO.File]::ReadAllText($resolvedOutMd, $utf8NoBom)
    $bt = [char]96
    $vsDisplay = if ($vswherePath) { "$bt$vswherePath$bt" } else { 'not found' }
    $vcDisplay = if ($vcTools) { "$bt$vcTools$bt ($vcToolsetStatus)" } else { 'unset' }
    $orbitDisplay = if ($orbitVersion) {
        "$bt$orbitVersion$bt ($bt$orbitPath$bt)"
    } elseif ($orbitPath) {
        "found at $bt$orbitPath$bt (version unknown)"
    } else {
        'not found'
    }
    $sdkDisplay = if (@($windowsSdkVersions).Count -gt 0) {
        ((@($windowsSdkVersions) | ForEach-Object { "$bt$_$bt" }) -join ', ')
    } else {
        'none detected'
    }

    $mdLines = @(
        '',
        '## Windows Toolchain, Visual Studio, Orbit & SDK Probe',
        '',
        "- **vswhere.exe:** $vsDisplay",
        "- **Visual Studio 2022 (17.x / v143):** $has17",
        "- **Visual Studio 2026 (18.x / v145):** $has18",
        "- **VCToolsVersion:** $vcDisplay",
        "- **Orbit CLI:** $orbitDisplay",
        "- **Windows SDK Versions:** $sdkDisplay"
    )
    if (@($vsInstances).Count -gt 0) {
        $mdLines += ''
        $mdLines += '### Visual Studio Instances'
        foreach ($inst in @($vsInstances)) {
            $mdLines += "- $($inst.displayName) ($($inst.installationVersion)): $bt$($inst.installationPath)$bt"
        }
    }
    if (@($vsWarnings).Count -gt 0) {
        $mdLines += ''
        $mdLines += '### Windows Toolchain Warnings'
        foreach ($w in @($vsWarnings)) {
            $mdLines += "- WARNING: $w"
        }
    }
    $mdUpdated = $mdRaw.TrimEnd("`r", "`n") + "`n" + ($mdLines -join "`n") + "`n"
    [System.IO.File]::WriteAllText($resolvedOutMd, $mdUpdated, $utf8NoBom)
}

Write-Output "DISCOVER_AGENT_COMPLETE: $resolvedOutJson"
exit 0
