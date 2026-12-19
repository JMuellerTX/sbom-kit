<#
.SYNOPSIS
    Fail-closed Grype wrapper that isolates scanner crashes from threshold findings.
.DESCRIPTION
    Same environment rules as Invoke-SbomPipeline.ps1, also when called on its own (SbomKitEnv.ps1): relative/empty
    PATH entries and PYTHONPATH & co. are dropped, grype is resolved with Resolve-SbomKitTool (a name only from
    absolute PATH entries as an application, never an alias or function and never below -RepoRoot; a value with a
    directory part is used as given), arguments are passed with Get-SbomKitNativeArguments (Windows PowerShell 5.1).
    The JSON check runs in PowerShell itself (ConvertFrom-Json); no Python is started.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SbomPath,
    [string]$Config = '',
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$GrypeExe = 'grype',
    [string]$FailOn = 'high',
    [switch]$FailOnScanError,
    # repository under test: grype is never taken from below it (Invoke-SbomPipeline.ps1 passes it)
    [string]$RepoRoot = '',
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$ExtraArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# .NET only: a module cmdlet (Join-Path) would be resolved before SbomKitEnv.ps1 cleans PSModulePath
. ([System.IO.Path]::Combine($PSScriptRoot, 'SbomKitEnv.ps1'))
Initialize-SbomKitEnvironment
if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
    Add-SbomKitForbiddenRoot -PathValue ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RepoRoot))
}

if (-not (Test-Path -LiteralPath $SbomPath -PathType Leaf)) {
    throw "SBOM file not found: $SbomPath"
}
if ($Config -and -not (Test-Path -LiteralPath $Config -PathType Leaf)) {
    throw "Grype config file not found: $Config"
}

if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}
$stem = [System.IO.Path]::GetFileNameWithoutExtension($SbomPath)
if ($stem.EndsWith('.cdx')) { $stem = $stem.Substring(0, $stem.Length - 4) }
$jsonOut = Join-Path $OutDir "$stem.grype.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Remove any stale output so a crashed scan can never reuse a previous run's JSON.
if (Test-Path -LiteralPath $jsonOut -PathType Leaf) {
    Remove-Item -LiteralPath $jsonOut -Force
}

$argsList = New-Object System.Collections.Generic.List[string]
$argsList.Add("sbom:$SbomPath")
if ($Config) {
    $argsList.Add('-c')
    $argsList.Add($Config)
}
$argsList.Add('--show-suppressed')
$argsList.Add('-o')
$argsList.Add("json=$jsonOut")

$failOnEnabled = (-not [string]::IsNullOrWhiteSpace($FailOn)) -and ($FailOn -ne 'none')
if ($failOnEnabled) {
    $argsList.Add('--fail-on')
    $argsList.Add($FailOn)
}
if ($ExtraArgs) {
    foreach ($ea in $ExtraArgs) {
        if (-not [string]::IsNullOrWhiteSpace($ea)) {
            $argsList.Add($ea)
        }
    }
}

$allowedExitCodes = if ($failOnEnabled) { @(0, 2) } else { @(0) }
$exitCode = 1
$invokeError = $null
$grypeArgs = $argsList.ToArray()

$grypeResolved = Resolve-SbomKitTool -Name $GrypeExe
if ([string]::IsNullOrWhiteSpace($grypeResolved)) {
    $invokeError = "Grype executable not found: $GrypeExe (a name is looked up on PATH outside the repository, a path is used as given)"
    $exitCode = 127
} else {
    $grypeNativeArgs = Get-SbomKitNativeArguments -Exe $grypeResolved -Arguments $grypeArgs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        & $grypeResolved @grypeNativeArgs
        $exitCode = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } catch {
        $invokeError = $_.Exception.Message
        $exitCode = if ($null -ne $LASTEXITCODE -and [int]$LASTEXITCODE -ne 0) { [int]$LASTEXITCODE } else { 1 }
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

$scanFailed = $false
$failReason = $null

if ($null -ne $invokeError) {
    $scanFailed = $true
    $failReason = $invokeError
} elseif ($exitCode -notin $allowedExitCodes) {
    $scanFailed = $true
    $failReason = "Grype exited with unexpected code $exitCode."
} elseif (-not (Test-Path -LiteralPath $jsonOut -PathType Leaf)) {
    $scanFailed = $true
    $failReason = "Grype did not create output file: $jsonOut"
} elseif ((Get-Item -LiteralPath $jsonOut).Length -le 0) {
    $scanFailed = $true
    $failReason = "Grype produced a 0-byte output file: $jsonOut"
} else {
    try {
        $raw = [System.IO.File]::ReadAllText($jsonOut, $utf8NoBom)
        if ([string]::IsNullOrWhiteSpace($raw)) {
            $scanFailed = $true
            $failReason = "Grype output file contains only whitespace."
        } else {
            # Guard against PS 5.1 ConvertFrom-Json returning $null on empty/invalid inputs
            $parsed = $raw | ConvertFrom-Json
            if ($null -eq $parsed -or -not ($parsed -is [System.Management.Automation.PSObject])) {
                $scanFailed = $true
                $failReason = "Grype output did not deserialize to a JSON object."
            } elseif ($parsed.PSObject.Properties.Match('matches').Count -eq 0 -or $null -eq $parsed.matches -or
                      -not ($parsed.matches -is [System.Array])) {
                # S21 (CR-G12): 'matches' must be a JSON array, as in pipeline_helpers.grype_validate (bash wrapper);
                # an object, a string or a number was accepted here before
                $scanFailed = $true
                $failReason = "Grype JSON output is missing required 'matches' array."
            } elseif ($parsed.PSObject.Properties.Match('scan_failed').Count -gt 0 -and
                      ($parsed.scan_failed -is [bool]) -and $parsed.scan_failed) {
                $scanFailed = $true
                $failReason = "Grype JSON output reported scan_failed=true."
            }
        }
    } catch {
        $scanFailed = $true
        $failReason = "Grype produced invalid JSON: $($_.Exception.Message)"
    }
}

if ($scanFailed) {
    $fallbackObj = [ordered]@{
        scan_failed = $true
        exit_code   = $exitCode
        matches     = @()
        error       = $failReason
    }
    $fallbackJson = $fallbackObj | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($jsonOut, $fallbackJson + "`n", $utf8NoBom)
    Write-SbomKitWarning "GRYPE_SCAN_FAILED (exit=$exitCode): $failReason; wrote fail-closed marker to $jsonOut"
    if ($FailOnScanError) {
        $rc = if ($exitCode -ne 0) { $exitCode } else { 1 }
        exit $rc
    }
    exit 0
}

Write-Output "GRYPE_SCAN_COMPLETED (exit=$exitCode): $jsonOut"
exit 0
