<#
.SYNOPSIS
    PowerShell wrapper for generate_subsystem_sboms.py.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$RepoRoot,
    [Parameter(Mandatory = $true)][string]$ConfigDir,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Manifest,
    [string]$ConanGraph,
    [switch]$DryRun,
    [switch]$AllowSyftFallback,
    [switch]$AllowPartial,
    # 0-component part = WARNING instead of exit 2 (FATAL_NOTHING_VERIFIED / FATAL_EMPTY_PART)
    [switch]$AllowEmpty,
    # product name the merge uses: a part root named like it (without own purl/hashes/licenses) does not count as
    # content of a part. Default: product.name of -Manifest.
    [string]$ProductName,
    [string]$PythonExe = 'python'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# CR-P04 / G2-pipeline-01/-02/-04/-10, same rules as Invoke-SbomPipeline.ps1: PATH, PYTHON* variables, tool resolution
# and native argument passing (SbomKitEnv.ps1); the step runs through sbomkit_step.py; SBOM_EXTRA_EXCLUDE_GLOBS from the
# caller's environment is not used (exclusions belong in the manifest's exclude_paths).
# .NET only: a module cmdlet (Join-Path) would be resolved before SbomKitEnv.ps1 cleans PSModulePath
. ([System.IO.Path]::Combine($PSScriptRoot, 'SbomKitEnv.ps1'))
Initialize-SbomKitEnvironment
$callerExtra = [Environment]::GetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS')
if (-not [string]::IsNullOrEmpty($callerExtra)) {
    [Console]::Error.WriteLine("SBOM_EXTRA_EXCLUDE_GLOBS_IGNORED: '$callerExtra' from the environment is not used (it would exclude product paths from every scan without a trace in the manifest or the run summary; use the manifest's exclude_paths)")
}
[Environment]::SetEnvironmentVariable('SBOM_EXTRA_EXCLUDE_GLOBS', [NullString]::Value, 'Process')

function Resolve-UnresolvedPath {
    param([Parameter(Mandatory = $true)][string]$PathValue)
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PathValue)
}

$scriptPy = Join-Path $PSScriptRoot 'generate_subsystem_sboms.py'
if (-not (Test-Path $scriptPy)) {
    throw "generate_subsystem_sboms.py not found at: $scriptPy"
}

$resolvedRepoRoot = Resolve-UnresolvedPath $RepoRoot
Add-SbomKitForbiddenRoot -PathValue $resolvedRepoRoot
$pythonResolved = Resolve-SbomKitTool -Name $PythonExe
if ([string]::IsNullOrWhiteSpace($pythonResolved)) {
    [Console]::Error.WriteLine("ERROR: -PythonExe '$PythonExe' not found (a name is looked up on PATH outside the repository, a path is used as given)")
    exit 2
}
$resolvedConfigDir = Resolve-UnresolvedPath $ConfigDir
$resolvedOutDir = Resolve-UnresolvedPath $OutDir

$pyArgs = @(
    (Join-Path $PSScriptRoot 'sbomkit_step.py'),
    $scriptPy,
    '--repo-root', $resolvedRepoRoot,
    '--config-dir', $resolvedConfigDir,
    '--out-dir', $resolvedOutDir
)
if ($Manifest) {
    $pyArgs += @('--manifest', (Resolve-UnresolvedPath $Manifest))
}
if ($ConanGraph) {
    $pyArgs += @('--conan-graph', (Resolve-UnresolvedPath $ConanGraph))
}
if ($DryRun.IsPresent) {
    $pyArgs += '--dry-run'
}
if ($AllowSyftFallback.IsPresent) {
    $pyArgs += '--allow-syft-fallback'
}
if ($AllowPartial.IsPresent) {
    $pyArgs += '--allow-partial'
}
if ($AllowEmpty.IsPresent) {
    $pyArgs += '--allow-empty'
}
if ($ProductName) {
    $pyArgs += @('--product-name', $ProductName)
}

$nativeArgs = Get-SbomKitNativeArguments -Exe $pythonResolved -Arguments $pyArgs
& $pythonResolved @nativeArgs
$exitCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 1 }
if ($exitCode -ne 0) {
    Write-Error "generate_subsystem_sboms.py failed with exit code $exitCode" -ErrorAction Continue
    exit $exitCode
}

exit 0
