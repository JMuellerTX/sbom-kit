<#
.SYNOPSIS
    Stop the SBOM kit Jenkins testbed (compose project "sbomkit"); volumes are kept by default.
.DESCRIPTION
    Stops and removes the testbed containers of all profiles and the sbomkit-net network. Named volumes
    (sbomkit-*) survive for the next run. Only -Purge removes the sbomkit-* volumes and testbed/jenkins/.work;
    the evidence of earlier runs in .work/runs and .work/win-native is kept unless -PurgeEvidence is given too.
    Never touches containers, images or volumes of other compose projects.
#>
[CmdletBinding()]
param(
    [switch]$Purge,
    # with -Purge: also delete .work/runs (demo logs) and .work/win-native (native Windows checks)
    [switch]$PurgeEvidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PurgeEvidence -and -not $Purge) {
    throw '-PurgeEvidence only works together with -Purge; nothing was stopped or deleted.'
}

$Root = $PSScriptRoot
$ComposeArgs = @('compose', '--project-name', 'sbomkit', '--project-directory', $Root, '-f', (Join-Path $Root 'docker-compose.yml'))
$AllProfiles = @('--profile', 'deptrack', '--profile', 'repo', '--profile', 'git', '--profile', 'mocks', '--profile', 'setup')

$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$null = & docker version --format '{{.Server.Version}}' 2>$null
$dockerRc = $LASTEXITCODE
$ErrorActionPreference = $prev
if ($dockerRc -ne 0) {
    throw 'Docker daemon not reachable; nothing to stop (the testbed does not start Docker itself).'
}

# compose reads .env for variable substitution; without it, required variables would abort 'down'.
$envArgs = @()
if (-not (Test-Path -LiteralPath (Join-Path $Root '.env'))) {
    $envArgs = @('--env-file', (Join-Path $Root '.env.example'))
}

& docker @ComposeArgs @envArgs @AllProfiles down --remove-orphans
if ($LASTEXITCODE -ne 0) { throw "docker compose down failed (exit $LASTEXITCODE)" }
Write-Output 'TESTBED_STOPPED: containers removed, sbomkit-* volumes kept.'

if ($Purge) {
    & docker @ComposeArgs @envArgs @AllProfiles down --remove-orphans --volumes
    if ($LASTEXITCODE -ne 0) { throw "docker compose down (removing volumes) failed (exit $LASTEXITCODE)" }
    $work = Join-Path $Root '.work'
    # CR-V11: .work/runs and .work/win-native hold the evidence that reviews and acceptance reports cite; -Purge keeps
    # them, -PurgeEvidence deletes them as well. Everything else under .work is rebuilt by up.ps1.
    $evidence = @('runs', 'win-native')
    $kept = @()
    if (Test-Path -LiteralPath $work) {
        $full = [System.IO.Path]::GetFullPath($work)
        if (-not $full.StartsWith([System.IO.Path]::GetFullPath($Root), [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to delete '$full' (outside the testbed)"
        }
        foreach ($item in @(Get-ChildItem -LiteralPath $work -Force)) {
            if (-not $PurgeEvidence -and $evidence -contains $item.Name) { $kept += $item.Name; continue }
            Remove-Item -LiteralPath $item.FullName -Recurse -Force
        }
        if ($kept.Count -eq 0) { Remove-Item -LiteralPath $work -Recurse -Force }
    }
    if ($kept.Count -gt 0) {
        Write-Output ('TESTBED_PURGED: sbomkit-* volumes and .work removed; evidence kept in .work: ' + ($kept -join ', ') + ' (-PurgeEvidence deletes it).')
    } else {
        Write-Output 'TESTBED_PURGED: sbomkit-* volumes and .work removed.'
    }
}
