<#
.SYNOPSIS
    Start the SBOM kit Jenkins testbed (compose project "sbomkit") and optionally run the demo pipeline.
.DESCRIPTION
    Acts only inside testbed/jenkins: creates .env from .env.example (DUMMY values), rebuilds the local
    git repositories under .work/git from the kit and examples/demo-polyglot-repo, builds the images,
    generates the DUMMY cosign key pair (once), starts the default services (plus the requested
    profiles) and waits for the controller and the Linux agent.
    It never starts Docker Desktop, never logs in to or pushes to a registry, and never touches
    containers or volumes outside the "sbomkit" project.
.PARAMETER Profiles
    Optional compose profiles: deptrack, repo, git, mocks (all off by default; see README.md for RAM).
.PARAMETER RunDemo
    Trigger the seed job twice (1: defaults = soft gate, registers parameters; 2: GATE_MODE=hard), then the
    negative jobs sbomkit-negative-empty (GATE_MODE=hard) and sbomkit-negative-noscan (GATE_MODE=hard,
    SKIP_GRYPE=true), store console logs and archived artifacts under .work/runs/<timestamp>/ and end with
    DEMO_VERDICT: exit 0 = as expected, 1 = an expectation failed (negative build not FAILURE, hard demo build
    UNSTABLE), 2 = nothing verified (a build ended without a result, or a negative build FAILED without its
    evidence line, i.e. for another reason).
.EXAMPLE
    .\up.ps1 -RunDemo
.EXAMPLE
    .\up.ps1 -Profiles deptrack -RunDemo
#>
[CmdletBinding()]
param(
    [ValidateSet('deptrack', 'repo', 'git', 'mocks')]
    [string[]]$Profiles = @(),
    [switch]$RunDemo,
    [switch]$NoBuild,
    # Only create .env and the local git repositories (no Docker call) - for checks without a daemon.
    [switch]$PrepareOnly,
    [int]$TimeoutMinutes = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = $PSScriptRoot
$KitRoot = (Resolve-Path -LiteralPath (Join-Path $Root '..\..')).Path
$WorkDir = Join-Path $Root '.work'
$ComposeArgs = @('compose', '--project-name', 'sbomkit', '--project-directory', $Root, '-f', (Join-Path $Root 'docker-compose.yml'))
$JobName = 'sbomkit-demo-polyglot'
$NegativeJobName = 'sbomkit-negative-empty'
$NoScanJobName = 'sbomkit-negative-noscan'
# R4-F2: the lines that prove a negative build failed for the expected reason (all must be in its console log).
# negative-hard stops in the generate step (empty product); negative-noscan reaches the policy gate (stage 6).
$NegativeEvidence = [ordered]@{
    'negative-hard'   = @('FATAL_NOTHING_VERIFIED: ')
    'negative-noscan' = @('FATAL_SCAN_INTEGRITY_FAILED: ', 'SBOM policy gate FAILED on a hard-gate build (enforce_gate.py exit 2')
}

function Get-DemoVerdict {
    # CR-V13: -RunDemo states a verdict instead of always ending with exit 0. 2 = nothing checked (a build ended without
    # a result, or - R4-F2 - a negative build FAILED without its evidence line, i.e. for another reason such as the
    # infrastructure), 1 = an expectation failed, 0 = as expected. Whether the hard demo build passes depends on the
    # Grype database of the day; it is reported, not judged - but a hard gate never ends UNSTABLE.
    # $Evidence: label of a negative build -> $true when all its evidence lines are in its console log.
    param([System.Collections.IDictionary]$Results, [System.Collections.IDictionary]$Evidence)
    $names = @('default', 'hard', 'negative-hard', 'negative-noscan')
    $negatives = @('negative-hard', 'negative-noscan')
    $summary = (@($names | ForEach-Object { $_ + '=' + [string]$Results[$_] })) -join ' '
    $notRun = @($names | Where-Object { @('SUCCESS', 'UNSTABLE', 'FAILURE') -cnotcontains [string]$Results[$_] })
    $unproven = @($negatives | Where-Object { [string]$Results[$_] -ceq 'FAILURE' -and -not ($null -ne $Evidence -and $Evidence[$_] -eq $true) })
    $failed = @()
    foreach ($n in $negatives) {
        if ($notRun -notcontains $n -and [string]$Results[$n] -cne 'FAILURE') { $failed += "the negative build $n did not FAIL on a hard gate" }
    }
    if ([string]$Results['hard'] -ceq 'UNSTABLE') { $failed += 'the hard demo build ended UNSTABLE (a hard gate never does)' }
    if ($notRun.Count -gt 0 -or $unproven.Count -gt 0) {
        $why = @()
        if ($notRun.Count -gt 0) { $why += "build(s) without a result: $($notRun -join ', ')" }
        if ($unproven.Count -gt 0) {
            $why += "negative build(s) FAILED without their evidence line in the console log (another cause, e.g. the infrastructure; nothing verified): $($unproven -join ', ')"
        }
        return [pscustomobject]@{ ExitCode = 2; Line = "DEMO_VERDICT: exit 2, $(@($why + $failed) -join '; ') ($summary)" }
    }
    if ($failed.Count -gt 0) {
        return [pscustomobject]@{ ExitCode = 1; Line = "DEMO_VERDICT: exit 1, $($failed -join '; ') ($summary)" }
    }
    return [pscustomobject]@{ ExitCode = 0; Line = "DEMO_VERDICT: exit 0, all builds ran as expected, both negative builds failed with their evidence line ($summary)" }
}

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments, [string]$What)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

function Read-DotEnv {
    param([string]$Path)
    $map = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#') -or $t.IndexOf('=') -lt 1) { continue }
        $i = $t.IndexOf('=')
        $map[$t.Substring(0, $i).Trim()] = $t.Substring($i + 1).Trim()
    }
    return $map
}

function Assert-InsideTestbed {
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith([System.IO.Path]::GetFullPath($WorkDir), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to modify '$full' (outside $WorkDir)"
    }
}

function Copy-Tree {
    # robocopy: exit codes < 8 are success. Excludes caches, local state and the testbed's own work dir.
    param([string]$Source, [string]$Target)
    & robocopy $Source $Target /E /NFL /NDL /NJH /NJS /NP /XD '.work' 'abgleich' '__pycache__' '.pytest_cache' 'build_sbom' '.git' /XF '.env' '*.pyc' | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy $Source -> $Target failed (exit $LASTEXITCODE)" }
    $global:LASTEXITCODE = 0
}

function New-LocalRepo {
    param([string]$Name, [scriptblock]$Populate)
    $stage = Join-Path $WorkDir "stage\$Name"
    $bare = Join-Path $WorkDir "git\$Name.git"
    foreach ($p in @($stage, $bare)) {
        Assert-InsideTestbed $p
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
    }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    & $Populate $stage
    # LF in the repository so bash scripts run on Linux agents regardless of the host's git settings.
    [System.IO.File]::WriteAllText((Join-Path $stage '.gitattributes'), "* text=auto eol=lf`n*.exe binary`n*.dll binary`n*.jar binary`n*.zip binary`n", (New-Object System.Text.UTF8Encoding($false)))
    $git = @('-C', $stage, '-c', 'core.autocrlf=false', '-c', 'user.name=sbomkit-testbed', '-c', 'user.email=testbed@example.invalid', '-c', 'commit.gpgsign=false')
    Invoke-Checked git (@($git) + @('init', '-q', '-b', 'main')) "git init $Name"
    Invoke-Checked git (@($git) + @('add', '-A')) "git add $Name"
    Invoke-Checked git (@($git) + @('commit', '-q', '-m', "testbed snapshot of $Name")) "git commit $Name"
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $bare) | Out-Null
    Invoke-Checked git @('-c', 'core.autocrlf=false', 'clone', '-q', '--bare', $stage, $bare) "git clone --bare $Name"
    $head = (& git -C $bare rev-parse HEAD).Trim()
    Write-Output "LOCAL_REPO: $Name.git @ $head"
}

# --- 1. Docker preflight (never start Docker Desktop ourselves) ---
if (-not $PrepareOnly) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $serverVersion = (& docker version --format '{{.Server.Version}}' 2>$null)
    $dockerRc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($dockerRc -ne 0 -or [string]::IsNullOrWhiteSpace($serverVersion)) {
        throw 'Docker daemon not reachable. Start Docker Desktop in the signed-in user session and re-run; the testbed does not start Docker itself.'
    }
    Write-Output "DOCKER_SERVER: $serverVersion"
}

# --- 2. .env with DUMMY values ---
$envFile = Join-Path $Root '.env'
if (-not (Test-Path -LiteralPath $envFile)) {
    Copy-Item -LiteralPath (Join-Path $Root '.env.example') -Destination $envFile
    Write-Output 'ENV: created .env from .env.example (DUMMY values)'
}
$dotEnv = Read-DotEnv $envFile
$port = if ($dotEnv.ContainsKey('SBOMKIT_JENKINS_PORT')) { $dotEnv['SBOMKIT_JENKINS_PORT'] } else { '18080' }
$baseUrl = "http://127.0.0.1:$port"

# --- 3. Local git repositories (kit + demo product with the unchanged Jenkinsfile template) ---
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
New-LocalRepo -Name 'sbom-kit' -Populate { param($dst) Copy-Tree $KitRoot $dst }
New-LocalRepo -Name 'demo-polyglot-repo' -Populate {
    param($dst)
    Copy-Tree (Join-Path $KitRoot 'examples\demo-polyglot-repo') $dst
    Copy-Item -LiteralPath (Join-Path $KitRoot 'templates\Jenkinsfile.sbom') -Destination (Join-Path $dst 'Jenkinsfile')
    $a = (Get-FileHash -LiteralPath (Join-Path $KitRoot 'templates\Jenkinsfile.sbom') -Algorithm SHA256).Hash
    $b = (Get-FileHash -LiteralPath (Join-Path $dst 'Jenkinsfile') -Algorithm SHA256).Hash
    if ($a -ne $b) { throw 'Jenkinsfile copy differs from templates/Jenkinsfile.sbom' }
}
# Negative-test product: valid manifest, a ship artifact, but no third-party components at all.
New-LocalRepo -Name 'demo-empty-repo' -Populate {
    param($dst)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    New-Item -ItemType Directory -Force -Path (Join-Path $dst '.sbom'), (Join-Path $dst 'build'), (Join-Path $dst 'dist') | Out-Null
    $manifest = [ordered]@{
        schema_version = '1.0'
        product = [ordered]@{ name = 'EmptyDemoApp'; group = 'com.example.empty'; version_source = 'build/version.txt'; component_type = 'application'
                              supplier = 'Example Corp'; author = 'Example Corp Product Security'; lifecycle_phase = 'build'; cra_class = 'default' }
        exclude_paths = @(); excluded_dependencies = @()
        policy = [ordered]@{ fail_on_severities = @('critical', 'high') }
        waivers = [ordered]@{ security_vex = @(); licenses = @(); operational_risks = @() }
    }
    [System.IO.File]::WriteAllText((Join-Path $dst '.sbom\manifest.json'), ($manifest | ConvertTo-Json -Depth 5), $utf8)
    [System.IO.File]::WriteAllText((Join-Path $dst 'build\version.txt'), "0.1.0`n", $utf8)
    [System.IO.File]::WriteAllText((Join-Path $dst 'dist\EmptyDemoApp.txt'), "payload without dependencies`n", $utf8)
    Copy-Item -LiteralPath (Join-Path $KitRoot 'templates\Jenkinsfile.sbom') -Destination (Join-Path $dst 'Jenkinsfile')
}
# Fall B (2-job simulation, research note 4.6): testbed pipelines 01-build-sim-teamcity / 02-release-sim-orbit.
New-LocalRepo -Name 'fall-b-pipelines' -Populate { param($dst) Copy-Tree (Join-Path $Root 'fall-b') $dst }
# Optional implicit library (only used when casc-optional/orbit-mock-lib.yaml is enabled).
New-LocalRepo -Name 'mock-orbit-lib' -Populate { param($dst) Copy-Tree (Join-Path $Root 'mock-orbit-lib') $dst }
if ($PrepareOnly) {
    Write-Output "PREPARED: .env and local repositories under $WorkDir\git (no Docker call)."
    return
}

# --- 4. Images, DUMMY key pair, services ---
if (-not $NoBuild) {
    Invoke-Checked docker (@($ComposeArgs) + @('--profile', 'setup', 'build')) 'docker compose build'
    if ($Profiles -contains 'mocks') {
        Invoke-Checked docker (@($ComposeArgs) + @('--profile', 'mocks', 'build', 'mock-radar')) 'docker compose build mock-radar'
    }
}
Invoke-Checked docker (@($ComposeArgs) + @('--profile', 'setup', 'run', '--rm', 'keygen')) 'cosign test key generation'
$profileArgs = @()
foreach ($p in $Profiles) { $profileArgs += @('--profile', $p) }
Invoke-Checked docker (@($ComposeArgs) + $profileArgs + @('up', '-d')) 'docker compose up'

# --- 5. Wait for controller and agent (credentials only in memory, never on a command line) ---
$pair = "$($dotEnv['SBOMKIT_ADMIN_USER']):$($dotEnv['SBOMKIT_ADMIN_PASSWORD'])"
$headers = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pair)) }
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$agentOnline = $false
while ((Get-Date) -lt $deadline) {
    try {
        $node = Invoke-RestMethod -UseBasicParsing -Uri "$baseUrl/computer/linux-docker-1/api/json?tree=offline" -Headers $headers -TimeoutSec 10
        if (-not $node.offline) { $agentOnline = $true; break }
    } catch { }
    Start-Sleep -Seconds 5
}
if (-not $agentOnline) { throw "Agent linux-docker-1 did not come online within $TimeoutMinutes minutes (see: docker logs sbomkit-agent-linux-1)" }
Write-Output "JENKINS_READY: $baseUrl (agent linux-docker-1 online)"

if (-not $RunDemo) {
    Write-Output "Open $baseUrl and run job '$JobName', or re-run with -RunDemo."
    return
}

# --- 6. Demo runs ---
$session = $null
$crumb = Invoke-RestMethod -UseBasicParsing -Uri "$baseUrl/crumbIssuer/api/json" -Headers $headers -SessionVariable session
$postHeaders = $headers.Clone()
$postHeaders[$crumb.crumbRequestField] = $crumb.crumb
$runDir = Join-Path $WorkDir ('runs\' + (Get-Date -Format 'yyyy-MM-dd_HHmmss'))
New-Item -ItemType Directory -Force -Path $runDir | Out-Null

function Invoke-DemoBuild {
    # R4-F2: -Evidence = lines that must all be in the console log (negative builds); returns Result and Evidence
    # ($true/$false, $null when none were asked for)
    param([string]$TriggerPath, [string]$Label, [string]$Job = $JobName, [string[]]$Evidence = @())
    $before = 0
    try { $before = [int](Invoke-RestMethod -UseBasicParsing -Uri "$baseUrl/job/$Job/api/json?tree=lastBuild[number]" -Headers $headers -WebSession $session).lastBuild.number } catch { $before = 0 }
    try {
        Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$baseUrl/job/$Job/$TriggerPath" -Headers $postHeaders -WebSession $session | Out-Null
    } catch {
        # first run: the job is not parameterized yet (the Jenkinsfile registers its parameters itself)
        if ($TriggerPath -notlike 'buildWithParameters*') { throw }
        Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$baseUrl/job/$Job/build" -Headers $postHeaders -WebSession $session | Out-Null
    }
    $number = $before + 1
    $build = $null
    while ((Get-Date) -lt $deadline.AddMinutes($TimeoutMinutes)) {
        Start-Sleep -Seconds 5
        try { $build = Invoke-RestMethod -UseBasicParsing -Uri "$baseUrl/job/$Job/$number/api/json?tree=number,result,building,duration" -Headers $headers -WebSession $session } catch { continue }
        if (-not $build.building -and $build.result) { break }
    }
    if ($null -eq $build -or $build.building) { throw "Build #$number ($Label) did not finish in time" }
    $log = Join-Path $runDir "build-$number-$Label-console.log"
    Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/job/$Job/$number/consoleText" -Headers $headers -WebSession $session -OutFile $log
    $zip = Join-Path $runDir "build-$number-$Label-artifacts.zip"
    try { Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/job/$Job/$number/artifact/*zip*/archive.zip" -Headers $headers -WebSession $session -OutFile $zip } catch { Write-Warning "no artifacts for #$number" }
    $gate = Select-String -LiteralPath $log -Pattern 'SBOM_GATE_PASS|FATAL_[A-Z_]+|SOFT_WARN_[A-Z_]+|SBOM_GATE_FAILED|GATE_EVALUATED' | ForEach-Object { $_.Line.Trim() }
    # Write-Host: function output must not mix with the returned result
    Write-Host "DEMO_BUILD #$number ($Label): $($build.result) in $([int]($build.duration / 1000)) s"
    $gate | ForEach-Object { Write-Host "  $_" }
    $found = $null
    if ($Evidence.Count -gt 0) {
        $missing = @($Evidence | Where-Object { -not (Select-String -LiteralPath $log -SimpleMatch -CaseSensitive -Pattern $_ -Quiet) })
        $found = ($missing.Count -eq 0)
        if ($found) { Write-Host "  evidence: $($Evidence.Count) of $($Evidence.Count) expected line(s) in the console log" }
        else { Write-Host "  evidence: $($Evidence.Count - $missing.Count) of $($Evidence.Count) expected line(s) in the console log; missing: $($missing -join ' | ')" }
    }
    return [pscustomobject]@{ Result = [string]$build.result; Evidence = $found }
}

$r1 = Invoke-DemoBuild -TriggerPath 'buildWithParameters' -Label 'default'
$r2 = Invoke-DemoBuild -TriggerPath 'buildWithParameters?GATE_MODE=hard' -Label 'hard'
# CR-V13: the negative product (no third-party components) must FAIL on a hard gate (FATAL_NOTHING_VERIFIED)
$r3 = Invoke-DemoBuild -Job $NegativeJobName -TriggerPath 'buildWithParameters?GATE_MODE=hard' -Label 'negative-hard' -Evidence $NegativeEvidence['negative-hard']
# R4-F2: the demo product without a scanner must FAIL in the policy gate stage (FATAL_SCAN_INTEGRITY_FAILED)
$r4 = Invoke-DemoBuild -Job $NoScanJobName -TriggerPath 'buildWithParameters?GATE_MODE=hard&SKIP_GRYPE=true' -Label 'negative-noscan' -Evidence $NegativeEvidence['negative-noscan']
Write-Output "DEMO_RESULTS: default=$($r1.Result) hard=$($r2.Result) negative-hard=$($r3.Result) negative-noscan=$($r4.Result) (logs + artifacts: $runDir)"
Write-Output 'Stop with .\down.ps1 (keeps volumes) to free RAM.'
$verdict = Get-DemoVerdict -Results @{ 'default' = $r1.Result; 'hard' = $r2.Result; 'negative-hard' = $r3.Result; 'negative-noscan' = $r4.Result } -Evidence @{ 'negative-hard' = $r3.Evidence; 'negative-noscan' = $r4.Evidence }
Write-Output $verdict.Line
exit $verdict.ExitCode
