<#
.SYNOPSIS
    OPTIONAL: connect a native Windows host/VM as inbound WebSocket agent "windows-1" to the testbed.
.DESCRIPTION
    Requires casc-optional/windows-agent.yaml to be enabled on the controller, Java 17+ on PATH,
    Python 3.10+ and Git. Pinned SBOM tools are installed through the kit's own bootstrap_tools.py
    (testbed lockfile, SHA-256 verified) into -ToolsDir; add "<ToolsDir>\bin" to the agent's PATH
    or set SBOM_DEFAULT_TOOLS_BIN_DIR on the node.
    The agent secret is fetched with the DUMMY testbed admin account and passed to agent.jar as
    "-secret @file"; neither the admin password nor the secret appear on a command line.
.EXAMPLE
    .\connect-windows-agent.ps1 -JenkinsUrl http://<testbed-host>:18080 -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$JenkinsUrl,
    [Parameter(Mandatory = $true)][pscredential]$Credential,
    [string]$AgentName = 'windows-1',
    [string]$WorkDir = 'C:\ci-agent',
    [string]$ToolsDir = 'C:\ci-tools\sbom-tools',
    [string]$PythonExe = 'python'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$kitScripts = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..\scripts')).Path
$lock = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\agent-linux\tools-lock.testbed.json')).Path
& $PythonExe (Join-Path $kitScripts 'bootstrap_tools.py') --lockfile $lock --cache-dir $ToolsDir --source url --platform windows_amd64 --out-json (Join-Path $ToolsDir 'tools.json')
if ($LASTEXITCODE -ne 0) { throw "bootstrap_tools.py failed (exit $LASTEXITCODE)" }

$base = $JenkinsUrl.TrimEnd('/')
$pair = "$($Credential.UserName):$($Credential.GetNetworkCredential().Password)"
$headers = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pair)) }
$jnlp = (Invoke-WebRequest -UseBasicParsing -Uri "$base/computer/$AgentName/jenkins-agent.jnlp" -Headers $headers).Content
$m = [regex]::Match([string]$jnlp, '<argument>([0-9a-f]{64})</argument>')
if (-not $m.Success) { throw "No agent secret for '$AgentName' (is casc-optional/windows-agent.yaml enabled?)" }

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$secretFile = Join-Path $WorkDir 'agent.secret'
[System.IO.File]::WriteAllText($secretFile, $m.Groups[1].Value)
& icacls $secretFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
$jar = Join-Path $WorkDir 'agent.jar'
Invoke-WebRequest -UseBasicParsing -Uri "$base/jnlpJars/agent.jar" -OutFile $jar
& java -jar $jar -url "$base/" -name $AgentName -secret "@$secretFile" -webSocket -workDir $WorkDir
