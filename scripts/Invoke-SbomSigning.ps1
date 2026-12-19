<#
.SYNOPSIS
    Sign an SBOM offline with pinned cosign v2.5.x (--tlog-upload=false) and optionally attest a binary.
.DESCRIPTION
    The attestation <artifact>.cyclonedx.att.jsonl is the SIGNED DSSE envelope (cosign attest-blob --output-signature);
    --output-attestation would write only the unsigned in-toto statement, which no recipient can verify.
    -CosignSha256 <hex> (or SBOMKIT_COSIGN_SHA256) pins the SHA-256 of the cosign executable: it is resolved once,
    hashed and run by that path; a mismatch is exit 2 and cosign is not run. Without a pin the output says so
    (COSIGN_BINARY_UNPINNED); the cosign version is always only what the binary reports about itself.
    -ArtifactPath takes several artifacts (PowerShell array; one attestation each, it needs -SbomPath). -CompanionPath
    (array) signs kit companions (product.vex.json, product.cdx.vex.json, gate-report.json) with cosign sign-blob into
    <OutDir>\<name>.sig (without -OutDir next to the file); without -SbomPath only the companions are signed. An empty
    companion is exit 2 like an empty SBOM; a missing one, a name used twice, or -ArtifactPath/-AttestationOut/-Bundle
    without -SbomPath is exit 2 (ERROR: SIGN_USAGE: ...).
    Same decisions as invoke_sbom_signing.sh.
    This script is a signing tool without a policy gate: it signs what it is given. The kit's gate rule (S97: no
    signature when the run's policy gate ends with exit 2) is applied by its callers (CI 'sign' step, both
    orchestrators) through sbom_run_state.py sign-check. -ExpectSha256 '<file name>=<hex>' (array) hands over the SHA-256
    that check bound: with it, the SBOM and every companion must have one, and each file is hashed again right before
    cosign reads it; a missing or different value is exit 2 (SIGN_INPUT_CHANGED). Without it nothing changes.
#>
[CmdletBinding()]
param(
    # not Mandatory (S20): -CompanionPath alone signs only the companions; neither = exit 1 like the .sh
    [string]$SbomPath = '',
    [Alias('KeyRef')]
    [string]$KeyPath = '',
    [switch]$Keyless,
    [string[]]$ArtifactPath = @(),
    [string[]]$CompanionPath = @(),
    [string]$OutDir = '',
    [string]$AttestationOut = '',
    [string]$BundleOut = '',
    [switch]$Bundle,
    [string]$PublicKeyPath = '',
    [string]$CosignExe = 'cosign',
    [string]$CosignSha256 = '',
    [switch]$AllowRekorTlog,
    # S97 (N3): '<file name>=<hex>' per signed file (the SHA-256 sbom_run_state.py sign-check bound); see below
    [string[]]$ExpectSha256 = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# G3-release2-03: this script runs inside a delivery or the repository under test. For a cmdlet whose module is not
# loaded yet, PowerShell searches an empty, '.' or relative PATH entry for a command of that name BEFORE it auto-loads
# the module (measured in PS 5.1 and pwsh 7: a Test-Path.ps1 in the working directory ran with PATH='.;...'), and a
# relative PSModulePath entry loads a module from the working directory. Both kinds of entries are removed for this
# run before the first such cmdlet (PATH_ENTRIES_IGNORED / PSMODULEPATH_ENTRIES_IGNORED, same rule as SbomKitEnv.ps1;
# self-contained because this script is also used on its own). Up to here only .NET and the core engine are used.
$sbomkitOnWindows = ([System.IO.Path]::DirectorySeparatorChar -eq '\')
foreach ($sbomkitVar in @('PATH', 'PSModulePath')) {
    $sbomkitRaw = [Environment]::GetEnvironmentVariable($sbomkitVar)
    if ([string]::IsNullOrEmpty($sbomkitRaw)) { continue }
    $sbomkitKept = @()
    $sbomkitDropped = @()
    foreach ($sbomkitEntry in $sbomkitRaw.Split([System.IO.Path]::PathSeparator)) {
        $sbomkitBare = $sbomkitEntry.Trim().Trim([char]'"')
        $sbomkitAbs = if ($sbomkitOnWindows) { ($sbomkitBare -match '^[A-Za-z]:[\\/]') -or ($sbomkitBare -match '^[\\/]{2}[^\\/]') } else { $sbomkitBare.StartsWith('/') }
        if ($sbomkitAbs) {
            $sbomkitKept += $sbomkitEntry
        } elseif ($sbomkitVar -eq 'PATH' -or $sbomkitBare.Length -gt 0) {
            $sbomkitDropped += "'$sbomkitEntry'"
        }
    }
    if ($sbomkitDropped.Count -gt 0) {
        $sbomkitNoun = if ($sbomkitDropped.Count -eq 1) { 'entry' } else { 'entries' }
        $sbomkitWhat = if ($sbomkitVar -eq 'PATH') { 'runs programs' } else { 'loads PowerShell modules' }
        [Console]::Error.WriteLine("$($sbomkitVar.ToUpperInvariant())_ENTRIES_IGNORED: $($sbomkitDropped.Count) empty, '.' or relative $sbomkitVar $sbomkitNoun not used: $($sbomkitDropped -join ', ') (a relative entry $sbomkitWhat from the working directory)")
    }
    [Environment]::SetEnvironmentVariable($sbomkitVar, ($sbomkitKept -join [System.IO.Path]::PathSeparator), 'Process')
}
[Environment]::SetEnvironmentVariable('NoDefaultCurrentDirectoryInExePath', '1', 'Process')

$asciiWs = [char[]]@([char]0x20, [char]0x09, [char]0x0D, [char]0x0A, [char]0x0C, [char]0x0B)

# Normalized 64-hex pin (optional 'sha256:' prefix, ':' separators, surrounding ASCII white space, any case), or ''.
# Same rules as invoke_sbom_signing.sh and verify_release_sbom.*.
function Get-NormalizedSha256Pin {
    param([string]$Value)
    $v = ([string]$Value).Trim($asciiWs).ToLowerInvariant()
    if ($v.StartsWith('sha256:')) { $v = $v.Substring(7) }
    $v = $v.Replace(':', '')
    if ($v -cmatch '\A[0-9a-f]{64}\z') { return $v }
    return ''
}

function Get-FileSha256 {
    param([string]$FilePath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

# S14/S20: -SbomPath or -CompanionPath; usage errors of the new options are exit 2 (same lines as the .sh)
$artifactPaths = @($ArtifactPath | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
$companionPaths = @($CompanionPath | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
if ([string]::IsNullOrEmpty($SbomPath) -and $companionPaths.Count -eq 0) {
    [Console]::Error.WriteLine('ERROR: -SbomPath is required (or -CompanionPath to sign kit companions only).')
    exit 1
}
function Stop-SignUsage {
    param([string]$Message)
    [Console]::Error.WriteLine("ERROR: SIGN_USAGE: $Message")
    exit 2
}
if ([string]::IsNullOrEmpty($SbomPath) -and ($artifactPaths.Count -gt 0 -or -not [string]::IsNullOrEmpty($AttestationOut) -or $Bundle -or -not [string]::IsNullOrEmpty($BundleOut))) {
    Stop-SignUsage '--artifact, --attestation-out and --bundle/--bundle-out sign or attest the SBOM; they need --sbom'
}
if (-not [string]::IsNullOrEmpty($AttestationOut) -and $artifactPaths.Count -gt 1) {
    Stop-SignUsage "--attestation-out names one attestation file; it cannot be used with $($artifactPaths.Count) --artifact values"
}
$signSeenNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
if (-not [string]::IsNullOrEmpty($SbomPath)) { [void]$signSeenNames.Add([System.IO.Path]::GetFileName($SbomPath)) }
foreach ($compPath in $companionPaths) {
    if ([string]::IsNullOrEmpty($compPath) -or -not (Test-Path -LiteralPath $compPath -PathType Leaf)) {
        Stop-SignUsage "Companion file not found: $compPath"
    }
    $compBase = [System.IO.Path]::GetFileName($compPath)
    if (-not $signSeenNames.Add($compBase)) {
        Stop-SignUsage "'$compBase' is named twice (--sbom/--companion): its signature <name>.sig would be written twice"
    }
}
$attSeenNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($artPath in $artifactPaths) {
    $artBase = [System.IO.Path]::GetFileName($artPath)
    if (-not $attSeenNames.Add($artBase)) {
        Stop-SignUsage "two --artifact values are named '$artBase': both attestations would be $artBase.cyclonedx.att.jsonl"
    }
}

# S97 (N3): the expected SHA-256 of the files this call signs (from the gate check); same rules as invoke_sbom_signing.sh
$expectedSha256 = @{}
foreach ($expItem in @($ExpectSha256 | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })) {
    if ($expItem -cnotmatch '\A[^=/\\]+=[0-9a-f]{64}\z') {
        Stop-SignUsage "--expect-sha256 '$expItem' is not <file name>=<64 lower-case hex>"
    }
    $expEq = $expItem.IndexOf('=')
    $expectedSha256[$expItem.Substring(0, $expEq)] = $expItem.Substring($expEq + 1)
}
if ($expectedSha256.Count -gt 0) {
    foreach ($expName in @($signSeenNames)) {
        if (-not $expectedSha256.ContainsKey($expName)) {
            Stop-SignUsage "--expect-sha256 is given, but not for '$expName': every file this call signs needs its expected SHA-256"
        }
    }
}
# Hash the file again right before cosign reads it (exit 2 when it changed after the gate check bound it).
function Assert-ExpectedSha256 {
    param([string]$FilePath)
    if ($expectedSha256.Count -eq 0) { return }
    $expName = [System.IO.Path]::GetFileName($FilePath)
    $want = if ($expectedSha256.ContainsKey($expName)) { [string]$expectedSha256[$expName] } else { '' }
    $actual = Get-FileSha256OrEmpty -FilePath $FilePath
    if ($want -eq '' -or $actual -cne $want) {
        $wantText = if ($want) { $want } else { '<none>' }
        $actualText = if ($actual) { $actual } else { '<not computable>' }
        [Console]::Error.WriteLine("ERROR: SIGN_INPUT_CHANGED: '$FilePath' has sha256:$actualText, the gate check bound sha256:$wantText; the file changed after the check, it is not signed (exit 2)")
        exit 2
    }
}

# N-5 (S97 re-review): the same check right AFTER cosign read the file - a change while cosign ran removes what this
# cosign call wrote and ends with exit 2 (same line as invoke_sbom_signing.sh)
function Assert-ExpectedSha256After {
    param([string]$FilePath, [string[]]$Outputs = @())
    if ($expectedSha256.Count -eq 0) { return }
    $expName = [System.IO.Path]::GetFileName($FilePath)
    $want = if ($expectedSha256.ContainsKey($expName)) { [string]$expectedSha256[$expName] } else { '' }
    $actual = Get-FileSha256OrEmpty -FilePath $FilePath
    if ($want -eq '' -or $actual -cne $want) {
        # B4 (S97 review part 2): a file that cannot be removed is named; the step still ends with exit 2
        $notRemoved = New-Object System.Collections.Generic.List[string]
        foreach ($out in @($Outputs | Where-Object { -not [string]::IsNullOrEmpty($_) })) {
            try {
                if (Test-Path -LiteralPath $out -PathType Leaf) { Remove-Item -LiteralPath $out -Force -ErrorAction Stop }
            } catch {
                $notRemoved.Add($out)
            }
        }
        $wantText = if ($want) { $want } else { '<none>' }
        $actualText = if ($actual) { $actual } else { '<not computable>' }
        $removedText = 'the output of this cosign call was removed'
        if ($notRemoved.Count -gt 0) {
            [Console]::Error.WriteLine("ERROR: SIGN_PARTIAL_NOT_REMOVED: $($notRemoved.Count) file(s) this cosign call wrote could not be removed ($($notRemoved -join ', ')); they are no valid signature of this run - delete them before anything is published")
            $removedText = 'the output of this cosign call was NOT all removed (line above)'
        }
        [Console]::Error.WriteLine("ERROR: SIGN_INPUT_CHANGED: '$FilePath' has sha256:$actualText after cosign read it, the gate check bound sha256:$wantText; the file changed while it was signed, $removedText (exit 2)")
        exit 2
    }
}

# B4 (S97 review part 2): a file that cannot be read (deleted or locked while cosign ran) has no hash - that is a
# mismatch (exit 2 above), never a terminating error (which the callers read as exit 1)
function Get-FileSha256OrEmpty {
    param([string]$FilePath)
    try { return (Get-FileSha256 -FilePath $FilePath) } catch { return '' }
}
# CR-L05: pin of the cosign executable (validated before anything is run).
$cosignPinRaw = [string]$CosignSha256
if ($cosignPinRaw.Trim($asciiWs).Length -eq 0) { $cosignPinRaw = [string][Environment]::GetEnvironmentVariable('SBOMKIT_COSIGN_SHA256') }
$cosignPin = ''
if ($cosignPinRaw.Trim($asciiWs).Length -gt 0) {
    $cosignPin = Get-NormalizedSha256Pin -Value $cosignPinRaw
    if (-not $cosignPin) {
        [Console]::Error.WriteLine("ERROR: Malformed cosign binary fingerprint '$cosignPinRaw' (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256); expected 64 hex characters (SHA-256 of the cosign executable), optionally prefixed 'sha256:'.")
        exit 2
    }
}

$hasSbom = -not [string]::IsNullOrEmpty($SbomPath)
if ($hasSbom -and -not (Test-Path -LiteralPath $SbomPath -PathType Leaf)) {
    throw "SBOM not found: $SbomPath"
}

# CR-L13 / N9: never sign an empty SBOM. Empty = 0 bytes, or an optional leading UTF-8 BOM followed only by
# Unicode White_Space (U+0009-000D, 0020, 0085, 00A0, 1680, 2000-200A, 2028, 2029, 202F, 205F, 3000).
# Same decision as invoke_sbom_signing.sh (invalid UTF-8 or any other character = content). S20: the same rule for
# every companion (an empty VEX or gate report is nothing to sign either).
function Stop-IfBlobEmpty {
    param([string]$BlobPath, [string]$What)
    $blobBytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $BlobPath).Path)
    $blobIsEmpty = ($blobBytes.Length -eq 0)
    if (-not $blobIsEmpty) {
        $blobText = $null
        try { $blobText = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($blobBytes) } catch { $blobText = $null }
        if ($null -ne $blobText) {
            if ($blobText.Length -gt 0 -and $blobText[0] -eq [char]0xFEFF) { $blobText = $blobText.Substring(1) }
            $blobIsEmpty = ($blobText -cmatch '\A[\t\n\v\f\r \u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]*\z')
        }
    }
    if ($blobIsEmpty) {
        [Console]::Error.WriteLine("FATAL_NOTHING_VERIFIED: $What is empty (0 bytes, or only a BOM and white space); nothing to sign: $BlobPath")
        exit 2
    }
}
$sbomFull = ''
$sbomName = ''
$sbomDir = ''
if ($hasSbom) {
    $sbomFull = (Resolve-Path -LiteralPath $SbomPath).Path
    Stop-IfBlobEmpty -BlobPath $SbomPath -What 'SBOM'
    $sbomDir = Split-Path -Parent $sbomFull
    $sbomName = [System.IO.Path]::GetFileName($sbomFull)
}
foreach ($compPath in $companionPaths) {
    Stop-IfBlobEmpty -BlobPath $compPath -What 'companion file'
}
$resolvedOutDir = if (-not [string]::IsNullOrWhiteSpace($OutDir)) { $OutDir } elseif ($hasSbom) { $sbomDir } else { (Get-Location).Path }
if (-not (Test-Path -LiteralPath $resolvedOutDir -PathType Container)) {
    New-Item -ItemType Directory -Path $resolvedOutDir -Force | Out-Null
}
$resolvedOutDir = (Resolve-Path -LiteralPath $resolvedOutDir).Path

$isKms = $false
if ($Keyless) {
    if (-not [string]::IsNullOrWhiteSpace($KeyPath)) {
        throw "Specify either -KeyPath/-KeyRef or -Keyless, not both."
    }
} else {
    if ([string]::IsNullOrWhiteSpace($KeyPath)) {
        throw "Signing key (-KeyPath / -KeyRef) is required unless -Keyless is set."
    }
    # CR-L14: case-sensitive like cosign (prefix match) and like invoke_sbom_signing.sh ([[ =~ ]]); 'AWSKMS://' is a
    # file path for cosign, so it is checked as a key file here too
    $isKms = ($KeyPath -cmatch '^(?:awskms|gcpkms|azurekms|hashivault)://|^pkcs11:')
    if (-not $isKms) {
        if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
            throw "Signing key not found: $KeyPath"
        }
        $cosignPwd = [Environment]::GetEnvironmentVariable('COSIGN_PASSWORD')
        if ([string]::IsNullOrEmpty($cosignPwd)) {
            throw "COSIGN_PASSWORD is not set; refusing to invoke cosign interactively in CI."
        }
    }
}

# CR-L05: resolve cosign once, hash exactly that file and run it by that path (no second PATH search).
# CR-L05 / G2-release-05: one resolution rule for cosign in every shell (resolve_program in the .sh scripts): a
# name with a path separator is used as given (any file, a .ps1 included; made absolute). A bare name is searched
# only in the absolute PATH entries, in PATH order - never in the working directory ('.', empty or relative
# entries are skipped). In each entry, on Windows the program extensions of PATHEXT come first (only .COM .EXE
# .BAT .CMD, never .ps1), then the name itself if it already ends in one of them; on other systems the file of
# that name. Get-Command is not used: it prefers a cosign.ps1 and a .cmd in an earlier entry over cosign.exe
# differently from bash. Child processes get NoDefaultCurrentDirectoryInExePath=1.
function Resolve-CosignPath {
    param([string]$Name)
    $onWindows = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
    $exts = New-Object System.Collections.Generic.List[string]
    if ($onWindows) {
        $pathExt = [string][Environment]::GetEnvironmentVariable('PATHEXT')
        if ($pathExt.Length -eq 0) { $pathExt = '.COM;.EXE;.BAT;.CMD' }
        foreach ($e in $pathExt.Split([char]';')) {
            if (@('.com', '.exe', '.bat', '.cmd') -ccontains $e.Trim().ToLowerInvariant()) { $exts.Add($e.Trim()) }
        }
        if ($exts.Count -eq 0) { foreach ($e in @('.COM', '.EXE', '.BAT', '.CMD')) { $exts.Add($e) } }
    }
    if ($Name.Contains('/') -or $Name.Contains('\')) {
        $full = [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Name))
        if (Test-Path -LiteralPath $full -PathType Leaf) { return $full }
        foreach ($e in $exts) { if (Test-Path -LiteralPath ($full + $e) -PathType Leaf) { return ($full + $e) } }
        return $null
    }
    $lowName = $Name.ToLowerInvariant()
    $hasExt = $false
    foreach ($e in $exts) { if ($lowName.EndsWith($e.ToLowerInvariant(), [System.StringComparison]::Ordinal)) { $hasExt = $true } }
    foreach ($raw in ([string][Environment]::GetEnvironmentVariable('PATH')).Split([System.IO.Path]::PathSeparator)) {
        $dir = $raw.Trim().Trim([char]'"')
        if ($dir.Length -eq 0) { continue }
        if ($onWindows) {
            if ($dir -cnotmatch '\A(?:[A-Za-z]:[\\/]|[\\/]{2})') { continue }
        } elseif (-not $dir.StartsWith('/', [System.StringComparison]::Ordinal)) {
            continue
        }
        if ($onWindows) {
            if ($hasExt) {
                $cand = Join-Path $dir $Name
                if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
                continue
            }
            foreach ($e in $exts) {
                $cand = Join-Path $dir ($Name + $e)
                if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
            }
        } else {
            $cand = Join-Path $dir $Name
            if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
        }
    }
    return $null
}
$env:NoDefaultCurrentDirectoryInExePath = '1'
$cosignPath = Resolve-CosignPath -Name $CosignExe
if ([string]::IsNullOrEmpty($cosignPath)) {
    [Console]::Error.WriteLine("FATAL_NOTHING_VERIFIED: Cosign binary not found on PATH: $CosignExe (searched: the given path, or the absolute PATH entries; never the working directory)")
    exit 2
}
$cosignActual = ''
try { $cosignActual = Get-FileSha256 -FilePath $cosignPath } catch { $cosignActual = '' }
if ($cosignPin) {
    if ($cosignActual -cne $cosignPin) {
        $shownActual = if ($cosignActual) { $cosignActual } else { '<not computable>' }
        [Console]::Error.WriteLine("FATAL_NOTHING_VERIFIED: COSIGN_BINARY_SHA256_MISMATCH: expected sha256:$cosignPin (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256), cosign binary '$cosignPath' has sha256:$shownActual; it was not run, nothing was signed.")
        exit 2
    }
    Write-Output "COSIGN_BINARY_PINNED: $cosignPath sha256:$cosignActual"
} else {
    $shownActual = if ($cosignActual) { $cosignActual } else { 'unknown' }
    Write-Output "COSIGN_BINARY_UNPINNED: $cosignPath sha256:$shownActual (binary not pinned: pass --cosign-sha256 <hex> (PowerShell: -CosignSha256) or SBOMKIT_COSIGN_SHA256 to pin it; the cosign version below is only self-reported by this binary)"
}

# CR-L05 (stale output): remove what this run is about to write, so an old file can never pass as new output.
function Remove-StaleOutput {
    param([string[]]$Paths)
    foreach ($stale in $Paths) {
        if (-not [string]::IsNullOrWhiteSpace($stale) -and (Test-Path -LiteralPath $stale)) {
            Remove-Item -LiteralPath $stale -Force
            Write-Output "REMOVED_STALE_OUTPUT: $stale"
        }
    }
}

function Invoke-CosignChecked {
    param([string[]]$Arguments, [string]$ActionName)
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        $out = & $cosignPath @Arguments
        $rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($rc -ne 0) {
        throw "$ActionName failed with exit code $rc"
    }
    return $out
}

# Verify pinned cosign 2.5.x unless Rekor upload or keyless OIDC is explicitly permitted
$verJson = (Invoke-CosignChecked -Arguments @('version', '--json') -ActionName 'cosign version --json' | Out-String)
$cosignVersion = 'unknown'
$verMatch = [regex]::Match($verJson, '"gitVersion"\s*:\s*"([^"]*)"')
if ($verMatch.Success) { $cosignVersion = $verMatch.Groups[1].Value }
Write-Output "COSIGN_VERSION: $cosignVersion (self-reported by the binary)"
if (-not $AllowRekorTlog -and -not $Keyless -and $verJson -notmatch '"gitVersion"\s*:\s*"v?2\.5\.') {
    throw "Cosign must be pinned to 2.5.x for offline --tlog-upload=false signing. Output: $verJson"
}

$tlogUpload = if ($AllowRekorTlog -or $Keyless) { 'true' } else { 'false' }
$sigPath = ''
if ($hasSbom) {
    $sigPath = Join-Path $resolvedOutDir "$sbomName.sig"
    $certPath = Join-Path $resolvedOutDir "$sbomName.cert"
    $effectiveBundle = if (-not [string]::IsNullOrWhiteSpace($BundleOut)) {
        $BundleOut
    } elseif ($Bundle -or $Keyless) {
        Join-Path $resolvedOutDir "$sbomName.bundle"
    } else {
        ''
    }

    $signArgs = New-Object System.Collections.Generic.List[string]
    $signArgs.Add('sign-blob')
    $signArgs.Add('--yes')
    if (-not $Keyless) {
        $signArgs.Add('--key')
        $signArgs.Add($KeyPath)
    } else {
        $signArgs.Add('--output-certificate')
        $signArgs.Add($certPath)
    }
    $signArgs.Add("--tlog-upload=$tlogUpload")
    $signArgs.Add('--output-signature')
    $signArgs.Add($sigPath)
    if ($effectiveBundle) {
        $bundleDir = Split-Path -Parent $effectiveBundle
        if ($bundleDir -and -not (Test-Path -LiteralPath $bundleDir -PathType Container)) {
            New-Item -ItemType Directory -Path $bundleDir -Force | Out-Null
        }
        $signArgs.Add('--bundle')
        $signArgs.Add($effectiveBundle)
    }
    $signArgs.Add($sbomFull)

    # N7: all three SBOM companions go in every mode - a .bundle/.cert left from an earlier -Bundle/keyless run
    # would otherwise be picked up by verify_release_sbom (it uses '<sbom>.bundle' automatically).
    Remove-StaleOutput -Paths @($sigPath, $certPath, (Join-Path $resolvedOutDir "$sbomName.bundle"), $effectiveBundle)
    Assert-ExpectedSha256 -FilePath $sbomFull
    $null = Invoke-CosignChecked -Arguments ($signArgs.ToArray()) -ActionName 'cosign sign-blob'
    Assert-ExpectedSha256After -FilePath $sbomFull -Outputs @($sigPath, $certPath, $effectiveBundle)
    if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf) -or (Get-Item -LiteralPath $sigPath).Length -le 0) {
        throw "cosign sign-blob did not produce a non-empty signature file: $sigPath"
    }
    Write-Output "SIGNED_SBOM: $sigPath"
    if ($Keyless -and (Test-Path -LiteralPath $certPath -PathType Leaf)) {
        Write-Output "SIGNED_CERT: $certPath"
    }
    if ($effectiveBundle -and (Test-Path -LiteralPath $effectiveBundle -PathType Leaf)) {
        Write-Output "SIGNED_BUNDLE: $effectiveBundle"
    }
}

# S14: one attestation per -ArtifactPath, in the given order
$attPaths = New-Object System.Collections.Generic.List[string]
foreach ($artifactItem in $artifactPaths) {
    if (-not (Test-Path -LiteralPath $artifactItem -PathType Leaf)) {
        throw "Artifact not found for attestation: $artifactItem"
    }
    $artFull = (Resolve-Path -LiteralPath $artifactItem).Path
    $artDir = Split-Path -Parent $artFull
    $artName = [System.IO.Path]::GetFileName($artFull)
    $attPath = if (-not [string]::IsNullOrWhiteSpace($AttestationOut)) {
        $AttestationOut
    } else {
        Join-Path $resolvedOutDir "$artName.cyclonedx.att.jsonl"
    }
    $attDir = Split-Path -Parent $attPath
    if ($attDir -and -not (Test-Path -LiteralPath $attDir -PathType Container)) {
        New-Item -ItemType Directory -Path $attDir -Force | Out-Null
    }
    # cosign attest-blob runs in the artifact's folder (G2-release-09): every other path it gets is absolute
    $attPathFull = [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($attPath))
    $keyForAttest = $KeyPath
    if (-not $Keyless -and -not $isKms) {
        $keyForAttest = [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($KeyPath))
    }

    $attestArgs = New-Object System.Collections.Generic.List[string]
    $attestArgs.Add('attest-blob')
    $attestArgs.Add('--yes')
    if (-not $Keyless) {
        $attestArgs.Add('--key')
        $attestArgs.Add($keyForAttest)
    } else {
        $attCertPath = "$attPathFull.cert"
        $attestArgs.Add('--output-certificate')
        $attestArgs.Add($attCertPath)
    }
    $attestArgs.Add("--tlog-upload=$tlogUpload")
    $attestArgs.Add('--predicate')
    $attestArgs.Add($sbomFull)
    $attestArgs.Add('--type')
    $attestArgs.Add('cyclonedx')
    # CR-L04: --output-signature writes the signed DSSE envelope; --output-attestation only the unsigned statement.
    # G2-release-09: cosign names the subject after the path it is given; it runs in the artifact's folder and gets
    # the file name only, so the delivery carries 'app.bin' and not the build agent's path.
    $attestArgs.Add('--output-signature')
    $attestArgs.Add($attPathFull)
    $attestArgs.Add($artName)

    Remove-StaleOutput -Paths @($attPath, "$attPath.cert")
    Assert-ExpectedSha256 -FilePath $sbomFull   # the SBOM is the predicate of the attestation
    Push-Location -LiteralPath $artDir
    try {
        $null = Invoke-CosignChecked -Arguments ($attestArgs.ToArray()) -ActionName 'cosign attest-blob'
    } finally {
        Pop-Location
    }
    Assert-ExpectedSha256After -FilePath $sbomFull -Outputs @($attPath, "$attPath.cert", "$attPathFull.cert")
    if (-not (Test-Path -LiteralPath $attPath -PathType Leaf) -or (Get-Item -LiteralPath $attPath).Length -le 0) {
        throw "cosign attest-blob did not produce a non-empty attestation file: $attPath"
    }
    $attText = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $attPath).Path)
    if ($attText -cnotmatch '"payloadType"\s*:\s*"application/vnd\.in-toto\+json"' -or $attText -cnotmatch '"signatures"\s*:\s*\[\s*\{') {
        throw "cosign attest-blob did not write a signed DSSE envelope to $attPath (an unsigned in-toto statement cannot be verified by any recipient)"
    }
    Write-Output "ATTESTED_ARTIFACT: $attPath"
    $attPaths.Add($attPath)
}

# S20: kit companions (VEX, gate report): sign-blob with the same key, cosign and tlog setting as the SBOM;
# <OutDir>\<name>.sig (without -OutDir next to the file), keyless also <name>.cert
$companionSigs = New-Object System.Collections.Generic.List[string]
foreach ($compPath in $companionPaths) {
    $compFull = (Resolve-Path -LiteralPath $compPath).Path
    $compName = [System.IO.Path]::GetFileName($compFull)
    $compOutDir = if (-not [string]::IsNullOrWhiteSpace($OutDir)) { $OutDir } else { Split-Path -Parent $compFull }
    if (-not (Test-Path -LiteralPath $compOutDir -PathType Container)) {
        New-Item -ItemType Directory -Path $compOutDir -Force | Out-Null
    }
    $compSig = Join-Path $compOutDir "$compName.sig"
    $compCert = Join-Path $compOutDir "$compName.cert"
    $compArgs = New-Object System.Collections.Generic.List[string]
    $compArgs.Add('sign-blob')
    $compArgs.Add('--yes')
    if (-not $Keyless) {
        $compArgs.Add('--key')
        $compArgs.Add($KeyPath)
    } else {
        $compArgs.Add('--output-certificate')
        $compArgs.Add($compCert)
    }
    $compArgs.Add("--tlog-upload=$tlogUpload")
    $compArgs.Add('--output-signature')
    $compArgs.Add($compSig)
    $compArgs.Add($compFull)
    Remove-StaleOutput -Paths @($compSig, $compCert)
    Assert-ExpectedSha256 -FilePath $compFull
    $null = Invoke-CosignChecked -Arguments ($compArgs.ToArray()) -ActionName 'cosign sign-blob'
    Assert-ExpectedSha256After -FilePath $compFull -Outputs @($compSig, $compCert)
    if (-not (Test-Path -LiteralPath $compSig -PathType Leaf) -or (Get-Item -LiteralPath $compSig).Length -le 0) {
        throw "cosign sign-blob did not produce a non-empty signature file: $compSig"
    }
    Write-Output "SIGNED_COMPANION: $compSig"
    $companionSigs.Add($compSig)
}

if (-not [string]::IsNullOrWhiteSpace($PublicKeyPath)) {
    if (-not (Test-Path -LiteralPath $PublicKeyPath -PathType Leaf)) {
        throw "Public key not found for verification: $PublicKeyPath"
    }
    $ignoreTlog = (-not $AllowRekorTlog -and -not $Keyless)
    if ($hasSbom) {
        $verifyArgs = New-Object System.Collections.Generic.List[string]
        $verifyArgs.Add('verify-blob')
        $verifyArgs.Add('--key')
        $verifyArgs.Add($PublicKeyPath)
        $verifyArgs.Add('--signature')
        $verifyArgs.Add($sigPath)
        if ($ignoreTlog) {
            $verifyArgs.Add('--insecure-ignore-tlog')
        }
        $verifyArgs.Add($sbomFull)

        $null = Invoke-CosignChecked -Arguments ($verifyArgs.ToArray()) -ActionName 'cosign verify-blob'
        Write-Output "VERIFIED_SBOM_SIGNATURE: $sigPath"
    }
    for ($i = 0; $i -lt $artifactPaths.Count; $i++) {
        $attVerifyArgs = New-Object System.Collections.Generic.List[string]
        foreach ($a in @('verify-blob-attestation', '--key', $PublicKeyPath, '--signature', $attPaths[$i], '--type', 'cyclonedx')) { $attVerifyArgs.Add($a) }
        if ($ignoreTlog) { $attVerifyArgs.Add('--insecure-ignore-tlog') }
        $attVerifyArgs.Add($artifactPaths[$i])
        $null = Invoke-CosignChecked -Arguments ($attVerifyArgs.ToArray()) -ActionName 'cosign verify-blob-attestation'
        Write-Output "VERIFIED_ATTESTATION: $($attPaths[$i])"
    }
    for ($i = 0; $i -lt $companionPaths.Count; $i++) {
        $compVerifyArgs = New-Object System.Collections.Generic.List[string]
        foreach ($a in @('verify-blob', '--key', $PublicKeyPath, '--signature', $companionSigs[$i])) { $compVerifyArgs.Add($a) }
        if ($ignoreTlog) { $compVerifyArgs.Add('--insecure-ignore-tlog') }
        $compVerifyArgs.Add((Resolve-Path -LiteralPath $companionPaths[$i]).Path)
        $null = Invoke-CosignChecked -Arguments ($compVerifyArgs.ToArray()) -ActionName 'cosign verify-blob'
        Write-Output "VERIFIED_COMPANION_SIGNATURE: $($companionSigs[$i])"
    }
}

exit 0
