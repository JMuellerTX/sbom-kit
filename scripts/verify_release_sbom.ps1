<#
.SYNOPSIS
    Offline verification of a signed release CycloneDX SBOM, structural rules, exclusion hygiene, artifact SHA-512 digest
    and the cosign attestation (<file>.cyclonedx.att.jsonl) of the shipped file(s).
.DESCRIPTION
    Verifies UTF-8 without BOM encoding, valid CycloneDX >= 1.6 JSON structure, absence of leaked test/legacy components,
    detached cosign signature and/or cosign bundle (--insecure-ignore-tlog), and root metadata.component.hashes SHA-512
    against -Artifact and/or release artifacts in -DistDir (every file in -DistDir must be covered by the SBOM).
    Trust anchor: the SHA-256 fingerprint of the vendor's DER public key is always required, via -PubKeySha256 <hex>
    (or SBOMKIT_COSIGN_PUBKEY_SHA256), obtained from the vendor out of band; the key's location is never a trust
    anchor. The vendor computes it with `openssl pkey -pubin -in cosign.pub -outform DER | sha256sum`. The key file
    must hold exactly one PEM 'PUBLIC KEY' block and nothing else; cosign is given a copy rewritten from that block.
    cosign binary: -CosignSha256 <hex> (or SBOMKIT_COSIGN_SHA256) pins the SHA-256 of the cosign executable that is run
    (resolved once, then run by that path); a mismatch is exit 2. Without a pin the output says so (COSIGN_BINARY_UNPINNED).
    Attestation: every <file>.cyclonedx.att.jsonl next to a shipped file or next to the SBOM (or -Attestation <file>
    for -Artifact) is verified: cosign verify-blob-attestation with the pinned key and --type cyclonedx, plus own checks
    of the signed DSSE envelope (in-toto statement, predicateType https://cyclonedx.org/bom, exactly one subject whose
    sha256 is that of the file it describes, predicate = the release SBOM). A present attestation that fails is always a
    finding. A missing one is only reported (ATTESTATION_NONE) unless -RequireAttestation (or
    SBOMKIT_REQUIRE_ATTESTATION=1): then every file carrying the root hash (and -Artifact) needs a verified attestation.
    -DistDir: exempt are only the files this check verifies: the SBOM, the signature/bundle that was checked and the key
    file; verified attestations are listed and not counted. Kit companions (VEX, gate report, <sbom>.sig/.cert/.bundle
    that were not checked, <file>.cyclonedx.att.jsonl.cert) are findings unless -AllowUnverifiedCompanions is given;
    then each one is listed as DIST_COMPANION_UNVERIFIED (content NOT verified).
    VEX and gate report (product.vex.json, product.cdx.vex.json, gate-report.json next to the SBOM, both modes): with
    <name>.sig the signature is checked by cosign verify-blob with the pinned key (COMPANION_SIGNATURE_VERIFIED; a
    failing one is always a finding, COMPANION_SIGNATURE_INVALID), file and signature then count as DIST_EXEMPT; without
    it the line COMPANION_SIGNATURE_MISSING names it (delivery of an older kit) and it is an unverified companion as
    above. -AllowUnverifiedCompanions accepts only what this check cannot verify; it never accepts a failing signature.
    Exit codes: 0 verified, 1 finding, 2 FATAL_NOTHING_VERIFIED / usage error. Same decisions as verify_release_sbom.sh.
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ under Set-StrictMode -Version Latest.
#>
[CmdletBinding()]
param(
    [string]$PubKey = '',
    [string]$Sbom = '',
    [string]$Signature = '',
    [string]$Bundle = '',
    [string]$Artifact = '',
    [string]$DistDir = '',
    [string]$Manifest = '',
    [string]$Attestation = '',
    [string]$CosignExe = 'cosign',
    [string]$CosignSha256 = '',
    [string]$PubKeySha256 = '',
    [switch]$RequireAttestation,
    [switch]$AllowUnverifiedCompanions,
    [switch]$AllowRekorTlog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# A finding ends the run with the same closing line as verify_release_sbom.sh ('ERROR: <text>' on stderr, exit 1)
# instead of a PowerShell error record (whose form also differs between 5.1 and 7); the exit code stays 1.
trap {
    [Console]::Error.WriteLine('ERROR: ' + $_.Exception.Message)
    exit 1
}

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

function Exit-WithCode {
    param([int]$Code, [string]$Message)
    [Console]::Error.WriteLine($Message)
    exit $Code
}

$isWindowsHost = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
$pathComparer = if ($isWindowsHost) { [System.StringComparer]::OrdinalIgnoreCase } else { [System.StringComparer]::Ordinal }
$pathComparison = if ($isWindowsHost) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
$asciiWs = [char[]]@([char]0x20, [char]0x09, [char]0x0D, [char]0x0A, [char]0x0C, [char]0x0B)

function Get-NormPath {
    param([string]$Path)
    $p = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    return [System.IO.Path]::GetFullPath($p)
}

# Same set as is_on in the .sh: 1/true/yes/on, case-insensitive, surrounding ASCII white space ignored.
function Test-On {
    param([string]$Value)
    return @('1', 'true', 'yes', 'on') -contains ([string]$Value).Trim($asciiWs).ToLowerInvariant()
}

# Normalized 64-hex pin (optional 'sha256:' prefix, ':' separators, surrounding ASCII white space, any case), or ''.
function Get-NormalizedSha256Pin {
    param([string]$Value)
    $v = ([string]$Value).Trim($asciiWs).ToLowerInvariant()
    if ($v.StartsWith('sha256:')) { $v = $v.Substring(7) }
    $v = $v.Replace(':', '')
    if ($v -cmatch '\A[0-9a-f]{64}\z') { return $v }
    return ''
}

if ([string]::IsNullOrWhiteSpace($PubKey) -or [string]::IsNullOrWhiteSpace($Sbom)) {
    Exit-WithCode -Code 2 -Message 'ERROR: -PubKey and -Sbom are required.'
}

# CR-L05: pin of the cosign executable (validated before anything is checked or run).
$cosignPinRaw = [string]$CosignSha256
if ($cosignPinRaw.Trim($asciiWs).Length -eq 0) { $cosignPinRaw = [string][Environment]::GetEnvironmentVariable('SBOMKIT_COSIGN_SHA256') }
$cosignPin = ''
if ($cosignPinRaw.Trim($asciiWs).Length -gt 0) {
    $cosignPin = Get-NormalizedSha256Pin -Value $cosignPinRaw
    if (-not $cosignPin) {
        Exit-WithCode -Code 2 -Message "ERROR: Malformed cosign binary fingerprint '$cosignPinRaw' (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256); expected 64 hex characters (SHA-256 of the cosign executable), optionally prefixed 'sha256:'."
    }
}
$requireAtt = ([bool]$RequireAttestation) -or (Test-On -Value ([string][Environment]::GetEnvironmentVariable('SBOMKIT_REQUIRE_ATTESTATION')))

function Get-FileSha512 {
    param([string]$FilePath)
    $sha = [System.Security.Cryptography.SHA512]::Create()
    $fs = [System.IO.File]::OpenRead((Resolve-Path -LiteralPath $FilePath).Path)
    try {
        $hashBytes = $sha.ComputeHash($fs)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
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

if (-not (Test-Path -LiteralPath $PubKey -PathType Leaf)) {
    throw "Required public key file not found: $PubKey"
}
if (-not (Test-Path -LiteralPath $Sbom -PathType Leaf)) {
    throw "Required SBOM file not found: $Sbom"
}
if ($Signature -and -not (Test-Path -LiteralPath $Signature -PathType Leaf)) {
    throw "Signature file not found: $Signature"
}
if ($Bundle -and -not (Test-Path -LiteralPath $Bundle -PathType Leaf)) {
    throw "Bundle file not found: $Bundle"
}
if ($Artifact -and -not (Test-Path -LiteralPath $Artifact -PathType Leaf)) {
    throw "Artifact file not found: $Artifact"
}
if ($DistDir -and -not (Test-Path -LiteralPath $DistDir -PathType Container)) {
    throw "DistDir directory not found: $DistDir"
}
if ($Manifest -and -not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    throw "Manifest file not found: $Manifest"
}
if ($Attestation -and -not $Artifact) {
    Exit-WithCode -Code 2 -Message 'ERROR: --attestation names the attestation of --artifact; it needs --artifact (in --dist-dir mode attestations are found by name: <file>.cyclonedx.att.jsonl).'
}
if ($Attestation -and -not (Test-Path -LiteralPath $Attestation -PathType Leaf)) {
    throw "Attestation file not found: $Attestation"
}

$autoBundle = ''
if (-not $Bundle) {
    $candidateBundle = "$Sbom.bundle"
    if (Test-Path -LiteralPath $candidateBundle -PathType Leaf) {
        $autoBundle = $candidateBundle
    }
}
$effectiveBundle = if ($Bundle) { $Bundle } else { $autoBundle }

if (-not $Signature -and -not $effectiveBundle) {
    Exit-WithCode -Code 2 -Message "ERROR: Either -Signature or -Bundle (or existing '$Sbom.bundle') is required for cosign verification."
}

if (-not $Artifact -and -not $DistDir) {
    Exit-WithCode -Code 2 -Message 'FATAL_NOTHING_VERIFIED: neither --artifact nor --dist-dir was given; a signature alone does not tie the SBOM to any shipped file.'
}

# Resolve cosign once and run exactly that file (CR-L05): the pin covers the bytes that are executed, and a
# mismatching binary is never run. Keep in sync with verify_release_sbom.sh and the signing scripts.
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
    Exit-WithCode -Code 2 -Message "FATAL_NOTHING_VERIFIED: cosign binary not found on PATH: $CosignExe (searched: the given path, or the absolute PATH entries; never the working directory)"
}
$cosignActual = ''
try { $cosignActual = Get-FileSha256 -FilePath $cosignPath } catch { $cosignActual = '' }
if ($cosignPin) {
    if ($cosignActual -cne $cosignPin) {
        $shownActual = if ($cosignActual) { $cosignActual } else { '<not computable>' }
        Exit-WithCode -Code 2 -Message "FATAL_NOTHING_VERIFIED: COSIGN_BINARY_SHA256_MISMATCH: expected sha256:$cosignPin (--cosign-sha256 / -CosignSha256 / SBOMKIT_COSIGN_SHA256), cosign binary '$cosignPath' has sha256:$shownActual; it was not run."
    }
    Write-Output "COSIGN_BINARY_PINNED: $cosignPath sha256:$cosignActual"
} else {
    $shownActual = if ($cosignActual) { $cosignActual } else { 'unknown' }
    Write-Output "COSIGN_BINARY_UNPINNED: $cosignPath sha256:$shownActual (binary not pinned: pass --cosign-sha256 <hex> (PowerShell: -CosignSha256) or SBOMKIT_COSIGN_SHA256 to pin it; any cosign version is only self-reported by this binary)"
}

# 0. Trust anchor for the public key (CR-L03, N1-N3): the fingerprint is always required, the key's location is
#    never an anchor (parent folder, 8.3 short name, junction all defeated a path check). The fingerprint is computed
#    over the DER of the file's only PEM block, and cosign gets a copy rewritten from exactly that DER, so the checked
#    bytes and the used bytes are the same (cosign itself takes the FIRST PEM block of any type).
#    Keep in sync with verify_release_sbom.sh (same rules, same messages).
$fprParam = [string]$PubKeySha256
$expectedFpr = if ($fprParam.Trim($asciiWs).Length -gt 0) { $fprParam } else { [string][Environment]::GetEnvironmentVariable('SBOMKIT_COSIGN_PUBKEY_SHA256') }
if ($expectedFpr.Trim($asciiWs).Length -eq 0) {
    Exit-WithCode -Code 2 -Message ('FATAL_NOTHING_VERIFIED: no public key fingerprint given. A key file is never a trust anchor by itself, ' +
        'wherever it lies: whoever can swap the SBOM can swap the key next to it. Obtain the SHA-256 fingerprint of ' +
        "the vendor's public key from the vendor out of band (customer portal, contract, separate channel) and pass " +
        'it as --pubkey-sha256 <hex> (PowerShell: -PubKeySha256 <hex>) or in SBOMKIT_COSIGN_PUBKEY_SHA256. It is the ' +
        'SHA-256 of the DER public key: openssl pkey -pubin -in cosign.pub -outform DER | sha256sum')
}
$exp = $expectedFpr.Trim($asciiWs).ToLowerInvariant()
if ($exp.StartsWith('sha256:')) { $exp = $exp.Substring(7) }
$exp = $exp.Replace(':', '')
if ($exp -cnotmatch '^[0-9a-f]{64}$') {
    Exit-WithCode -Code 2 -Message "ERROR: Malformed public key fingerprint '$expectedFpr'; expected 64 hex characters (SHA-256 of the DER public key), optionally prefixed 'sha256:'."
}
$pemText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes((Get-NormPath -Path $PubKey)))
$pemMatch = [regex]::Match($pemText, '\A[ \t\r\n\f\v]*-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----[ \t\r\n\f\v]*\z', [System.Text.RegularExpressions.RegexOptions]::Singleline)
if (-not $pemMatch.Success -or $pemMatch.Groups[1].Value -cnotmatch '\A[A-Za-z0-9+/= \t\r\n\f\v]*\z') {
    Exit-WithCode -Code 2 -Message "ERROR: Public key file '$PubKey' must contain exactly one PEM 'PUBLIC KEY' block and nothing else (no other PEM block, no text before or after it)."
}
$pemBody = [regex]::Replace($pemMatch.Groups[1].Value, '[ \t\r\n\f\v]+', '')
$pubDer = [byte[]]@()
if ($pemBody.Length -gt 0 -and ($pemBody.Length % 4) -eq 0 -and $pemBody -cmatch '\A[A-Za-z0-9+/]+={0,2}\z') {
    try { $pubDer = [Convert]::FromBase64String($pemBody) } catch { $pubDer = [byte[]]@() }
}
if ($pubDer.Length -eq 0) {
    Exit-WithCode -Code 2 -Message "ERROR: Public key file '$PubKey' has an invalid base64 body."
}
$sha256 = [System.Security.Cryptography.SHA256]::Create()
try {
    $actualFpr = ([System.BitConverter]::ToString($sha256.ComputeHash($pubDer)) -replace '-', '').ToLowerInvariant()
} finally {
    $sha256.Dispose()
}
if ($actualFpr -cne $exp) {
    Exit-WithCode -Code 1 -Message "PUBKEY_FINGERPRINT_MISMATCH: expected sha256:$exp, public key '$PubKey' has sha256:$actualFpr"
}
$pubB64 = [Convert]::ToBase64String($pubDer)
$pemLines = New-Object System.Collections.Generic.List[string]
$pemLines.Add('-----BEGIN PUBLIC KEY-----')
for ($i = 0; $i -lt $pubB64.Length; $i += 64) { $pemLines.Add($pubB64.Substring($i, [Math]::Min(64, $pubB64.Length - $i))) }
$pemLines.Add('-----END PUBLIC KEY-----')
$canonicalPem = [string]::Join("`n", $pemLines.ToArray()) + "`n"
Write-Output "PUBKEY_TRUST_ANCHOR: fingerprint sha256:$actualFpr ($PubKey)"

$sbomResolved = (Resolve-Path -LiteralPath $Sbom).Path

# 1. Verify UTF-8 without BOM
$stream = [System.IO.File]::OpenRead($sbomResolved)
try {
    $bomBytes = New-Object byte[] 3
    $readCount = $stream.Read($bomBytes, 0, 3)
    if ($readCount -eq 3 -and $bomBytes[0] -eq 0xEF -and $bomBytes[1] -eq 0xBB -and $bomBytes[2] -eq 0xBF) {
        throw "SBOM contains a UTF-8 BOM (0xEF 0xBB 0xBF), which is forbidden: $Sbom"
    }
} finally {
    $stream.Dispose()
}

# ------------------------------------------------------------------------------------------------------------
# Strict JSON reader (G2-release-03/04/08). Same decisions as strict_json in verify_release_sbom.sh on every input
# (tests/test_nach2_release.py runs one corpus through sh, PS 5.1 and pwsh 7): RFC 8259, exactly one value, no
# BOM, valid UTF-8, white space only space/tab/CR/LF, no duplicate keys, no NaN/Infinity, at most 512 nested
# arrays/objects, strings may hold lone surrogates (\ud800 escapes) like Python's json. Result: objects are
# ordinal (case-sensitive) Dictionary[string,object], arrays object[], strings [string], numbers a PSCustomObject
# with the exact value in canonical decimal form (JsonNumber: 1, 1.0 and 10e-1 are '1e0'), true/false [bool],
# null $null. Pure PowerShell: the .NET regex engine cuts the text into tokens, a small state machine builds the
# tree. Not used on purpose: Add-Type (compiles C# at run time; blocked on locked-down hosts), ConvertFrom-Json
# (case-insensitive, lenient, fails on an empty key) and JsonReaderWriterFactory (took a leading "__type" key as a
# type hint and dropped it, accepted trailing commas and two roots).
# Keep in sync with strict_json / json_facts / first_case_collision in verify_release_sbom.sh.
$script:JsonMaxDepth = 512
# generic type literals are resolved once: pwsh 7 resolves them again on every use (10x slower here)
$script:TDict = [System.Collections.Generic.Dictionary[string,object]]
$script:TList = [System.Collections.Generic.List[object]]
$script:JsonMaxExponentDigits = 9
$script:Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
$script:JsonTokenRx = New-Object System.Text.RegularExpressions.Regex ('\G[ \t\r\n]*([{}\[\]:,]|"((?>(?:[^"\\\x00-\x1F]+|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*))"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null)', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:JsonTrailRx = New-Object System.Text.RegularExpressions.Regex ('\G[ \t\r\n]*\z')
$script:JsonEscRx = New-Object System.Text.RegularExpressions.Regex ('\\(?:u([0-9A-Fa-f]{4})|(.))', [System.Text.RegularExpressions.RegexOptions]::Singleline)
$script:JsonNumRx = New-Object System.Text.RegularExpressions.Regex ('\A(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?)([0-9]+))?\z')
$script:NonAsciiRx = New-Object System.Text.RegularExpressions.Regex ('[^\x00-\x7F]')
$script:JsonEscEval = [System.Text.RegularExpressions.MatchEvaluator] {
    param($em)
    if ($em.Groups[1].Success) { return [string][char][Convert]::ToInt32($em.Groups[1].Value, 16) }
    $e = $em.Groups[2].Value
    if ($e -ceq 'n') { return "`n" }
    if ($e -ceq 't') { return "`t" }
    if ($e -ceq 'r') { return "`r" }
    if ($e -ceq 'b') { return [string][char]8 }
    if ($e -ceq 'f') { return [string][char]12 }
    return $e
}

function ConvertTo-AsciiText {
    param([string]$Text, [int]$Max = 200)
    if ($null -eq $Text) { return '' }
    if ($Text.Length -gt $Max) { $Text = $Text.Substring(0, $Max) }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 0x20 -and $c -lt 0x7F) { [void]$sb.Append($ch) } else { [void]$sb.Append(('\u{0:x4}' -f $c)) }
    }
    return $sb.ToString()
}

# Exact value of a JSON number as canonical text: sign, digits without leading/trailing zeros, 'e', exponent
# ('0' for every zero, -0 included). An exponent with more than 9 digits is out of range. Same as
# canonical_number in the .sh.
function Get-JsonNumberCanon {
    param([string]$Text, [string]$What)
    $nm = $script:JsonNumRx.Match($Text)
    if (-not $nm.Success) { throw ("$What" + ': non-standard JSON number') }
    $frac = $nm.Groups[3].Value
    $digits = ($nm.Groups[2].Value + $frac).TrimStart([char]'0')
    if ($digits.Length -eq 0) { return '0' }
    $expText = $nm.Groups[5].Value.TrimStart([char]'0')
    if ($expText.Length -eq 0) { $expText = '0' }
    if ($expText.Length -gt $script:JsonMaxExponentDigits) { throw ("$What" + ': number out of range') }
    $exp = [long]::Parse($expText, [System.Globalization.CultureInfo]::InvariantCulture)
    if ($nm.Groups[4].Value -ceq '-') { $exp = -$exp }
    $exp = $exp - $frac.Length
    $kept = $digits.TrimEnd([char]'0')
    $exp = $exp + ($digits.Length - $kept.Length)
    return ($nm.Groups[1].Value + $kept + 'e' + $exp.ToString([System.Globalization.CultureInfo]::InvariantCulture))
}

function Read-StrictJson {
    param([byte[]]$Bytes, [string]$What, [switch]$AllowBom)
    # Hot loop without .NET method calls (pwsh 7 makes every method call costly): tokens from one Matches(),
    # containers on fixed arrays per depth, array elements in one buffer, duplicates seen by the dictionary count.
    $start = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        if (-not $AllowBom) { throw "$What starts with a UTF-8 BOM" }
        $start = 3
    }
    $text = $null
    try { $text = $script:Utf8Strict.GetString($Bytes, $start, $Bytes.Length - $start) } catch { throw "$What is not valid UTF-8" }
    $incomplete = "$What is not one complete JSON document"
    $tokens = $script:JsonTokenRx.Matches($text)
    $max = $script:JsonMaxDepth
    $cont = New-Object object[] ($max + 1)
    $isObj = New-Object bool[] ($max + 1)
    $key = New-Object string[] ($max + 1)
    $arrFrom = New-Object int[] ($max + 1)
    $buf = New-Object object[] ($tokens.Count + 1)
    $bufTop = 0
    $top = -1
    $root = $null
    # state: 0 value (root), 1 value or ']', 2 key or '}', 3 key, 4 ':', 5 ',' or close, 6 done, 7 value
    $state = 0
    $pos = 0
    foreach ($m in $tokens) {
        $pos = $m.Index + $m.Length
        $t = $m.Groups[1].Value
        $c = $t[0]
        $hasVal = $false
        $val = $null
        if ($c -ceq [char]'"') {
            $s = $m.Groups[2].Value
            if ($s -clike '*\*') { $s = $script:JsonEscRx.Replace($s, $script:JsonEscEval) }
            if ($state -eq 2 -or $state -eq 3) {
                $key[$top] = $s
                $state = 4
            } elseif ($state -eq 0 -or $state -eq 1 -or $state -eq 7) {
                $val = $s
                $hasVal = $true
            } else {
                throw $incomplete
            }
        } elseif ($c -ceq [char]'{' -or $c -ceq [char]'[') {
            if (-not ($state -eq 0 -or $state -eq 1 -or $state -eq 7)) { throw $incomplete }
            if ($top + 1 -ge $max) { throw "$What nests deeper than $max levels" }
            $top++
            if ($c -ceq [char]'{') {
                $cont[$top] = $script:TDict::new([System.StringComparer]::Ordinal)
                $isObj[$top] = $true
                $state = 2
            } else {
                $cont[$top] = $null
                $isObj[$top] = $false
                $arrFrom[$top] = $bufTop
                $state = 1
            }
        } elseif ($c -ceq [char]'}' -or $c -ceq [char]']') {
            if ($top -lt 0) { throw $incomplete }
            if ($c -ceq [char]'}') {
                if (-not $isObj[$top] -or -not ($state -eq 2 -or $state -eq 5)) { throw $incomplete }
                $val = $cont[$top]
            } else {
                if ($isObj[$top] -or -not ($state -eq 1 -or $state -eq 5)) { throw $incomplete }
                $from = $arrFrom[$top]
                if ($bufTop -eq $from) { $val = [object[]]@() } else { $val = [object[]]$buf[$from..($bufTop - 1)] }
                $bufTop = $from
            }
            $cont[$top] = $null
            $top--
            $hasVal = $true
        } elseif ($c -ceq [char]':') {
            if ($state -ne 4) { throw $incomplete }
            $state = 7
        } elseif ($c -ceq [char]',') {
            if ($state -ne 5) { throw $incomplete }
            if ($isObj[$top]) { $state = 3 } else { $state = 7 }
        } else {
            if (-not ($state -eq 0 -or $state -eq 1 -or $state -eq 7)) { throw $incomplete }
            if ($t -ceq 'true') { $val = $true }
            elseif ($t -ceq 'false') { $val = $false }
            elseif ($t -ceq 'null') { $val = $null }
            else { $val = [pscustomobject]@{ JsonNumber = (Get-JsonNumberCanon -Text $t -What $What); Text = $t } }
            $hasVal = $true
        }
        if ($hasVal) {
            if ($top -lt 0) {
                $root = $val
                $state = 6
            } elseif ($isObj[$top]) {
                $d = $cont[$top]
                $before = $d.Count
                $d[$key[$top]] = $val
                if ($d.Count -eq $before) { throw ("$What" + ": duplicate JSON key '" + (ConvertTo-AsciiText -Text $key[$top] -Max 60) + "'") }
                $state = 5
            } else {
                $buf[$bufTop] = $val
                $bufTop++
                $state = 5
            }
        }
    }
    if ($state -ne 6 -or -not $script:JsonTrailRx.IsMatch($text, $pos)) { throw $incomplete }
    return ,$root
}

function Test-JsonObject {
    param($V)
    return ($V -is $script:TDict)
}

function Get-JsonValue {
    param($Obj, [string]$Name)
    # missing and null are the same, like Python's dict.get (the indexer gives $null for a missing key)
    if ($Obj -is $script:TDict) { return ,$Obj[$Name] }
    return $null
}

# A JSON string field: absent/null -> '', a string -> itself, any other JSON value is a finding (text_of in the .sh).
function Get-JsonText {
    param($Obj, [string]$Name, [string]$What)
    $v = Get-JsonValue -Obj $Obj -Name $Name
    if ($null -eq $v) { return '' }
    if ($v -is [string]) { return $v }
    throw "$What must be a JSON string."
}

# A JSON array field: absent/null -> empty, an array -> itself, any other JSON value is a finding (items_of).
function Get-JsonItems {
    param($Obj, [string]$Name, [string]$What)
    $v = Get-JsonValue -Obj $Obj -Name $Name
    if ($null -eq $v) { return ,([object[]]@()) }
    if ($v -is [object[]]) { return ,$v }
    throw "$What must be an array."
}

function Assert-JsonText {
    param($V, [string]$What)
    if ($null -eq $V) { return '' }
    if ($V -is [string]) { return $V }
    throw "$What must be a JSON string."
}

# Python truthiness of a JSON value (the .sh tests 'if doc.get(...)').
function Test-JsonTruthy {
    param($V)
    if ($null -eq $V) { return $false }
    if ($V -is [bool]) { return $V }
    if ($V -is [string]) { return ($V.Length -gt 0) }
    if ($V -is [object[]]) { return ($V.Length -gt 0) }
    if ($V -is $script:TDict) { return ($V.Count -gt 0) }
    if ($V -is [System.Management.Automation.PSCustomObject]) { return ($V.JsonNumber -cne '0') }
    return $true
}

# Facts: one 'path=typed value' per node, keys length-prefixed (UTF-16 units), numbers canonical, sorted ordinally
# (UTF-16 code units). Identical strings to json_facts in the .sh. Work stack and result on growable arrays.
function Get-JsonFacts {
    param($Value)
    $cap = 1024
    $vs = New-Object object[] $cap
    $ps = New-Object string[] $cap
    $out = New-Object string[] $cap
    $n = 0
    $sp = 0
    $vs[0] = $Value
    $ps[0] = ''
    $sp = 1
    while ($sp -gt 0) {
        $sp--
        $v = $vs[$sp]
        $p = $ps[$sp]
        $vs[$sp] = $null
        if ($n -ge $out.Length) {
            $bigger = New-Object string[] ($out.Length * 2)
            [Array]::Copy($out, $bigger, $out.Length)
            $out = $bigger
        }
        if ($null -eq $v) {
            $out[$n] = $p + '=z'
        } elseif ($v -is $script:TDict) {
            $out[$n] = $p + '=o' + $v.Count
            if ($sp + $v.Count -ge $vs.Length) {
                $size = [Math]::Max($vs.Length * 2, $sp + $v.Count + 1)
                $bv = New-Object object[] $size
                $bp = New-Object string[] $size
                [Array]::Copy($vs, $bv, $sp)
                [Array]::Copy($ps, $bp, $sp)
                $vs = $bv
                $ps = $bp
            }
            foreach ($k in $v.Keys) {
                $vs[$sp] = $v[$k]
                $ps[$sp] = $p + '/k' + $k.Length + ':' + $k
                $sp++
            }
        } elseif ($v -is [object[]]) {
            $out[$n] = $p + '=a' + $v.Length
            if ($sp + $v.Length -ge $vs.Length) {
                $size = [Math]::Max($vs.Length * 2, $sp + $v.Length + 1)
                $bv = New-Object object[] $size
                $bp = New-Object string[] $size
                [Array]::Copy($vs, $bv, $sp)
                [Array]::Copy($ps, $bp, $sp)
                $vs = $bv
                $ps = $bp
            }
            for ($i = 0; $i -lt $v.Length; $i++) {
                $vs[$sp] = $v[$i]
                $ps[$sp] = $p + '/i' + $i
                $sp++
            }
        } elseif ($v -is [bool]) {
            if ($v) { $out[$n] = $p + '=btrue' } else { $out[$n] = $p + '=bfalse' }
        } elseif ($v -is [string]) {
            $out[$n] = $p + '=s' + $v
        } elseif ($v -is [System.Management.Automation.PSCustomObject]) {
            $out[$n] = $p + '=n' + $v.JsonNumber
        } else {
            throw 'holds an unexpected JSON value'
        }
        $n++
    }
    $arr = New-Object string[] $n
    [Array]::Copy($out, $arr, $n)
    [Array]::Sort($arr, [System.StringComparer]::Ordinal)
    return ,$arr
}

# First object (document order) with two keys that differ only in ASCII upper/lower case: @(path, key1, key2) or
# $null (first_case_collision in the .sh). G2-release-04: a case-insensitive reader would take either key.
function Find-JsonCaseCollision {
    param($Value)
    $vs = New-Object object[] 1024
    $ps = New-Object string[] 1024
    $vs[0] = $Value
    $ps[0] = '$'
    $sp = 1
    while ($sp -gt 0) {
        $sp--
        $v = $vs[$sp]
        $p = $ps[$sp]
        $vs[$sp] = $null
        $kids = 0
        if ($v -is $script:TDict) { $kids = $v.Count } elseif ($v -is [object[]]) { $kids = $v.Length } else { continue }
        if ($sp + $kids -ge $vs.Length) {
            $size = [Math]::Max($vs.Length * 2, $sp + $kids + 1)
            $bv = New-Object object[] $size
            $bp = New-Object string[] $size
            [Array]::Copy($vs, $bv, $sp)
            [Array]::Copy($ps, $bp, $sp)
            $vs = $bv
            $ps = $bp
        }
        if ($v -is $script:TDict) {
            $keyList = [string[]]@($v.Keys)
            if ($keyList.Length -gt 1) {
                # pre-check: keys that differ only in ASCII case are equal under OrdinalIgnoreCase as well
                $probe = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($k in $keyList) { $probe[$k] = 1 }
                if ($probe.Count -lt $keyList.Length) {
                    $seen = [hashtable]::new([System.StringComparer]::Ordinal)
                    foreach ($k in $keyList) {
                        $f = ConvertTo-AsciiLower -Text $k
                        if ($null -ne $seen[$f]) { return ,@($p, [string]$seen[$f], $k) }
                        $seen[$f] = $k
                    }
                }
            }
            for ($i = $keyList.Length - 1; $i -ge 0; $i--) {
                $vs[$sp] = $v[$keyList[$i]]
                $ps[$sp] = $p + '.' + $keyList[$i]
                $sp++
            }
        } else {
            for ($i = $v.Length - 1; $i -ge 0; $i--) {
                $vs[$sp] = $v[$i]
                $ps[$sp] = $p + '[' + $i + ']'
                $sp++
            }
        }
    }
    return $null
}

function ConvertTo-AsciiLower {
    param([string]$Text)
    if (-not $script:NonAsciiRx.IsMatch($Text)) { return $Text.ToLowerInvariant() }
    $chars = $Text.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = [int]$chars[$i]
        if ($c -ge 0x41 -and $c -le 0x5A) { $chars[$i] = [char]($c + 32) }
    }
    return (New-Object string (,$chars))
}

# Python's str.strip() white space (str.isspace), str.lower() and the key-material case folding of the .sh, as
# tables: .NET casing differs between Windows PowerShell 5.1 (NLS) and pwsh 7 (ICU) and from Python. The lower
# table is Python 3.14's str.lower() as runs 'first:last:delta:step' (hex code points, decimal delta); U+0130
# lowers to 'i' + U+0307 and the final sigma is folded to sigma on both sides (fold_name in the .sh). Generated by
# tests/test_nach2_release.py::_py_lower_runs, which also checks it against Python.
# Both tables carry the Unicode version of the generating Python ($script:PyLowerUnicode, unicodedata.unidata_version).
# The .sh folds with the same table (_LOWER_RUNS, _LOWER_UNICODE in its fold_name), not with the str.lower() of the
# Python that runs it (3.9/3.10 know Unicode 13.0.0: U+1C89, which lowers to U+1C8A in 16.0.0, would stay there).
$script:PyLowerUnicode = '16.0.0'
$script:PyWs = [char[]]@(0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x85, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000)
$script:PyLowerRuns = '41:5a:32:1;c0:d6:32:1;d8:de:32:1;100:12e:1:2;132:136:1:2;139:147:1:2;14a:176:1:2;178:178:-121:1;179:17d:1:2;181:181:210:1;182:184:1:2;186:186:206:1;187:187:1:1;189:18a:205:1;18b:18b:1:1;18e:18e:79:1;18f:18f:202:1;190:190:203:1;191:191:1:1;193:193:205:1;194:194:207:1;196:196:211:1;197:197:209:1;198:198:1:1;19c:19c:211:1;19d:19d:213:1;19f:19f:214:1;1a0:1a4:1:2;1a6:1a6:218:1;1a7:1a7:1:1;1a9:1a9:218:1;1ac:1ac:1:1;1ae:1ae:218:1;1af:1af:1:1;1b1:1b2:217:1;1b3:1b5:1:2;1b7:1b7:219:1;1b8:1b8:1:1;1bc:1bc:1:1;1c4:1c4:2:1;1c5:1c5:1:1;1c7:1c7:2:1;1c8:1c8:1:1;1ca:1ca:2:1;1cb:1db:1:2;1de:1ee:1:2;1f1:1f1:2:1;1f2:1f4:1:2;1f6:1f6:-97:1;1f7:1f7:-56:1;1f8:21e:1:2;220:220:-130:1;222:232:1:2;23a:23a:10795:1;23b:23b:1:1;23d:23d:-163:1;23e:23e:10792:1;241:241:1:1;243:243:-195:1;244:244:69:1;245:245:71:1;246:24e:1:2;370:372:1:2;376:376:1:1;37f:37f:116:1;386:386:38:1;388:38a:37:1;38c:38c:64:1;38e:38f:63:1;391:3a1:32:1;3a3:3ab:32:1;3cf:3cf:8:1;3d8:3ee:1:2;3f4:3f4:-60:1;3f7:3f7:1:1;3f9:3f9:-7:1;3fa:3fa:1:1;3fd:3ff:-130:1;400:40f:80:1;410:42f:32:1;460:480:1:2;48a:4be:1:2;4c0:4c0:15:1;4c1:4cd:1:2;4d0:52e:1:2;531:556:48:1;10a0:10c5:7264:1;10c7:10c7:7264:1;10cd:10cd:7264:1;13a0:13ef:38864:1;13f0:13f5:8:1;1c89:1c89:1:1;1c90:1cba:-3008:1;1cbd:1cbf:-3008:1;1e00:1e94:1:2;1e9e:1e9e:-7615:1;1ea0:1efe:1:2;1f08:1f0f:-8:1;1f18:1f1d:-8:1;1f28:1f2f:-8:1;1f38:1f3f:-8:1;1f48:1f4d:-8:1;1f59:1f5f:-8:2;1f68:1f6f:-8:1;1f88:1f8f:-8:1;1f98:1f9f:-8:1;1fa8:1faf:-8:1;1fb8:1fb9:-8:1;1fba:1fbb:-74:1;1fbc:1fbc:-9:1;1fc8:1fcb:-86:1;1fcc:1fcc:-9:1;1fd8:1fd9:-8:1;1fda:1fdb:-100:1;1fe8:1fe9:-8:1;1fea:1feb:-112:1;1fec:1fec:-7:1;1ff8:1ff9:-128:1;1ffa:1ffb:-126:1;1ffc:1ffc:-9:1;2126:2126:-7517:1;212a:212a:-8383:1;212b:212b:-8262:1;2132:2132:28:1;2160:216f:16:1;2183:2183:1:1;24b6:24cf:26:1;2c00:2c2f:48:1;2c60:2c60:1:1;2c62:2c62:-10743:1;2c63:2c63:-3814:1;2c64:2c64:-10727:1;2c67:2c6b:1:2;2c6d:2c6d:-10780:1;2c6e:2c6e:-10749:1;2c6f:2c6f:-10783:1;2c70:2c70:-10782:1;2c72:2c72:1:1;2c75:2c75:1:1;2c7e:2c7f:-10815:1;2c80:2ce2:1:2;2ceb:2ced:1:2;2cf2:2cf2:1:1;a640:a66c:1:2;a680:a69a:1:2;a722:a72e:1:2;a732:a76e:1:2;a779:a77b:1:2;a77d:a77d:-35332:1;a77e:a786:1:2;a78b:a78b:1:1;a78d:a78d:-42280:1;a790:a792:1:2;a796:a7a8:1:2;a7aa:a7aa:-42308:1;a7ab:a7ab:-42319:1;a7ac:a7ac:-42315:1;a7ad:a7ad:-42305:1;a7ae:a7ae:-42308:1;a7b0:a7b0:-42258:1;a7b1:a7b1:-42282:1;a7b2:a7b2:-42261:1;a7b3:a7b3:928:1;a7b4:a7c2:1:2;a7c4:a7c4:-48:1;a7c5:a7c5:-42307:1;a7c6:a7c6:-35384:1;a7c7:a7c9:1:2;a7cb:a7cb:-42343:1;a7cc:a7cc:1:1;a7d0:a7d0:1:1;a7d6:a7da:1:2;a7dc:a7dc:-42561:1;a7f5:a7f5:1:1;ff21:ff3a:32:1;10400:10427:40:1;104b0:104d3:40:1;10570:1057a:39:1;1057c:1058a:39:1;1058c:10592:39:1;10594:10595:39:1;10c80:10cb2:64:1;10d50:10d65:32:1;118a0:118bf:32:1;16e40:16e5f:32:1;1e900:1e921:34:1'
$script:PyLowerMap = $null
# CR-L11: a leading run of '/', './' and '../' segments is dropped, never the dot of a name (TrimStart('.', '/')
# turned '.github/x' into 'github/x', so '**/.github/**' never matched). Same regex as _DOT_SLASH_PREFIX in the .sh.
$script:DotSlashPrefix = New-Object System.Text.RegularExpressions.Regex ('\A(?:\.*/)+', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Get-PyLowerMap {
    if ($null -eq $script:PyLowerMap) {
        $map = New-Object 'System.Collections.Generic.Dictionary[int,int]'
        foreach ($run in $script:PyLowerRuns.Split([char]';')) {
            $f = $run.Split([char]':')
            $first = [Convert]::ToInt32($f[0], 16)
            $last = [Convert]::ToInt32($f[1], 16)
            $delta = [int]::Parse($f[2], [System.Globalization.CultureInfo]::InvariantCulture)
            $step = [int]::Parse($f[3], [System.Globalization.CultureInfo]::InvariantCulture)
            for ($cp = $first; $cp -le $last; $cp += $step) { $map[$cp] = $cp + $delta }
        }
        $script:PyLowerMap = $map
    }
    return ,$script:PyLowerMap
}

# fold_name in the .sh: Python str.lower(), then final sigma as sigma.
function ConvertTo-PyLower {
    param([string]$Text)
    if (-not $script:NonAsciiRx.IsMatch($Text)) { return $Text.ToLowerInvariant() }
    $map = Get-PyLowerMap
    $sb = New-Object System.Text.StringBuilder ($Text.Length + 4)
    $i = 0
    while ($i -lt $Text.Length) {
        $ch = $Text[$i]
        $cp = [int]$ch
        $width = 1
        if ([char]::IsHighSurrogate($ch) -and $i + 1 -lt $Text.Length -and [char]::IsLowSurrogate($Text[$i + 1])) {
            $cp = [char]::ConvertToUtf32($ch, $Text[$i + 1])
            $width = 2
        }
        if ($cp -eq 0x130) {
            [void]$sb.Append('i').Append([char]0x307)
        } elseif ($cp -eq 0x3C2) {
            [void]$sb.Append([char]0x3C3)
        } elseif ($map.ContainsKey($cp)) {
            $lc = $map[$cp]
            if ($lc -eq 0x3C2) { $lc = 0x3C3 }
            [void]$sb.Append([char]::ConvertFromUtf32($lc))
        } else {
            [void]$sb.Append($Text.Substring($i, $width))
        }
        $i += $width
    }
    return $sb.ToString()
}

# Key-material reference (same as key_material_ref in the .sh): Python's re IGNORECASE also equates U+017F with
# 's', U+0130/U+0131 with 'i' and U+212A with 'k'; folded explicitly, then matched case-sensitively.
function Test-KeyMaterialPath {
    param([string]$PathValue)
    $chars = $PathValue.ToCharArray()
    for ($i = 0; $i -lt $chars.Length; $i++) {
        $c = [int]$chars[$i]
        if ($c -ge 0x41 -and $c -le 0x5A) { $chars[$i] = [char]($c + 32) }
        elseif ($c -eq 0x17F) { $chars[$i] = [char]'s' }
        elseif ($c -eq 0x130 -or $c -eq 0x131) { $chars[$i] = [char]'i' }
        elseif ($c -eq 0x212A) { $chars[$i] = [char]'k' }
    }
    return ((New-Object string (,$chars)) -cmatch '(?:^|/)cosign\.key$|\.(?:pem|p12|pfx)$')
}

# Python fnmatch.translate (3.14) ported: '*' matches anything ('/' included), '?' one character, [seq] / [!seq]
# with the same range handling; on Windows name and pattern are case-folded like the .sh (fold_name) with '/' as
# '\'. A character class is rebuilt from the class text Python would compile, item by item.
$script:GlobCache = New-Object 'System.Collections.Generic.Dictionary[string,System.Text.RegularExpressions.Regex]' ([System.StringComparer]::Ordinal)

function ConvertTo-RegexCharLiteral {
    param([int]$Code)
    return ('\u{0:X4}' -f $Code)
}

function ConvertTo-NetCharClass {
    param([string]$PyClass)
    # $PyClass is the text between '[' and ']' of Python's compiled class: '\X' is the literal X, an unescaped
    # '-' between two items is a range, a leading unescaped '^' negates.
    $tokens = New-Object 'System.Collections.Generic.List[object]'
    $i = 0
    while ($i -lt $PyClass.Length) {
        if ($PyClass[$i] -ceq [char]'\' -and $i + 1 -lt $PyClass.Length) {
            $tokens.Add(@([int]$PyClass[$i + 1], $true))
            $i += 2
        } else {
            $tokens.Add(@([int]$PyClass[$i], $false))
            $i += 1
        }
    }
    $negate = $false
    $k = 0
    if ($tokens.Count -gt 0 -and -not $tokens[0][1] -and $tokens[0][0] -eq [int][char]'^') { $negate = $true; $k = 1 }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('[')
    if ($negate) { [void]$sb.Append('^') }
    while ($k -lt $tokens.Count) {
        $lo = [int]$tokens[$k][0]
        $k++
        if ($k -lt $tokens.Count -and -not $tokens[$k][1] -and $tokens[$k][0] -eq [int][char]'-') {
            if ($k + 1 -ge $tokens.Count) {
                [void]$sb.Append((ConvertTo-RegexCharLiteral $lo)).Append((ConvertTo-RegexCharLiteral ([int][char]'-')))
                $k++
                break
            }
            $hi = [int]$tokens[$k + 1][0]
            $k += 2
            if ($hi -lt $lo) { throw 'bad character range in glob' }
            [void]$sb.Append((ConvertTo-RegexCharLiteral $lo)).Append('-').Append((ConvertTo-RegexCharLiteral $hi))
        } else {
            [void]$sb.Append((ConvertTo-RegexCharLiteral $lo))
        }
    }
    [void]$sb.Append(']')
    return $sb.ToString()
}

function ConvertTo-PyFnmatchRegex {
    param([string]$Pat)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $stars = New-Object 'System.Collections.Generic.List[int]'
    $i = 0
    $n = $Pat.Length
    while ($i -lt $n) {
        $c = $Pat[$i]
        $i++
        if ($c -ceq [char]'*') {
            $stars.Add($parts.Count)
            $parts.Add('.*')
            while ($i -lt $n -and $Pat[$i] -ceq [char]'*') { $i++ }
        } elseif ($c -ceq [char]'?') {
            $parts.Add('.')
        } elseif ($c -ceq [char]'[') {
            $j = $i
            if ($j -lt $n -and $Pat[$j] -ceq [char]'!') { $j++ }
            if ($j -lt $n -and $Pat[$j] -ceq [char]']') { $j++ }
            while ($j -lt $n -and $Pat[$j] -cne [char]']') { $j++ }
            if ($j -ge $n) {
                $parts.Add('\[')
                continue
            }
            $stuff = $Pat.Substring($i, $j - $i)
            if ($stuff.IndexOf([char]'-') -lt 0) {
                $stuff = $stuff.Replace('\', '\\')
            } else {
                $chunks = New-Object 'System.Collections.Generic.List[string]'
                $k = if ($Pat[$i] -ceq [char]'!') { $i + 2 } else { $i + 1 }
                while ($true) {
                    $k = if ($k -lt $j) { $Pat.IndexOf([char]'-', $k, $j - $k) } else { -1 }
                    if ($k -lt 0) { break }
                    $chunks.Add($Pat.Substring($i, $k - $i))
                    $i = $k + 1
                    $k = $k + 3
                }
                $chunk = $Pat.Substring($i, $j - $i)
                if ($chunk.Length -gt 0) { $chunks.Add($chunk) } else { $chunks[$chunks.Count - 1] = $chunks[$chunks.Count - 1] + '-' }
                for ($kk = $chunks.Count - 1; $kk -gt 0; $kk--) {
                    if ($chunks[$kk - 1].Length -eq 0 -or $chunks[$kk].Length -eq 0) { throw 'glob character class cannot be translated' }
                    if ([int]$chunks[$kk - 1][$chunks[$kk - 1].Length - 1] -gt [int]$chunks[$kk][0]) {
                        $chunks[$kk - 1] = $chunks[$kk - 1].Substring(0, $chunks[$kk - 1].Length - 1) + $chunks[$kk].Substring(1)
                        $chunks.RemoveAt($kk)
                    }
                }
                $escaped = New-Object 'System.Collections.Generic.List[string]'
                foreach ($ch in $chunks) { $escaped.Add($ch.Replace('\', '\\').Replace('-', '\-')) }
                $stuff = [string]::Join('-', $escaped.ToArray())
            }
            $i = $j + 1
            if ($stuff.Length -eq 0) {
                $parts.Add('(?!)')
            } elseif ($stuff -ceq '!') {
                $parts.Add('.')
            } else {
                $stuff = [regex]::Replace($stuff, '([&~|])', '\$1')
                if ($stuff[0] -ceq [char]'!') { $stuff = '^' + $stuff.Substring(1) }
                elseif ($stuff[0] -ceq [char]'^' -or $stuff[0] -ceq [char]'[') { $stuff = '\' + $stuff }
                $parts.Add((ConvertTo-NetCharClass -PyClass $stuff))
            }
        } else {
            $parts.Add((ConvertTo-RegexCharLiteral ([int]$c)))
        }
    }
    $sb = New-Object System.Text.StringBuilder
    if ($stars.Count -eq 0) {
        foreach ($pt in $parts) { [void]$sb.Append($pt) }
    } else {
        for ($x = 0; $x -lt $stars[0]; $x++) { [void]$sb.Append($parts[$x]) }
        $from = $stars[0] + 1
        for ($s = 1; $s -lt $stars.Count; $s++) {
            [void]$sb.Append('(?>.*?')
            for ($x = $from; $x -lt $stars[$s]; $x++) { [void]$sb.Append($parts[$x]) }
            [void]$sb.Append(')')
            $from = $stars[$s] + 1
        }
        [void]$sb.Append('.*')
        for ($x = $from; $x -lt $parts.Count; $x++) { [void]$sb.Append($parts[$x]) }
    }
    return ('\A(?s:' + $sb.ToString() + ')\z')
}

function Test-PyFnmatch {
    param([string]$Name, [string]$Pat)
    if ($isWindowsHost) {
        $Name = ConvertTo-PyLower -Text ($Name.Replace('/', '\'))
        $Pat = ConvertTo-PyLower -Text ($Pat.Replace('/', '\'))
    }
    $rx = $null
    if (-not $script:GlobCache.TryGetValue($Pat, [ref]$rx)) {
        $rx = New-Object System.Text.RegularExpressions.Regex ((ConvertTo-PyFnmatchRegex -Pat $Pat), [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
        $script:GlobCache[$Pat] = $rx
    }
    return $rx.IsMatch($Name)
}

# matches_glob in the .sh.
function Test-PyGlob {
    param([string]$PathStr, [string]$GlobPat)
    $norm = $script:DotSlashPrefix.Replace($PathStr.Replace('\', '/'), '')
    $pat = $script:DotSlashPrefix.Replace($GlobPat.Replace('\', '/'), '')
    if (Test-PyFnmatch -Name $norm -Pat $pat) { return $true }
    if ($pat.StartsWith('**/', [System.StringComparison]::Ordinal) -and (Test-PyFnmatch -Name $norm -Pat $pat.Substring(3))) { return $true }
    if ($pat.EndsWith('/**', [System.StringComparison]::Ordinal)) {
        $prefix = $pat.Substring(0, $pat.Length - 3)
        if ($norm -ceq $prefix -or $norm.StartsWith($prefix + '/', [System.StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

function Test-SpecVersionAtLeast16 {
    param([string]$Major, [string]$Minor)
    $ma = $Major.TrimStart([char]'0')
    $mi = $Minor.TrimStart([char]'0')
    if ($ma.Length -eq 0) { return $false }
    if ($ma.Length -gt 1 -or [int]$ma -gt 1) { return $true }
    if ($mi.Length -gt 1) { return $true }
    return ($mi.Length -eq 1 -and [int]$mi -ge 6)
}

# 2. Verify non-empty valid JSON & CycloneDX >= 1.6 structural rules (strict reader above; PS 5.1 StrictMode safe)
$sbomBytes = [System.IO.File]::ReadAllBytes($sbomResolved)
$sbomRaw = $null
try { $sbomRaw = $script:Utf8Strict.GetString($sbomBytes) } catch { throw "SBOM is not valid UTF-8: $Sbom" }
if ([string]::IsNullOrWhiteSpace($sbomRaw)) {
    throw "SBOM file is empty or whitespace: $Sbom"
}
$sbomRaw = $null
$sbomObj = $null
try { $sbomObj = Read-StrictJson -Bytes $sbomBytes -What 'release SBOM' } catch { throw ("Invalid UTF-8/JSON in SBOM ${Sbom}: " + $_.Exception.Message) }
if (-not (Test-JsonObject $sbomObj)) {
    throw "SBOM file did not deserialize to a JSON object: $Sbom"
}
$caseCollision = Find-JsonCaseCollision -Value $sbomObj
if ($null -ne $caseCollision) {
    throw ("SBOM keys differ only in upper/lower case at '" + (ConvertTo-AsciiText -Text $caseCollision[0] -Max 120) + "': '" +
        (ConvertTo-AsciiText -Text $caseCollision[1] -Max 60) + "' and '" + (ConvertTo-AsciiText -Text $caseCollision[2] -Max 60) +
        "' (a case-insensitive reader would take either one).")
}

$bomFormat = Get-JsonValue -Obj $sbomObj -Name 'bomFormat'
if (-not ($bomFormat -is [string] -and $bomFormat -ceq 'CycloneDX')) {
    throw "Unexpected bomFormat '$bomFormat'; expected 'CycloneDX'."
}

$specVersion = Get-JsonText -Obj $sbomObj -Name 'specVersion' -What 'CycloneDX specVersion'
$specMatch = [regex]::Match($specVersion, '\A([0-9]+)\.([0-9]+)')
if (-not $specMatch.Success) {
    throw "Invalid or missing CycloneDX specVersion '$specVersion' (expected >= 1.6)."
}
if (-not (Test-SpecVersionAtLeast16 -Major $specMatch.Groups[1].Value -Minor $specMatch.Groups[2].Value)) {
    throw "CycloneDX specVersion '$specVersion' is < 1.6; expected >= 1.6."
}

if ((Get-JsonText -Obj $sbomObj -Name 'serialNumber' -What 'CycloneDX serialNumber').Trim($script:PyWs).Length -eq 0) {
    throw "CycloneDX serialNumber is missing or empty."
}

if (Test-JsonTruthy (Get-JsonValue -Obj $sbomObj -Name 'vulnerabilities')) {
    throw "Deliverable SBOM contains embedded 'vulnerabilities' (forbidden)."
}

$metadata = Get-JsonValue -Obj $sbomObj -Name 'metadata'
if (-not (Test-JsonObject $metadata)) {
    throw "CycloneDX metadata object is missing."
}
if ((Get-JsonText -Obj $metadata -Name 'timestamp' -What 'CycloneDX metadata.timestamp').Trim($script:PyWs).Length -eq 0) {
    throw "CycloneDX metadata.timestamp is missing."
}
if (-not (Test-JsonTruthy (Get-JsonValue -Obj $metadata -Name 'authors')) -and -not (Test-JsonTruthy (Get-JsonValue -Obj $metadata -Name 'supplier'))) {
    throw "CycloneDX metadata.authors or metadata.supplier is required."
}
if (-not (Test-JsonTruthy (Get-JsonValue -Obj $metadata -Name 'tools'))) {
    throw "CycloneDX metadata.tools is missing."
}

$rootComp = Get-JsonValue -Obj $metadata -Name 'component'
if (-not (Test-JsonObject $rootComp)) {
    throw "CycloneDX metadata.component is missing."
}
$rootName = (Get-JsonText -Obj $rootComp -Name 'name' -What 'CycloneDX metadata.component.name').Trim($script:PyWs)
$rootVer = (Get-JsonText -Obj $rootComp -Name 'version' -What 'CycloneDX metadata.component.version').Trim($script:PyWs)
if ($rootName.Length -eq 0 -or $rootVer.Length -eq 0) {
    throw "CycloneDX metadata.component.name and version are required."
}
$rootType = Get-JsonValue -Obj $rootComp -Name 'type'
if ($rootType -is [string] -and $rootType -ceq 'file') {
    throw "CycloneDX metadata.component.type must not be 'file'."
}

# 3. Validate component structure and verify no leaked test/legacy components (same rules as the .sh: names and
#    purls compared after fold_name, path globs with Python fnmatch semantics, see the functions above)
$pathPropNames = @('bsi:component:filename', 'syft:location:0:path')
$forbiddenNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($fn in @('googletest', 'gtest', 'gmock', 'google-test')) {
    [void]$forbiddenNames.Add($fn)
}
$forbiddenPurls = New-Object System.Collections.Generic.List[string]
$forbiddenPurls.Add('pkg:github/google/googletest')
$forbiddenGlobs = New-Object System.Collections.Generic.List[string]
foreach ($pat in @('legacy/v1_archived/**', 'legacy/old_sdk_dlls/**', 'tests/third_party/googletest/**', '**/googletest/**', '**/gtest/**')) {
    $forbiddenGlobs.Add($pat)
}

if ($Manifest) {
    $mObj = $null
    try {
        $mObj = Read-StrictJson -Bytes ([System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Manifest).Path)) -What 'manifest' -AllowBom
    } catch {
        throw ("Manifest $Manifest is not valid JSON: " + $_.Exception.Message)
    }
    if (-not (Test-JsonObject $mObj)) { throw "Manifest must be a JSON object." }
    $mi = 0
    foreach ($ep in (Get-JsonItems -Obj $mObj -Name 'exclude_paths' -What 'manifest exclude_paths')) {
        if (-not (Test-JsonObject $ep)) { throw "manifest exclude_paths[$mi] must be an object." }
        $g = (Get-JsonText -Obj $ep -Name 'glob' -What "manifest exclude_paths[$mi].glob").Trim($script:PyWs)
        if ($g.Length -gt 0) { $forbiddenGlobs.Add($script:DotSlashPrefix.Replace($g.Replace('\', '/'), '')) }
        $mi++
    }
    $mi = 0
    foreach ($ed in (Get-JsonItems -Obj $mObj -Name 'excluded_dependencies' -What 'manifest excluded_dependencies')) {
        if (-not (Test-JsonObject $ed)) { throw "manifest excluded_dependencies[$mi] must be an object." }
        $dn = ConvertTo-PyLower -Text ((Get-JsonText -Obj $ed -Name 'name' -What "manifest excluded_dependencies[$mi].name").Trim($script:PyWs))
        if ($dn.Length -gt 0) { [void]$forbiddenNames.Add($dn) }
        $aj = 0
        foreach ($al in (Get-JsonItems -Obj $ed -Name 'aliases' -What "manifest excluded_dependencies[$mi].aliases")) {
            $alias = ConvertTo-PyLower -Text ((Assert-JsonText -V $al -What "manifest excluded_dependencies[$mi].aliases[$aj]").Trim($script:PyWs))
            if ($alias.Length -gt 0) { [void]$forbiddenNames.Add($alias) }
            $aj++
        }
        $dp = ConvertTo-PyLower -Text ((Get-JsonText -Obj $ed -Name 'purl' -What "manifest excluded_dependencies[$mi].purl").Trim($script:PyWs))
        if ($dp.Length -gt 0) { $forbiddenPurls.Add($dp) }
        $aj = 0
        foreach ($pg in (Get-JsonItems -Obj $ed -Name 'path_globs' -What "manifest excluded_dependencies[$mi].path_globs")) {
            $pgs = (Assert-JsonText -V $pg -What "manifest excluded_dependencies[$mi].path_globs[$aj]").Trim($script:PyWs)
            if ($pgs.Length -gt 0) { $forbiddenGlobs.Add($script:DotSlashPrefix.Replace($pgs.Replace('\', '/'), '')) }
            $aj++
        }
        $mi++
    }
}

$componentsRaw = Get-JsonValue -Obj $sbomObj -Name 'components'
if ($null -ne $componentsRaw -and -not ($componentsRaw -is [object[]])) {
    throw "CycloneDX 'components' must be an array."
}
[object[]]$components = @()
if ($null -ne $componentsRaw) { $components = $componentsRaw }

# I2-3: every component on every level, pre-order (top-level components[] each followed by its nested
# components[], then metadata.component.components[]); same order and labels as walk_components in
# verify_release_sbom.sh and sbom_common.walk_components. A nested 'components' that is not an array is an error.
function Get-AllComponents {
    param([object[]]$Top, $Root)
    $sites = New-Object System.Collections.Generic.List[object]
    $starts = New-Object System.Collections.Generic.List[object]
    $starts.Add([pscustomobject]@{ Base = 'components'; Items = $Top })
    if ((Test-JsonObject $Root) -and $Root.ContainsKey('components')) {
        $rootChildren = $Root['components']
        if (-not ($rootChildren -is [object[]])) {
            throw "CycloneDX 'metadata.component.components' must be an array."
        }
        $starts.Add([pscustomobject]@{ Base = 'metadata.component.components'; Items = $rootChildren })
    }
    foreach ($start in $starts) {
        $stack = New-Object 'System.Collections.Generic.Stack[object]'
        $items = [object[]]$start.Items
        for ($i = $items.Count - 1; $i -ge 0; $i--) {
            $stack.Push([pscustomobject]@{ Label = ('{0}[{1}]' -f $start.Base, $i); Item = $items[$i] })
        }
        while ($stack.Count -gt 0) {
            $site = $stack.Pop()
            $sites.Add($site)
            if (-not (Test-JsonObject $site.Item)) { continue }
            if (-not $site.Item.ContainsKey('components')) { continue }
            $nested = $site.Item['components']
            if (-not ($nested -is [object[]])) {
                throw ("CycloneDX '{0}.components' must be an array." -f $site.Label)
            }
            for ($i = $nested.Count - 1; $i -ge 0; $i--) {
                $stack.Push([pscustomobject]@{ Label = ('{0}.components[{1}]' -f $site.Label, $i); Item = $nested[$i] })
            }
        }
    }
    return ,$sites
}

$componentSites = Get-AllComponents -Top $components -Root $rootComp
if ($componentSites.Count -eq 0) {
    Exit-WithCode -Code 2 -Message 'FATAL_NOTHING_VERIFIED: SBOM lists no components ("components" missing or empty); nothing to verify.'
}
$allComponents = New-Object System.Collections.Generic.List[object]
foreach ($site in $componentSites) {
    $allComponents.Add($site.Item)
    $comp = $site.Item
    # top-level messages unchanged ("at index N"); a nested component names its place
    $topMatch = [regex]::Match($site.Label, '\Acomponents\[(\d+)\]\z')
    if ($topMatch.Success) { $where = 'index ' + $topMatch.Groups[1].Value; $at = '' }
    else { $where = $site.Label; $at = ' (at ' + $site.Label + ')' }
    if (-not (Test-JsonObject $comp)) {
        throw "Component at $where is not an object."
    }
    $cname = (Get-JsonText -Obj $comp -Name 'name' -What "Component at ${where}: 'name'").Trim($script:PyWs)
    $cver = (Get-JsonText -Obj $comp -Name 'version' -What "Component '$cname' at ${where}: 'version'").Trim($script:PyWs)
    $cpurl = ConvertTo-PyLower -Text ((Get-JsonText -Obj $comp -Name 'purl' -What "Component '$cname' at ${where}: 'purl'").Trim($script:PyWs))
    if ($cname.Length -eq 0) {
        throw "Component at $where is missing required 'name'."
    }
    if ($cver.Length -eq 0) {
        throw "Component '$cname' at $where is missing required 'version'."
    }
    if ($forbiddenNames.Contains((ConvertTo-PyLower -Text $cname))) {
        throw "Leaked excluded test/legacy component detected by name: '$cname'$at"
    }
    if ($cpurl.Length -gt 0) {
        foreach ($fp in $forbiddenPurls) {
            if ($cpurl.StartsWith($fp, [System.StringComparison]::Ordinal)) {
                throw "Leaked excluded test/legacy component detected by purl: '$cpurl'$at"
            }
        }
    }
    foreach ($p in (Get-JsonItems -Obj $comp -Name 'properties' -What "Component '$cname' at ${where}: 'properties'")) {
        if (-not (Test-JsonObject $p)) { continue }
        $pname = Get-JsonValue -Obj $p -Name 'name'
        if (-not ($pname -is [string] -and $pathPropNames -ccontains $pname)) { continue }
        $pval = $script:DotSlashPrefix.Replace((Get-JsonText -Obj $p -Name 'value' -What "Component '$cname' at ${where}: property '$pname' value").Replace('\', '/'), '')
        if (Test-KeyMaterialPath -PathValue $pval) {
            throw "Leaked key material reference in component '$cname': $pval$at"
        }
        foreach ($g in $forbiddenGlobs) {
            if (Test-PyGlob -PathStr $pval -GlobPat $g) {
                throw "Leaked excluded test/legacy path in component '$cname': $pval$at"
            }
        }
    }
}

$companionFiles = New-Object System.Collections.Generic.List[string]

# ------------------------------------------------------------------------------------------------------------
# CR-L04: attestation statements. cosign verify-blob-attestation (step 5) checks the DSSE signature with the pinned
# key, the subject digest and the predicate type; it does not compare the predicate with the SBOM. This part checks
# the same envelope bytes (cosign gets a copy of exactly them): DSSE envelope, in-toto statement, predicateType,
# exactly one subject with the sha256 of the file it describes, predicate == release SBOM. Go matches JSON keys
# case-insensitively ('Payload' would win over 'payload'), so only the exact keys are allowed and duplicates are
# refused. JSON is read with the strict reader above (Read-StrictJson); predicate and SBOM are compared through
# their facts (Get-JsonFacts). Keep in sync with verify_release_sbom.sh (same rules, same lines).
$attSuffix = '.cyclonedx.att.jsonl'
$intotoPayloadType = 'application/vnd.in-toto+json'
$statementTypes = @('https://in-toto.io/Statement/v0.1', 'https://in-toto.io/Statement/v1')
$cdxPredicateType = 'https://cyclonedx.org/bom'

function Get-FirstFactDifference {
    param([string[]]$A, [string[]]$B)
    $n = [Math]::Min($A.Length, $B.Length)
    for ($i = 0; $i -lt $n; $i++) {
        if (-not [string]::Equals($A[$i], $B[$i], [System.StringComparison]::Ordinal)) {
            $x = if ([string]::CompareOrdinal($A[$i], $B[$i]) -lt 0) { $A[$i] } else { $B[$i] }
            return (ConvertTo-AsciiText -Text $x -Max 120)
        }
    }
    if ($A.Length -ne $B.Length) {
        $x = if ($A.Length -gt $B.Length) { $A[$n] } else { $B[$n] }
        return (ConvertTo-AsciiText -Text $x -Max 120)
    }
    return ''
}

function Format-JsonShown {
    param($V, [int]$Max = 80)
    if ($V -is [string]) { return ("'" + (ConvertTo-AsciiText -Text $V -Max $Max) + "'") }
    return 'None'
}

function Assert-OnlyKeys {
    param($Obj, [string[]]$Allowed, [string]$What)
    $extra = New-Object 'System.Collections.Generic.List[string]'
    foreach ($k in $Obj.Keys) {
        if ($Allowed -cnotcontains $k) { $extra.Add("'" + (ConvertTo-AsciiText -Text $k -Max 60) + "'") }
    }
    if ($extra.Count -gt 0) {
        $extra.Sort([System.StringComparer]::Ordinal)
        throw ("$What has unexpected key(s) " + [string]::Join(', ', $extra.ToArray()) + ' (allowed: ' + [string]::Join(', ', $Allowed) + '; cosign matches keys case-insensitively)')
    }
}

$script:sbomFactsCache = $null
function Get-SbomFacts {
    if ($null -eq $script:sbomFactsCache) {
        $script:sbomFactsCache = Get-JsonFacts -Value $sbomObj
    }
    return ,$script:sbomFactsCache
}

function Test-AttStatement {
    param([byte[]]$Data, [string]$Owner, [string]$OwnerLabel)
    $empty = $true
    foreach ($b in $Data) {
        if (-not ($b -eq 0x20 -or $b -eq 0x09 -or $b -eq 0x0D -or $b -eq 0x0A)) { $empty = $false; break }
    }
    if ($empty) { throw 'file is empty' }
    $envDoc = Read-StrictJson -Bytes $Data -What 'attestation file'
    if ((Test-JsonObject $envDoc) -and -not $envDoc.ContainsKey('payloadType') -and $envDoc.ContainsKey('_type')) {
        throw ('is an unsigned in-toto statement, not a signed DSSE envelope (cosign attest-blob --output-attestation, ' +
            'as written by kit signing scripts before 2026-11-29); nothing in it is signed: re-sign the release')
    }
    if (-not (Test-JsonObject $envDoc)) { throw 'is not a JSON object (signed DSSE envelope expected)' }
    Assert-OnlyKeys -Obj $envDoc -Allowed @('payloadType', 'payload', 'signatures') -What 'DSSE envelope'
    $pt = Get-JsonValue -Obj $envDoc -Name 'payloadType'
    if (-not ($pt -is [string] -and $pt -ceq $intotoPayloadType)) {
        throw "payloadType is $(Format-JsonShown $pt), expected '$intotoPayloadType'"
    }
    $sg = Get-JsonValue -Obj $envDoc -Name 'signatures'
    if (-not ($sg -is [object[]]) -or $sg.Length -eq 0) { throw 'DSSE envelope has no signatures' }
    $p64 = Get-JsonValue -Obj $envDoc -Name 'payload'
    if (-not ($p64 -is [string]) -or $p64.Length -eq 0 -or ($p64.Length % 4) -ne 0 -or $p64 -cnotmatch '\A[A-Za-z0-9+/]+={0,2}\z') {
        throw 'payload is not standard base64'
    }
    $st = Read-StrictJson -Bytes ([Convert]::FromBase64String($p64)) -What 'attestation statement'
    if (-not (Test-JsonObject $st)) { throw 'attestation statement is not a JSON object' }
    Assert-OnlyKeys -Obj $st -Allowed @('_type', 'predicateType', 'subject', 'predicate') -What 'attestation statement'
    $ty = Get-JsonValue -Obj $st -Name '_type'
    if (-not ($ty -is [string] -and $statementTypes -ccontains $ty)) {
        throw "_type is $(Format-JsonShown $ty), not an in-toto statement"
    }
    $pty = Get-JsonValue -Obj $st -Name 'predicateType'
    if (-not ($pty -is [string] -and $pty -ceq $cdxPredicateType)) {
        throw "predicateType is $(Format-JsonShown $pty), expected '$cdxPredicateType'"
    }
    $subj = Get-JsonValue -Obj $st -Name 'subject'
    if (-not ($subj -is [object[]]) -or $subj.Length -ne 1 -or -not (Test-JsonObject $subj[0])) {
        throw 'statement must name exactly one subject'
    }
    $s0 = $subj[0]
    Assert-OnlyKeys -Obj $s0 -Allowed @('name', 'digest') -What 'statement subject'
    $dg = Get-JsonValue -Obj $s0 -Name 'digest'
    $shaV = if (Test-JsonObject $dg) { Get-JsonValue -Obj $dg -Name 'sha256' } else { $null }
    if (-not ($shaV -is [string])) {
        throw 'statement subject has no sha256 digest'
    }
    $actual = Get-FileSha256 -FilePath $Owner
    if ($shaV -cne $actual) {
        throw ("subject sha256:'" + (ConvertTo-AsciiText -Text $shaV -Max 80) + "' does not match sha256:$actual of $OwnerLabel")
    }
    $pred = Get-JsonValue -Obj $st -Name 'predicate'
    if (-not (Test-JsonObject $pred)) { throw 'predicate is not a JSON object' }
    $ref = $null
    try { $ref = Get-SbomFacts } catch { throw ('cannot compare with the release SBOM: ' + $_.Exception.Message) }
    $diff = Get-FirstFactDifference -A (Get-JsonFacts -Value $pred) -B $ref
    if ($diff) { throw "predicate differs from the release SBOM (first difference at '$diff')" }
    $nm = Get-JsonValue -Obj $s0 -Name 'name'
    $name = if ($nm -is [string]) { "'" + (ConvertTo-AsciiText -Text $nm -Max 200) + "'" } else { '(no name)' }
    return [pscustomobject]@{ Sha = $actual; Name = $name }
}

$attCandidates = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($pathComparer)
$attVerified = New-Object System.Collections.Generic.List[object]
$attVerifiedKeys = New-Object 'System.Collections.Generic.HashSet[string]' ($pathComparer)
$attVerifiedOwners = New-Object 'System.Collections.Generic.HashSet[string]' ($pathComparer)
$attInvalid = New-Object System.Collections.Generic.List[string]
$attestedOwners = New-Object System.Collections.Generic.List[object]

function Add-AttCandidate {
    param([string]$Path, [string]$Owner)
    $k = Get-NormPath -Path $Path
    $o = Get-NormPath -Path $Owner
    if (-not $attCandidates.ContainsKey($k)) {
        $attCandidates[$k] = [pscustomobject]@{ Path = $k; Owners = (New-Object System.Collections.Generic.List[string]) }
    }
    $entry = $attCandidates[$k]
    foreach ($x in $entry.Owners) { if ($pathComparer.Equals($x, $o)) { return } }
    $entry.Owners.Add($o)
}

function Invoke-AttCandidateChecks {
    param([scriptblock]$LabelOf, $Skip)
    $byLabel = New-Object 'System.Collections.Generic.SortedDictionary[string,string]' ([System.StringComparer]::Ordinal)
    foreach ($k in $attCandidates.Keys) { $byLabel[[string](& $LabelOf $attCandidates[$k].Path)] = $k }
    foreach ($label in $byLabel.Keys) {
        $k = $byLabel[$label]
        $entry = $attCandidates[$k]
        if (($null -ne $Skip -and $Skip.Contains($k)) -or -not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) { continue }
        $data = [System.IO.File]::ReadAllBytes($entry.Path)
        $reason = ''
        $done = $false
        foreach ($owner in $entry.Owners) {
            $ownerLabel = [string](& $LabelOf $owner)
            $r = $null
            try { $r = Test-AttStatement -Data $data -Owner $owner -OwnerLabel $ownerLabel } catch { $reason = [string]$_.Exception.Message; continue }
            $detail = "subject $($r.Name) sha256:$($r.Sha) = $ownerLabel; predicateType $cdxPredicateType; predicate = release SBOM; signature checked by cosign verify-blob-attestation with the pinned key"
            $attVerified.Add([pscustomobject]@{ Data = $data; Owner = $owner; Label = $label; Detail = $detail })
            [void]$attVerifiedKeys.Add($k)
            [void]$attVerifiedOwners.Add($owner)
            $done = $true
            break
        }
        if (-not $done) {
            Write-Output "ATTESTATION_INVALID: $label ($reason)"
            $attInvalid.Add($label)
        }
    }
}

# 4. Root metadata.component.hashes (SHA-512) verification against -Artifact and/or -DistDir
$rootSha512Hashes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($h in (Get-JsonItems -Obj $rootComp -Name 'hashes' -What 'CycloneDX metadata.component.hashes')) {
    if (-not (Test-JsonObject $h)) { continue }
    $alg = Get-JsonValue -Obj $h -Name 'alg'
    $hc = Get-JsonValue -Obj $h -Name 'content'
    if ($alg -is [string] -and $alg -ceq 'SHA-512' -and (Test-JsonTruthy $hc)) {
        $content = ConvertTo-PyLower -Text ((Assert-JsonText -V $hc -What 'CycloneDX metadata.component.hashes[].content').Trim($script:PyWs))
        if ($content -cnotmatch '\A[0-9a-f]{128}\z') {
            throw "Malformed SHA-512 digest in metadata.component.hashes: '$(ConvertTo-AsciiText -Text $content -Max 200)'"
        }
        [void]$rootSha512Hashes.Add($content)
    }
}

if ($Artifact) {
    if ($rootSha512Hashes.Count -eq 0) {
        throw "SBOM metadata.component.hashes is missing required SHA-512 digest for artifact verification: $Artifact"
    }
    $computedSha512 = Get-FileSha512 -FilePath $Artifact
    if (-not $rootSha512Hashes.Contains($computedSha512)) {
        throw "Artifact SHA-512 ($computedSha512) does NOT match root metadata.component.hashes: $Artifact"
    }
    Write-Output "ARTIFACT_SHA512_VERIFIED: $Artifact ($computedSha512)"
}

$sbomDirFull = [System.IO.Path]::GetDirectoryName((Get-NormPath -Path $Sbom))
$sbomName = [System.IO.Path]::GetFileName((Get-NormPath -Path $Sbom))
if ($Artifact) {
    $artFull = Get-NormPath -Path $Artifact
    $attestedOwners.Add([pscustomobject]@{ Path = $artFull; Label = $Artifact })
    if ($Attestation) { Add-AttCandidate -Path $Attestation -Owner $artFull }
    foreach ($folder in @([System.IO.Path]::GetDirectoryName($artFull), $sbomDirFull)) {
        Add-AttCandidate -Path (Join-Path $folder ([System.IO.Path]::GetFileName($artFull) + $attSuffix)) -Owner $artFull
    }
}

# S20 (2026-11-30): the kit signs VEX and gate report since this round (<name>.sig next to them, cosign sign-blob with the
# SBOM key). Kit outputs next to the SBOM, in both modes: one with its signature is checked by cosign verify-blob with
# the pinned key (step 5; a present signature that fails is always a finding, also with -AllowUnverifiedCompanions);
# one without (delivery of an older kit, or the signature was removed) is named COMPANION_SIGNATURE_MISSING; with
# -DistDir it stays a finding unless -AllowUnverifiedCompanions (DIST_COMPANION_UNVERIFIED). Same order, rules and lines
# as verify_release_sbom.sh.
$distRootEarly = if ($DistDir) { Get-NormPath -Path $DistDir } else { '' }
function Get-CompanionLabel {
    param([string]$P, [string]$KitName)
    if ($distRootEarly) {
        $prefix = $distRootEarly.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        if ($P.StartsWith($prefix, $pathComparison)) { return ($P.Substring($prefix.Length)).Replace('\', '/') }
    }
    return $KitName
}
$kitOutputs = New-Object System.Collections.Generic.List[object]
$signedCompanions = New-Object System.Collections.Generic.List[object]
$kitNamesAll = New-Object System.Collections.Generic.List[string]
foreach ($kitName in @('product.vex.json', 'product.cdx.vex.json', 'gate-report.json')) {
    $kitNamesAll.Add($kitName)
    $kitPath = Join-Path $sbomDirFull $kitName
    if (-not (Test-Path -LiteralPath $kitPath -PathType Leaf)) { continue }
    $kitLabel = Get-CompanionLabel -P $kitPath -KitName $kitName
    $kitOutputs.Add([pscustomobject]@{ Name = $kitName; Path = $kitPath; Label = $kitLabel })
    if (Test-Path -LiteralPath "$kitPath.sig" -PathType Leaf) {
        $signedCompanions.Add([pscustomobject]@{ Name = $kitName; Path = $kitPath; Sig = "$kitPath.sig"; Label = $kitLabel })
    } else {
        Write-Output "COMPANION_SIGNATURE_MISSING: $kitLabel (no $kitName.sig next to it: a delivery of a kit before companion signing, or the signature was removed; content NOT verified)"
    }
}

if ($DistDir) {
    # CR-L02: every file in -DistDir must be covered by the SBOM (root hash, or a component with that
    # filename and SHA-512, or a component with that SHA-512). Exempt by exact path (each one printed): only
    # the files this check verifies - the SBOM, the signature/bundle that cosign checks and the key file. N5: kit
    # companions (VEX, gate report, an unchecked <sbom>.sig/.cert/.bundle, attestation certificates) are NOT
    # covered by the SBOM signature: they are findings unless -AllowUnverifiedCompanions, then each is printed
    # as DIST_COMPANION_UNVERIFIED. Attestations (<file>.cyclonedx.att.jsonl) are verified (CR-L04): a verified
    # one is listed and not counted, any other stays a release file and is a finding.
    # Directory links are not followed and count as findings.
    # Keep in sync with verify_release_sbom.sh (same rules, same output lines).
    $distRootFull = Get-NormPath -Path $DistDir
    $sepChar = [System.IO.Path]::DirectorySeparatorChar
    $distPrefix = if ($distRootFull.EndsWith([string]$sepChar)) { $distRootFull } else { $distRootFull + $sepChar }

    $distFiles = New-Object System.Collections.Generic.List[string]
    $distLinks = New-Object System.Collections.Generic.List[string]
    $dirStack = New-Object System.Collections.Generic.Stack[System.IO.DirectoryInfo]
    $dirStack.Push((New-Object System.IO.DirectoryInfo($distRootFull)))
    while ($dirStack.Count -gt 0) {
        $dirInfo = $dirStack.Pop()
        foreach ($entry in $dirInfo.GetFileSystemInfos()) {
            $isLink = (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            if ($entry -is [System.IO.DirectoryInfo]) {
                if ($isLink) { $distLinks.Add($entry.FullName) } else { $dirStack.Push($entry) }
            } else {
                $distFiles.Add($entry.FullName)
            }
        }
    }

    $relByFull = New-Object 'System.Collections.Generic.Dictionary[string,string]' ($pathComparer)
    foreach ($full in @($distFiles) + @($distLinks)) {
        $relByFull[$full] = ($full.Substring($distPrefix.Length)).Replace('\', '/')
    }
    function Get-SortedByRel {
        param([System.Collections.Generic.List[string]]$Paths)
        $rels = New-Object System.Collections.Generic.List[string]
        $fullByRel = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
        foreach ($p in $Paths) { $r = $relByFull[$p]; $rels.Add($r); $fullByRel[$r] = $p }
        $rels.Sort([System.StringComparer]::Ordinal)
        $sorted = New-Object System.Collections.Generic.List[string]
        foreach ($r in $rels) { $sorted.Add($fullByRel[$r]) }
        return ,$sorted
    }
    $distLabelOf = {
        param([string]$P)
        if ($P.StartsWith($distPrefix, $pathComparison)) { return ($P.Substring($distPrefix.Length)).Replace('\', '/') }
        return $P
    }

    $exempt = New-Object 'System.Collections.Generic.Dictionary[string,string]' ($pathComparer)
    function Add-Exempt {
        param([string]$Path, [string]$Reason)
        if ($Path) {
            $k = Get-NormPath -Path $Path
            if (-not $exempt.ContainsKey($k)) { $exempt[$k] = $Reason }
        }
    }
    Add-Exempt -Path $Sbom -Reason 'release SBOM'
    Add-Exempt -Path $Signature -Reason 'SBOM signature'
    Add-Exempt -Path $effectiveBundle -Reason 'SBOM bundle'
    Add-Exempt -Path $PubKey -Reason 'public key'
    # S20: a signed kit output and its signature are files this check verifies (cosign verify-blob, step 5)
    foreach ($sc in $signedCompanions) {
        Add-Exempt -Path $sc.Path -Reason 'kit output, signature checked'
        Add-Exempt -Path $sc.Sig -Reason "signature of kit output $($sc.Name)"
    }
    # E6 (decision 2026-12-02): <sbom>.pubkey.sha256 next to the SBOM (sbom_run_state.py deliver); never a trust anchor:
    # equal to the fingerprint pinned in step 0 it is exempt, anything else is a finding (same rule and lines as
    # verify_release_sbom.sh)
    $fprFile = Join-Path $sbomDirFull "$sbomName.pubkey.sha256"
    if ((Test-Path -LiteralPath $fprFile -PathType Leaf) -and -not ((Get-Item -LiteralPath $fprFile -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        $fprBytes = [System.IO.File]::ReadAllBytes($fprFile)
        $fprNamed = [System.Text.Encoding]::ASCII.GetString($fprBytes, 0, [Math]::Min(256, $fprBytes.Length)).Trim().ToLowerInvariant()
        if ($fprNamed.StartsWith('sha256:')) { $fprNamed = $fprNamed.Substring(7) }
        $fprFull = Get-NormPath -Path $fprFile
        $fprLabel = & $distLabelOf $fprFull
        if ($fprNamed -ceq $actualFpr) {
            Add-Exempt -Path $fprFile -Reason 'public key fingerprint, equal to the pinned --pubkey-sha256'
        } else {
            $fprShown = if ($fprNamed.Length -gt 80) { $fprNamed.Substring(0, 80) } else { $fprNamed }
            Write-Output "PUBKEY_FINGERPRINT_FILE_MISMATCH: $fprLabel names '$fprShown', the pinned public key is sha256:$actualFpr; the file is not exempt"
        }
    }
    # Review B1 (02.12.2026): <sbom>.delivery.json, the kit's list of its delivery (name -> sha256 of every other
    # delivered file); exempt only when it names the SBOM and every entry equals the file next to it, otherwise a
    # finding (DELIVERY_LIST_MISMATCH). Same rule and lines as verify_release_sbom.sh.
    $listFile = Join-Path $sbomDirFull "$sbomName.delivery.json"
    if ((Test-Path -LiteralPath $listFile -PathType Leaf) -and -not ((Get-Item -LiteralPath $listFile -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        $listProblems = New-Object System.Collections.Generic.List[string]
        $listed = $null
        try {
            # the kit's strict reader (duplicate keys, depth, UTF-8; a BOM is taken like utf-8-sig in the .sh)
            $listDoc = Read-StrictJson -Bytes ([System.IO.File]::ReadAllBytes($listFile)) -What 'delivery list' -AllowBom
            $listSchema = Get-JsonValue -Obj $listDoc -Name 'schema'
            $listFiles = Get-JsonValue -Obj $listDoc -Name 'files'
            if ((Test-JsonObject $listDoc) -and ($listSchema -is [string]) -and ($listSchema -ceq 'sbomkit-delivery') -and (Test-JsonObject $listFiles)) {
                $listed = $listFiles
            } else {
                $listProblems.Add("no 'sbomkit-delivery' document with a 'files' object")
            }
        } catch {
            $listProblems.Add("not readable ($($_.Exception.GetType().Name))")
        }
        $listCount = 0
        if ($null -ne $listed) {
            [string[]]$listNames = @($listed.Keys)
            [System.Array]::Sort($listNames, [System.StringComparer]::Ordinal)
            $listCount = $listNames.Count
            if ($listNames -cnotcontains $sbomName) { $listProblems.Add("it does not name the SBOM $sbomName") }
            foreach ($ln in $listNames) {
                $lp = Join-Path $sbomDirFull $ln
                if ($ln.Contains('/') -or $ln.Contains('\') -or -not (Test-Path -LiteralPath $lp -PathType Leaf)) {
                    $listProblems.Add("${ln}: listed, not there")
                    continue
                }
                if ((Get-FileSha256 -FilePath $lp) -cne ([string]$listed[$ln]).ToLowerInvariant()) {
                    $listProblems.Add("${ln}: another sha256 than listed")
                }
            }
        }
        $listLabel = & $distLabelOf (Get-NormPath -Path $listFile)
        if ($listProblems.Count -eq 0) {
            Add-Exempt -Path $listFile -Reason "delivery list, all $listCount entries equal to the delivered files"
        } else {
            Write-Output "DELIVERY_LIST_MISMATCH: ${listLabel}: $($listProblems -join '; '); the file is not exempt"
        }
    }

    $companions =New-Object 'System.Collections.Generic.Dictionary[string,string]' ($pathComparer)
    function Add-Companion {
        param([string]$Path, [string]$Reason)
        $k = Get-NormPath -Path $Path
        if (-not $exempt.ContainsKey($k) -and -not $companions.ContainsKey($k)) { $companions[$k] = $Reason }
    }
    # an SBOM signature/certificate/bundle that this check does not read is not verified by it
    Add-Companion -Path (Join-Path $sbomDirFull "$sbomName.sig") -Reason 'SBOM signature not used by this check'
    Add-Companion -Path (Join-Path $sbomDirFull "$sbomName.cert") -Reason 'SBOM certificate, not used by a key-based check'
    Add-Companion -Path (Join-Path $sbomDirFull "$sbomName.bundle") -Reason 'SBOM bundle not used by this check'
    foreach ($ko in $kitOutputs) {
        Add-Companion -Path $ko.Path -Reason "kit output without signature $($ko.Name).sig"
    }
    foreach ($kitName in $kitNamesAll) {
        $kitPath = Join-Path $sbomDirFull $kitName
        if (-not (Test-Path -LiteralPath $kitPath -PathType Leaf)) {
            Add-Companion -Path "$kitPath.sig" -Reason "signature of kit output $kitName, which is missing"
        }
        Add-Companion -Path "$kitPath.cert" -Reason "certificate of kit output $kitName, not used by a key-based check"
    }
    $attOwners = New-Object System.Collections.Generic.List[string]
    foreach ($f in (Get-SortedByRel -Paths $distFiles)) {
        $fk = Get-NormPath -Path $f
        if (-not $exempt.ContainsKey($fk) -and -not $companions.ContainsKey($fk)) { $attOwners.Add($f) }
    }
    if ($Artifact) { $attOwners.Add((Get-NormPath -Path $Artifact)) }
    foreach ($owner in $attOwners) {
        $ownerBase = [System.IO.Path]::GetFileName($owner)
        $ownerLabel = if ($owner.StartsWith($distPrefix, $pathComparison)) { ($owner.Substring($distPrefix.Length)).Replace('\', '/') } else { $ownerBase }
        foreach ($folder in @([System.IO.Path]::GetDirectoryName($owner), $sbomDirFull)) {
            Add-AttCandidate -Path (Join-Path $folder "$ownerBase$attSuffix") -Owner $owner
            Add-Companion -Path (Join-Path $folder "$ownerBase$attSuffix.cert") -Reason "attestation certificate of $ownerLabel"
        }
    }
    $attSkip = New-Object 'System.Collections.Generic.HashSet[string]' ($pathComparer)
    foreach ($k in $exempt.Keys) { [void]$attSkip.Add($k) }
    foreach ($k in $companions.Keys) { [void]$attSkip.Add($k) }
    Invoke-AttCandidateChecks -LabelOf $distLabelOf -Skip $attSkip

    $exemptFiles = New-Object System.Collections.Generic.List[string]
    $releaseFileList = New-Object System.Collections.Generic.List[string]
    $distAttFiles = New-Object System.Collections.Generic.List[string]
    foreach ($f in (Get-SortedByRel -Paths $distFiles)) {
        $fk = Get-NormPath -Path $f
        if ($exempt.ContainsKey($fk)) {
            $exemptFiles.Add($f)
        } elseif ($AllowUnverifiedCompanions -and $companions.ContainsKey($fk)) {
            $companionFiles.Add($f)
        } elseif ($attVerifiedKeys.Contains($fk)) {
            $distAttFiles.Add($f)
        } else {
            $releaseFileList.Add($f)
        }
    }
    foreach ($f in $exemptFiles) {
        Write-Output "DIST_EXEMPT: $($relByFull[$f]) ($($exempt[(Get-NormPath -Path $f)]))"
    }
    foreach ($f in $companionFiles) {
        Write-Output "DIST_COMPANION_UNVERIFIED: $($relByFull[$f]) ($($companions[(Get-NormPath -Path $f)]); not covered by the SBOM signature, content NOT verified)"
    }
    $totalFiles = $releaseFileList.Count + $distLinks.Count
    if ($totalFiles -eq 0) {
        Exit-WithCode -Code 2 -Message "FATAL_NOTHING_VERIFIED: --dist-dir '$DistDir' contains no release files ($($exemptFiles.Count) exempt, $($distAttFiles.Count) attestation and $($companionFiles.Count) unverified companion file(s) only)."
    }
    if ($rootSha512Hashes.Count -eq 0) {
        throw "SBOM metadata.component.hashes is missing required SHA-512 digest for -DistDir verification: $DistDir"
    }

    $compByName = New-Object 'System.Collections.Generic.Dictionary[string,System.Collections.Generic.List[object]]' ([System.StringComparer]::Ordinal)
    $compByHash = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
    foreach ($comp in $allComponents) {
        # I2-3: a nested component describes a shipped file as well
        $cname = (Get-JsonText -Obj $comp -Name 'name' -What 'component name').Trim($script:PyWs)
        $chashes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        foreach ($h in (Get-JsonItems -Obj $comp -Name 'hashes' -What "Component '$cname': 'hashes'")) {
            if (-not (Test-JsonObject $h)) { continue }
            $alg = Get-JsonValue -Obj $h -Name 'alg'
            $hc = Get-JsonValue -Obj $h -Name 'content'
            if ($alg -is [string] -and $alg -ceq 'SHA-512' -and (Test-JsonTruthy $hc)) {
                [void]$chashes.Add((ConvertTo-PyLower -Text ((Assert-JsonText -V $hc -What "Component '$cname': hashes[].content").Trim($script:PyWs))))
            }
        }
        foreach ($hv in $chashes) {
            if (-not $compByHash.ContainsKey($hv)) { $compByHash[$hv] = $cname }
        }
        foreach ($p in (Get-JsonItems -Obj $comp -Name 'properties' -What "Component '$cname': 'properties'")) {
            if (-not (Test-JsonObject $p)) { continue }
            $pname = Get-JsonValue -Obj $p -Name 'name'
            if (-not ($pname -is [string] -and $pathPropNames -ccontains $pname)) { continue }
            $fval = (Get-JsonText -Obj $p -Name 'value' -What "Component '$cname': property value").Replace('\', '/')
            while ($fval.StartsWith('./')) { $fval = $fval.Substring(2) }
            $fval = $fval.TrimStart('/')
            $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
            [void]$keys.Add($fval)
            if ($fval.StartsWith('dist/')) { [void]$keys.Add($fval.Substring(5)) }
            foreach ($k in $keys) {
                if (-not $compByName.ContainsKey($k)) { $compByName[$k] = New-Object System.Collections.Generic.List[object] }
                $compByName[$k].Add(@($cname, $chashes))
            }
        }
    }

    $distFindings = New-Object System.Collections.Generic.List[string]
    $covered = 0
    $matchedRoot = $false
    $artifactNorm = if ($Artifact) { Get-NormPath -Path $Artifact } else { '' }
    foreach ($link in (Get-SortedByRel -Paths $distLinks)) {
        Write-Output "DIST_FILE_UNCOVERED: $($relByFull[$link]) (link or special entry, not followed)"
        $distFindings.Add($relByFull[$link])
    }
    foreach ($rf in $releaseFileList) {
        $rel = $relByFull[$rf]
        $rfHash = Get-FileSha512 -FilePath $rf
        if ($rootSha512Hashes.Contains($rfHash)) {
            $matchedRoot = $true
            $covered++
            if (-not $pathComparer.Equals((Get-NormPath -Path $rf), $artifactNorm)) {
                $attestedOwners.Add([pscustomobject]@{ Path = (Get-NormPath -Path $rf); Label = $rel })
            }
            Write-Output "DIST_ROOT_SHA512_VERIFIED: $rel ($rfHash)"
            continue
        }
        if ($compByName.ContainsKey($rel)) {
            $hit = $null
            $namedComps = New-Object 'System.Collections.Generic.SortedSet[string]' ([System.StringComparer]::Ordinal)
            foreach ($entryPair in $compByName[$rel]) {
                [void]$namedComps.Add([string]$entryPair[0])
                if ($null -eq $hit -and $entryPair[1].Contains($rfHash)) { $hit = [string]$entryPair[0] }
            }
            if ($null -ne $hit) {
                $covered++
                Write-Output "DIST_FILE_VERIFIED: $rel (component '$hit')"
                continue
            }
            Write-Output "DIST_FILE_HASH_MISMATCH: $rel (sha512=$rfHash) differs from SBOM component '$([string]::Join(', ', [string[]]@($namedComps)))'"
            $distFindings.Add($rel)
            continue
        }
        if ($compByHash.ContainsKey($rfHash)) {
            $covered++
            Write-Output "DIST_FILE_VERIFIED: $rel (component '$($compByHash[$rfHash])' by SHA-512)"
            continue
        }
        Write-Output "DIST_FILE_UNCOVERED: $rel (sha512=$rfHash) has no entry in the SBOM"
        $distFindings.Add($rel)
    }
    $unverifiedNote = if ($AllowUnverifiedCompanions) { ", unverified companions: $($companionFiles.Count)" } else { '' }
    $attNote = if ($distAttFiles.Count -gt 0) { ", attestations: $($distAttFiles.Count)" } else { '' }
    Write-Output "DIST_COVERAGE: $covered of $totalFiles files covered by the SBOM (exempt: $($exemptFiles.Count)$attNote$unverifiedNote)"
    if ($distFindings.Count -gt 0 -or $covered -ne $totalFiles) {
        throw "$($totalFiles - $covered) of $totalFiles file(s) in --dist-dir are not covered by the SBOM: $([string]::Join(', ', $distFindings.ToArray()))"
    }
    if (-not $matchedRoot) {
        throw "None of the $totalFiles shipped file(s) in '$DistDir' matched root metadata.component.hashes."
    }
} else {
    Invoke-AttCandidateChecks -LabelOf { param([string]$P) return $P } -Skip $null
}

if ($attInvalid.Count -gt 0) {
    throw "$($attInvalid.Count) attestation(s) failed verification: $([string]::Join(', ', $attInvalid.ToArray()))"
}
$attMissing = New-Object System.Collections.Generic.List[string]
foreach ($ao in $attestedOwners) {
    if (-not $attVerifiedOwners.Contains([string]$ao.Path)) { $attMissing.Add([string]$ao.Label) }
}
if ($attMissing.Count -gt 0 -and $requireAtt) {
    foreach ($label in $attMissing) {
        Write-Output "ATTESTATION_MISSING: $label (no valid <file>$attSuffix next to it or next to the SBOM; required by --require-attestation / SBOMKIT_REQUIRE_ATTESTATION)"
    }
    throw "$($attMissing.Count) of $($attestedOwners.Count) release file(s) with the root hash have no verified attestation."
}
if ($attMissing.Count -gt 0) {
    Write-Output ("ATTESTATION_NONE: $($attestedOwners.Count - $attMissing.Count) of $($attestedOwners.Count) file(s) attested " +
        "(release file(s) with the root hash and no attestation: $([string]::Join(', ', $attMissing.ToArray()))); " +
        'not required - pass --require-attestation (SBOMKIT_REQUIRE_ATTESTATION=1) to make a missing attestation a finding')
}

# 5. Verify detached cosign signature and/or cosign bundle (after the content checks, same order as the .sh),
#    then the attestation signatures with the same pinned key and the same resolved cosign.
function Invoke-CosignVerify {
    param([string[]]$VerifyArgs, [string]$Label)
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        & $cosignPath @VerifyArgs
        $rc = if ($null -eq $LASTEXITCODE) { 0 } else { [int]$LASTEXITCODE }
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($rc -ne 0) {
        throw "cosign verify-blob ($Label) failed with exit code $rc"
    }
}

# cosign reads a copy rewritten from the fingerprinted DER (step 0), never the file given in -PubKey.
# G3-release2-04: a new folder with a random name in the user's temp folder (never inside the delivery), and every
# file in it is created new (CreateNew): a file somebody else put there first is an error, never written into.
function Write-NewFile {
    param([string]$FilePath, [byte[]]$Data)
    $fs = New-Object System.IO.FileStream($FilePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $fs.Write($Data, 0, $Data.Length) } finally { $fs.Dispose() }
}
$keyTmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sbomkit-pubkey-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $keyTmpDir) {
    Exit-WithCode -Code 2 -Message "FATAL_NOTHING_VERIFIED: temporary folder '$keyTmpDir' exists already; nothing was verified."
}
[void][System.IO.Directory]::CreateDirectory($keyTmpDir)
try {
    $keyForCosign = Join-Path $keyTmpDir 'cosign.pub'
    Write-NewFile -FilePath $keyForCosign -Data ([System.Text.Encoding]::ASCII.GetBytes($canonicalPem))

    if ($Signature) {
        $sigArgs = @('verify-blob', '--key', $keyForCosign, '--signature', $Signature)
        if (-not $AllowRekorTlog) { $sigArgs += '--insecure-ignore-tlog' }
        $sigArgs += $sbomResolved
        Invoke-CosignVerify -VerifyArgs $sigArgs -Label 'signature'
        Write-Output "SIGNATURE_VERIFIED: $Signature"
    }

    if ($effectiveBundle) {
        $bundleArgs = @('verify-blob', '--key', $keyForCosign, '--bundle', $effectiveBundle)
        if (-not $AllowRekorTlog) { $bundleArgs += '--insecure-ignore-tlog' }
        $bundleArgs += $sbomResolved
        Invoke-CosignVerify -VerifyArgs $bundleArgs -Label 'bundle'
        Write-Output "BUNDLE_VERIFIED: $effectiveBundle"
    }

    $attIndex = 0
    foreach ($av in $attVerified) {
        $attCopy = Join-Path $keyTmpDir ("attestation_$attIndex.jsonl")
        $attIndex++
        Write-NewFile -FilePath $attCopy -Data ([byte[]]$av.Data)
        $attArgs = @('verify-blob-attestation', '--key', $keyForCosign, '--signature', $attCopy, '--type', 'cyclonedx')
        if (-not $AllowRekorTlog) { $attArgs += '--insecure-ignore-tlog' }
        $attArgs += [string]$av.Owner
        $attOk = $true
        try { Invoke-CosignVerify -VerifyArgs $attArgs -Label 'attestation' } catch { $attOk = $false }
        if (-not $attOk) {
            Exit-WithCode -Code 1 -Message "ATTESTATION_INVALID: $($av.Label) (cosign verify-blob-attestation refused it: not signed by the pinned key, or subject/predicate type rejected)"
        }
        Write-Output "ATTESTATION_VERIFIED: $($av.Label) ($($av.Detail))"
    }

    # S20: signatures of the kit outputs next to the SBOM (VEX, gate report): same pinned key, same cosign, copies of
    # exactly the bytes read here. A present signature that fails is a finding, whatever the switches say.
    $compVerified = 0
    $compIndex = 0
    foreach ($sc in $signedCompanions) {
        $compCopy = Join-Path $keyTmpDir ("companion_$compIndex.blob")
        $compSigCopy = Join-Path $keyTmpDir ("companion_$compIndex.sig")
        $compIndex++
        Write-NewFile -FilePath $compCopy -Data ([System.IO.File]::ReadAllBytes($sc.Path))
        Write-NewFile -FilePath $compSigCopy -Data ([System.IO.File]::ReadAllBytes($sc.Sig))
        $compArgs = @('verify-blob', '--key', $keyForCosign, '--signature', $compSigCopy)
        if (-not $AllowRekorTlog) { $compArgs += '--insecure-ignore-tlog' }
        $compArgs += $compCopy
        $compOk = $true
        try { Invoke-CosignVerify -VerifyArgs $compArgs -Label 'companion' } catch { $compOk = $false }
        if (-not $compOk) {
            Exit-WithCode -Code 1 -Message "COMPANION_SIGNATURE_INVALID: $($sc.Label) (cosign verify-blob refused $($sc.Label).sig: not signed by the pinned key, or the file was changed after signing)"
        }
        Write-Output "COMPANION_SIGNATURE_VERIFIED: $($sc.Label) (signature $($sc.Label).sig checked by cosign verify-blob with the pinned key)"
        $compVerified++
    }
    if ($kitOutputs.Count -gt 0) {
        Write-Output "COMPANION_SIGNATURES: $compVerified of $($kitOutputs.Count) kit output file(s) next to the SBOM have a verified signature"
    }
} finally {
    Remove-Item -LiteralPath $keyTmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($AllowUnverifiedCompanions) {
    Write-Output "RELEASE_SBOM_VERIFIED: $Sbom ($($companionFiles.Count) companion file(s) NOT verified)"
} else {
    Write-Output "RELEASE_SBOM_VERIFIED: $Sbom"
}
exit 0
