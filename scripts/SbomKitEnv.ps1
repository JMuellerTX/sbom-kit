<#
.SYNOPSIS
    Process environment hygiene of Invoke-SbomPipeline.ps1, Invoke-SbomKitCi.ps1 and Invoke-SubsystemSboms.ps1
    (dot-sourced, never run on its own; same rules as sbomkit_env.sh for the Bash scripts).
.DESCRIPTION
    The working directory of a CI step is the checkout of the repository under test. Nothing the kit starts may come
    from there unless the caller named it explicitly (G2-pipeline-01/-04/-05):
    * PATH: empty, '.' and relative entries are removed (PATH_ENTRIES_IGNORED). NoDefaultCurrentDirectoryInExePath=1
      for every child (cmd.exe and Python's shutil.which then skip the implicit current-directory search).
    * Python: PYTHONPATH, PYTHONINSPECT, PYTHONSTARTUP, PYTHONBREAKPOINT and a relative PYTHONUSERBASE / PYTHONHOME
      are not passed on (<NAME>_IGNORED). Every Python step runs through sbomkit_step.py.
    * PSModulePath: empty, '.' and relative entries are removed (PSMODULEPATH_ENTRIES_IGNORED), already while this
      file is dot-sourced and Initialize-SbomKitEnvironment runs (only .NET up to there): with PSModulePath='.;...' a planted Microsoft.PowerShell.Utility
      in the working directory was loaded for the first module cmdlet (5.1 and pwsh 7). Same rule and wording as
      verify_release_sbom.ps1 / Invoke-SbomSigning.ps1.
    * Resolve-SbomKitTool: a name without a directory part only from absolute PATH entries and never from inside the
      repository under test (TOOL_IN_REPO_IGNORED); a value with a directory part is an explicit path.
    * Get-SbomKitNativeArguments (G2-pipeline-10): Windows PowerShell 5.1 (legacy native argument passing) drops empty
      arguments and passes embedded double quotes and trailing backslashes unescaped; the arguments are pre-encoded
      for the C runtime parser there. A .cmd/.bat program gets no argument cmd.exe would interpret (exit 2).
    Compatible with Windows PowerShell 5.1 and PowerShell 7. ASCII only.
#>

$script:SbomKitOnWindows = ([System.IO.Path]::DirectorySeparatorChar -eq '\')

# Removes empty, '.' and relative PSModulePath entries (.NET and language only). Called first by
# Initialize-SbomKitEnvironment, which every entry script runs right after dot-sourcing this file; up to there this
# file and the entry scripts use no module cmdlet (New-Object, Get-Variable, Join-Path, ... would auto-load their
# module through PSModulePath).
function Repair-SbomKitModulePath {
    $raw = [Environment]::GetEnvironmentVariable('PSModulePath')
    if ([string]::IsNullOrEmpty($raw)) { return }
    $kept = [System.Collections.Generic.List[string]]::new()
    $dropped = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $raw.Split([System.IO.Path]::PathSeparator)) {
        $bare = $entry.Trim().Trim([char]'"')
        $abs = if ($script:SbomKitOnWindows) { ($bare -match '^[A-Za-z]:[\\/]') -or ($bare -match '^[\\/]{2}[^\\/]') } else { $bare.StartsWith('/') }
        if ($abs) {
            $kept.Add($entry)
        } elseif ($bare.Length -gt 0) {
            $dropped.Add("'$entry'")
        }
    }
    if ($dropped.Count -gt 0) {
        $noun = if ($dropped.Count -eq 1) { 'entry' } else { 'entries' }
        [Console]::Error.WriteLine("PSMODULEPATH_ENTRIES_IGNORED: $($dropped.Count) empty, '.' or relative PSModulePath $noun not used: $($dropped -join ', ') (a relative entry loads PowerShell modules from the working directory)")
    }
    [Environment]::SetEnvironmentVariable('PSModulePath', ($kept -join [System.IO.Path]::PathSeparator), 'Process')
}

$script:SbomKitForbiddenRoots = [System.Collections.Generic.List[string]]::new()
# PowerShell 7.3+ passes native arguments correctly ('Windows'/'Standard'); 5.1, 7.0-7.2 and 'Legacy' do not.
$script:SbomKitLegacyNativeArgs = $true
if ($PSVersionTable.PSVersion.Major -ge 7) {
    $passing = $ExecutionContext.SessionState.PSVariable.GetValue('PSNativeCommandArgumentPassing')
    if ($null -ne $passing -and [string]$passing -ne 'Legacy') {
        $script:SbomKitLegacyNativeArgs = $false
    }
}

function Test-SbomKitAbsolutePath {
    param([string]$PathValue)
    if ([string]::IsNullOrEmpty($PathValue)) { return $false }
    if ($script:SbomKitOnWindows) {
        # C:\x, C:/x or \\server\share; 'C:x' and '\x' depend on the current drive or directory
        return ($PathValue -match '^[A-Za-z]:[\\/]') -or ($PathValue -match '^[\\/]{2}[^\\/]')
    }
    return $PathValue.StartsWith('/')
}

function Initialize-SbomKitEnvironment {
    Repair-SbomKitModulePath
    if (-not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('PYTHONPATH'))) {
        [Console]::Error.WriteLine("PYTHONPATH_IGNORED: the caller's PYTHONPATH is not passed to kit steps (standard library only; a relative entry would import modules from the working directory)")
    }
    [Environment]::SetEnvironmentVariable('PYTHONPATH', [NullString]::Value, 'Process')
    foreach ($name in @('PYTHONINSPECT', 'PYTHONSTARTUP', 'PYTHONBREAKPOINT')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if (-not [string]::IsNullOrEmpty($value)) {
            [Console]::Error.WriteLine("$($name)_IGNORED: $name='$value' is not passed to kit steps (it changes how a step ends or runs code outside the kit)")
        }
        [Environment]::SetEnvironmentVariable($name, [NullString]::Value, 'Process')
    }
    foreach ($name in @('PYTHONUSERBASE', 'PYTHONHOME')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if (-not [string]::IsNullOrEmpty($value) -and -not (Test-SbomKitAbsolutePath -PathValue $value)) {
            [Console]::Error.WriteLine("$($name)_IGNORED: relative $name='$value' is not passed to kit steps (it would load Python code from the working directory)")
            [Environment]::SetEnvironmentVariable($name, [NullString]::Value, 'Process')
        }
    }

    $sep = [System.IO.Path]::PathSeparator
    $raw = [Environment]::GetEnvironmentVariable('PATH')
    if ($null -eq $raw) { $raw = '' }
    $kept = New-Object System.Collections.Generic.List[string]
    $dropped = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $raw.Split($sep)) {
        $bare = $entry.Trim().Trim('"')
        if (Test-SbomKitAbsolutePath -PathValue $bare) {
            $kept.Add($entry)
        } else {
            $dropped.Add("'$entry'")
        }
    }
    if ($dropped.Count -gt 0) {
        $noun = if ($dropped.Count -eq 1) { 'entry' } else { 'entries' }
        [Console]::Error.WriteLine("PATH_ENTRIES_IGNORED: $($dropped.Count) empty, '.' or relative PATH $noun not used by kit steps: $($dropped -join ', ') (a relative entry runs programs from the working directory)")
    }
    [Environment]::SetEnvironmentVariable('PATH', ($kept -join $sep), 'Process')
    [Environment]::SetEnvironmentVariable('NoDefaultCurrentDirectoryInExePath', '1', 'Process')
}

function ConvertTo-SbomKitComparablePath {
    param([string]$PathValue)
    $full = [System.IO.Path]::GetFullPath($PathValue).TrimEnd('\', '/')
    if ($script:SbomKitOnWindows) { return $full.Replace('/', '\').ToLowerInvariant() }
    return $full
}

function Add-SbomKitForbiddenRoot {
    param([string]$PathValue)
    if ([string]::IsNullOrWhiteSpace($PathValue)) { return }
    try {
        $script:SbomKitForbiddenRoots.Add((ConvertTo-SbomKitComparablePath -PathValue $PathValue))
    } catch {
        return
    }
}

function Test-SbomKitUnderForbiddenRoot {
    param([string]$PathValue)
    $p = ConvertTo-SbomKitComparablePath -PathValue $PathValue
    $sepChar = [string][System.IO.Path]::DirectorySeparatorChar
    foreach ($root in $script:SbomKitForbiddenRoots) {
        if ($p -eq $root -or $p.StartsWith($root + $sepChar)) { return $true }
    }
    return $false
}

# Returns the full path of the program to run, or $null.
function Resolve-SbomKitTool {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    if ($Name.Contains('\') -or $Name.Contains('/')) {
        $explicit = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $explicit) { return $explicit.Source }
        return $null
    }
    foreach ($cmd in @(Get-Command -Name $Name -CommandType Application -All -ErrorAction SilentlyContinue)) {
        $src = [string]$cmd.Source
        if (-not (Test-SbomKitAbsolutePath -PathValue $src)) { continue }
        if (Test-SbomKitUnderForbiddenRoot -PathValue $src) {
            [Console]::Error.WriteLine("TOOL_IN_REPO_IGNORED: '$Name' found at '$src' inside the repository under test; not used (pass the full path to use it)")
            continue
        }
        return $src
    }
    return $null
}

# On/off reading of a switch variable, the same reading as sbomkit_switch_state in sbomkit_env.sh (G2-pipeline-11):
# only ASCII white space is trimmed, only ASCII letters count (no Unicode Trim(), no culture); on = 1/true/yes/on,
# off = empty/0/false/no/off. Returns 'on', 'off' or 'invalid' (the caller prints SBOMKIT_SWITCH_INVALID and exits 2).
function Get-SbomKitSwitchState {
    param([string]$Name)
    $raw = [Environment]::GetEnvironmentVariable($Name)
    if ($null -eq $raw) { $raw = '' }
    $v = $raw.Trim([char[]]@([char]32, [char]9, [char]13, [char]10, [char]11, [char]12))
    if ($v -match '[^\x20-\x7E]') { return 'invalid' }
    $v = $v.ToLowerInvariant()
    if (@('1', 'true', 'yes', 'on') -contains $v) { return 'on' }
    if (@('', '0', 'false', 'no', 'off') -contains $v) { return 'off' }
    return 'invalid'
}

# S21: only A-Z lowered, every other character kept (= LC_ALL=C tr A-Z a-z in the bash scripts; ToLowerInvariant also
# folds e.g. the Kelvin sign U+212A to 'k', which bash would not).
function ConvertTo-SbomKitAsciiLower {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if ($code -ge 65 -and $code -le 90) { [void]$sb.Append([char]($code + 32)) } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

# K4 (auto run 03.12.2026): every warning of the kit's PowerShell scripts is one line with the fixed prefix 'WARNING: '
# in every UI language. Write-Warning prints the host's localized label instead ('WARNUNG:' under a German UI, pwsh 7
# also with color codes in a redirected log), so a CI filter or a test on 'WARNING:' missed it. Same visibility as
# Write-Warning had: process stdout (Windows PowerShell 5.1 and PowerShell 7), captured by '*>' inside a session, no
# output object of the calling function. Unlike Write-Warning it is not hidden by $WarningPreference.
# tests/test_k4_warning_prefix.py: no Write-Warning in scripts/*.ps1, the prefix under a German UI culture.
function Write-SbomKitWarning {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Message)
    Write-Host ('WARNING: ' + $Message)
}

function Write-SbomKitSwitchInvalid {
    param([string]$Name)
    [Console]::Error.WriteLine("SBOMKIT_SWITCH_INVALID: $Name='$([Environment]::GetEnvironmentVariable($Name))' is neither on (1/true/yes/on) nor off (empty/0/false/no/off)")
}

function ConvertTo-SbomKitLegacyArgument {
    param([string]$Value)
    # Legacy passing appends an argument verbatim unless it sees white space outside a (naively counted) quoted section,
    # and then only wraps it in quotes. Encoded for the C runtime parser instead: inside quotes "" is a literal quote,
    # backslashes before a quote and at the end are doubled; an empty argument becomes "".
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') { $bs++; continue }
        if ($ch -eq '"') {
            [void]$sb.Append('\', 2 * $bs)
            [void]$sb.Append('""')
            $bs = 0
            continue
        }
        if ($bs -gt 0) {
            [void]$sb.Append('\', $bs)
            $bs = 0
        }
        [void]$sb.Append($ch)
    }
    [void]$sb.Append('\', 2 * $bs)
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Arguments as the native program must receive them; exit 2 for an argument a batch program cannot receive safely.
function Get-SbomKitNativeArguments {
    param([string]$Exe, [string[]]$Arguments = @())
    $list = New-Object System.Collections.Generic.List[string]
    $isBatch = $Exe -match '(?i)\.(cmd|bat)$'
    foreach ($a in @($Arguments)) {
        $value = [string]$a
        if ($isBatch -and $value -match '["%&|<>^!\r\n]') {
            [Console]::Error.WriteLine("FATAL_ARGUMENT_UNSAFE: argument '$value' for batch program '$Exe' contains a character cmd.exe interprets (`" % & | < > ^ ! or a line break); not executed. Use the program's .exe or a path without these characters.")
            exit 2
        }
        if ($script:SbomKitLegacyNativeArgs -and -not $isBatch) {
            $list.Add((ConvertTo-SbomKitLegacyArgument -Value $value))
        } else {
            $list.Add($value)
        }
    }
    return ,($list.ToArray())
}

# F2/F4 (Python 3.9 minimum, py launcher): one check of an interpreter candidate for every PowerShell script of the
# kit, the same as sbomkit_python_probe in sbomkit_env.sh. The kit's own starter answers: 'sbomkit_step.py
# --check-python' prints the interpreter's own path (sys.executable, exit 0) or FATAL_PYTHON_TOO_OLD (exit 2) below
# Python 3.9. A WindowsApps stub found on PATH and a candidate that does not run are "not usable"; -Explicit (a value
# the caller chose: -PythonExe, PYTHON_BIN, SBOMKIT_PYTHON_BIN) is probed as given (R3, same as sbomkit_env.sh).
# Returns @{ Rc = 0 usable / 2 too old / 1 not usable; Exe = what the interpreter reports as its path (ASCII with \x
# escapes; display only - R1: the callers run the candidate itself); TooOld = the FATAL line }.
$script:SbomKitPythonNotFoundLine = 'FATAL_PYTHON_NOT_FOUND: no working Python 3.9+ interpreter found (checked: the configured interpreter, <repo>/.venv, python3, python and on Windows the py launcher; absolute PATH entries outside the repository under test only, WindowsApps stubs skipped); pass one with --python-bin / -PythonExe / SBOMKIT_PYTHON_BIN'
# Zusatz S98 (probe of a foreign program): a time limit (SBOMKIT_PYTHON_PROBE_TIMEOUT seconds, 1-3600, default 60) and
# a closed stdin, the same in sbomkit_env.sh; a candidate that does not answer in time is killed (with its children),
# named (PYTHON_PROBE_TIMEOUT) and "not usable" - for an explicit interpreter that is exit 2 at the caller
function Get-SbomKitProbeTimeoutSeconds {
    $v = [Environment]::GetEnvironmentVariable('SBOMKIT_PYTHON_PROBE_TIMEOUT')
    if ($v -cmatch '^[0-9]{1,4}$' -and [int]$v -ge 1 -and [int]$v -le 3600) { return [int]$v }
    return 60
}

function Test-SbomKitPython {
    param([string]$CandidatePath, [string]$StepStarter, [switch]$Explicit)
    $result = @{ Rc = 1; Exe = ''; TooOld = '' }
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) { return $result }
    if (-not $Explicit -and $CandidatePath -match '(?i)[\\/]WindowsApps[\\/]python[^\\/]*$') { return $result }
    $probeArgs = @('-I', $StepStarter, '--check-python')
    # batch candidates: the same refusal of unsafe arguments as for every native call (exit 2)
    [void](Get-SbomKitNativeArguments -Exe $CandidatePath -Arguments $probeArgs)
    $limit = Get-SbomKitProbeTimeoutSeconds
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $CandidatePath
        if ($null -ne $psi.PSObject.Properties['ArgumentList']) {
            foreach ($a in $probeArgs) { $psi.ArgumentList.Add([string]$a) }
        } else {
            $psi.Arguments = (@($probeArgs | ForEach-Object { ConvertTo-SbomKitLegacyArgument -Value ([string]$_) }) -join ' ')
        }
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        $proc.StandardInput.Close()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($limit * 1000)) {
            # the whole tree, while it is still a tree (Windows PowerShell has no Kill($true)): a grandchild left
            # running inherits the caller's handles and keeps its output pipes open (measured: 30 s instead of 2 s)
            $taskkill = Join-Path ([Environment]::GetFolderPath('System')) 'taskkill.exe'
            if ((Test-SbomKitIsWindows) -and (Test-Path -LiteralPath $taskkill -PathType Leaf)) {
                & $taskkill /F /T /PID $proc.Id 2>&1 | Out-Null
            }
            try { $proc.Kill($true) } catch { try { $proc.Kill() } catch { } }
            [Console]::Error.WriteLine("PYTHON_PROBE_TIMEOUT: '$CandidatePath' did not answer within $limit s (-I sbomkit_step.py --check-python, stdin closed); stopped, not used (SBOMKIT_PYTHON_PROBE_TIMEOUT)")
            return $result
        }
        $rc = [int]$proc.ExitCode
        # a child the candidate left behind may keep the pipes open: never wait for it longer than a moment
        $stdoutText = if ($outTask.Wait(5000)) { [string]$outTask.Result } else { '' }
        $stderrText = if ($errTask.Wait(5000)) { [string]$errTask.Result } else { '' }
    } catch {
        return $result
    } finally {
        if ($null -ne $proc) { $proc.Dispose() }
    }
    $out = @($stdoutText -split '\r?\n' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $err = @($stderrText -split '\r?\n' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($rc -eq 0 -and $out.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($out[0])) {
        $result.Rc = 0
        $result.Exe = $out[0].Trim()
        return $result
    }
    $tooOld = @($err | Where-Object { $_ -match 'FATAL_PYTHON_TOO_OLD:' })
    if ($rc -eq 2 -and $tooOld.Count -gt 0) {
        $result.Rc = 2
        $result.TooOld = $tooOld[0].Trim()
    }
    return $result
}

function Test-SbomKitIsWindows {
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

# R3 (Review der Python-3.9-Korrektur): an explicit interpreter in the MSYS spelling '/c/dir/python.exe' (an agent-wide
# SBOMKIT_PYTHON_BIN is read by sbomkit_ci.sh as well) means C:\dir\python.exe on Windows, as for bash; PowerShell read
# it as <current drive>:\c\dir. Used only when the value does not exist as written, and always named.
function ConvertFrom-SbomKitMsysPath {
    param([string]$PathValue, [string]$Label)
    if ([string]::IsNullOrEmpty($PathValue) -or -not (Test-SbomKitIsWindows)) { return $PathValue }
    if ($PathValue -cnotmatch '^/([A-Za-z])(/.*)?\z') { return $PathValue }
    if ([System.IO.File]::Exists($PathValue)) { return $PathValue }
    $rest = [string]$Matches[2]
    $converted = $Matches[1].ToUpperInvariant() + ':' + $(if ($rest) { $rest.Replace('/', '\') } else { '\' })
    [Console]::Error.WriteLine("PATH_MSYS_FORM: $Label '$PathValue' read as '$converted' (Windows; the bash scripts read it the same way)")
    return $converted
}
