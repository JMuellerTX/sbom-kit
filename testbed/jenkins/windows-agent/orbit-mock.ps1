<#
.SYNOPSIS
    TESTBED ONLY: minimal stand-in for an Orbit CLI so the section 4.7 checks 1 and 6 run literally.
.DESCRIPTION
    The real environment signs through an implicit Groovy library (see mock-orbit-lib), not a CLI; this mock
    only exists for the native Windows agent of the testbed. Put windows-agent\ on PATH (orbit.cmd calls this).

      orbit --version | orbit version   -> "Orbit CLI <MockVersion> (testbed mock)"
      orbit sign <file> [<file> ...]    -> Authenticode signature with a throw-away self-signed code-signing
                                           certificate that exists only in memory (never in a certificate
                                           store, no key file). The signature is NOT trusted; the point is
                                           that the binary changes like with the real signer.
    Exit codes: 0 ok, 2 usage, 3 signing failed.
#>
# no param() block: "--version" must reach the script as a plain argument, not as a parameter name
$Command = if ($args.Count -gt 0) { [string]$args[0] } else { '' }
$Files = @($args | Select-Object -Skip 1)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$MockVersion = if ($env:ORBIT_MOCK_VERSION) { $env:ORBIT_MOCK_VERSION } else { '1.43.0' }

switch -Regex ($Command) {
    '^(--version|version|-v)$' {
        Write-Output "Orbit CLI $MockVersion (testbed mock)"
        exit 0
    }
    '^sign$' {
        # CR-V15: Write-Error under ErrorActionPreference=Stop ended the script with exit 1 before 'exit 2' ran;
        # messages go to stderr directly and every failure while signing is exit 3.
        if (@($Files).Count -eq 0) { [Console]::Error.WriteLine('usage: orbit sign <file> [<file> ...]'); exit 2 }
        try {
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
                'CN=sbomkit testbed orbit mock (untrusted)', $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $eku = New-Object System.Security.Cryptography.OidCollection
            [void]$eku.Add((New-Object System.Security.Cryptography.Oid('1.3.6.1.5.5.7.3.3')))  # code signing
            $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($eku, $false)))
            $now = [DateTimeOffset]::UtcNow
            $cert = $req.CreateSelfSigned($now.AddMinutes(-5), $now.AddHours(1))
        } catch {
            [Console]::Error.WriteLine("ORBIT_SIGN_MOCK_FAIL: no signing certificate ($($_.Exception.Message))")
            exit 3
        }
        $failed = 0
        foreach ($f in $Files) {
            try {
                $full = (Resolve-Path -LiteralPath $f).Path
                $sig = Set-AuthenticodeSignature -LiteralPath $full -Certificate $cert -HashAlgorithm SHA256
            } catch {
                Write-Output "ORBIT_SIGN_MOCK_FAIL: $f ($($_.Exception.Message))"
                $failed++
                continue
            }
            # an untrusted root is expected (UnknownError/NotTrusted); only a missing signature is a failure
            if ($null -eq $sig.SignerCertificate) {
                Write-Output "ORBIT_SIGN_MOCK_FAIL: $full ($($sig.Status): $($sig.StatusMessage))"
                $failed++
            } else {
                Write-Output "ORBIT_SIGN_MOCK: $full signed (thumbprint $($cert.Thumbprint), status $($sig.Status))"
            }
        }
        exit $(if ($failed) { 3 } else { 0 })
    }
    default {
        [Console]::Error.WriteLine("orbit (testbed mock): unknown command '$Command' (supported: --version, version, sign)")
        exit 2
    }
}
