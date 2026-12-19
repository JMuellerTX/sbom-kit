// Testbed mock: code signing that CHANGES the binary (appends a marker), so a pipeline can prove that
// the SBOM root SHA-512 is computed after signing (research note section 3.1, rule 2).
def digitalSignSHA256(Map cfg = [:]) {
    def target = cfg.file ?: cfg.target ?: ''
    echo "[mock-orbit] signing.digitalSignSHA256 target='${target}' (testbed simulation)"
    if (target && fileExists(target)) {
        withEnv(["MOCK_SIGN_TARGET=${target}"]) {
            if (isUnix()) {
                sh(script: 'printf "\\nORBIT_MOCK_SIG\\n" >> "$MOCK_SIGN_TARGET"', label: 'mock sign')
            } else {
                powershell(script: 'Add-Content -LiteralPath $env:MOCK_SIGN_TARGET -Value "ORBIT_MOCK_SIG" -Encoding Ascii', label: 'mock sign')
            }
        }
    }
    return [signed: true, target: target]
}

def call(Map cfg = [:], Closure body = null) {
    echo "[mock-orbit] signing(customCert=${cfg.customCert ?: 'default'})"
    if (body != null) {
        body()
    }
}
