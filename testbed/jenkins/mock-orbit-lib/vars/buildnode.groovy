// Testbed mock: agent selection through a library global instead of agent { label ... }.
def call(String requestedLabel = '', Closure body) {
    def effectiveLabel = (requestedLabel?.trim()) ? requestedLabel.trim() : 'sbom'
    echo "[mock-orbit] buildnode requested='${requestedLabel}' -> effective='${effectiveLabel}'"
    node(effectiveLabel) {
        body()
    }
}
