// Testbed mock: build + quality step whose scanner switches live in a map (not in the Jenkinsfile).
def call(Map cfg = [:]) {
    echo "[mock-orbit] buildKPIs target=${cfg.buildTarget ?: 'default'} coverity=${cfg.enableCoverity ?: false} bullseye=${cfg.enableBullseye ?: false}"
    if (cfg.buildCommand) {
        if (isUnix()) { sh "${cfg.buildCommand}" } else { bat "${cfg.buildCommand}" }
    }
    return [status: 'PASS', coverity: (cfg.enableCoverity ?: false), bullseye: (cfg.enableBullseye ?: false)]
}
