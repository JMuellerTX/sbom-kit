# SBOM kit testbed - Linux inbound (WebSocket) agent with Python and pinned SBOM tools.
# Build context is the kit root (see docker-compose.yml), so the agent installs its tools through the
# kit's own scripts/bootstrap_tools.py with SHA-256 verification - the same path an enterprise agent uses.
# Tag and index digest recorded 2026-11-28 from Docker Hub (jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21).
FROM jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21@sha256:38be636e3564556ded40bf0a1bcac52fd5c10e18e45997094cb4819e7bef6234

USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 curl ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*'

# Every kit module bootstrap_tools.py imports, directly or through another module, also inside functions
# (tests/test_nach2_haupt2.py compares this list with the imports; a missing file fails the build).
COPY scripts/bootstrap_tools.py scripts/sbom_common.py scripts/sbom_generator_common.py \
     scripts/discover_environment.py scripts/sbomkit_python.py scripts/sbomkit_toml.py /opt/sbomkit-bootstrap/
COPY testbed/jenkins/agent-linux/tools-lock.testbed.json /opt/sbomkit-bootstrap/tools-lock.json
RUN python3 /opt/sbomkit-bootstrap/bootstrap_tools.py \
      --lockfile /opt/sbomkit-bootstrap/tools-lock.json \
      --cache-dir /opt/sbom-tools --source url --platform linux_amd64 \
      --out-json /opt/sbom-tools/tools.json \
 && python3 -c "import json, os; d=json.load(open('/opt/sbom-tools/tools.json')); os.makedirs('/opt/sbom-tools/bin', exist_ok=True); [os.symlink(v['path'], '/opt/sbom-tools/bin/' + k) for k, v in d['tools'].items()]" \
 && /opt/sbom-tools/bin/syft version && /opt/sbom-tools/bin/grype version && /opt/sbom-tools/bin/cosign version

COPY testbed/jenkins/agent-linux/agent-entrypoint.sh /usr/local/bin/sbomkit-agent-entrypoint
RUN chmod 0755 /usr/local/bin/sbomkit-agent-entrypoint \
 && mkdir -p /secrets /home/jenkins/.cache/grype \
 && chown -R jenkins:jenkins /secrets /home/jenkins/.cache

ENV PATH="/opt/sbom-tools/bin:${PATH}" \
    GRYPE_DB_CACHE_DIR=/home/jenkins/.cache/grype/db

USER jenkins
ENTRYPOINT ["/usr/local/bin/sbomkit-agent-entrypoint"]
