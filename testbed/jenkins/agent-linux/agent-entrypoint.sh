#!/usr/bin/env bash
# Inbound agent start for the testbed: waits for the controller, fetches this node's agent secret
# with the (DUMMY) admin account and connects over WebSocket.
# No secret ever appears on a command line: curl reads the credentials from a 0600 config file,
# and agent.jar reads the agent secret via "-secret @file".
set -euo pipefail

: "${JENKINS_URL:?JENKINS_URL is required}"
: "${JENKINS_AGENT_NAME:?JENKINS_AGENT_NAME is required}"
: "${SBOMKIT_ADMIN_USER:?SBOMKIT_ADMIN_USER is required}"
: "${SBOMKIT_ADMIN_PASSWORD:?SBOMKIT_ADMIN_PASSWORD is required}"
WORKDIR="${JENKINS_AGENT_WORKDIR:-/home/jenkins/agent}"

runtime_dir="$(mktemp -d)"
chmod 0700 "$runtime_dir"
trap 'rm -rf "$runtime_dir"' EXIT
curl_cfg="$runtime_dir/curl.cfg"
umask 077
printf 'user = "%s:%s"\n' "$SBOMKIT_ADMIN_USER" "$SBOMKIT_ADMIN_PASSWORD" > "$curl_cfg"
unset SBOMKIT_ADMIN_PASSWORD

echo "sbomkit-agent: waiting for ${JENKINS_URL} ..."
for _ in $(seq 1 120); do
  if curl -fsS -o /dev/null "${JENKINS_URL%/}/login"; then
    break
  fi
  sleep 5
done

jnlp="$runtime_dir/agent.jnlp"
ok=0
for _ in $(seq 1 60); do
  if curl -fsS -K "$curl_cfg" -o "$jnlp" "${JENKINS_URL%/}/computer/${JENKINS_AGENT_NAME}/jenkins-agent.jnlp"; then
    ok=1
    break
  fi
  sleep 5
done
[[ "$ok" -eq 1 ]] || { echo "sbomkit-agent: could not fetch agent descriptor for '${JENKINS_AGENT_NAME}'" >&2; exit 1; }

secret_file="$runtime_dir/agent.secret"
python3 - "$jnlp" "$secret_file" <<'PY'
import re, sys
xml = open(sys.argv[1], encoding="utf-8").read()
args = re.findall(r"<argument>([^<]*)</argument>", xml)
if not args or not re.fullmatch(r"[0-9a-f]{64}", args[0]):
    raise SystemExit("sbomkit-agent: no agent secret in descriptor")
with open(sys.argv[2], "w", encoding="ascii") as fh:
    fh.write(args[0])
PY
rm -f "$curl_cfg" "$jnlp"

mkdir -p "$WORKDIR"
curl -fsS -o "$runtime_dir/agent.jar" "${JENKINS_URL%/}/jnlpJars/agent.jar"
echo "sbomkit-agent: connecting '${JENKINS_AGENT_NAME}' via WebSocket"
exec java ${JAVA_OPTS:-} -jar "$runtime_dir/agent.jar" \
  -url "${JENKINS_URL%/}/" -name "$JENKINS_AGENT_NAME" -secret "@${secret_file}" \
  -webSocket -workDir "$WORKDIR"
