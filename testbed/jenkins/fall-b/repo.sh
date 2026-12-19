#!/usr/bin/env bash
# Fall-B testbed repository helper: put/list/get against Nexus raw repos (REPO_MODE=nexus) or, when the
# Nexus CE EULA has not been accepted by the operator, against a plain directory store on the agent
# (REPO_MODE=dir, $REPO_DIR/<repo>/<path>). Same layout in both modes: <repo>/<product>/<build>/<sub>/<file>.
# get-tree (CR-V10): every page of the Nexus search (continuationToken), only assets below <path>/; nothing
# below <path> is exit 2 in both modes (nothing fetched is never a pass).
set -euo pipefail
cmd="$1"; repo="$2"; path="$3"
mode="${REPO_MODE:-nexus}"
case "$mode:$cmd" in
  nexus:put) curl -fsS -u "$NX_USER:$NX_PASS" --upload-file "$4" "$NEXUS/repository/$repo/$path" ;;
  dir:put) mkdir -p "$(dirname "$REPO_DIR/$repo/$path")"; cp "$4" "$REPO_DIR/$repo/$path" ;;
  nexus:get-tree)
    python3 - "$path" "$4" "$repo" <<'PY'
import json, os, pathlib, shutil, subprocess, sys, urllib.parse
pfx, dst, repo = sys.argv[1].strip("/") + "/", pathlib.Path(sys.argv[2]), sys.argv[3]
curl = shutil.which("curl") or "curl"
auth = os.environ["NX_USER"] + ":" + os.environ["NX_PASS"]
search = os.environ["NEXUS"].rstrip("/") + "/service/rest/v1/search/assets"
items, pages, token = [], 0, None
while True:
    query = {"repository": repo}
    if token:
        query["continuationToken"] = token
    raw = subprocess.run([curl, "-fsS", "-u", auth, search + "?" + urllib.parse.urlencode(query)],
                         check=True, stdout=subprocess.PIPE).stdout
    page = json.loads(raw)
    pages += 1
    items += page.get("items") or []
    token = page.get("continuationToken")
    if not token:
        break
    if pages >= 10000:
        print("repo.sh: more than 10000 result pages; stopped, nothing fetched", file=sys.stderr)
        sys.exit(2)
hits = []
for a in items:
    rel = str(a.get("path", "")).lstrip("/")
    if rel.startswith(pfx) and rel != pfx:
        sub = rel[len(pfx):]
        if ".." in pathlib.PurePosixPath(sub).parts:
            print(f"repo.sh: asset path '{rel}' leaves the target directory; nothing fetched", file=sys.stderr)
            sys.exit(2)
        hits.append((sub, a["downloadUrl"]))
if not hits:
    print(f"repo.sh: no asset below '{pfx}' in repository '{repo}' ({len(items)} asset(s) in {pages} page(s)); "
          "nothing fetched", file=sys.stderr)
    sys.exit(2)
for sub, url in hits:
    t = dst / sub
    t.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([curl, "-fsS", "-u", auth, "-o", str(t), url], check=True)
print(f"REPO_GET_TREE: {len(hits)} of {len(items)} asset(s) below '{pfx}' fetched from repository '{repo}' "
      f"({pages} page(s))")
PY
    ;;
  dir:get-tree)
    src="$REPO_DIR/$repo/$path"
    # R4-F3: the same evidence line as the Nexus branch; a tree of empty directories is nothing fetched as well
    total=0
    if [ -d "$src" ]; then total=$(find "$src" -type f | wc -l | tr -d ' '); fi
    if [ "$total" -eq 0 ]; then
      echo "repo.sh: nothing below '$src'; nothing fetched" >&2
      exit 2
    fi
    mkdir -p "$4"; cp -r "$src/." "$4/"
    got=$(find "$4" -type f | wc -l | tr -d ' ')
    pfx="${path#/}"; pfx="${pfx%/}/"
    echo "REPO_GET_TREE: $total of $total asset(s) below '$pfx' fetched from repository '$repo' (directory store; $got file(s) in '$4')" ;;
  *) echo "repo.sh: unsupported $mode:$cmd" >&2; exit 2 ;;
esac
