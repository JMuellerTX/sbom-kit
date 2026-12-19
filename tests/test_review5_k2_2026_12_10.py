"""Review 5 of 10.12.2026 (commits 33e377b..0ef77ed): fail-closed instead of more recognition.

A - YAML/JSON/TOML: a container or job keyword as a key makes the file a finding unless the reader proves an exception;
    the 50 bypasses and 24 false-red attempts of the reviewer (probe_yaml5.py) are bound here, each with its class:
    software (never acceptable), data_config (acceptable with a reason) or green (a proven exception).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_review3_k2_2026_12_09 as r3  # noqa: E402

ncc = r3.ncc
ncf = r3.ncf
repo = r3.repo

SW, DC, GREEN = "software", "data_config", "green"
BOM = "﻿"

# id: (relative path, content (str = UTF-8, bytes as is), expected class)
YAML_CASES = {
    # ---- reviewer's bypasses (R) ----
    "Y01": ("deploy/stack.yml", "services:  # app stack\n  db:\n    image: postgres\n", SW),
    "Y02": ("deploy/stack.yml", "services: # x\n  app:\n    build: .\n", SW),
    "Y03": ("deploy/stack.yml", "services: &s\n  db:\n    image: postgres\n", SW),
    "Y04": ("deploy/stack.yml", "x-db: &db\n  image: postgres\n  restart: always\nservices:\n  db:\n    <<: *db\n", SW),
    "Y04b": ("deploy/stack.yml", "x-db: &db\n  image: registry.example.invalid/team/db:16\nservices:\n  db:\n    <<: *db\n",
             SW),
    "Y05": ("deploy/stack.yml", "x-svcs: &svcs\n  db:\n    image: postgres\nservices: *svcs\n", SW),
    "Y06": ("deploy/stack.yml", 'services:\n  web: {image: nginx, ports: ["80:80"]}\n', SW),
    "Y07": ("deploy/stack.yml", 'services:\n  web: {image: "nginx:1.25"}\n', SW),
    "Y08": ("deploy/stack.yml", "  services:\n    db:\n      image: postgres\n", SW),
    "Y09": ("deploy/stack.yml", "services:\r  db:\r    image: postgres:16\r", SW),
    "Y10": ("deploy/stack.yml", "services:\n\n  # db\n  db:\n    image: postgres\n", SW),
    "Y11": ("deploy/stack.yml", '"services":\n  db:\n    "image": postgres\n', SW),
    "Y12": ("deploy/stack.yml", "? services\n: db:\n    image: postgres:16\n", SW),
    "Y13": ("deploy/stack.yml", BOM + "services:\r\n  db:\r\n    image: postgres\r\n", SW),
    "Y14": ("deploy/stack.yml", (BOM + "services:\r\n  db:\r\n    image: postgres\r\n").encode("utf-16-le"), SW),
    "Y15": ("deploy/stack.json", '# compose\n{"services": {"db": {"image": "postgres"}}}\n', SW),
    "Y16": ("deploy/stack.json", '{"services": {"db": {"image": "postgres",}}}\n', SW),
    "Y17": ("deploy/stack.yml", "services: # x\n  db:\n    image: !!str postgres:16\n", SW),
    "Y18": ("deploy/stack.yml", "services: {\n  web: {image: nginx}\n}\n", SW),
    # documented limit: the include target lies outside the file (inside the repository it is checked itself)
    "Y19": ("deploy/stack.yml", "include:\n  - ../infra/compose.yaml\n", GREEN),
    "Y20": ("deploy/stack.yml", "services:\n  web:\n    extends:\n      file: ../common/base.yml\n      service: web\n",
            SW),
    "Y21": ("deploy/pod.yaml", "# k8s\n{apiVersion: v1, kind: Pod, metadata: {name: x}, spec: {containers: [{name: a, "
                               "image: nginx}]}}\n", SW),
    "Y22": ("deploy/pod.yaml", "apiVersion: v1\nkind:\n  Pod\nmetadata:\n  name: x\nspec:\n  containers:\n  - name: a\n"
                               "    image: nginx\n", SW),
    "Y23": ("deploy/pod.txt", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n  - name: a\n"
                              "    image: nginx:1.25\n", SW),
    "Y24": ("deploy/pod.json5", "{apiVersion: 'v1', kind: 'Pod'}\n", SW),
    "Y25": ("deploy/pod.yml.j2", "apiVersion: v1\nkind: Pod\n", SW),
    "Y26": ("chart/values.yaml", "image:\n  registry: docker.io\n  repository: bitnami/nginx\n  tag: 1.25.3\n", SW),
    "Y27": ("chart/values.yaml", 'image:\n  tag: "1.25"\n  repository: nginx\n', SW),
    "Y28": ("chart/values.yaml", "image:\n  # Quelle\n  repository: nginx\n", SW),
    "Y29": ("chart/templates/dep.yaml", "{{- if .Values.enabled }}\napiVersion: apps/v1\nkind: Deployment\nspec:\n"
                                        "  template:\n    spec:\n      containers:\n"
                                        "      - image: \"{{ .Values.image.repository }}\"\n{{- end }}\n", SW),
    "Y30": ("docker-bake.json", '{"target": {"app": {"context": ".", "contexts": {"base": "docker-image://alpine:3.18"}}}}\n',
            SW),
    "Y31": ("docker-bake.hcl", 'target "app" {\n  context = "."\n}\n', SW),
    "Y32": ("ansible/site.yml", "- hosts: all\n  tasks:\n    - name: run web\n      community.docker.docker_container:\n"
                                "        name: web\n        image: nginx\n", SW),
    "Y33": ("ansible/site.yml", "- hosts: all\n  become: true\n  roles:\n    - common\n", DC),
    "Y34": ("ci/templates/build.yml", "build:\n  image: alpine\n  script:\n    - make\n", SW),
    "Y35": ("build/pipeline.yml", "pool:\n  vmImage: ubuntu-latest\nsteps:\n- script: pip install -r requirements.txt\n",
            DC),
    "Y36": ("ci/drone.yml", "kind: pipeline\ntype: docker\nsteps:\n- name: build\n  image: golang\n"
                            "  commands: [go build]\n", SW),
    "Y37": ("tekton/task.yaml", "apiVersion: tekton.dev/v1\nkind: Task\nspec:\n  steps:\n  - image: alpine\n", SW),
    "Y38": ("Procfile", "web: gunicorn app:app\n", SW),
    "Y39": ("Tiltfile", "docker_build('x', '.')\n", SW),
    "Y40": ("app.dockerfile", "FROM alpine\n", SW),
    "Y41": ("Dockerfile.dev", "FROM alpine\n", SW),
    # documented: a bare word outside any services/job context is no proven reference
    "Y42": ("deploy/app.toml", 'image = "alpine"\n', GREEN),
    "Y43": ("deploy/app.toml", '[app]\nimage = "ghcr.io/x/y:1"\n', SW),
    "Y44": ("config/devcontainer-x.json", '{"image": "mcr.microsoft.com/devcontainers/python:3"}\n', SW),
    "Y45": ("deploy/stack.yml", "version: '3'\nservices:\n  db:\n    image: postgres\n", SW),
    "Y46": ("deploy/stack.yml", "services: !!map\n  db:\n    image: postgres\n", SW),
    "Y47": ("deploy/stack.yml", "services:\n  db:\n    image: >-\n      postgres\n", SW),
    "Y48": ("deploy/stack.yml", "services:\n    db:\n        image: postgres\n", SW),
    "Y49": ("deploy/stack.yml", "services:\n\tdb:\n\t\timage: postgres\n", SW),
    "Y50": ("deploy/stack.yml", "services:\n  - db\nx:\n  image: postgres\n", DC),
    # ---- reviewer's false-red attempts (G) ----
    "G01": ("api/openapi.yaml", "openapi: 3.0.3\ninfo:\n  title: Container API\n  version: '1'\nservers:\n"
                                "  - url: https://api.example.invalid\ncomponents:\n  schemas:\n    Container:\n"
                                "      type: object\n      properties:\n        image:\n          type: string\n"
                                "          example: nginx:1.25\n      example:\n        apiVersion: v1\n        kind: Pod\n"
                                "        image: nginx:1.25\n", GREEN),
    "G02": ("api/swagger.json", json.dumps({"swagger": "2.0", "definitions": {"C": {"properties": {"image": {
        "type": "string", "example": "string"}}}}, "paths": {}}), GREEN),
    "G03": ("api/asyncapi.yaml", "asyncapi: 2.6.0\ninfo:\n  title: Events\nchannels:\n  build:\n    subscribe:\n"
                                 "      message:\n        payload:\n          type: object\n          properties:\n"
                                 "            image:\n              type: string\n", GREEN),
    "G04": ("schema/pod.schema.json", json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema",
                                                  "properties": {"apiVersion": {"type": "string"},
                                                                 "kind": {"type": "string"},
                                                                 "image": {"type": "string"}},
                                                  "examples": [{"apiVersion": "v1", "kind": "Pod",
                                                                "image": "nginx:1.25"}]}), GREEN),
    "G05": ("docs/glossary.yaml", "terms:\n  - term: Pod\n    example: |\n      apiVersion: v1\n      kind: Pod\n", GREEN),
    "G06": ("docs/glossary2.yaml", "terms:\n  - term: Compose\n    example: |\n      services:\n        web:\n"
                                   "          image: nginx:1.25\n", GREEN),
    "G07": ("_data/services.yml", "services:\n  consulting:\n    title: Beratung\n    image: consulting.jpg\n", DC),
    "G08": ("i18n/de.yaml", "services:\n  heading: Unsere Leistungen\n  image: Teamfoto\n", GREEN),
    "G09": ("data/authors.yaml", "- name: Alice\n  image: alice\n", GREEN),
    "G10": ("_data/team.yml", "- name: Bob\n  image: /assets/bob.jpg\n", GREEN),
    "G11": ("CITATION.cff", "cff-version: 1.2.0\ntitle: Spec\nauthors:\n  - family-names: Doe\n", GREEN),
    "G12": (".zenodo.json", json.dumps({"title": "Spec", "creators": [{"name": "Doe"}], "license": "CC-BY-4.0"}), GREEN),
    "G13": ("codemeta.json", json.dumps({"@context": "https://doi.org/10.5063/schema/codemeta-2.0",
                                         "@type": "SoftwareSourceCode", "name": "spec",
                                         "image": "https://example.invalid/logo"}), GREEN),
    "G14": ("catalog-info.yaml", "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: docs\n"
                                 "  annotations:\n    backstage.io/techdocs-ref: dir:.\nspec:\n  type: documentation\n", DC),
    "G15": (".github/ISSUE_TEMPLATE/bug.yml", "name: Bug\nbody:\n  - type: textarea\n    attributes:\n      label: What\n",
            GREEN),
    "G16": ("docs/nav.yml", "nav:\n  - Home: index.md\n  - Spec: spec.md\n", GREEN),
    "G17": ("data/site.toml", '[params]\nimage = "images/og.png"\ndescription = "Spec"\n', GREEN),
    "G18": ("api/openapi.json", json.dumps({"openapi": "3.1.0", "components": {"examples": {"pod": {"value": {
        "apiVersion": "v1", "kind": "Pod"}}}}}), GREEN),
    "G19": ("docs/page.yml", "layout: post\ntitle: Release\nimage: /img/x.png\n", GREEN),
    "G20": ("i18n/en.yaml", "kind: Kind\napiVersion: API version\nimage: Image\n", GREEN),
    "G21": ("docs/examples.json", json.dumps({"examples": [{"title": "x", "image": "docs/diagram"}]}), DC),
    "G22": ("mkdocs-material/overrides.yml", "theme:\n  palette:\n    primary: indigo\n", GREEN),
    "G23": ("docs/terms.de.yaml", BOM + "services: Dienste\nimage: Abbild\n", GREEN),
    "G24": ("spec/k8s-terms.yaml", "openapi: 3.0.0\npaths: {}\nx-example:\n  services:\n    web:\n      image: nginx\n",
            GREEN),
    # ---- own cases: paths the reviewer's set does not reach alone ----
    "J1": ("deploy/stack.json", '{"services": {"app": {"build": "."}}}', SW),
    "J2": ("ci/steps.json", '{"steps": [{"run": "make"}]}', DC),
    "T1": ("docs/notes.txt", "steps: read the spec\nrun: the review\n", GREEN),  # prose: only declarations count
    "S1": ("api/pet.yaml", "components:\n  schemas:\n    Pet:\n      properties:\n        image: {type: string}\n", GREEN),
    # each rule of the fail-closed reader with a case only it catches (mutation probe)
    "M1": ("conf/a.yml", "x:\n  <<:\n    build: .\n", SW),               # merge key (block value) + keyword
    "M2": ("conf/a.yml", "x: &a\n  build: .\n", SW),                     # anchor + keyword
    "M3": ("conf/a.yml", "x: {build: .}\n", SW),                         # flow mapping + keyword
    "K1": ("conf/a.yml", "apiVersion: v1\nspec:\n  kind: Pod\n", SW),    # apiVersion and kind, not one plain mapping
    "K2": ("k8s/cm.yaml", "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: b\n", SW),
    "K3": ("k8s/cm.json", '{"apiVersion": "v1", "kind": "ConfigMap", "data": {"a": "b"}}', SW),
    "C2": ("k8s/fragment.yaml", "spec:\n  containers:\n  - name: a\n", SW),
    "F1": ("ci/a.yml", "steps:\n  - {image: alpine}\n", SW),             # an image in a flow collection of a job
    "C1": ("data/authors.yaml", "- name: Alice\r  image: alice\r", GREEN),  # CR-only line ends, normalised first
    # A2 (real file: a site theme's social-card template): an alias/anchor/tag as image value is data_config outside
    # a Compose/job context and without services; with them it stays software
    "A1": ("theme/social.yml", "definitions:\n  - &bg >-\n    {{ layout.bg }}\nlayers:\n  - background:\n"
                                "      image: *bg\n", DC),
    "A2": ("ci/a.yml", "x-img: &img alpine:3\nsteps:\n  - name: t\n    image: *img\n", SW),
    "A3": ("site/data.yml", "services: [docs, blog]\nimage: *logo\n", SW),
}

ACCEPT_DC = {"data_config": "site data and translations of the documentation, no deployment"}


@pytest.mark.parametrize("case", sorted(YAML_CASES))
def test_review5_yaml_json_toml_fail_closed(tmp_path: Path, case: str) -> None:
    rel, content, expected = YAML_CASES[case]
    r = repo(tmp_path / "r", {rel: content})
    res = ncc.check_tree(r, [])
    if expected == GREEN:
        assert res["verdict"] == ncc.NON_CODE_VERDICT_PASS, (case, res["findings"], res["not_checked"])
        return
    assert res["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, (case, res)
    assert [(f["path"], f["class"]) for f in res["findings"]] == [(rel, expected)], (case, res["findings"])
    accepted = ncc.check_tree(r, [], {**r3.ACCEPT_BOTH, **ACCEPT_DC}, {c: "command line" for c in
                                                                    {**r3.ACCEPT_BOTH, **ACCEPT_DC}})
    if expected == DC:
        assert accepted["verdict"] == ncc.NON_CODE_VERDICT_PASS, (case, accepted)
    else:
        assert accepted["verdict"] == ncc.NON_CODE_VERDICT_FINDINGS, (case, "software must never be acceptable")


def test_review5_data_config_class_is_in_schema_validator_and_cli() -> None:
    assert "data_config" in ncc.ACCEPTABLE_CLASSES
    accept, errs = ncc.parse_accept(["data_config=" + ACCEPT_DC["data_config"]])
    assert not errs and accept == ACCEPT_DC, (accept, errs)
    assert not ncc.validate_manifest_section({"accept_findings": ACCEPT_DC})
    schema = json.loads((r3.KIT_ROOT / "schema" / "sbom-manifest.schema.json").read_text(encoding="utf-8"))
    props = schema["properties"]["non_code_check"]["properties"]["accept_findings"]["properties"]
    assert sorted(props) == sorted(ncc.ACCEPTABLE_CLASSES), props


@pytest.mark.parametrize("n", [20000, 40000])
def test_review5_yaml_reader_is_linear(tmp_path: Path, n: int) -> None:
    """Reviewer Q1/Q2: list copies per key made 680 KB take 12 s."""
    import time
    many_services = "services:\n" + "".join(f"  s{i}:\n    title: x\n" for i in range(n))
    many_folded = "".join(f"k{i}:\n  image: >\n    x{i}.png\n" for i in range(n))
    for name, text in (("a.yaml", many_services), ("b.yaml", many_folded)):
        t0 = time.monotonic()
        ncf.data_problem(text.encode(), ".yaml")
        assert time.monotonic() - t0 < 2.0, (name, n, time.monotonic() - t0)


# ---------------------------------------------------------------------------------------------------------------------
# end to end, both shells: merge key, comment behind services, flow mapping, Kubernetes in flow style, Bitnami values
# ---------------------------------------------------------------------------------------------------------------------

import subprocess  # noqa: E402

import test_reviewfix_integration as ri  # noqa: E402

E2E_FILES = {"deploy/a.yml": YAML_CASES["Y04"][1], "deploy/b.yml": YAML_CASES["Y01"][1],
             "deploy/c.yml": YAML_CASES["Y07"][1], "deploy/pod.yaml": YAML_CASES["Y21"][1],
             "chart/values.yaml": YAML_CASES["Y26"][1]}


@pytest.mark.parametrize("runner", ["bash", "pwsh"])
def test_review5_pipeline_yaml_bypasses_are_red(tmp_path: Path, runner: str) -> None:
    exe = ri._need(runner)
    r = repo(tmp_path / "repo", E2E_FILES)
    out = tmp_path / "out"
    env = ri._env(ri._fake_syft(tmp_path))
    acc = "data_config=" + ACCEPT_DC["data_config"]  # software is never accepted, also next to an acceptance
    if runner == "bash":
        cmd = [exe, str(r3.SCRIPTS_DIR / "run_sbom_pipeline.sh"), "--repo-root", str(r), "--out-dir", str(out),
               "--skip-grype", "--allow-no-scans", "--skip-sign", "--auto", "--accept-non-code-finding", acc,
               "--enable-non-code-check"]
    else:
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(r3.SCRIPTS_DIR / "Invoke-SbomPipeline.ps1"),
               "-RepoRoot", str(r), "-OutDir", str(out), "-SkipGrype", "-AllowNoScans", "-SkipSign",
               "-PythonExe", sys.executable, "-Auto", "-AcceptNonCodeFinding", acc, "-EnableNonCodeCheck"]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL)
    text = p.stdout + p.stderr
    assert "PASS: NON_CODE_OR_SPEC_REPO" not in text, text[-4000:]
    assert p.returncode == 2, text[-4000:]
    line = next((ln for ln in text.splitlines() if ln.startswith("NON_CODE_CHECK: software found")), "")
    assert line, text[-4000:]
    for rel in E2E_FILES:
        assert rel in line, (rel, line)


# ---------------------------------------------------------------------------------------------------------------------
# B: @import on the original text, the watchdog bound, os_metadata honest, PDF actions by reference
# ---------------------------------------------------------------------------------------------------------------------

import struct  # noqa: E402
import time  # noqa: E402

DOTTED_I = "\u0130" * 60  # 'İ'.lower() is two characters: indices of text.lower() do not fit the text
IMPORT_CASES = {
    "R7_css": ("a.css", "/* " + DOTTED_I + " */\n@import url(https://cdn.example.invalid/x.css);\n"),
    "U5_html": ("a.html", "<title>" + DOTTED_I + "</title><style>@import url(https://cdn.example.invalid/x.css)</style>"),
}


@pytest.mark.parametrize("case", sorted(IMPORT_CASES))
def test_review5_import_is_found_on_the_original_text(tmp_path: Path, case: str) -> None:
    """In a child process with a time limit: the old code looped forever on R7 and missed U5."""
    name, text = IMPORT_CASES[case]
    f = tmp_path / name
    f.write_text(text, encoding="utf-8")
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import non_code_formats as n; "
            "p = n.markup_problem(open(sys.argv[2], 'rb').read(), sys.argv[3]); print('FOUND' if p else 'NONE')")
    t0 = time.monotonic()
    p = subprocess.run([sys.executable, "-c", code, str(r3.SCRIPTS_DIR), str(f), "." + name.split(".")[1]],
                       capture_output=True, text=True, timeout=60)
    assert p.stdout.strip() == "FOUND", (case, p.stdout, p.stderr[-500:])
    assert time.monotonic() - t0 < 30


def test_review5_watchdog_ends_a_hanging_check_with_exit_2(tmp_path: Path) -> None:
    """Reviewer N01/N02: the watchdog was unbound. A check that hangs in Python code ends through the watchdog: exit 2,
    NON_CODE_CHECK_TIMEOUT, no result file - never a pass, never a hang until the CI limit."""
    r = repo(tmp_path / "r", {"docs/a.md": "# A\n"})
    out = tmp_path / "o.json"
    code = ("import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import non_code_check as ncc\n"
            "ncc.TOTAL_TIME_BUDGET_S = 1.0\n"
            "ncc.WATCHDOG_GRACE_S = 1.0\n"
            "def hang(*a, **k):\n"
            "    while True:\n"
            "        pass\n"
            "ncc._classify = hang\n"
            "sys.exit(ncc.main(sys.argv[2:]))\n")
    t0 = time.monotonic()
    try:
        p = subprocess.run([sys.executable, "-c", code, str(r3.SCRIPTS_DIR), "--repo-root", str(r), "--out", str(out),
                            "--enable", "--operator-confirmation", "specification repository, reviewed"],
                           capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        pytest.fail("the watchdog did not end the hanging check")
    assert p.returncode == 2, (p.returncode, p.stderr[-800:])
    assert "NON_CODE_CHECK_TIMEOUT" in p.stderr, p.stderr[-800:]
    assert not out.exists()
    assert time.monotonic() - t0 < 60


def thumbs(streams: Optional[dict] = None, root_clsid: bytes = b"\x00" * 16) -> bytes:
    jpeg = b"\x0c\x00\x00\x00\x01\x00\x00\x00\x40\x00\x00\x00" + b"\xff\xd8\xff\xe0" + b"\x00" * 64 + b"\xff\xd9"
    return r3.cfb(streams if streams is not None else {"Catalog": b"\x10\x00\x07\x00", "1": jpeg, "2": jpeg},
                  root_clsid=root_clsid)


def ds_store(payload: bytes = b"", off: int = 0x800, off2: int = 0x800, extra_addr: Optional[int] = None,
             tail: bytes = b"") -> bytes:
    """A minimal Bud1 store: header (offset, size, offset copy), the root block at offset + 4 listing itself."""
    data = bytearray(0x804 + 0x800)
    data[0:8] = b"\x00\x00\x00\x01Bud1"
    struct.pack_into(">III", data, 8, off, 0x800, off2)
    addrs = [0x800 | 11] + ([extra_addr] if extra_addr is not None else [])
    struct.pack_into(">II", data, 0x804, len(addrs), 0)
    for i, a in enumerate(addrs):
        struct.pack_into(">I", data, 0x80C + 4 * i, a)
    data[0x900:0x900 + len(payload)] = payload
    return bytes(data) + tail


OS_META = {
    "thumbs_valid": ("img/Thumbs.db", thumbs(), "os_metadata"),
    "thumbs_catalog_only": ("img/Thumbs.db", thumbs({"Catalog": b"\x10\x00"}), "os_metadata"),
    "O1_word_as_thumbs": ("img/Thumbs.db", r3.word_doc(), SW),
    "O2_foreign_stream": ("img/Thumbs.db", thumbs({"Catalog": b"\x10\x00", "256_256": r3.PE}), SW),
    "thumbs_digit_stream_no_jpeg": ("img/Thumbs.db", thumbs({"Catalog": b"\x10\x00", "1": b"\x00" * 64}), SW),
    "N08_msi_with_thumbs_structure": ("img/Thumbs.db", thumbs(root_clsid=r3.MSI_CLSID), SW),
    "ds_store_valid": ("docs/.DS_Store", ds_store(), "os_metadata"),
    "N09_ds_store_valid_with_pe": ("docs/.DS_Store", ds_store(payload=r3.PE), SW),
    "ds_store_header_mismatch": ("docs/.DS_Store", ds_store(off2=0x400), SW),
    # a 2 MiB block that lies inside the file: only the block size rule catches it
    "ds_store_large_block": ("docs/.DS_Store", ds_store(extra_addr=0x1000 | 21, tail=b"\x00" * (2 * 1024 * 1024)), SW),
    # digit streams with JPEG starts but no Catalog / a foreign stream that starts like a JPEG: one rule each
    "thumbs_no_catalog": ("img/Thumbs.db", r3.cfb({"1": b"\x0c" + b"\x00" * 11 + b"\xff\xd8\xff\xe0" + b"\x00" * 32}),
                          SW),
    "thumbs_foreign_stream_with_jpeg": ("img/Thumbs.db", thumbs({"Catalog": b"\x10\x00",
                                                                  "payload": b"\xff\xd8\xff\xe0" + b"\x00" * 32}), SW),
    "ds_store_data_after_blocks": ("docs/.DS_Store", ds_store(tail=b"\x01" * 8192), SW),
}


@pytest.mark.parametrize("case", sorted(OS_META))
def test_review5_os_metadata_only_with_its_structure(tmp_path: Path, case: str) -> None:
    rel, data, expected = OS_META[case]
    r = repo(tmp_path / "r", {rel: data})
    res = ncc.check_tree(r, [])
    assert [(f["path"], f["class"]) for f in res["findings"]] == [(rel, expected)], (case, res["findings"])


def test_review5_os_metadata_text_promises_only_what_is_checked() -> None:
    why = ncc._ACCEPTABLE_WHY["os_metadata"]
    assert "no program" not in why and "not checked" in why, why


_PDF_BASE5 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"


def _pdf5(body: bytes) -> bytes:
    return b"%PDF-1.7\n" + _PDF_BASE5 + body + b"\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"


PDF_REF = {
    "V6_openaction_ref_uri": (_pdf5(b"7 0 obj << /OpenAction 5 0 R >> endobj\n5 0 obj << /S /URI /URI "
                                    b"(https://example.invalid) >> endobj\n"), True),
    "V7_openaction_ref_gotor_unc": (_pdf5(b"7 0 obj << /OpenAction 5 0 R >> endobj\n5 0 obj << /S /GoToR /F "
                                          b"(\\\\\\\\server\\\\share\\\\a.pdf) /D [0 /Fit] >> endobj\n"), True),
    "uri_unc_link_anywhere": (_pdf5(b"8 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI "
                                    b"(\\\\\\\\server\\\\share) >> >> endobj\n"), True),
    "uri_file_link_anywhere": (_pdf5(b"8 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI "
                                     b"(file:///c:/x.exe) >> >> endobj\n"), True),
    "openaction_ref_goto": (_pdf5(b"7 0 obj << /OpenAction 5 0 R >> endobj\n5 0 obj << /S /GoTo /D [3 0 R /Fit] >> "
                                  b"endobj\n"), False),
    "openaction_ref_dest": (_pdf5(b"7 0 obj << /OpenAction 5 0 R >> endobj\n5 0 obj [3 0 R /Fit] endobj\n"), False),
    "uri_https_link": (_pdf5(b"8 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI "
                             b"(https://example.invalid/spec) >> >> endobj\n"), False),
}


@pytest.mark.parametrize("case", sorted(PDF_REF))
def test_review5_pdf_actions_by_reference_like_inline(case: str) -> None:
    data, active = PDF_REF[case]
    assert bool(ncf._pdf_active(data)) is active, (case, ncf._pdf_active(data))
