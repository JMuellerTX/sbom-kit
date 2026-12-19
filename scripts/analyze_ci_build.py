"""Static CI/build analyzer and zero-config SBOM manifest builder."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import discover_environment  # noqa: E402
import scan_lfs_and_staging  # noqa: E402  (N-4: the one safe git call)
import recipe_static_to_cdx  # noqa: E402  (K1: the CMake reader of the static declarations; never executes anything)
import sbom_common as sbom_common_cargo  # noqa: E402  (Cargo recognition, decision 09.12.2026)
from sbom_common import (  # noqa: E402
    AUTO_GLOB_UNSAFE_PATH,
    AUTO_MANIFEST_INVENTED_PRODUCT_VALUES,
    baseline_exclude_paths,
    glob_unsafe_chars,
    glob_unsafe_line,
    glob_unsafe_shown,
    is_virtualenv_dir,
    load_toml,
    loads_tolerant_json,
    matches_any_glob,
    normalize_rel_path,
    resolve_version_from_file,
    SDK_CONTAINER_NAMES,
    discover_sdk_containers,
    version_from_pattern,
    utc_now_rfc9557,
    write_json_no_bom,
    write_text_no_bom,
)

SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".vs",
        "node_modules",
        ".venv",
        "__pycache__",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
    }
)

SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cpp", ".cc", ".h", ".hpp", ".cs", ".java", ".py", ".js", ".ts", ".go", ".rs"}
)
CPP_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hh", ".hxx"}
)

SAFE_STANDARD_DIRS: frozenset[str] = frozenset(
    {
        "src",
        "include",
        "inc",
        "app",
        "apps",
        "lib",
        "libs",
        "pkg",
        "pkgs",
        "cmd",
        "cmds",
        "internal",
        "api",
        "apis",
        "components",
        "component",
        "services",
        "service",
        "backend",
        "frontend",
        "modules",
        "module",
        "core",
        "common",
        "shared",
        "utils",
        "util",
        "helpers",
        "models",
        "controllers",
        "views",
        "handlers",
        "routes",
        "middleware",
        "schemas",
        "types",
        "config",
        "configs",
        "cli",
        "server",
        "client",
        "web",
        "ui",
        "pages",
        "hooks",
        "store",
        "domain",
        "infra",
        "adapters",
        "tools",
        "tests",
        "test",
        "testing",
        "spec",
        "specs",
        "benches",
        "bench",
        "testdata",
        "fixtures",
        "examples",
        "example",
        "samples",
        "sample",
        "docs",
        "doc",
        "scripts",
        ".sbom",
        ".github",
        ".gitlab",
        ".circleci",
        ".azure-pipelines",
        ".teamcity",
        "build",
        "dist",
        "out",
        "target",
        "bin",
        "obj",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "build_sbom",
        "sbom_out",
        "sbom_staging",
    }
)

PROJECT_BUILD_FILENAMES: frozenset[str] = frozenset(
    {
        "cmakelists.txt",
        "pom.xml",
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "cargo.toml",
        "go.mod",
        "makefile",
        "vcpkg.json",
        "conanfile.py",
        "conanfile.txt",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "build.xml",
        "packages.config",
    }
)

PROJECT_BUILD_SUFFIXES: frozenset[str] = frozenset(
    {".sln", ".vcxproj", ".csproj", ".fsproj", ".vbproj"}
)

# CR-A01: build systems the auto manifest used to miss (a source tree it did not understand was taken for
# unreferenced legacy code and excluded). Bazel file names are case-sensitive ("build" is often a shell script).
MESON_BUILD_FILENAMES: frozenset[str] = frozenset({"meson.build", "meson_options.txt", "meson.options"})
BAZEL_BUILD_FILENAMES: frozenset[str] = frozenset(
    {"BUILD", "BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel"}
)
UNREAL_MODULE_SUFFIX = ".build.cs"  # <Module>.Build.cs: the directory is one UnrealBuildTool module
UNREAL_TARGET_SUFFIX = ".target.cs"
UNREAL_DESCRIPTOR_SUFFIXES: frozenset[str] = frozenset({".uproject", ".uplugin"})

# Helper scripts: read by the audit only (audit_build_findings.py), the analysis parses CI entry points.
HELPER_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {".groovy", ".jenkinsfile", ".ps1", ".psm1", ".bat", ".cmd", ".sh"}
)

_GROOVY_TOKEN_RE = re.compile(
    r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*[\s\S]*?\*/|//[^\n]*)'
)
_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HASH_COMMENT_RE = re.compile(r"(?m)^\s*#.*$")

_LIBRARY_BLOCK_RE = re.compile(r"@Library\s*(?:\(([^)]*)\)|(['\"][^'\"]+['\"]))", re.DOTALL)
_QUOTED_STR_RE = re.compile(r"['\"]([^'\"]+)['\"]")
_AGENT_LABEL_RE = re.compile(r"\blabel\s+['\"]([^'\"]+)['\"]|\bnode\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")
_BUILDNODE_CALL_RE = re.compile(r"\bbuildnode\s*\(([^)]+)\)")
_STRING_PARAM_BLOCK_RE = re.compile(r"\bstring\s*\(([^)]+)\)", re.DOTALL)
_CHOICE_PARAM_BLOCK_RE = re.compile(r"\bchoice\s*\(([^)]+)\)", re.DOTALL)
_PARAM_NODE_NAME_RE = re.compile(r"\bname\s*:\s*['\"][^'\"]*(?:Node|Label|Agent)[^'\"]*['\"]", re.IGNORECASE)
_PARAM_DEFAULT_VAL_RE = re.compile(r"\bdefaultValue\s*:\s*['\"]([^'\"]+)['\"]")
_PARAM_CHOICES_RE = re.compile(r"\bchoices\s*:\s*(\[[^\]]+\]|['\"][^'\"]+['\"])")
_IMPLICIT_FRAMEWORK_CLASS_RE = re.compile(r"\bnew\s+([A-Za-z_][\w.]+\.[A-Za-z_]\w*)\s*\(")
_IMPLICIT_DSL_GLOBAL_RE = re.compile(
    r"\b(buildnode|prebuild|prepackage|packaging|delivery|buildKPIs|signing\.\w+|buildProfile\.\w+|swid)\b"
)
# CR-A10: a step name, not the end of a file name or path ('tools/install.bat', "run-sh'")
_SHELL_CALL_RE = re.compile(r"(?<![\w./\\$-])(powershell|pwsh|bat|sh)\b(?=\s*(?:\(|\{|['\"]{1,3}))")
_WHEN_BLOCK_RE = re.compile(r"\bwhen\s*\{([^}]*)\}", re.DOTALL)
_WHEN_BRANCH_RE = re.compile(r"\b(branch|tag)\s+['\"]([^'\"]+)['\"]")
_CRED_ID_RE = re.compile(
    r"credentialsId\s*[:=]\s*['\"]([^'\"]+)['\"]|\bcredentials\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"
)
_PUBLISH_CALL_RE = re.compile(
    r"\b(archiveArtifacts|rtUpload|uploadToArtifactory|publishBuildInfo|rtPublishBuildInfo|artifactoryUpload)\b"
    r"|\bjf(?:rog)?\s+rt\s+u(?:pload)?\b"
)
_SIGNING_HOOK_RE = re.compile(r"\b(cosign|signtool|orbit)\b|\bsigning\s*\(", re.IGNORECASE)
_SCANNER_CALL_RE = re.compile(
    r"\b(grype|syft|trivy|cdxgen|blackduck|protex|synopsys[-_]?detect)\b"
    r"|\bjf\s+(?:audit|bs|build-scan)\b"
    r"|\bdetect\.(?:sh|ps1|jar)\b"
    r"|\bdetect\b(?=\s+--|\s*\()",
    re.IGNORECASE,
)
_COVERITY_DSL_RE = re.compile(r"\benableCoverity\b(?!\s*:\s*false\b)")
_BULLSEYE_DSL_RE = re.compile(r"\b(?:enableBullseye|bullseyeCovFile)\b(?!\s*:\s*(?:false|''|\"\")\b)")
_ORBIT_DEP_CALL_RE = re.compile(r"\b(addOrbitPackage|addOrbitBuild|addOrbit|addArtifactory|addGIT|addECM)\b")
_DIRECT_DOWNLOAD_RE = re.compile(
    r"\b(downloadFile)\s*\(|\b(Invoke-WebRequest|WebClient)\b|\b(curl)\s+",
    re.IGNORECASE,
)
_BOM_API_QUERY_RE = re.compile(
    r"\b(BuildDependencyTable|UpstreamOrbitDependencies)\b|(/v1/api/Bom/)",
    re.IGNORECASE,
)
_ANT_CMD_RE = re.compile(
    r"(?i)\bant\.bat\b|\bant(?:\.exe)?\b(?=\s+(?:-f\b|-buildfile\b|-D\S+|\w+)|\s*$|\s*['\"])"
)
_NUGET_RESTORE_RE = re.compile(
    r"(?i)\b(?:nuget\s+restore|dotnet\s+restore|msbuild[^\n]*?(?:/t:|/target:|-t:|-target:)restore)\b"
)

_ARCHIVE_ARTIFACTS_RE = re.compile(
    r"archiveArtifacts\s*(?:\(\s*)?(?:artifacts\s*:\s*)?['\"]([^'\"]+)['\"]"
)
_JF_UPLOAD_RE = re.compile(r"\bjf(?:rog)?\s+rt\s+u(?:pload)?\s+['\"]?([^\s'\"]+)['\"]?")
_RT_UPLOAD_PAT_RE = re.compile(r"rtUpload[\s\S]{0,300}?pattern\s*:\s*['\"]([^'\"]+)['\"]")
_OUTDIR_XML_RE = re.compile(r"<OutDir[^>]*>([^<]+)</OutDir>", re.IGNORECASE)
_OUTDIR_CLI_RE = re.compile(r"/p:OutDir=['\"]?([^\s'\"]+)['\"]?", re.IGNORECASE)
_DOTNET_PUB_RE = re.compile(r"\bdotnet\s+publish\b[^\n]*?(?:-o|--output)\s+['\"]?([^\s'\"]+)['\"]?")
_READFILE_RE = re.compile(r"\breadFile\s*(?:\(\s*)?(?:file\s*:\s*)?['\"]([^'\"]+)['\"]")

_VS_PATH_YEAR_RE = re.compile(r"Visual\s*Studio[\\/\s]+(2019|2022|2026)|\bvs(2019|2022|2026)\b", re.IGNORECASE)
_SLN_VS_VER_RE = re.compile(r"(?:#\s*Visual Studio Version\s+|VisualStudioVersion\s*=\s*)(\d+)")
_TOOLSET_XML_RE = re.compile(r"<PlatformToolset[^>]*>([^<]+)</PlatformToolset>", re.IGNORECASE)
_TOOLSET_FLAG_RE = re.compile(
    r"(?:PlatformToolset\s*[=:]|\s-T\s+)['\"]?(v1[0-9]{2})['\"]?|\b(v14[0-9])\b"
)
_CONAN_PROFILE_RE = re.compile(
    r"(?:-pr:h|-pr:b|--profile:host|--profile:build|-pr|--profile)[=\s]+['\"]?([^\s'\"`]+)['\"]?"
)
_VS_DEV_SCRIPT_RE = re.compile(r"\b(VsDevCmd\.bat|vcvars(?:64|32|all)\.bat)\b", re.IGNORECASE)
_WIN_SDK_RE = re.compile(r"<WindowsTargetPlatformVersion[^>]*>([^<]+)</WindowsTargetPlatformVersion>", re.IGNORECASE)
_CMAKE_GEN_RE = re.compile(r"\bcmake\b[^\n]*?-G\s+['\"]([^'\"]+)['\"]")


def _unique_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        val = item.strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _strip_c_comments(text: str) -> str:
    """Strip /* ... */ and // ... comments while keeping string literals intact."""
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith("/*") or tok.startswith("//"):
            return " "
        return tok

    return _GROOVY_TOKEN_RE.sub(_repl, text)


def _strip_yaml_comments(text: str) -> str:
    """Strip YAML # comments outside of single/double quoted strings."""
    out_lines: list[str] = []
    for line in text.splitlines():
        in_sq = False
        in_dq = False
        cut_idx: int | None = None
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_dq:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_dq = False
            elif in_sq:
                if ch == "'" and i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                if ch == "'":
                    in_sq = False
            else:
                if ch == '"':
                    in_dq = True
                elif ch == "'":
                    in_sq = True
                elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                    cut_idx = i
                    break
            i += 1
        out_lines.append(line[:cut_idx] if cut_idx is not None else line)
    return "\n".join(out_lines)


def _strip_comments_for_kind(text: str, rel_path: str) -> str:
    lower = rel_path.lower()
    if lower.endswith((".vcxproj", ".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".xml")):
        return _XML_COMMENT_RE.sub(" ", text)
    if lower.endswith((".yml", ".yaml")):
        return _strip_yaml_comments(text)
    if (
        lower.endswith((".ps1", ".sh", ".py", ".txt", ".cmake", ".bzl", ".bazel"))
        or Path(lower).name in {"cmakelists.txt", "makefile", "gnumakefile", "meson.build", "meson.options"}
        or Path(rel_path).name in BAZEL_BUILD_FILENAMES
    ):
        return _HASH_COMMENT_RE.sub("", text)
    return _strip_c_comments(text)


_GHA_WORKFLOW_RE = re.compile(r"^(?:.*/)?\.github/workflows/[^/]+\.ya?ml$")
# CR-A04: '.gitlab/**' and '.azure-pipelines/**' (include/template files usually live one level deeper)
_GITLAB_EXTRA_RE = re.compile(r"^(?:.*/)?\.gitlab/.+\.ya?ml$")
_AZURE_DIR_RE = re.compile(r"^(?:.*/)?\.azure-pipelines/.+\.ya?ml$")
_CIRCLECI_RE = re.compile(r"^(?:.*/)?\.circleci/[^/]+\.ya?ml$")
_TEAMCITY_RE = re.compile(r"^(?:.*/)?\.teamcity/.+\.(?:kts|xml|ya?ml)$")


def _is_ci_file(rel_path: str) -> bool:
    norm = normalize_rel_path(rel_path, reject_traversal=False)
    lower = norm.lower()
    name = Path(norm).name.lower()
    if name.startswith("jenkinsfile") or name.endswith(".jenkinsfile") or name.endswith(".groovy"):
        return True
    if name.startswith("build") and (name.endswith(".ps1") or name.endswith(".sh") or name.endswith(".bat")):
        return True
    if name in {"makefile", "gnumakefile"}:
        return True
    if _GHA_WORKFLOW_RE.match(lower):
        return True
    if name in {".gitlab-ci.yml", ".gitlab-ci.yaml"} or _GITLAB_EXTRA_RE.match(lower):
        return True
    if name in {"azure-pipelines.yml", "azure-pipelines.yaml"} or _AZURE_DIR_RE.match(lower):
        return True
    if _CIRCLECI_RE.match(lower):
        return True
    if name in {"bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"}:
        return True
    if _TEAMCITY_RE.match(lower):
        return True
    return False


_GROOVY_SOURCE_RE = re.compile(r"(?:^|/)src/[^/]+/groovy/")
_GTEST_REF_RE = re.compile(r"\b(?:googletest|gtest|gmock|gtest_main|GTest)\b", re.IGNORECASE)


def _is_foreign_ci_file(rel_path: str) -> bool:
    """CR-A09: CI-like file that is not CI of this repository: below a vendor directory (third_party, vendor,
    external, ...: discover_environment.VENDOR_DIR_RE) or node_modules, or a .groovy file in a Groovy source tree."""
    norm = normalize_rel_path(rel_path, reject_traversal=False)
    parts = PurePosixPath(norm).parts[:-1]
    if any(p.lower() == "node_modules" or discover_environment.VENDOR_DIR_RE.match(p) for p in parts):
        return True
    return norm.lower().endswith(".groovy") and bool(_GROOVY_SOURCE_RE.search(norm.lower()))


def _is_build_config_file(rel_path: str) -> bool:
    return _build_system_of_file(rel_path) is not None


# (system, C/C++-capable). A C/C++-capable build system at the repository root "governs" the C/C++ sources:
# only then may a directory it does not reference be called unreferenced (and excluded for review).
_BUILD_SYSTEM_CPP: dict[str, bool] = {
    "cmake": True,
    "make": True,
    "msbuild": True,
    "meson": True,
    "bazel": True,
    "unreal": True,
    "dotnet": False,
    "maven": False,
    "gradle": False,
    "ant": False,
    "npm": False,
    "python": False,
    "cargo": False,
    "go": False,
    "conan": False,
    "vcpkg": False,
    "nuget": False,
}


def _build_system_of_file(rel_path: str) -> str | None:
    """Build system a build configuration file belongs to, or None (not a build configuration file)."""
    raw_name = Path(rel_path).name
    name = raw_name.lower()
    suffix = Path(rel_path).suffix.lower()
    if name == "cmakelists.txt" or name.endswith(".cmake"):
        return "cmake"
    if name in {"makefile", "gnumakefile"}:
        return "make"
    if suffix in {".sln", ".vcxproj"} or name in {"directory.build.props", "directory.build.targets"}:
        return "msbuild"
    if name in MESON_BUILD_FILENAMES:
        return "meson"
    if raw_name in BAZEL_BUILD_FILENAMES or suffix == ".bzl":
        return "bazel"
    if suffix in UNREAL_DESCRIPTOR_SUFFIXES or name.endswith((UNREAL_MODULE_SUFFIX, UNREAL_TARGET_SUFFIX)):
        return "unreal"
    if suffix in {".csproj", ".fsproj", ".vbproj"}:
        return "dotnet"
    if name == "pom.xml":
        return "maven"
    if name.startswith(("build.gradle", "settings.gradle")):
        return "gradle"
    if name == "build.xml":
        return "ant"
    if name == "package.json":
        return "npm"
    if name in {"pyproject.toml", "setup.py", "setup.cfg"}:
        return "python"
    if name == "cargo.toml":
        return "cargo"
    if name == "go.mod":
        return "go"
    if name in {"conanfile.py", "conanfile.txt"}:
        return "conan"
    if name == "vcpkg.json":
        return "vcpkg"
    if name == "packages.config":
        return "nuget"
    return None


def _is_build_root_marker(rel_path: str) -> bool:
    """A file that makes its directory (and everything below) one build unit of a recognized build system."""
    raw_name = Path(rel_path).name
    name = raw_name.lower()
    suffix = Path(rel_path).suffix.lower()
    if name in PROJECT_BUILD_FILENAMES or suffix in PROJECT_BUILD_SUFFIXES:
        return True
    if name == "meson.build" or raw_name in BAZEL_BUILD_FILENAMES or name == "gnumakefile":
        return True
    # *.uproject: an Unreal project; <Module>.Build.cs: one module. *.Target.cs is no marker (it sits in Source/,
    # next to directories that are not modules).
    return suffix == ".uproject" or name.endswith(UNREAL_MODULE_SUFFIX)


def _is_governing_root_marker(rel_path: str) -> bool:
    """Root-level file of a C/C++-capable build system that has to name every C/C++ directory it builds."""
    raw_name = Path(rel_path).name
    name = raw_name.lower()
    suffix = Path(rel_path).suffix.lower()
    return (
        name in {"cmakelists.txt", "makefile", "gnumakefile", "meson.build"}
        or suffix in {".sln", ".vcxproj", ".uproject"}
        or raw_name in BAZEL_BUILD_FILENAMES
    )


def classify_ci_build_file(rel_path: str) -> str | None:
    """The one list of CI/build files for analyze_ci_build.py and audit_build_findings.py (CR-A04).

    "ci": CI entry point (parsed by the analysis), "build": build configuration (read by the analysis),
    "script": helper script (audited only), None: neither.
    """
    if _is_ci_file(rel_path):
        # CR-A09: a vendored project's CI (third_party/zlib/.github/...) and a Groovy source file of the product
        # (src/main/groovy/...) are no CI of this repository; they are still audited as helper scripts
        return "script" if _is_foreign_ci_file(rel_path) else "ci"
    if _is_build_config_file(rel_path):
        return "build"
    if Path(rel_path).suffix.lower() in HELPER_SCRIPT_SUFFIXES:
        return "script"
    return None


def _classify_ci_kind(rel_path: str, text_no_comments: str) -> str:
    lower = normalize_rel_path(rel_path, reject_traversal=False).lower()
    name = Path(lower).name
    if _GHA_WORKFLOW_RE.match(lower):
        return "github_actions"
    if name in {".gitlab-ci.yml", ".gitlab-ci.yaml"} or _GITLAB_EXTRA_RE.match(lower):
        return "gitlab_ci"
    if name in {"azure-pipelines.yml", "azure-pipelines.yaml"} or _AZURE_DIR_RE.match(lower):
        return "azure_devops"
    if _CIRCLECI_RE.match(lower):
        return "circleci"
    if name in {"bitbucket-pipelines.yml", "bitbucket-pipelines.yaml"}:
        return "bitbucket_pipelines"
    if _TEAMCITY_RE.match(lower):
        return "teamcity_kts" if name.endswith(".kts") else "teamcity"
    if name.endswith(".ps1"):
        return "powershell_build"
    if name.endswith(".sh"):
        return "shell_build"
    if name.endswith(".bat"):
        return "batch_build"
    if name in {"makefile", "gnumakefile"}:
        return "makefile"
    if re.search(r"\bpipeline\s*\{", text_no_comments):
        return "jenkins_declarative"
    return "jenkins_scripted"


def _ci_provider_for_kind(kind: str) -> str | None:
    mapping = {
        "github_actions": "github_actions",
        "gitlab_ci": "gitlab",
        "azure_devops": "azure_devops",
        "circleci": "circleci",
        "bitbucket_pipelines": "bitbucket",
        "teamcity_kts": "teamcity",
        "teamcity": "teamcity",
        "jenkins_declarative": "jenkins",
        "jenkins_scripted": "jenkins",
    }
    return mapping.get(kind)


def _skip_groovy_string(text: str, pos: int) -> int:
    """If text[pos] starts a Groovy quoted string, return the index immediately after it."""
    n = len(text)
    if text[pos : pos + 3] in ('"""', "'''"):
        quote = text[pos : pos + 3]
        i = pos + 3
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i : i + 3] == quote:
                return i + 3
            i += 1
        return n
    quote_ch = text[pos]
    i = pos + 1
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if text[i] == quote_ch:
            return i + 1
        i += 1
    return n


def _extract_balanced_delimited(text: str, start_pattern: str, open_ch: str, close_ch: str) -> list[str]:
    """Extract inner bodies of delimited blocks/calls matching start_pattern + open_ch."""
    bodies: list[str] = []
    n = len(text)
    for m in re.finditer(start_pattern, text):
        idx = m.end() - 1
        if idx < 0 or text[idx] != open_ch:
            continue
        depth = 1
        i = idx + 1
        while i < n and depth > 0:
            ch = text[i]
            if ch in ('"', "'"):
                i = _skip_groovy_string(text, i)
                continue
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    bodies.append(text[idx + 1 : i])
                    break
            i += 1
    return bodies


def _extract_balanced_blocks(text: str, keyword: str) -> list[str]:
    return _extract_balanced_delimited(text, rf"(?<!\.)\b{re.escape(keyword)}\s*\{{", "{", "}")


def _extract_balanced_calls(text: str, func_name: str) -> list[str]:
    return _extract_balanced_delimited(text, rf"(?<!\.)\b{re.escape(func_name)}\s*\(", "(", ")")


_AGENT_INNER_LABEL_RE = re.compile(r"\blabel\s*(?:\(\s*|\s*:\s*|\s+)(['\"])([^'\"]+)\1")
_BUILDNODE_KEYVAL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*:\s*(['\"])([^'\"]+)\2")
_ALLOWED_NODE_MAP_KEYS = frozenset({"label", "node", "agent", "nodelabel"})
_YAML_CI_KINDS = frozenset({"github_actions", "gitlab_ci", "azure_devops", "circleci", "bitbucket_pipelines"})

_BUILD_CMD_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:npm|yarn|pnpm)\s+(?:ci|install|run\s+build|build)\b"), "build"),
    (re.compile(r"\b(?:npm|yarn|pnpm)\s+(?:test|run\s+test)\b"), "test"),
    (re.compile(r"\b(?:pip|pip3)\s+install\b|\bpoetry\s+(?:install|build)\b|\buv\s+(?:sync|build)\b|\bpython3?\s+-m\s+build\b"), "build"),
    (re.compile(r"\bpytest\b|\bpython3?\s+-m\s+(?:pytest|unittest)\b|\btox\b"), "test"),
    (re.compile(r"\bgo\s+(?:build|install|generate)\b"), "build"),
    (re.compile(r"\bgo\s+(?:test|vet)\b"), "test"),
    (re.compile(r"\bcargo\s+(?:build|check|package)\b"), "build"),
    (re.compile(r"\bcargo\s+(?:test|clippy)\b"), "test"),
    (re.compile(r"\bdotnet\s+(?:restore|build|publish|pack)\b|\bmsbuild\b|\bnuget\s+restore\b"), "build"),
    (re.compile(r"\bdotnet\s+test\b"), "test"),
    (re.compile(r"\bmvn\s+(?:package|install|compile|verify|build)\b|\b(?:\./)?gradlew?\s+(?:build|assemble|jar)\b|\bant\b"), "build"),
    (re.compile(r"\bmvn\s+test\b|\b(?:\./)?gradlew?\s+test\b"), "test"),
    (re.compile(r"\bcmake\b|\bconan\s+(?:install|build|create)\b|\bvcpkg\s+install\b|\b(?:make|ninja|meson)\b"), "build"),
    (re.compile(r"\bctest\b"), "test"),
)


def _extract_agent_labels(cleaned: str) -> list[str]:
    agent_labels: list[str] = []
    param_defaults: dict[str, list[str]] = {}

    for sm_body in _extract_balanced_calls(cleaned, "string"):
        if _PARAM_NODE_NAME_RE.search(sm_body):
            nm = re.search(r"\bname\s*:\s*['\"]([^'\"]+)['\"]", sm_body)
            dm = _PARAM_DEFAULT_VAL_RE.search(sm_body)
            if dm and dm.group(1).strip():
                val = dm.group(1).strip()
                if "${" not in val:
                    agent_labels.append(val)
                    if nm:
                        param_defaults.setdefault(nm.group(1), []).append(val)

    for cm_body in _extract_balanced_calls(cleaned, "choice"):
        if _PARAM_NODE_NAME_RE.search(cm_body):
            nm = re.search(r"\bname\s*:\s*['\"]([^'\"]+)['\"]", cm_body)
            chm = _PARAM_CHOICES_RE.search(cm_body)
            if chm:
                choices_raw = chm.group(1).strip()
                extracted_choices: list[str] = []
                if choices_raw.startswith("["):
                    extracted_choices.extend(_QUOTED_STR_RE.findall(choices_raw))
                else:
                    unquoted = choices_raw[1:-1]
                    for part in re.split(r"[\r\n,]+", unquoted):
                        if part.strip():
                            extracted_choices.append(part.strip())
                for ch_val in extracted_choices:
                    if "${" not in ch_val:
                        agent_labels.append(ch_val)
                        if nm:
                            param_defaults.setdefault(nm.group(1), []).append(ch_val)

    # 1. Declarative `agent { label '...' }` or `agent { node { label '...' } }`
    for agent_body in _extract_balanced_blocks(cleaned, "agent"):
        for lm in _AGENT_INNER_LABEL_RE.finditer(agent_body):
            lbl = lm.group(2).strip()
            if lbl and "${" not in lbl:
                agent_labels.append(lbl)

    # 2. Scripted `node('...')` / `node(label: '...')`
    for node_body in _extract_balanced_calls(cleaned, "node"):
        inner = node_body.strip()
        if not inner:
            continue
        kv_matches = list(_BUILDNODE_KEYVAL_RE.finditer(inner))
        if kv_matches:
            for kvm in kv_matches:
                if kvm.group(1).lower() in _ALLOWED_NODE_MAP_KEYS:
                    val = kvm.group(3).strip()
                    if val and "${" not in val:
                        agent_labels.append(val)
        else:
            sm = re.fullmatch(r"(['\"])([^'\"]+)\1", inner)
            if sm and "${" not in sm.group(2):
                agent_labels.append(sm.group(2).strip())

    # 3. Framework `buildnode(...)`
    for inner_raw in _extract_balanced_calls(cleaned, "buildnode"):
        inner = inner_raw.strip()
        if not inner:
            continue
        kv_matches = list(_BUILDNODE_KEYVAL_RE.finditer(inner))
        if kv_matches:
            for kvm in kv_matches:
                if kvm.group(1).lower() in _ALLOWED_NODE_MAP_KEYS:
                    val = kvm.group(3).strip()
                    if val and "${" not in val:
                        agent_labels.append(val)
        else:
            first_arg = inner.split(",", 1)[0].strip()
            sm = re.fullmatch(r"(['\"])([^'\"]+)\1", first_arg)
            if sm:
                val = sm.group(2).strip()
                if val and "${" not in val:
                    agent_labels.append(val)
            else:
                param_refs = re.findall(r"\bparams\.([A-Za-z_]\w*)", inner)
                if param_refs:
                    for pref in param_refs:
                        if pref not in param_defaults:
                            agent_labels.append(f"params.{pref}")
                elif re.fullmatch(r"[A-Za-z_][\w.]*", inner):
                    agent_labels.append(inner)

    return agent_labels


def _extract_commands_and_ecosystems(text: str) -> tuple[list[str], list[str], list[str]]:
    build_cmds: list[str] = []
    test_cmds: list[str] = []
    ecos: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        for pat, role in _BUILD_CMD_PATTERNS:
            for m in pat.finditer(stripped):
                snippet = re.sub(r"\s+", " ", m.group(0).strip())
                if role == "test":
                    test_cmds.append(snippet)
                else:
                    build_cmds.append(snippet)

    lower = text.lower()
    eco_checks: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("js_npm", re.compile(r"actions/setup-node|\b(?:npm|yarn|pnpm)\s+(?:ci|install|build|test)\b|\bnode:\d+")),
        ("python", re.compile(r"actions/setup-python|\b(?:pip3?|poetry|uv|pytest)\b|\bpython:\d+|\bpython\s+-m\s+(?:pip|pytest|unittest|build)\b")),
        ("go", re.compile(r"actions/setup-go|\bgo\s+(?:build|test|vet|mod)\b|\bgolang:\d+")),
        ("rust", re.compile(r"dtolnay/rust-toolchain|actions-rs/toolchain|\bcargo\s+(?:build|test|clippy|check)\b|\brust:\d+")),
        ("dotnet", re.compile(r"actions/setup-dotnet|\bdotnet\s+(?:restore|build|test|publish|pack)\b|mcr\.microsoft\.com/dotnet")),
        ("cpp_msbuild", re.compile(r"microsoft/setup-msbuild|ilammy/msvc-dev-cmd|\bmsbuild\b|\bvsdevcmd\.bat\b")),
        ("cpp_cmake", re.compile(r"\bcmake\b")),
        ("cpp_conan", re.compile(r"\bconan\b")),
        ("cpp_vcpkg", re.compile(r"\bvcpkg\b")),
        ("java_maven", re.compile(r"\bmvn\b|\bmaven:\d+")),
        ("java_gradle", re.compile(r"\b(?:\./)?gradlew?\b|\bgradle:\d+")),
    )
    for eco_id, pat in eco_checks:
        if pat.search(lower):
            ecos.append(eco_id)

    return _unique_preserve(build_cmds), _unique_preserve(test_cmds), _unique_preserve(ecos)


def _strip_yaml_scalar(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == s[-1] == '"') or (s[0] == s[-1] == "'")):
        return s[1:-1].strip()
    return s


def _parse_yaml_ci_file(rel_path: str, kind: str, cleaned: str) -> dict[str, Any]:
    runners: list[str] = []
    triggers: list[str] = []
    shells: list[str] = []
    publish_calls: list[str] = []
    signing_hooks: list[str] = []
    scanner_calls: list[str] = []
    cred_ids: list[str] = []
    branch_conditions: list[str] = []
    not_followed: list[str] = []

    lines = cleaned.splitlines()
    n = len(lines)
    i = 0
    while i < n:
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))

        # Extract runners / vmImage / image
        m_runson = re.match(r"^\s*runs-on\s*:\s*(.*)$", line)
        if m_runson:
            val = m_runson.group(1).strip()
            if val.startswith("[") and val.endswith("]"):
                for item in val[1:-1].split(","):
                    tok = _strip_yaml_scalar(item)
                    if tok and "${{" not in tok:
                        runners.append(tok)
            elif val:
                tok = _strip_yaml_scalar(val)
                if tok and "${{" not in tok:
                    runners.append(tok)
            else:
                j = i + 1
                while j < n:
                    nxt = lines[j]
                    if not nxt.strip():
                        j += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent <= indent:
                        break
                    lm = re.match(r"^\s*-\s+(.+)$", nxt)
                    if lm:
                        tok = _strip_yaml_scalar(lm.group(1))
                        if tok and "${{" not in tok:
                            runners.append(tok)
                    j += 1

        m_vm = re.match(r"^\s*vmImage\s*:\s*(.+)$", line)
        if m_vm:
            tok = _strip_yaml_scalar(m_vm.group(1))
            if tok and "$(" not in tok and "${{" not in tok:
                runners.append(tok)

        m_img = re.match(r"^\s*(?:-\s+)?image\s*:\s*(.+)$", line)
        if m_img:
            tok = _strip_yaml_scalar(m_img.group(1))
            if tok and not tok.startswith("{") and "${{" not in tok:
                runners.append(tok)

        m_img_name = re.match(r"^\s*name\s*:\s*(.+)$", line)
        if m_img_name and i > 0 and re.match(r"^\s*(?:image|pool)\s*:\s*$", lines[i - 1]):
            tok = _strip_yaml_scalar(m_img_name.group(1))
            if tok and "${{" not in tok:
                runners.append(tok)

        # Matrix OS candidates when runs-on uses ${{ matrix.os }}
        m_matrix_os = re.match(r"^\s*(?:os|runner|platform)\s*:\s*\[([^\]]+)\]\s*$", line)
        if m_matrix_os:
            for item in m_matrix_os.group(1).split(","):
                tok = _strip_yaml_scalar(item)
                if tok and "${{" not in tok:
                    runners.append(tok)
        # CR-A11: the same list in block style ("os:" and one "- windows-2022" per line)
        if re.match(r"^\s*(?:os|runner|platform)\s*:\s*$", line):
            runners.extend(_yaml_block_list(lines, i, indent))

        # GitLab tags (block style and, CR-A11, flow style "tags: [windows, vs2022]")
        if kind == "gitlab_ci" and re.match(r"^\s*tags\s*:\s*$", line):
            runners.extend(_yaml_block_list(lines, i, indent))
        m_tags_flow = re.match(r"^\s*tags\s*:\s*\[([^\]]*)\]\s*$", line) if kind == "gitlab_ci" else None
        if m_tags_flow:
            for item in m_tags_flow.group(1).split(","):
                tok = _strip_yaml_scalar(item)
                if tok and "$" not in tok:
                    runners.append(tok)

        # CR-A11: what this file pulls in from elsewhere and the analysis does not read (named, not guessed)
        if kind == "gitlab_ci" and indent == 0 and re.match(r"^include\s*:", stripped):
            not_followed.extend(_gitlab_includes(lines, i))
        if kind == "github_actions":
            m_reuse = re.match(r"^\s*uses\s*:\s*(.+)$", line)
            if m_reuse:
                target = _strip_yaml_scalar(m_reuse.group(1))
                if ".github/workflows/" in target and not target.startswith("./"):
                    not_followed.append(f"reusable workflow {target}")

        # Triggers
        if kind == "github_actions" and indent == 0 and re.match(r"^['\"]?on['\"]?\s*:\s*(.*)$", stripped):
            rest = re.match(r"^['\"]?on['\"]?\s*:\s*(.*)$", stripped).group(1).strip()  # type: ignore[union-attr]
            if rest.startswith("[") and rest.endswith("]"):
                for item in rest[1:-1].split(","):
                    t = _strip_yaml_scalar(item)
                    if t:
                        triggers.append(t)
            elif rest:
                triggers.append(_strip_yaml_scalar(rest))
            else:
                j = i + 1
                sub_indent: int | None = None
                while j < n:
                    nxt = lines[j]
                    if not nxt.strip():
                        j += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent == 0:
                        break
                    if sub_indent is None:
                        sub_indent = nxt_indent
                    if nxt_indent == sub_indent:
                        km = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:", nxt)
                        if km:
                            triggers.append(km.group(1))
                    j += 1
        elif kind == "azure_devops" and indent == 0 and re.match(r"^(trigger|pr|schedules)\s*:", stripped):
            triggers.append(stripped.split(":", 1)[0])
        elif kind == "gitlab_ci" and re.match(r"^\s*(workflow|rules|only|except)\s*:", line):
            triggers.append(stripped.split(":", 1)[0])
        elif kind == "circleci" and indent == 0 and re.match(r"^workflows\s*:", stripped):
            triggers.append("workflows")
        elif kind == "bitbucket_pipelines" and re.match(r"^\s*(default|branches|pull-requests|tags)\s*:", line):
            triggers.append(stripped.split(":", 1)[0])

        # Shells
        m_shell = re.match(r"^\s*shell\s*:\s*(.+)$", line)
        if m_shell:
            sh_tok = _strip_yaml_scalar(m_shell.group(1)).lower()
            if sh_tok in {"bash", "sh", "zsh"}:
                shells.append("sh")
            elif sh_tok in {"pwsh", "powershell"}:
                shells.append(sh_tok)
            elif sh_tok == "cmd":
                shells.append("bat")
        if re.match(r"^\s*-\s*(powershell|pwsh)\s*:", line, re.IGNORECASE):
            shells.append("powershell")
        elif re.match(r"^\s*-\s*(bash|script)\s*:", line, re.IGNORECASE):
            shells.append("sh")

        # Uses actions / tasks
        m_uses = re.match(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$", line)
        if m_uses:
            act = _strip_yaml_scalar(m_uses.group(1)).lower()
            if "anchore/scan-action" in act:
                scanner_calls.append("grype")
            elif "anchore/sbom-action" in act:
                scanner_calls.append("syft")
            elif "trivy-action" in act:
                scanner_calls.append("trivy")
            elif "cosign" in act:
                signing_hooks.append("cosign")
            elif "upload-artifact" in act:
                publish_calls.append("upload-artifact")

        m_task = re.match(r"^\s*(?:-\s+)?task\s*:\s*(.+)$", line)
        if m_task:
            task_name = _strip_yaml_scalar(m_task.group(1))
            if "PublishBuildArtifacts" in task_name or "PublishPipelineArtifact" in task_name:
                publish_calls.append(task_name.split("@", 1)[0])

        # Secrets / credentials references
        for sec_m in re.finditer(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)", line):
            cred_ids.append(sec_m.group(1))

        # Branches in YAML triggers
        m_br = re.match(r"^\s*branches\s*:\s*\[([^\]]+)\]", line)
        if m_br:
            for item in m_br.group(1).split(","):
                b = _strip_yaml_scalar(item)
                if b:
                    branch_conditions.append(f"branch:{b}")

        i += 1

    # Infer default shell if run:/script: is present without explicit shell:
    if not shells and re.search(r"^\s*(?:run|script)\s*:", cleaned, re.MULTILINE):
        has_win_runner = any(
            re.search(r"(?:^|[^a-z0-9])win(?:dows|32|64)?(?:[^a-z0-9]|$)", r.lower())
            for r in runners
        )
        shells.append("powershell" if has_win_runner else "sh")

    for scm in _SCANNER_CALL_RE.finditer(cleaned):
        raw_call = re.sub(r"\s+", " ", scm.group(0).strip().lower())
        if raw_call.startswith("detect.") or raw_call == "detect" or "synopsys" in raw_call:
            scanner_calls.append("detect")
        else:
            scanner_calls.append(raw_call)
    for sm in _SIGNING_HOOK_RE.finditer(cleaned):
        tok = sm.group(1)
        if tok:
            signing_hooks.append(tok.lower())
    for pm in _PUBLISH_CALL_RE.finditer(cleaned):
        publish_calls.append(pm.group(1) or "jf rt u")

    build_cmds, test_cmds, ci_ecos = _extract_commands_and_ecosystems(cleaned)
    unique_runners = _unique_preserve(runners)

    return {
        "path": rel_path,
        "kind": kind,
        "provider": _ci_provider_for_kind(kind),
        "shared_libraries": [],
        "implicit_framework_classes": [],
        "implicit_dsl_globals": [],
        "agent_labels": unique_runners,
        "runners": unique_runners,
        "triggers": _unique_preserve(triggers),
        "shells": _unique_preserve(shells),
        "build_commands": build_cmds,
        "test_commands": test_cmds,
        "ci_ecosystems": ci_ecos,
        "branch_conditions": _unique_preserve(branch_conditions),
        "credentials_ids": _unique_preserve(cred_ids),
        "publish_calls": _unique_preserve(publish_calls),
        "signing_hooks": _unique_preserve(signing_hooks),
        "scanner_calls": _unique_preserve(scanner_calls),
        "orbit_dependency_calls": [],
        "direct_downloads": [m.group(1) or m.group(2) or m.group(3) for m in _DIRECT_DOWNLOAD_RE.finditer(cleaned) if (m.group(1) or m.group(2) or m.group(3))],
        "bom_api_queries": [],
        "not_followed": _unique_preserve(not_followed),
    }


def _yaml_block_list(lines: list[str], i: int, indent: int) -> list[str]:
    """The '- item' scalars of a block-style YAML list below line i (deeper indented than ``indent``)."""
    items: list[str] = []
    j = i + 1
    while j < len(lines):
        nxt = lines[j]
        if not nxt.strip():
            j += 1
            continue
        if len(nxt) - len(nxt.lstrip(" ")) <= indent:
            break
        lm = re.match(r"^\s*-\s+(.+)$", nxt)
        if lm:
            tok = _strip_yaml_scalar(lm.group(1))
            if tok and "${{" not in tok:
                items.append(tok)
        j += 1
    return items


def _gitlab_includes(lines: list[str], i: int) -> list[str]:
    """GitLab 'include:' entries the analysis does not read (CR-A11).

    A local include that is itself a recognized CI file (.gitlab/**/*.yml, .gitlab-ci.yml) is parsed on its own and
    not listed; project/remote/template/component includes and other local files are.
    """
    out: list[str] = []
    m_inline = re.match(r"^include\s*:\s*(\S.*)$", lines[i].strip())
    entries: list[str] = []
    if m_inline:
        val = m_inline.group(1).strip()
        if val.startswith("[") and val.endswith("]"):
            entries.extend(f"local: {_strip_yaml_scalar(x)}" for x in val[1:-1].split(",") if x.strip())
        else:
            entries.append(f"local: {_strip_yaml_scalar(val)}")
    j = i + 1
    while j < len(lines):
        nxt = lines[j]
        if not nxt.strip():
            j += 1
            continue
        if len(nxt) - len(nxt.lstrip(" ")) == 0:
            break
        m_key = re.match(r"^\s*-?\s*(local|project|remote|template|component|file)\s*:\s*(.*)$", nxt)
        m_bare = re.match(r"^\s*-\s+(['\"]?[^:'\"]+['\"]?)\s*$", nxt)
        if m_key:
            entries.append(f"{m_key.group(1)}: {_strip_yaml_scalar(m_key.group(2))}")
        elif m_bare:
            entries.append(f"local: {_strip_yaml_scalar(m_bare.group(1))}")
        j += 1
    for entry in entries:
        key, _, val = entry.partition(": ")
        if key == "local" and _is_ci_file(val.lstrip("/")) and not _is_foreign_ci_file(val.lstrip("/")):
            continue  # parsed as a CI file of its own
        if key == "file" and out and out[-1].startswith("include project:"):
            out[-1] = f"{out[-1]} file {val}"
            continue
        out.append(f"include {key}: {val}")
    return out


def _parse_ci_file(rel_path: str, raw_text: str) -> dict[str, Any]:
    cleaned = _strip_comments_for_kind(raw_text, rel_path)
    kind = _classify_ci_kind(rel_path, cleaned)

    if kind in _YAML_CI_KINDS:
        return _parse_yaml_ci_file(rel_path, kind, cleaned)

    shared_libs: list[str] = []
    for m in _LIBRARY_BLOCK_RE.finditer(cleaned):
        inner = m.group(1) or m.group(2) or ""
        shared_libs.extend(_QUOTED_STR_RE.findall(inner))

    implicit_framework_classes: list[str] = []
    implicit_dsl_globals: list[str] = []
    if kind in {"jenkins_declarative", "jenkins_scripted"}:
        implicit_framework_classes.extend(
            m.group(1) for m in _IMPLICIT_FRAMEWORK_CLASS_RE.finditer(cleaned)
        )
        implicit_dsl_globals.extend(
            m.group(1) for m in _IMPLICIT_DSL_GLOBAL_RE.finditer(cleaned)
        )

    agent_labels = _extract_agent_labels(cleaned)

    shells: list[str] = []
    if kind in {"jenkins_declarative", "jenkins_scripted"}:
        for m in _SHELL_CALL_RE.finditer(cleaned):
            shells.append(m.group(1).lower())
    elif kind == "powershell_build":
        shells.append("pwsh" if re.search(r"\bpwsh\b", cleaned, re.IGNORECASE) else "powershell")
    elif kind == "shell_build":
        shells.append("sh")
    elif kind == "batch_build":
        shells.append("bat")
    elif kind == "makefile":
        if re.search(r"\b(?:powershell|pwsh)\b", cleaned, re.IGNORECASE):
            shells.append("powershell")
        else:
            shells.append("sh")
    elif kind in {"teamcity_kts", "teamcity"}:
        if re.search(r"\bpowershell\b", cleaned, re.IGNORECASE):
            shells.append("powershell")
        if re.search(r"\b(?:script|exec)\s*\{", cleaned):
            shells.append("sh")

    branch_conditions: list[str] = []
    for wb in _WHEN_BLOCK_RE.finditer(cleaned):
        body = wb.group(1)
        for wm in _WHEN_BRANCH_RE.finditer(body):
            branch_conditions.append(f"{wm.group(1)}:{wm.group(2)}")
        if re.search(r"\bbuildingTag\s*\(", body):
            branch_conditions.append("buildingTag()")
        if re.search(r"\bchangeRequest\s*\(", body):
            branch_conditions.append("changeRequest()")
    for var_m in re.finditer(r"\b(?:env\.)?(BRANCH_NAME|TAG_NAME|CHANGE_ID|CHANGE_FORK)\b", cleaned):
        branch_conditions.append(var_m.group(1))

    cred_ids: list[str] = []
    for cm in _CRED_ID_RE.finditer(cleaned):
        cid = cm.group(1) or cm.group(2)
        if cid:
            cred_ids.append(cid)

    publish_calls: list[str] = []
    for pm in _PUBLISH_CALL_RE.finditer(cleaned):
        if pm.group(1):
            publish_calls.append(pm.group(1))
        else:
            publish_calls.append("jf rt u")

    signing_hooks: list[str] = []
    for sm in _SIGNING_HOOK_RE.finditer(cleaned):
        tok = sm.group(1)
        if tok:
            signing_hooks.append(tok.lower())
        else:
            signing_hooks.append("signing()")

    scanner_calls: list[str] = []
    for scm in _SCANNER_CALL_RE.finditer(cleaned):
        raw_call = re.sub(r"\s+", " ", scm.group(0).strip().lower())
        if raw_call.startswith("detect.") or raw_call == "detect" or "synopsys" in raw_call:
            scanner_calls.append("detect")
        else:
            scanner_calls.append(raw_call)
    if _COVERITY_DSL_RE.search(cleaned):
        scanner_calls.append("Coverity")
    if _BULLSEYE_DSL_RE.search(cleaned):
        scanner_calls.append("Bullseye")

    orbit_dependency_calls = [m.group(1) for m in _ORBIT_DEP_CALL_RE.finditer(cleaned)]
    direct_downloads: list[str] = []
    for dm in _DIRECT_DOWNLOAD_RE.finditer(cleaned):
        tok = dm.group(1) or dm.group(2) or dm.group(3)
        if tok:
            direct_downloads.append(tok)
    bom_api_queries: list[str] = []
    for bm in _BOM_API_QUERY_RE.finditer(cleaned):
        tok = bm.group(1) or bm.group(2)
        if tok:
            bom_api_queries.append(tok)

    build_cmds, test_cmds, ci_ecos = _extract_commands_and_ecosystems(cleaned)
    unique_labels = _unique_preserve(agent_labels)

    return {
        "path": rel_path,
        "kind": kind,
        "provider": _ci_provider_for_kind(kind),
        "shared_libraries": _unique_preserve(shared_libs),
        "implicit_framework_classes": _unique_preserve(implicit_framework_classes),
        "implicit_dsl_globals": _unique_preserve(implicit_dsl_globals),
        "agent_labels": unique_labels,
        "runners": unique_labels,
        "triggers": _unique_preserve(branch_conditions),
        "shells": _unique_preserve(shells),
        "build_commands": build_cmds,
        "test_commands": test_cmds,
        "ci_ecosystems": ci_ecos,
        "branch_conditions": _unique_preserve(branch_conditions),
        "credentials_ids": _unique_preserve(cred_ids),
        "publish_calls": _unique_preserve(publish_calls),
        "signing_hooks": _unique_preserve(signing_hooks),
        "scanner_calls": _unique_preserve(scanner_calls),
        "orbit_dependency_calls": _unique_preserve(orbit_dependency_calls),
        "direct_downloads": _unique_preserve(direct_downloads),
        "bom_api_queries": _unique_preserve(bom_api_queries),
    }


def _extract_dir_from_pattern(raw_pattern: str) -> str | None:
    cleaned = raw_pattern.strip().replace("\\", "/")
    if not cleaned:
        return None
    if "$(" in cleaned or "${" in cleaned or "%" in cleaned:
        # Strip leading $(SolutionDir) / $(ProjectDir) if present
        cleaned = re.sub(r"^\$\((?:SolutionDir|ProjectDir|OutDir)\)[\\/]*", "", cleaned)
        if not cleaned or "$" in cleaned or "%" in cleaned:
            return None
    # Remove glob suffixes and trailing filenames with extensions
    if "*" in cleaned or "?" in cleaned:
        prefix = re.split(r"[*?]", cleaned, maxsplit=1)[0]
        prefix = prefix.rstrip("/")
        if not prefix:
            return None
        cleaned = prefix
    elif "." in Path(cleaned).name and not cleaned.endswith("/"):
        parent = str(Path(cleaned).parent).replace("\\", "/")
        if parent in {"", "."}:
            return None
        cleaned = parent
    try:
        norm = normalize_rel_path(cleaned.rstrip("/"), reject_traversal=True)
    except ValueError:
        return None
    return norm or None


def _extract_toolchains(files_content: list[tuple[str, str]]) -> dict[str, list[str]]:
    vs_versions: list[str] = []
    toolsets: list[str] = []
    orbit_hints: list[str] = []
    conan_profiles: list[str] = []
    other_hints: list[str] = []

    sln_vs_map = {"16": "VS 2019 (16.x)", "17": "VS 2022 (17.x)", "18": "VS 2026 (18.x)"}

    for rel_path, raw_text in files_content:
        cleaned = _strip_comments_for_kind(raw_text, rel_path)
        lower_name = Path(rel_path).name.lower()

        for vm in _VS_PATH_YEAR_RE.finditer(cleaned):
            yr = vm.group(1) or vm.group(2)
            if yr:
                vs_versions.append(f"VS {yr}")

        if lower_name.endswith(".sln"):
            for sm in _SLN_VS_VER_RE.finditer(raw_text):
                major = sm.group(1)
                vs_versions.append(sln_vs_map.get(major, f"VS {major}.x"))

        for tm in _TOOLSET_XML_RE.finditer(cleaned):
            val = tm.group(1).strip()
            if val and not val.startswith("$("):
                toolsets.append(val)

        for tfm in _TOOLSET_FLAG_RE.finditer(cleaned):
            val = tfm.group(1) or tfm.group(2)
            if val:
                toolsets.append(val)

        for line in cleaned.splitlines():
            if re.search(r"\borbit\b", line, re.IGNORECASE):
                hint = line.strip()
                if hint:
                    orbit_hints.append(hint[:160])

        for cm in _CONAN_PROFILE_RE.finditer(cleaned):
            prof = cm.group(1).strip()
            if prof:
                conan_profiles.append(prof)

        for dm in _VS_DEV_SCRIPT_RE.finditer(cleaned):
            other_hints.append(dm.group(1))
        if re.search(r"\bVCToolsVersion\b", cleaned):
            other_hints.append("VCToolsVersion")
        for wm in _WIN_SDK_RE.finditer(cleaned):
            val = wm.group(1).strip()
            if val and not val.startswith("$("):
                other_hints.append(f"WindowsSDK:{val}")
        for gm in _CMAKE_GEN_RE.finditer(cleaned):
            other_hints.append(f"CMakeGenerator:{gm.group(1)}")

    return {
        "vs_versions": sorted(set(vs_versions)),
        "toolsets": sorted(set(toolsets)),
        "orbit_hints": _unique_preserve(orbit_hints),
        "conan_profiles": sorted(set(conan_profiles)),
        "other_hints": sorted(set(other_hints)),
    }


_YAML_ARTIFACT_PATH_RE = re.compile(
    r"(?:PathtoPublish|targetPath|artifactPath)\s*:\s*['\"]?([^\s'\"#\r\n]+)['\"]?"
)


def _detect_output_dirs(repo_root: Path, files_content: list[tuple[str, str]]) -> list[str]:
    dirs: set[str] = set()
    for rel_path, raw_text in files_content:
        cleaned = _strip_comments_for_kind(raw_text, rel_path)
        for m in _ARCHIVE_ARTIFACTS_RE.finditer(cleaned):
            for part in m.group(1).split(","):
                d = _extract_dir_from_pattern(part)
                if d:
                    dirs.add(d)
        for regex in (_JF_UPLOAD_RE, _RT_UPLOAD_PAT_RE, _OUTDIR_XML_RE, _OUTDIR_CLI_RE, _DOTNET_PUB_RE, _YAML_ARTIFACT_PATH_RE):
            for m in regex.finditer(cleaned):
                d = _extract_dir_from_pattern(m.group(1))
                if d:
                    dirs.add(d)

        if rel_path.lower().endswith((".yml", ".yaml")):
            # Detect GitHub upload-artifact `path:` or GitLab `artifacts: paths:`
            lines = cleaned.splitlines()
            for idx, line in enumerate(lines):
                if re.search(r"uses\s*:\s*actions/upload-artifact", line, re.IGNORECASE):
                    for nxt in lines[idx + 1 : idx + 15]:
                        pm = re.match(r"^\s*path\s*:\s*['\"]?([^\s'\"#]+)['\"]?", nxt)
                        if pm:
                            d = _extract_dir_from_pattern(pm.group(1))
                            if d:
                                dirs.add(d)
                            break

    for candidate in ("dist", "out", "target", "bin/Release"):
        if (repo_root / candidate).is_dir():
            dirs.add(candidate)

    return sorted(dirs)


_VERSION_CANDIDATE_FILENAMES: tuple[str, ...] = (
    "build/version.txt",
    "VERSION",
    "version.txt",
    "version.json",
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "Directory.Build.props",
    "setup.cfg",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
)


# O1 (auto run 03.12.2026): the fallback "shallowest package.json anywhere" took '<dir>/<sub>/<foreign>-1.12.1/
# package.json' of an embedded foreign package as the product version (1.12.1, unmarked, VERSION_SOURCE_CHECKED).
# N3: a Directory.Build.props at the root without a version became product.version_source (PLACEHOLDER ... not
# resolvable). Rule now: auto mode takes the product version only from a file AT THE REPOSITORY ROOT that the resolver
# reads a version from, or from a version file the project's own CI scripts read (ReadFile) outside foreign folders
# (SDK/package/vendor/tools containers, a folder with a version in its name). A declaration file in a subfolder is
# never the source: the shallowest one that has a version is named as NOT used (AUTO_VERSION_SOURCE_SUGGESTION).
# A file without a version is never written into the auto manifest. A checked-in manifest's version_source is
# unaffected (product_meta.py reads it wherever it lies).
_DECLARATION_FILE_NAMES = frozenset({"package.json", "pyproject.toml", "cargo.toml", "directory.build.props",
                                     "pom.xml", "build.gradle", "build.gradle.kts", "setup.cfg", "version.json"})
_FOREIGN_DIR_NAMES = frozenset(n.casefold() for n in (*SDK_CONTAINER_NAMES, "tools", "tool", ".tools", "node_modules",
                                                      "bower_components", "lib", "libs", "3rdparty", "3rd_party"))
_VERSIONED_DIR_RE = re.compile(r"\d+\.\d+")


def _foreign_location(rel: str) -> str:
    """O1: why a repository-relative file lies in a foreign folder ('' when it does not)."""
    for part in rel.split("/")[:-1]:
        if part.casefold() in _FOREIGN_DIR_NAMES:
            return f"inside a '{part}' folder"
        if _VERSIONED_DIR_RE.search(part):
            return f"inside the versioned folder '{part}'"
    return ""


def _version_source_review(repo_root: Path, ci_contents: list[tuple[str, str]],
                           all_rel_files: list[str]) -> dict[str, Any]:
    """O1/N3: {"source": a file the resolver reads a version from (or None), "not_used": [{file, value, why}]}."""
    not_used: list[dict[str, str]] = []
    readfile_candidates: list[str] = []
    for _, raw_text in ci_contents:
        cleaned = _strip_c_comments(raw_text)
        for m in _READFILE_RE.finditer(cleaned):
            try:
                norm = normalize_rel_path(m.group(1), reject_traversal=True)
            except ValueError:
                continue
            if norm and (repo_root / norm).is_file():
                readfile_candidates.append(norm)

    for cand in readfile_candidates:
        name = Path(cand).name.lower()
        if "version" not in cand.lower() and name not in {"version", "version.txt", "version.json", "package.json",
                                                          "pyproject.toml", "cargo.toml", "directory.build.props"}:
            continue
        value = resolve_version_from_file(repo_root / cand)
        if value is None:
            continue
        why = _foreign_location(cand)
        if not why and "/" in cand and name in _DECLARATION_FILE_NAMES:
            why = "a declaration file in a subfolder"
        if why:
            not_used.append({"file": cand, "value": value, "why": f"read by a CI script, but {why}"})
            continue
        return {"source": cand, "not_used": not_used}

    for rel in _VERSION_CANDIDATE_FILENAMES:
        cand_path = repo_root / rel
        if "/" in rel and Path(rel).name.lower() in _DECLARATION_FILE_NAMES:
            continue
        if cand_path.is_file() and resolve_version_from_file(cand_path) is not None:
            return {"source": rel, "not_used": not_used}

    for csproj in sorted(repo_root.glob("*.csproj")):
        if resolve_version_from_file(csproj) is not None:
            return {"source": normalize_rel_path(str(csproj.relative_to(repo_root)), reject_traversal=False),
                    "not_used": not_used}

    # never a source: the shallowest declaration file in a subfolder that has a version, named only
    fallback_names = {"package.json", "pyproject.toml", "cargo.toml", "directory.build.props", "version.json",
                      "version", "version.txt"}
    deeper = sorted((rel for rel in all_rel_files if "/" in rel and (Path(rel).name.lower() in fallback_names
                                                                     or rel.lower().endswith(".csproj"))),
                    key=lambda p: (p.count("/"), p))
    for rel in deeper[:200]:
        value = resolve_version_from_file(repo_root / rel)
        if value is not None:
            not_used.append({"file": rel, "value": value,
                             "why": _foreign_location(rel) or "a declaration file in a subfolder, not at the root"})
            break
    return {"source": None, "not_used": not_used}


def _detect_version_source(repo_root: Path, ci_contents: list[tuple[str, str]], all_rel_files: list[str]) -> str | None:
    return _version_source_review(repo_root, ci_contents, all_rel_files)["source"]


def _is_dir_referenced(
    rel_dir: str,
    build_texts: list[tuple[str, str]],
) -> bool:
    norm_dir = normalize_rel_path(rel_dir, reject_traversal=False).rstrip("/")
    gradle_proj = ":" + norm_dir.replace("/", ":")

    for build_parent, text in build_texts:
        candidates = [norm_dir]
        if build_parent and build_parent != "." and norm_dir.startswith(build_parent + "/"):
            candidates.append(norm_dir[len(build_parent) + 1 :])

        for cand in candidates:
            pat = re.compile(
                r"(?<![A-Za-z0-9_.-])" + re.escape(cand) + r"(?![A-Za-z0-9_.-])",
                re.IGNORECASE,
            )
            if pat.search(text):
                return True
        if gradle_proj in text:
            return True
    return False


_CMAKE_GLOB_RECURSE_RE = re.compile(r"\bfile\s*\(\s*GLOB_RECURSE\b([^)]*)\)", re.IGNORECASE)
_CMAKE_GLOB_ARG_RE = re.compile(r'"[^"]*"|[^\s"]+')
_CMAKE_GLOB_FLAGS = frozenset({"CONFIGURE_DEPENDS", "FOLLOW_SYMLINKS"})
_CMAKE_GLOB_KEYWORDS_WITH_VALUE = frozenset({"LIST_DIRECTORIES", "RELATIVE"})
_CMAKE_DIR_VAR_RE = re.compile(r"^\$\{([A-Za-z0-9_]+)\}(?:/|$)")
_BAZEL_GLOB_RE = re.compile(r"\bglob\s*\(\s*(?:include\s*=\s*)?\[([^\]]*)\]")
_QUOTED_ITEM_RE = re.compile(r"""["']([^"']+)["']""")
_MAKE_SHELL_FIND_RE = re.compile(r"\$[({]shell\s+find\s+([^\s)}]+)")
# one definition with the ecosystem discovery (review 09.12.2026, P1-3)
_MAKE_COMPILE_SIGNAL_RE = discover_environment.MAKE_COMPILE_SIGNAL_RE
_MAKE_DELEGATE_C_RE = discover_environment._MAKE_DELEGATE_C_RE
_RUNTIME_PACKAGE_ECOSYSTEMS = frozenset({
    "js_npm", "java_maven", "java_gradle", "java_ant", "go", "rust", "python",
    "dotnet", "cpp_conan", "cpp_vcpkg", "cpp_cmake", "cpp_msbuild", "docker",
    "perl", "ruby", "unreal",
})
_UNRECOGNIZED_RUNTIME_MANIFESTS = frozenset({
    "composer.json", "composer.lock", "gemfile", "gemfile.lock", "mix.exs", "package.swift",
})
_BINARY_ARTIFACT_EXTS = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".a", ".lib", ".jar", ".war", ".ear",
    ".whl", ".nupkg", ".node", ".pyd", ".wasm", ".elf", ".o", ".obj", ".msi",
})
_VERSIONED_SO_RE = re.compile(r"\.so\.\d+(?:\.\d+)*$", re.IGNORECASE)
_COMPILED_SOURCE_EXTS = frozenset(CPP_SOURCE_EXTENSIONS) | {
    ".java", ".kt", ".kts", ".scala", ".go", ".rs", ".cs", ".fs", ".vb", ".swift", ".m", ".mm",
}


def _make_delegates_to_subdir(repo_root: Path, text: str) -> bool:
    for m in _MAKE_DELEGATE_C_RE.finditer(text):
        sub = m.group(1).strip("'\"")
        if not sub or "$" in sub:
            continue
        sub_dir = repo_root / sub
        if any((sub_dir / mk).is_file() for mk in ("Makefile", "makefile", "GNUmakefile")):
            return True
    return False


# K2 (field run, 06.12.2026): a repository without runtime package manifests, binaries or compiled-language
# sources (documentation, specification, schema) is classified and named; the classification relaxes nothing.
REPO_KIND_NON_CODE = "non_code_or_spec"
NON_CODE_OR_SPEC_REPO_LINE = "NON_CODE_OR_SPEC_REPO"
# Repo round 3 (11.12.2026): non_code_or_spec means "no package manifest the kit recognises, no binary, no
# compiled-language source", not "no code" - a tree of scripts that import third-party packages without a manifest the
# kit reads is classified so as well. The classification stays (it relaxes nothing; the switched-on non-code check does
# not pass such a tree); the analysis records the scripts and names them, because their imports cannot be determined
# and are not in the SBOM. Counted by file extension only - imports are not read, a script without an extension (a
# '#!' line only) is not counted, a TypeScript declaration file (.d.ts) is. Languages with package imports only (shell,
# batch and PowerShell scripts call programs and are not counted). Review of round 3: git-ignored files are not part
# of the repository - the same rule and the same functions as the non-code check (non_code_check._git_ignored).
SCRIPT_SOURCES_WITHOUT_MANIFEST_LINE = "SCRIPT_SOURCES_WITHOUT_MANIFEST"
_INTERPRETED_SOURCE_EXTS = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".rb", ".php", ".pl", ".pm", ".lua",
})
_SCRIPT_SOURCE_EXAMPLES = 3
_MANIFEST_CANDIDATES_NAMED = 10
# review of round 3, P2-1: files named like a package manifest of these languages that the ecosystem discovery does
# not read (it reads the marker names of discover_environment.ECOSYSTEM_MARKERS, which are candidates as well: one in
# a folder the discovery leaves out, such as docs/ or legacy/, is not read either)
_EXTRA_MANIFEST_CANDIDATE_NAMES = frozenset({
    "pipfile", "environment.yml", "environment.yaml", "pdm.lock", "cpanfile", "makefile.pl", "build.pl",
    "bower.json", "deno.json", "deno.jsonc", "shard.yml",
})
# build files among the marker names are no package manifests (P3-A of the re-check: computed once, not per path)
_BUILD_FILE_MARKER_NAMES = frozenset({"makefile", "gnumakefile", "dockerfile", "cmakelists.txt", "build.xml"})
_MANIFEST_MARKER_NAMES = frozenset(
    n.lower() for _eco, _label, names, _sfx in discover_environment.ECOSYSTEM_MARKERS for n in names
) - _BUILD_FILE_MARKER_NAMES


def _manifest_candidate(rel: str) -> bool:
    """A path named like a package manifest (requirements*.txt/.in, requirements/*.txt, Pipfile, cpanfile, ...)."""
    p = PurePosixPath(rel)
    low = p.name.lower()
    if low in _EXTRA_MANIFEST_CANDIDATE_NAMES or low in _MANIFEST_MARKER_NAMES:
        return True
    if low.startswith("requirements") and p.suffix.lower() in (".txt", ".in"):
        return True
    return p.parent.name.lower() == "requirements" and p.suffix.lower() in (".txt", ".in")


def _ignored_predicate(dirs: Any, files: Any) -> Any:
    """is_ignored(rel): rel is an ignored file, an ignored folder, or lies below one. Only the ancestors of rel are
    looked up in the set of ignored folders (O(depth) per path; P3-A of the re-check: before, every path against every
    ignored folder). Exact spelling, as git reports it: 'scratch/' does not cover 'scratchpad/x'."""
    def is_ignored(rel: str) -> bool:
        if rel in files or rel in dirs:
            return True
        cut = rel.find("/")
        while cut != -1:
            if rel[:cut] in dirs:
                return True
            cut = rel.find("/", cut + 1)
        return False
    return is_ignored


def _git_ignored_filter(root: Path) -> tuple[Any, str]:
    """(is_ignored(rel) or None, status) by the non-code check's own rule (git ls-files --others --ignored).

    None with a status saying why: then every file is counted (never fewer than the check sees)."""
    try:
        import non_code_check  # noqa: PLC0415  (the same functions as the check; no second list)

        git_for, git_ignored = non_code_check._git_for, non_code_check._git_ignored
    except (ImportError, AttributeError) as exc:  # P3-D: a broken kit says so, it does not end in a traceback
        return None, f"not compared (non_code_check.py not usable: {type(exc).__name__}: {exc})"
    notes: list[dict[str, str]] = []
    git, status = git_for(root, notes)
    if not git:
        return None, status or "; ".join(n["why"] for n in notes) or "git not found"
    dirs, files = git_ignored(git, root, notes)
    if notes:
        return None, "not compared (" + "; ".join(n["why"] for n in notes) + ")"
    return _ignored_predicate(set(dirs), set(files)), "compared"


def git_ignored_paths(root: Path, all_rel_files: list[str]) -> tuple[set[str] | None, str]:
    """(the git-ignored paths among all_rel_files or None, status): the filter is asked once per file (repo round 4:
    shared by every count of the analysis that leaves git-ignored files out)."""
    is_ignored, git_status = _git_ignored_filter(root)
    if is_ignored is None:
        return None, git_status
    return {rel for rel in all_rel_files if is_ignored(rel)}, git_status


def _script_sources_without_manifest(root: Path, all_rel_files: list[str],
                                     ignored: tuple[set[str] | None, str] | None = None) -> dict[str, Any]:
    """Interpreted-language sources of a repository classified non_code_or_spec: count, by extension, first paths,
    the files seen, the extensions searched, git-ignored scripts not counted, manifest-like files not read."""
    ignored_set, git_status = ignored if ignored is not None else git_ignored_paths(root, all_rel_files)
    seen: list[str] = []
    ignored_scripts = 0
    by_dir: dict[str, int] = {}  # repo round 4, P2-2: git-ignored scripts per folder of the top two levels
    for rel in all_rel_files:
        if ignored_set is not None and rel in ignored_set:
            if PurePosixPath(rel).suffix.lower() in _INTERPRETED_SOURCE_EXTS:
                ignored_scripts += 1
                parts = rel.split("/")[:-1]
                for depth in (1, 2):
                    if len(parts) >= depth:
                        key = "/".join(parts[:depth])
                        by_dir[key] = by_dir.get(key, 0) + 1
        else:
            seen.append(rel)
    files = sorted(rel for rel in seen if PurePosixPath(rel).suffix.lower() in _INTERPRETED_SOURCE_EXTS)
    by_ext: dict[str, int] = {}
    for rel in files:
        ext = PurePosixPath(rel).suffix.lower()
        by_ext[ext] = by_ext.get(ext, 0) + 1
    return {"files": len(files), "by_extension": dict(sorted(by_ext.items())),
            "examples": files[:_SCRIPT_SOURCE_EXAMPLES], "files_seen": len(seen),
            "extensions_searched": sorted(_INTERPRETED_SOURCE_EXTS),
            "git_ignored": git_status, "git_ignored_scripts_not_counted": ignored_scripts,
            "git_ignored_scripts_by_dir": dict(sorted(by_dir.items())),
            "manifest_candidates_not_read": sorted(rel for rel in seen if _manifest_candidate(rel))}


def git_ignored_scripts_in_kept_dirs(record: dict[str, Any], review: Any) -> dict[str, Any]:
    """Repo round 4, P2-2: of the git-ignored scripts, those that stay in the scans - {"count": N, "dirs": [...],
    "elsewhere": K}. Review of round 4, P3(1): counted is every git-ignored script NOT in a folder the E3 review
    excludes (action 'excluded', or 'default': already excluded by the kit's defaults) - E3 excludes only folders of
    the top two levels, so a git-ignored script file or a git-ignored folder further down stays in the scans as well
    ("elsewhere"), not only the kept folders (GIT_IGNORED_DIR_KEPT; "dirs": those that hold such scripts). Without a
    review (no auto manifest: what the given manifest excludes is not known here) nothing is claimed: count 0 with
    "not_checked" naming why."""
    if not isinstance(review, dict):
        return {"count": 0, "dirs": [], "elsewhere": 0,
                "not_checked": "no review of the git-ignored folders (only for an auto manifest)"}
    by_dir = record.get("git_ignored_scripts_by_dir") or {}
    total = int(record.get("git_ignored_scripts_not_counted") or 0)
    entries = [e for e in (review.get("dirs") or []) if isinstance(e, dict)]

    def outer(dirs: list[str]) -> list[str]:  # a folder inside another one of the list is counted once (the outer one)
        return sorted(d for d in dirs if not any(d != o and d.startswith(o + "/") for o in dirs))

    kept = outer([str(e.get("dir")) for e in entries if e.get("action") == "kept"])
    gone = outer([str(e.get("dir")) for e in entries if e.get("action") in ("excluded", "default")])
    hits = [d for d in kept if by_dir.get(d) and not any(d == g or d.startswith(g + "/") for g in gone)]
    in_kept = sum(int(by_dir[d]) for d in hits)
    count = max(total - sum(int(by_dir.get(g) or 0) for g in gone), 0)
    return {"count": count, "dirs": hits, "elsewhere": max(count - in_kept, 0)}


_GIT_STATUS_QUIET = ("compared", "no git work tree")


def script_sources_without_manifest_line(record: dict[str, Any]) -> str | None:
    """The line for a non_code_or_spec repository with interpreted-language sources, or with none counted but
    git-ignored ones left out (P3-E of the re-check); None: nothing to say."""
    count = int(record.get("files") or 0)
    ignored = int(record.get("git_ignored_scripts_not_counted") or 0)
    seen = int(record.get("files_seen") or 0)
    # repo round 4, P2-2: git-ignored is "not tracked by git", not "not part of the product" - folders the scans keep
    # (GIT_IGNORED_DIR_KEPT) and deeper levels stay in the scans and may be shipped
    kept = record.get("git_ignored_scripts_in_kept_dirs") or {}
    # review of round 4, P3(1): every git-ignored script outside an excluded folder, not only those in kept folders
    where = ([f"in folder(s) the scans keep, GIT_IGNORED_DIR_KEPT: {', '.join(kept['dirs'])}"] if kept.get("dirs")
             else []) + ([f"{kept['elsewhere']} elsewhere: a git-ignored file or a folder the review does not list"]
                         if int(kept.get("elsewhere") or 0) else [])
    kept_text = (f" - {kept['count']} of them stay in the scans (not in a git-ignored folder the scans exclude; "
                 f"{'; '.join(where)}): if they are shipped, these scripts are part of the product and their imports "
                 "are not in the SBOM" if int(kept.get("count") or 0) else "")
    ignored_text = (f"; {ignored} git-ignored script file(s) not counted (not tracked by git; the non-code check "
                    f"skips them as well){kept_text}" if ignored else "")
    if count <= 0:
        if not ignored:
            return None
        return _ascii(f"{SCRIPT_SOURCES_WITHOUT_MANIFEST_LINE}: 0 of {seen} file(s) seen have the extension of a "
                      f"language with package imports{ignored_text}")
    by_ext = ", ".join(f"{ext}: {n}" for ext, n in (record.get("by_extension") or {}).items())
    examples = ", ".join(record.get("examples") or [])
    more = ", ..." if count > len(record.get("examples") or []) else ""
    cands = list(record.get("manifest_candidates_not_read") or [])
    if cands:
        named = ", ".join(cands[:_MANIFEST_CANDIDATES_NAMED]) + (", ..." if len(cands) > _MANIFEST_CANDIDATES_NAMED
                                                                  else "")
        cand_text = f"; named like a package manifest but not read by the kit: {len(cands)} file(s) ({named})"
        advice = ("if those files list packages, declare them in a manifest (declared_components) - the kit does not "
                  "resolve them")
    else:
        cand_text = ""
        advice = ("declare them in a manifest (declared_components) or add a package manifest the kit reads "
                  "(requirements.txt, pyproject.toml, setup.py, package.json, ...)")
    status = str(record.get("git_ignored") or "")
    status_text = (f"; git-ignored paths {status}: every file is counted" if status not in _GIT_STATUS_QUIET else "")
    return _ascii(
        f"{SCRIPT_SOURCES_WITHOUT_MANIFEST_LINE}: {count} of {seen} file(s) seen have "
        f"the extension of a language with package imports ({by_ext}; e.g. {examples}{more}) but there is no "
        f"package manifest the kit recognises{cand_text} - repo_kind=non_code_or_spec does not mean 'no code'; "
        "counted by extension only, imports are not read: the packages these files may import cannot be determined "
        f"from the repository and are not in the SBOM; {advice}; when switched on, the non-code check does not pass "
        f"a tree with these files{ignored_text}{status_text}")


# Repo round 4 (12.12.2026), P1-3: in a repository classified "code" a script whose language no package manifest covers
# was not named (SCRIPT_SOURCES_WITHOUT_MANIFEST is for non_code_or_spec only) - Python samples next to an npm project,
# a Go file without go.mod. Counted per file (by extension, imports are not read): a script counts when no package
# manifest of its language lies in its folder or a folder above it (up to the repository root). Go counts here as well
# (a .go file without go.mod in its folder or above). Git-ignored files are left out by the same rule as above.
SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS_LINE = "SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS"
_SCRIPT_LANGUAGES: dict[str, tuple[frozenset[str], frozenset[str], tuple[str, ...]]] = {
    # language: (extensions, manifest file names (lower case), manifest name suffixes)
    "python": (frozenset({".py", ".pyw"}),
               frozenset({"pyproject.toml", "setup.py", "setup.cfg", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock",
                          "environment.yml", "environment.yaml", "pdm.lock"}), ()),
    "javascript": (frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}),
                   frozenset({"package.json", "deno.json", "deno.jsonc", "bower.json"}), ()),
    "ruby": (frozenset({".rb"}), frozenset({"gemfile", "gemfile.lock"}), (".gemspec",)),
    "php": (frozenset({".php"}), frozenset({"composer.json"}), ()),
    "perl": (frozenset({".pl", ".pm"}), frozenset({"cpanfile", "cpanfile.snapshot", "makefile.pl", "build.pl"}), ()),
    "lua": (frozenset({".lua"}), frozenset(), (".rockspec",)),
    "go": (frozenset({".go"}), frozenset({"go.mod", "go.work"}), ()),
}
_EXT_LANGUAGE = {ext: lang for lang, (exts, _n, _s) in _SCRIPT_LANGUAGES.items() for ext in exts}


def _manifest_language(rel: str) -> str | None:
    p = PurePosixPath(rel)
    low = p.name.lower()
    if (low.startswith("requirements") and p.suffix.lower() in (".txt", ".in")) or (
            p.parent.name.lower() == "requirements" and p.suffix.lower() in (".txt", ".in")):
        return "python"
    for lang, (_exts, names, suffixes) in _SCRIPT_LANGUAGES.items():
        if low in names or any(low.endswith(sfx) for sfx in suffixes):
            return lang
    return None


def script_sources_outside_manifest_roots(all_rel_files: list[str],
                                          ignored: tuple[set[str] | None, str]) -> dict[str, Any]:
    """{"files": N, "script_files": M, "by_extension", "examples", "manifest_dirs": {lang: count}, "git_ignored",
    "git_ignored_scripts_not_counted", "extensions_searched"}."""
    ignored_set, git_status = ignored
    roots: dict[str, set[str]] = {}
    scripts: list[tuple[str, str]] = []
    ignored_scripts = 0
    for rel in all_rel_files:
        lang = _EXT_LANGUAGE.get(PurePosixPath(rel).suffix.lower())
        if ignored_set is not None and rel in ignored_set:
            ignored_scripts += lang is not None
            continue
        m_lang = _manifest_language(rel)
        if m_lang:
            roots.setdefault(m_lang, set()).add(str(PurePosixPath(rel).parent))
        if lang:
            scripts.append((rel, lang))
    outside: list[str] = []
    for rel, lang in scripts:
        dirs = roots.get(lang) or set()
        cur = PurePosixPath(rel).parent
        covered = False
        while True:
            if str(cur) in dirs:
                covered = True
                break
            if str(cur) == ".":
                break
            cur = cur.parent
        if not covered:
            outside.append(rel)
    outside.sort()
    by_ext: dict[str, int] = {}
    for rel in outside:
        ext = PurePosixPath(rel).suffix.lower()
        by_ext[ext] = by_ext.get(ext, 0) + 1
    return {"files": len(outside), "script_files": len(scripts), "by_extension": dict(sorted(by_ext.items())),
            "examples": outside[:_SCRIPT_SOURCE_EXAMPLES],
            "manifest_dirs": {lang: len(d) for lang, d in sorted(roots.items())},
            "extensions_searched": sorted(_EXT_LANGUAGE), "git_ignored": git_status,
            "git_ignored_scripts_not_counted": ignored_scripts}


def script_sources_outside_manifest_roots_line(record: dict[str, Any]) -> str | None:
    count = int(record.get("files") or 0)
    if count <= 0:
        return None
    total = int(record.get("script_files") or 0)
    by_ext = ", ".join(f"{ext}: {n}" for ext, n in (record.get("by_extension") or {}).items())
    examples = ", ".join(record.get("examples") or [])
    more = ", ..." if count > len(record.get("examples") or []) else ""
    ignored = int(record.get("git_ignored_scripts_not_counted") or 0)
    status = str(record.get("git_ignored") or "")
    tail = (f"; {ignored} git-ignored script file(s) not counted" if ignored else "") + (
        f"; git-ignored paths {status}: every file is counted" if status not in _GIT_STATUS_QUIET else "")
    return _ascii(
        f"{SCRIPT_SOURCES_OUTSIDE_MANIFEST_ROOTS_LINE}: {count} of {total} script file(s) seen have no package "
        f"manifest of their language in their folder or above ({by_ext}; e.g. {examples}{more}) - counted by "
        "extension only, imports are not read: the packages these files may import are not in the SBOM; declare "
        "them in a manifest (declared_components) or add a package manifest the kit reads next to them"
        f"{tail}")


# Repo round 4, P1-3: what shell scripts install or fetch (npm install <pkg>@<version> in a start script, pip install,
# apt-get, curl | sh, ...), read with the Dockerfile reader's command reader (recipe_static_to_cdx.install_commands):
# named, never a component. Shell scripts by extension (.sh, .bash, .zsh, .ksh; continuation '\'), PowerShell (.ps1,
# .psm1; continuation '`') and batch files (.bat, .cmd; continuation '^'); a script without extension is not read.
SCRIPT_INSTALLS_NOT_IN_SBOM_LINE = "SCRIPT_INSTALLS_NOT_IN_SBOM"
_SHELL_SCRIPT_CONTINUATION = {".sh": "\\", ".bash": "\\", ".zsh": "\\", ".ksh": "\\", ".ps1": "`", ".psm1": "`",
                              ".bat": "^", ".cmd": "^"}


def _script_logical_lines(text: str, continuation: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for no, raw in enumerate(text.splitlines(), 1):
        if not parts:
            start = no
        body = raw.rstrip()
        if body.endswith(continuation):
            parts.append(body[:-1] + " ")
            continue
        parts.append(raw)
        out.append((start, "".join(parts)))
        parts = []
    if parts:
        out.append((start, "".join(parts)))
    return out


def script_install_commands(text: str, suffix: str, too_long: list[int] | None = None) -> list[dict[str, Any]]:
    """[{"line", "tool", "packages"}] of one script (never executed). Review of round 4 (P2-1): a logical line longer
    than recipe_static_to_cdx.LOGICAL_LINE_MAX is not read; its line number goes to ``too_long`` (named)."""
    found: list[dict[str, Any]] = []
    for line_no, line in _script_logical_lines(text, _SHELL_SCRIPT_CONTINUATION.get(suffix, "\\")):
        if len(line) > recipe_static_to_cdx.LOGICAL_LINE_MAX:
            if too_long is not None:
                too_long.append(line_no)
            continue
        stripped = line.strip()
        if not stripped or (suffix in (".bat", ".cmd") and re.match(r"^(?:@?rem\b|::)", stripped, re.IGNORECASE)):
            continue
        for hit in recipe_static_to_cdx.install_commands(stripped):
            found.append({"line": line_no, **hit})
    return found


def script_installs_line(review: dict[str, Any]) -> str | None:
    entries = [e for e in review.get("entries") or [] if e.get("instruction") == "script"]
    # review of round 4 (P2-1): script lines too long to read are named with the line, never skipped silently
    too_long = [u for u in review.get("unreadable") or [] if recipe_static_to_cdx.LOGICAL_LINE_TOO_LONG in u
                and not _is_dockerfile_name(u.split(":", 1)[0])]  # a Dockerfile's are in its own line (P2-C)
    if not entries and not too_long:
        return None
    files = len({e["file"] for e in entries})
    shown = "; ".join(recipe_static_to_cdx.install_entry_text(e, e["file"]) for e in entries[:10])
    if len(entries) > 10:
        shown += f"; +{len(entries) - 10} more"
    long_text = (f"; {len(too_long)} line(s) not read: " + "; ".join(too_long[:5])
                 + (f"; +{len(too_long) - 5} more" if len(too_long) > 5 else "")) if too_long else ""
    return _ascii(
        f"{SCRIPT_INSTALLS_NOT_IN_SBOM_LINE}: {files} of {review.get('scripts', 0)} script file(s) seen install or "
        f"fetch software ({len(entries)} command(s)): {shown or 'none read'} - read as written, not resolved and not "
        "in the SBOM (no component is made of a command); declare what the product ships in the manifest "
        f"(declared_components){long_text}")


# Repo round 4 (12.12.2026), P1-1: what Dockerfile RUN/ADD instructions install or fetch (the kit's static Dockerfile
# reader, recipe_static_to_cdx.read_dockerfile) - recorded for every Dockerfile the walk saw, also one no dispatcher
# job reads; in direct_downloads as '<file>:<line> <tool>'. No component is made of it.
def _is_dockerfile_name(rel: str) -> bool:
    low = PurePosixPath(rel).name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


_DOCKER_INSTALL_KINDS = frozenset({"RUN", "ADD"})


def install_commands_review(root: Path, all_rel_files: list[str],
                            ignored: tuple[set[str] | None, str] = (None, "")) -> dict[str, Any]:
    """{"dockerfiles", "dockerfiles_read", "run_instructions", "scripts", "scripts_read", "entries": [{file, line,
    instruction (RUN/ADD/script), tool, packages}], "unreadable": ["<file> (<why>)"]}."""
    ignored_set = ignored[0] or set()
    docker = sorted(rel for rel in all_rel_files if _is_dockerfile_name(rel) and rel not in ignored_set)
    scripts = sorted(rel for rel in all_rel_files if PurePosixPath(rel).suffix.lower() in _SHELL_SCRIPT_CONTINUATION
                     and rel not in ignored_set)
    scripts_read = 0
    docker_lines: list[str] = []
    docker_named: list[str] = []
    entries: list[dict[str, Any]] = []
    unreadable: list[str] = []
    run_total = 0
    read = 0
    recipe_static_to_cdx.set_containment_root(root)
    try:
        for rel in docker:
            rep = recipe_static_to_cdx.read_dockerfile(root / rel, rel)
            if rep.get("status") != "read":
                unreadable.append(f"{rel} ({rep.get('why')})")
                continue
            read += 1
            run_total += int(rep.get("run_instructions") or 0)
            entries.extend({"file": rel, **e} for e in rep.get("run_installs") or [])
            # delta review of round 4 (P2-C): a RUN/ADD instruction the reader could not read (too long) is named here
            # as well - it may install software
            unreadable.extend(f"{rel}:{u.get('line')} {u.get('kind')} ({u.get('why')})"
                              for u in rep.get("unreadable") or [] if u.get("kind") in _DOCKER_INSTALL_KINDS)
            line = recipe_static_to_cdx.docker_run_installs_line(rep)
            if line:
                # review of round 4 (P2-3): one DOCKER_RUN_INSTALLS_NOT_IN_SBOM line per Dockerfile (main()); delta
                # review (P2-B): the files are listed, the dispatcher suppresses its own line only for these
                docker_lines.append(line)
                docker_named.append(rel)
        for rel in scripts:
            text, why = recipe_static_to_cdx._read_text(root / rel)
            if text is None:
                unreadable.append(f"{rel} ({why})")
                continue
            scripts_read += 1
            too_long: list[int] = []
            entries.extend({"file": rel, "instruction": "script", **e}
                           for e in script_install_commands(text, PurePosixPath(rel).suffix.lower(), too_long))
            unreadable.extend(f"{rel}:{n} ({recipe_static_to_cdx.LOGICAL_LINE_TOO_LONG})" for n in too_long)
    finally:
        recipe_static_to_cdx.set_containment_root(None)
    return {"dockerfiles": len(docker), "dockerfiles_read": read, "run_instructions": run_total,
            "scripts": len(scripts), "scripts_read": scripts_read, "entries": entries, "unreadable": unreadable,
            "dockerfile_lines": docker_lines, "dockerfiles_named": docker_named}


def _classify_repo_kind(
    repo_root: Path,
    all_rel_files: list[str],
    capabilities: dict[str, Any],
    combined_contents: list[tuple[str, str]],
) -> tuple[str, bool]:
    ecosystems = capabilities.get("ecosystems") or {}
    eco_keys = set(ecosystems.keys())
    if eco_keys & _RUNTIME_PACKAGE_ECOSYSTEMS:
        return "code", False
    for rel in all_rel_files:
        p = Path(rel)
        name_lower = p.name.lower()
        suf = p.suffix.lower()
        if name_lower in _UNRECOGNIZED_RUNTIME_MANIFESTS or name_lower.endswith(".rockspec"):
            return "code", False
        if suf in _BINARY_ARTIFACT_EXTS or _VERSIONED_SO_RE.search(name_lower):
            return "code", False
        if suf in _COMPILED_SOURCE_EXTS:
            return "code", False
    if "cpp_make" in eco_keys:
        for rel_file, raw in combined_contents:
            if Path(rel_file).name.lower() in {"makefile", "gnumakefile"}:
                if _MAKE_COMPILE_SIGNAL_RE.search(raw) or _make_delegates_to_subdir(repo_root, raw):
                    return "code", False
    return REPO_KIND_NON_CODE, True


def _glob_base(pattern: str) -> str | None:
    """Directory part of a glob pattern before its first wildcard segment ('' = the pattern's own directory)."""
    parts = [p for p in pattern.replace("\\", "/").split("/") if p not in ("", ".")]
    base: list[str] = []
    for i, seg in enumerate(parts):
        if any(ch in seg for ch in "*?["):
            return "/".join(base)
        if i == len(parts) - 1:
            return "/".join(base)  # last segment without wildcard: a file name
        base.append(seg)
    return "/".join(base)


def _join_rel(base_dir: str, rel: str) -> str | None:
    import posixpath

    joined = posixpath.normpath(posixpath.join(base_dir if base_dir != "." else "", rel or "."))
    if joined.startswith("..") or joined.startswith("/"):
        return None
    return "." if joined in ("", ".") else joined


def _recursive_glob_roots(build_file: str, text: str) -> set[str]:
    """Directories whose whole subtree a recursive build glob collects (CMake GLOB_RECURSE, Bazel '**', make find).

    A recursive glob names no subdirectory, so the lexical reference check cannot see what it builds (CR-A01).
    """
    build_dir = normalize_rel_path(str(Path(build_file).parent), reject_traversal=False) or "."
    name = Path(build_file).name
    roots: set[str] = set()
    lower = name.lower()
    if lower == "cmakelists.txt" or lower.endswith(".cmake"):
        has_project = bool(re.search(r"\bproject\s*\(", text, re.IGNORECASE))
        for m in _CMAKE_GLOB_RECURSE_RE.finditer(text):
            args = [a.strip('"') for a in _CMAKE_GLOB_ARG_RE.findall(m.group(1))]
            if not args:
                continue
            i = 1  # args[0] is the result variable
            patterns: list[str] = []
            while i < len(args):
                tok = args[i]
                if tok.upper() in _CMAKE_GLOB_KEYWORDS_WITH_VALUE:
                    i += 2
                    continue
                if tok.upper() in _CMAKE_GLOB_FLAGS:
                    i += 1
                    continue
                patterns.append(tok)
                i += 1
            for pat in patterns:
                base_dir = build_dir
                mv = _CMAKE_DIR_VAR_RE.match(pat)
                if mv:
                    var = mv.group(1).upper()
                    if var in {"CMAKE_CURRENT_SOURCE_DIR", "CMAKE_CURRENT_LIST_DIR"}:
                        base_dir = build_dir
                    elif var == "PROJECT_SOURCE_DIR" and has_project:
                        base_dir = build_dir
                    elif var.endswith("SOURCE_DIR"):
                        base_dir = "."
                    else:
                        continue
                    pat = pat[mv.end():]
                if "$" in pat or pat.startswith("/") or re.match(r"^[A-Za-z]:", pat):
                    continue  # unresolvable or absolute: says nothing about this tree
                base = _glob_base(pat)
                if base is None:
                    continue
                joined = _join_rel(base_dir, base)
                if joined is not None:
                    roots.add(joined)
    elif name in BAZEL_BUILD_FILENAMES or lower.endswith(".bzl"):
        for m in _BAZEL_GLOB_RE.finditer(text):
            for pat in _QUOTED_ITEM_RE.findall(m.group(1)):
                if "**" not in pat:
                    continue
                base = _glob_base(pat)
                joined = _join_rel(build_dir, base) if base is not None else None
                if joined is not None:
                    roots.add(joined)
    elif lower in {"makefile", "gnumakefile"}:
        for m in _MAKE_SHELL_FIND_RE.finditer(text):
            target = m.group(1).strip("'\"")
            if target in {"$(CURDIR)", "${CURDIR}"}:
                target = "."
            if "$" in target or target.startswith("/"):
                continue
            joined = _join_rel(build_dir, target)
            if joined is not None:
                roots.add(joined)
    return roots


def _is_under(d: str, root: str) -> bool:
    return root == "." or d == root or d.startswith(root + "/")


def _assign_cpp_sources(
    repo_root: Path,
    build_and_ci_contents: list[tuple[str, str]],
    vendor_dirs: list[str],
    test_dirs: list[str],
    build_output_dirs: list[str] | None = None,
) -> dict[str, Any]:
    """Assign every C/C++ source file to a recognized build system, a vendor/test directory, an unreferenced
    directory (review candidate), or nothing ("unassigned").

    Unreferenced is only decided under a C/C++-capable build system at the repository root (it would have to name
    the directory). Without one, the analysis does not know how the tree is built: such sources are unassigned,
    never excluded, and the analysis is partial (CR-A01).

    build_output_dirs (S87): build output directories the auto manifest excludes (Cargo, recognised by content);
    sources generated there (e.g. a -sys crate's out/include) are counted as "build_output_files", neither
    unassigned nor unreferenced.
    """
    vendor_set = {normalize_rel_path(d, reject_traversal=False).rstrip("/") for d in vendor_dirs}
    test_set = {normalize_rel_path(d, reject_traversal=False).rstrip("/") for d in test_dirs}
    output_set = {normalize_rel_path(d, reject_traversal=False).rstrip("/") for d in (build_output_dirs or [])}
    vendor_set.discard("")
    test_set.discard("")
    output_set.discard("")
    output_set.discard(".")
    texts_by_file = dict(build_and_ci_contents)

    active_build_roots: set[str] = set()
    cpp_files_per_dir: dict[str, int] = {}
    all_dirs: set[str] = set()
    governing: list[str] = []

    for root_str, dirnames, filenames in os.walk(repo_root, topdown=True, followlinks=False):
        root_path = Path(root_str)
        # CR-A06: links and junctions are not entered (loop / tree outside the repository)
        dirnames[:] = discover_environment.walk_dirs_to_enter(root_path, dirnames, SKIP_WALK_DIRS)

        rel_dir = normalize_rel_path(str(root_path.relative_to(repo_root)), reject_traversal=False) or "."
        if rel_dir != ".":
            all_dirs.add(rel_dir)

        for fname in filenames:
            suffix = Path(fname).suffix.lower()
            if rel_dir != "." and _is_build_root_marker(fname):
                active_build_roots.add(rel_dir)
            if rel_dir == "." and _is_governing_root_marker(fname):
                if fname.lower() in {"makefile", "gnumakefile"}:
                    # A Makefile often only wraps another (maybe unrecognized) build tool; it governs the C/C++
                    # tree only when it compiles itself or delegates cleanly via $(MAKE) -C <subdir>.
                    mk_text = texts_by_file.get(fname, "")
                    if not (_MAKE_COMPILE_SIGNAL_RE.search(mk_text) or _make_delegates_to_subdir(repo_root, mk_text)):
                        continue
                governing.append(fname)
            if suffix in CPP_SOURCE_EXTENSIONS:
                cpp_files_per_dir[rel_dir] = cpp_files_per_dir.get(rel_dir, 0) + 1

    build_texts: list[tuple[str, str]] = []
    glob_roots: set[str] = set()
    for rel_file, raw_text in build_and_ci_contents:
        cleaned = _strip_comments_for_kind(raw_text, rel_file).replace("\\", "/")
        parent = normalize_rel_path(str(Path(rel_file).parent), reject_traversal=False) or "."
        build_texts.append((parent, cleaned))
        if _build_system_of_file(rel_file) is not None:
            glob_roots |= _recursive_glob_roots(rel_file, cleaned)

    def _subtree_has_cpp_source(d: str) -> bool:
        prefix = d + "/"
        return d in cpp_files_per_dir or any(sd.startswith(prefix) for sd in cpp_files_per_dir)

    def _subtree_has_build_root(d: str) -> bool:
        prefix = d + "/"
        return d in active_build_roots or any(br.startswith(prefix) for br in active_build_roots)

    def _is_under_set(d: str, root_set: set[str]) -> bool:
        return d in root_set or any(d.startswith(r + "/") for r in root_set)

    unreferenced: list[str] = []
    if governing and cpp_files_per_dir:
        sorted_dirs = sorted(all_dirs, key=lambda p: (p.count("/"), p))
        settled: list[str] = []  # flagged or referenced: the subtree is decided
        for rel_dir in sorted_dirs:
            if any(rel_dir.startswith(fp + "/") for fp in settled):
                continue
            parts = rel_dir.split("/")
            if any(part.lower() in SAFE_STANDARD_DIRS for part in parts):
                continue
            if _is_under_set(rel_dir, vendor_set) or _is_under_set(rel_dir, test_set):
                continue
            if _is_under_set(rel_dir, output_set):
                continue
            if _is_under_set(rel_dir, active_build_roots):
                continue
            if any(_is_under(rel_dir, g) for g in glob_roots):
                continue
            if _subtree_has_build_root(rel_dir):
                # Contains an active subproject; recurse to evaluate sibling subdirs individually
                continue
            if not _subtree_has_cpp_source(rel_dir):
                continue
            if _is_dir_referenced(rel_dir, build_texts):
                # A referenced directory takes its subtree with it (add_subdirectory, recursive find/glob, a
                # module path): its subdirectories are not judged by a word match of their own (CR-A01).
                settled.append(rel_dir)
                continue
            unreferenced.append(rel_dir)
            settled.append(rel_dir)

    counts = {"assigned": 0, "unreferenced": 0, "unassigned": 0, "build_output": 0}
    unassigned_dirs: set[str] = set()
    for d, n in cpp_files_per_dir.items():
        if d != "." and _is_under_set(d, output_set):
            counts["build_output"] += n
        elif d != "." and (
            _is_under_set(d, vendor_set) or _is_under_set(d, test_set) or _is_under_set(d, active_build_roots)
        ):
            counts["assigned"] += n
        elif any(_is_under(d, g) for g in glob_roots):
            counts["assigned"] += n
        elif not governing:
            counts["unassigned"] += n
            unassigned_dirs.add(d)
        elif any(d == u or d.startswith(u + "/") for u in unreferenced):
            counts["unreferenced"] += n
        else:
            counts["assigned"] += n

    # Report the top-most directories (a parent stands for its subdirectories).
    top_unassigned = sorted(
        d for d in unassigned_dirs if d == "." or not any(d.startswith(o + "/") for o in unassigned_dirs if o != ".")
    )
    if "." in top_unassigned:
        top_unassigned = ["."] + [d for d in top_unassigned if d != "."]
    total = sum(cpp_files_per_dir.values())
    return {
        "unreferenced_source_dirs": sorted(set(unreferenced)),
        "source_assignment": {
            "scope": "C/C++ source files",
            "total_files": total,
            "assigned_files": counts["assigned"],
            "unreferenced_files": counts["unreferenced"],
            "unassigned_files": counts["unassigned"],
            # S87: generated sources inside build output directories the auto manifest excludes
            "build_output_files": counts["build_output"],
            "build_output_dirs": sorted(output_set),
            "unassigned_dirs": top_unassigned,
            "governing_build_files": sorted(governing),
            "recursive_glob_roots": sorted(glob_roots),
        },
    }


def _detect_unreferenced_source_dirs(
    repo_root: Path,
    build_and_ci_contents: list[tuple[str, str]],
    vendor_dirs: list[str],
    test_dirs: list[str],
) -> list[str]:
    """Unreferenced C/C++ source directories (see _assign_cpp_sources)."""
    return _assign_cpp_sources(repo_root, build_and_ci_contents, vendor_dirs, test_dirs)["unreferenced_source_dirs"]


def _detect_build_systems(build_files: list[str]) -> list[dict[str, Any]]:
    by_system: dict[str, list[str]] = {}
    for rel in build_files:
        system = _build_system_of_file(rel)
        if system is not None:
            by_system.setdefault(system, []).append(rel)
    return [
        {"system": s, "cpp_capable": _BUILD_SYSTEM_CPP.get(s, False), "files": sorted(files)}
        for s, files in sorted(by_system.items())
    ]


def _ascii(text: str) -> str:
    return text.encode("ascii", "backslashreplace").decode("ascii")


def analysis_status_line(analysis: dict[str, Any]) -> str:
    """One ASCII line: complete or partial, and what the numbers refer to."""
    sa = analysis.get("source_assignment", {})
    total = int(sa.get("total_files", 0))
    # S87: generated sources inside excluded Cargo build output directories are named, not counted as unassigned
    out_n = int(sa.get("build_output_files", 0) or 0)
    out_dirs = [str(d) for d in sa.get("build_output_dirs", [])]
    out_extra = (f"; {out_n} in excluded Cargo build output dir(s): "
                 + ", ".join(_ascii(d) for d in out_dirs[:10])
                 + (f" (+{len(out_dirs) - 10} more)" if len(out_dirs) > 10 else "")) if out_n else ""
    if analysis.get("analysis_status") == "partial":
        dirs = [str(d) for d in sa.get("unassigned_dirs", [])]
        shown = ", ".join(_ascii(d) for d in dirs[:10]) + (f" (+{len(dirs) - 10} more)" if len(dirs) > 10 else "")
        return (
            f"ANALYSIS_STATUS: partial ({sa.get('unassigned_files', 0)} of {total} C/C++ source file(s) not assigned "
            f"to a recognized build system, in {len(dirs)} dir(s): {shown}; not excluded, review the build{out_extra})"
        )
    extra = f"; {sa.get('unreferenced_files', 0)} in unreferenced dir(s)" if sa.get("unreferenced_files") else ""
    return (
        f"ANALYSIS_STATUS: complete ({sa.get('assigned_files', 0)} of {total} C/C++ source file(s) assigned to a "
        f"recognized build system, vendor or test directory{extra}{out_extra})"
    )


# S87 (01.12.2026, Nachbesserung nach Review): Cargo build output directories under any name (target-main, target-rel,
# build.target-dir = ...). Since the second wave "unreferenced" is decided only under a C/C++ build system
# (_assign_cpp_sources), so the build-script / proc-macro executables of a Cargo output directory with its own name
# entered the SBOM. Defence in depth, because every file of the repository under test can be forged:
#   (a) only Cargo's INTERMEDIATE directories of a profile directory are excluded (<dir>/<profile>/build, deps,
#       .fingerprint, incremental; also <dir>/<triple>/<profile>/...); finished artifacts (<dir>/<profile>/app.exe)
#       stay in the SBOM, as in the plain 'target';
#   (b) a directory is recognised only with BOTH content markers (CACHEDIR.TAG written by cargo AND .rustc_info.json
#       with rustc_fingerprint) AND the structure itself (a profile directory holding .fingerprint and deps as real
#       directories); one marker never suffices, a name never counts;
#   (c) a directory with files tracked by git is never excluded (build output is not checked in); without git the
#       check is named as not possible (CARGO_OUTPUT_GIT_CHECK), the other conditions still apply;
#   (d) a directory holding an ecosystem marker file of discover() (package.json, requirements.txt, Cargo.toml, ...)
#       is never excluded; nor one the build references, nor a distribution candidate (detected_output_dirs, so the
#       root 'target' stays as before), nor anything behind a link/junction or inside a directory the walk skips.
CACHEDIR_TAG_SIGNATURE = sbom_common_cargo.CARGO_CACHEDIR_TAG_SIGNATURE  # one recognition (sbom_common)
_cargo_output_markers = sbom_common_cargo.cargo_output_markers
CARGO_OUTPUT_REASON = "CARGO_BUILD_OUTPUT_DIR"
_CARGO_CONFIG_NAMES = ("config.toml", "config")  # <dir>/.cargo/config.toml, older <dir>/.cargo/config (both TOML)
_CARGO_MARKER_FILES = ("CACHEDIR.TAG", ".rustc_info.json")
# the intermediate directories of a Cargo profile directory: the only ones the auto manifest excludes
CARGO_INTERMEDIATE_DIRS: tuple[str, ...] = sbom_common_cargo.CARGO_INTERMEDIATE_DIRS
# a profile directory has both (Cargo creates them for every build); a marker file alone is no structure
_CARGO_PROFILE_STRUCTURE: tuple[str, ...] = sbom_common_cargo.CARGO_PROFILE_STRUCTURE
# N-4: git runs only through scan_lfs_and_staging.run_git_safely (the kit's one safe git call: no GIT_* of the
# caller, core.fsmonitor off, protocol.allow=never, no prompt, no optional locks, no lazy fetch)


def _cmp(rel: str) -> str:
    """A repository-relative path for comparisons: case-folded where the file system folds case (Windows)."""
    return os.path.normcase(rel.replace("/", os.sep)).replace(os.sep, "/")


def _under(rel: str, base: str) -> bool:
    a, b = _cmp(rel), _cmp(base)
    return a == b or a.startswith(b + "/")


def _real_dir(path: Path) -> bool:
    try:
        return path.is_dir() and not discover_environment.is_link_dir(path)
    except OSError:
        return False


def _cargo_profiles(dir_path: Path, rel: str) -> list[str]:
    """Profile directories below a Cargo output directory (repository-relative): <rel>/<profile> or
    <rel>/<triple>/<profile> holding .fingerprint and deps as real directories (no links/junctions)."""
    found: list[str] = []

    def children(p: Path) -> list[str]:
        try:
            return sorted(n for n in os.listdir(p) if not n.startswith("."))
        except OSError:
            return []

    for name in children(dir_path):
        child = dir_path / name
        if not _real_dir(child):
            continue
        if all(_real_dir(child / s) for s in _CARGO_PROFILE_STRUCTURE):
            found.append(f"{rel}/{name}")
            continue
        for sub in children(child):
            grand = child / sub
            if _real_dir(grand) and all(_real_dir(grand / s) for s in _CARGO_PROFILE_STRUCTURE):
                found.append(f"{rel}/{name}/{sub}")
    return found


def _cargo_config_target_dirs(root: Path, config_rel_files: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """build.target-dir of the repository's own Cargo configuration files: ({rel dir: [config file]}, notes).

    Cargo resolves a relative build.target-dir against the directory that holds the ``.cargo`` directory. A value
    outside the repository, the repository root itself, a path through a link/junction (every component is checked),
    one inside a directory the analysis walk does not enter (SKIP_WALK_DIRS, a virtualenv) or an unreadable file is
    only noted. Both sides are compared after resolving (8.3 short names such as ADMINI~1 = the long name).
    CARGO_TARGET_DIR is not read: it is the environment of this analysis, not a statement of the repository.
    """
    named: dict[str, list[str]] = {}
    notes: list[str] = []
    for rel_cfg in sorted(set(config_rel_files)):
        cfg_path = root / rel_cfg
        try:
            data = load_toml(cfg_path.read_text(encoding="utf-8-sig", errors="replace"))
        except (OSError, ValueError, RecursionError) as exc:
            notes.append(f"{rel_cfg}: not readable ({type(exc).__name__})")
            continue
        build = data.get("build") if isinstance(data, dict) else None
        value = build.get("target-dir") if isinstance(build, dict) else None
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip() or "\x00" in value:
            notes.append(f"{rel_cfg}: build.target-dir is not a usable non-empty string")
            continue
        base = cfg_path.parent.parent  # the directory holding .cargo/
        lexical = Path(value) if os.path.isabs(value) else base / value
        # N2: a link/junction anywhere on the way (also a parent such as 'jlink/sub') is not followed
        link_on_way = ""
        if not os.path.isabs(value):
            cur = base
            for part in Path(value).parts:
                cur = cur.parent if part == ".." else (cur if part == "." else cur / part)
                if part not in (".", "..") and os.path.lexists(cur) and discover_environment.is_link_dir(cur):
                    link_on_way = normalize_rel_path(os.path.relpath(str(cur), str(root)), reject_traversal=False)
                    break
        if link_on_way:
            notes.append(f"{rel_cfg}: build.target-dir '{value}' runs through the link/junction '{link_on_way}'; "
                          "not followed, nothing excluded")
            continue
        try:
            real = lexical.resolve()
            rel = normalize_rel_path(os.path.relpath(str(real), str(root)), reject_traversal=False)
        except (OSError, ValueError, RuntimeError):  # another drive on Windows, a link loop
            rel = ""
        if not rel or rel in (".", "..") or rel.startswith("../"):
            what = "is the repository root" if rel == "." else "lies outside the repository"
            notes.append(f"{rel_cfg}: build.target-dir '{value}' {what}; nothing excluded for it")
            continue
        rel = rel.rstrip("/")
        parts = rel.split("/")
        if any(p in SKIP_WALK_DIRS for p in parts) or any(
                is_virtualenv_dir(root.joinpath(*parts[:i + 1])) for i in range(len(parts))):
            notes.append(f"{rel_cfg}: build.target-dir '{value}' lies in a directory the analysis does not enter "
                         f"({rel}); nothing excluded for it")
            continue
        named.setdefault(rel, []).append(f"build.target-dir in {rel_cfg}")
    return named, notes


def _git_marker_at_or_above(root: Path) -> str:
    """N-2: the first '.git' (directory or file: work tree, linked worktree, submodule) at or above ``root``, else ''."""
    cur = root
    while True:
        cand = cur / ".git"
        if os.path.lexists(cand):
            return str(cand)
        if cur.parent == cur:
            return ""
        cur = cur.parent


def _git_reason(proc: subprocess.CompletedProcess | None, what: str) -> str:
    """N-2: the real reason a git call did not answer; dubious ownership named with the safe.directory hint."""
    if proc is None:
        return f"git {what} did not run (no start or timed out)"
    err = proc.stderr.decode("utf-8", "replace")
    if "dubious ownership" in err or "safe.directory" in err:
        return (f"git refuses the repository (dubious ownership: the work tree belongs to another user; allow it with "
                "'git config --global --add safe.directory <path>' - the kit does not set it)")
    first = (err.strip().splitlines() or [""])[0][:160]
    return f"git {what} exit {proc.returncode}" + (f" ({first})" if first else "")


def _git_tracked_under(root: Path, rels: list[str]) -> tuple[set[str] | None, str, bool]:
    """(directories among rels that git knows, description, fail_closed).

    A directory counts as known when the index holds a file below it, a gitlink (submodule, mode 160000) at, above or
    below it (N-3: files of a submodule are not visible to the parent repository), compared case-insensitively on
    Windows or with core.ignorecase (':(literal,icase)', N-3). The calls run through scan_lfs_and_staging.run_git_safely,
    the kit's one safe git call (N-4).

    N-2: when '.git' lies at or above the root and the check cannot run with success (git missing, exit != 0, time
    out, dubious ownership) the result is fail_closed=True: the caller excludes nothing. Only when no git work tree
    exists at all (no '.git' at or above the root) is (None, 'not possible: ...', False) returned and the other
    conditions decide alone.
    """
    if not rels:
        return set(), "not needed (no intermediate directory to exclude)", False
    marker = _git_marker_at_or_above(root)
    rejected: list[dict[str, str]] = []
    git = discover_environment.resolve_tool("git", [str(root)], rejected=rejected)
    if not marker:
        why = "git not found on PATH (outside the repository under test)" if not git else "no '.git' at or above it"
        return None, f"not possible: the repository root is no git work tree ({why})", False
    if not git:
        return None, (f"FAILED: '{marker}' exists but git was not found on PATH (outside the repository under test); "
                      "nothing excluded"), True

    def run(args: list[str]) -> subprocess.CompletedProcess | None:
        return scan_lfs_and_staging.run_git_safely(git, root, args, [str(root)], timeout=300)

    probe = run(["rev-parse", "--is-inside-work-tree"])
    if probe is None or probe.returncode != 0 or probe.stdout.strip() != b"true":
        return None, f"FAILED: '{marker}' exists but {_git_reason(probe, 'rev-parse')}; nothing excluded", True
    # K3 (auto run 03.12.2026): a project inside a foreign work tree that git does not track (no tracked file below the
    # root, or the root ignored there) is the same as no work tree: "not tracked" says nothing about it. The Cargo
    # decision then rests on the content markers alone, as without git.
    speaks, statement = scan_lfs_and_staging.git_project_statement(git, root)
    if speaks is None:
        return None, f"FAILED: '{marker}' exists but {statement}; nothing excluded", True
    if not speaks:
        return None, f"not possible: {statement}", False
    cfg = run(["config", "--get", "--type=bool", "core.ignorecase"])
    icase = os.name == "nt" or (cfg is not None and cfg.returncode == 0 and cfg.stdout.strip() == b"true")
    magic = ":(literal,icase)" if icase else ":(literal)"
    ancestors = sorted({"/".join(r.split("/")[:i]) for r in rels for i in range(1, r.count("/") + 1)})
    listing = run(["ls-files", "-s", "-z", "--cached", "--", *(f"{magic}{r}" for r in [*rels, *ancestors])])
    if listing is None or listing.returncode != 0:
        return None, f"FAILED: {_git_reason(listing, 'ls-files')}; nothing excluded", True
    fold = (lambda s: s.casefold()) if icase else (lambda s: s)  # noqa: E731
    entries: list[tuple[str, str]] = []
    for raw in listing.stdout.decode("utf-8", "surrogateescape").split("\x00"):
        meta, tab, path = raw.partition("\t")
        if tab:
            entries.append((meta.split(" ", 1)[0], fold(path)))
    known: set[str] = set()
    for r in rels:
        fr = fold(r)
        for mode, path in entries:
            below = path == fr or path.startswith(fr + "/")
            above_link = mode == "160000" and (fr == path or fr.startswith(path + "/"))
            if below or above_link:
                known.add(r)
                break
    links = sum(1 for mode, _ in entries if mode == "160000")
    return known, (f"checked with git ls-files ({'case-insensitive' if icase else 'case-sensitive'}, gitlinks "
                   f"{links}): {len(known)} of {len(rels)} intermediate director(y/ies) hold tracked files or lie in a "
                   "submodule"), False


def _detect_cargo_output_dirs(
    root: Path,
    marker_dirs: dict[str, list[str]],
    config_rel_files: list[str],
    detected_output_dirs: list[str],
    build_refs: dict[str, Any],
    ecosystem_files: list[str],
    dirs_searched: int,
) -> dict[str, Any]:
    """S87: Cargo build output directories and what the auto manifest does with each, and why (see the block comment).

    marker_dirs: rel dir -> content markers, collected by the analysis walk (it does not enter links/junctions).
    Every entry carries "recognised" (both markers and a profile structure), "excluded" (intermediate directories the
    auto manifest excludes) and "kept" ([{dir, why}] for each intermediate directory it does not exclude).
    """
    named, notes = _cargo_config_target_dirs(root, config_rel_files)
    out_dirs = [normalize_rel_path(d, reject_traversal=False).rstrip("/") for d in detected_output_dirs]
    entries: list[dict[str, Any]] = []
    planned: list[str] = []
    for d in sorted(set(marker_dirs) | set(named)):
        path = root / d
        markers = list(marker_dirs.get(d) or (_cargo_output_markers(path) if _real_dir(path) else []))
        entry: dict[str, Any] = {"dir": d, "markers": markers, "named_by": named.get(d, []), "recognised": False,
                                 "profiles": [], "excluded": [], "kept": []}
        entries.append(entry)
        if not _real_dir(path):
            entry["why"] = "not a directory (or a link/junction, not followed)"
            continue
        if len(markers) < len(_CARGO_MARKER_FILES):
            entry["why"] = ("not recognised: " + (", ".join(markers) if markers else "no Cargo content marker")
                            + "; both CACHEDIR.TAG written by cargo and .rustc_info.json with rustc_fingerprint are "
                            "required (one marker never suffices)")
            continue
        profiles = _cargo_profiles(path, d)
        if not profiles:
            entry["why"] = "not recognised: no Cargo profile directory with .fingerprint and deps below it"
            continue
        entry["recognised"] = True
        entry["profiles"] = profiles
        overlap = sorted(o for o in out_dirs if o and (_under(o, d) or _under(d, o)))
        if overlap:
            entry["why"] = ("distribution candidate (detected_output_dirs: " + ", ".join(overlap)
                            + "); left as it is, its intermediate directories can still reach the SBOM through Syft")
            continue
        entry["planned"] = [f"{p}/{s}" for p in profiles for s in CARGO_INTERMEDIATE_DIRS if _real_dir(root / p / s)]
        planned.extend(entry["planned"])
    tracked, git_check, git_closed = _git_tracked_under(root, sorted(set(planned)))
    for entry in entries:
        for sub in entry.pop("planned", []):
            eco = sorted(f for f in ecosystem_files if _under(f, sub))
            refs = sorted(str(r) for r in build_refs
                          if _under(normalize_rel_path(str(r), reject_traversal=False).rstrip("/"), sub))
            if glob_unsafe_chars(sub):
                # N-1: a name with glob metacharacters is never excluded automatically (AUTO_GLOB_UNSAFE_PATH)
                entry["kept"].append({"dir": sub, "why": f"{AUTO_GLOB_UNSAFE_PATH}: its path contains glob "
                                      f"metacharacter(s) or unsafe name edges {glob_unsafe_shown(sub)} that a scanner reads "
                                      "as a pattern (it could exclude other, checked-in paths)"})
            elif git_closed:
                # N-2: '.git' exists and the git check did not answer: fail-closed
                entry["kept"].append({"dir": sub, "why": "the git check failed while '.git' exists (see "
                                      "CARGO_OUTPUT_GIT_CHECK); nothing is excluded without it"})
            elif tracked is not None and sub in tracked:
                entry["kept"].append({"dir": sub, "why": "holds files tracked by git or lies in a git submodule "
                                      "(build output is not checked in)"})
            elif eco:
                entry["kept"].append({"dir": sub, "why": "holds ecosystem marker file(s) of the discovery: "
                                      + ", ".join(eco[:5]) + (f" (+{len(eco) - 5} more)" if len(eco) > 5 else "")})
            elif refs:
                entry["kept"].append({"dir": sub, "why": "referenced by the build: " + ", ".join(refs[:5])})
            else:
                entry["excluded"].append(sub)
        if entry["recognised"] and "why" not in entry:
            entry["why"] = ("Cargo build output (" + ", ".join(entry["markers"]) + "; profile(s): "
                            + ", ".join(entry["profiles"]) + ")")
    return {
        "scope": ("Cargo build output directories: CACHEDIR.TAG written by cargo AND .rustc_info.json AND a profile "
                  "directory with .fingerprint and deps; excluded are only its intermediate directories ("
                  + ", ".join(CARGO_INTERMEDIATE_DIRS) + "); links/junctions are not entered"),
        "directories_searched": dirs_searched,
        "git_check": git_check,
        "dirs": entries,
        "notes": notes,
        "excluded_dirs": sorted(s for e in entries for s in e["excluded"]),
    }


# E3 (user decision 02.12.2026): in AUTO mode the git-ignored directories of the top two levels are excluded from the
# scans (auto manifest exclude_paths, reason GIT_IGNORED_DIR) - .tools with a JDK, a local tool cache, an agent's
# worktree are build state, not the product. KEPT (in doubt: kept and named) are a directory
#   - whose name has glob metacharacters (AUTO_GLOB_UNSAFE_PATH),
#   - that overlaps a distribution candidate (detected_output_dirs),
#   - whose name is an output directory of an MSBuild project of the repository (<OutDir>/<IntDir>/<OutputPath>/...;
#     pilot: $(SolutionDir)..\Output\... -> 'Sources/Output' with the product EXE) or a generic output/delivery name,
#   - whose name is a dependency directory (node_modules, packages, vendor, third_party, ...: its packages belong in the
#     SBOM),
#   - that holds a file tracked by git (force-added content is no ignored build state; .gitignore cannot remove
#     checked-in content from the SBOM), or ecosystem marker files of the discovery, or that the build references.
# Without git, without a work tree or when git does not answer NOTHING is excluded (GIT_IGNORED_DIRS_NOT_CHECKED).
# Only the top two levels (as the enrich step's SCANNED_GIT_IGNORED_DIRS): deeper ignored directories are build
# intermediates inside product source trees (Sources/<project>/Release) where the product binaries can lie; they stay
# in the scans. A level-two directory below an ignored level-one directory is covered by it (its files are counted
# there). Manifest mode is not touched (a checked-in manifest decides; the enrich step names the directories).
GIT_IGNORED_DIR_REASON = "GIT_IGNORED_DIR"
GIT_IGNORED_DIR_EXCLUDED = "GIT_IGNORED_DIR_EXCLUDED"
GIT_IGNORED_DIR_KEPT = "GIT_IGNORED_DIR_KEPT"
GIT_IGNORED_DIRS_LINE = "GIT_IGNORED_DIRS"
GIT_IGNORED_DIRS_NOT_CHECKED = "GIT_IGNORED_DIRS_NOT_CHECKED"
# K3 (auto run 03.12.2026): git answers, but says nothing about the project (scan_lfs_and_staging.git_project_statement)
GIT_IGNORED_DIRS_NOT_EVALUATED = "GIT_IGNORED_DIRS_NOT_EVALUATED"
GIT_IGNORED_MAX_CANDIDATES = 5000
GIT_IGNORED_FILE_COUNT_LIMIT = 200000
GIT_IGNORED_SWITCH = ("run_sbom_pipeline.sh --scan-git-ignored / Invoke-SbomPipeline.ps1 -ScanGitIgnored / "
                      "analyze_ci_build.py --no-exclude-git-ignored")
_GIT_IGNORED_OUTPUT_NAMES = frozenset({
    "out", "output", "outputs", "dist", "bin", "release", "releases", "publish", "artifacts", "artifact", "deploy",
    "deployment", "delivery", "package", "installer", "installers", "setup", "redist", "ship", "target", "x64", "x86",
    "win32", "win64", "arm64", "debug", "site", "_site", "_build", "book", "public",
})
_GIT_IGNORED_DEPENDENCY_NAMES = frozenset({
    "node_modules", "packages", "vendor", "third_party", "thirdparty", "third-party", "external", "externals", "deps",
    "dependencies", "lib", "libs", "sdk", "sdks", ".venv", "venv", "env", ".nuget", "vcpkg_installed", "bower_components",
    "jspm_packages", ".m2", ".gradle", "conan",
})
_MSBUILD_OUTPUT_RE = re.compile(
    r"<(OutDir|IntDir|OutputPath|BaseOutputPath|BaseIntermediateOutputPath|PublishDir)\b[^>]*>([^<]+)</\1>", re.IGNORECASE)
_MSBUILD_PROJECT_SUFFIXES = (".vcxproj", ".csproj", ".vbproj", ".fsproj", ".props", ".targets")


def _msbuild_output_names(root: Path, analysis: dict[str, Any]) -> dict[str, str]:
    """E3: casefolded directory names in the output paths of the repository's MSBuild projects -> 'file: <Tag>value'."""
    names: dict[str, str] = {}
    for rel in analysis.get("build_files") or []:
        if not str(rel).lower().endswith(_MSBUILD_PROJECT_SUFFIXES):
            continue
        path = root / str(rel)
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            text = discover_environment.read_text_detect(path)
        except OSError:
            continue
        for m in _MSBUILD_OUTPUT_RE.finditer(text):
            value = m.group(2).strip()
            for seg in re.split(r"[\\/]+", value):
                seg = seg.strip()
                if seg and seg not in (".", "..") and "$(" not in seg and "%" not in seg:
                    names.setdefault(seg.casefold(), f"{rel}: <{m.group(1)}>{value}")
    return names


def _count_files(path: Path) -> str:
    """E3: files below ``path`` (links/junctions not entered); 'N+' when the limit is reached."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        dirnames[:] = [d for d in dirnames if not discover_environment.is_link_dir(Path(dirpath) / d)]
        count += len(filenames)
        if count >= GIT_IGNORED_FILE_COUNT_LIMIT:
            return f"{GIT_IGNORED_FILE_COUNT_LIMIT}+"
    return str(count)


def git_ignored_dir_review(root: Path, analysis: dict[str, Any], enabled: bool = True) -> dict[str, Any]:
    """E3: what the auto manifest does with each git-ignored directory of the top two levels, and why.

    {"status": checked|off|not_checked|not_evaluated (K3), "why", "checked", "capped", "dirs": [{dir, files, action,
    kind, why}],
    "excluded": [dir, ...]}. action: excluded | kept | default (already excluded by the kit's default globs)."""
    review: dict[str, Any] = {"status": "", "why": "", "checked": 0, "capped": False, "dirs": [], "excluded": []}
    if not enabled:
        review.update(status="off", why=f"switched off ({GIT_IGNORED_SWITCH})")
        return review
    marker = _git_marker_at_or_above(root)
    git = discover_environment.resolve_tool("git", [str(root)])
    if not marker:
        review.update(status="not_checked", why="the repository root is no git work tree (no '.git' at or above it)")
        return review
    if not git:
        review.update(status="not_checked", why="git not found on PATH (outside the repository under test)")
        return review
    # K3 (auto run 03.12.2026): git says something about the project only when a file below the root is tracked and
    # the root itself is not ignored (a project copied as an ignored subfolder into a foreign repository: every folder
    # is "git-ignored" there). Otherwise E3 is skipped: nothing is excluded, GIT_IGNORED_DIRS_NOT_EVALUATED names why.
    speaks, statement = scan_lfs_and_staging.git_project_statement(git, root)
    if speaks is None:
        review.update(status="not_checked", why=f"{statement}; nothing excluded")
        return review
    if not speaks:
        review.update(status="not_evaluated", why=statement)
        return review
    review["git_statement"] = statement
    candidates: list[str] = []
    try:
        level1 = sorted(
            (p for p in root.iterdir() if p.name != ".git" and _real_dir(p) and not (p / ".git").exists()),
            key=lambda p: p.name,
        )
    except OSError as exc:
        review.update(status="not_checked", why=f"the repository root cannot be listed ({exc})")
        return review
    candidates.extend(p.name for p in level1)
    for top in level1:
        if top.name.casefold() in _GIT_IGNORED_DEPENDENCY_NAMES:
            continue  # kept when ignored; its children are not asked
        try:
            children = sorted(
                (c for c in top.iterdir() if c.name != ".git" and _real_dir(c) and not (c / ".git").exists()),
                key=lambda c: c.name,
            )
        except OSError:
            continue
        for child in children:
            if len(candidates) >= GIT_IGNORED_MAX_CANDIDATES:
                review["capped"] = True
                break
            candidates.append(f"{top.name}/{child.name}")
    ignored, why = scan_lfs_and_staging.check_ignored_dirs(git, root, candidates, timeout=120)
    if ignored is None:
        review.update(status="not_checked", why=f"{why}; nothing excluded")
        return review
    review.update(status="checked", checked=len(candidates))
    named = sorted(c for c in ignored if "/" not in c or c.split("/", 1)[0] not in ignored)
    out_dirs = [normalize_rel_path(str(d), reject_traversal=False).rstrip("/") for d in
                analysis.get("detected_output_dirs") or []]
    cargo_dirs = [normalize_rel_path(str(e.get("dir") or ""), reject_traversal=False).rstrip("/")
                  for e in (analysis.get("cargo_output_dirs") or {}).get("dirs", [])
                  if isinstance(e, dict) and e.get("recognised")]
    msbuild = _msbuild_output_names(root, analysis)
    eco_files = sorted({str(f) for e in (analysis.get("ecosystems") or {}).values() if isinstance(e, dict)
                        for f in e.get("files", [])})
    build_refs = (analysis.get("discovery") or {}).get("build_referenced_dirs") or {}
    tracked, _tracked_desc, closed = _git_tracked_under(root, named) if named else (set(), "", False)
    for d in named:
        name = d.rsplit("/", 1)[-1].casefold()
        entry: dict[str, Any] = {"dir": d, "files": _count_files(root / d), "action": "kept"}
        overlap = sorted(o for o in out_dirs if o and (_under(o, d) or _under(d, o)))
        cargo_overlap = sorted(c for c in cargo_dirs if c and (_under(c, d) or _under(d, c)))
        eco = [f for f in eco_files if _under(f, d)]
        refs = sorted(str(r) for r in build_refs if _under(normalize_rel_path(str(r), reject_traversal=False), d))
        if glob_unsafe_chars(d):
            entry.update(kind="glob_unsafe", why=f"{AUTO_GLOB_UNSAFE_PATH}: its path contains glob metacharacter(s) "
                         f"or unsafe name edges {glob_unsafe_shown(d)}")
        elif matches_any_glob(f"{d}/x", baseline_exclude_paths()):  # merge: the extendable baseline
            entry.update(action="default", kind="default", why="already excluded by the kit's default exclusions")
        elif overlap:
            entry.update(kind="distribution", why="distribution candidate (detected_output_dirs: "
                         + ", ".join(overlap) + ")")
        elif cargo_overlap:
            entry.update(kind="cargo_output", why="recognised Cargo build output directory ("
                         + ", ".join(cargo_overlap)
                         + "; intermediates handled by CARGO_BUILD_OUTPUT_DIR, not legacy source)")
        elif name in msbuild:
            entry.update(kind="msbuild_output", why=f"output directory of an MSBuild project ({msbuild[name]})")
        elif name in _GIT_IGNORED_OUTPUT_NAMES:
            entry.update(kind="output_name", why="generic build output / delivery directory name (kept in doubt: it "
                         "may hold the product)")
        elif name in _GIT_IGNORED_DEPENDENCY_NAMES:
            entry.update(kind="dependency_name", why="dependency directory name (its packages belong in the SBOM)")
        elif closed:
            entry.update(kind="git_check_failed", why="the git check of tracked files failed while '.git' exists; "
                         "nothing is excluded without it")
        elif tracked is not None and d in tracked:
            entry.update(kind="tracked", why="holds files tracked by git (checked-in content is not ignored build "
                         "state; .gitignore does not remove it)")
        elif eco:
            entry.update(kind="ecosystem", why="holds ecosystem marker file(s) of the discovery: " + ", ".join(eco[:5])
                         + (f" (+{len(eco) - 5} more)" if len(eco) > 5 else ""))
        elif refs:
            entry.update(kind="build_referenced", why="referenced by the build: " + ", ".join(refs[:5]))
        else:
            entry.update(action="excluded", kind="excluded", why="git-ignored; not a build output, distribution or "
                         "dependency directory, no tracked file, not referenced by the build")
            review["excluded"].append(d)
        review["dirs"].append(entry)
    return review


def git_ignored_dir_lines(analysis: dict[str, Any], manifest: dict[str, Any] | None = None) -> list[str]:
    """E3: one line per git-ignored directory and one 'N of M' line, bound to the written manifest (N counts what
    THIS manifest's exclude_paths with reason GIT_IGNORED_DIR exclude)."""
    review = analysis.get("git_ignored_dirs")
    if not isinstance(review, dict) or not review.get("status"):
        return []
    status = review.get("status")
    if status != "checked":
        tail = ("; the enrich step names git-ignored directories the components come from (SCANNED_GIT_IGNORED_DIRS)")
        if status == "off":
            return [f"{GIT_IGNORED_DIRS_LINE}: {review.get('why')}: no git-ignored directory is excluded{tail}"]
        if status == "not_evaluated":
            return [f"{GIT_IGNORED_DIRS_NOT_EVALUATED}: {_ascii(str(review.get('why')))}; E3 is skipped, no "
                    f"directory is excluded as git-ignored{tail}"]
        return [f"{GIT_IGNORED_DIRS_NOT_CHECKED}: {review.get('why')}; no git-ignored directory is excluded{tail}"]
    in_manifest = {str(e.get("glob")) for e in (manifest or {}).get("exclude_paths") or []
                   if isinstance(e, dict) and e.get("reason") == GIT_IGNORED_DIR_REASON}
    lines: list[str] = []
    kinds: dict[str, int] = {}
    excluded = kept = default = 0
    for e in review.get("dirs") or []:
        d, files = _ascii(str(e.get("dir"))), str(e.get("files"))
        if e.get("action") == "excluded" and (manifest is None or f"{e.get('dir')}/**" in in_manifest):
            excluded += 1
            lines.append(f"{GIT_IGNORED_DIR_EXCLUDED}: '{d}/**' ({files} file(s)): {e.get('why')}; excluded from every "
                         f"scan by the auto manifest (exclude_paths reason {GIT_IGNORED_DIR_REASON})")
        elif e.get("action") == "default":
            default += 1
        else:
            kept += 1
            kinds[str(e.get("kind"))] = kinds.get(str(e.get("kind")), 0) + 1
            lines.append(f"{GIT_IGNORED_DIR_KEPT}: '{d}' ({files} file(s)): {_ascii(str(e.get('why')))}; it stays in "
                         "the scans")
    total = excluded + kept + default
    why_kept = ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())) or "none"
    capped = (f"; candidate list capped at {GIT_IGNORED_MAX_CANDIDATES}" if review.get("capped") else "")
    lines.append(f"{GIT_IGNORED_DIRS_LINE}: {excluded} of {total} git-ignored director(y/ies) of the top two levels "
                 f"excluded from the scans, {kept} kept ({why_kept}), {default} already excluded by the kit's defaults; "
                 f"{review.get('checked')} director(y/ies) checked with one git check-ignore call{capped}; deeper levels "
                 f"are not checked and stay in the scans; switch off: {GIT_IGNORED_SWITCH}")
    return lines


# E2 (user decision 02.12.2026): auto mode does not guess the product version. When no version file is found, the
# kit's own patterns are tried on the build scripts at the repository root; only ONE file/value found is written as a
# PROPOSAL (auto-manifest.json suggestions.version_source, AUTO_VERSION_SOURCE_SUGGESTION line). It is never read: the
# version stays the marked placeholder until a checked-in manifest takes the proposal.
_VERSION_SUGGESTION_PATTERNS: tuple[tuple[str, str], ...] = (
    ("*.ps1", r"^\s*\[string\]\s*\$Version\s*=\s*['\"]([0-9][0-9.]*)['\"]"),
    ("*.ps1", r"^\s*\$Version\s*=\s*['\"]([0-9][0-9.]*)['\"]"),
    ("*.sh", r"^\s*(?:export\s+)?VERSION=['\"]?([0-9][0-9.]*)"),
    ("CMakeLists.txt", r"^\s*project\s*\([^)]*\bVERSION\s+([0-9][0-9.]*)"),
    # K5 (auto run 03.12.2026): a Conan recipe's class attribute version = "1.2.3" / "v1.2.3" (the 'v' is no part of
    # the version: the pattern captures the digit form only; any other spelling gives no suggestion)
    ("conanfile.py", r"^\s*version\s*=\s*['\"]v?([0-9][0-9.]*)['\"]"),
)


def suggest_version_source(root: Path) -> dict[str, Any]:
    """E2: {"found": [{file, pattern, value, line}], "suggestion": the one entry or None} from the root's scripts."""
    found: list[dict[str, Any]] = []
    for glob, pattern in _VERSION_SUGGESTION_PATTERNS:
        for path in sorted(root.glob(glob), key=lambda p: p.name):
            if not path.is_file() or path.is_symlink():
                continue
            value, _line = version_from_pattern(path, pattern, path.name)
            if not value or any(f["file"] == path.name and f["value"] == value for f in found):
                continue
            compiled = re.compile(pattern)
            text = discover_environment.read_text_detect(path)
            line_no = next((no for no, line in enumerate(text.splitlines(), 1) if compiled.search(line)), 0)
            found.append({"file": path.name, "pattern": pattern, "value": value, "line": line_no})
    return {"found": found, "suggestion": found[0] if len(found) == 1 else None}


def version_suggestion_line(analysis: dict[str, Any], manifest: dict[str, Any]) -> str:
    """E2: the AUTO_VERSION_SOURCE_SUGGESTION line ('' when the manifest has a version source)."""
    if (manifest.get("product") or {}).get("version_source"):
        return ""
    review = analysis.get("version_source_suggestion") or {}
    found = review.get("found") or []
    sug = review.get("suggestion")
    if sug:
        return (f"AUTO_VERSION_SOURCE_SUGGESTION: {sug['file']} line {sug['line']} gives '{sug['value']}' with the "
                f"pattern {sug['pattern']!r}; NOT used (auto mode does not guess the version, it stays the marked "
                "placeholder): take suggestions.version_source of auto-manifest.json into product.version_source of a "
                "checked-in .sbom/manifest.json")
    if found:
        listed = "; ".join(f"{f['file']} line {f['line']} '{f['value']}'" for f in found[:10])
        return (f"AUTO_VERSION_SOURCE_SUGGESTION: none - {len(found)} different candidates ({listed}); set "
                "product.version_source in a checked-in .sbom/manifest.json")
    not_used = analysis.get("version_source_not_used") or []
    if not_used:
        nu = not_used[-1]
        return _ascii(f"AUTO_VERSION_SOURCE_SUGGESTION: {nu['file']} gives '{nu['value']}' ({nu['why']}); NOT used "
                      "(auto mode takes the product version only from a file at the repository root; it stays the "
                      "marked placeholder): if this file states the product version, set product.version_source in a "
                      "checked-in .sbom/manifest.json")
    return ("AUTO_VERSION_SOURCE_SUGGESTION: none - no version file and no version assignment found in the build "
            "scripts at the repository root (" + ", ".join(sorted({g for g, _ in _VERSION_SUGGESTION_PATTERNS})) + ")")


# K1 (auto run 03.12.2026): find_package() names of the CMake files are hints only - a find_package states neither the
# version nor where the package comes from, so no component is made of it. They are named (CMAKE_FIND_PACKAGE_HINTS)
# and prepared as suggestions.declared_components entries ('TODO' values) in the auto manifest. CMake's own helper
# modules are no dependency and are skipped (named in the line).
CMAKE_FIND_PACKAGE_HINTS = "CMAKE_FIND_PACKAGE_HINTS"
_CMAKE_HELPER_MODULES = frozenset({"threads", "pkgconfig"})


def cmake_find_package_hints(root: Path, analysis: dict[str, Any]) -> dict[str, Any]:
    """{"files": N CMakeLists.txt read, "hints": [{name, min_version, file, line, conditional}], "skipped": [...]}."""
    eco = (analysis.get("ecosystems") or {}).get("cpp_cmake")
    files = sorted({str(f) for f in (eco.get("files") or [])}) if isinstance(eco, dict) else []
    hints: list[dict[str, Any]] = []
    skipped: list[str] = []
    unreadable: list[str] = []
    for rel in files:
        path = root / rel
        if not path.is_file() or path.is_symlink():
            continue
        report = recipe_static_to_cdx.read_cmakelists(path, normalize_rel_path(rel, reject_traversal=False))
        if report.get("status") != "read":
            unreadable.append(f"{rel} ({report.get('why')})")
            continue
        for fp in report.get("find_package") or []:
            entry = {**fp, "file": report["file"]}
            if str(fp["name"]).casefold() in _CMAKE_HELPER_MODULES:
                skipped.append(str(fp["name"]))
            else:
                hints.append(entry)
    return {"files": len(files), "hints": hints, "skipped": sorted(set(skipped)), "unreadable": unreadable}


def cmake_find_package_line(analysis: dict[str, Any], manifest: dict[str, Any]) -> str:
    """K1: the CMAKE_FIND_PACKAGE_HINTS line ('' without CMake files)."""
    review = analysis.get("cmake_find_package")
    if not isinstance(review, dict) or not review.get("files"):
        return ""
    listed = (manifest.get("suggestions") or {}).get("declared_components_find_package") or []
    skipped = review.get("skipped") or []
    unreadable = review.get("unreadable") or []
    return _ascii(f"{CMAKE_FIND_PACKAGE_HINTS}: {len(listed)} package name(s) from find_package() in "
                  f"{review.get('files')} CMakeLists.txt" + (": " + ", ".join(listed[:20])
                                                             + (f" (+{len(listed) - 20} more)" if len(listed) > 20
                                                                else "") if listed else "")
                  + "; NOT components (find_package states no version and no source): prepared as "
                  "suggestions.declared_components in auto-manifest.json (values 'TODO' are refused by the validation "
                  "until filled in)"
                  + (f"; CMake helper module(s) skipped: {', '.join(skipped)}" if skipped else "")
                  + (f"; not readable: {', '.join(unreadable[:5])}" if unreadable else ""))


def sdk_package_dirs(root: Path) -> list[str]:
    """E6: repository-relative package directories of the SDK containers (prepared declared_components entries)."""
    containers = discover_sdk_containers(root)
    nested = {c.casefold() for c in containers}
    out: list[str] = []
    for container in containers:
        try:
            subs = sorted((p for p in (root / container).iterdir() if p.is_dir() and not p.name.startswith(".")
                           and not discover_environment.is_link_dir(p)), key=lambda p: p.name.casefold())
        except OSError:
            continue
        out.extend(f"{container}/{p.name}" for p in subs if f"{container}/{p.name}".casefold() not in nested)
    return out


def cargo_output_lines(analysis: dict[str, Any], manifest: dict[str, Any]) -> list[str]:
    """S87: ASCII lines per Cargo build output directory, the git check and one 'N of M' line, bound to the written
    manifest (N counts what THIS manifest's exclude_paths with reason CARGO_BUILD_OUTPUT_DIR exclude)."""
    review = analysis.get("cargo_output_dirs") or {}
    dirs = [e for e in review.get("dirs", []) if isinstance(e, dict)]
    written = {str(e.get("glob")) for e in manifest.get("exclude_paths", [])
               if isinstance(e, dict) and e.get("reason") == CARGO_OUTPUT_REASON}
    lines: list[str] = []
    with_excludes = 0
    for e in dirs:
        named = f"; named by {', '.join(e.get('named_by') or [])}" if e.get("named_by") else ""
        globs = [f"{s}/**" for s in e.get("excluded") or [] if f"{s}/**" in written]
        if globs:
            with_excludes += 1
            lines.append(_ascii(f"CARGO_OUTPUT_DIR_EXCLUDED: '{e.get('dir')}/' ({e.get('why')}{named}) -> auto "
                                f"manifest exclude_paths {', '.join(repr(g) for g in globs)} (intermediate "
                                "directories only; finished artifacts stay)"))
        elif not e.get("kept"):
            lines.append(_ascii(f"CARGO_OUTPUT_DIR_KEPT: '{e.get('dir')}/' "
                                f"({', '.join(e.get('markers') or []) or 'no marker'}{named}) not excluded: {e.get('why')}"))
        for k in e.get("kept") or []:
            lines.append(_ascii(f"CARGO_OUTPUT_DIR_KEPT: '{k.get('dir')}/' (in Cargo build output '{e.get('dir')}/') "
                                f"not excluded: {k.get('why')}"))
    for note in review.get("notes", []):
        lines.append(_ascii(f"CARGO_OUTPUT_DIR_KEPT: {note}"))
    lines.append(_ascii(f"CARGO_OUTPUT_GIT_CHECK: {review.get('git_check', 'not run')}"
                        + ("; tracked files were NOT ruled out, the other conditions still apply"
                           if str(review.get("git_check", "")).startswith("not possible") else
                           "; fail-closed: no intermediate directory excluded"
                           if str(review.get("git_check", "")).startswith("FAILED") else "")))
    recognised = sum(1 for e in dirs if e.get("recognised"))
    lines.append(_ascii(
        f"CARGO_OUTPUT_DIRS: {with_excludes} of {recognised} recognised Cargo build output dir(s) with intermediate "
        f"directories excluded by the auto manifest ({len(written)} exclude_paths entries; {len(dirs) - recognised} "
        f"marked dir(s) not recognised; searched: {review.get('directories_searched', 0)} directories, "
        "links/junctions not entered; recognised = CACHEDIR.TAG written by cargo AND .rustc_info.json AND a profile "
        "directory with .fingerprint and deps)"))
    return lines


def analyze_repo(repo_root: Path | str) -> dict[str, Any]:
    """Analyze repository CI scripts, build files, toolchains, outputs, and unreferenced source dirs."""
    root = Path(repo_root).resolve()
    capabilities = discover_environment.discover(root)

    ci_contents: list[tuple[str, str]] = []
    build_contents: list[tuple[str, str]] = []
    all_rel_files: list[str] = []
    non_strict_json_configs: list[str] = []
    links_not_followed: list[str] = []
    # S87: directories with Cargo content markers, the repository's Cargo configuration files, directories looked at
    cargo_marker_dirs: dict[str, list[str]] = {}
    cargo_config_files: list[str] = []
    dirs_searched = 0

    for root_str, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        root_path = Path(root_str)
        # CR-A06: links and junctions are not entered (loop / tree outside the repository); they are named
        dirnames[:] = discover_environment.walk_dirs_to_enter(root_path, dirnames, SKIP_WALK_DIRS,
                                                              links_not_followed, root)
        dirs_searched += 1
        rel_here = normalize_rel_path(str(root_path.relative_to(root)), reject_traversal=False) or "."
        if rel_here != "." and any(m in filenames for m in _CARGO_MARKER_FILES):
            markers = _cargo_output_markers(root_path)
            if markers:
                cargo_marker_dirs[rel_here] = markers
        if root_path.name == ".cargo":
            cargo_config_files.extend(normalize_rel_path(f"{rel_here}/{n}", reject_traversal=False)
                                      for n in _CARGO_CONFIG_NAMES if n in filenames)

        for fname in sorted(filenames):
            fpath = root_path / fname
            rel_file = normalize_rel_path(str(fpath.relative_to(root)), reject_traversal=False)
            all_rel_files.append(rel_file)

            if fname.lower().endswith(".json"):
                try:
                    if fpath.stat().st_size <= 512 * 1024:
                        raw_json = fpath.read_text(encoding="utf-8-sig", errors="replace")
                        try:
                            json.loads(raw_json)
                        except json.JSONDecodeError:
                            try:
                                loads_tolerant_json(raw_json)
                                non_strict_json_configs.append(rel_file)
                            except Exception:
                                pass
                except OSError:
                    pass

            kind = classify_ci_build_file(rel_file)
            is_ci = kind == "ci"
            is_build = _is_build_config_file(rel_file)  # a Makefile is both
            if not (is_ci or is_build):
                continue
            try:
                # CR-A13: UTF-16 (PowerShell 5.1 / Visual Studio "Unicode") is decoded, not read as NUL-laden UTF-8
                raw_text = discover_environment.read_text_detect(fpath)
            except OSError:
                continue
            if is_ci:
                ci_contents.append((rel_file, raw_text))
            if is_build:
                build_contents.append((rel_file, raw_text))

    ci_files = [_parse_ci_file(rel_file, raw_text) for rel_file, raw_text in ci_contents]
    ignored = git_ignored_paths(root, all_rel_files)  # repo round 4: asked once per file, shared below
    installs = install_commands_review(root, all_rel_files, ignored)

    combined_contents = ci_contents + [item for item in build_contents if item[0] not in {c[0] for c in ci_contents}]
    toolchains = _extract_toolchains(combined_contents)
    detected_output_dirs = _detect_output_dirs(root, combined_contents)
    version_review = _version_source_review(root, ci_contents, all_rel_files)
    detected_version_source = version_review["source"]
    cargo_output_dirs = _detect_cargo_output_dirs(
        root, cargo_marker_dirs, cargo_config_files, detected_output_dirs,
        capabilities.get("build_referenced_dirs", {}) or {},
        sorted({str(f) for e in (capabilities.get("ecosystems") or {}).values() if isinstance(e, dict)
                for f in e.get("files", [])}),
        dirs_searched,
    )
    assignment = _assign_cpp_sources(
        root,
        combined_contents,
        capabilities.get("candidate_vendor_dirs", []),
        capabilities.get("candidate_test_dirs", []),
        build_output_dirs=cargo_output_dirs["excluded_dirs"],
    )
    unreferenced_source_dirs = assignment["unreferenced_source_dirs"]
    source_assignment = assignment["source_assignment"]
    build_files = sorted(rel for rel, _ in build_contents)
    build_systems = _detect_build_systems(build_files)
    # CR-A09: evidence for googletest in this repository's own CI/build files (find_package(GTest), FetchContent,
    # conan/vcpkg); without it (and without a googletest directory) the auto manifest names no googletest exclusion
    googletest_references = sorted(
        {rel for rel, raw in combined_contents if _GTEST_REF_RE.search(_strip_comments_for_kind(raw, rel))}
    )
    partial_reasons: list[str] = []
    if source_assignment["unassigned_files"]:
        partial_reasons.append(
            f"{source_assignment['unassigned_files']} of {source_assignment['total_files']} C/C++ source file(s) "
            f"unassigned: no recognized build system covers {', '.join(source_assignment['unassigned_dirs'])}"
        )

    all_shared_libraries = _unique_preserve(
        [lib for cf in ci_files for lib in cf.get("shared_libraries", [])]
    )
    all_implicit_framework_classes = _unique_preserve(
        [cls for cf in ci_files for cls in cf.get("implicit_framework_classes", [])]
    )
    all_implicit_dsl_globals = _unique_preserve(
        [g for cf in ci_files for g in cf.get("implicit_dsl_globals", [])]
    )
    all_orbit_dependency_calls = _unique_preserve(
        [c for cf in ci_files for c in cf.get("orbit_dependency_calls", [])]
    )
    all_direct_downloads = _unique_preserve(
        [c for cf in ci_files for c in cf.get("direct_downloads", [])]
        # repo round 4 (P1-1/P1-3): installs and downloads of Dockerfile RUN/ADD and shell scripts, '<file>:<line> <tool>'
        + [f"{e['file']}:{e['line']} {e['tool']}" for e in installs["entries"]]
    )
    all_bom_api_queries = _unique_preserve(
        [c for cf in ci_files for c in cf.get("bom_api_queries", [])]
    )
    all_agent_labels = _unique_preserve(
        [lbl for cf in ci_files for lbl in cf.get("agent_labels", [])]
    )
    all_scanner_calls = _unique_preserve(
        [sc for cf in ci_files for sc in cf.get("scanner_calls", [])]
    )
    all_ci_providers = _unique_preserve(
        [str(cf["provider"]) for cf in ci_files if cf.get("provider")]
    )
    all_ci_runners = _unique_preserve(
        [r for cf in ci_files for r in cf.get("runners", [])]
    )
    all_ci_triggers = _unique_preserve(
        [t for cf in ci_files for t in cf.get("triggers", [])]
    )
    all_build_commands = _unique_preserve(
        [cmd for cf in ci_files for cmd in cf.get("build_commands", [])]
    )
    all_test_commands = _unique_preserve(
        [cmd for cf in ci_files for cmd in cf.get("test_commands", [])]
    )
    all_ci_ecosystems = _unique_preserve(
        [eco for cf in ci_files for eco in cf.get("ci_ecosystems", [])]
    )

    shared_library_warning = bool(
        all_shared_libraries or all_implicit_framework_classes or all_implicit_dsl_globals
    )
    warning_parts: list[str] = []
    if all_shared_libraries:
        libs_str = ", ".join(all_shared_libraries)
        warning_parts.append(
            f"Detected Jenkins @Library({libs_str}); build, packaging, or signing steps may live in "
            "external shared library vars/*.groovy outside this repository."
        )
    if all_implicit_framework_classes or all_implicit_dsl_globals:
        implicit_items = all_implicit_framework_classes + all_implicit_dsl_globals
        preview = ", ".join(implicit_items[:8])
        if len(implicit_items) > 8:
            preview += f" (+{len(implicit_items) - 8} more)"
        warning_parts.append(
            f"Detected implicit shared library framework classes/DSL globals ({preview}); "
            "dependencies, build steps, or scanners may live inside an implicitly loaded global shared library."
        )
    shared_library_warning_detail = " ".join(warning_parts)

    git_lfs_detected = bool(capabilities.get("git_lfs_detected"))
    java_ant_detected = (
        ("java_ant" in capabilities.get("ecosystems", {}))
        or any(Path(p).name.lower() == "build.xml" for p in all_rel_files)
        or any(bool(_ANT_CMD_RE.search(_strip_comments_for_kind(raw, rel))) for rel, raw in ci_contents)
    )
    has_packages_config = any(Path(p).name.lower() == "packages.config" for p in all_rel_files)
    has_nuget_restore = any(
        bool(_NUGET_RESTORE_RE.search(_strip_comments_for_kind(raw, rel)))
        for rel, raw in combined_contents
    )
    offline_nuget_detected = bool(has_packages_config and not has_nuget_restore)
    legacy_review = _legacy_review(capabilities, unreferenced_source_dirs)
    repo_kind, _no_runtime_dependencies = _classify_repo_kind(
        root, all_rel_files, capabilities, combined_contents
    )

    analysis: dict[str, Any] = {
        "schema_version": "1.0",
        "analyzed_at": utc_now_rfc9557(),
        "repo_root": str(root),
        "repo_kind": repo_kind,
        **({"script_sources_without_manifest": _script_sources_without_manifest(root, all_rel_files, ignored)}
           if repo_kind == REPO_KIND_NON_CODE else
           {"script_sources_outside_manifest_roots": script_sources_outside_manifest_roots(all_rel_files, ignored)}),
        "discovery": capabilities,
        "ecosystems": capabilities.get("ecosystems", {}),
        "tools": capabilities.get("tools", {}),
        "host": capabilities.get("host", {}),
        "candidate_legacy_dirs": capabilities.get("candidate_legacy_dirs", []),
        "candidate_test_dirs": capabilities.get("candidate_test_dirs", []),
        # N-A: why each one is a test directory; CamelCase names without evidence (not excluded)
        "test_dir_evidence": capabilities.get("test_dir_evidence", {}),
        "test_dir_name_candidates": capabilities.get("test_dir_name_candidates", []),
        "candidate_vendor_dirs": capabilities.get("candidate_vendor_dirs", []),
        "ci_files": ci_files,
        "ci_providers": all_ci_providers,
        "detected_ci": all_ci_providers,
        "ci_runners": all_ci_runners,
        "ci_triggers": all_ci_triggers,
        "build_commands": all_build_commands,
        "test_commands": all_test_commands,
        "ci_ecosystems": all_ci_ecosystems,
        "toolchains": toolchains,
        "detected_output_dirs": detected_output_dirs,
        "detected_version_source": detected_version_source,
        # O1: version files found but not used (subfolder, foreign folder), named by AUTO_VERSION_SOURCE_SUGGESTION
        "version_source_not_used": version_review["not_used"],
        "unreferenced_source_dirs": unreferenced_source_dirs,
        # S87: Cargo build output directories (content markers / build.target-dir) and the auto manifest's decision
        "cargo_output_dirs": cargo_output_dirs,
        # CR-A01: what the analysis covers. "partial" = sources it cannot assign; they are named, never excluded.
        "analysis_status": "partial" if partial_reasons else "complete",
        "partial_reasons": partial_reasons,
        "source_assignment": source_assignment,
        "build_systems": build_systems,
        "build_files": build_files,
        "shared_libraries": all_shared_libraries,
        "implicit_framework_classes": all_implicit_framework_classes,
        "implicit_dsl_globals": all_implicit_dsl_globals,
        "shared_library_warning": shared_library_warning,
        "shared_library_warning_detail": shared_library_warning_detail,
        "orbit_dependency_calls": all_orbit_dependency_calls,
        "direct_downloads": all_direct_downloads,
        "install_commands": installs,
        "bom_api_queries": all_bom_api_queries,
        "agent_labels": all_agent_labels,
        "scanner_calls": all_scanner_calls,
        "non_strict_json_configs": sorted(set(non_strict_json_configs)),
        "git_lfs_detected": git_lfs_detected,
        "java_ant_detected": java_ant_detected,
        "offline_nuget_detected": offline_nuget_detected,
        "legacy_review": legacy_review,
        # CR-A05: files the walk saw (0 = nothing analyzed, main() ends with exit 2); CR-A06: links not entered
        "repository_files_seen": len(all_rel_files),
        "links_not_followed": sorted(links_not_followed),
        "googletest_references": googletest_references,
        # CR-A11: includes and reusable workflows the analysis did not read ("<ci file>: <reference>")
        "ci_not_followed": [f"{cf['path']}: {ref}" for cf in ci_files for ref in cf.get("not_followed", [])],
    }
    # G2-pipeline-07: lines and tokens taken from CI/build files (orbit hints, labels, library names, ...) pass
    # through the kit's one redaction; repository paths stay as they are (they feed dist selection and globs).
    return discover_environment.redact_secrets_in(analysis, discover_environment.PATH_REPORT_KEYS)


def _is_build_referenced(rel_dir: str, build_refs: dict[str, Any]) -> list[str]:
    """References of the build that would be cut off by excluding rel_dir (G2-pipeline-08)."""
    hits: list[str] = []
    for ref_dir, evidence in build_refs.items():
        if ref_dir == rel_dir or ref_dir.startswith(rel_dir + "/") or rel_dir.startswith(ref_dir + "/"):
            hits.extend(f"{ref_dir} <- {e}" for e in evidence)
    return sorted(set(hits))


def _legacy_review(capabilities: dict[str, Any], unreferenced_source_dirs: list[str]) -> dict[str, Any]:
    """What the auto manifest does with legacy-named and unreferenced directories, and why (G2-pipeline-08).

    * name-only legacy candidates (no build reference, no build evidence): proposals, NOT excluded
    * legacy-named directories that are also unreferenced C/C++ source directories: excluded (build evidence)
    * directories the build references: never excluded, whatever their name
    """
    build_refs = capabilities.get("build_referenced_dirs", {}) or {}
    unref = [normalize_rel_path(d, reject_traversal=False).rstrip("/") for d in unreferenced_source_dirs]
    name_only = [normalize_rel_path(d, reject_traversal=False).rstrip("/") for d in capabilities.get("candidate_legacy_dirs", [])]
    proposals: list[dict[str, Any]] = []
    with_evidence: list[str] = []
    for d in name_only:
        if not d:
            continue
        if any(d == u or d.startswith(u + "/") for u in unref):
            with_evidence.append(d)
            continue
        if glob_unsafe_chars(d):
            proposals.append({"dir": d, "status": "proposed_not_excluded",
                              "why": "legacy-like directory name only; no glob proposed: " + glob_unsafe_line(d, "legacy")})
            continue
        proposals.append(
            {
                "dir": d,
                "status": "proposed_not_excluded",
                "why": "legacy-like directory name only; no build reference and no build evidence that it is unused",
                "proposed_exclude_path": {
                    "glob": f"{d}/**",
                    "reason": "CANDIDATE_LEGACY_NOT_SHIPPED",
                    "ticket": "<ticket>",
                    "owner": "<owner>",
                    "verify_not_shipped": True,
                },
            }
        )
    kept = [dict(item) for item in capabilities.get("build_referenced_legacy_named_dirs", [])]
    for d in unref:
        refs = _is_build_referenced(d, build_refs)
        if refs:
            kept.append({"dir": d, "references": refs, "note": "unreferenced C/C++ source dir, but referenced by the build"})
    return {
        "scope": "legacy-named and unreferenced directories considered for the auto manifest",
        "name_only_proposals": proposals,
        "excluded_with_build_evidence": sorted(set(with_evidence)),
        "build_referenced_kept": kept,
        "summary": (
            f"{len(proposals)} legacy-named dir(s) only proposed (not excluded); "
            f"{len(set(with_evidence))} legacy-named dir(s) excluded on build evidence (unreferenced C/C++ sources); "
            f"{len(kept)} dir(s) kept because the build references them"
        ),
    }


def legacy_review_line(analysis: dict[str, Any]) -> str:
    review = analysis.get("legacy_review") or {}
    shown = ", ".join(_ascii(p.get("dir", "")) for p in review.get("name_only_proposals", [])[:10])
    return _ascii(f"LEGACY_REVIEW: {review.get('summary', 'not available')}") + (f"; proposed: {shown}" if shown else "")



def _derive_product_name(analysis: dict[str, Any]) -> str:
    root = Path(analysis["repo_root"])
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = loads_tolerant_json(pkg_json.read_text(encoding="utf-8-sig"))
            name = data.get("name") if isinstance(data, dict) else None
            if isinstance(name, str) and name.strip():
                return name.strip()
        except Exception:
            pass
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            raw_py = pyproject.read_text(encoding="utf-8-sig", errors="replace")
            m = re.search(r'(?m)^\s*name\s*=\s*["\']([^"\']+)["\']', raw_py)
            if m and m.group(1).strip():
                return m.group(1).strip()
        except Exception:
            pass
    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            raw_cargo = cargo_toml.read_text(encoding="utf-8-sig", errors="replace")
            m = re.search(r'(?m)^\s*name\s*=\s*["\']([^"\']+)["\']', raw_cargo)
            if m and m.group(1).strip():
                return m.group(1).strip()
        except Exception:
            pass
    go_mod = root / "go.mod"
    if go_mod.is_file():
        try:
            raw_go = go_mod.read_text(encoding="utf-8-sig", errors="replace")
            m = re.search(r"(?m)^\s*module\s+([^\s]+)", raw_go)
            if m:
                mod_tail = m.group(1).rstrip("/").rsplit("/", 1)[-1]
                if mod_tail:
                    return mod_tail
        except Exception:
            pass
    for sln in sorted(root.glob("*.sln")):
        if sln.stem.strip():
            return sln.stem.strip()
    for csproj in sorted(root.glob("*.csproj")):
        if csproj.stem.strip():
            return csproj.stem.strip()
    return root.name or "EnterpriseProduct"


# M1 (review 02.12.2026): the Microsoft googletest NuGet packages (Visual Studio C++ test projects, packages.config),
# matched by exact name as aliases of the googletest exclusion
GOOGLETEST_NUGET_IDS: tuple[str, ...] = (
    "Microsoft.googletest.v140.windesktop.msvcstl.static.rt-dyn",
    "Microsoft.googletest.v140.windesktop.msvcstl.static.rt-static",
    "Microsoft.googletest.v140.windesktop.msvcstl.dyn.rt-dyn",
    "Microsoft.googletest.v140.windesktop.msvcstl.dyn.rt-static",
)


_GTEST_TEST_PATHS = ("**/googletest/**", "**/gtest/**")


def auto_test_path_records(analysis: dict[str, Any]) -> list[dict[str, str]]:
    """N-A (final review 02.12.2026): every test path the auto manifest excludes, with its evidence, sorted by glob.

    A candidate test directory (discover_environment: a test directory name, or a CamelCase name with evidence) as
    '<dir>/**' unless its name has glob metacharacters (AUTO_GLOB_UNSAFE_PATH); '**/googletest/**' and '**/gtest/**'
    with googletest evidence (a googletest directory or a reference in the repository's own CI/build files, CR-A09).
    build_auto_manifest writes exactly these globs; analyze_ci_build.py prints them (AUTO_TEST_DIRS_EXCLUDED) and
    records them in the analysis ('auto_test_paths', run summary via pipeline_helpers.py test-dir-notes)."""
    evidence = analysis.get("test_dir_evidence") if isinstance(analysis.get("test_dir_evidence"), dict) else {}
    test_dirs = analysis.get("candidate_test_dirs", [])
    records: dict[str, str] = {}
    for d in test_dirs:
        nd = normalize_rel_path(d).rstrip("/")
        if nd and not glob_unsafe_chars(nd):
            records.setdefault(f"{nd}/**", str(evidence.get(d) or evidence.get(nd) or "candidate test directory"))
    gtest_dirs = [d for d in test_dirs if any(tok in d.lower() for tok in ("googletest", "gtest", "gmock"))]
    refs = analysis.get("googletest_references") or []
    if gtest_dirs or refs:
        why = "googletest evidence: " + (f"directory '{gtest_dirs[0]}'" if gtest_dirs else f"referenced in '{refs[0]}'")
        for gpat in _GTEST_TEST_PATHS:
            records.setdefault(gpat, why)
    return [{"glob": g, "evidence": records[g]} for g in sorted(records)]


def auto_test_path_lines(analysis: dict[str, Any]) -> list[str]:
    """N-A: AUTO_TEST_DIRS_EXCLUDED (count, each glob with its evidence) and one AUTO_TEST_DIR_NOT_EXCLUDED line per
    CamelCase name without evidence (ASCII)."""
    records = auto_test_path_records(analysis)
    listed = "; ".join(f"{r['glob']} ({r['evidence']})" for r in records)
    lines = [f"AUTO_TEST_DIRS_EXCLUDED: {len(records)} director(y/ies)/glob(s) excluded from every scan as test paths "
             f"by the auto manifest" + (f": {listed}" if records else " (no test directory with evidence found)")]
    for cand in analysis.get("test_dir_name_candidates") or []:
        if isinstance(cand, dict):
            lines.append(f"AUTO_TEST_DIR_NOT_EXCLUDED: '{cand.get('dir')}': {cand.get('why')}; it stays in the scans")
    return [line.encode("ascii", "backslashreplace").decode("ascii") for line in lines]


def build_auto_manifest(analysis: dict[str, Any], today: datetime.date | None = None) -> dict[str, Any]:
    """Build an auto-discovered .sbom/manifest.json dictionary conforming to validate_manifest.py.

    Without a detected version file, product.version_source is left out (validate_manifest.py
    --allow-missing-version-source, auto mode only); it is never invented.
    """
    ref_date = today or datetime.datetime.now(datetime.timezone.utc).date()
    review_date = (ref_date + datetime.timedelta(days=180)).isoformat()
    product_name = _derive_product_name(analysis)
    repo_root = Path(analysis.get("repo_root", "."))

    ver_src = analysis.get("detected_version_source")
    version_source: str | None = None
    if isinstance(ver_src, str) and ver_src.strip():
        cand_norm = normalize_rel_path(ver_src)
        cand_path = repo_root / cand_norm
        if cand_path.is_file():
            if resolve_version_from_file(cand_path) is not None:
                version_source = cand_norm

    if version_source is None:
        for cand_rel in _VERSION_CANDIDATE_FILENAMES:
            cand_path = repo_root / cand_rel
            if cand_path.is_file() and resolve_version_from_file(cand_path) is not None:
                version_source = normalize_rel_path(cand_rel)
                break

    if version_source is None:
        for csproj in sorted(repo_root.glob("*.csproj")):
            if resolve_version_from_file(csproj) is not None:
                version_source = normalize_rel_path(csproj.name)
                break

    # N3 (auto run 03.12.2026): a detected file without a readable version is never written (it was kept here and
    # gave 'PLACEHOLDER ... set but not resolvable'); the run then has the marked placeholder version
    # CR-A05: nothing detected -> no version_source at all (it used to be an invented "VERSION"). The
    # orchestrators then run auto mode with a marked placeholder version (product_meta.py).

    legacy_dirs = {
        normalize_rel_path(d).rstrip("/")
        for d in analysis.get("candidate_legacy_dirs", [])
        if normalize_rel_path(d).rstrip("/")
    }
    unref_dirs = {
        normalize_rel_path(d).rstrip("/")
        for d in analysis.get("unreferenced_source_dirs", [])
        if normalize_rel_path(d).rstrip("/")
    }

    # G2-pipeline-08: a legacy-like NAME alone excludes nothing (the directory is listed as a proposal in
    # ci_analysis.json legacy_review). Excluded are unreferenced C/C++ source directories (build evidence), and
    # never a directory the build references (workspace member, path dependency, sub-project, ...).
    build_refs = (analysis.get("discovery") or {}).get("build_referenced_dirs") or analysis.get("build_referenced_dirs") or {}
    exclude_paths: list[dict[str, Any]] = []
    # N-1: a path the kit turns into a glob must not carry glob metacharacters (AUTO_GLOB_UNSAFE_PATH, named by main)
    unsafe: list[tuple[str, str]] = analysis.setdefault("glob_unsafe_skipped", [])
    for norm_dir in sorted(unref_dirs):
        if _is_build_referenced(norm_dir, build_refs):
            continue
        if glob_unsafe_chars(norm_dir):
            unsafe.append((norm_dir, "unreferenced source directory"))
            continue
        reason = (
            "CANDIDATE_LEGACY_NOT_SHIPPED"
            if any(norm_dir == d or norm_dir.startswith(d + "/") for d in legacy_dirs)
            else "UNREFERENCED_SOURCE_DIR_REVIEW_PENDING"
        )
        exclude_paths.append(
            {
                "glob": f"{norm_dir}/**",
                "reason": reason,
                "ticket": "AUTO-DISCOVERY-PENDING",
                "owner": "ci-auto-discovery",
                "review_date": review_date,
                "verify_not_shipped": True,
            }
        )
    # S87: only the intermediate directories (build, deps, .fingerprint, incremental) of recognised Cargo build output
    # directories, as decided in _detect_cargo_output_dirs (both markers, profile structure, not tracked by git, no
    # ecosystem marker file, not referenced by the build, no distribution candidate). verify_not_shipped is false:
    # these are build intermediates, not legacy files.
    taken = {e["glob"] for e in exclude_paths}
    cargo_dirs = [str(s) for e in (analysis.get("cargo_output_dirs") or {}).get("dirs", []) if isinstance(e, dict)
                  for s in (e.get("excluded") or [])]
    for sub in cargo_dirs:
        norm_dir = normalize_rel_path(sub, reject_traversal=False).rstrip("/")
        if (not norm_dir or norm_dir in (".", "..") or norm_dir.startswith("../")
                or norm_dir.split("/")[-1] not in CARGO_INTERMEDIATE_DIRS or f"{norm_dir}/**" in taken):
            continue
        exclude_paths.append(
            {
                "glob": f"{norm_dir}/**",
                "reason": CARGO_OUTPUT_REASON,
                "ticket": "AUTO-DISCOVERY-PENDING",
                "owner": "ci-auto-discovery",
                "review_date": review_date,
                "verify_not_shipped": False,
            }
        )
        taken.add(f"{norm_dir}/**")
    # E3: git-ignored directories of the top two levels (git_ignored_dir_review, main(); GIT_IGNORED_DIR_* lines)
    git_ignored = analysis.get("git_ignored_dirs") if isinstance(analysis.get("git_ignored_dirs"), dict) else {}
    for gdir in git_ignored.get("excluded") or []:
        norm_dir = normalize_rel_path(str(gdir), reject_traversal=False).rstrip("/")
        if (not norm_dir or norm_dir in (".", "..") or norm_dir.startswith("../") or glob_unsafe_chars(norm_dir)
                or f"{norm_dir}/**" in taken):
            continue
        exclude_paths.append(
            {
                "glob": f"{norm_dir}/**",
                "reason": GIT_IGNORED_DIR_REASON,
                "ticket": "AUTO-DISCOVERY-PENDING",
                "owner": "ci-auto-discovery",
                "review_date": review_date,
                "verify_not_shipped": True,
            }
        )
        taken.add(f"{norm_dir}/**")

    # K4: when a JS lockfile exists, exclude node_modules from fallback binary scanning so dev-only tools
    # (e.g. esbuild.exe) do not leak into runtime SBOMs.
    npm_files = ((analysis.get("ecosystems") or {}).get("js_npm") or {}).get("files") or []
    has_js_lockfile = any(
        Path(str(f)).name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"} for f in npm_files
    )
    if has_js_lockfile and "**/node_modules/**" not in taken:
        exclude_paths.append(
            {
                "glob": "**/node_modules/**",
                "reason": "JS_LOCKFILE_DEV_NODE_MODULES",
                "ticket": "AUTO-DISCOVERY-PENDING",
                "owner": "ci-auto-discovery",
                "review_date": review_date,
                "verify_not_shipped": False,
            }
        )
        taken.add("**/node_modules/**")

    test_dirs = analysis.get("candidate_test_dirs", [])
    unsafe.extend((normalize_rel_path(d).rstrip("/"), "test directory") for d in test_dirs
                  if glob_unsafe_chars(normalize_rel_path(d).rstrip("/")))
    # N-A: the test paths and their evidence come from one rule (auto_test_path_records; AUTO_TEST_DIRS_EXCLUDED)
    test_path_globs = [r["glob"] for r in auto_test_path_records(analysis)]
    gtest_dirs = [
        d for d in test_dirs if any(tok in d.lower() for tok in ("googletest", "gtest", "gmock"))
    ]
    # CR-A09: only with evidence (a googletest directory or a reference in the repository's own CI/build files); a
    # C/C++ ecosystem alone used to add the exclusion to every repository, even a Java one with a vendored CMake file
    has_gtest_evidence = bool(gtest_dirs or analysis.get("googletest_references"))

    excluded_dependencies: list[dict[str, Any]] = []
    if has_gtest_evidence:
        globs = sorted({f"{normalize_rel_path(d).rstrip('/')}/**" for d in gtest_dirs
                        if not glob_unsafe_chars(normalize_rel_path(d).rstrip("/"))})
        if not globs:
            globs = ["**/googletest/**", "**/gtest/**"]
        excluded_dependencies.append(
            {
                "name": "googletest",
                # M1 (review 02.12.2026): exact names, never a substring - the library names of a Visual Studio
                # build (gtest_main.dll, debug 'd' suffix) and the Microsoft NuGet packages (component name = package
                # id; a purl prefix matches only up to '@', '/', '?' or '#', so 'pkg:nuget/Microsoft.googletest' would
                # not reach 'Microsoft.googletest.v140...')
                "aliases": ["gtest", "gmock", "google-test", "gtest_main", "gmock_main", "gtestd", "gtest_maind",
                            "gmockd", "gmock_maind", *GOOGLETEST_NUGET_IDS],
                "purl": "pkg:github/google/googletest",
                "scope": "excluded",
                "justification": "TEST_ONLY_FRAMEWORK",
                "path_globs": globs,
                "verify_binary_absent": True,
                "ticket": "AUTO-DISCOVERY-PENDING",
                "owner": "ci-auto-discovery",
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "product": {
            "name": product_name,
            # M4: invented (no manifest in the repository); enrich_sbom.py --kit-auto-manifest marks them
            "group": AUTO_MANIFEST_INVENTED_PRODUCT_VALUES["group"],
            "component_type": "application",
            "supplier": AUTO_MANIFEST_INVENTED_PRODUCT_VALUES["supplier"],
            "author": AUTO_MANIFEST_INVENTED_PRODUCT_VALUES["author"],
            "commercial_license_id": AUTO_MANIFEST_INVENTED_PRODUCT_VALUES["commercial_license_id"],
            "first_party_prefixes": [product_name],
            "lifecycle_phase": "build",
            "cra_class": "default",
        },
        "exclude_paths": exclude_paths,
        "excluded_dependencies": excluded_dependencies,
        "vendored_components": [],
        "policy": {
            "fail_on_severities": ["critical", "high"],
            "only_fixed_for_hard_gate": True,
            "prohibited_licenses": ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0"],
            "fail_on_operational_risk": False,
        },
        "waivers": {
            "security_vex": [],
            "licenses": [],
            "operational_risks": [],
        },
    }
    if version_source is not None:
        # key order as before: name, group, version_source, ...
        prod = manifest["product"]
        manifest["product"] = {**{k: prod[k] for k in ("name", "group")}, "version_source": version_source,
                               **{k: v for k, v in prod.items() if k not in ("name", "group")}}
    if test_path_globs:
        manifest["test_paths"] = test_path_globs
    # E2/E6: proposals only (validate_manifest.py: 'suggestions' is read by no step). A copied entry with 'TODO' values
    # is refused by the validation until it is filled in.
    suggestions: dict[str, Any] = {}
    vs = (analysis.get("version_source_suggestion") or {}).get("suggestion")
    if version_source is None and isinstance(vs, dict):
        suggestions["version_source"] = {"file": vs["file"], "pattern": vs["pattern"]}
        suggestions["version_source_found"] = {"value": vs["value"], "line": vs["line"]}
    # E6: only SDK folders the scans see (not below the kit's default exclusions, exclude_paths, test paths or the
    # path_globs of excluded_dependencies: build/packages, a googletest package are no SDK of the product)
    not_scanned = [*baseline_exclude_paths(), *(str(e["glob"]) for e in exclude_paths), *test_path_globs,
                   *(str(g) for dep in excluded_dependencies for g in dep.get("path_globs") or [])]
    sdk_dirs = [str(d) for d in analysis.get("sdk_package_dirs") or []
                if not matches_any_glob(f"{d}/x", not_scanned)]
    if sdk_dirs:
        suggestions["declared_components"] = [
            {"name": d.rsplit("/", 1)[-1], "version": "TODO", "supplier": "TODO", "license": "NOASSERTION",
             "type": "library", "evidence": "declared-only", "ticket": "TODO", "owner": "TODO",
             "review_date": review_date}
            for d in sdk_dirs
        ]
        suggestions["declared_components_dirs"] = sdk_dirs
    # K1: find_package() names of the scanned CMake files (not in test paths or excluded folders), once per name
    fp_review = analysis.get("cmake_find_package") if isinstance(analysis.get("cmake_find_package"), dict) else {}
    fp_seen = {str(e["name"]).casefold() for e in suggestions.get("declared_components") or []}
    fp_listed: list[str] = []
    for hint in fp_review.get("hints") or []:
        name = str(hint.get("name") or "")
        if not name or name.casefold() in fp_seen or matches_any_glob(str(hint.get("file")), not_scanned):
            continue
        fp_seen.add(name.casefold())
        suggestions.setdefault("declared_components", []).append(
            {"name": name, "version": "TODO", "supplier": "TODO", "license": "NOASSERTION", "type": "library",
             "evidence": "declared-only", "ticket": "TODO", "owner": "TODO", "review_date": review_date})
        fp_listed.append(f"{name} ({hint.get('file')}:{hint.get('line')}"
                         + (f", at least {hint.get('min_version')}" if hint.get("min_version") else "")
                         + (", conditional" if hint.get("conditional") else "") + ")")
    if fp_listed:
        suggestions["declared_components_find_package"] = fp_listed
    if suggestions:
        manifest["suggestions"] = suggestions
    return manifest


_WINDOWS_LABEL_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:win(?:dows|32|64)?|vs20\d{2}|v14\d|msbuild)(?:[^a-z0-9]|$)"
)
_UNIX_LABEL_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:linux|ubuntu|debian|centos|rhel|rocky|almalinux|alpine|fedora|suse|sles|amazonlinux|"
    r"macos|osx|darwin)(?:[^a-z0-9]|$)"
)


def _prefers_windows_shell(analysis: dict[str, Any]) -> bool:
    ci_files = analysis.get("ci_files", [])
    shells = {s.lower() for cf in ci_files for s in cf.get("shells", [])}
    kinds = {cf.get("kind", "") for cf in ci_files}
    labels = " ".join(
        lbl.lower()
        for cf in ci_files
        for lbl in (list(cf.get("agent_labels", [])) + list(cf.get("runners", [])))
    )
    ecosystems = analysis.get("ecosystems", {})
    toolchains = analysis.get("toolchains", {})

    if shells & {"powershell", "pwsh", "bat"} or kinds & {"powershell_build", "batch_build"}:
        return True
    if _WINDOWS_LABEL_RE.search(labels):
        return True
    # CR-A10: the agents the CI names decide before the ecosystem: dotnet/MSBuild builds run on Linux agents too
    if _UNIX_LABEL_RE.search(labels):
        return False
    if "cpp_msbuild" in ecosystems or "dotnet" in ecosystems:
        return True
    if toolchains.get("vs_versions") or toolchains.get("toolsets"):
        return True
    return False


def render_jenkins_snippet(analysis: dict[str, Any]) -> str:
    """Generate a tailored Jenkins Declarative stage snippet matching detected CI shell, agents, and credentials."""
    ci_files = analysis.get("ci_files", [])
    agent_labels = _unique_preserve([lbl for cf in ci_files for lbl in cf.get("agent_labels", [])])
    cred_ids = _unique_preserve([cid for cf in ci_files for cid in cf.get("credentials_ids", [])])
    is_windows = _prefers_windows_shell(analysis)

    lines: list[str] = [
        "// Auto-generated Jenkins SBOM stage snippet (attach inside your existing `stages { ... }` block)"
    ]
    if analysis.get("shared_library_warning"):
        libs = ", ".join(analysis.get("shared_libraries", []))
        if libs:
            lines.append(
                f"// NOTE: Detected @Library({libs}); verify external vars/*.groovy for build/package/signing hooks."
            )
        else:
            lines.append(
                "// NOTE: Detected implicit shared library framework classes/DSL globals; verify external vars/*.groovy for build/package/signing hooks."
            )
    if cred_ids:
        lines.append(f"// Detected credentialsId(s): {', '.join(cred_ids)}")

    lines.append("stage('SBOM & Compliance') {")
    if agent_labels:
        lines.append(f"    agent {{ label '{agent_labels[0]}' }}")
        if len(agent_labels) > 1:
            lines.append(f"    // Additional detected agent labels: {', '.join(agent_labels[1:])}")
    lines.append("    steps {")

    if cred_ids:
        lines.append(
            f"        // Optional: wrap with withCredentials([string(credentialsId: '{cred_ids[0]}', variable: 'SBOM_TOKEN')]) if needed"
        )

    if is_windows:
        lines.extend(
            [
                "        powershell '''",
                "            $ErrorActionPreference = 'Stop'",
                "            scripts/Invoke-SbomPipeline.ps1 -Auto -CI jenkins",
                "            # Note: during initial soft rollout without Grype DB/scanner JSON, add -Mode soft -AllowNoScans",
                "            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
                "        '''",
            ]
        )
    else:
        lines.extend(
            [
                "        sh '''",
                "            set -euo pipefail",
                "            scripts/run_sbom_pipeline.sh --auto --ci jenkins",
                "            # Note: during initial soft rollout without Grype DB/scanner JSON, add --mode soft --allow-no-scans",
                "        '''",
            ]
        )

    lines.extend(["    }", "}"])
    return "\n".join(lines) + "\n"


def render_analysis_markdown(analysis: dict[str, Any]) -> str:
    """Render a human-readable Markdown summary of the CI/build analysis."""
    host = analysis.get("host", {})
    ecosystems = analysis.get("ecosystems", {})
    toolchains = analysis.get("toolchains", {})
    ci_files = analysis.get("ci_files", [])
    ci_providers = analysis.get("ci_providers", [])
    ci_runners = analysis.get("ci_runners", [])
    ci_triggers = analysis.get("ci_triggers", [])
    ci_ecosystems = analysis.get("ci_ecosystems", [])
    build_commands = analysis.get("build_commands", [])
    test_commands = analysis.get("test_commands", [])
    build_systems_str = ", ".join("`" + str(b.get("system")) + "`" for b in analysis.get("build_systems", [])) or "none"

    lines: list[str] = [
        "# CI/Build Auto-Discovery Analysis Report",
        "",
        f"- **Analyzed At:** {analysis.get('analyzed_at', '')}",
        f"- **Repository Root:** `{analysis.get('repo_root', '')}`",
        f"- **Host OS / Python:** {host.get('os', '')} ({host.get('arch', '')}) / Python {host.get('python_version', '')}",
        f"- **Analysis Status:** `{analysis.get('analysis_status', 'complete')}`",
        f"- **Detected Build Systems:** {build_systems_str}",
        f"- **Detected CI Providers:** {', '.join(f'`{p}`' for p in ci_providers) or 'none'}",
        f"- **Detected Version Source:** `{analysis.get('detected_version_source') or 'none'}`",
        f"- **Detected Ecosystems:** {', '.join(f'`{k}`' for k in sorted(ecosystems)) or 'none'}",
        f"- **CI-Referenced Ecosystems:** {', '.join(f'`{k}`' for k in ci_ecosystems) or 'none'}",
        f"- **CI Runners / Images:** {', '.join(f'`{r}`' for r in ci_runners) or 'none'}",
        f"- **CI Triggers:** {', '.join(f'`{t}`' for t in ci_triggers) or 'none'}",
        f"- **Git-LFS Detected:** {'yes' if analysis.get('git_lfs_detected') else 'no'}",
        f"- **Java (Ant) Detected:** {'yes' if analysis.get('java_ant_detected') else 'no'}",
        f"- **Offline NuGet (`packages.config` without restore):** {'yes' if analysis.get('offline_nuget_detected') else 'no'}",
    ]

    if analysis.get("shared_library_warning"):
        lines.extend(
            [
                "",
                "> [!WARNING]",
                f"> **External Shared Library Detected:** {analysis.get('shared_library_warning_detail', '')}",
            ]
        )

    lines.extend(["", "## Detected CI & Build Entrypoints"])
    if not ci_files:
        lines.append("- None detected")
    else:
        lines.extend(
            [
                "",
                "| Path | Kind | Provider | Shells | Runners / Agents | Triggers | Credentials | Publish / Signing / Scanners |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for cf in ci_files:
            hooks = cf.get("publish_calls", []) + cf.get("signing_hooks", []) + cf.get("scanner_calls", [])
            runners_str = ", ".join(cf.get("runners") or cf.get("agent_labels", [])) or "-"
            triggers_str = ", ".join(cf.get("triggers") or cf.get("branch_conditions", [])) or "-"
            lines.append(
                "| `{path}` | `{kind}` | `{provider}` | {shells} | {agents} | {triggers} | {creds} | {hooks} |".format(
                    path=cf["path"],
                    kind=cf["kind"],
                    provider=cf.get("provider") or "-",
                    shells=", ".join(cf.get("shells", [])) or "-",
                    agents=runners_str,
                    triggers=triggers_str,
                    creds=", ".join(cf.get("credentials_ids", [])) or "-",
                    hooks=", ".join(hooks) or "-",
                )
            )

    if build_commands or test_commands:
        lines.extend(["", "## Detected CI Build & Test Commands"])
        lines.append(f"- **Build Commands:** {', '.join(f'`{c}`' for c in build_commands) or 'none'}")
        lines.append(f"- **Test Commands:** {', '.join(f'`{c}`' for c in test_commands) or 'none'}")

    lines.extend(["", "## Toolchains & Build Hints"])
    for key, label in (
        ("vs_versions", "Visual Studio Versions"),
        ("toolsets", "Platform Toolsets"),
        ("conan_profiles", "Conan Profiles"),
        ("orbit_hints", "Orbit Hints"),
        ("other_hints", "Other Hints"),
    ):
        vals = toolchains.get(key, [])
        lines.append(f"- **{label}:** {', '.join(f'`{v}`' for v in vals) if vals else 'none'}")

    lines.extend(["", "## Detected Output Directories"])
    out_dirs = analysis.get("detected_output_dirs", [])
    lines.extend([f"- `{d}`" for d in out_dirs] if out_dirs else ["- None detected"])

    lines.extend(["", "## Unreferenced Source Directories (Review Candidates)"])
    unref = analysis.get("unreferenced_source_dirs", [])
    lines.extend([f"- `{d}`" for d in unref] if unref else ["- None detected"])

    sa = analysis.get("source_assignment", {})
    lines.extend(["", "## Source Assignment (C/C++)", ""])
    total = sa.get("total_files", 0)
    lines.append(
        f"- **Assigned to a recognized build system, vendor or test directory:** {sa.get('assigned_files', 0)} of {total}"
    )
    lines.append(f"- **In unreferenced directories (review candidates):** {sa.get('unreferenced_files', 0)} of {total}")
    lines.append(f"- **Unassigned (no recognized build system):** {sa.get('unassigned_files', 0)} of {total}")
    lines.append(f"- **In excluded Cargo build output directories (generated):** {sa.get('build_output_files', 0)} of {total}")
    cargo = analysis.get("cargo_output_dirs") or {}
    cargo_dirs = [e for e in cargo.get("dirs", []) if isinstance(e, dict)]
    lines.extend(["", "## Cargo Build Output Directories", ""])
    lines.append(f"- **Searched:** {cargo.get('directories_searched', 0)} directories ({cargo.get('scope', '')})")
    lines.extend(
        [f"- `{e.get('dir')}/`: {'recognised' if e.get('recognised') else 'not recognised'} - {e.get('why')}; "
         f"excluded: {', '.join(f'`{s}/`' for s in e.get('excluded') or []) or 'nothing'}"
         + "".join(f"; kept `{k.get('dir')}/`: {k.get('why')}" for k in e.get("kept") or [])
         for e in cargo_dirs] or ["- None detected"]
    )
    lines.append(f"- **git check:** {cargo.get('git_check', 'not run')}")
    lines.extend(f"- note: {n}" for n in cargo.get("notes", []))
    if analysis.get("analysis_status") == "partial":
        lines.extend(
            [
                "",
                "> [!WARNING]",
                "> **Analysis is partial:** these sources are not covered by a recognized build system. They are "
                "NOT excluded from the SBOM; review how they are built:",
            ]
        )
        lines.extend(f"> - `{d}`" for d in sa.get("unassigned_dirs", []))

    lines.extend(["", "## Implicit Shared Library & Framework Signals"])
    imp_classes = analysis.get("implicit_framework_classes", [])
    imp_globals = analysis.get("implicit_dsl_globals", [])
    lines.append(
        f"- **Implicit Framework Classes:** {', '.join(f'`{c}`' for c in imp_classes) if imp_classes else 'none'}"
    )
    lines.append(
        f"- **Implicit DSL Globals / Phases:** {', '.join(f'`{g}`' for g in imp_globals) if imp_globals else 'none'}"
    )

    lines.extend(["", "## Dependency Acquisition & BOM Channels"])
    orbit_deps = analysis.get("orbit_dependency_calls", [])
    direct_dl = analysis.get("direct_downloads", [])
    bom_queries = analysis.get("bom_api_queries", [])
    lines.append(
        f"- **Orbit / Artifactory / SCM Dependency Calls:** {', '.join(f'`{c}`' for c in orbit_deps) if orbit_deps else 'none'}"
    )
    lines.append(
        f"- **Direct Download Calls:** {', '.join(f'`{c}`' for c in direct_dl) if direct_dl else 'none'}"
    )
    lines.append(
        f"- **BOM API Queries:** {', '.join(f'`{c}`' for c in bom_queries) if bom_queries else 'none'}"
    )

    lines.extend(["", "## Non-Strict JSON / JSONC Configs"])
    non_strict = analysis.get("non_strict_json_configs", [])
    lines.extend([f"- `{p}`" for p in non_strict] if non_strict else ["- None detected"])

    lines.extend(["", "## Candidate Legacy / Test / Vendor Directories"])
    review = analysis.get("legacy_review") or {}
    lines.append(
        "- **Legacy (name only; proposed, NOT excluded):** "
        + (", ".join(f"`{p.get('dir', '')}`" for p in review.get("name_only_proposals", [])) or "none")
    )
    lines.append(
        "- **Legacy (excluded on build evidence: unreferenced C/C++ sources):** "
        + (", ".join(f"`{d}`" for d in review.get("excluded_with_build_evidence", [])) or "none")
    )
    lines.append(
        "- **Kept because the build references them:** "
        + (", ".join(f"`{k.get('dir', '')}`" for k in review.get("build_referenced_kept", [])) or "none")
    )
    lines.append(f"- **Test:** {', '.join(f'`{d}`' for d in analysis.get('candidate_test_dirs', [])) or 'none'}")
    lines.append(f"- **Vendor:** {', '.join(f'`{d}`' for d in analysis.get('candidate_vendor_dirs', [])) or 'none'}")

    lines.extend(
        [
            "",
            "## Runtime Pairing Notes",
            "",
            "- Static Jenkinsfile parsing alone cannot resolve dependencies injected dynamically by implicit shared libraries or downloaded at build time. Pair this analysis with:",
            "  - Runtime BOM API export (`build_bom_api_to_cdx.py`)",
            "  - LFS / staging artifact inventory (`scan_lfs_and_staging.py`)",
            "  - Vendored header version detection (`detect_vendored_headers.py`)",
            "",
            "## Suggested Jenkins Stage Snippet",
            "",
            "```groovy",
            render_jenkins_snippet(analysis).rstrip(),
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyze CI/build files and auto-discover SBOM configuration with zero questionnaire."
    )
    parser.add_argument("--repo-root", default=".", help="Repository root directory to analyze (default: .)")
    parser.add_argument("--out-json", help="Optional output JSON path for full CI/build analysis")
    parser.add_argument("--out-md", help="Optional output Markdown report path")
    parser.add_argument("--out-manifest", help="Optional output path for auto-discovered .sbom/manifest.json")
    parser.add_argument("--out-jenkins-snippet", help="Optional output path for tailored Jenkins stage Groovy snippet")
    parser.add_argument("--no-exclude-git-ignored", action="store_true",
                        help="E3: do not exclude the git-ignored directories of the top two levels in the auto "
                             "manifest (pipelines: --scan-git-ignored / -ScanGitIgnored)")
    parser.add_argument("--run-id", default="",
                        help="ID of the pipeline run (both pipelines pass it): written as run_id into the analysis "
                             "JSON; generate_subsystem_sboms.py --ci-analysis trusts the analysis' list only for the "
                             "same run")
    args = parser.parse_args(argv)

    if not Path(args.repo_root).is_dir():
        print(
            f"FATAL_NOTHING_VERIFIED: repository root is not a directory: {_ascii(str(args.repo_root))}",
            file=sys.stderr,
        )
        return 2

    analysis = analyze_repo(Path(args.repo_root))
    writes_files = any((args.out_json, args.out_md, args.out_manifest, args.out_jenkins_snippet))
    links_line = discover_environment.links_not_followed_line("ANALYSIS_LINKS_NOT_FOLLOWED",
                                                              analysis.get("links_not_followed", []))
    if links_line:
        print(links_line, file=sys.stdout if writes_files else sys.stderr)
    not_followed = analysis.get("ci_not_followed", [])
    if not_followed:
        shown = "; ".join(_ascii(x) for x in not_followed[:10]) + (
            f" (+{len(not_followed) - 10} more)" if len(not_followed) > 10 else "")
        print(f"CI_NOT_FOLLOWED: {len(not_followed)} CI reference(s) not read (runners, tags and commands defined "
              f"there are missing from the analysis): {shown}", file=sys.stdout if writes_files else sys.stderr)
    if not analysis.get("repository_files_seen"):
        # CR-A05: an empty repository used to end with exit 0 and an auto manifest for a product of nothing
        print(
            f"{discover_environment.FATAL_NOTHING_DISCOVERED}: repository root '{_ascii(str(args.repo_root))}' "
            f"contains 0 files (skipped: {', '.join(sorted(SKIP_WALK_DIRS))}, virtualenvs, links); nothing analyzed, "
            "no analysis or manifest written",
            file=sys.stderr,
        )
        return 2
    # stdout keeps the Markdown report alone when no output file is given
    print(analysis_status_line(analysis), file=sys.stdout if writes_files else sys.stderr)
    print(legacy_review_line(analysis), file=sys.stdout if writes_files else sys.stderr)
    non_code_repo = analysis.get("repo_kind") == REPO_KIND_NON_CODE
    if non_code_repo:
        # K2 (field run, 06.12.2026; decision 09.12.2026, night): the classification relaxes nothing; a component-less
        # SBOM is accepted only on non_code_check.py's verification of the whole tree (ENTSCHEIDUNGEN.md, K2)
        print(
            f"{NON_CODE_OR_SPEC_REPO_LINE}: repository contains no runtime package manifests, compiled binaries or "
            "compiled-language sources (repo_kind=non_code_or_spec); this classification relaxes nothing - an SBOM "
            "with 0 components is accepted only on the kit's own check of the whole tree (NON_CODE_CHECK, "
            "non_code_check.py; experimental - not a guarantee, off unless switched on)",
            file=sys.stdout if writes_files else sys.stderr,
        )
    else:
        outside_line = script_sources_outside_manifest_roots_line(
            analysis.get("script_sources_outside_manifest_roots") or {})
        if outside_line:
            print(outside_line, file=sys.stdout if writes_files else sys.stderr)
    installs_line = script_installs_line(analysis.get("install_commands") or {})
    if installs_line:
        print(installs_line, file=sys.stdout if writes_files else sys.stderr)
    # review of round 4 (P2-3): every Dockerfile's installs, also of one no dispatcher job reads (a checked-in manifest,
    # no FROM, an excluded folder) - printed here only; the dispatcher does not repeat the reader's line
    for docker_line in (analysis.get("install_commands") or {}).get("dockerfile_lines") or []:
        print(docker_line, file=sys.stdout if writes_files else sys.stderr)

    # N-A: the auto manifest's test paths with their evidence (run summary: pipeline_helpers.py test-dir-notes)
    analysis["auto_test_paths"] = auto_test_path_records(analysis)
    # E3: git-ignored directories of the top two levels (only for an auto manifest; one git check-ignore call)
    if args.out_manifest:
        analysis["git_ignored_dirs"] = git_ignored_dir_review(Path(args.repo_root), analysis,
                                                              enabled=not args.no_exclude_git_ignored)
        # E2/E6: proposals of the auto manifest (version source, prepared declared_components for SDK folders)
        analysis["version_source_suggestion"] = suggest_version_source(Path(args.repo_root))
        analysis["sdk_package_dirs"] = sdk_package_dirs(Path(args.repo_root))
        # K1: find_package() hints of the CMake files (no components: prepared declared_components entries)
        analysis["cmake_find_package"] = cmake_find_package_hints(Path(args.repo_root), analysis)
    if non_code_repo:
        # repo round 4, P2-2: after the E3 review, which names the git-ignored folders the scans keep
        record = analysis.get("script_sources_without_manifest") or {}
        if record:
            record["git_ignored_scripts_in_kept_dirs"] = git_ignored_scripts_in_kept_dirs(
                record, analysis.get("git_ignored_dirs"))
        script_line = script_sources_without_manifest_line(record)
        if script_line:
            print(script_line, file=sys.stdout if writes_files else sys.stderr)
    if args.out_json:
        if args.run_id:
            analysis["run_id"] = args.run_id  # final review of round 4 (P3): which run wrote this analysis
        write_json_no_bom(Path(args.out_json), analysis)
        print(f"WROTE_ANALYSIS_JSON: {args.out_json}")

    if args.out_md:
        write_text_no_bom(Path(args.out_md), render_analysis_markdown(analysis))
        print(f"WROTE_ANALYSIS_MD: {args.out_md}")
        if analysis.get("shared_library_warning"):
            # L2 (03.12.2026): printed here for both pipelines (before: Invoke-SbomPipeline.ps1 only, bash never)
            print(f"WARNING: AUTO_MODE: Shared library/binary build patterns detected; review {args.out_md} "
                  "for linker/archive provenance details.")

    if args.out_manifest:
        manifest = build_auto_manifest(analysis)
        write_json_no_bom(Path(args.out_manifest), manifest)
        print(f"WROTE_AUTO_MANIFEST: {args.out_manifest}")
        # N-1: paths the auto manifest did not turn into a glob (glob metacharacters in the name)
        for rel, what in analysis.get("glob_unsafe_skipped", []):
            print(glob_unsafe_line(rel, what))
        # S87: what the written auto manifest did with each Cargo build output directory (N of M)
        for line in cargo_output_lines(analysis, manifest):
            print(line)
        # N-A: every test path the auto manifest excludes, with its evidence; CamelCase names without evidence
        for line in auto_test_path_lines(analysis):
            print(line)
        # E3: every git-ignored directory of the top two levels, excluded or kept, and one 'N of M' line
        for line in git_ignored_dir_lines(analysis, manifest):
            print(line)
        suggestion_line = version_suggestion_line(analysis, manifest)
        if suggestion_line:
            print(_ascii(suggestion_line))
        fp_line = cmake_find_package_line(analysis, manifest)
        if fp_line:
            print(fp_line)
        sdk_dirs = (manifest.get("suggestions") or {}).get("declared_components_dirs") or []
        print(f"AUTO_SDK_DIRS_PREPARED: {len(sdk_dirs)} SDK/package folder(s) prepared as declared_components entries "
              "in auto-manifest.json suggestions (not effective; values 'TODO' are refused by the validation until "
              "filled in)" + (": " + ", ".join(_ascii(d) for d in sdk_dirs[:20]) if sdk_dirs else ""))

    if args.out_jenkins_snippet:
        write_text_no_bom(Path(args.out_jenkins_snippet), render_jenkins_snippet(analysis))
        print(f"WROTE_JENKINS_SNIPPET: {args.out_jenkins_snippet}")

    if not any((args.out_json, args.out_md, args.out_manifest, args.out_jenkins_snippet)):
        print(render_analysis_markdown(analysis))

    return 0


if __name__ == "__main__":
    sys.exit(main())
