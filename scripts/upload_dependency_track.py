"""Upload CycloneDX SBOM and optional CycloneDX VEX document to OWASP Dependency-Track."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from sbom_common import SwitchValueError, env_switch, walk_components, write_json_no_bom

MULTIPART_RAW_THRESHOLD_BYTES = 15 * 1024 * 1024  # Switch to multipart before ~20MB base64 JSON limit
MULTIPART_B64_THRESHOLD_BYTES = 18 * 1024 * 1024
ALLOW_INSECURE_HTTP_ENV = "SBOMKIT_DT_ALLOW_INSECURE_HTTP"


class DtFatal(RuntimeError):
    """Nothing was uploaded or the upload is not confirmed: exit code 2 with a FATAL_DT_<code> line."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the X-Api-Key header would travel with the request (CR-M02).

    Returning None makes urllib raise the 3xx as HTTPError, which _send_dt_request reports as FATAL.
    """

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_SECRETS: list[str] = []
REDACTED = "<redacted>"
MAX_ANSWER_CHARS = 300


def register_secret(secret: str) -> None:
    """Every later server text that is printed is redacted for this secret (G2-release-06)."""
    if secret and secret not in _SECRETS:
        _SECRETS.append(secret)


def _secret_forms(secret: str) -> list[str]:
    """The secret as a server or proxy may echo it: plain, URL-encoded, JSON-escaped, hex and base64 (standard and
    URL-safe, at each of the three byte alignments, so it is found inside a longer base64 value such as a Basic
    auth header). Keep in sync with sync_xray_ignores.py."""
    forms = {secret, urllib.parse.quote(secret, safe=""), urllib.parse.quote_plus(secret), urllib.parse.quote(secret),
             json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]}
    raw = secret.encode("utf-8", "surrogatepass")
    forms.add(raw.hex())
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        for shift in range(3):
            enc = encode(bytes(shift) + raw).decode("ascii").rstrip("=")
            start = -(-4 * shift // 3)
            end = (8 * (shift + len(raw))) // 6
            forms.add(enc[start:end])
    return sorted((f for f in forms if len(f) >= 4 or f == secret), key=len, reverse=True)


def redact_secrets(text: str, limit: int | None = None) -> str:
    """Redact every registered secret in a text that came from the server; cut it to limit characters only after
    redacting (a cut first could leave half a secret)."""
    out = str(text)
    for secret in _SECRETS:
        for form in _secret_forms(secret):
            if form:
                out = re.sub(re.escape(form), REDACTED, out, flags=re.IGNORECASE)
    if limit is not None and len(out) > limit:
        out = out[:limit] + f"...(+{len(out) - limit} chars)"
    return out


def _open(req: urllib.request.Request, timeout: float) -> Any:
    """The only network entry point of this script (no redirects; proxies from the environment as before)."""
    return urllib.request.build_opener(_RefuseRedirects()).open(req, timeout=timeout)


def _redact_url(url: str) -> str:
    """URL for messages: userinfo and query removed (both may carry credentials)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable URL>"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "<query removed>" if parts.query else "", ""))


def check_dt_url(dt_url: str, allow_insecure_http: bool) -> str | None:
    """Return a warning for plain http (allowed explicitly), raise DtFatal for an unusable URL."""
    try:
        parts = urllib.parse.urlsplit(dt_url)
        parts.port  # noqa: B018 - raises ValueError for a malformed port
    except ValueError as exc:
        raise DtFatal("BAD_URL", f"--dt-url '{_redact_url(dt_url)}' is not a valid URL ({exc}).") from exc
    scheme = parts.scheme.lower()
    if "@" in parts.netloc:
        raise DtFatal("BAD_URL", f"Credentials embedded in --dt-url '{_redact_url(dt_url)}' are not supported; "
                                 "the API key comes from --api-key-env only.")
    if parts.query or parts.fragment:
        raise DtFatal("BAD_URL", f"--dt-url '{_redact_url(dt_url)}' must not carry a query string or fragment.")
    if scheme not in ("https", "http") or not parts.hostname:
        raise DtFatal("BAD_URL", f"--dt-url '{_redact_url(dt_url)}' must be an https:// URL with a host.")
    if scheme == "http":
        if not allow_insecure_http:
            raise DtFatal("INSECURE_URL", f"Refusing to send the API key over plain http to '{_redact_url(dt_url)}'; "
                                          f"use https:// or pass --allow-insecure-http ({ALLOW_INSECURE_HTTP_ENV}=1).")
        return (f"WARNING: --allow-insecure-http: the Dependency-Track API key and the SBOM travel unencrypted "
                f"to '{_redact_url(dt_url)}' (http://).")
    return None


def _confirmed_token(kind: str, status: int, parsed: Any, url: str) -> str:
    """Dependency-Track confirms an accepted BOM/VEX upload with HTTP 200 and {"token": "<uuid>"}."""
    token = parsed.get("token") if isinstance(parsed, dict) else None
    if not (200 <= status < 300) or not isinstance(token, str):
        raise DtFatal("UPLOAD_UNCONFIRMED", f"Dependency-Track did not confirm the {kind.upper()} upload to "
                                            f"'{_redact_url(url)}' (HTTP {status}, no 'token' in the response).")
    try:
        uuid.UUID(token)
    except ValueError as exc:
        raise DtFatal("UPLOAD_UNCONFIRMED", f"Dependency-Track answered the {kind.upper()} upload to "
                                            f"'{_redact_url(url)}' with a token that is not a UUID.") from exc
    return token


def validate_cdx_sbom(sbom_path: Path) -> dict[str, Any]:
    """Validate that sbom_path is a CycloneDX JSON document."""
    try:
        data = json.loads(sbom_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"SBOM file '{sbom_path}' is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise ValueError(f"SBOM file '{sbom_path}' must be a CycloneDX JSON object (bomFormat == 'CycloneDX').")
    return data


def validate_cdx_vex(vex_path: Path) -> dict[str, Any]:
    """Validate that vex_path is CycloneDX VEX (NOT OpenVEX) for Dependency-Track /api/v1/vex."""
    try:
        data = json.loads(vex_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"VEX file '{vex_path}' is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"VEX file '{vex_path}' must be a JSON object.")
    if "@context" in data or "statements" in data:
        raise ValueError(
            f"VEX file '{vex_path}' is in OpenVEX format; OWASP Dependency-Track /api/v1/vex ONLY accepts "
            "CycloneDX VEX (bomFormat == 'CycloneDX' with 'vulnerabilities[]'). Generate CycloneDX VEX via "
            "'evaluate_gate.py --out-cdx-vex'."
        )
    if data.get("bomFormat") != "CycloneDX" or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError(
            f"VEX file '{vex_path}' is not a valid CycloneDX VEX document "
            "(requires bomFormat == 'CycloneDX' and 'vulnerabilities[]'; generate via 'evaluate_gate.py --out-cdx-vex')."
        )
    return data


def _should_use_multipart(file_path: Path, force_multipart: bool) -> bool:
    if force_multipart:
        return True
    size = file_path.stat().st_size
    if size > MULTIPART_RAW_THRESHOLD_BYTES:
        return True
    estimated_b64 = ((size + 2) // 3) * 4
    return estimated_b64 > MULTIPART_B64_THRESHOLD_BYTES


def build_dt_requests(
    sbom_path: Path,
    project_name: str,
    project_version: str,
    dt_url: str,
    vex_path: Path | None = None,
    force_multipart: bool = False,
) -> list[dict[str, Any]]:
    """Construct Dependency-Track /api/v1/bom and optional /api/v1/vex request descriptors."""
    validate_cdx_sbom(sbom_path)
    base = dt_url.rstrip("/")
    requests_list: list[dict[str, Any]] = []

    if _should_use_multipart(sbom_path, force_multipart):
        requests_list.append(
            {
                "kind": "bom",
                "method": "POST",
                "url": f"{base}/api/v1/bom",
                "content_type": "multipart/form-data",
                "fields": {
                    "projectName": project_name,
                    "projectVersion": project_version,
                    "autoCreate": "true",
                },
                "file_field": "bom",
                "file_path": str(sbom_path),
            }
        )
    else:
        bom_b64 = base64.b64encode(sbom_path.read_bytes()).decode("ascii")
        requests_list.append(
            {
                "kind": "bom",
                "method": "PUT",
                "url": f"{base}/api/v1/bom",
                "content_type": "application/json",
                "payload": {
                    "projectName": project_name,
                    "projectVersion": project_version,
                    "autoCreate": True,
                    "bom": bom_b64,
                },
            }
        )

    if vex_path is not None:
        validate_cdx_vex(vex_path)
        if _should_use_multipart(vex_path, force_multipart):
            requests_list.append(
                {
                    "kind": "vex",
                    "method": "POST",
                    "url": f"{base}/api/v1/vex",
                    "content_type": "multipart/form-data",
                    "fields": {
                        "projectName": project_name,
                        "projectVersion": project_version,
                    },
                    "file_field": "vex",
                    "file_path": str(vex_path),
                }
            )
        else:
            vex_b64 = base64.b64encode(vex_path.read_bytes()).decode("ascii")
            requests_list.append(
                {
                    "kind": "vex",
                    "method": "PUT",
                    "url": f"{base}/api/v1/vex",
                    "content_type": "application/json",
                    "payload": {
                        "projectName": project_name,
                        "projectVersion": project_version,
                        "vex": vex_b64,
                    },
                }
            )

    return requests_list


def _parse_json_response(status: int, content_type: str, resp_text: str, url: str) -> dict[str, Any]:
    ct_lower = (content_type or "").lower()
    if "text/html" in ct_lower or "application/xhtml" in ct_lower:
        raise RuntimeError(
            f"Dependency-Track endpoint '{url}' returned HTML (Content-Type={content_type!r}), "
            "indicating an SSO/proxy login redirect instead of the Dependency-Track API."
        )
    stripped = resp_text.strip()
    if status == 204 or not stripped:
        return {}
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Dependency-Track endpoint '{url}' returned non-JSON response (Content-Type={content_type!r}): "
            f"{redact_secrets(stripped, 200)!r}"
        ) from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Dependency-Track endpoint '{url}' returned unexpected JSON type {type(parsed).__name__}")
    return parsed


def _encode_multipart(fields: dict[str, str], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = f"----SbomKitBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    filename = file_path.name.replace('"', "_")
    chunks.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        "Content-Type: application/json\r\n\r\n".encode("utf-8")
    )
    chunks.append(file_path.read_bytes())
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


# Dependency-Track team permissions each endpoint needs (an API key inherits its team's permissions).
DT_REQUIRED_PERMISSIONS: dict[str, str] = {
    "bom": "BOM_UPLOAD (plus PROJECT_CREATION_UPLOAD when the project is auto-created)",
    "vex": "VULNERABILITY_ANALYSIS (in addition to BOM_UPLOAD; PUT /api/v1/vex)",
}


def _permission_hint(kind: str, code: int) -> str:
    if code not in (401, 403):
        return ""
    need = DT_REQUIRED_PERMISSIONS.get(kind, "")
    return f" Hint: the API key's team needs the permission {need}." if need else ""


def _send_dt_request(req_desc: dict[str, Any], api_key: str) -> tuple[int, dict[str, Any], str]:
    url = req_desc["url"]
    method = req_desc["method"]
    if req_desc.get("content_type") == "multipart/form-data":
        body, ctype = _encode_multipart(
            req_desc["fields"],
            req_desc["file_field"],
            Path(req_desc["file_path"]),
        )
    else:
        body = json.dumps(req_desc["payload"], ensure_ascii=False).encode("utf-8")
        ctype = "application/json"

    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "X-Api-Key": api_key,
            "Content-Type": ctype,
            "Accept": "application/json",
        },
        method=method,
    )
    status, parsed, resp_text = _exchange(req, timeout=120, what=f"{method} '{_redact_url(url)}'",
                                          kind=str(req_desc.get("kind") or ""))
    return status, parsed, resp_text


def _exchange(req: urllib.request.Request, timeout: float, what: str, kind: str = "") -> tuple[int, dict[str, Any], str]:
    """One request without redirects; every failure is a DtFatal (exit code 2)."""
    try:
        with _open(req, timeout=timeout) as resp:
            status = int(resp.status)
            resp_ct = str(resp.headers.get("Content-Type") or "")
            resp_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if 300 <= code < 400:
            location = str(exc.headers.get("Location") or "") if exc.headers else ""
            raise DtFatal("REDIRECT_REFUSED", f"Dependency-Track {what} answered HTTP {code} (redirect to "
                                              f"'{_redact_url(location) if location else '<no Location>'}'); redirects "
                                              "are not followed because the API key would travel with them. Point "
                                              "--dt-url at the final API base URL.") from exc
        err_body = redact_secrets(exc.read().decode("utf-8", errors="replace"), MAX_ANSWER_CHARS)
        hint = _permission_hint(kind, code)
        raise DtFatal("HTTP_ERROR", f"Dependency-Track {what} failed with HTTP {code}: {err_body}{hint}") from exc
    except urllib.error.URLError as exc:
        raise DtFatal("NETWORK_ERROR", f"Dependency-Track {what} network error: {exc.reason}") from exc
    except OSError as exc:
        raise DtFatal("NETWORK_ERROR", f"Dependency-Track {what} network error: {exc}") from exc
    try:
        parsed = _parse_json_response(status, resp_ct, resp_text, what)
    except RuntimeError as exc:
        raise DtFatal("UPLOAD_UNCONFIRMED", str(exc)) from exc
    return status, parsed, resp_text


def _poll_bom_token(
    dt_url: str,
    token: str,
    api_key: str,
    timeout: float = 300.0,
    interval: float = 2.0,
) -> None:
    base = dt_url.rstrip("/")
    poll_url = f"{base}/api/v1/bom/token/{urllib.parse.quote(token)}"
    deadline = time.monotonic() + timeout
    while True:
        req = urllib.request.Request(
            poll_url,
            headers={"X-Api-Key": api_key, "Accept": "application/json"},
            method="GET",
        )
        _, data, _ = _exchange(req, timeout=60, what=f"token poll '{_redact_url(poll_url)}'")
        processing = data.get("processing")
        if not isinstance(processing, bool):
            raise DtFatal("POLL_UNCONFIRMED", f"Dependency-Track token poll '{_redact_url(poll_url)}' answered "
                                              "without a boolean 'processing' field.")
        if not processing:
            return
        if time.monotonic() >= deadline:
            raise DtFatal("POLL_TIMEOUT", f"Timed out after {timeout:.1f}s waiting for Dependency-Track token {token}")
        time.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    try:
        allow_insecure_http_env = env_switch(ALLOW_INSECURE_HTTP_ENV)
    except SwitchValueError as exc:  # '2' or 'y' must not silently mean "off" (nor a no-break space "on")
        print(str(exc), file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description="Upload CycloneDX SBOM (+ optional CycloneDX VEX) to Dependency-Track.")
    parser.add_argument("--sbom", required=True, help="Path to product.cdx.json")
    parser.add_argument("--project-name", required=True, help="Dependency-Track project name")
    parser.add_argument("--project-version", required=True, help="Dependency-Track project version")
    parser.add_argument("--dt-url", required=True, help="Dependency-Track API base URL")
    parser.add_argument("--api-key-env", default="DT_API_KEY", help="Env var containing Dependency-Track API key")
    parser.add_argument("--vex", help="Optional path to CycloneDX VEX JSON (product.cdx-vex.json)")
    parser.add_argument("--multipart", action="store_true", help="Force POST multipart/form-data upload")
    parser.add_argument("--wait", action="store_true", help="Poll /api/v1/bom/token/{token} until processing finishes")
    parser.add_argument("--poll-timeout", type=float, default=300.0, help="Async token poll timeout in seconds")
    parser.add_argument("--dry-run", action="store_true", help="Build payloads without sending HTTP requests")
    parser.add_argument("--out-request", help="Optional path to write serialized request descriptors JSON")
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        default=allow_insecure_http_env,
        help=f"Allow a plain http:// --dt-url (API key unencrypted; WARNING line). Env: {ALLOW_INSECURE_HTTP_ENV}=1. "
             "Without it, http:// is exit 2.",
    )
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except DtFatal as exc:
        print(f"FATAL_DT_{exc.code}: {redact_secrets(str(exc))}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    """Exit 0 only when Dependency-Track confirmed every upload (token; with --wait: processing finished)."""
    warning = check_dt_url(args.dt_url, args.allow_insecure_http)
    if warning:
        print(warning, file=sys.stderr)
    # CR-M12: Dependency-Track keys the project on name AND version; an empty one would create or overwrite a project
    # nobody asked for
    for flag, value in (("--project-name", args.project_name), ("--project-version", args.project_version)):
        if not str(value or "").strip():
            raise DtFatal("INPUT", f"{flag} is empty; Dependency-Track identifies the project by name and version.")

    sbom_path = Path(args.sbom)
    if not sbom_path.is_file():
        raise DtFatal("INPUT", f"SBOM file not found: {sbom_path}")

    vex_path = Path(args.vex) if args.vex else None
    if vex_path is not None and not vex_path.is_file():
        raise DtFatal("INPUT", f"VEX file not found: {vex_path}")

    try:
        sbom_doc = validate_cdx_sbom(sbom_path)
    except ValueError as exc:
        raise DtFatal("INPUT", str(exc)) from exc
    sites, nesting = walk_components(sbom_doc)
    component_count = sum(1 for s in sites if isinstance(s.item, dict))
    if nesting or not isinstance(sbom_doc.get("components", []), list):
        raise DtFatal("INPUT", f"SBOM file '{sbom_path}' has a components container that is not an array "
                               f"({(nesting or ['components'])[0]}); nothing sent.")
    if component_count == 0:
        # CR-M12: Dependency-Track replaces the project's components with the uploaded ones: an SBOM without components
        # empties the project (its findings and audit trail with it). Nothing to track is "nothing uploaded" (exit 2).
        raise DtFatal("EMPTY_SBOM", f"SBOM file '{sbom_path}' has 0 components on all levels; uploading it would empty "
                                    "the Dependency-Track project. Nothing sent.")

    try:
        reqs = build_dt_requests(
            sbom_path=sbom_path,
            project_name=args.project_name,
            project_version=args.project_version,
            dt_url=args.dt_url,
            vex_path=vex_path,
            force_multipart=args.multipart,
        )
    except ValueError as exc:
        raise DtFatal("INPUT", str(exc)) from exc

    if args.out_request:
        out_doc = {
            "api_key_env": args.api_key_env,
            "requests": reqs,
        }
        write_json_no_bom(Path(args.out_request), out_doc)

    if args.dry_run:
        kinds = ", ".join(f"{r['kind']}({r['method']})" for r in reqs)
        print(f"DRY_RUN_DT_UPLOAD: prepared {len(reqs)} request(s) [{kinds}] for {_redact_url(args.dt_url)} "
              f"(0 sent; SBOM with {component_count} component(s))")
        return 0

    api_key = os.environ.get(args.api_key_env, "").strip()
    if not api_key:
        raise DtFatal("NO_API_KEY", f"Environment variable '{args.api_key_env}' is not set or empty.")
    register_secret(api_key)

    has_vex = any(r["kind"] == "vex" for r in reqs)
    for r in reqs:
        status_code, resp_data, _ = _send_dt_request(r, api_key=api_key)
        token = _confirmed_token(str(r["kind"]), status_code, resp_data, str(r["url"]))
        print(f"DT_UPLOADED {r['kind'].upper()} -> HTTP {status_code} token={token}")
        # CR-M14: Dependency-Track applies a VEX to the components the project has when the VEX is processed; a VEX sent
        # while the BOM is still being processed meets the old (or no) components and its analyses are lost. With a
        # VEX the BOM is therefore always awaited before the VEX is sent, also without --wait.
        if args.wait or (r["kind"] == "bom" and has_vex):
            if not args.wait:
                print(f"DT_VEX_WAITS_FOR_BOM: waiting for BOM token={token} before the VEX upload")
            _poll_bom_token(args.dt_url, token, api_key=api_key, timeout=args.poll_timeout)
            print(f"DT_TOKEN_COMPLETE {r['kind'].upper()} token={token}")
    state = ("processing finished" if args.wait else
             "BOM processing finished before the VEX upload; VEX processing not awaited, use --wait" if has_vex else
             "processing not awaited; use --wait")
    print(f"DT_UPLOAD_RESULT: {len(reqs)} of {len(reqs)} upload(s) confirmed by Dependency-Track ({state}; SBOM with "
          f"{component_count} component(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
