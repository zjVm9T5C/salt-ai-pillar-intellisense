#!/usr/bin/env python3
"""Local HTTP bridge between VS Code and the existing AI/Ollama setup.

Minimal, dependency-free implementation of pathfile Phases 1 & 3:
  GET  /health   - service + Ollama reachability
  GET  /config   - model / endpoint / schema settings
  POST /complete - schema/language completion context + optional Qwen completion
  POST /validate - PyYAML syntax check + schema-aware checks (YAML files only)
  POST /analyze  - local static vulnerability rules for all languages, plus
                   schema checks when the document is YAML/Salt

Binds loopback only. Never exposes Ollama directly.
"""

import argparse
import datetime
import hmac
import json
import pathlib
import re
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent

DEFAULT_MODEL = "hf.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF:Q4_K_M"
DEFAULT_OLLAMA = "http://127.0.0.1:11434"
DEFAULT_SCHEMA = str(HERE / "schemas" / "salt-pillar.schema.json")
DEFAULT_LOG = str(pathlib.Path.home() / "ai-notes" / "ai-bridge.log")
SCANNER_PATH = str(HERE / "ask-ollama-pillars.py")
DEFAULT_TOKEN_FILE = str(pathlib.Path.home() / "ai-notes" / "bridge-token")
TOKEN_HEADER = "X-Salt-AI-Token"
VERSION = "0.3.0"

try:
    import yaml
except ImportError:  # validation degrades to syntax-only if PyYAML is absent
    yaml = None


# Request bounds. The extension sends at most a few tens of KB; anything
# larger is either abuse or an accidental full-file dump, and a single
# multi-hundred-KB line makes the line-based rule engine very slow.
MAX_BODY_BYTES = 512 * 1024
MAX_TEXT_BYTES = 256 * 1024

# PyYAML validation is only meaningful for Salt/YAML documents. Other source
# languages are covered by the shared local-rule engine through /analyze.
YAML_SUFFIXES = (".yaml", ".yml", ".sls", ".jinja", ".jinja2")


def is_yaml_document(path_hint=""):
    """Return True when the path hint names a YAML/Salt/Jinja document."""
    name = pathlib.Path(path_hint or "").name.lower()
    return name.endswith(YAML_SUFFIXES)


class BadRequest(Exception):
    """Malformed or oversized client input; maps to HTTP 400/413."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def string_field(body, name, default="", max_bytes=MAX_TEXT_BYTES):
    """Return a bounded string field or raise BadRequest (no 500s)."""
    value = body.get(name, default)
    if not isinstance(value, str):
        raise BadRequest(f"{name!r} must be a string")
    if len(value.encode("utf-8", "replace")) > max_bytes:
        raise BadRequest(f"{name!r} exceeds {max_bytes} bytes", 413)
    return value


class Config:
    def __init__(self, args):
        self.host = args.host
        self.port = args.port
        self.model = args.model
        self.ollama = args.ollama_url.rstrip("/")
        self.schema_path = pathlib.Path(args.schema)
        self.log_path = pathlib.Path(args.log)
        self.started = time.time()
        self.schema = self._load_schema()
        self.token = self._load_token(args.token_file)

    def _load_token(self, token_file):
        try:
            value = pathlib.Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemExit(f"bridge token file unreadable ({token_file}): {exc}")
        if len(value) < 32:
            raise SystemExit("bridge token file must contain at least 32 characters")
        return value

    def _load_schema(self):
        try:
            return json.loads(self.schema_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            log(f"schema load failed: {exc}")
            return {"type": "object", "properties": {}}


def log(message):
    stamp = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    try:
        with open(DEFAULT_LOG, "a", encoding="utf-8") as fh:
            fh.write(f"{stamp} {message}\n")
    except OSError:
        pass


def ollama_reachable(cfg, timeout=2):
    try:
        with urllib.request.urlopen(cfg.ollama + "/api/tags", timeout=timeout) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def schema_node(cfg, path):
    """Walk the JSON schema following a list of YAML keys."""
    node = cfg.schema
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get("properties", {}).get(key)
        if node is None:
            return None
    return node


def yaml_key_stack(prefix):
    """Return (indent, key) stack from all complete lines before the cursor."""
    stack = []
    for line in prefix.splitlines():
        match = re.match(r"^(\s*)([A-Za-z0-9_.\-]+)\s*:", line)
        if not match:
            continue
        indent = len(match.group(1).expandtabs(2))
        key = match.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
    return stack


def schema_completions(cfg, prefix, path_hint=""):
    """Instant, deterministic completions from the bundled JSON schema."""
    lines = prefix.splitlines()
    current = lines[-1] if lines else ""
    stripped = current.strip()
    stack = yaml_key_stack("\n".join(lines[:-1]))
    keys = [key for _, key in stack]
    node = schema_node(cfg, keys) or cfg.schema
    props = node.get("properties", {}) if isinstance(node, dict) else {}
    out = []

    if stripped.startswith("-"):
        # YAML list item: offer items.enum from the current node or any child
        # array property (e.g. the state list under base: '*':).
        enums = []
        own_items = node.get("items", {}) if isinstance(node, dict) else {}
        enums += own_items.get("enum", [])
        for spec in props.values():
            if isinstance(spec, dict):
                enums += spec.get("items", {}).get("enum", [])
        for candidate in enums:
            out.append({"label": candidate, "insertText": candidate,
                        "detail": "schema list item", "kind": "value"})
        return out[:30]

    value_match = re.match(r"^(\s*)([A-Za-z0-9_.\-]+)\s*:\s*(.*)$", current)
    if value_match and value_match.group(2) in props and not value_match.group(3):
        key = value_match.group(2)
        spec = props[key]
        for candidate in spec.get("enum", []):
            out.append({"label": str(candidate), "insertText": str(candidate),
                        "detail": f"{key} (schema enum)", "kind": "value"})
        typ = spec.get("type")
        if typ == "boolean":
            out += [{"label": v, "insertText": v, "detail": f"{key} (bool)", "kind": "value"}
                    for v in ("true", "false")]
        elif typ == "number" or typ == "integer":
            low = spec.get("minimum", 0)
            high = spec.get("maximum", 1)
            out.append({"label": f"{low}", "insertText": str(low),
                        "detail": f"{key} ({typ} {low}..{high})", "kind": "value"})
        elif typ == "string" and not spec.get("enum"):
            out.append({"label": f"<{key}>", "insertText": f"<{key}>",
                        "detail": f"{key} (string)", "kind": "value"})
        return out

    for key, spec in props.items():
        if stripped and not key.startswith(stripped):
            continue
        snippet = f"{key}:"
        if spec.get("type") == "object":
            snippet += "\n  "
        out.append({"label": key, "insertText": snippet,
                    "detail": spec.get("description", "schema key")[:80], "kind": "property"})

    if not stripped:
        out.append({"label": "ai:  # local LLM block", "insertText": "ai:\n  ",
                    "detail": "Salt pillar: AI settings", "kind": "snippet"})
    return out[:30]


SYSTEM_PROMPT = (
    "Complete this Salt pillar YAML with exactly one short YAML line. "
    "No prose, no markdown, no explanation."
)
CODE_SYSTEM_PROMPT = (
    "Complete this source file with exactly one short line of code. "
    "No prose, no markdown, no explanation."
)


def ai_completion(cfg, prefix, max_tokens, timeout, path_hint=""):
    """Optional slow path: ask the existing local Qwen model for one fragment."""
    context = "\n".join(prefix.splitlines()[-20:])
    yaml_mode = is_yaml_document(path_hint)
    system = SYSTEM_PROMPT if yaml_mode else CODE_SYSTEM_PROMPT
    kind = "Salt pillar YAML" if yaml_mode else "source code"
    payload = json.dumps({
        "model": cfg.model,
        "system": system,
        "prompt": f"Complete this {kind} at the cursor:\n---\n{context}",
        "stream": False,
        "keep_alive": "30m",
        "options": {"num_predict": max_tokens, "num_ctx": 1024, "temperature": 0.0},
    }).encode()
    req = urllib.request.Request(cfg.ollama + "/api/generate", data=payload,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    text = (data.get("response") or "").strip()
    for line in text.splitlines():
        line = line.strip().strip("`")
        if line and not line.startswith(("#", "---", "```")):
            return line[:200]
    return ""


def validate_document(cfg, text, path_hint=""):
    diagnostics = []
    if yaml is None:
        return [{"severity": "warning", "message": "PyYAML unavailable; syntax check skipped",
                 "line": 0, "column": 0}]
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return [{"severity": "error",
                 "message": f"YAML syntax: {getattr(exc, 'problem', str(exc))}",
                 "line": (mark.line + 1) if mark else 0,
                 "column": (mark.column + 1) if mark else 0}]
    if not isinstance(data, dict):
        return [{"severity": "warning", "message": "pillar root should be a YAML mapping",
                 "line": 0, "column": 0}]

    for key, spec in cfg.schema.get("properties", {}).items():
        if key not in data:
            continue
        value = data[key]
        if not isinstance(value, dict):
            diagnostics.append({"severity": "warning",
                                "message": f"'{key}' should be a mapping", "line": 0, "column": 0})
            continue
        for subkey, subspec in spec.get("properties", {}).items():
            if subkey not in value:
                continue
            actual = value[subkey]
            enum = subspec.get("enum")
            if enum and actual not in enum:
                diagnostics.append({
                    "severity": "warning",
                    "message": f"'{key}.{subkey}' should be one of: {', '.join(map(str, enum))}",
                    "line": 0, "column": 0})
            expected = subspec.get("type")
            type_ok = {
                "string": lambda v: isinstance(v, str),
                "boolean": lambda v: isinstance(v, bool),
                "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
                "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
            }.get(expected)
            if type_ok and not type_ok(actual):
                diagnostics.append({"severity": "warning",
                                    "message": f"'{key}.{subkey}' should be {expected}",
                                    "line": 0, "column": 0})
    return diagnostics


_SCANNER = None


def load_scanner():
    """Import the shared rule engine from ask-ollama-pillars.py (cached)."""
    global _SCANNER
    if _SCANNER is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "ask_ollama_pillars", SCANNER_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SCANNER = module
    return _SCANNER


def static_diagnostics(text, path_hint=""):
    """Run the CLI's local vulnerability rules; no model call, no file writes."""
    scanner = load_scanner()
    name = path_hint or "pillar.sls"
    language = scanner.detect_language(name, text)
    findings = scanner.local_static_checks(language, text)
    out = []
    for finding in findings:
        severity = str(finding.get("severity", "Info")).lower()
        mapped = ("error" if severity == "high"
                  else "warning" if severity in ("medium", "low")
                  else "info")
        out.append({
            "severity": mapped,
            "message": f"[{finding.get('severity', severity)}] "
                       f"[{finding.get('language', language)}] {finding['message']}",
            "line": finding["line"],
            "column": 1,
            "source": "local-rules",
        })
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = f"SaltAiBridge/{VERSION}"
    protocol_version = "HTTP/1.1"

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            raise BadRequest("invalid Content-Length")
        if length < 0:
            raise BadRequest("negative Content-Length")
        if length > MAX_BODY_BYTES:
            raise BadRequest(f"body exceeds {MAX_BODY_BYTES} bytes", 413)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            raise BadRequest("empty request body")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BadRequest(f"invalid JSON: {exc}")
        if not isinstance(value, dict):
            raise BadRequest("JSON body must be an object")
        return value

    def log_message(self, fmt, *args):
        log(f"http {self.address_string()} {fmt % args}")

    def _authorized(self):
        # Loopback alone is not an access control: any local process could bind
        # this port while the bridge is down and collect document text. Require
        # a shared secret held in a 0600 file by both the bridge and the client.
        supplied = self.headers.get(TOKEN_HEADER, "")
        expected = self.server.cfg.token
        if not supplied or not hmac.compare_digest(supplied, expected):
            log(f"unauthorized request from {self.address_string()} {self.path}")
            self._send(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        if not self._authorized():
            return
        cfg = self.server.cfg
        if self.path == "/health":
            up = ollama_reachable(cfg)
            self._send(200, {"status": "ok", "version": VERSION, "model": cfg.model,
                             "ollama": cfg.ollama, "ollama_reachable": up,
                             "uptime_s": round(time.time() - cfg.started, 1),
                             "schema_loaded": bool(cfg.schema.get("properties"))})
        elif self.path == "/config":
            self._send(200, {"model": cfg.model, "ollama": cfg.ollama,
                             "schema": str(cfg.schema_path), "version": VERSION,
                             "pyyaml": bool(yaml)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._authorized():
            return
        cfg = self.server.cfg
        started = time.time()
        try:
            body = self._body()
            if self.path == "/complete":
                prefix = string_field(body, "prefix")
                path_hint = string_field(body, "path")
                suggestions = schema_completions(cfg, prefix, path_hint)
                source = "schema"
                if body.get("useAI"):
                    try:
                        max_tokens = max(4, min(64, int(body.get("maxTokens", 24))))
                        timeout_s = max(5, min(180, int(body.get("timeoutMs", 15000)) / 1000))
                    except (TypeError, ValueError):
                        raise BadRequest("maxTokens/timeoutMs must be numbers")
                    fragment = ai_completion(cfg, prefix, max_tokens, timeout_s, path_hint)
                    if fragment:
                        suggestions.insert(0, {"label": fragment, "insertText": fragment,
                                               "detail": f"Qwen ({cfg.model.split('/')[-1]})",
                                               "kind": "ai"})
                        source = "schema+ai"
                result = {"suggestions": suggestions, "source": source,
                          "elapsed_ms": round((time.time() - started) * 1000, 1)}
                log(f"complete source={source} n={len(suggestions)} "
                    f"ms={result['elapsed_ms']} path={path_hint[:80]}")
                self._send(200, result)
            elif self.path == "/validate":
                text = string_field(body, "text")
                path_hint = string_field(body, "path")
                if not is_yaml_document(path_hint):
                    diags = [{
                        "severity": "info",
                        "message": "Validation applies to YAML/Salt files; use /analyze for this file type",
                        "line": 0, "column": 0, "source": "bridge",
                    }]
                else:
                    diags = validate_document(cfg, text, path_hint)
                self._send(200, {"diagnostics": diags, "path": path_hint})
            elif self.path == "/analyze":
                text = string_field(body, "text")
                path_hint = string_field(body, "path")
                diags = []
                if is_yaml_document(path_hint):
                    diags += validate_document(cfg, text, path_hint)
                diags += static_diagnostics(text, path_hint)
                self._send(200, {"diagnostics": diags, "path": path_hint,
                                 "engine": "local-rules+schema-if-yaml"})
                log(f"analyze path={path_hint[:80]} findings={len(diags)}")
            else:
                self._send(404, {"error": "not found"})
        except BadRequest as exc:
            self._send(exc.status, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - keep the bridge alive
            log(f"error {type(exc).__name__}: {exc}")
            self._send(500, {"error": f"{type(exc).__name__}: {exc}"})


def main():
    global DEFAULT_LOG
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--ollama-url", default=DEFAULT_OLLAMA)
    ap.add_argument("--schema", default=DEFAULT_SCHEMA)
    ap.add_argument("--log", default=DEFAULT_LOG)
    ap.add_argument("--token-file", default=DEFAULT_TOKEN_FILE)
    args = ap.parse_args()
    DEFAULT_LOG = args.log

    cfg = Config(args)
    server = ThreadingHTTPServer((cfg.host, cfg.port), Handler)
    server.cfg = cfg
    server.daemon_threads = True

    def stop(_signum, _frame):
        log("shutdown signal received")
        # shutdown() waits for serve_forever() to exit, so it must run in a
        # different thread. Calling it inline from this signal handler (which
        # runs on the serve_forever thread) deadlocks and forces SIGKILL.
        threading.Thread(target=ThreadingHTTPServer.shutdown,
                         args=(server,), daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"starting v{VERSION} on {cfg.host}:{cfg.port} model={cfg.model}")
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        log("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
