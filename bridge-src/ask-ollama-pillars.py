#!/usr/bin/env python3
"""Ask the loopback Ollama model a question and persist the answer.

Extended with review, security-analytics, static-check modes, plus project
building: create a git repo with model-generated code, correct code in an
existing project, and run verification commands — all with safety guardrails.

Usage:
  ./ask-ollama-pillars.py "Explain in 5 pillars ..."        # ask (default)
  ./ask-ollama-pillars.py path/to/app.py --mode review      # code review
  git diff | ./ask-ollama-pillars.py - --mode review        # review a diff
  ./ask-ollama-pillars.py --mode security                   # host analytics
  ./ask-ollama-pillars.py src/ --mode scan                  # fast static checks
  ./ask-ollama-pillars.py "a Python CLI that adds numbers" \
      --mode create --project mycli                         # create repo + code
  ./ask-ollama-pillars.py "fix the PHP undefined constant" \
      --mode fix --target ~/projects/mycli                  # correct project code
  ./ask-ollama-pillars.py --mode run --project mycli \
      --cmd "python3 -m pytest -q"                          # run a command safely

Modes:
  ask       plain question (original behaviour)
  review    security review of a file / diff / stdin, in 5 pillars, with
            language-aware local static findings fed to the model
  security  read-only host evidence -> 5-pillar security analytics report
  scan      local static checks only (no Ollama, fast), file or directory
  create    generate a file manifest from a spec, write it into a NEW git repo
            under ~/projects, commit it, and optionally run --cmd
  fix       feed bounded project source to the model, write back only the
            corrected files it returns, and optionally run --cmd
  run       run a single command inside a project dir (allowlisted binaries,
            no shell by default, timeout, output persisted)

Guardrails (create/fix/run):
  - Paths are confined to the project directory (no absolute paths or '..').
  - Manifests are limited by file count and size; files are only written after
    parsing, and --no-write previews without touching disk.
  - Commands use shlex.split (no shell) with an executable allowlist and a
    denylist for destructive patterns; --timeout caps each run.
  - Every action is logged to a markdown file under ~/ai-notes.

All modes persist markdown under ~/ai-notes by default.
Use --dry-run to inspect a generated prompt without calling Ollama.
"""

import argparse
import datetime
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request

MODEL = "hf.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF:Q4_K_M"
URL = "http://127.0.0.1:11434/api/generate"
DEFAULT_OUT_DIR = pathlib.Path.home() / "ai-notes"
MAX_INPUT_BYTES = 20000
MAX_SCAN_FILES = 300

# Project-building guardrails.
PROJECTS_ROOT = pathlib.Path.home() / "projects"
MAX_PROJECT_FILES = 40
MAX_PROJECT_FILE_BYTES = 20000
MAX_PROJECT_INPUT_BYTES = 30000
MAX_PROJECT_COMMAND_SECONDS = 300
COMMAND_ALLOWLIST = frozenset({
    "python3", "python", "node", "npm", "npx", "tsc", "make", "g++", "gcc",
    "pytest", "php", "go", "cargo", "ruby", "git", "ls", "cat", "echo",
    "find", "grep", "pwd", "head", "tail", "wc", "date", "id", "whoami",
    "shellcheck",
})
# shlex.split does not interpret shell operators; refuse them as standalone
# tokens so the user is not misled into thinking pipes/chaining work.
# Operators inside quoted arguments (e.g. python3 -c 'a; b') are safe literals.
SHELL_OPERATORS = frozenset({
    "|", "||", ";", "&&", "&", ">", ">>", "<", "<<", "<<<",
    "1>", "2>", "&>", "|&",
})
COMMAND_DENY_PATTERNS = (
    r"\b(rm|rmdir|dd|mkfs|shred|shutdown|reboot|poweroff|halt)\b",
    r"\b(systemctl|service)\b.*\b(stop|restart|disable|mask)\b",
    r"\b(iptables|nft)\b",
    r"\bcurl\b[^\n]*\|\s*(ba)?sh\b",
    r"\bwget\b[^\n]*\|\s*(ba)?sh\b",
    r"\b(?:rm|chmod|chown)\s+-[^\n]*\s+/\b",
    r":\s*\(\s*\)\s*\{",          # fork bomb
    r"\b(?:sudo|su)\b",
    r"\bgit\b.*\b(push\s+.*--force|--force.*push|reset\s+--hard|clean\s+-[a-z]*f)\b",
    # An allowlisted interpreter must not become a shell escape hatch.
    r"\b(?:os\.(?:system|popen|spawn\w*)|subprocess\.(?:run|call|Popen|check_output|check_call))\b",
    r"\b(?:eval|exec|__import__)\s*\(",
    r"\bshutil\.rmtree\s*\(",
)
COMPILED_DENY = tuple(re.compile(p, re.I) for p in COMMAND_DENY_PATTERNS)

# Delimiters used for the machine-readable file manifest the model emits.
FILE_START_RE = re.compile(r"^=== FILE:\s*(.+?)\s*===\s*$", re.M)
FILE_END = "=== END FILE ==="

DEFAULT_GITIGNORE = (
    "__pycache__/\n*.py[cod]\n.pytest_cache/\n.mypy_cache/\n"
    "node_modules/\ndist/\nbuild/\n.venv/\nvenv/\n*.egg-info/\n"
)

# Never stage these even if a repo has no .gitignore (fix mode on old repos).
GIT_ADD_EXCLUDES = [
    ":(exclude)**/__pycache__/**",
    ":(exclude)**/*.py[cod]",
    ":(exclude)**/.pytest_cache/**",
    ":(exclude)**/.mypy_cache/**",
    ":(exclude)**/node_modules/**",
    ":(exclude)**/dist/**",
    ":(exclude)**/build/**",
    ":(exclude)**/.venv/**",
    ":(exclude)**/venv/**",
]

REVIEW_PILLARS = (
    "Input validation & injection",
    "Authentication, authorization & secrets",
    "Cryptography & data handling",
    "Error handling, logging & resilience",
    "Supply chain & operational safety",
)

SECURITY_PILLARS = (
    "Authentication & exposure",
    "Services & patch level",
    "Malware & file-integrity status",
    "Network surface",
    "Top risks & next actions",
)

LANGUAGE_BY_EXT = {
    ".py": "Python", ".pyw": "Python",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ksh": "Shell",
    ".php": "PHP", ".phtml": "PHP", ".php5": "PHP",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".pl": "Perl", ".pm": "Perl",
    ".lua": "Lua", ".swift": "Swift", ".kt": "Kotlin", ".kts": "Kotlin",
    ".scala": "Scala", ".clj": "Clojure", ".ex": "Elixir", ".exs": "Elixir",
    ".hs": "Haskell", ".dart": "Dart", ".r": "R", ".jl": "Julia",
    ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++",
    ".cs": "C#", ".java": "Java", ".m": "Objective-C", ".mm": "Objective-C",
    ".sql": "SQL", ".yaml": "YAML", ".yml": "YAML", ".sls": "YAML", ".json": "JSON",
    ".toml": "TOML", ".xml": "XML", ".html": "HTML", ".htm": "HTML", ".css": "CSS",
    ".tf": "Terraform", ".hcl": "Terraform", ".ps1": "PowerShell", ".bat": "Batch",
    ".ini": "INI", ".cfg": "INI", ".conf": "Config", ".env": "Dotenv",
}

LANGUAGE_BY_NAME = {
    "dockerfile": "Dockerfile", "makefile": "Makefile", "gemfile": "Ruby",
    "rakefile": "Ruby", "cmakelists.txt": "CMake", "jenkinsfile": "Groovy",
    ".bashrc": "Shell", ".zshrc": "Shell", ".profile": "Shell",
    "sshd_config": "SSH Config", "ssh_config": "SSH Config",
}

SHEBANG_LANG = (
    ("python", "Python"), ("bash", "Shell"), ("zsh", "Shell"), ("sh", "Shell"),
    ("perl", "Perl"), ("ruby", "Ruby"), ("php", "PHP"), ("node", "JavaScript"),
    ("pwsh", "PowerShell"),
)

CANONICAL = {
    "py": "Python", "python": "Python", "sh": "Shell", "bash": "Shell",
    "shell": "Shell", "zsh": "Shell", "js": "JavaScript", "javascript": "JavaScript",
    "jsx": "JavaScript", "ts": "TypeScript", "typescript": "TypeScript",
    "tsx": "TypeScript", "php": "PHP", "c": "C", "cpp": "C++", "c++": "C++",
    "cs": "C#", "csharp": "C#", "java": "Java", "go": "Go", "rust": "Rust",
    "rs": "Rust", "ruby": "Ruby", "rb": "Ruby", "perl": "Perl", "lua": "Lua",
    "sql": "SQL", "yaml": "YAML", "yml": "YAML", "sls": "YAML", "json": "JSON", "xml": "XML",
    "html": "HTML", "dockerfile": "Dockerfile", "powershell": "PowerShell",
    "ps1": "PowerShell", "swift": "Swift", "kotlin": "Kotlin", "scala": "Scala",
    "dart": "Dart", "go": "Go", "terraform": "Terraform", "tf": "Terraform",
    "batch": "Batch", "ini": "INI", "config": "Config", "dotenv": "Dotenv",
    "sshconfig": "SSH Config", "ssh config": "SSH Config",
}

# (canonical languages CSV or None for all, regex, severity, message)
LOCAL_RULES = (
    (None, r"(?<!\w)(?:\w*_)?(?:pass(?:word|wd)?|secret|token|api[_-]?key)\s*[:=]\s*['\"][^'\"]{4,}['\"]",
     "High", "possible hardcoded credential"),
    (None, r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
     "High", "private key material embedded in source/config"),
    (None, r"\b(?:eval|exec)\s*\(", "Medium", "dynamic code execution (eval/exec)"),
    (None, r"\b(?:system|popen|shell_exec|os\.system|subprocess\.call)\s*\(",
     "High", "shell command execution"),
    (None, r"\bverify\s*[:=]\s*(?:false|no|off)\b|\brejectUnauthorized\s*:\s*false\b|\bcurl\b[^\n]*\s-k\b",
     "High", "TLS certificate verification disabled"),
    (None, r"\b(?:select|insert|update|delete)\b[^\n]{0,120}(?:\+\s*['\"]|\$\{|\{\w+\})",
     "Medium", "possible SQL built from concatenation/interpolation"),
    # Scoped (?-i:...) keeps markers case-sensitive even though rules compile
    # with re.I — otherwise a task's "todo" status is reported 11 times.
    (None, r"(?-i:\b(?:TODO|FIXME|HACK|XXX)\b)", "Info", "unresolved TODO/FIXME marker"),
    (None, r"\b(?:md5|sha1)\s*\(", "Medium", "weak hash (MD5/SHA-1)"),
    (None, r"(?:chmod\s+[-R\s]*777|0o?777\b)", "Medium", "world-writable permissions"),
    (None, r"(?:print|echo|console\.log)\s*\([^)]*(?:pass|secret|token|api[_-]?key)",
     "Medium", "possible secret written to output/log"),
    (None, r"(?i)\b(?:debug|verbose)\s*[:=]\s*true\b", "Info", "debug mode enabled"),

    ("PHP", r"\b(?:echo|print)\s+(?!true\b|false\b|null\b|PHP_EOL\b|E_(?:ALL|ERROR|WARNING)\b|\$)([A-Za-z_][A-Za-z0-9_]*)\s*(?:[;,?]|$)",
     "High", "bare word in echo/print is an undefined constant in PHP 8; quote it or define it"),
    ("PHP", r"\becho\s+\$_(?:GET|POST|REQUEST|COOKIE)\b",
     "High", "untrusted request data echoed without escaping (XSS)"),
    ("PHP", r"\b(?:include|require)(?:_once)?\s*\(?\s*\$",
     "High", "dynamic include/require (local file inclusion risk)"),
    ("PHP", r"\bmysql_[a-z_]+\s*\(", "High", "removed/unsafe mysql_* API"),

    ("SSH Config", r"(?i)^\s*PasswordAuthentication\s+yes\b",
     "High", "SSH password authentication enabled; key-only required"),
    ("SSH Config", r"(?i)^\s*(?:KbdInteractiveAuthentication|ChallengeResponseAuthentication)\s+yes\b",
     "High", "SSH keyboard-interactive authentication enabled; key-only required"),
    ("SSH Config", r"(?i)^\s*PermitRootLogin\s+(?:yes|without-password|prohibit-password)\b",
     "Medium", "root login permitted over SSH"),
    ("SSH Config", r"(?i)^\s*PermitEmptyPasswords\s+yes\b",
     "High", "empty SSH passwords permitted"),

    ("Python", r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\b[^\n]*\bshell\s*=\s*True\b",
     "High", "subprocess with shell=True (shell injection risk)"),
    ("Python", r"\bssl\._create_unverified_context\b",
     "Medium", "TLS verification disabled via unverified SSL context"),
    ("Python", r"\bdef\s+\w+\s*\([^)]*=\s*(?:\[\]|\{\}|set\(\))",
     "Medium", "mutable default argument"),
    ("Python", r"\bexcept\s*:", "Medium", "bare except swallows all errors"),
    ("Python", r"\bpickle\.loads?\s*\(", "High", "unsafe deserialization (pickle)"),
    ("Python", r"\byaml\.load\s*\(", "Medium", "prefer yaml.safe_load"),
    ("Python", r"\brandom\.(?:random|randint|choice)\s*\(",
     "Medium", "non-cryptographic RNG for security values; use secrets"),

    # Deliberate null/undefined checks are the idiomatic JS way to test both
    # null and undefined, so they are not loose-equality mistakes.
    ("JavaScript,TypeScript", r"(?<![=!<>])==(?!=)(?!\s*(?:null|undefined)\b)|(?<![=!<>])!=(?!=)(?!\s*(?:null|undefined)\b)",
     "Low", "loose equality; prefer === / !=="),
    ("JavaScript,TypeScript", r"\binnerHTML\s*=", "High", "innerHTML assignment (DOM XSS risk)"),
    ("JavaScript,TypeScript", r"\beval\s*\(", "High", "eval of dynamic code"),

    ("C,C++", r"\b(?:gets|strcpy|strcat|sprintf)\s*\(", "High", "unsafe buffer function (overflow risk)"),
    ("Shell", r"\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b", "High", "piping curl/wget into a shell"),
    ("Shell", r"\beval\s+[\"']?\$", "High", "eval of a variable (command injection risk)"),
    ("Shell", r"\b(?:rm|chmod|chown)\s+-[^\n]*\s+\$[A-Za-z_{]",
     "High", "unquoted variable in destructive command"),
    ("Dockerfile", r"(?i)^FROM\s+\S+:latest\b", "Medium", "unpinned latest image tag"),
    ("Dockerfile", r"(?i)^USER\s+(?:root|0)\b", "Medium", "container runs as root"),
    ("Dockerfile", r"(?i)^ADD\s+https?://", "Medium", "ADD from a URL (unpinned remote content)"),
    ("YAML", r"\bprivileged\s*:\s*true\b", "High", "privileged container"),
    ("YAML", r"\bhost(?:Network|PID|IPC)\s*:\s*true\b",
     "High", "host namespace sharing (container escape risk)"),
    ("YAML", r"\ballowPrivilegeEscalation\s*:\s*true\b",
     "Medium", "privilege escalation allowed in container"),
    ("YAML", r"\brunAsUser\s*:\s*0\b", "Medium", "container runs as UID 0"),
    ("YAML", r"(?i)(?<!\w)(?:\w*_)?password\s*:\s*\S+",
     "High", "plaintext password in YAML"),
    ("YAML", r"(?i)\bname\s*:\s*[\"']?\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\b",
     "Medium", "secret-named environment variable; source value from a Secret, not a literal"),
    ("SQL", r"(?i)\b(?:DROP|TRUNCATE)\s+(?:TABLE|DATABASE)\b", "High", "destructive SQL statement"),
    ("Terraform", r"0\.0\.0\.0/0", "Medium", "ingress rule open to the world (0.0.0.0/0)"),
    ("Java", r"\bRuntime\.getRuntime\(\)\.exec\s*\(", "High", "shell command execution"),
    ("Go", r"\bexec\.Command\s*\(", "Medium", "external command execution"),
    ("Ruby", r"\bKernel\.eval\s*\(", "High", "eval of dynamic code"),
)
COMPILED_RULES = tuple(
    (langs, re.compile(pattern, re.I | re.M), severity, message)
    for langs, pattern, severity, message in LOCAL_RULES
)

# Use the invoking account and loopback; never bake a development host into
# the public kit.
SSHD_TEST_USER = os.environ.get("USER") or "nobody"

EVIDENCE_COMMANDS = (
    ("kernel", ("/usr/bin/uname", "-r"), 10),
    ("failed_units", ("/usr/bin/systemctl", "--failed", "--no-legend"), 15),
    ("services", ("/usr/bin/systemctl", "is-active", "sshd", "k3s",
                  "postgresql", "clamd@scan", "nftables", "fail2ban"), 15),
    ("listening_ports", ("/usr/bin/ss", "-ltnp"), 10),
    ("sshd_effective_policy",
     ("/usr/sbin/sshd", "-T", "-C",
      f"user={SSHD_TEST_USER},addr=127.0.0.1"), 10),
    ("recent_sshd_warnings",
     ("/usr/bin/journalctl", "-u", "sshd", "-p", "warning",
      "--since", "24 hours ago", "--no-pager", "-n", "40"), 20),
    ("clamav", ("/usr/bin/clamdscan", "--version"), 10),
)

SSHD_POLICY_KEYS = (
    "permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
    "pubkeyauthentication", "allowusers",
)


def canonical_language(name: str) -> str:
    """Normalise a language name/alias to a canonical label."""
    key = (name or "").strip().lower()
    return CANONICAL.get(key, name.strip() if name else "plain text")


def detect_language(name: str, code: str) -> str:
    """Guess the language from filename, shebang, then fall back to plain text."""
    base = pathlib.Path(name).name.lower()
    for key, lang in LANGUAGE_BY_NAME.items():
        if base == key or base.startswith(key + "."):
            return lang
    # SSH snippets are often pasted as *.conf or with no filename at all, so
    # detect them from their directives before falling back to the extension.
    if re.search(r"(?im)^\s*(?:PasswordAuthentication|KbdInteractiveAuthentication|"
                 r"ChallengeResponseAuthentication|PermitRootLogin|PermitEmptyPasswords)\b",
                 code):
        return "SSH Config"
    ext = pathlib.Path(name).suffix.lower()
    if ext in LANGUAGE_BY_EXT:
        return LANGUAGE_BY_EXT[ext]
    lines = code.splitlines()
    if lines and lines[0].startswith("#!"):
        shebang = lines[0].lower()
        for needle, lang in SHEBANG_LANG:
            if needle in shebang:
                return lang
    return "plain text"


def local_static_checks(language: str, code: str) -> list[dict]:
    """Fast, deterministic issue detection across many languages."""
    canon = canonical_language(language)
    findings = []
    for line_no, line in enumerate(code.splitlines(), 1):
        for langs, regex, severity, message in COMPILED_RULES:
            if langs:
                allowed = {canonical_language(x) for x in langs.split(",")}
                if canon not in allowed:
                    continue
            if regex.search(line):
                findings.append({
                    "line": line_no,
                    "severity": severity,
                    "language": canon,
                    "message": message,
                })
    return findings


def format_findings(findings: list[dict]) -> str:
    if not findings:
        return "No local static findings."
    return "\n".join(
        f"{f['severity']}: line {f['line']} [{f['language']}] {f['message']}"
        for f in findings
    )


def collect_evidence() -> str:
    """Gather bounded, read-only host evidence for the security mode."""
    blocks = []
    for label, argv, timeout in EVIDENCE_COMMANDS:
        exe = shutil.which(argv[0])
        if not exe:
            blocks.append(f"[{label}] unavailable (command not found)")
            continue
        try:
            cp = subprocess.run([exe, *argv[1:]], capture_output=True,
                                text=True, timeout=timeout, check=False)
            text = ((cp.stdout or "") + (cp.stderr or "")).strip()
        except subprocess.TimeoutExpired:
            text = f"timeout after {timeout}s"
        except OSError as exc:
            text = f"error: {exc}"
        if label == "sshd_effective_policy" and text:
            kept = []
            for line in text.splitlines():
                parts = line.split()
                if parts and parts[0].lower() in SSHD_POLICY_KEYS:
                    kept.append(line)
            text = "\n".join(kept)
        blocks.append(f"[{label}]\n{text or '(empty / not readable)'}")
    return "\n\n".join(blocks)


def read_target(args) -> tuple[str, str, bool]:
    """Return (name, contents, truncated) for review mode."""
    raw = args.target or args.prompt
    if raw is None or raw == "-":
        return "stdin", sys.stdin.read(), False
    path = pathlib.Path(raw)
    if not path.is_file():
        raise SystemExit(f"review target is not a file: {path}")
    data = path.read_text(encoding="utf-8", errors="replace")
    raw_bytes = data.encode("utf-8")
    if len(raw_bytes) > args.max_bytes:
        return str(path), raw_bytes[:args.max_bytes].decode("utf-8", "replace"), True
    return str(path), data, False


def iter_scan_files(target: str, max_bytes: int, max_files: int) -> list[pathlib.Path]:
    """Collect regular files under a file or directory, bounded."""
    root = pathlib.Path(target)
    if root.is_file():
        return [root]
    files = []
    skipped = {"node_modules", "vendor", "__pycache__", ".git", ".venv",
               "venv", "dist", "build", ".mypy_cache", ".pytest_cache"}
    for directory, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skipped]
        for name in names:
            path = pathlib.Path(directory) / name
            try:
                if not path.is_file() or path.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            files.append(path)
            if len(files) >= max_files:
                return files
    return files


def run_scan(args) -> int:
    """Deterministic static checks; no model call."""
    target = args.target or args.prompt or "."
    files = iter_scan_files(target, args.max_bytes, args.max_files)
    all_findings = []
    now = datetime.datetime.now().astimezone()
    out = pathlib.Path(args.out or f"{DEFAULT_OUT_DIR}/{now:%Y-%m-%d-%H%M}-scan-report.md")
    out.parent.mkdir(parents=True, exist_ok=True)

    for path in files:
        try:
            code = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            all_findings.append({"line": 0, "severity": "Info", "language": "n/a",
                                 "message": f"could not read {path}: {exc}"})
            continue
        language = canonical_language(args.language) if args.language else detect_language(str(path), code)
        for finding in local_static_checks(language, code):
            finding["file"] = str(path)
            all_findings.append(finding)

    counts = {sev: sum(1 for f in all_findings if f["severity"] == sev)
              for sev in ("High", "Medium", "Low", "Info")}
    lines = [
        f"# Local static check report — {now:%Y-%m-%d %H:%M %Z}",
        "",
        f"- Target: `{target}`",
        f"- Files scanned: {len(files)}",
        f"- Findings: {len(all_findings)} "
        f"(High {counts['High']}, Medium {counts['Medium']}, "
        f"Low {counts['Low']}, Info {counts['Info']})",
        "",
        "## Findings",
        "",
    ]
    for f in all_findings:
        loc = f"{f.get('file', '')}:{f['line']}"
        lines.append(f"- **{f['severity']}** `{loc}` [{f['language']}] {f['message']}")
    report = "\n".join(lines) + "\n"
    out.write_text(report, encoding="utf-8")
    if not args.quiet:
        sys.stdout.write(report)
    print(f"written: {out}")
    return 0


# ---------------------------------------------------------------------------
# Project-building helpers (create / fix / run)
# ---------------------------------------------------------------------------

def bullets(items) -> str:
    return "\n".join(f"- {x}" for x in items) if items else "(none)"


def call_model(prompt: str, args) -> tuple[str, str]:
    """Call Ollama once, accumulate the streamed text, return (text, stats)."""
    req = urllib.request.Request(
        URL,
        data=json.dumps({
            "model": MODEL,
            "prompt": prompt,
            "stream": True,
            "keep_alive": args.keep_alive,
            "options": {
                "temperature": args.temperature,
                "num_predict": args.num_predict,
                "num_ctx": args.num_ctx,
            },
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    chunks = []
    stats = ""
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=args.timeout) as resp:
        for line in resp:
            if not line.strip():
                continue
            d = json.loads(line)
            piece = d.get("response", "")
            if piece:
                chunks.append(piece)
            if d.get("done"):
                stats = (f"done_reason={d.get('done_reason')} "
                         f"eval={d.get('eval_count') or 0} "
                         f"wall={time.time() - t0:.1f}s")
                break
    return "".join(chunks), stats


def parse_file_manifest(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse `=== FILE: path === ... === END FILE ===` blocks from model output.

    Returns (files, warnings). Malformed, empty, oversized or repeated entries
    are skipped with a warning rather than written to disk.
    """
    files = []
    warnings = []
    seen = set()
    starts = list(FILE_START_RE.finditer(text))
    for i, match in enumerate(starts):
        rel = match.group(1).strip()
        body_start = match.end()
        body_end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        body = text[body_start:body_end]
        end_idx = body.find(FILE_END)
        if end_idx != -1:
            body = body[:end_idx]
        body = body.strip("\n")
        if not rel:
            warnings.append(f"block {i + 1}: empty path, skipped")
            continue
        if rel in seen:
            warnings.append(f"{rel!r}: duplicate path, skipped")
            continue
        if not body.strip():
            warnings.append(f"{rel!r}: empty content, skipped")
            continue
        if len(body.encode("utf-8", "replace")) > MAX_PROJECT_FILE_BYTES:
            warnings.append(f"{rel!r}: exceeds {MAX_PROJECT_FILE_BYTES} bytes, skipped")
            continue
        seen.add(rel)
        files.append((rel, body + "\n"))
        if len(files) >= MAX_PROJECT_FILES:
            warnings.append(f"stopped at {MAX_PROJECT_FILES}-file limit")
            break
    return files, warnings


def safe_project_path(base: pathlib.Path, rel: str) -> pathlib.Path | None:
    """Resolve rel under base; refuse absolute paths, traversal and escapes."""
    rel = rel.strip().replace("\\", "/")
    # Refuse POSIX and Windows-style absolute paths (e.g. C:\Windows\...),
    # which would otherwise become a literal "C:" directory under base.
    if not rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return None
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    candidate = (base / pathlib.Path(*parts)).resolve()
    try:
        candidate.relative_to(base.resolve())
    except ValueError:
        return None
    return candidate


def write_manifest(base: pathlib.Path, files: list[tuple[str, str]],
                   no_write: bool = False) -> tuple[list[str], list[str]]:
    """Write (or preview) parsed files under base; never escape the directory."""
    written = []
    errors = []
    for rel, content in files:
        dest = safe_project_path(base, rel)
        if dest is None:
            errors.append(f"unsafe path refused: {rel!r}")
            continue
        label = str(dest.relative_to(base))
        if no_write:
            written.append(f"(preview) {label} ({len(content)} bytes)")
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            written.append(f"{label} ({len(content.encode('utf-8'))} bytes)")
        except OSError as exc:
            errors.append(f"write failed for {rel!r}: {exc}")
    return written, errors


def git_init_commit(base: pathlib.Path, message: str,
                    no_write: bool = False) -> str:
    """Initialise a repo if needed and commit the current tree."""
    if no_write:
        return "(preview) git init + commit"
    git = shutil.which("git")
    if not git:
        return "git unavailable; skipped"
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "AI Assisted")
    env.setdefault("GIT_AUTHOR_EMAIL", "ai@localhost")
    env.setdefault("GIT_COMMITTER_NAME", "AI Assisted")
    env.setdefault("GIT_COMMITTER_EMAIL", "ai@localhost")
    if not (base / ".git").exists():
        init = subprocess.run([git, "init", "-q"], cwd=base, check=False,
                              capture_output=True, text=True, timeout=60)
        if init.returncode != 0:
            return f"git init failed: {(init.stderr or init.stdout).strip()}"
    subprocess.run([git, "add", "-A", "--", ".", *GIT_ADD_EXCLUDES], cwd=base,
                   check=False, capture_output=True, text=True, timeout=60, env=env)
    commit = subprocess.run([git, "commit", "-q", "-m", message], cwd=base,
                            check=False, capture_output=True, text=True,
                            timeout=60, env=env)
    detail = (commit.stderr or commit.stdout or "ok").strip()
    return f"git commit rc={commit.returncode}: {detail}"


def run_command(base: pathlib.Path, cmd: str, timeout: int,
                no_write: bool = False) -> tuple[str | None, str | None]:
    """Run one command in base: shlex split, allowlist, denylist, timeout.

    Returns (output, error). No shell is used, so pipes/globs/redirection are
    intentionally unsupported; use --cmd with a single simple command.
    """
    if not cmd or not cmd.strip():
        return None, "empty command"
    try:
        argv = shlex.split(cmd)
    except ValueError as exc:
        return None, f"could not parse command: {exc}"
    if not argv:
        return None, "empty command"
    if any(tok in SHELL_OPERATORS for tok in argv):
        return None, "shell operators (| ; & < >) are not allowed; no shell is used"
    exe = pathlib.Path(argv[0]).name
    if exe not in COMMAND_ALLOWLIST:
        return None, f"executable {exe!r} not in allowlist"
    for pattern in COMPILED_DENY:
        if pattern.search(cmd):
            return None, f"command refused by denylist ({pattern.pattern})"
    if no_write:
        return f"(preview) would run in {base}: {' '.join(argv)}", None
    try:
        cp = subprocess.run(argv, cwd=base, capture_output=True, text=True,
                            timeout=timeout, check=False)
        out = ((cp.stdout or "") + (("\n" + cp.stderr) if cp.stderr else "")).strip()
        if len(out) > 12000:
            out = out[:12000] + "\n...[truncated]"
        return f"rc={cp.returncode}\n{out or '(no output)'}", None
    except subprocess.TimeoutExpired:
        return None, f"timeout after {timeout}s"
    except OSError as exc:
        return None, f"error: {exc}"


def project_dir(args, require_existing: bool = False) -> pathlib.Path:
    """Resolve --project NAME under PROJECTS_ROOT or an explicit --target PATH."""
    if args.target:
        base = pathlib.Path(args.target).expanduser().resolve()
    elif args.project:
        base = (PROJECTS_ROOT / args.project).resolve()
    else:
        raise SystemExit("provide --project NAME or --target PATH")
    if not base.exists():
        try:
            base.relative_to(PROJECTS_ROOT.resolve())
        except ValueError:
            raise SystemExit(f"new project dir must be under {PROJECTS_ROOT}: {base}")
    if require_existing and not base.is_dir():
        raise SystemExit(f"project dir does not exist: {base}")
    return base


def build_create_prompt(args) -> tuple[str, list[str]]:
    spec = (args.prompt or "").strip()
    if not spec:
        raise SystemExit("create mode requires a project specification")
    language = (canonical_language(args.language) if args.language
                else "pick the most suitable language")
    prompt = (
        "You are a senior software engineer. Write a COMPLETE, minimal, working "
        f"project for this specification: {spec}\n"
        f"Language: {language}.\n"
        "Respond with ONLY a file manifest, no prose before or after. For each "
        "file use exactly this format:\n"
        "=== FILE: relative/path ===\n"
        "<complete file contents>\n"
        "=== END FILE ===\n"
        "Rules: paths must be relative (no leading / and no ..); include a "
        "README.md and any build/test config needed; keep every file under "
        "20000 bytes; produce at most 40 files; code must run with no network "
        "access. If you cannot produce a working project, reply with a single "
        "sentence explaining why instead of a manifest."
    )
    return prompt, ["mode: create", f"spec: {spec}", f"language: {language}"]


def build_fix_prompt(args) -> tuple[str, list[str]]:
    if not args.target and not args.project:
        raise SystemExit("fix mode requires --target PATH or --project NAME")
    base = project_dir(args, require_existing=True)
    paths = iter_scan_files(str(base), MAX_PROJECT_FILE_BYTES, MAX_PROJECT_FILES)
    if not paths:
        raise SystemExit(f"no source files found under {base}")
    parts = []
    total = 0
    for path in paths:
        try:
            code = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(base))
        block = f"=== FILE: {rel} ===\n{code}\n{FILE_END}\n"
        block_bytes = len(block.encode("utf-8", "replace"))
        if total + block_bytes > MAX_PROJECT_INPUT_BYTES:
            break
        parts.append(block)
        total += block_bytes
    source = "".join(parts)
    request = (args.prompt or "").strip() or "Fix correctness and security bugs."
    prompt = (
        "You are a senior software engineer. Fix the issues the user describes "
        "in the project below. Respond with ONLY a file manifest containing the "
        "FULL corrected contents of every file you change (omit unchanged "
        "files), using exactly this format:\n"
        "=== FILE: relative/path ===\n"
        "<complete corrected contents>\n"
        "=== END FILE ===\n"
        "Rules: relative paths only (no leading / and no ..); no prose; preserve "
        "the project structure and interfaces; keep every file under 20000 "
        "bytes.\n"
        f"User request: {request}\n"
        f"--- PROJECT ({len(parts)} files) ---\n{source}\n--- END PROJECT ---"
    )
    return prompt, ["mode: fix", f"target: {base}", f"input_files: {len(parts)}",
                    f"input_bytes: {total}", f"request: {request}"]


def run_create(args) -> int:
    prompt, extra = build_create_prompt(args)
    if args.dry_run:
        print(prompt)
        return 0
    base = project_dir(args)
    if base.exists():
        existing = [p.name for p in base.iterdir() if p.name != ".git"]
        if existing:
            raise SystemExit(
                f"create refuses a non-empty existing directory: {base} "
                "(use a new --project name or an empty --target)")
    timeout = args.cmd_timeout or MAX_PROJECT_COMMAND_SECONDS
    now = datetime.datetime.now().astimezone()
    out = pathlib.Path(args.out or f"{DEFAULT_OUT_DIR}/{now:%Y-%m-%d-%H%M%S}-create-response.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    text, stats = call_model(prompt, args)
    files, warnings = parse_file_manifest(text)
    if not files:
        out.write_text(
            f"# create — {now:%Y-%m-%d %H:%M %Z}\n\n"
            + bullets(extra) + "\n\n"
            + f"- model_stats: {stats}\n\n"
            + "## Model output (no valid manifest)\n\n```text\n" + text + "\n```\n\n"
            + "## Warnings\n\n" + bullets(warnings) + "\n",
            encoding="utf-8")
        print(f"no valid manifest; raw model output saved: {out}")
        return 2
    base.mkdir(parents=True, exist_ok=True)
    written, errors = write_manifest(base, files, args.no_write)
    if not args.no_write:
        ignore = base / ".gitignore"
        if not ignore.exists():
            ignore.write_text(DEFAULT_GITIGNORE, encoding="utf-8")
            written.append(".gitignore (default)")
    git_status = git_init_commit(base, f"AI scaffold: {(args.prompt or '')[:60]}", args.no_write)
    cmd_result = None
    if args.cmd:
        cmd_result, cmd_err = run_command(base, args.cmd, timeout, args.no_write)
        if cmd_err:
            errors.append(f"command not run: {cmd_err}")
    log = [
        f"# create — {now:%Y-%m-%d %H:%M %Z}", "",
        bullets(extra), "",
        f"- project_dir: {base}",
        f"- model_stats: {stats}",
        f"- files_parsed: {len(files)}",
        f"- no_write: {args.no_write}", "",
        "## Files", "", bullets(written), "",
        "## Git", "", f"- {git_status}", "",
    ]
    if args.cmd:
        log += ["## Command", "", f"- cmd: {args.cmd}", "",
                "```text", cmd_result or "(not run)", "```", ""]
    if warnings:
        log += ["## Warnings", "", bullets(warnings), ""]
    if errors:
        log += ["## Errors / refusals", "", bullets(errors), ""]
    log += ["## Raw manifest (review before trusting)", "", "```text",
            text[:MAX_PROJECT_INPUT_BYTES], "```", ""]
    out.write_text("\n".join(log), encoding="utf-8")
    print(f"written: {out}")
    print(f"project: {base} (files={len(files)}, errors={len(errors)})")
    return 0 if not errors else 1


def run_fix(args) -> int:
    prompt, extra = build_fix_prompt(args)
    if args.dry_run:
        print(prompt)
        return 0
    base = project_dir(args, require_existing=True)
    timeout = args.cmd_timeout or MAX_PROJECT_COMMAND_SECONDS
    now = datetime.datetime.now().astimezone()
    out = pathlib.Path(args.out or f"{DEFAULT_OUT_DIR}/{now:%Y-%m-%d-%H%M%S}-fix-response.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    text, stats = call_model(prompt, args)
    files, warnings = parse_file_manifest(text)
    if not files:
        out.write_text(
            f"# fix — {now:%Y-%m-%d %H:%M %Z}\n\n"
            + bullets(extra) + "\n\n"
            + f"- model_stats: {stats}\n\n"
            + "## Model output (no valid manifest; nothing changed)\n\n"
            + "```text\n" + text + "\n```\n\n"
            + "## Warnings\n\n" + bullets(warnings) + "\n",
            encoding="utf-8")
        print(f"no valid manifest; nothing written: {out}")
        return 2
    written, errors = write_manifest(base, files, args.no_write)
    git_status = "no .git directory; skipped"
    if (base / ".git").exists():
        git_status = git_init_commit(base, f"AI fix: {(args.prompt or '')[:60]}", args.no_write)
    cmd_result = None
    if args.cmd:
        cmd_result, cmd_err = run_command(base, args.cmd, timeout, args.no_write)
        if cmd_err:
            errors.append(f"command not run: {cmd_err}")
    log = [
        f"# fix — {now:%Y-%m-%d %H:%M %Z}", "",
        bullets(extra), "",
        f"- project_dir: {base}",
        f"- model_stats: {stats}",
        f"- files_returned: {len(files)}",
        f"- no_write: {args.no_write}", "",
        "## Files changed", "", bullets(written), "",
        "## Git", "", f"- {git_status}", "",
    ]
    if args.cmd:
        log += ["## Command", "", f"- cmd: {args.cmd}", "",
                "```text", cmd_result or "(not run)", "```", ""]
    if warnings:
        log += ["## Warnings", "", bullets(warnings), ""]
    if errors:
        log += ["## Errors / refusals", "", bullets(errors), ""]
    log += ["## Raw manifest (review before trusting)", "", "```text",
            text[:MAX_PROJECT_INPUT_BYTES], "```", ""]
    out.write_text("\n".join(log), encoding="utf-8")
    print(f"written: {out}")
    print(f"project: {base} (files_changed={len(files)}, errors={len(errors)})")
    return 0 if not errors else 1


def run_cmd(args) -> int:
    if not args.cmd:
        raise SystemExit("run mode requires --cmd \"command\"")
    base = project_dir(args, require_existing=True)
    timeout = args.cmd_timeout or MAX_PROJECT_COMMAND_SECONDS
    result, error = run_command(base, args.cmd, timeout, args.no_write)
    now = datetime.datetime.now().astimezone()
    out = pathlib.Path(args.out or f"{DEFAULT_OUT_DIR}/{now:%Y-%m-%d-%H%M%S}-run-response.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    log = [
        f"# run — {now:%Y-%m-%d %H:%M %Z}", "",
        f"- project_dir: {base}",
        f"- cmd: {args.cmd}",
        f"- timeout: {timeout}s",
        f"- no_write: {args.no_write}", "",
    ]
    if error:
        log += ["## Refused / failed", "", f"- {error}", ""]
    else:
        log += ["## Output", "", "```text", result or "(no output)", "```", ""]
    out.write_text("\n".join(log), encoding="utf-8")
    print(f"written: {out}")
    if error:
        print(f"refused: {error}")
        return 1
    print((result or "")[:3000])
    return 0


def build_prompt(args) -> tuple[str, list[str], list[dict]]:
    """Build the model prompt, extra header lines and local findings."""
    if args.mode == "ask":
        if not args.prompt:
            raise SystemExit("ask mode requires a prompt argument")
        return args.prompt, [], []

    if args.mode == "review":
        name, code, truncated = read_target(args)
        language = canonical_language(args.language) if args.language else detect_language(name, code)
        findings = [] if args.no_local_checks else local_static_checks(language, code)
        pillars = ", ".join(f"{i}. {p}" for i, p in enumerate(REVIEW_PILLARS, 1))
        note = f"\n[INPUT TRUNCATED to {args.max_bytes} bytes]" if truncated else ""
        if findings:
            hint = ("Local static checks already flagged these candidates; for each, "
                    "confirm or dismiss it with a one-line reason, then look for others:\n"
                    + format_findings(findings) + "\n")
        else:
            hint = ("No local hints were produced — still check the code properly "
                    "before writing 'No finding'.\n")
        prompt = (
            f"You are a senior application-security reviewer. The target is {language} "
            "code. Review ONLY the code shown below. Answer in exactly five sections "
            "named: " + pillars + ". Use 2-4 concise bullets per section. If a section "
            "has no finding, write 'No finding'. Finish with a section '## Prioritized "
            "fixes' listing Critical/High/Medium/Low items with file:line hints where "
            "possible. Do not invent code that is not shown and do not repeat secrets "
            "verbatim.\n" + hint +
            f"--- CODE ({name}){note} ---\n{code}\n--- END CODE ---"
        )
        return prompt, ["mode: review", f"target: {name}",
                        f"language: {language}",
                        f"local_findings: {len(findings)}",
                        f"input_truncated: {truncated}"], findings

    # security
    evidence = collect_evidence()
    pillars = ", ".join(f"{i}. {p}" for i, p in enumerate(SECURITY_PILLARS, 1))
    focus = (args.prompt or "").strip()
    focus_line = f"\nAnalyst focus: {focus}" if focus else ""
    prompt = (
        "You are a security operations analyst. Using ONLY the evidence below, "
        "write a concise report in exactly five sections named: " + pillars + ". "
        "Use 2-4 bullets per section. Distinguish observed facts from inference: "
        "if a control cannot be verified from the evidence, say so instead of "
        "assuming it works. End with the single highest-priority next action." +
        focus_line +
        f"\n--- EVIDENCE (read-only, bounded) ---\n{evidence}\n--- END EVIDENCE ---"
    )
    return prompt, ["mode: security", "evidence: read-only host commands",
                    f"focus: {focus or '(none)'}"], []


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("prompt", nargs="?", default=None,
                    help="question (ask), target (review/scan), focus (security), "
                         "or project specification (create/fix)")
    ap.add_argument("--mode",
                    choices=("ask", "review", "security", "scan",
                             "create", "fix", "run"),
                    default="ask", help="operation mode (default: ask)")
    ap.add_argument("--target", default=None,
                    help="file/directory to review, scan or fix; '-' reads stdin in review")
    ap.add_argument("--project", default=None,
                    help="project NAME under ~/projects (create/fix/run)")
    ap.add_argument("--no-write", action="store_true",
                    help="create/fix/run: preview files and commands without writing or executing")
    ap.add_argument("--cmd", default=None,
                    help="create/fix/run: one command to run in the project dir (no shell)")
    ap.add_argument("--cmd-timeout", type=int, default=None,
                    help=f"seconds before a --cmd is killed (default {MAX_PROJECT_COMMAND_SECONDS})")
    ap.add_argument("--language", default=None,
                    help="override detected language (e.g. PHP, Python, C++)")
    ap.add_argument("--no-local-checks", action="store_true",
                    help="review mode: skip local static hints")
    ap.add_argument("--max-bytes", type=int, default=MAX_INPUT_BYTES,
                    help=f"cap input file size (default {MAX_INPUT_BYTES})")
    ap.add_argument("--max-files", type=int, default=MAX_SCAN_FILES,
                    help=f"scan mode: max files (default {MAX_SCAN_FILES})")
    ap.add_argument("--out", default=None, help="output markdown file")
    ap.add_argument("--num-predict", type=int, default=None)
    ap.add_argument("--num-ctx", type=int, default=None)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--timeout", type=int, default=1500)
    ap.add_argument("--quiet", action="store_true",
                    help="write only to the file; do not stream to the terminal")
    ap.add_argument("--keep-alive", default="1h",
                    help="how long Ollama keeps the model in RAM (default 1h)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the generated prompt and exit without calling Ollama")
    args = ap.parse_args()

    if args.mode == "scan":
        return run_scan(args)

    if args.mode == "run":
        return run_cmd(args)

    if args.mode in ("create", "fix"):
        if args.num_predict is None:
            args.num_predict = 4000
        if args.num_ctx is None:
            args.num_ctx = 8192
        return run_create(args) if args.mode == "create" else run_fix(args)

    if args.num_predict is None:
        args.num_predict = 500 if args.mode in ("review", "security") else 200
    if args.num_ctx is None:
        args.num_ctx = 2048 if args.mode in ("review", "security") else 1024

    prompt, extra, findings = build_prompt(args)
    if args.dry_run:
        print(prompt)
        return 0

    now = datetime.datetime.now().astimezone()
    out = pathlib.Path(
        args.out
        or f"{DEFAULT_OUT_DIR}/{now:%Y-%m-%d-%H%M}-{args.mode}-response.md"
    )
    out.parent.mkdir(parents=True, exist_ok=True)

    req = urllib.request.Request(
        URL,
        data=json.dumps(
            {
                "model": MODEL,
                "prompt": prompt,
                "stream": True,
                "keep_alive": args.keep_alive,
                "options": {
                    "temperature": args.temperature,
                    "num_predict": args.num_predict,
                    "num_ctx": args.num_ctx,
                },
            }
        ).encode(),
        headers={"Content-Type": "application/json"},
    )

    header = (
        f"# AI response ({args.mode}) — {now:%Y-%m-%d %H:%M %Z}\n\n"
        f"- Model: `{MODEL}`\n"
        f"- Endpoint: `{URL}`\n"
        f"- Prompt: {(args.prompt or '(generated)')!r}\n"
        + "".join(f"- {line}\n" for line in extra)
        + "\n"
    )
    if args.mode == "review" and findings:
        header += "## Local static checks\n\n" + format_findings(findings) + "\n\n"
    header += "## Response\n\n"
    out.write_text(header, encoding="utf-8")

    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp, \
                out.open("a", encoding="utf-8") as fh:
            for line in resp:
                if not line.strip():
                    continue
                d = json.loads(line)
                piece = d.get("response", "")
                if piece:
                    fh.write(piece)
                    fh.flush()
                    if not args.quiet:
                        sys.stdout.write(piece)
                        sys.stdout.flush()
                if d.get("done"):
                    dt = time.time() - t0
                    pe = d.get("prompt_eval_count") or 0
                    ped = (d.get("prompt_eval_duration") or 0) / 1e9
                    ec = d.get("eval_count") or 0
                    ed = (d.get("eval_duration") or 0) / 1e9
                    p_rate = f"{pe / ped:.2f}" if ped else "n/a"
                    e_rate = f"{ec / ed:.2f}" if ed else "n/a"
                    stats = (
                        f"\n\n---\n"
                        f"done_reason={d.get('done_reason')} "
                        f"prompt_eval={pe} tok in {ped:.1f}s ({p_rate} tok/s) "
                        f"eval={ec} tok in {ed:.1f}s ({e_rate} tok/s) "
                        f"wall={dt:.1f}s\n"
                    )
                    fh.write(stats)
                    if not args.quiet:
                        sys.stdout.write(stats)
                    break
    except Exception as exc:  # noqa: BLE001 - report and keep the partial file
        msg = f"\n\n[partial after {time.time() - t0:.0f}s: {type(exc).__name__}]\n"
        with out.open("a", encoding="utf-8") as fh:
            fh.write(msg)
        sys.stdout.write(msg)
        print(f"written (partial): {out}")
        return 1

    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
