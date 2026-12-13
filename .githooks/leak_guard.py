import os
import re
import shutil
import subprocess
import sys

FORBIDDEN_NAME_RE = re.compile(
    r"(?:^|/)(?:"
    r"docs-private|qa|verify|reports|scratch|ai-ops|server|"
    r"\.claude|\.codex|\.gemini|\.cursor|\.orca|"
    r"AGENTS(?:\.[^/]+)?\.md|CLAUDE(?:\.[^/]+)?\.md|GEMINI\.md|"
    r"\.env(?:\.[^/]+)?|"
    r".*\.private\.[^/]+|"
    r".*\.(?:kdbx|aropass|jks|keystore|pfx|p12|key|pem|minisig|sigkey)"
    r")(?:/|$)",
    re.IGNORECASE,
)

PRIV_REF = "aropass" + "-private"

CONTENT_PATTERNS = [
    ("private key header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pou]_[A-Za-z0-9_]{20,}\b")),
    ("Stripe live secret", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("private repo reference", re.compile(re.escape(PRIV_REF), re.IGNORECASE)),
    ("local Windows user path", re.compile(r"[A-Za-z]:\\{1,2}Users\\{1,2}", re.IGNORECASE)),
    ("local macOS user path", re.compile(r"/Users/[A-Za-z0-9_.-]+")),
    ("local workspace path", re.compile(r"F:\\{1,2}Aropass", re.IGNORECASE)),
]


def git_output(args: list[str]) -> bytes:
    res = subprocess.run(["git", *args], check=True, capture_output=True)
    return res.stdout


def main() -> int:
    violations: list[str] = []

    staged_raw = git_output(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
    staged_files = [p.decode("utf-8", errors="replace") for p in staged_raw.split(b"\x00") if p]

    for rel_path in staged_files:
        norm = rel_path.replace("\\", "/")
        if FORBIDDEN_NAME_RE.search(norm):
            violations.append(f"Forbidden path staged for commit: {rel_path}")

        if norm == ".githooks/leak_guard.py":
            continue

        try:
            blob = git_output(["show", f":{rel_path}"])
        except subprocess.CalledProcessError:
            continue

        if b"\x00" in blob[:8192]:
            continue

        text = blob.decode("utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), 1):
            for label, pat in CONTENT_PATTERNS:
                if pat.search(line):
                    violations.append(f"{rel_path}:{idx}: matched forbidden {label}")

    if shutil.which("gitleaks"):
        gl = subprocess.run(
            ["gitleaks", "protect", "--staged", "--no-banner", "--redact"],
            capture_output=True,
            text=True,
        )
        if gl.returncode != 0:
            violations.append(f"gitleaks detected potential secrets:\n{gl.stdout}\n{gl.stderr}")

    if violations:
        sys.stderr.write("[aropass-leak-guard] Commit blocked to prevent sensitive/private leak:\n")
        for v in violations:
            sys.stderr.write(f"  - {v}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
