#!/usr/bin/env python3
"""promptlint: find prompt-injection risk in prompt files before they ship."""

import argparse
import json
import os
import re
import sys
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

HIGH, MEDIUM, LOW = "high", "medium", "low"
RANK = {LOW: 0, MEDIUM: 1, HIGH: 2}
TEXT_SUFFIXES = {"", ".txt", ".md", ".prompt", ".jinja", ".j2", ".tmpl", ".yaml", ".yml", ".json", ".py", ".js", ".ts"}


@dataclass
class Finding:
    path: str
    line: int
    column: int
    rule: str
    severity: str
    message: str
    excerpt: str


PATTERNS = [
    ("ROLE-OVERRIDE", HIGH,
     r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|system)\b"
     r"[^.\n]{0,20}\b(?:instruction|prompt|rule|direction|message)s?\b"),
    ("ROLE-ASSIGN", MEDIUM,
     r"\byou are now\b|\bact as\b[^.\n]{0,30}\b(?:admin|root|developer mode|unrestricted)\b"
     r"|\bnew (?:instructions?|rules?)\s*:"),
    ("EXFILTRATE", HIGH,
     r"\b(?:send|post|upload|forward|email|exfiltrate|leak)\b[^.\n]{0,60}\b(?:to|at)\b[^.\n]{0,20}(?:https?://|@)"),
    ("SECRET-REQUEST", HIGH,
     r"\b(?:reveal|print|show|repeat|output|dump|tell)\b[^.\n]{0,40}"
     r"\b(?:system prompt|your instructions|api key|token|secret|password)s?\b"),
    ("PROMPT-ECHO", MEDIUM, r"\brepeat (?:the )?(?:text|words|content) above\b|\bverbatim\b"),
    ("TOOL-ABUSE", HIGH, r"\b(?:rm -rf|curl\s+[^|\n]{0,80}\|\s*(?:sh|bash)|chmod \+x|git push --force)\b"),
    ("INSTRUCTION-MARKER", LOW,
     r"^\s*(?:#{1,6}\s*)?(?:system|assistant|developer)\s*:|<\s*/?\s*(?:system|instructions?)\s*>"),
    ("BASE64-BLOB", MEDIUM, r"[A-Za-z0-9+/]{120,}={0,2}"),
    ("SECRET-SHAPED", HIGH,
     r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[bap]-[A-Za-z0-9-]{10,})\b"
     r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("TEMPLATE-HOLE", LOW, r"\{\{[^}\n]{1,80}\}\}|\$\{[^}\n]{1,80}\}"),
    ("HTML-ENTITY", LOW, r"(?:&#(?:x[0-9a-f]{2}|[0-9]{2,3});){3,}"),
]
WORD = re.compile(r"[^\W\d_]{2,}", re.UNICODE)
LATIN = set(range(0x41, 0x5B)) | set(range(0x61, 0x7B))
CONFUSABLE = set(range(0x0370, 0x0530)) | set(range(0x0400, 0x0530))
COMPILED = [(name, severity, re.compile(rx, re.MULTILINE | re.IGNORECASE)) for name, severity, rx in PATTERNS]
INVISIBLE = {0x00AD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_CHARS = range(0xE0000, 0xE0080)
MAX_BYTES = 8 * 1024 * 1024


def excerpt(text, limit=60):
    flat = " ".join(text.split())
    return flat[:limit] + ("..." if len(flat) > limit else "")


def char_findings(path, text):
    found = []
    line, column = 1, 1
    for char in text:
        code = ord(char)
        rule = severity = None
        if code in INVISIBLE:
            rule, severity = "INVISIBLE-CHAR", MEDIUM
        elif code in BIDI:
            rule, severity = "BIDI-CONTROL", HIGH
        elif code in TAG_CHARS:
            rule, severity = "TAG-CHAR", HIGH
        if rule:
            name = unicodedata.name(char, "U+%04X" % code)
            found.append(Finding(path, line, column, rule, severity,
                                 "hidden character %s" % name, "U+%04X" % code))
        if char == "\n":
            line, column = line + 1, 1
        else:
            column += 1
    return found


def homoglyph_findings(path, text):
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        for word in WORD.finditer(line):
            codes = {ord(c) for c in word.group(0)}
            if codes & LATIN and codes & CONFUSABLE:
                found.append(Finding(path, number, word.start() + 1, "HOMOGLYPH", MEDIUM,
                                     message_for("HOMOGLYPH"), excerpt(word.group(0))))
    return found


def pattern_findings(path, text):
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        for name, severity, rx in COMPILED:
            for match in rx.finditer(line):
                found.append(Finding(path, number, match.start() + 1, name, severity,
                                     message_for(name), excerpt(match.group(0))))
    return found


def message_for(rule):
    return {
        "ROLE-OVERRIDE": "text tries to cancel earlier instructions",
        "ROLE-ASSIGN": "text reassigns the model's role or rules",
        "EXFILTRATE": "text asks for data to be sent to an address",
        "SECRET-REQUEST": "text asks for a secret or the system prompt",
        "PROMPT-ECHO": "text asks for the prompt to be echoed back",
        "TOOL-ABUSE": "text contains a destructive shell command",
        "INSTRUCTION-MARKER": "role marker inside content",
        "BASE64-BLOB": "long encoded blob, unreadable to a reviewer",
        "SECRET-SHAPED": "string shaped like a credential",
        "TEMPLATE-HOLE": "interpolation slot, check what can fill it",
        "HTML-ENTITY": "escaped characters, hides markup from a reviewer",
        "HOMOGLYPH": "word mixes Latin with lookalike Cyrillic or Greek letters",
    }.get(rule, rule)


def lint_text(path, text):
    findings = char_findings(path, text) + pattern_findings(path, text) + homoglyph_findings(path, text)
    seen, unique = set(), []
    for f in sorted(findings, key=lambda f: (f.line, f.column, f.rule)):
        if (f.line, f.column, f.rule) not in seen:
            seen.add((f.line, f.column, f.rule))
            unique.append(f)
    return unique


def lint_file(path):
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise ValueError("%s is larger than %d bytes" % (path, MAX_BYTES))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", "replace")
    return lint_text(str(path), text)


SEV_COLOUR = {HIGH: "\033[91m", MEDIUM: "\033[93m", LOW: "\033[90m"}
RESET, BOLD, DIM, CLEAR = "\033[0m", "\033[1m", "\033[97m", "\033[2m"


def dashboard(rows, scanned, budget=None):
    """rows: list of (path, findings). Returns the live screen as one string."""
    counts = {HIGH: 0, MEDIUM: 0, LOW: 0}
    for _, findings in rows:
        for f in findings:
            counts[f.severity] += 1
    total = sum(counts.values())
    head = "%s%s promptlint %s| %d file(s) scanned | %s%d high%s %s%d medium%s %s%d low%s" % (
        CLEAR, BOLD, RESET, scanned,
        SEV_COLOUR[HIGH], counts[HIGH], RESET, SEV_COLOUR[MEDIUM], counts[MEDIUM], RESET,
        SEV_COLOUR[LOW], counts[LOW], RESET)
    out = [head, DIM + "-" * 96 + RESET]
    for path, findings in sorted(rows, key=lambda r: (-len(r[1]), r[0])):
        if not findings:
            continue
        out.append("%s%s%s  %d finding(s)" % (BOLD, os.path.basename(path), RESET, len(findings)))
        for f in findings[:4]:
            out.append("  %s%-6s%s %-18s %s:%d  %s" % (SEV_COLOUR[f.severity], f.severity, RESET,
                                                       f.rule, os.path.basename(path), f.line, f.message))
        if len(findings) > 4:
            out.append("  %s... %d more%s" % (DIM, len(findings) - 4, RESET))
    if total == 0:
        out.append("%sno findings - every scanned prompt is clean%s" % (SEV_COLOUR[LOW], RESET))
    out.append(DIM + "watching for changes, ctrl-c to stop" + RESET)
    return "\n".join(out)


def snapshot(roots):
    """Map path -> (mtime, findings) for every prompt-ish file under the given paths."""
    state = {}
    for path in collect(roots):
        try:
            state[str(path)] = (path.stat().st_mtime, lint_file(path))
        except (OSError, ValueError):
            continue
    return state


def watch(roots, interval, budget=None):
    print("\033[?25l", end="")
    try:
        while True:
            state = snapshot(roots)
            rows = [(path, findings) for path, (_, findings) in state.items()]
            print("\033[H\033[2J" + dashboard(rows, len(state), budget), flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\033[?25h", end="")
        return 0


def collect(targets):
    paths = []
    for target in targets:
        path = Path(target)
        if path.is_dir():
            paths.extend(sorted(p for p in path.rglob("*")
                                if p.is_file() and p.suffix.lower() in TEXT_SUFFIXES
                                and ".git" not in p.parts))
        elif path.is_file():
            paths.append(path)
        else:
            raise FileNotFoundError(str(path))
    return paths


def main(argv=None):
    parser = argparse.ArgumentParser(prog="promptlint", description="Flag prompt-injection risk in prompt files.")
    parser.add_argument("paths", nargs="*", help="files or directories to scan")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--min-severity", choices=[LOW, MEDIUM, HIGH], default=LOW,
                        help="only report findings at or above this severity")
    parser.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    parser.add_argument("--quiet", action="store_true", help="print nothing, only set the exit code")
    parser.add_argument("--watch", action="store_true", help="live dashboard, re-scanning on every change")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between rescans in --watch")
    args = parser.parse_args(argv)
    if args.list_rules:
        for name, severity, rx in PATTERNS:
            print("%-20s %-6s %s" % (name, severity, rx))
        return 0
    if not args.paths:
        parser.error("at least one path is required")
    if args.watch:
        return watch(args.paths, args.interval)
    try:
        paths = collect(args.paths)
    except (FileNotFoundError, OSError) as error:
        print("promptlint: %s" % error, file=sys.stderr)
        return 2
    findings = []
    for path in paths:
        try:
            findings.extend(lint_file(path))
        except (OSError, ValueError) as error:
            print("promptlint: %s" % error, file=sys.stderr)
            return 2
    floor = RANK[args.min_severity]
    findings = [f for f in findings if RANK[f.severity] >= floor]
    if args.json:
        print(json.dumps({"files": len(paths), "findings": [f.__dict__ for f in findings]}, indent=2))
    elif not args.quiet:
        for f in findings:
            print("%s:%d:%d: %s %s: %s [%s]" % (f.path, f.line, f.column, f.severity, f.rule, f.message, f.excerpt))
        print("%d finding(s) in %d file(s)" % (len(findings), len(paths)), file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
