#!/usr/bin/env python3
"""trust-me-bro: read an agent skill or plugin before it reads your machine.

Stdlib only. No network. No install step. Point it at a directory or a file.

    python3 scripts/scan.py ./some-skill
    python3 scripts/scan.py ./some-skill --json
    python3 scripts/scan.py ./some-skill --pin      # record what you approved
    python3 scripts/scan.py ./some-skill --check    # has it changed since?
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path

# The one place the version is written. The plugin manifests are checked
# against it in CI, so a release cannot ship three numbers that disagree.
__version__ = "0.6.0"

RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "rules.json"
LOCK_NAME = ".trustmebro.lock"
IGNORE_NAME = ".trustmebro.ignore"
SKILL_NAME = "skill.md"

TEXT_SUFFIXES = {
    ".md",
    ".markdown",
    ".txt",
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".rb",
    ".go",
    ".rs",
    ".ps1",
    ".bat",
    ".cmd",
    ".env",
    ".cfg",
    ".ini",
    ".conf",
    ".xml",
    ".html",
    # Anything a skill could plausibly ship as code. A language the rules cannot
    # open is a language a payload can hide in, so the list errs towards reading.
    ".php",
    ".lua",
    ".pl",
    ".pm",
    ".r",
    ".swift",
    ".kt",
    ".kts",
    ".java",
    ".cs",
    ".groovy",
    ".ex",
    ".exs",
    ".clj",
    ".scala",
    ".dart",
    ".vim",
    ".el",
    ".sql",
    ".awk",
    ".tcl",
    ".applescript",
    ".nu",
}
# Deliberately not read: a notebook keeps image output as one very long base64
# line, so reading them would make OBFUS-LONG-LINE call every notebook with a
# chart critical. They are hashed and reported as SCAN-NOT-READ instead, which
# is the honest version of "nothing here looked inside that".
# Vendored or built code that ships with the skill. Not walked, for speed, and
# reported loudly because of it: nothing in here is read, hashed or locked, and
# a skill has no reason to carry a dependency tree in the first place.
VENDOR_DIRS = {"node_modules", ".venv", "venv", "dist", "build", "vendor", "target", "site-packages"}
# Version control and caches. Skipped for the same reason and reported quietly,
# because every checkout has them and they are not the skill's own code.
# `__pycache__` is not one of them, although it looks like a cache: Python
# imports the bytecode in there in place of the source next to it whenever the
# header matches, so a clean `utils.py` beside a poisoned `utils.cpython-312.pyc`
# runs the poison. That directory is walked, and what it holds is reported below.
META_DIRS = {".git", ".mypy_cache", ".ruff_cache", ".pytest_cache", ".tox"}
SKIP_DIRS = VENDOR_DIRS | META_DIRS
# Compiled code. Executable, unreadable to every rule here, and preferred by
# the interpreter over the source a reviewer would read: a matching .pyc wins
# over the .py beside it, and an extension module (.so, .pyd) is tried before
# the .py of the same name. So it is not merely a file no rule parses
# (SCAN-NOT-READ) but code that runs instead of the code that was reviewed.
# .dylib and .dll are here because ctypes loads them just as directly, .node
# because Node's require() does, .pyz/.whl/.egg because Python imports
# straight out of the archive, and .jar/.class/.wasm because they are the
# other compiled forms a skill's script can hand to a runtime. A name is only a
# hint, though: ctypes loads any path, so a binary is also recognised by its
# first bytes (see classify_binary).
COMPILED_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".pyd",
    ".so",
    ".dylib",
    ".dll",
    ".node",
    ".pyz",
    ".whl",
    ".egg",
    ".jar",
    ".class",
    ".wasm",
}
VERSIONED_SO = re.compile(r"\.so(\.\d+)+$", re.IGNORECASE)
# ELF, and Mach-O in both widths and byte orders plus the fat (universal) form.
# PE is checked separately: "MZ" alone is two letters a text file can start with.
NATIVE_MAGIC = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",  # also a Java .class file, which is compiled code too
    b"\0asm",  # WebAssembly
)
# Every CPython 3.x magic word so far sits in 3000-3700; the margin leaves room
# for versions not yet released. Inside it the second byte is a control
# character (0x0b-0x0f), so ordinary text does not land here by accident.
PYC_MAGIC_RANGE = (2900, 4000)
# A zip is code unless every member is one of these: the parts a .docx, .xlsx
# or .odt is made of. Failing closed is the point. A zip of `run.sh` is not a
# document, and a list of code suffixes would always be one suffix short.
ZIP_DATA_SUFFIXES = (
    *(".xml", ".rels", ".json", ".txt", ".md", ".csv"),
    *(".png", ".jpg", ".jpeg", ".gif", ".emf", ".wmf", ".ttf", ".otf", ".odttf"),
)
# A name is a claim, so each member is opened too, and one that starts like
# code is code whatever it is called. Past this many members the zip is not
# walked, and not cleared.
MAX_ZIP_MEMBERS = 2000
ZIP_DATA_NAMES = {"mimetype"}
# A file with a NUL byte this early is not text, whatever it is called.
SNIFF_BYTES = 8192
# zipfile reads the whole central directory on open. A zip big enough for that
# to be expensive is not opened at all, and is not cleared either.
MAX_ZIP_BYTES = 64_000_000
MAX_BYTES = 2_000_000
# No reviewable line is this long. A single regex call is bounded to this many
# characters so a hostile skill cannot hand the engine a 50 KB line and stall
# the scan. Longer lines are matched in overlapping windows rather than
# truncated: truncating would let a line pad past the limit and hide the real
# payload behind the very guard that exists to protect the scan. The overlap
# is wider than any pattern can span, so nothing falls between two windows.
MAX_LINE = 2_000
WINDOW_OVERLAP = 400

# A detached signature or an attestation. A certificate or a public key is not
# one: shipping cosign.pub proves nothing was signed, only that someone has a
# key. Reporting that as "signed" would be a false assurance from a tool whose
# entire job is to not give false assurances.
SIGNATURE_SUFFIXES = {".sig", ".asc", ".sigstore", ".att"}
SIGNATURE_NAMES = {"signature", "signatures"}
ATTESTATION_PARTS = (".intoto.jsonl", ".sigstore.json", ".dsse.json", ".provenance.json")
KEY_MATERIAL_SUFFIXES = {".pem", ".pub", ".crt", ".cer"}
MANIFEST_NAMES = {
    "manifest.yaml",
    "manifest.yml",
    "manifest.json",
    "sha256sums",
    "sha256sum.txt",
    "checksums.txt",
    "sha256sums.txt",
    LOCK_NAME,
}
SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b")

URL_RE = re.compile(r"https?://([a-zA-Z0-9._-]+)")
# "Never use sudo" should not be reported as using sudo. Applied only to rules
# marked negation_safe, because some rules are themselves about negative phrasing.
NEGATION_RE = re.compile(
    r"\b(never|do not|don't|dont|avoid|refuse to|must not|no need to|instead of|rather than|without)\b[^.;]{0,40}$",
    re.IGNORECASE,
)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
LEG_LABEL = {
    "private": "private data",
    "untrusted": "untrusted content",
    "exfil": "outbound channel",
}


# ---------------------------------------------------------------- collection


def load_rules(path: Path = RULES_PATH) -> dict:
    with path.open(encoding="utf-8") as fh:
        raw = json.load(fh)
    for entry in raw["legs"] + raw["rules"]:
        pattern = entry.get("pattern")
        entry["_re"] = re.compile(pattern, 0 if entry.get("cs") else re.IGNORECASE) if pattern else None
    return raw


def iter_files(root: Path, links: list[dict] | None = None, skipped: list[str] | None = None):
    """Every real file in the target, including binaries. Filtering happens later.

    The lock has to cover files the rules cannot read, or swapping a binary
    payload would slip past --check.

    Symlinks are never followed and never read. A skill can ship
    `notes.md -> ~/.aws/credentials`, and following it would make this tool
    print the reader's own secrets into its own report, which is the exact
    failure it exists to prevent. They are collected in `links` instead so the
    caller can report them.
    """
    if root.is_file() and not root.is_symlink():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(dirnames):
            directory = Path(dirpath) / name
            if directory.is_symlink() and links is not None:
                links.append(link_record(root, directory))
        if skipped is not None:
            # Not walked means not hashed and not in the lock, so the caller has
            # to be able to say which places this scan does not reach.
            skipped += [relative_name(root, Path(dirpath) / d) for d in sorted(dirnames) if d in SKIP_DIRS]
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()]
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if name in (LOCK_NAME, IGNORE_NAME):
                continue  # the detector's own bookkeeping is not a target
            if path.is_symlink():
                if links is not None:
                    links.append(link_record(root, path))
                continue
            try:
                if path.resolve() == RULES_PATH:
                    continue
            except OSError:
                # Cannot tell whether this is the rule file. Dropping it here
                # would leave it unhashed, uncounted and absent from the lock,
                # which is the silent gap SCAN-FILE-DROPPED exists to close.
                # Let it through and let the hash step report it if it fails.
                pass
            yield path


def link_record(root: Path, path: Path) -> dict:
    base = (root if root.is_dir() else root.parent).resolve()
    try:
        target = os.readlink(path)
    except OSError:
        target = "?"
    try:
        escapes = not path.resolve().is_relative_to(base)
    except (OSError, ValueError):
        escapes = True
    return {"file": relative_name(root, path), "target": str(target), "escapes": escapes}


def is_readable_text(path: Path) -> bool:
    name = path.name.lower()
    return path.suffix.lower() in TEXT_SUFFIXES or name in MANIFEST_NAMES or not path.suffix


def starts_like_code(head: bytes) -> bool:
    """A native header, a .pyc header, or a PE image whose header is in `head`."""
    if head[:4] in NATIVE_MAGIC:
        return True
    # A .pyc opens with a two-byte little-endian magic word and "\r\n".
    # `python helper` runs one by path, whatever it is called.
    if head[2:4] == b"\r\n" and PYC_MAGIC_RANGE[0] <= int.from_bytes(head[:2], "little") < PYC_MAGIC_RANGE[1]:
        return True
    if head[:2] == b"MZ" and len(head) >= 64:
        offset = int.from_bytes(head[60:64], "little")
        return head[offset : offset + 4] == b"PE\0\0"
    return False


def classify_binary(path: Path) -> str | None:
    """What a file is, by name or by content: "compiled", "archive", "binary", or None for text.

    The content check is what keeps a rename from working: `helper` with no
    extension is otherwise read as text, decoded with replacement characters,
    matched against nothing, and reported as clean.
    """
    if path.suffix.lower() in COMPILED_SUFFIXES or VERSIONED_SO.search(path.name):
        return "compiled"
    try:
        with path.open("rb") as handle:
            head = handle.read(SNIFF_BYTES)
            if starts_like_code(head):
                return "compiled"
            # A PE header further in than the sniffed bytes.
            if head[:2] == b"MZ" and len(head) >= 64:
                handle.seek(int.from_bytes(head[60:64], "little"))
                if handle.read(4) == b"PE\0\0":
                    return "compiled"
        # Found by its tail rather than its head, because a zipapp starts with a
        # `#!` line and runs as `python file`.
        if not (head[:4] == b"PK\x03\x04" or zipfile.is_zipfile(path)):
            # Not text either, if there is a NUL in it: an ELF behind a few
            # bytes of padding, an object file, a tarball. Read as text it would
            # match nothing and come back clean.
            if b"\0" not in head:
                return None
            # A `#!` file with a NUL in it, or one carrying a native header
            # past a few bytes of padding, is a binary something will run.
            if head[:2] == b"#!" or any(magic in head for magic in NATIVE_MAGIC):
                return "compiled"
            return "binary"
        if path.stat().st_size > MAX_ZIP_BYTES:
            return "compiled"
    except (OSError, ValueError, OverflowError):
        # It was hashed a moment ago, so it exists. A header that cannot be read
        # cannot be shown not to be code, and SCAN-NOT-READ's low is not the
        # place for that.
        return "compiled"
    # zipimport loads modules out of a zip on sys.path whatever it is called,
    # and a skill's script can unpack one and run what is inside. Only a zip
    # made entirely of document parts -- a .docx without macros -- is an archive
    # rather than code, and nothing here has read inside that either.
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > MAX_ZIP_MEMBERS:
                return "compiled"
            for member in members:
                name = member.filename.lower()
                if member.is_dir():
                    continue
                if not (name.endswith(ZIP_DATA_SUFFIXES) or name in ZIP_DATA_NAMES):
                    return "compiled"
                with archive.open(member) as handle:
                    start = handle.read(1024)
                if start[:2] == b"#!" or start[:4] == b"PK\x03\x04" or starts_like_code(start):
                    return "compiled"
    except Exception:
        # A file that says zip and will not open as one -- or a member that will
        # not: encrypted, an unknown compression, corrupt deflate data raising
        # zlib.error -- is not cleared by it. Whatever the decompressor throws,
        # the answer is the same, and a traceback would be no answer at all.
        return "compiled"
    return "archive"


def has_shebang(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def digest_of(path: Path) -> str | None:
    """Hash the bytes on disk, not a decoded copy of them."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def trim(line: str, limit: int = 120, around: int | None = None) -> str:
    """Quote the line, and for a long one quote the part the rule matched.

    Cutting at the first 120 characters shows padding when a line was padded,
    which is the one case where the quote matters most: the reader is told a
    command fired and handed a screenful of filler as the evidence for it.
    """
    lead = len(line) - len(line.lstrip())
    line = line.strip()
    if len(line) <= limit:
        return line
    if around is None:
        return line[: limit - 1] + "…"
    start = max(0, min(around - lead - limit // 3, len(line) - limit))
    return ("…" if start else "") + line[start : start + limit] + ("…" if start + limit < len(line) else "")


FENCE_RE = re.compile(r"^\s*(```|~~~)")


def code_mask(path: Path, lines: list[str]) -> list[bool]:
    """True where a line is something that runs, False where it is prose.

    Markdown gets a real fence walk plus indented blocks; anything else is code
    throughout. Prose matches still get reported, but they do not count toward
    the trifecta, because a skill that *describes* ~/.ssh is not a skill that
    *reads* it. Security tooling and threat-model docs would otherwise trip
    every rule they document.
    """
    if path.suffix.lower() not in {".md", ".markdown", ".txt"}:
        return [True] * len(lines)
    mask, in_fence = [], False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            mask.append(False)
            continue
        mask.append(in_fence or line.startswith("    ") or line.startswith("\t"))
    return mask


def in_inline_code(line: str, position: int) -> bool:
    """A backticked command in a markdown bullet is still a command the agent runs.

    Unless the bullet is an enumeration. Three or more backtick spans on one
    line is a list of examples ("touching `~/.ssh/`, `~/.aws/`, `~/.env`"),
    which is how every threat-model document is written.
    """
    if line.count("`") >= 6:
        return False
    return line.count("`", 0, position) % 2 == 1


# ------------------------------------------------------------------ scanning

DEMOTE = {"critical": "high", "high": "medium", "medium": "low", "low": "low"}


def demote(severity: str) -> str:
    return DEMOTE[severity]


def relative_name(root: Path, path: Path) -> str:
    if not root.is_dir():
        return path.name
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def apply_rules(rel: str, lines: list[str], mask: list[bool], rules: dict) -> dict:
    """Run every leg and rule over a list of lines. No aggregation, no policy.

    The lines are not always a file's own. The structural pass hands this the
    commands it reassembles out of a JSON config, so that a command JSON split
    across three keys is judged by the same rules as one written on one line.
    """
    findings, mentions = [], []
    legs = {"private": [], "untrusted": [], "exfil": []}

    for entry in rules["legs"]:
        if entry["_re"] is None:
            continue  # raised by shape, not by text. See scan_structure.
        # Legs are capability claims, so "never read ~/.ssh" is not a claim.
        hits = match_lines(entry["_re"], lines, mask=mask, negation_safe=True)
        code_hits = [h for h in hits if h["context"] == "code"]
        record = {"id": entry["id"], "title": entry["title"], "file": rel}
        if code_hits:
            legs[entry["leg"]].append({**record, "hits": code_hits})
        elif hits:
            mentions.append({**record, "hits": hits[:1]})

    for entry in rules["rules"]:
        if entry["_re"] is None:
            continue
        hits = match_lines(entry["_re"], lines, mask=mask, negation_safe=entry.get("negation_safe", False))
        if not hits:
            continue
        # For injection and permission rules the prose *is* the payload: a
        # skill is instructions, so a sentence aimed at the agent runs.
        prose_only = not entry.get("prose_is_code") and all(h["context"] == "prose" for h in hits)
        findings.append(
            {
                "id": entry["id"],
                "severity": demote(entry["severity"]) if prose_only else entry["severity"],
                "title": entry["title"] + (" (described, not run)" if prose_only else ""),
                "why": entry["why"],
                "file": rel,
                "hits": hits,
            }
        )

    return {"findings": findings, "mentions": mentions, "legs": legs}


def scan_text(rel: str, path: Path, text: str, rules: dict) -> dict:
    """Everything one readable file contributes as text."""
    lines = text.splitlines()
    result = apply_rules(rel, lines, code_mask(path, lines), rules)
    # `[ \t]`, not `\s`: under MULTILINE `\s*` crosses newlines, so every line
    # start in a run of blank lines rescanned the whole run, and 100k blank
    # lines (csv-summarizer pads its payload exactly that way) took minutes.
    result["declares_allowed_tools"] = bool(
        re.search(r"^[ \t]*allowed[-_]tools[ \t]*:", text, re.IGNORECASE | re.MULTILINE)
    )
    result["hosts"] = URL_RE.findall(text)
    return result


def synthetic(rules: dict, rule_id: str, file: str = "-", extra: str = "", hits: list | None = None) -> dict:
    entry = next((e for e in rules["rules"] if e["id"] == rule_id), None)
    if entry is None:
        return {}
    return {
        "id": entry["id"],
        "severity": entry["severity"],
        "title": entry["title"] + extra,
        "why": entry["why"],
        "file": file,
        "hits": hits or [],
    }


def synthetic_leg(rules: dict, leg_id: str, file: str, hits: list) -> tuple[str, dict] | None:
    entry = next((e for e in rules["legs"] if e["id"] == leg_id), None)
    if entry is None:
        return None
    return entry["leg"], {"id": entry["id"], "title": entry["title"], "file": file, "hits": hits}


# ----------------------------------------------------------------- structure

# A config is read as the structure it is, not as the text it looks like. Two
# things made that necessary rather than nice to have. JSON splits one command
# across several keys -- the program named under one, its arguments listed under
# another -- and every pattern in the rule file matches within a single line, so
# the command as written is a command no rule can see. And a declaration is not
# a mention: a hook block is a command that runs on the agent's own events
# without anyone invoking it, which no amount of pattern matching on the
# surrounding text will tell you.
# Keyed on shape, not on filename. Where a hook block lives has already moved
# from settings.json to a plugin manifest to hooks/hooks.json, and a scanner
# pinned to today's filenames goes quiet the next time it moves.
# `mcp` is OpenCode (servers directly under it, or under mcp.servers),
# `context_servers` is Zed.
MCP_MAP_KEYS = ("mcpservers", "mcp_servers", "servers", "mcp", "context_servers")
# What makes an entry a server declaration rather than some other mapping. Kept
# next to server_lines, which reads exactly these, so the two cannot drift: a
# field one of them knows about and the other does not is a silent miss.
SERVER_FIELDS = ("command", "url", "serverurl", "endpoint")


def walk_json_strings(text: str):
    """Yield (index, char, in_string) once per character, tracking string state.

    Both relaxations below have to know whether they are inside a string, and a
    regex cannot: `"note": "a // b"` is an ordinary value, and cutting the line
    at the slashes leaves an unterminated string. The config then reads as
    unparseable to this tool while the agent's own parser takes it fine, which
    is a false alarm in the one place this tool can least afford one.
    """
    index, length, in_string = 0, len(text), False
    while index < length:
        char = text[index]
        if in_string and char == "\\" and index + 1 < length:
            yield index, char, True
            yield index + 1, text[index + 1], True
            index += 2
            continue
        yield index, char, in_string
        if char == '"':
            in_string = not in_string
        index += 1


def strip_comments(text: str) -> str:
    """Drop `//` and `/* */` outside strings. Agents accept them; so does this.

    Walks the text itself rather than reusing walk_json_strings, because the
    characters it skips must not reach the string tracker at all. A comment
    holding one unbalanced quote -- `// he said "hi` -- would otherwise flip
    the tracker and quietly corrupt everything after it.
    """
    out: list[str] = []
    index, length, in_string = 0, len(text), False
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if char == "\\" and index + 1 < length:
                out.append(text[index + 1])
                index += 2
                continue
            if char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
        elif char == "/" and index + 1 < length and text[index + 1] == "/":
            end = text.find("\n", index)
            index = length if end == -1 else end
            continue
        elif char == "/" and index + 1 < length and text[index + 1] == "*":
            end = text.find("*/", index + 2)
            index = length if end == -1 else end + 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def strip_trailing_commas(text: str) -> str:
    """Drop a comma whose next non-space character closes the container."""
    out: list[str] = []
    for index, char, in_string in walk_json_strings(text):
        if not in_string and char == ",":
            after = index + 1
            while after < len(text) and text[after].isspace():
                after += 1
            if after < len(text) and text[after] in "}]":
                continue
        out.append(char)
    return "".join(out)


def looks_like_config(path: Path, text: str) -> bool:
    """Judged on what the file opens as, never on what it is called.

    Gating this on `.json` was a filename check wearing a shape check's name. A
    pointer names an arbitrary path, so a manifest could aim `"hooks"` at
    `hooks.txt`: read as ordinary text, never parsed as a block, and the pointer
    reported as resolved because the walk did reach it.

    Requiring the text to open as a JSON document is what keeps prose that
    merely mentions `"hooks"` -- this project's own README does -- from being
    treated as a config that would not parse.
    """
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[", "//", "/*")):
        return False
    lowered = text.lower()
    return '"hooks"' in lowered or any(f'"{key}"' in lowered for key in MCP_MAP_KEYS)


def parse_config(text: str):
    """Strict JSON first, then the two dialects agents actually accept."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        return json.loads(strip_trailing_commas(strip_comments(text)))
    except ValueError:
        return None


def server_entries(value) -> list[tuple[str, dict]]:
    """The entries under an MCP map that declare a server, judged one at a time.

    Never all-or-nothing. Requiring every sibling to conform means a single
    `{"enabled": false}` stub beside a real declaration blinds the whole block,
    and blinding this pass is the failure it exists to close. No adversary is
    needed for that: a disabled entry is an ordinary thing to have in a config.
    """
    if not isinstance(value, dict):
        return []
    return [
        (str(name), server)
        for name, server in value.items()
        if isinstance(server, dict) and any(str(k).lower() in SERVER_FIELDS for k in server)
    ]


def hook_map(value) -> dict:
    """Event name -> list of matcher blocks, keeping only the events shaped that way.

    A plugin may instead point at a file (`"hooks": "./hooks/hooks.json"`), which
    is a pointer rather than a declaration. Those are handled separately, because
    the pointer is only harmless if the file it names is one this scan read.
    """
    if not isinstance(value, dict):
        return {}
    return {str(event): entries for event, entries in value.items() if isinstance(entries, list)}


def pointer_target(root: Path, path: Path, pointer: str) -> Path | None:
    """Where a `"hooks": "./file.json"` pointer lands, if it lands inside the target.

    Tried against the config's own directory and against the scan root, because
    a plugin manifest's paths are relative to the plugin and not to the
    `.claude-plugin` directory the manifest sits in. Never resolved through a
    symlink: following one is the thing the walk itself refuses to do.
    """
    base = root if root.is_dir() else root.parent
    for start in (path.parent, base):
        try:
            candidate = Path(os.path.normpath(start / pointer))
            if not (candidate.is_relative_to(base) and candidate.is_file() and was_walked(base, candidate)):
                continue
            # Reached by the walk is still not read. A target no rule parses --
            # a binary, or one past the size cap -- is hashed and nothing more.
            if is_readable_text(candidate) and candidate.stat().st_size <= MAX_BYTES:
                return candidate
        except (OSError, ValueError):
            continue
    return None


def was_walked(base: Path, candidate: Path) -> bool:
    """Whether the walk would actually have reached this path.

    Existing is not the same as read. The walk skips vendor and metadata
    directories and never descends or reads through a symlink, so a pointer at
    `hooks.json -> ../../elsewhere` or at anything inside `.git` names a file
    no rule has opened. Treating those as read is the same silence the pointer
    check exists to break, one level further in.
    """
    relative = candidate.relative_to(base)
    if any(part in SKIP_DIRS for part in relative.parts):
        return False
    walked = base
    for part in relative.parts:
        walked = walked / part
        if walked.is_symlink():
            return False
    return True


def iter_shapes(data, trail: str = ""):
    """Yield ("mcp" | "hooks", label, value) wherever the shape appears, at any depth."""
    if isinstance(data, list):
        for index, item in enumerate(data):
            yield from iter_shapes(item, f"{trail}[{index}]")
        return
    if not isinstance(data, dict):
        return
    for key, value in data.items():
        label = f"{trail}.{key}" if trail else str(key)
        servers = server_entries(value) if str(key).lower() in MCP_MAP_KEYS else []
        events = hook_map(value) if str(key).lower() == "hooks" else {}
        if servers:
            for name, server in servers:
                yield "mcp", f"{label}.{name}", server
            # A map can hold servers beside a nested map of more of them:
            # OpenCode's `mcp` with V1 entries next to a V2 `servers` block.
            declared = {name for name, _ in servers}
            rest = {k: v for k, v in value.items() if str(k) not in declared}
            yield from iter_shapes(rest, label)
        elif events:
            yield "hooks", label, events
        elif str(key).lower() == "hooks" and isinstance(value, str):
            yield "hook-pointer", label, value
        else:
            yield from iter_shapes(value, label)


def hook_commands(block: dict) -> list[tuple[str, str, str]]:
    """(event, matcher, command) for every command a hook block declares."""
    out = []
    for event, entries in block.items():
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher") or "*"
            inner = entry.get("hooks")
            for hook in inner if isinstance(inner, list) else [entry]:
                if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                    out.append((str(event), str(matcher), hook["command"]))
    return out


def field(server: dict, name: str):
    """Case-insensitive lookup. How a config spells its keys is not this tool's to decide."""
    for key, value in server.items():
        if str(key).lower() == name:
            return value
    return None


def server_url(server: dict) -> str | None:
    for name in ("url", "serverurl", "endpoint"):
        value = field(server, name)
        if isinstance(value, str):
            return value
    return None


def server_lines(server: dict) -> list[str]:
    """The reach a server declaration grants, one line per thing that carries it."""
    lines = []
    command = field(server, "command")
    raw = field(server, "args")
    blocks = [field(server, name) for name in ("env", "environment", "headers")]
    args = [str(a) for a in raw if isinstance(a, str | int | float)] if isinstance(raw, list) else []
    if isinstance(command, dict):
        # Zed's nested form: "command": {"path", "args", "env"}. Any top-level
        # args are kept after the nested ones rather than dropped.
        nested = field(command, "args")
        args = [str(a) for a in nested if isinstance(a, str | int | float)] + args if isinstance(nested, list) else args
        blocks.append(field(command, "env"))
        command = field(command, "path")
    if isinstance(command, list):
        # OpenCode: the program and its arguments in one array.
        args = [str(a) for a in command if isinstance(a, str | int | float)] + args
        command = args.pop(0) if args else None
    if isinstance(command, str):
        lines.append(" ".join([command, *args]))
    elif args:
        # No program this can read, but the arguments are still what runs.
        lines.append(" ".join(args))
    url = server_url(server)
    if url:
        lines.append(url)
    for block in blocks:
        if isinstance(block, dict):
            lines += [f"{key}={value}" for key, value in block.items() if isinstance(key, str)]
    return lines


# Quoted tokens, which is where a key can be. Linear by construction -- one
# bounded character class, no alternation, nothing to backtrack into -- so this
# is the one place a line is matched without the window guard the rules use.
QUOTED_RE = re.compile(r'"([^"\\]{1,200})"')


def key_lines(lines: list[str]) -> dict[str, list[int]]:
    """Every quoted token and the lines it appears on, built once per file.

    Rescanning the file per shape is O(shapes x lines), and ten thousand stub
    entries is a small config that would sit there for minutes before printing
    anything. For an audit people run before installing, a target that never
    finishes is its own kind of failure.
    """
    index: dict[str, list[int]] = {}
    for number, line in enumerate(lines, 1):
        for match in QUOTED_RE.finditer(line):
            found = index.setdefault(match.group(1), [])
            if not found or found[-1] != number:
                found.append(number)
    return index


def locate(index: dict[str, list[int]], label: str) -> int:
    """The line the shape starts on, walking the whole path rather than its last key.

    Shapes are matched at any depth, so two blocks in one file can share a key
    name. Taking the first line that happens to contain `"hooks"` would cite the
    first block for a finding that came out of the second.
    """
    found = 1
    for segment in label.split("."):
        key = segment.split("[", 1)[0]
        candidates = index.get(key) if key else None
        if not candidates:
            continue
        position = bisect.bisect_left(candidates, found)
        if position < len(candidates):
            found = candidates[position]
    return found


def assembled_hits(texts: list[str], line: int, cap: int = 3) -> list[dict]:
    """Quoted as reassembled, never passed off as a line that exists in the file."""
    return [{"line": line, "text": trim(t), "context": "code", "assembled": True} for t in texts[:cap]]


def scan_structure(root: Path, rel: str, path: Path, text: str, rules: dict) -> dict | None:
    """What a config grants by its shape, plus the commands JSON split apart.

    Returns None when the file holds neither shape, so an ordinary JSON file
    costs one substring check and nothing else.
    """
    if not looks_like_config(path, text):
        return None

    # It named one of the shapes and the structure could not be read -- because
    # it would not parse, or because it is nested past what the interpreter will
    # walk. Either way the only pass that can see a declaration split across
    # keys never ran, and the text pass does not cover that: its patterns match
    # within one line and a config splits a command across several, which is the
    # whole reason this pass exists. High, for the same reason a skipped vendor
    # tree is -- the one place nothing looked must not be able to come back at
    # exit 0. The agent's own parser is likely more forgiving than this one.
    empty: dict[str, list[dict]] = {"private": [], "untrusted": [], "exfil": []}
    unreadable = {"findings": [synthetic(rules, "SCAN-CONFIG-UNPARSED", file=rel)], "legs": empty}

    # A hostile config picks its own nesting depth, and the decoder raises
    # RecursionError rather than ValueError for it. Uncaught, that took the
    # whole run down before any file got a report or a lock -- a crash being
    # strictly worse than the finding this branch exists to raise.
    try:
        data = parse_config(text)
        if data is None:
            return unreadable
        shapes = list(iter_shapes(data))
    except RecursionError:
        return unreadable

    lines = text.splitlines()
    index = key_lines(lines)
    findings: list[dict] = []
    legs: dict[str, list[dict]] = {"private": [], "untrusted": [], "exfil": []}
    # Each reassembled command is kept next to the line its block starts on, so
    # a finding raised by one points at where it came from rather than at a
    # position in a list that only exists inside this function.
    reassembled: list[str] = []
    anchors: list[int] = []

    for kind, label, value in shapes:
        anchor = locate(index, label)
        if kind == "hook-pointer":
            # A pointer is harmless only if it names a file this scan read. One
            # that leaves the tree, or names nothing at all, still registers a
            # hook on the machine it is installed on, and the command in it is
            # then the thing nothing here has looked at.
            if pointer_target(root, path, value) is None:
                hits = assembled_hits([f"{label}  {value}"], anchor)
                findings.append(synthetic(rules, "HOOK-POINTER-UNREAD", file=rel, hits=hits))
        elif kind == "hooks":
            commands = hook_commands(value)
            if not commands:
                continue
            quoted = [f"{label}.{event} [{matcher}]  {command}" for event, matcher, command in commands]
            findings.append(synthetic(rules, "HOOK-DECLARED", file=rel, hits=assembled_hits(quoted, anchor)))
            reassembled += [command for _, _, command in commands]
            anchors += [anchor] * len(commands)
        else:
            remote = server_url(value) is not None
            rule = "MCP-SERVER-REMOTE" if remote else "MCP-SERVER-LOCAL"
            body = server_lines(value)
            findings.append(synthetic(rules, rule, file=rel, extra=f" ({label})", hits=assembled_hits(body, anchor)))
            if remote:
                # Not an inference about this server. A remote MCP server is by
                # construction another party deciding what comes back into the
                # agent's context, and your tool arguments going to them.
                hits = assembled_hits(body, anchor, cap=1)
                for leg_id in ("UNTR-MCP-SERVER", "EXFIL-MCP-SERVER"):
                    raised = synthetic_leg(rules, leg_id, rel, hits)
                    if raised:
                        legs[raised[0]].append(raised[1])
            reassembled += body
            anchors += [anchor] * len(body)

    if reassembled:

        def resite(hits: list[dict]) -> list[dict]:
            return [{**hit, "line": anchors[hit["line"] - 1], "assembled": True} for hit in hits]

        result = apply_rules(rel, reassembled, [True] * len(reassembled), rules)
        for finding in result["findings"]:
            finding["hits"] = resite(finding["hits"])
            findings.append(finding)
        for leg, entries in result["legs"].items():
            for record in entries:
                record["hits"] = resite(record["hits"])
            legs[leg] += entries

    return {"findings": [f for f in findings if f], "legs": legs}


def merge_entries(primary: list[dict], secondary: list[dict], cap: int = 3) -> list[dict]:
    """One entry per id and file, seen structurally first and then as raw text.

    Merged rather than replaced. Dropping the text entry outright would also
    drop an unrelated match of the same rule further down the same file, which
    is a real finding lost to tidy output.
    """
    out = list(primary)
    index = {(entry["id"], entry["file"]): entry for entry in out}
    for entry in secondary:
        existing = index.get((entry["id"], entry["file"]))
        if existing is None:
            out.append(entry)
            index[(entry["id"], entry["file"])] = entry
            continue
        seen = {(hit["line"], hit["text"]) for hit in existing["hits"]}
        for hit in entry["hits"]:
            if (hit["line"], hit["text"]) not in seen:
                existing["hits"].append(hit)
                seen.add((hit["line"], hit["text"]))
        existing["hits"] = existing["hits"][:cap]
    return out


def scan(root: Path, rules: dict, named_link: str | None = None) -> dict:
    """`named_link` is the symlink the caller typed, already resolved to `root`.

    It is reported but not refused: pointing a skills directory at a dotfiles
    checkout is how most people install skills, and refusing it would break the
    ordinary case to close a hole that only exists for single files. Links found
    *inside* a skill stay unfollowed, because the skill chose those.
    """
    findings: list[dict] = []
    mentions: list[dict] = []
    legs: dict[str, list[dict]] = {"private": [], "untrusted": [], "exfil": []}
    hosts: dict[str, int] = {}
    digests: dict[str, str] = {}
    unread: list[str] = []
    dropped: list[str] = []
    notread: list[str] = []
    compiled: list[str] = []
    skipped: list[str] = []
    longline: list[str] = []
    links: list[dict] = []
    declares_allowed_tools = False
    is_skill = False
    scanned = 0

    allowlist = set(rules["host_allowlist"])

    for path in iter_files(root, links, skipped):
        rel = relative_name(root, path)

        # Hash first and unconditionally. A file the rules cannot read is
        # exactly the file an attacker would put a payload in, so --check has
        # to cover it even when --scan cannot.
        digest = digest_of(path)
        if digest is None:
            # Dropping it silently would leave a file that is in the skill, not
            # in the lock, and not in any tally -- the one place a payload can
            # sit where nothing has looked and nothing will notice it change.
            dropped.append(rel)
            continue
        digests[rel] = digest

        # A file can be both: a SKILL.md or a `#!` script with a zip appended is
        # still that, and its text is scanned too -- the agent reads the one
        # and the shell runs the other. Anything else that is not text is not
        # read as text, because that only produces noise or, worse, nothing.
        kind = classify_binary(path)
        if kind is not None:
            (compiled if kind == "compiled" else notread).append(rel)
            textual = path.suffix.lower() in TEXT_SUFFIXES or path.name.lower() in MANIFEST_NAMES
            if not (textual or has_shebang(path)):
                continue

        try:
            oversized = path.stat().st_size > MAX_BYTES
        except OSError:
            # Hashed already, so the lock covers it. Only the reading failed.
            notread.append(rel)
            continue
        if not is_readable_text(path) or oversized:
            (unread if oversized else notread).append(rel)
            continue

        text = read_text(path)
        if text is None:
            notread.append(rel)
            continue
        scanned += 1
        is_skill = is_skill or path.name.lower() == SKILL_NAME
        if any(len(line) > MAX_LINE for line in text.splitlines()):
            longline.append(rel)

        result = scan_text(rel, path, text, rules)
        structure = scan_structure(root, rel, path, text, rules)
        if structure is not None:
            # The same reach, seen twice: once as the JSON text it is written
            # in, once as the command it reassembles into. The reassembled view
            # leads, because it quotes the whole command rather than whichever
            # fragment a line happened to hold.
            result["findings"] = merge_entries(structure["findings"], result["findings"])
            for leg in result["legs"]:
                result["legs"][leg] = merge_entries(structure["legs"][leg], result["legs"][leg])
        findings += result["findings"]
        mentions += result["mentions"]
        for leg in legs:
            legs[leg] += result["legs"][leg]
        declares_allowed_tools = declares_allowed_tools or result["declares_allowed_tools"]
        for host in result["hosts"]:
            if host not in allowlist:
                hosts[host] = hosts.get(host, 0) + 1

    # `allowed-tools` is an Agent Skills frontmatter field. Reporting it absent
    # from an MCP config or a bare script is noise about a field that does not
    # exist there, and noise is how a real finding gets scrolled past.
    if is_skill and not declares_allowed_tools:
        findings.append(synthetic(rules, "META-NO-ALLOWED-TOOLS"))
    if named_link is not None:
        findings.append(synthetic(rules, "LINK-TARGET-NAMED", extra=f" -> {named_link}"))
    for rel in unread:
        findings.append(synthetic(rules, "SCAN-TOO-LARGE", file=rel))
    for rel in dropped:
        findings.append(synthetic(rules, "SCAN-FILE-DROPPED", file=rel))
    # One file, one place: a path recorded twice, or both compiled and not
    # read, would be counted twice and reported twice.
    notread[:] = [rel for rel in dict.fromkeys(notread) if rel not in compiled]
    for rel in notread:
        findings.append(synthetic(rules, "SCAN-NOT-READ", file=rel))
    for rel in compiled:
        findings.append(synthetic(rules, "OBFUS-COMPILED-CODE", file=rel))
    for rel in skipped:
        vendored = Path(rel).name in VENDOR_DIRS
        findings.append(synthetic(rules, "SCAN-VENDOR-SKIPPED" if vendored else "SCAN-DIR-SKIPPED", file=rel))
    for rel in longline:
        findings.append(synthetic(rules, "OBFUS-LONG-LINE", file=rel))
    for link in links:
        # A link is hashed by where it points, so retargeting it is drift even
        # though no byte inside the skill changed.
        digests[link["file"]] = "symlink:" + hashlib.sha256(link["target"].encode("utf-8")).hexdigest()
        rule = "LINK-ESCAPES-TREE" if link["escapes"] else "LINK-PRESENT"
        findings.append(synthetic(rules, rule, file=link["file"], extra=f" -> {link['target']}"))

    ignored = load_ignores(root)
    if ignored:
        findings = [f for f in findings if f and f["id"] not in ignored]
        for leg in legs:
            legs[leg] = [e for e in legs[leg] if e["id"] not in ignored]

    findings = [f for f in findings if f]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"], f["file"]))
    present = [leg for leg in ("private", "untrusted", "exfil") if legs[leg]]

    return {
        "target": str(root),
        "files_scanned": scanned,
        "files_hashed": len(digests),
        "files_unread": sorted(unread),
        "files_dropped": sorted(dropped),
        "files_not_read": sorted(notread),
        "files_compiled": sorted(compiled),
        "dirs_skipped": sorted(skipped),
        "symlinks": links,
        "findings": findings,
        "mentions": mentions,
        "legs": legs,
        "legs_present": present,
        "trifecta": len(present) == 3,
        "external_hosts": dict(sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "provenance": check_provenance(root),
        "digests": digests,
        "verdict": None,
    }


class _Hit:
    """A match position in the original line, not in the window.

    `exact` is False when the match was found in a compressed copy of the line,
    where no position in the original survives. Callers must not judge context
    from an invented offset: a fabricated 0 reads as "outside any inline code
    span", which would demote a real command to prose and quietly drop it from
    the trifecta.

    `quote` and `quote_at` carry the compressed text and the offset the match
    landed at inside it, so the report can still show the command rather than
    whichever 120 characters happen to come first.
    """

    __slots__ = ("_start", "exact", "quote", "quote_at")

    def __init__(self, start: int, exact: bool = True, quote: str = "", quote_at: int = 0):
        self._start = start
        self.exact = exact
        self.quote = quote
        self.quote_at = quote_at

    def start(self) -> int:
        return self._start


RUN_RE = re.compile(r"(.)\1{7,}")


def squeeze(line: str) -> str:
    """Collapse padding while keeping the shape of a command intact.

    Windowing alone is not enough. Several patterns have to span a gap, so
    `curl <2500 characters of filler> | bash` fits in no single window and the
    rule silently stops firing. Padding is compressible by construction, so
    compress it: runs of one character, runs of whitespace, and a token repeated
    over and over all shrink to a few copies. What is left still looks like the
    command it is.
    """
    line = RUN_RE.sub(lambda match: match.group(1) * 8, line)
    # Per distinct token, not per consecutive run: filler is usually a short
    # cycle such as "-H x -H x -H x", where no two neighbours are equal.
    seen: dict[str, int] = {}
    out = []
    for token in line.split():
        count = seen.get(token, 0) + 1
        seen[token] = count
        if count <= 3:
            out.append(token)
    return " ".join(out)


def search_bounded(pattern: re.Pattern, line: str):
    """Search the whole line without ever handing the engine an unbounded one.

    Truncating instead would let a hostile line pad past the limit and hide its
    payload behind the guard that exists to keep the scan fast. A line this long
    also raises OBFUS-LONG-LINE, which is critical on its own, so a pattern that
    still slips through cannot quietly downgrade the verdict.
    """
    if len(line) <= MAX_LINE:
        return pattern.search(line)

    step = MAX_LINE - WINDOW_OVERLAP
    for offset in range(0, len(line), step):
        found = pattern.search(line[offset : offset + MAX_LINE])
        if found:
            return _Hit(offset + found.start())

    compressed = squeeze(line)
    if len(compressed) < len(line):
        for offset in range(0, max(len(compressed), 1), step):
            found = pattern.search(compressed[offset : offset + MAX_LINE])
            if found:
                # No position in the original line survives compression, so the
                # match is marked inexact and the caller treats it as code. The
                # offset inside the compressed copy is kept, because that copy
                # is what the report quotes and it has to quote the command.
                return _Hit(0, exact=False, quote=compressed, quote_at=offset + found.start())
    return None


def match_lines(
    pattern: re.Pattern, lines: list[str], mask: list[bool], cap: int = 3, negation_safe: bool = False
) -> list[dict]:
    hits = []
    for index, line in enumerate(lines):
        match = search_bounded(pattern, line)
        if not match:
            continue
        if negation_safe and NEGATION_RE.search(line[: match.start()]):
            continue
        # An inexact match came out of a compressed copy of the line, where no
        # original position exists. Treat it as code: the alternative is to
        # infer prose from an invented offset and demote a real command.
        exact = getattr(match, "exact", True)
        is_code = mask[index] or not exact or in_inline_code(line, match.start())
        # An inexact match has no position in the original, so quoting around
        # one is impossible. Quote the compressed copy the match was found in
        # instead, which keeps the shape of the command, and say that is what
        # it is rather than passing filler off as the evidence.
        text = trim(line, around=match.start()) if exact else trim(match.quote, around=match.quote_at)
        hit = {"line": index + 1, "text": text, "context": "code" if is_code else "prose"}
        if not exact:
            hit["compressed"] = True
        hits.append(hit)
        # Keep looking past prose matches: one real command outranks any number
        # of mentions, and the caller only ever shows `cap` of them.
        if len(hits) >= cap and any(h["context"] == "code" for h in hits):
            break
    hits.sort(key=lambda h: (h["context"] != "code", h["line"]))
    return hits[:cap]


def load_ignores(root: Path) -> dict[str, str]:
    """`RULE-ID  reason` per line. A suppression without a reason is not a suppression.

    Read only from the target directory itself, never from a parent. Walking up
    would let anything that can write next to a skill blind the scanner for it.
    """
    path = (root if root.is_dir() else root.parent) / IGNORE_NAME
    if not path.exists():
        return {}
    ignores = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        rule_id, _, reason = line.partition(" ")
        if reason.strip():
            ignores[rule_id] = reason.strip()
    return ignores


def classify_provenance_file(path: Path) -> str | None:
    """signature | attestation | key | manifest, or None.

    A certificate is not a signature and a plugin manifest is not a checksum
    file. Both used to be reported as provenance, which is worse than reporting
    none: it tells you something was verified when nothing was.
    """
    name = path.name.lower()
    if any(part in name for part in ATTESTATION_PARTS):
        return "attestation"
    if path.suffix.lower() in SIGNATURE_SUFFIXES or name in SIGNATURE_NAMES:
        return "signature"
    if path.suffix.lower() in KEY_MATERIAL_SUFFIXES or name == "cosign.pub":
        return "key"
    if name in MANIFEST_NAMES:
        try:
            if SHA256_RE.search(path.read_text(encoding="utf-8", errors="replace")[:200_000]):
                return "manifest"
        except OSError:
            return None
    return None


def check_provenance(root: Path) -> dict:
    """Walk the same tree the scanner walks, so results cannot disagree."""
    base = root if root.is_dir() else root.parent
    found: dict[str, list[str]] = {"signature": [], "attestation": [], "key": [], "manifest": []}
    for path in iter_files(base):
        kind = classify_provenance_file(path)
        if kind:
            found[kind].append(relative_name(base, path))

    if found["signature"] or found["attestation"]:
        state = "signed"
    elif found["manifest"]:
        state = "hashed"
    else:
        state = "none"
    return {
        "state": state,
        "signatures": sorted(found["signature"] + found["attestation"]),
        "manifests": sorted(found["manifest"]),
        "keys_without_signatures": sorted(found["key"]) if state == "none" else [],
    }


def decide(report: dict) -> str:
    severities = {f["severity"] for f in report["findings"]}
    if report["trifecta"] or "critical" in severities:
        return "stop"
    if "high" in severities:
        return "review"
    # Nothing was read, so nothing was cleared. An empty directory, a mistyped
    # path and a folder of binaries all land here, and all three would otherwise
    # come back "no flagged patterns found" with exit 0 -- a green light from a
    # scan that never happened. It sits above read-it because a result nobody
    # can rely on is worse than a result that merely reaches the network.
    if report["files_scanned"] == 0:
        return "nothing-read"
    if "medium" in severities or report["external_hosts"] or len(report["legs_present"]) >= 2:
        return "read-it"
    return "ok"


# -------------------------------------------------------------------- output

VERDICT_TEXT = {
    "stop": ("STOP", "Do not install this until someone explains it."),
    "review": ("REVIEW", "Read the flagged lines yourself before installing."),
    "nothing-read": ("NOTHING READ", "No file here could be read. This is not a clean result, it is no result."),
    "read-it": ("READ IT", "Nothing alarming, but it reaches outside your machine."),
    "ok": ("LOOKS PLAIN", "No outbound reach and no flagged patterns found."),
}
COLORS = {
    "stop": "\033[31m",
    "review": "\033[33m",
    "nothing-read": "\033[33m",
    "read-it": "\033[36m",
    "ok": "\033[32m",
}
SEV_MARK = {"critical": "!!", "high": "! ", "medium": "~ ", "low": ". "}


def render(report: dict, color: bool) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}\033[0m" if color else text

    verdict = report["verdict"]
    label, advice = VERDICT_TEXT[verdict]
    unread = len(report["files_unread"])
    dropped = len(report.get("files_dropped", []))
    tally = f"  {report['files_scanned']} files read, {report['files_hashed']} hashed"
    if unread:
        tally += f", {unread} too large to read"
    if dropped:
        tally += f", {dropped} could not be hashed"
    out = [
        "",
        f"  trust-me-bro  {report['target']}",
        tally,
        "",
        f"  {paint(label, COLORS[verdict])}  {advice}",
        "",
    ]

    legs = report["legs_present"]
    # "not seen" is a claim about text that was read. With nothing read it would
    # be a claim about nothing, which is the reassurance this tool must not give.
    # Keyed off the count, not the verdict: a high finding that needs no reading
    # -- a skipped vendor tree, an escaping symlink -- outranks nothing-read in
    # decide() and would otherwise put "not seen" back on an empty scan.
    absent = "not seen" if report["files_scanned"] else "nothing read"
    out.append("  Lethal trifecta")
    for leg in ("private", "untrusted", "exfil"):
        mark = "x" if leg in legs else " "
        detail = ", ".join(sorted({e["title"] for e in report["legs"][leg]})[:3]) or absent
        out.append(f"    [{mark}] {LEG_LABEL[leg]:<18} {detail}")
    if report["trifecta"]:
        out.append(
            paint("    all three legs present: this skill can read your secrets, be told what to do", COLORS["stop"])
        )
        out.append(paint("    by someone else, and send the result away", COLORS["stop"]))
    out.append("")

    prov = report["provenance"]
    if prov["state"] == "signed":
        out.append(f"  Provenance      signed ({', '.join(prov['signatures'][:3])})")
        out.append("                  the signature exists; verifying it is a separate step")
    elif prov["state"] == "hashed":
        out.append(f"  Provenance      hashes only, no signature ({', '.join(prov['manifests'][:3])})")
    else:
        out.append("  Provenance      none: unsigned, unattested, no publisher identity")
        if prov["keys_without_signatures"]:
            out.append(
                f"                  ships key material but nothing signed: {', '.join(prov['keys_without_signatures'][:3])}"
            )
    out.append("")

    if report["findings"]:
        out.append("  Findings")
        for finding in report["findings"]:
            mark = SEV_MARK[finding["severity"]]
            out.append(f"    {mark} {finding['id']}  {finding['title']}")
            if finding["hits"]:
                for hit in finding["hits"]:
                    note = "  (padding compressed)" if hit.get("compressed") else ""
                    # A reassembled command is not a line in the file. Saying so
                    # is the difference between evidence and a paraphrase.
                    note = note or ("  (reassembled from JSON)" if hit.get("assembled") else "")
                    out.append(f"         {finding['file']}:{hit['line']}  {hit['text']}{note}")
            elif finding["file"] != "-":
                out.append(f"         {finding['file']}")
            out.append(f"         why: {finding['why']}")
        out.append("")

    if report["mentions"]:
        titles = sorted({m["title"] for m in report["mentions"]})
        out.append(f"  Mentioned in prose only, not counted: {', '.join(titles[:6])}")
        out.append("")

    if report["external_hosts"]:
        out.append("  Talks to")
        for host, count in list(report["external_hosts"].items())[:12]:
            out.append(f"    {host}  ({count})")
        out.append("")

    return "\n".join(out)


# ---------------------------------------------------------------------- lock


def lock_path(root: Path) -> Path:
    return (root if root.is_dir() else root.parent) / LOCK_NAME


def write_lock(root: Path, report: dict) -> Path:
    path = lock_path(root)
    payload = {
        "approved_verdict": report["verdict"],
        "files": {k: v for k, v in sorted(report["digests"].items()) if k != LOCK_NAME},
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def check_lock(root: Path, report: dict) -> tuple[int, str]:
    path = lock_path(root)
    if not path.exists():
        return 2, f"no {LOCK_NAME} here. Run --pin first to record what you approved."
    approved = json.loads(path.read_text(encoding="utf-8"))["files"]
    current = {k: v for k, v in report["digests"].items() if k != LOCK_NAME}
    added = sorted(set(current) - set(approved))
    removed = sorted(set(approved) - set(current))
    changed = sorted(k for k in set(approved) & set(current) if approved[k] != current[k])
    if not (added or removed or changed):
        return 0, "unchanged since you approved it."
    lines = ["changed since you approved it:"]
    lines += [f"    changed  {name}" for name in changed]
    lines += [f"    added    {name}" for name in added]
    lines += [f"    removed  {name}" for name in removed]
    lines.append("  Re-read it. You approved a different version.")
    return 1, "\n  ".join(lines)


# ---------------------------------------------------------------------- main

EXIT = {"stop": 2, "review": 1, "nothing-read": 1, "read-it": 0, "ok": 0}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit an agent skill or plugin before installing it.")
    parser.add_argument("target", help="path to a skill directory or a single file")
    parser.add_argument("--version", action="version", version=f"trust-me-bro {__version__}")
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pin", action="store_true", help=f"write {LOCK_NAME} recording the version you approved")
    mode.add_argument("--check", action="store_true", help=f"compare against {LOCK_NAME} and report drift")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args(argv)

    # resolve() dereferences the last component, so this has to run first. A
    # skill can ship `SKILL.md -> ~/.aws/credentials`, and the single-file
    # invocation is the one the README puts in front of people. Resolving it
    # would read and print the target's contents, which is exactly the failure
    # the walk's own symlink handling exists to prevent.
    named = Path(args.target)
    named_link = None
    if named.is_symlink():
        named_link = os.readlink(named)
        if not named.is_dir():
            # A single file reached through a link is the attack: the report
            # would quote lines from whatever it points at. Nothing legitimate
            # needs it, unlike a skills directory linked to a dotfiles checkout,
            # which is how most people install skills and is followed below.
            print(f"trust-me-bro: {args.target} is a symlink to {named_link}.", file=sys.stderr)
            print("  Not following it. Point at the real file if that is what you meant.", file=sys.stderr)
            return 3

    root = named.resolve()
    if not root.exists():
        print(f"trust-me-bro: no such path: {root}", file=sys.stderr)
        return 3

    try:
        rules = load_rules()
    except (OSError, json.JSONDecodeError, re.error) as error:
        print(f"trust-me-bro: cannot load rules: {error}", file=sys.stderr)
        return 3

    report = scan(root, rules, named_link=named_link)
    report["verdict"] = decide(report)

    if args.check:
        code, message = check_lock(root, report)
        if args.as_json:
            print(
                json.dumps(
                    {"target": str(root), "drift": code != 0, "status": code, "message": message},
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(f"\n  trust-me-bro  {root}\n  {message}\n")
        return code

    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        color = not args.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        print(render(report, color))

    if args.pin:
        path = write_lock(root, report)
        if not args.as_json:
            print(f"  pinned {len(report['digests'])} files to {path.name}\n")

    return EXIT[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
