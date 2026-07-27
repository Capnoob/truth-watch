#!/usr/bin/env python3
"""
truth_watch.py — the claim auditor. Does the system's self-description match reality?

WHY THIS EXISTS. `integrity_watch.py` — its sibling in this repo — catches things that are
BROKEN: a path that no longer resolves, a daemon that died, a hook that won't parse. It is good
at that and it works.

It cannot catch a **false claim**: a config, doc, or record that is perfectly well-formed, points
at things that all exist, and is simply NOT TRUE. Four of those surfaced on one machine in one
hour, the day this tool was written:

  * A model config said one role runs a local Llama. Nothing had ever called it — the role was
    pure code. The model file existed, so nothing flagged it.
  * A cleanup record said ~17GB of dead models were deleted. ~26GB were still on disk.
  * A local server advertised an embedder that has never been loaded.
  * A status file's narrative was frozen a week stale while a daemon faithfully rewrote one block
    beneath it, keeping the file's mtime fresh. Fresh file, stale truth.

Every one of those passed a reference check. So this tool does the other half: it reads what the
system SAYS about itself, probes what is actually TRUE, and reports ONLY the contradictions.
Green is silent. A quiet report means the description matches the machine.

DESIGN LAW — evidence, never inference. Every verdict cites the probe that produced it. When a
claim cannot be probed it is UNVERIFIED, never CONFIRMED. This tool is allowed to say
"I don't know"; it is not allowed to guess and sound sure.

CONFIG. Everything machine-specific lives in one JSON file, found in this order:
  $TRUTH_WATCH_CONFIG → ./truth_watch.config.json → ~/.config/truth-watch/config.json
With no config the audit runs, checks nothing, and says so — on a machine it knows nothing
about, the honest report is empty, not invented. `--init` writes a commented starter config.

Output (paths configurable):
  <state_dir>/truth.json  — machine-readable contract (false_count drives any indicator light)
  truth_report.html       — the full ledger, on demand, costs nothing when unopened

Usage:
    truth_watch.py                 # audit, write state + html
    truth_watch.py --print         # audit and print to stdout
    truth_watch.py --json          # raw json to stdout
    truth_watch.py --init          # write a starter config next to you

Pure stdlib. No network beyond probes of hosts you configured (localhost by convention).
"""
from __future__ import annotations

import argparse
import html
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path

HOME = Path(os.environ.get("TRUTH_WATCH_HOME", "")) if os.environ.get("TRUTH_WATCH_HOME") \
    else Path.home()
ROOM = Path(__file__).resolve().parent


def _find_config() -> Path | None:
    env = os.environ.get("TRUTH_WATCH_CONFIG")
    for cand in ([Path(env)] if env else []) + [Path.cwd() / "truth_watch.config.json",
                                                HOME / ".config" / "truth-watch" / "config.json"]:
        if cand and cand.is_file():
            return cand
    return None


def _expand(v: str) -> Path:
    return Path(os.path.expandvars(v)).expanduser()


_CFG_PATH = _find_config()
try:
    CFG: dict = json.loads(_CFG_PATH.read_text()) if _CFG_PATH else {}
except Exception as _e:
    print(f"truth_watch: config at {_CFG_PATH} does not parse ({_e}) — running with none",
          file=sys.stderr)
    CFG = {}

# Everything machine-specific resolves through CFG. Missing key = that check audits nothing —
# on a machine this tool knows nothing about, the honest report is empty, not invented.
STATE = _expand(CFG.get("state_dir", "~/.local/state/truth-watch"))
HF_HUB = _expand(CFG.get("hf_hub", "~/.cache/huggingface/hub"))
MODELS_CONFIG = _expand(CFG["models_config"]) if CFG.get("models_config") else None
WARM_HEALTH_URL = CFG.get("warm_health_url", "")          # e.g. http://127.0.0.1:8765/health
LAUNCHD_PREFIXES = tuple(CFG.get("launchd_prefixes", []))  # e.g. ["com.example.myapp."]
PORTS = CFG.get("ports", [])           # [{"port":7788,"what":"...","owner":"<launchd label>"}]
STALE_BODIES = [_expand(p) for p in CFG.get("stale_bodies", [])]
DOC_PATH_CHECKS = CFG.get("doc_path_checks", [])   # [{"doc":"~/SYSTEM.md","prefixes":["src/"],"root":"~"}]
RESOLVER = CFG.get("resolver") or {}   # {"cmd":[...,"{role}"],"roles_cmd":[...]} or {"roles":[...]}
# The CLI whose invocation = "the cloud door opened". BASENAME ONLY, forcibly: the probe writes
# a shim named this into its own temp dir, and `Path(tmp) / "/abs/path"` DISCARDS the left side
# — an absolute value here would overwrite the user's real binary with the shim. (Neo.)
CLOUD_CLI = Path(str(CFG.get("cloud_cli", "claude"))).name or "claude"
BEHAVIOR_CFG = CFG.get("behavior_entrypoints", {})  # {role: {module, entry, what}}
ORPHAN_MIN_MB = int(CFG.get("orphan_min_mb", 500))

# Where live code lives. Anything under these, minus the noise below, counts as "code that runs".
CODE_ROOTS = [_expand(p) for p in CFG.get("code_roots", [])]
CODE_EXTS = set(CFG.get("code_exts",
                        [".py", ".swift", ".sh", ".command", ".zsh", ".js", ".ts", ".json",
                         ".plist"]))

# Paths that are records of the past, not running code. A mention here is NOT evidence of use.
NOISE = re.compile(
    r"(/\.git/|/node_modules/|/\.build/|/_backup|/_stale|/_system/|/_Done/|\.bak|"
    r"Log\.nosync|/logs?/|history\.jsonl|/renders/|/comms/|/Out/|/_status/|/Archive/|"
    r"/_absorbed|/venv|/\.venv|site-packages|/_LOCKED_|"
    # Runtime state is OUTPUT, never evidence. Without this the auditor reads its own
    # truth.json back on the next run: a model it just flagged as unreferenced becomes
    # "referenced" (by the report naming it), so it unflags, then flags again next run — a
    # two-cycle oscillator that makes the whole ledger untrustworthy at random. Found the
    # first week this ran, on its own output file.
    r"/state/|truth\.json)"
)

# Directories os.walk must never descend into. This is what makes the audit fast enough to
# run often — and a check nobody runs is worth nothing.
PRUNE_DIR = re.compile(
    r"^(\.git|node_modules|\.next|\.build|build|dist|out|__pycache__|\.cache|venv|\.venv|"
    r"site-packages|renders|_backup.*|_stale.*|_Done|_system|_LOCKED_.*|Archive|"
    r".*\.nosync|\.swiftpm|DerivedData|Pods)$"
)

# The launchd job that owns the warm model server (if you run one). Named once so check_ports
# and check_model_roles apply the same rule to the same decision.
WARM_OWNER = CFG.get("warm_owner_label", "")

VERDICT_FALSE = "FALSE"
VERDICT_OK = "CONFIRMED"
VERDICT_UNVERIFIED = "UNVERIFIED"


@dataclass
class Claim:
    """One assertion the system makes about itself, and what probing found."""
    source: str          # where the claim is written — file:key
    claim: str           # the assertion, in plain words
    verdict: str         # CONFIRMED | FALSE | UNVERIFIED
    evidence: str        # the probe result that decided it. Never empty.
    weight: int = 1      # 2 = load-bearing (something depends on this being true)
    detail: str = ""     # optional extra (sizes, paths)
    fix: str = ""        # THE NEXT ACTION. A finding without one is a complaint, not a report
                         # ("how do I go down a line and fix them when they pop up") — the
                         # answer should come from the report, not from a person.


# ---------------------------------------------------------------------------
# Probes — each returns evidence, never an opinion
# ---------------------------------------------------------------------------
def sh(cmd: list[str], timeout: int = 20) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def http_json(url: str, timeout: int = 5) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except Exception:
        return None


def port_open(port: int) -> bool:
    # A socket connect, not lsof: on a box without lsof the old probe read every configured,
    # actually-listening port as a weight-2 FALSE — an invented break. (Neo.)
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


_CODE_INDEX: list[tuple[Path, str]] | None = None


def code_index() -> list[tuple[Path, str]]:
    """Every live code file, read once. Records-of-the-past are excluded by NOISE.

    Uses os.walk with directory PRUNING, not rglob. rglob descends into every node_modules
    and .next build under a web-projects tree before the filter can reject them — on a
    cloud-synced home folder that took 3 minutes. Pruning at the directory level takes ~2s.
    """
    global _CODE_INDEX
    if _CODE_INDEX is not None:
        return _CODE_INDEX
    out: list[tuple[Path, str]] = []
    for root in CODE_ROOTS:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            # Prune in place — os.walk will not descend into what we remove here.
            dirnames[:] = [d for d in dirnames if not PRUNE_DIR.match(d)]
            for fn in filenames:
                p = Path(dirpath) / fn
                if p.suffix.lower() not in CODE_EXTS or NOISE.search(str(p)):
                    continue
                try:
                    if p.stat().st_size > 3_000_000:
                        continue
                    out.append((p, p.read_text(errors="ignore")))
                except OSError:
                    continue
    _CODE_INDEX = out
    return out


def who_references(needle: str) -> list[Path]:
    """Live code files mentioning `needle`. This is the core evidence for 'is it real'."""
    return [p for p, text in code_index() if needle in text]


def launchd_state() -> dict[str, dict]:
    """label -> {loaded, pid, last_exit}."""
    out: dict[str, dict] = {}
    for line in sh(["launchctl", "list"]).splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        pid, status, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not LAUNCHD_PREFIXES or not label.startswith(LAUNCHD_PREFIXES):
            continue
        out[label] = {
            "loaded": True,
            "pid": None if pid == "-" else int(pid),
            "last_exit": int(status) if status.lstrip("-").isdigit() else None,
        }
    return out


# ---------------------------------------------------------------------------
# CHECK 1 — the model socket: does a configured role's model actually get used?
# This is the check that would have caught the phantom local Llama.
# ---------------------------------------------------------------------------
def check_model_roles() -> list[Claim]:
    claims: list[Claim] = []
    if MODELS_CONFIG is None:
        return claims                      # no model config declared — nothing claims, nothing to audit
    cfg_path = MODELS_CONFIG
    try:
        cfg = json.loads(cfg_path.read_text())
    except Exception as e:
        return [Claim(str(cfg_path), "the model socket is readable", VERDICT_FALSE,
                      f"could not parse: {e}", weight=2)]

    health = http_json(WARM_HEALTH_URL) if WARM_HEALTH_URL else None

    for role, spec in cfg.items():
        if not isinstance(spec, dict) or "model" not in spec:
            continue
        model = spec["model"]
        vendor = spec.get("vendor", "?")
        src = f"{cfg_path.name}:{role}"

        if vendor == "local":
            # A local model's claim is testable two ways: is it on disk, and is it loaded?
            short = model.split("/")[-1]
            on_disk = list(HF_HUB.glob(f"models--*--{short}"))
            callers = [p for p in who_references(model) if p.name != cfg_path.name]
            # HEALTH FIRST. "Nothing references this id in code" is an inference from absence;
            # "the warm server has it loaded right now" is direct positive evidence. Asking in
            # the other order made the positive evidence unreachable for any model loaded FROM
            # CONFIG — its id appears nowhere but the model config, which is filtered out of
            # `callers` — so a model that was demonstrably running got reported as "nothing
            # loads it". This file's own law is evidence over inference; the order now matches
            # it. (Neo.)
            if health and health.get("model") == model:
                claims.append(Claim(src, f"role '{role}' runs {short}", VERDICT_OK,
                                    f"loaded now on the warm server (loaded={health.get('loaded')})"))
            elif WARM_OWNER and WARM_OWNER in disabled_labels():
                # The loader is OFF BY DECISION. Without this, a model whose id lives only in
                # the model config (the config-loaded case the health-first comment right above
                # describes) has no callers and no health, so it took the branch below and
                # asserted "nothing loads it" at weight 2 — which then sorts to the top and
                # becomes the ledger's headline. A false headline, produced by inference from
                # absence, is the single thing this file's design law forbids. (Neo.)
                claims.append(Claim(
                    src, f"role '{role}' runs the local model {short}", VERDICT_UNVERIFIED,
                    f"{WARM_OWNER} is explicitly DISABLED, so the warm server cannot say what "
                    f"it would load — nothing can be concluded about this role while its "
                    f"loader is off",
                    detail=f"on disk: {'yes' if on_disk else 'no'}"))
            elif not callers:
                claims.append(Claim(
                    src, f"role '{role}' runs the local model {short}", VERDICT_FALSE,
                    "no live code references this model id and the warm server does not have "
                    "it loaded — the role is configured but nothing loads it", weight=2,
                    detail=f"on disk: {'yes' if on_disk else 'no'}"))
            else:
                claims.append(Claim(src, f"role '{role}' runs {short}", VERDICT_UNVERIFIED,
                                    f"{len(callers)} caller(s) in code; not resident on the "
                                    f"warm server right now (loads on demand)"))
        else:
            # Cloud roles: the honest probe is whether a launcher/daemon resolves this role.
            callers = who_references(f'"{role}"') + who_references(f"'{role}'")
            rnames = [Path(os.path.expanduser(str(a))).name for a in RESOLVER_CMD
                      if str(a).startswith(("/", "~"))]
            resolvers = [p for p in callers if p.name in rnames]
            if resolvers or any(who_references(f"{rn} {role}") for rn in rnames):
                claims.append(Claim(src, f"role '{role}' resolves to {model}", VERDICT_OK,
                                    "role is read by the model resolver"))
            else:
                claims.append(Claim(src, f"role '{role}' resolves to {model}", VERDICT_UNVERIFIED,
                                    "no launcher found that resolves this role — it may be a "
                                    "forward seam, not a live socket"))

    # The embedder claim is separate: config names one, health says whether it is loaded.
    local = cfg.get("local", {})
    if isinstance(local, dict) and local.get("embed_model"):
        em = local["embed_model"]
        esrc = f"{cfg_path.name}:local.embed_model"
        if health is None:
            claims.append(Claim(esrc,
                                f"the local embedder is {em.split('/')[-1]}", VERDICT_UNVERIFIED,
                                "the warm server is not answering — cannot tell"))
        elif health.get("embedder"):
            claims.append(Claim(esrc,
                                f"the local embedder is {em.split('/')[-1]}", VERDICT_OK,
                                f"loaded: {health['embedder']}"))
        else:
            claims.append(Claim(esrc,
                                f"the local embedder is {em.split('/')[-1]}", VERDICT_FALSE,
                                "the warm server reports embedder=null — configured, never "
                                "loaded", weight=2))
    return claims


# ---------------------------------------------------------------------------
# CHECK 2 — daemons: loaded is not the same as working
# ---------------------------------------------------------------------------
def check_daemons() -> list[Claim]:
    claims: list[Claim] = []
    live = launchd_state()
    for label, st in sorted(live.items()):
        src = f"launchd:{label}"
        code = st["last_exit"]
        if code in (0, None):
            continue
        if code < 0:
            # Negative = killed by a signal (-15 = SIGTERM, e.g. a deliberate bootout during a
            # maintenance pass). If it holds a PID now it recovered — that is not a failure,
            # and calling it one is how a watchdog trains you to ignore it.
            if st["pid"]:
                continue
            claims.append(Claim(src, f"{label} is running", VERDICT_FALSE,
                                f"killed by signal {-code} and did not come back", weight=2))
        else:
            claims.append(Claim(src, f"{label} is a working daemon", VERDICT_FALSE,
                                f"last run exited {code} — loaded but failing", weight=2,
                                fix="Reproduce under launchd's OWN environment, not your shell — "
                                    "`env -i PATH=/usr/bin:/bin HOME=$HOME <interp> <script>`. "
                                    "Exit 2 with Errno 1 is EPERM, not missing: macOS TCC. Fix on "
                                    "07-26 was the INTERPRETER — Apple's /usr/bin/python3 cannot "
                                    "read the Desktop under launchd; every working daemon uses "
                                    "/opt/homebrew/bin/python3.14. Then `launchctl kickstart -k` and "
                                    "confirm last-exit 0."))
    for plist in sorted((HOME / "Library" / "LaunchAgents").glob("*.plist")):
        label = plist.stem
        if not LAUNCHD_PREFIXES or not label.startswith(LAUNCHD_PREFIXES):
            continue
        if label in live:
            continue
        if label in disabled_labels():
            # `launchctl disable` is a DECISION, not a fault. The wallpaper daemon was
            # deliberately killed 07-25. A watchdog that keeps reporting a decision as a
            # break is noise, and noise is how a red light stops meaning anything.
            continue
        claims.append(Claim(f"LaunchAgents/{plist.name}", f"{label} is installed and running",
                            VERDICT_FALSE, "plist is on disk but the job is NOT loaded — it "
                            "looks installed and does nothing",
                            fix="Either bootstrap it (`launchctl bootstrap gui/$UID <plist>`) or, if "
                                "it is off on purpose, `launchctl disable` it so this check reads it "
                                "as a DECISION instead of a fault."))
    return claims


_DISABLED: set[str] | None = None


def disabled_labels() -> set[str]:
    """Labels explicitly turned off with `launchctl disable` — deliberate, not broken."""
    global _DISABLED
    if _DISABLED is None:
        out = sh(["launchctl", "print-disabled", f"gui/{os.getuid()}"])
        _DISABLED = set(re.findall(r'"([^"]+)"\s*=>\s*(?:true|disabled)', out))
    return _DISABLED


# ---------------------------------------------------------------------------
# CHECK 3 — ports the architecture depends on
# ---------------------------------------------------------------------------
def check_ports() -> list[Claim]:
    claims: list[Claim] = []
    for ent in PORTS:
        port, what, owner = int(ent.get("port", 0)), ent.get("what", "a service"), \
            ent.get("owner", "")
        if not port:
            continue
        if port_open(port):
            claims.append(Claim(f"architecture:{port}", f"{what} is up on :{port}", VERDICT_OK,
                                "listening"))
        elif owner and owner in disabled_labels():
            # `launchctl disable` is a DECISION. check_daemons has honoured that since it was
            # written — this check did not, so a service somebody deliberately turned off read
            # as a hard architectural FALSE, forever. That is a permanent red light for a
            # choice, and a red light that never goes out is how every other finding here
            # stops being read. The port claim is not false; it is STALE, and it cannot be
            # verified while the owner is off. (Found when the warm-server job was disabled
            # overnight under memory pressure and this reported a break.)
            claims.append(Claim(
                f"architecture:{port}", f"{what} is up on :{port}", VERDICT_UNVERIFIED,
                f"nothing is listening, but its job ({owner}) is explicitly DISABLED — this "
                f"port is off by decision, not by fault. The architecture's claim that it "
                f"should be up is what has gone stale"))
        else:
            why = (f"nothing is listening on this port and {owner} is not disabled — this is "
                   f"a break, not a decision") if owner else \
                  "nothing is listening on this port — this is a break, not a decision"
            claims.append(Claim(f"architecture:{port}", f"{what} is up on :{port}", VERDICT_FALSE,
                                why, weight=2))
    return claims


# ---------------------------------------------------------------------------
# CHECK 4 — fresh file, stale truth (the partially-rewritten status file pattern)
# A daemon rewriting part of a file keeps its mtime new while the body rots.
# ---------------------------------------------------------------------------
DATE_CLAIM = re.compile(
    r"(?:last updated|Last updated|as of|current as of)[:\s]*\**\s*(\d{4}-\d{2}-\d{2})")


def check_stale_bodies(max_age_days: int = 3) -> list[Claim]:
    claims: list[Claim] = []
    targets = STALE_BODIES
    now = datetime.now()
    for t in targets:
        if not t.is_file():
            claims.append(Claim(str(t), "this surface exists", VERDICT_FALSE, "file not found"))
            continue
        try:
            head = t.read_text(errors="ignore")[:4000]
        except OSError:
            continue
        m = DATE_CLAIM.search(head)
        if not m:
            continue
        try:
            claimed = datetime.strptime(m.group(1), "%Y-%m-%d")
        except ValueError:
            continue
        mtime = datetime.fromtimestamp(t.stat().st_mtime)
        age = (now - claimed).days
        if age > max_age_days and (now - mtime) < timedelta(hours=6):
            claims.append(Claim(
                f"{t.name}:header", f"{t.name} describes the system as of {m.group(1)}",
                VERDICT_FALSE,
                f"body is {age} days old but the file was written {mtime:%H:%M today} — a daemon "
                f"refreshes part of it, so it LOOKS live while the narrative is stale",
                weight=2))
    return claims


# ---------------------------------------------------------------------------
# CHECK 5 — dead weight: large model files nothing references
# ---------------------------------------------------------------------------
def check_orphan_models(min_mb: int = ORPHAN_MIN_MB) -> list[Claim]:
    claims: list[Claim] = []
    # Without a code index there is no such thing as "referenced" — every model on the machine
    # would read as an orphan, which is an invented finding, not a probe. Skip entirely.
    if not HF_HUB.is_dir() or not CODE_ROOTS:
        return claims
    for d in sorted(HF_HUB.glob("models--*")):
        short = d.name.split("--")[-1]
        try:
            size_mb = int(sh(["du", "-sm", str(d)]).split()[0])
        except (IndexError, ValueError):
            continue
        if size_mb < min_mb:
            continue
        if not who_references(short):
            claims.append(Claim(
                f"disk:{short}", f"{short} is a model this system uses", VERDICT_FALSE,
                f"{size_mb/1024:.1f}GB on disk, zero references in live code — dead weight",
                detail=str(d)))
    return claims


# ---------------------------------------------------------------------------
# CHECK 6 — paths the instructions point at
# ---------------------------------------------------------------------------
def check_doc_paths() -> list[Claim]:
    claims: list[Claim] = []
    for ent in DOC_PATH_CHECKS:
        doc = _expand(ent.get("doc", ""))
        prefixes = ent.get("prefixes", [])
        root = _expand(ent.get("root", "~"))
        if not doc.is_file() or not prefixes:
            continue
        # Backtick-quoted paths starting with one of this doc's declared prefixes.
        pat = re.compile("`(" + "|".join(re.escape(p) + r"[^`\n]+" for p in prefixes) + ")`")
        try:
            text = doc.read_text(errors="ignore")
        except OSError:
            continue
        seen: set[str] = set()
        for m in pat.finditer(text):
            raw = m.group(1).rstrip("/.,)")
            if raw in seen or "*" in raw or "<" in raw:
                continue
            # A path deliberately marked as history is not a broken pointer — it is the
            # honest way to record a move. Flagging "(was `Desk/Old Name/`)" trains the
            # reader to ignore this check, which costs more than the finding is worth.
            lead = text[max(0, m.start() - 14):m.start()].lower()
            trail = text[m.end():m.end() + 40].lower()
            if any(k in lead for k in ("was ", "formerly", "renamed from")):
                continue
            # ...or marked historical immediately AFTER the path: "`Desk/Old/` *(gone — …)*"
            if any(k in trail for k in ("(gone", "(retired", "(moved", "(finished",
                                        "(removed", "(superseded", "(historical")):
                continue
            seen.add(raw)
            if not (root / raw).exists() and not (HOME / raw).exists():
                claims.append(Claim(
                    f"{doc.name}", f"the path `{raw}` exists", VERDICT_FALSE,
                    "the instructions point at something that is not there"))
    return claims


# ===========================================================================
# CHECK 7 — BEHAVIOUR: config that RESOLVES but is not OBEYED
#
# WHY (found in one question, the day after this tool shipped). A model config was flipped so
# one role read a cloud model id, and the system announced that role had moved to the cloud.
# It had not. The role's entrypoint checked for one local backend, did not find it, and fell
# through to another local path UNCONDITIONALLY — it never read the config at all. For twenty
# minutes the config claimed cloud while the code ran local.
#
# CHECK 1 could not catch it and never could have: it asks "does a resolver READ this role?"
# The role resolved perfectly. Only the BEHAVIOUR was wrong.
#
# That is this check's whole subject: **wiring-true, behaviour-false** — the most dangerous
# kind of false claim, because every other check passes. A probe here answers a different
# question: "when this code actually RUNS, does it do what the config says?" — by running it.
#
# The same three laws hold. Green is silent. Unprobeable is UNVERIFIED, never CONFIRMED.
# Every verdict cites the probe that produced it.
# ===========================================================================

# ── The driver: run a role's real entrypoint with every backend door instrumented ──────
# It is written to a temp dir and executed as a subprocess. It records which door the code
# opens and REFUSES to let it through: a real MLX load is seconds and gigabytes, and a real
# cloud call is tokens. We need the DECISION, not the answer — so the decision is all we buy.
_PROBE_DRIVER = r'''
import json, os, sys
from pathlib import Path

MODULE_PATH, ENTRY, RESULT = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
DOORS = []
BLOCKED_IMPORTS = {"mlx", "mlx_lm", "torch", "transformers",
                   "sentence_transformers", "llama_cpp", "ollama", "vllm"}
# Your own local-backend module names, from config (comma-separated in argv[4]) — importing
# one of these counts as opening a local door, exactly like importing mlx would.
if len(sys.argv) > 4 and sys.argv[4]:
    BLOCKED_IMPORTS |= set(x for x in sys.argv[4].split(",") if x)

class _DoorFinder:
    """Importing one of these IS the decision 'use a local model backend'. Record, then refuse
    — loading it for real would cost seconds and gigabytes to learn what we already know."""
    def find_spec(self, fullname, path=None, target=None):
        top = fullname.split(".")[0]
        if top in BLOCKED_IMPORTS:
            DOORS.append("import:" + top)
            raise ImportError("probe-blocked import: " + fullname)
        return None

sys.meta_path.insert(0, _DoorFinder())

import urllib.request
def _urlopen(url, *a, **k):
    u = getattr(url, "full_url", None) or str(url)
    DOORS.append("http:" + u)
    raise OSError("probe-blocked network: " + u)
urllib.request.urlopen = _urlopen

import subprocess
from shutil import which
_real_run, _real_popen = subprocess.run, subprocess.Popen
SHIM_DIR = os.environ["PROBE_SHIM_DIR"]

def _shimmed(exe):
    if os.path.sep in exe:
        return exe.startswith(SHIM_DIR)
    return (which(exe) or "").startswith(SHIM_DIR)

def _gate(args, kind):
    exe = str(args[0]) if isinstance(args, (list, tuple)) and args else str(args)
    name = os.path.basename(exe)
    if not DOORS or DOORS[-1] != "exec:" + name:
        DOORS.append("exec:" + name)      # run() delegates to Popen — do not double-count
    if not _shimmed(exe):
        raise OSError("probe-blocked " + kind + ": " + exe)

def _run(args, *a, **k):
    _gate(args, "exec"); return _real_run(args, *a, **k)
def _popen(args, *a, **k):
    _gate(args, "spawn"); return _real_popen(args, *a, **k)
subprocess.run, subprocess.Popen = _run, _popen

import importlib.util
result = {"doors": DOORS, "error": "", "returned": ""}
try:
    sys.path.insert(0, str(MODULE_PATH.parent))
    spec = importlib.util.spec_from_file_location("_probe_" + MODULE_PATH.stem, MODULE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    result["returned"] = str(eval(ENTRY, {"m": mod}))[:400]
except BaseException as e:
    result["error"] = (type(e).__name__ + ": " + str(e))[:300]
result["doors"] = DOORS
RESULT.write_text(json.dumps(result))
'''

_SHIM_SENTINEL = "CLOUD-SHIM-OK"
_CLOUD_SHIM = f'''#!/bin/sh
printf '%s\\n' "$*" >> "$PROBE_SHIM_DIR/cloud_argv.txt"
cat > /dev/null 2>&1
printf '{_SHIM_SENTINEL}\\n'
'''

# Roles whose runtime path we know how to enter safely — from config. A role NOT listed here
# is UNVERIFIED — never CONFIRMED. Being unable to probe something is a fact about the
# auditor, not a pass. Config shape, per role:
#   "behavior_entrypoints": {"myrole": {"module": "~/path/entry.py",
#                                        "entry": "m.chat([...], stream=False)",
#                                        "what": "entry.chat() — the role's reasoning path"}}
# `entry` is evaluated with the imported module bound to `m`, inside the instrumented driver.
BEHAVIOR_ENTRYPOINTS = {
    role: {"module": _expand(ent["module"]), "entry": ent.get("entry", ""),
           "what": ent.get("what", ent.get("module", role))}
    for role, ent in BEHAVIOR_CFG.items()
    if isinstance(ent, dict) and ent.get("module") and ent.get("entry")
}

# The model-socket resolver, from config — the ONE script every launcher asks for a role's
# model. Contract: `cmd` runs with "{role}" substituted and must print JSON with at least
# {"model": ..., "vendor": ...}. `roles_cmd` (optional) prints a JSON list of the role names
# the socket owns; `roles` is the static alternative.
RESOLVER_CMD: list[str] = RESOLVER.get("cmd") or []
PROBE_CACHE = STATE / "truth_watch_probes.json"
PROBE_TTL_HOURS = 12
LOCAL_IMPORTS_EXTRA = ",".join(CFG.get("local_backend_imports", []))
CLOUD_VENDORS = set(v.lower() for v in CFG.get("cloud_vendors", ["anthropic", "openai"]))


def _socket_roles() -> set[str] | None:
    """The role names the resolver itself owns — read from it, not guessed."""
    if RESOLVER.get("roles"):
        return set(RESOLVER["roles"])
    if not RESOLVER.get("roles_cmd"):
        return None
    out = sh([os.path.expanduser(str(a)) for a in RESOLVER["roles_cmd"]], timeout=25)
    try:
        return set(json.loads(out.strip()))
    except Exception:
        return None


def _probe_fingerprint() -> str:
    """What must change before a paid/slow probe is worth re-running. The model config is the
    natural trigger, plus the code of every entrypoint we enter — because the founding bug was
    a CODE change that made a CONFIG claim false."""
    import hashlib
    h = hashlib.sha256()
    # This file too: if the PROBE LOGIC changes, a verdict reached by the old logic must not be
    # replayed for another 12h. The fingerprint covers both halves — what is audited, and what
    # does the auditing.
    watch = [Path(__file__).resolve()]
    if MODELS_CONFIG is not None:
        watch.append(MODELS_CONFIG)
    if _CFG_PATH is not None:
        watch.append(_CFG_PATH)
    watch.extend(Path(os.path.expanduser(str(a))) for a in RESOLVER_CMD
                 if str(a).startswith(("/", "~")))
    for e in BEHAVIOR_ENTRYPOINTS.values():
        # The whole entrypoint DIRECTORY, not just the named module: routing often lives one
        # import deeper (the entry module delegating to a backend module). Hashing only the top
        # module lets a cloud→local edit ride a stale CONFIRMED for 12h — the exact wiring-
        # true/behaviour-false change this cache exists not to miss. (Neo.)
        mod = e["module"]
        watch.append(mod)
        try:
            watch.extend(sorted(mod.parent.glob("*.py")))
        except OSError:
            pass
    for p in watch:
        try:
            st = p.stat()
            h.update(f"{p}:{st.st_mtime_ns}:{st.st_size}".encode())
        except OSError:
            h.update(f"{p}:missing".encode())
    return h.hexdigest()[:16]


def _cache_read(key: str, fingerprint: str) -> list[Claim] | None:
    try:
        blob = json.loads(PROBE_CACHE.read_text())
    except Exception:
        return None
    ent = blob.get(key)
    if not ent or ent.get("fingerprint") != fingerprint:
        return None
    try:
        when = datetime.fromisoformat(ent["at"])
    except Exception:
        return None
    if datetime.now() - when > timedelta(hours=PROBE_TTL_HOURS):
        return None
    out = []
    for d in ent.get("claims", []):
        c = Claim(**d)
        c.evidence += f" · cached probe, ran {when:%m-%d %H:%M} (config unchanged since)"
        out.append(c)
    return out


def _cache_write(key: str, fingerprint: str, claims: list[Claim]) -> None:
    try:
        blob = json.loads(PROBE_CACHE.read_text())
    except Exception:
        blob = {}
    blob[key] = {"fingerprint": fingerprint, "at": datetime.now().isoformat(timespec="seconds"),
                 "claims": [asdict(c) for c in claims]}
    try:
        PROBE_CACHE.parent.mkdir(parents=True, exist_ok=True)
        tmp = PROBE_CACHE.with_suffix(".tmp")
        tmp.write_text(json.dumps(blob, indent=2))
        tmp.replace(PROBE_CACHE)
    except OSError:
        pass


# ── 7a — does the RESOLVER hand out what the model config says? ───────────────────────
def probe_resolver_obedience() -> list[Claim]:
    """The model config is a claim; the resolver script is what every launcher actually asks.
    Run the resolver and compare. Catches the case where the config says one model and the
    socket — for whatever reason: an unwired vendor, a fallback, a typo — serves another.

    Config contract: resolver.cmd is an argv list with "{role}" substituted per role; it must
    print JSON containing at least {"model": ..., "vendor": ...} for that role."""
    claims: list[Claim] = []
    if MODELS_CONFIG is None or not RESOLVER_CMD:
        return claims                    # no resolver declared — nothing to hold to obedience
    cname = MODELS_CONFIG.name
    try:
        cfg = json.loads(MODELS_CONFIG.read_text())
    except Exception:
        return claims
    rscript = next((Path(os.path.expanduser(str(a))) for a in RESOLVER_CMD
                    if str(a).startswith(("/", "~"))), None)
    if rscript is not None and not rscript.is_file():
        return [Claim(cname, "the model socket resolver exists", VERDICT_FALSE,
                      f"the configured resolver {rscript} does not exist — every role's model "
                      f"is whatever each caller hardcodes", weight=2)]

    # Ask the resolver which keys it actually owns. Without this the probe asks the resolver
    # about plain config blocks — which are not roles at all — gets the unknown-role default
    # back, and reports a category error as a lie. An auditor that invents findings is worse
    # than one that misses them.
    roles = _socket_roles()
    if roles is None:
        return [Claim(cname, "each configured role resolves to the model it names",
                      VERDICT_UNVERIFIED,
                      "the resolver's own role list is unavailable (set resolver.roles or "
                      "resolver.roles_cmd) — cannot tell which keys are socket roles and "
                      "which are plain config blocks")]

    for role, spec in cfg.items():
        if not isinstance(spec, dict) or "model" not in spec:
            continue
        if role not in roles:
            claims.append(Claim(
                f"{cname}:{role}", f"'{role}' names the model that will run", VERDICT_UNVERIFIED,
                f"the resolver does not list '{role}' as a socket role, so nothing resolves it "
                f"through the socket — it is a config block read directly by its consumer. This "
                f"probe cannot speak to whether that consumer obeys it"))
            continue
        want_model, want_vendor = spec["model"], str(spec.get("vendor", "")).lower()
        argv = [os.path.expanduser(str(a).replace("{role}", role)) for a in RESOLVER_CMD]
        out = sh(argv, timeout=25).strip()
        try:
            got = json.loads(out)
        except Exception:
            claims.append(Claim(f"{cname}:{role}", f"role '{role}' resolves to {want_model}",
                                VERDICT_UNVERIFIED,
                                f"the resolver returned nothing parseable for '{role}'"))
            continue
        got_model, got_vendor = got.get("model", ""), str(got.get("vendor", "")).lower()
        # An entry that states no vendor is not claiming one — comparing "" against the
        # resolver's real vendor would convict every such entry of a lie it never told. (Neo.)
        vendor_ok = (not want_vendor) or got_vendor == want_vendor
        if got_model == want_model and vendor_ok:
            claims.append(Claim(f"{cname}:{role}", f"role '{role}' resolves to {want_model}",
                                VERDICT_OK, f"the resolver returns {got_vendor}/{got_model}"))
        else:
            want_vendor = want_vendor or "(no vendor stated)"
            claims.append(Claim(
                f"{cname}:{role}",
                f"role '{role}' runs {want_vendor}/{want_model.split('/')[-1]}",
                VERDICT_FALSE,
                f"{cname} names {want_vendor}/{want_model}, but running the resolver "
                f"(`{' '.join(Path(a).name if a.startswith('/') else a for a in argv)}`) "
                f"returns {got_vendor}/{got_model}. Anything resolving this role through the "
                f"socket gets the second one — so reading {cname} tells you the wrong thing "
                f"about what it runs",
                weight=2))
    return claims


# ── 7b — does the CODE obey the vendor, when it actually runs? ────────────────────────
def probe_role_doors() -> list[Claim]:
    """THE FOUNDING PROBE. Enter the role's real code path and watch which backend door it
    opens. Costs no tokens: the cloud door is a shim that answers instantly, and every local
    door is recorded then refused. What it proves is the ROUTING DECISION, which is exactly
    what was wrong the day this check was written."""
    claims: list[Claim] = []
    if MODELS_CONFIG is None or not BEHAVIOR_ENTRYPOINTS:
        return claims
    cname = MODELS_CONFIG.name
    try:
        cfg = json.loads(MODELS_CONFIG.read_text())
    except Exception:
        return claims

    import tempfile
    for role, ent in BEHAVIOR_ENTRYPOINTS.items():
        spec = cfg.get(role)
        if not isinstance(spec, dict):
            continue
        vendor = str(spec.get("vendor", "")).lower()
        module = ent["module"]
        src = f"{cname}:{role}"
        if not module.is_file():
            claims.append(Claim(src, f"'{role}' runs through {module.name}", VERDICT_FALSE,
                                f"its entrypoint {module} does not exist", weight=2))
            continue

        work = Path(tempfile.mkdtemp(prefix="truthprobe_"))
        try:
            shim = work / "shim"
            shim.mkdir()
            (shim / CLOUD_CLI).write_text(_CLOUD_SHIM)
            (shim / CLOUD_CLI).chmod(0o755)
            driver, result = work / "driver.py", work / "result.json"
            driver.write_text(_PROBE_DRIVER)
            env = dict(os.environ, PROBE_SHIM_DIR=str(shim),
                       PATH=f"{shim}{os.pathsep}{os.environ.get('PATH', '')}")
            try:
                # stdin MUST be closed: the shim's `cat > /dev/null` otherwise inherits the
                # terminal and blocks until EOF — a 90s hang per role, eating the user's
                # keystrokes, and a probe-timeout UNVERIFIED on code that works. (Neo.)
                subprocess.run(["python3", str(driver), str(module), ent["entry"], str(result),
                                LOCAL_IMPORTS_EXTRA],
                               capture_output=True, text=True, timeout=90, env=env,
                               cwd=str(work), stdin=subprocess.DEVNULL)
                res = json.loads(result.read_text())
            except Exception as e:
                claims.append(Claim(src, f"'{role}' obeys its configured vendor '{vendor}'",
                                    VERDICT_UNVERIFIED,
                                    f"the probe itself could not run: {type(e).__name__}: {e}"))
                continue

            doors = res.get("doors", [])
            what = ent["what"]
            trail = " → ".join(doors) if doors else "no backend door opened at all"

            # GROUND TRUTH is the shim's own record of being invoked, plus the door trail —
            # NOT the returned text. An entrypoint that parses the CLI output (json.loads on
            # the sentinel raises, and it returns an error string) would otherwise be read as
            # "never opened the cloud door — it went exec:<cli>": evidence contradicting its
            # own verdict, and green-and-silent on a local role that really did spend. (Neo.)
            argv = ""
            try:
                argv = (shim / "cloud_argv.txt").read_text().strip()
            except OSError:
                pass
            cloud_idx = next((i for i, d in enumerate(doors)
                              if d.startswith(f"exec:{CLOUD_CLI}")), None)
            cloud_used = cloud_idx is not None or bool(argv)
            local_idx = next((i for i, d in enumerate(doors)
                              if d.startswith("import:") or "11434" in d
                              or (WARM_HEALTH_URL and WARM_HEALTH_URL.split("/health")[0]
                                  .split("//")[-1] in d)), None)

            # CONTAMINATION. The probe refuses local doors so it never pays for an MLX load —
            # but that refusal can itself push `try: import mlx / except: <cloud>` code down
            # its cloud branch. When a refused local door came FIRST and the cloud door came
            # after, the probe may have caused what it is watching, and it must say so instead
            # of convicting code that runs local every real time it executes. (Neo.)
            forced = cloud_used and local_idx is not None and (
                cloud_idx is None or local_idx < cloud_idx)

            if not vendor:
                claims.append(Claim(src, f"'{role}' names the backend it runs on",
                                    VERDICT_UNVERIFIED,
                                    f"{cname} states no vendor for '{role}', so there is no "
                                    f"claim to test; {what} opened {trail}"))
            elif not doors and not argv:
                claims.append(Claim(src, f"'{role}' obeys its configured vendor '{vendor}'",
                                    VERDICT_UNVERIFIED,
                                    f"{what} returned without reaching any backend: "
                                    f"{res.get('error') or res.get('returned', '')[:120]}"))
            elif forced:
                claims.append(Claim(
                    src, f"'{role}' obeys its configured vendor '{vendor}'", VERDICT_UNVERIFIED,
                    f"{what} went {trail} — but the cloud door opened only AFTER this probe "
                    f"refused a local one, so the probe may have caused the fallback. Not a "
                    f"verdict either way"))
            elif vendor in CLOUD_VENDORS and cloud_used:
                want = spec.get("model", "")
                m = re.search(r"--model[=\s]+(\S+)", argv)
                if not argv:
                    claims.append(Claim(
                        src, f"'{role}' calls the cloud as {want}", VERDICT_UNVERIFIED,
                        f"{what} opened {trail}, but the shim's argv record was unreadable — "
                        f"the vendor is right; the model asked for is unknown"))
                elif not m:
                    # Fail-OPEN was the bug here: no flag meant "obeys". A call with no
                    # --model runs on the CLI default, which may be any model at all.
                    claims.append(Claim(
                        src, f"'{role}' calls the cloud as {want}", VERDICT_UNVERIFIED,
                        f"{what} DID go to the cloud, but passed no --model flag "
                        f"(`{CLOUD_CLI} {argv[:70]}…`) — it runs on the CLI default, so "
                        f"{cname}'s model claim is untested"))
                elif m.group(1) != want:
                    claims.append(Claim(
                        src, f"'{role}' calls the cloud as {want}", VERDICT_FALSE,
                        f"{what} DID go to the cloud, but asked for {m.group(1)} while "
                        f"{cname} says {want}", weight=2))
                else:
                    claims.append(Claim(src, f"'{role}' obeys vendor '{vendor}' at runtime",
                                        VERDICT_OK,
                                        f"{what} opened {trail} and the cloud door answered "
                                        f"(model requested: {m.group(1)})"))
            elif vendor in CLOUD_VENDORS:
                claims.append(Claim(
                    src, f"'{role}' runs on the cloud, as {cname} says", VERDICT_FALSE,
                    f"IT DOES NOT. {what} never opened the cloud door — it went {trail}. The "
                    f"config is cloud; the code is local. This is the founding failure this "
                    f"probe exists to catch",
                    weight=2))
            elif cloud_used:
                claims.append(Claim(
                    src, f"'{role}' runs locally, as {cname} says", VERDICT_FALSE,
                    f"IT DOES NOT. {what} called the cloud (`{CLOUD_CLI} {argv[:60]}…`) before any "
                    f"local door, while the config says vendor '{vendor}' — silent spend on a "
                    f"role marked local", weight=2))
            else:
                claims.append(Claim(src, f"'{role}' obeys vendor '{vendor}' at runtime",
                                    VERDICT_OK, f"{what} opened {trail} — no cloud door"))
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return claims


# ── 7c — path constants that resolve to nothing (the dead-ship-gate class) ────────────
# The founding case: a review gate pointed at a reviewer script a reorganization had moved
# three hours earlier, so the gate passed every build without reviewing anything. Nothing
# noticed, because the config was well-formed — it just pointed at air. Cheap, no tokens, and
# it would have caught the single worst break of that day.
_ABS_LITERAL = re.compile(r'["\'](' + re.escape(str(HOME)) + r'/[^"\'\n]{3,200})["\']')
_ABS_HOMEJOIN = re.compile(r'(?:Path\.home\(\)|HOME|_HOME)\s*/\s*["\']([^"\'\n]{3,200})["\']')
_ABS_TILDE = re.compile(r'["\']~/([^"\'\n]{3,200})["\']')
_ABS_SHELL = re.compile(r'\$(?:HOME|\{HOME\})/([^"\'\s:;)\n]{3,200})')
# Punctuation that means this is PROSE, not a path. A docstring is a quoted string, so
# "~/some-tool/, ~/some-index/ (a teammate's)" matched the tilde pattern and got reported as a
# missing directory. Commas and brackets do not appear in this machine's real paths.
_PLACEHOLDER = re.compile(r'[<>*?{}(),]|%s|%d|\$\(|\$\{')
# Stand-in names in illustrative code: `~/Desktop/Desk/Foo`, `~/a/b`. Not wiring.
_LOOKS_FAKE = re.compile(r'/(Foo|Bar|Baz|foo|bar|baz|example|placeholder|Proj)(/|$)|/[a-z](/|$)')
# A line that MAKES the path is not a line that DEPENDS on it — mkdir'ing a directory that does
# not exist yet is the normal case, not a break.
_CREATES = re.compile(r'\bmkdir|makedirs|\btouch\b|write_text|write_bytes|\bopen\s*\(|'
                      r'>>?\s|\bcp\b|\bmv\b|dump\s*\(|NamedTemporary|rmtree|unlink')

# A path inside an EXISTENCE TEST is not broken wiring — it is a capability that is switched off,
# and the code already knows it. Found in week one: this check flagged a launcher for naming an
# app bundle that isn't installed, when the very same line is `if [[ ! -d "$HOME/…/The.app" ]]`
# and the branch prints "not installed — falling back to the browser". Someone had made that
# block honest hours earlier; the watchdog then called the honest version a break.
#
# The distinction worth keeping, because both are real but only one is a fault:
#   UNGUARDED stale path -> broken wiring. The Neo ship gate did this and silently passed builds.
#   GUARDED   stale path -> a feature that is off, degrading correctly. Not a fault.
# A watchdog that flags correct code is how it earns the reputation this file was written against.
_GUARDED = re.compile(
    r'\[\[?\s*!?\s*-[edfsrwxL]\s'          # sh:  [ -d path ]   [[ ! -f path ]]
    r'|\btest\s+!?\s*-[edfsrwxL]\s'        # sh:  test -e path
    r'|\.exists\s*\(|\.is_file\s*\(|\.is_dir\s*\('   # pathlib
    r'|os\.path\.(exists|isfile|isdir)\s*\(|os\.access\s*\('
    r'|\bglob\b|\biglob\b'                 # a glob that finds nothing is not a broken pointer
)

def _file_guards(text: str, raw: str) -> bool:
    """Does this file test for `raw`'s existence anywhere? Then uses of it are not broken
    wiring — the code already knows the thing may be absent and has a branch for it."""
    tail = raw.rsplit("/", 1)[-1]
    if not tail:
        return False
    for ln in text.splitlines():
        if tail in ln and _GUARDED.search(ln):
            return True
    return False


# Test files AND fixture generators. `vitality_feeder.py` fabricates File_Log events against
# invented paths (`pc1_doc.md`, `pc8_new.md`) — 16 of them, every one a deliberate fake. Counting
# a fixture's props as broken wiring is how a check earns its reputation for crying wolf.
_IS_TEST = re.compile(r'(^|/)(test_|conftest)|_test\.py$|/tests?/|/_?fixtures?/|'
                      r'_feeder\.py$|_fixtures?\.py$|_demo\.py$|sample_data|synthetic')
EXECUTABLE_EXTS = {".py", ".sh", ".command", ".zsh", ".swift", ".js", ".ts", ".plist"}
# A dead one of these is a silent no-op. `.app` belongs here: a launcher that does
# `open "$HOME/…/Some.app" 2>/dev/null` on a missing app fails with the error thrown away,
# which is the ship-gate shape exactly. It was being buried in the data rollup.
RUNNABLE_EXTS = {".py", ".sh", ".command", ".zsh", ".js", ".app"}
# Keys whose value launchd CREATES, so "missing" is normal and not evidence of anything.
_PLIST_OUTPUT_KEYS = {"StandardOutPath", "StandardErrorPath"}


def _plist_paths(text: str) -> list[str]:
    """Parse a plist properly. Regexing it produced three false positives on the first run —
    `Books &amp; Records` is `Books & Records` on disk, and a check that cries wolf gets ignored."""
    out: list[str] = []
    try:
        pl = plistlib.loads(text.encode(errors="ignore"))
    except Exception:
        return out
    if not isinstance(pl, dict):
        return out
    args = pl.get("ProgramArguments") or []
    if isinstance(pl.get("Program"), str):
        args = [pl["Program"]] + list(args)
    for a in args:
        if isinstance(a, str) and a.startswith("/"):
            out.append(a)
    for k in ("WorkingDirectory",):
        if isinstance(pl.get(k), str):
            out.append(pl[k])
    for w in pl.get("WatchPaths") or []:
        if isinstance(w, str):
            out.append(w)
    return [p for p in out if p not in _PLIST_OUTPUT_KEYS]


def _line_at(text: str, pos: int) -> str:
    a = text.rfind("\n", 0, pos) + 1
    b = text.find("\n", pos)
    return text[a: b if b != -1 else len(text)].strip()


def probe_dead_code_paths() -> list[Claim]:
    claims: list[Claim] = []
    exists: dict[str, bool] = {}

    def alive(p: str) -> bool:
        if p not in exists:
            exists[p] = Path(p).exists()
        return exists[p]

    runnable: list[tuple[Path, str, str]] = []
    data: list[tuple[Path, str]] = []

    def truncated_at_a_space(raw: str) -> bool:
        """`$HOME/Library/Application Support/...` unquoted matches only up to the first space,
        so the probe would report `~/Library/Application` as missing. It is not missing — it is
        half a name. If a real sibling starts with this name plus a space, this is my regex's
        artefact, not the system's fault. (Found while breaking down my own 161.)"""
        p = Path(raw)
        try:
            return any(e.name.startswith(p.name + " ") for e in p.parent.iterdir())
        except OSError:
            return False

    def consider(owner: Path, raw: str, line: str, forced_runnable: bool = False):
        raw = raw.rstrip("/").rstrip()
        if not raw.startswith("/") or _PLACEHOLDER.search(raw) or alive(raw):
            return
        if truncated_at_a_space(raw) or _LOOKS_FAKE.search(raw):
            return
        if forced_runnable or Path(raw).suffix.lower() in RUNNABLE_EXTS:
            runnable.append((owner, raw, line))
        else:
            data.append((owner, raw))

    # Live code, plus the plists in it (a room's plist is the template a daemon gets reinstalled
    # from — a dead one ships a broken daemon the next time anybody runs it).
    for p, text in code_index():
        if p.suffix.lower() not in EXECUTABLE_EXTS or _IS_TEST.search(str(p)):
            continue
        if ".claude/settings" in str(p):
            # Permission allowlists are a RECORD of commands already run, not wiring. They were
            # 4,300 of the first sweep's 4,530 hits: pure noise, and the reason this check
            # reads only things that execute.
            continue
        if p.suffix.lower() == ".plist":
            for raw in _plist_paths(text):
                consider(p, raw, f"{p.name}: ProgramArguments/WatchPaths", forced_runnable=True)
            continue
        if f"{HOME}/" not in text and "~/" not in text and "$HOME" not in text \
                and "HOME /" not in text and "home()" not in text:
            continue
        for pat, joins in ((_ABS_LITERAL, False), (_ABS_HOMEJOIN, True),
                           (_ABS_TILDE, True), (_ABS_SHELL, True)):
            for m in pat.finditer(text):
                line = _line_at(text, m.start())
                if line.startswith("#") or _CREATES.search(line) or _GUARDED.search(line):
                    continue
                # A guard is a BLOCK, but a use is a LINE. A launcher tests
                # `[[ ! -d …/The.app ]]` on one line and `open …/The.app` five lines later —
                # line-local matching sees only the second and calls correct code a break.
                # So: if this file guards this path ANYWHERE, its uses are protected.
                if _file_guards(text, m.group(1)):
                    continue
                # A path segment never starts or ends with whitespace. Without this, HOMEJOIN
                # reads `HOME` INSIDE a string literal and swallows the prose after it: this
                # file's own guard line
                #     and "HOME /" not in text and "home()" not in text:
                # captured ' not in text and ' and reported `~/ not in text and` as a missing
                # path — so truth_watch accused ITSELF of a live break, at weight 2, on a file
                # launchd actually runs. The loudest possible false positive. (Found 07-26.)
                if m.group(1) != m.group(1).strip():
                    continue
                consider(p, str(HOME / m.group(1)) if joins else m.group(1), line[:130])

    # The jobs that are actually installed. A loaded daemon whose program moved runs, fails,
    # and looks alive in `launchctl list` — the exact shape of "installed and does nothing".
    for plist in sorted((HOME / "Library" / "LaunchAgents").glob("*.plist")):
        if not LAUNCHD_PREFIXES or not plist.stem.startswith(LAUNCHD_PREFIXES):
            continue        # only jobs you declared yours — a stranger's software is not a claim of YOURS
        try:
            text = plist.read_text(errors="ignore")
        except OSError:
            continue
        for raw in _plist_paths(text):
            consider(plist, raw, f"LaunchAgents/{plist.name}", forced_runnable=True)

    # One claim per FILE, not per path. A plist whose program moved usually has its
    # WorkingDirectory dangling too — that is one break, and counting it twice inflates the
    # number an indicator light shows for no added truth.
    by_owner: dict[Path, list[tuple[str, str]]] = {}
    for owner, raw, line in runnable:
        targets = by_owner.setdefault(owner, [])
        if raw not in [t for t, _ in targets]:
            targets.append((raw, line))
    for owner, targets in by_owner.items():
        installed = "LaunchAgents" in str(owner)
        names = ", ".join(Path(t).name for t, _ in targets[:3])
        more = f" (+{len(targets) - 3} more)" if len(targets) > 3 else ""
        claims.append(Claim(
            str(owner).replace(str(HOME), "~"),
            f"what {owner.name} points at is there to run",
            VERDICT_FALSE,
            f"it is not: {names}{more} — {targets[0][0].replace(str(HOME), '~')} does not "
            f"exist. This resolves, looks configured, and silently does nothing"
            + (" · THIS JOB IS INSTALLED in LaunchAgents" if installed else ""),
            weight=2 if installed else 1,
            detail=targets[0][1]))

    if data:
        top = {}
        for owner, _ in data:
            top[owner] = top.get(owner, 0) + 1
        worst = ", ".join(f"{o.name} ({n})" for o, n in
                          sorted(top.items(), key=lambda x: -x[1])[:3])
        # SEVERITY FROM REACHABILITY (2026-07-26). The count alone reads like an emergency;
        # investigated, all 16 owning files were research scripts, one-off design mockups and the
        # torch stack — NONE installed in any job, stale for six weeks with nothing observed to
        # fail. That is debt, not a fault, and dressing it as a fault is how a red light stops
        # meaning anything. So say which it is, measured: a path in something launchd actually
        # runs is a break; the same path in a script nobody runs is a stale read.
        # Match the FULL PATH, parsed, not the basename against raw plist text. A basename
        # substring said `up.py` was installed because some plist mentions a path ending that
        # way — and 16 files on this disk share a basename with a launchd-run script. Calling
        # debt a live break is the same crying-wolf failure as the reverse, and it is exactly
        # the "a name match is not evidence" trap this finding's own fix line warns about.
        # plistlib also handles the XML escaping that broke an earlier regex on `&amp;`.
        jobs: set[str] = set()
        try:
            for pl in (HOME / "Library" / "LaunchAgents").glob("*.plist"):
                jobs.update(_plist_paths(pl.read_text(errors="ignore")))
        except Exception:
            jobs = set()
        reachable = sorted({o.name for o in top if str(o) in jobs})
        # REACHABILITY DRIVES THE VERDICT, not just the weight (completing the earlier
        # severity work). A weight-0 FALSE is still red, still in false_count, still lighting
        # the light — and this file's own doc defines FALSE as "a to-do". Debt in scripts nothing
        # runs is not a to-do, and dressing it as one is the crying-wolf failure the severity
        # split was written to stop.
        #
        # Why UNVERIFIED and not CONFIRMED when nothing is reachable: absence from launchd is
        # evidence of nothing running it, but NOT proof the file is dead — a launcher, another
        # script, or a human hand can run it, and this tool cannot see that. Trying to prove
        # deadness by name is the trap that returned 15,318 false hits for 'serve.py'. So the
        # honest verdict is "I can see the debt; I cannot tell you it matters" — which is
        # exactly what UNVERIFIED means here, and it keeps the number visible without calling
        # correct-until-proven-otherwise code a fault.
        if reachable:
            sev = (f"{len(reachable)} of these file(s) ARE installed in a launchd job "
                   f"({', '.join(reachable[:3])}) — those are live breaks, not debt")
            wt, verdict = 2, VERDICT_FALSE
        else:
            sev = ("NONE of these files is installed in any launchd job — research scripts, "
                   "one-off mockups and the torch stack. Debt to clean when convenient, "
                   "not a fault: nothing runs them, and nothing has failed for it. Reported "
                   "as UNVERIFIED because unreachable is not the same as dead")
            wt, verdict = 0, VERDICT_UNVERIFIED
        claims.append(Claim(
            "engine:hardcoded paths",
            "the data paths hardcoded in live code all resolve",
            verdict,
            f"{len(data)} hardcoded non-executable paths across {len(top)} live files do not "
            f"exist (typically a directory layout that has since moved). Worst: {worst}. {sev}",
            weight=wt,
            fix=("Check REACHABILITY before touching anything: if no launchd job runs the "
                 "file, this is debt — schedule it, do not chase it. If a job does run it, "
                 "repoint that file first. Most such paths date from a directory rename that "
                 "missed them. Do NOT try to prove a file is dead by grepping its name — "
                 "'serve.py' once matched 15,318 files. Absence of proof is not proof.")))
    return claims


# ── 7d — daemon liveness vs daemon USEFULNESS ─────────────────────────────────────────
# `launchctl list` says loaded. The plist says every 3 minutes. Both were true of a witness
# feed while it emitted the same week-old event 37 times. Loaded is not working. The only
# honest test is whether the OUTPUT actually changes.
_VOLATILE_KEYS = {"t", "ts", "time", "timestamp", "generated", "at", "epoch", "mtime",
                  "age", "uptime", "pid", "elapsed", "seq", "id", "run", "now"}
_TS_SHAPED = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:[+-]\d{2}:?\d{2}|Z)?"
    r"|\b1\d{9}(?:\.\d+)?\b|\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}:\d{2}(?::\d{2})?\b")


def _record_time(rec) -> float | None:
    """A record's own timestamp, epoch or ISO. `t` is one convention here; `ts`/`time`/
    `timestamp` are the others, and a feed keyed on those must be age-filtered too."""
    if not isinstance(rec, dict):
        return None
    for k in ("t", "epoch", "ts", "time", "timestamp"):
        v = rec.get(k)
        if isinstance(v, (int, float)) and v > 1_000_000_000:
            return float(v)
        if isinstance(v, str):
            try:
                return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
    return None


def _normalise(rec) -> str:
    """Strip everything that changes for free. A new timestamp is not new information — that is
    the whole trick a repeating feed uses to look alive."""
    if isinstance(rec, dict):
        rec = {k: v for k, v in rec.items() if k.lower() not in _VOLATILE_KEYS}
    return _TS_SHAPED.sub("<T>", json.dumps(rec, sort_keys=True, ensure_ascii=False))


# How recent a write must be for the repetition to count as STILL HAPPENING. Sized just above
# the fastest emitter this was built against (~3 min) so one live cycle registers.
RECENT_MIN = int(CFG.get("feed_recent_min", 8))


def probe_daemon_usefulness(window_min: int = 60, min_writes: int = 8) -> list[Claim]:
    claims: list[Claim] = []
    if not STATE.is_dir():
        return claims
    now = datetime.now().timestamp()
    for f in sorted(STATE.glob("*.jsonl")):
        if f.name.startswith("truth_watch"):
            continue                      # never let the auditor grade its own output
        try:
            st = f.stat()
            if st.st_size == 0 or (now - st.st_mtime) / 60 > window_min:
                continue
            lines = f.read_text(errors="ignore").splitlines()[-500:]
        except OSError:
            continue
        recs, dated, recent = [], 0, 0
        for ln in lines:
            try:
                d = json.loads(ln)
            except Exception:
                continue
            t = _record_time(d)
            if t is not None:
                dated += 1
                if now - t > window_min * 60:
                    continue
                if now - t <= RECENT_MIN * 60:
                    recent += 1
            recs.append(_normalise(d))
        # THE CLAIM IS PRESENT TENSE: "it writes but it does not report". A backward-looking
        # window keeps saying that for a full hour after the writer is fixed — on 07-26 the
        # relay was corrected at 13:19 and this check would have gone on calling it a live
        # fault until 14:15, which is a false claim about a repaired system and precisely the
        # stale-red this tool exists to kill. So the spam must be ONGOING to count: if nothing
        # has landed in the last few minutes, there is nothing to complain about, and the fix
        # shows up immediately instead of an hour late.
        if recent < 2:
            continue
        # No usable timestamps means no established WRITE RATE. Reporting "60 writes in the
        # last 60m" off a 500-line tail would be inventing the number that carries the whole
        # finding — against a daemon that may have written once. Say nothing instead; this
        # blind spot is named in the receipt. (Neo.)
        if not dated or len(recs) < min_writes:
            continue
        distinct = len(set(recs))
        if distinct > 3 or distinct / len(recs) > 0.15:
            continue
        from collections import Counter
        top, n = Counter(recs).most_common(1)[0]
        claims.append(Claim(
            f"state/{f.name}", f"{f.stem} is a live feed of what is happening",
            VERDICT_FALSE,
            f"it writes but it does not report: {len(recs)} writes in the last {window_min}m "
            f"reduce to {distinct} distinct message(s) once timestamps are normalised — the "
            f"same one {n} times. Loaded, running, and saying nothing new",
            weight=2, detail=top[:200],
            fix=("Find the WRITER, not the reader. Downstream dedupe cannot work when every "
                 "line carries a fresh timestamp — normalising at the read side only hides it. "
                 "The founding case: a relay appended 'state -> summary (updated)' every 3 "
                 "minutes whether anything had changed or not: 48 of 50 entries, burying the 2 "
                 "real events 24:1. Fix was EMIT ON CHANGE, not on run — compare the focus "
                 "against a last-value file and write only on difference. Verify by running the "
                 "writer 3x: a working fix appends at most once. The 60-minute window then "
                 "clears itself.")))
    return claims


def check_behavior(force: bool = False) -> list[Claim]:
    """The four behaviour probes. The two that cost real time (subprocesses) are cached against
    a fingerprint of models.json + the entrypoint code, because a probe too expensive to run is
    a probe nobody runs, which is worth nothing. The two that are free run every cycle."""
    claims: list[Claim] = []
    fp = _probe_fingerprint()
    for key, fn in (("resolver", probe_resolver_obedience), ("doors", probe_role_doors)):
        cached = None if force else _cache_read(key, fp)
        if cached is None:
            fresh = fn()
            _cache_write(key, fp, fresh)
            claims.extend(fresh)
        else:
            claims.extend(cached)
    claims.extend(probe_dead_code_paths())
    claims.extend(probe_daemon_usefulness())
    return claims


# ---------------------------------------------------------------------------
# Render
# ---------------------------------------------------------------------------
def build_report(force_probe: bool = False) -> dict:
    claims: list[Claim] = []

    def behavior() -> list[Claim]:
        return check_behavior(force=force_probe)
    behavior.__name__ = "check_behavior"      # so a raise here names itself honestly below

    for fn in (check_model_roles, check_daemons, check_ports, check_stale_bodies,
               check_orphan_models, check_doc_paths, behavior):
        try:
            claims.extend(fn())
        except Exception as e:  # a broken check must not hide the others
            claims.append(Claim(f"truth_watch:{fn.__name__}", "this check ran", VERDICT_UNVERIFIED,
                                f"the check itself raised: {type(e).__name__}: {e}"))

    false = [c for c in claims if c.verdict == VERDICT_FALSE]
    unver = [c for c in claims if c.verdict == VERDICT_UNVERIFIED]
    false.sort(key=lambda c: -c.weight)

    worst = false[0].claim if false else ""
    return {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "checked": len(claims),
        "false_count": len(false),
        "unverified_count": len(unver),
        "confirmed_count": len(claims) - len(false) - len(unver),
        "worst": worst,
        "worst_evidence": false[0].evidence if false else "",
        "claims": [asdict(c) for c in claims],
    }


HTML_HEAD = """<meta charset="utf-8"><title>Truth Watch — does the system match its description?</title>
<style>
 :root{color-scheme:dark}
 body{background:#0b0f0e;color:#cfe3d8;font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;margin:0;padding:32px}
 h1{font-size:17px;letter-spacing:.14em;text-transform:uppercase;color:#7dd3a8;margin:0 0 4px}
 .sub{color:#5f7d70;margin-bottom:26px}
 .n{font-size:40px;font-weight:700;letter-spacing:-.02em}
 .bad{color:#ff6b5e}.ok{color:#7dd3a8}.unk{color:#c9a227}
 table{border-collapse:collapse;width:100%;margin-top:8px}
 td{padding:9px 12px;border-top:1px solid #1b2622;vertical-align:top}
 tr.f td{background:rgba(255,107,94,.06)}
 .src{color:#5f7d70;white-space:nowrap;font-size:12px}
 .ev{color:#96b3a5;font-size:13px}
 .tag{font-size:11px;letter-spacing:.1em;padding:2px 7px;border-radius:3px;white-space:nowrap}
 .tag.f{background:rgba(255,107,94,.16);color:#ff6b5e}
 .tag.u{background:rgba(201,162,39,.14);color:#c9a227}
 .fix{color:#1d6b3f;font-size:12px;margin-top:4px;font-weight:600}
 .quiet{color:#3f574c;margin-top:34px;font-size:12px}
</style>"""


def render_html(rep: dict) -> str:
    n = rep["false_count"]
    cls = "bad" if n else "ok"
    rows = []
    for c in rep["claims"]:
        if c["verdict"] == VERDICT_OK:
            continue  # green is silent — that is the point
        tag = "f" if c["verdict"] == VERDICT_FALSE else "u"
        # ESCAPE. Evidence carries raw repr text — `<lambda>`, `TypeError: chat() takes <n>`,
        # and this file's own `<T>` normalisation token. Unescaped, one `<` opens a tag that
        # swallows the rest of the row: the finding disappears from the ledger while
        # false_count still counts it. An auditor that loses findings silently is the exact
        # thing this tool exists to kill. (Neo, 2026-07-25.)
        esc = {k: html.escape(str(c[k])) for k in ("source", "verdict", "claim", "evidence")}
        rows.append(
            f'<tr class="{tag}"><td class="src">{esc["source"]}</td>'
            f'<td><span class="tag {tag}">{esc["verdict"]}</span></td>'
            f'<td>{esc["claim"]}<div class="ev">↳ {esc["evidence"]}</div>'
            + (f'<div class="fix">→ {html.escape(str(c["fix"]))}</div>' if c.get("fix") else "")
            + '</td></tr>')
    body = "".join(rows) or '<tr><td colspan="3">Nothing contradicts itself. The description matches the machine.</td></tr>'
    return (HTML_HEAD + f"""
<h1>Truth Watch</h1>
<div class="sub">Does the system's description match reality? · {rep['generated']}</div>
<div class="n {cls}">{n}</div>
<div class="sub">false claim{'s' if n != 1 else ''} · {rep['unverified_count']} unverified ·
 {rep['confirmed_count']} confirmed · {rep['checked']} checked</div>
<table>{body}</table>
<div class="quiet">Confirmed claims are not listed — green is silent by design.
 Evidence, never inference: a claim that cannot be probed is UNVERIFIED, never CONFIRMED.</div>""")


STARTER_CONFIG = """{
  "_comment": "truth_watch + integrity_watch shared config. Every key is optional — a missing key means that check audits nothing. Paths may use ~ and $VARS.",

  "code_roots": ["~/path/to/your/system"],
  "state_dir": "~/.local/state/truth-watch",

  "launchd_prefixes": ["com.example.myapp."],
  "ports": [],

  "models_config": null,
  "warm_health_url": null,
  "warm_owner_label": null,
  "cloud_cli": "claude",
  "cloud_vendors": ["anthropic", "openai"],
  "local_backend_imports": [],
  "resolver": null,
  "behavior_entrypoints": {},

  "stale_bodies": [],
  "doc_path_checks": [],

  "hf_hub": "~/.cache/huggingface/hub",
  "orphan_min_mb": 500,

  "search_roots": ["~"],
  "never_enter": []
}
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit the system's claims against reality.")
    ap.add_argument("--print", dest="show", action="store_true", help="print findings")
    ap.add_argument("--json", action="store_true", help="raw json to stdout")
    ap.add_argument("--reprobe", action="store_true",
                    help="re-run the cached behaviour probes now, ignoring the cache")
    ap.add_argument("--init", action="store_true",
                    help="write a starter truth_watch.config.json in the current directory")
    a = ap.parse_args()

    if a.init:
        dst = Path.cwd() / "truth_watch.config.json"
        if dst.exists():
            print(f"refusing to overwrite existing {dst}")
            return 1
        dst.write_text(STARTER_CONFIG)
        print(f"wrote {dst} — fill in what your system claims, then run truth_watch.py")
        return 0

    rep = build_report(force_probe=a.reprobe)

    STATE.mkdir(parents=True, exist_ok=True)
    tmp = STATE / "truth.json.tmp"
    tmp.write_text(json.dumps({k: v for k, v in rep.items() if k != "claims"} |
                              {"claims": rep["claims"]}, indent=2))
    tmp.replace(STATE / "truth.json")

    html = ROOM / "truth_report.html"
    try:
        html.write_text(render_html(rep))
    except OSError:                       # read-only install dir — the state copy still landed
        html = STATE / "truth_report.html"
        html.write_text(render_html(rep))

    if a.json:
        print(json.dumps(rep, indent=2))
        return 0

    print(f"TRUTH WATCH — {rep['false_count']} false · {rep['unverified_count']} unverified · "
          f"{rep['confirmed_count']} confirmed  ({rep['checked']} claims)")
    if rep["checked"] == 0:
        # Two different truths, and the difference matters in a tool about false claims:
        # "no config found" was printed even when a config WAS found but described nothing
        # probeable — this tool's own zero-state made a false claim. (Caught in the clean-
        # directory ship test, on the second run after --init.)
        if _CFG_PATH is None:
            print("  nothing was audited: no config found, so this machine makes no claims "
                  "I can read.\n  Run `truth_watch.py --init` and describe what your system "
                  "says about itself.")
        else:
            print(f"  nothing was audited: read {_CFG_PATH.name}, but nothing it names "
                  f"exists on this machine — placeholder values audit nothing.\n  Fill in "
                  f"your system's real claims (see truth_watch.config.example.json).")
    if a.show or rep["false_count"]:
        print("─" * 78)
        for c in rep["claims"]:
            if c["verdict"] == VERDICT_OK and not a.show:
                continue
            mark = {"FALSE": "✗", "UNVERIFIED": "?", "CONFIRMED": "✓"}[c["verdict"]]
            print(f" {mark} {c['claim']}")
            print(f"     {c['source']} — {c['evidence']}")
            if c.get("fix"):
                print(f"     → FIX: {c['fix']}")
    print(f"\n report → {html}")
    print(f" state → {STATE / 'truth.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
