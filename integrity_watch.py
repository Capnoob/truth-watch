#!/usr/bin/env python3
"""integrity_watch — do the machine's own wires still connect?

Check #2: Claude hook integrity. Every hook command in ~/.claude/settings.json (and
settings.local.json), plus statusLine/apiKeyHelper: interpreter resolves, the script it
names EXISTS and PARSES (ast.parse for .py, bash -n for shell), the command string itself
is valid shell, and auxiliary paths (log redirects) have living parent folders.

Check #1: launchd reference integrity. Every plist in ~/Library/LaunchAgents whose label
matches your configured prefixes gets its references RESOLVED, not assumed:

  · ProgramArguments[0] (the interpreter/program) — exists + executable?
  · the script it runs (incl. relative-to-WorkingDirectory and `-c` command strings) — exists?
  · WorkingDirectory — exists? (launchd refuses to spawn if not)
  · StandardOutPath / StandardErrorPath — can launchd even write the log (parent dir exists)?
  · WatchPaths — do the watched folders still exist?
  · loaded state + PID + last exit status (launchctl list)
  · error-log tail — ENOENT / traceback / "can't open file" evidence, dated against the
    plist's own mtime so a pre-fix error is called STALE, not a live break

Every finding prints with EVIDENCE (a path, an exit code, the actual log line) — never a vibe.
For a missing file it searches likely roots for the same basename and proposes the one-line fix.

Read-only. Reports the fix; never applies it. Pure stdlib. No network. Never enters the
folders you list in `never_enter` — a privacy boundary the search honors even when hunting
for a moved file.

CONFIG (shared with truth_watch.py): $TRUTH_WATCH_CONFIG → ./truth_watch.config.json →
~/.config/truth-watch/config.json. Keys this tool reads: `launchd_prefixes` (which jobs are
YOURS — without it, check #1 audits nothing), `search_roots` (where a moved file is hunted),
`never_enter`. Check #2 (Claude hooks) needs no config: it audits ~/.claude/settings.json if
present, on any machine.

Usage:  python3 integrity_watch.py [--report /path/to/report.html]
Output: append-only lines on stdout + a legible HTML report (default: alongside this script).
Exit:   0 all green · 1 warnings · 2 any red
"""
import argparse
import ast
import html
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HOME = Path.home()
AGENTS_DIR = HOME / "Library/LaunchAgents"


def _find_config():
    env = os.environ.get("TRUTH_WATCH_CONFIG")
    for cand in ([Path(env)] if env else []) + [Path.cwd() / "truth_watch.config.json",
                                                HOME / ".config" / "truth-watch" / "config.json"]:
        if cand and cand.is_file():
            return cand
    return None


_CFG_PATH = _find_config()
try:
    CFG = json.loads(_CFG_PATH.read_text()) if _CFG_PATH else {}
except Exception as _e:
    print(f"integrity_watch: config at {_CFG_PATH} does not parse ({_e}) — running with none",
          file=sys.stderr)
    CFG = {}


def _expand(v):
    return Path(os.path.expandvars(v)).expanduser()


# Which launchd jobs are YOURS. No prefixes configured = check #1 audits nothing — on a
# machine this tool knows nothing about, someone else's software is not a claim of yours.
OWNED_PREFIXES = tuple(CFG.get("launchd_prefixes", []))
NEVER_ENTER = [_expand(p) for p in CFG.get("never_enter", [])]   # privacy: never searched
SEARCH_ROOTS = [_expand(p) for p in CFG.get("search_roots", ["~"])]
SEARCH_PRUNE = {".git", "node_modules", "__pycache__", ".Trash", ".venv", "venv",
                ".npm", ".cache"}
NOW = time.time()

INTERP_RE = re.compile(r"^(python[\d.]*|bash|sh|zsh|dash|ksh|perl|ruby|node|osascript)$")
LAUNCHD_PATH = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]   # launchd's PATH, not your shell's
ERROR_RE = re.compile(
    r"No such file or directory|ENOENT|\[Errno 2\]|Traceback \(most recent call last"
    r"|ModuleNotFoundError|ImportError: |command not found|can't open file"
    r"|Operation not permitted", re.I)
TAIL_BYTES = 8192
TAIL_LINES = 60

WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]  # launchd: 0 and 7 = Sunday


# ── helpers ──────────────────────────────────────────────────────────────────

def humanize_secs(n):
    if n % 3600 == 0:
        return f"every {n // 3600} h"
    if n % 60 == 0:
        return f"every {n // 60} min"
    return f"every {n} s"


def schedule_text(p):
    bits = []
    if p.get("KeepAlive"):
        bits.append("kept alive")
    if p.get("RunAtLoad"):
        bits.append("runs at load")
    if "StartInterval" in p:
        bits.append(humanize_secs(int(p["StartInterval"])))
    cal = p.get("StartCalendarInterval")
    if cal:
        for c in (cal if isinstance(cal, list) else [cal]):
            wd = WEEKDAYS[c["Weekday"]] + " " if "Weekday" in c else "daily "
            bits.append(f"{wd}{c.get('Hour', 0):02d}:{c.get('Minute', 0):02d}")
    if "WatchPaths" in p:
        bits.append("on path change")
    return " · ".join(bits) or "no trigger configured"


def age_text(path):
    try:
        h = (NOW - Path(path).stat().st_mtime) / 3600
    except OSError:
        return "unreadable"
    if h < 1:
        return f"{h * 60:.0f} min ago"
    if h < 48:
        return f"{h:.1f} h ago"
    return f"{h / 24:.0f} days ago"


def fresh_window(p):
    """How recent an error must be to count as LIVE, from the job's own cadence:
    interval jobs ≈ 2 cycles (2h floor) · daily 26h · weekly 8d · daemons/at-load 24h."""
    if "StartInterval" in p or "StartCalendarInterval" in p:
        w = [7200]
        if "StartInterval" in p:
            w.append(2 * int(p["StartInterval"]))
        cal = p.get("StartCalendarInterval")
        if cal:
            cals = cal if isinstance(cal, list) else [cal]
            w.append(max(8 * 86400 if "Weekday" in c else 26 * 3600 for c in cals))
        return max(w)
    return 86400


def tail_of(path):
    """Last lines of a log file → (lines, mtime) — read-only, bounded.
    Regular files only: open() on a FIFO would block this tool forever."""
    try:
        p = Path(path)
        if not p.is_file():
            return [], None
        size = p.stat().st_size
        with open(p, "rb") as f:
            f.seek(max(0, size - TAIL_BYTES))
            text = f.read().decode("utf-8", errors="replace")
        return text.splitlines()[-TAIL_LINES:], p.stat().st_mtime
    except OSError:
        return [], None


def find_moved(basename, limit=4):
    """A missing file's basename hunted across the likely roots — the rename-drift finder.
    Never descends into a `never_enter` folder: a privacy boundary, not an optimization."""
    hits, seen = [], 0
    for root in SEARCH_ROOTS:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames
                           if d not in SEARCH_PRUNE
                           and not d.startswith((".venv", "venv-"))
                           and Path(dirpath, d) not in NEVER_ENTER]
            seen += 1
            if seen > 60000:
                return hits
            if basename in filenames or basename in dirnames:
                hits.append(str(Path(dirpath, basename)))
                if len(hits) >= limit:
                    return hits
    return hits


def launchctl_map():
    """label → (pid|None, last_exit|None). Evidence from `launchctl list`, read-only."""
    out = {}
    try:
        r = subprocess.run(["launchctl", "list"], capture_output=True, text=True, timeout=15)
        for line in r.stdout.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) != 3:
                continue
            pid, status, label = parts
            out[label] = (int(pid) if pid.strip().isdigit() else None,
                          int(status) if status.strip().lstrip("-").isdigit() else None)
    except Exception:
        pass
    return out


def paths_in_command_string(s):
    """Absolute (and ~/) paths inside a `-c` shell string. Quoted first so paths with
    spaces survive; bare tokens only if not a fragment of a quoted path."""
    quoted = [m.group(1) or m.group(2)
              for m in re.finditer(r'"(/[^"]+)"|\'(/[^\']+)\'', s)]
    found = list(quoted)
    for tok in re.split(r"\s+", s):
        tok = tok.strip("\"';)(&|")
        if tok.startswith("~/"):
            tok = str(HOME / tok[2:])
        if tok.startswith("/") and len(tok) > 1 and not any(q.startswith(tok) for q in quoted):
            found.append(tok)
    seen, out = set(), []
    for p in found:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


# ── the check itself ─────────────────────────────────────────────────────────

class Job:
    def __init__(self, plist_path):
        self.plist = plist_path
        self.label = plist_path.stem
        self.script = None   # the resolved script the job runs, once known
        self.wires = []      # (mark, kind, detail)      — every reference, resolved
        self.findings = []   # (level, text, fix|None)   — WARN/FAIL only
        self.tail_hits = []  # matched error-log lines
        self.tail_note = ""
        self.schedule = ""
        self.runtime = ""

    def wire(self, ok, kind, detail):
        self.wires.append(("ok" if ok else "broken", kind, detail))

    def warn(self, text, fix=None):
        self.findings.append(("WARN", text, fix))

    def fail(self, text, fix=None):
        self.findings.append(("FAIL", text, fix))

    @property
    def status(self):
        levels = [f[0] for f in self.findings]
        return "FAIL" if "FAIL" in levels else ("WARN" if "WARN" in levels else "PASS")


def tail_overlap(missing, candidate):
    """How many trailing path components two paths share — a rename moves a subtree
    intact, so the true new home keeps the longest tail of the dead reference."""
    s = 0
    for a, b in zip(reversed(Path(missing).parts), reversed(Path(candidate).parts)):
        if a != b:
            break
        s += 1
    return s


def suggest_move_fix(job, missing, what, inside=None, after=None):
    """One-line fix for a gone path. `inside` = the file that holds the reference when it
    is NOT the plist itself (the script-internal class: the plist resolves, the script's guts don't).
    `after` = how the fix takes effect (defaults per surface)."""
    hits = [h for h in find_moved(Path(missing).name, limit=6) if h != missing]
    hits.sort(key=lambda h: tail_overlap(missing, h), reverse=True)
    if len(hits) > 1 and tail_overlap(missing, hits[0]) > tail_overlap(missing, hits[1]):
        hits = hits[:1]   # one candidate clearly keeps the dead path's tail — that's the move
    if len(hits) == 1:
        if inside:
            return (f"likely moved → {hits[0]}  ·  edit {inside}: replace '{missing}' with it "
                    f"({after or 'no reload needed — the next run reads the fixed file'})")
        return (f"likely moved → {hits[0]}  ·  edit {job.plist.name}: replace the old path, "
                f"then launchctl bootout gui/$UID/{job.label} && "
                f"launchctl bootstrap gui/$UID ~/Library/LaunchAgents/{job.plist.name}")
    if hits:
        return (f"{len(hits)} same-name candidates: " + " · ".join(hits)
                + f" — repoint {inside or job.plist.name} at the right one")
    return (f"nothing named {Path(missing).name} found in the likely roots — the {what} may be "
            f"gone for real; retire the job or rebuild the target")


def check_job(plist_path, lmap):
    job = Job(plist_path)
    try:
        with open(plist_path, "rb") as f:
            p = plistlib.load(f)
    except Exception as e:
        job.fail(f"plist does not parse: {e}", f"plutil -lint {plist_path}")
        return job

    job.label = p.get("Label", plist_path.stem)
    job.schedule = schedule_text(p)
    wd = p.get("WorkingDirectory")
    args = p.get("ProgramArguments") or ([p["Program"]] if "Program" in p else [])
    if isinstance(args, str):        # hand-edited plists: a string here would iterate chars
        args = [args]

    # 1 · the program — honor the Program key (argv[0] is cosmetic when it's set), unwrap
    #     env/nice/caffeinate/nohup/arch, and resolve bare names the way LAUNCHD does
    #     (its own minimal PATH — /usr/bin first, the CLT-shim / TCC-EPERM class)
    if "Program" in p:
        head, argv = p["Program"], args[1:]
    elif args:
        head, argv = args[0], args[1:]
    else:
        head, argv = None, []
        job.fail("no Program/ProgramArguments — the job runs nothing")

    WRAPPERS = {"env", "caffeinate", "nohup", "nice", "arch"}
    while head is not None and Path(head).name in WRAPPERS:
        wname = Path(head).name
        if head.startswith("/"):
            okw = Path(head).is_file() and os.access(head, os.X_OK)
            job.wire(okw, "wrapper", head)
            if not okw:
                job.fail(f"wrapper missing or not executable: {head}")
        j = 0
        while j < len(argv) and (argv[j].startswith("-")
                                 or (wname == "env" and re.match(r"^\w+=", argv[j]))):
            if wname == "nice" and argv[j] == "-n":
                j += 1                                  # skip -n's numeric value too
            j += 1
        head, argv = (argv[j], argv[j + 1:]) if j < len(argv) else (None, [])
        if head is None:
            job.fail("wrapper chain ends with no program — the job runs nothing")

    interp_name = Path(head).name if head else ""
    if head:
        if head.startswith("~"):
            job.wire(False, "program", head)
            job.fail(f"program path uses ~ — launchd does not expand it: {head}",
                     f"write the absolute path in {job.plist.name}")
        elif head.startswith("/"):
            hp = Path(head)
            ok = hp.is_file() and os.access(hp, os.X_OK)
            job.wire(ok, "program", head)
            if not ok:
                fix = (f"the venv is gone — rebuild it, or repoint {job.plist.name} at "
                       f"/opt/homebrew/bin/python3" if "venv" in head
                       else (suggest_move_fix(job, head, "program") if not hp.exists()
                             else f"chmod +x '{head}'"))
                job.fail(f"program missing or not executable: {head}", fix)
        else:
            hit = next((str(Path(d, head)) for d in LAUNCHD_PATH
                        if Path(d, head).is_file()), None)
            job.wire(bool(hit), "program", f"{head} (bare name → launchd PATH → {hit or 'NOT FOUND'})")
            if hit:
                job.warn(f"bare program name '{head}' — launchd resolves it via its own minimal "
                         f"PATH to {hit}, NOT your shell's (often the CLT shim — the TCC class)",
                         f"write an absolute path in {job.plist.name}")
            else:
                job.fail(f"bare program name '{head}' not on launchd's PATH "
                         f"(/usr/bin:/bin:/usr/sbin:/sbin) — the job cannot spawn",
                         f"write an absolute path in {job.plist.name}")

    # 2 · the script / module / -c string, then EVERY remaining path-looking arg —
    #     for direct binaries too, not just interpreters
    consumed = 0
    if head and INTERP_RE.match(interp_name):
        i, script = 0, None
        while i < len(argv):
            a = argv[i]
            if a == "-m":
                mod = argv[i + 1] if i + 1 < len(argv) else "?"
                job.wire(True, "module", f"-m {mod} (import, not a path — not path-checked)")
                i += 2
                break
            if a == "-c" or (interp_name in PARSE_AS_SH
                             and re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a)):
                cmd = argv[i + 1] if i + 1 < len(argv) else ""
                for cp in paths_in_command_string(cmd):
                    ok = Path(cp).exists()
                    job.wire(ok, "path in -c", cp)
                    if not ok:
                        job.fail(f"-c command references a missing path: {cp}",
                                 suggest_move_fix(job, cp, "referenced file"))
                i += 2
                break
            if a.startswith("-"):
                i += 1
                continue
            script = a
            i += 1
            break
        consumed = i
        if script is not None:
            if script.startswith("~"):
                job.wire(False, "script", script)
                job.fail(f"script path uses ~ — launchd does not expand it: {script}",
                         f"write the absolute path in {job.plist.name}")
            else:
                spath = Path(script)
                if not spath.is_absolute():
                    if wd:
                        spath = Path(wd) / script
                    else:
                        job.wire(False, "script", script)
                        job.fail(f"relative script '{script}' with no WorkingDirectory — "
                                 f"launchd runs from / and will not find it",
                                 f"use an absolute path or add WorkingDirectory in {job.plist.name}")
                        spath = None
                if spath is not None:
                    if spath.is_file():
                        job.wire(True, "script", str(spath))
                        job.script = str(spath)
                    else:
                        job.wire(False, "script", str(spath))
                        job.fail(f"script missing: {spath}",
                                 suggest_move_fix(job, str(spath), "script"))
    # trailing/remaining args that name paths (folder moved ⇒ red; file-only absent ⇒ note)
    for a in argv[consumed:]:
        if a.startswith("~"):
            job.wire(False, "arg path", a)
            job.fail(f"argument uses ~ — launchd does not expand it: {a}",
                     f"write the absolute path in {job.plist.name}")
        elif a.startswith("/"):
            ap = Path(a)
            if ap.exists():
                job.wire(True, "arg path", a)
            elif not ap.parent.exists():
                job.wire(False, "arg path", a)
                job.fail(f"argument path's folder is gone: {a}",
                         suggest_move_fix(job, a, "argument target"))
            else:
                job.wire(True, "arg path", f"{a} (absent, folder exists — may be created at runtime)")

    # 3 · WorkingDirectory (launchd refuses to spawn into a missing one)
    if wd:
        ok = Path(wd).is_dir()
        job.wire(ok, "working dir", wd)
        if not ok:
            job.fail(f"WorkingDirectory is gone: {wd} — launchd cannot spawn this job",
                     suggest_move_fix(job, wd, "working directory"))

    # 4 · WatchPaths (a moved watched folder = a trigger that never fires)
    wps = p.get("WatchPaths") or []
    for wp in ([wps] if isinstance(wps, str) else wps):
        ok = Path(wp).exists()
        job.wire(ok, "watch path", wp)
        if not ok:
            job.fail(f"WatchPaths target is gone: {wp} — the trigger will never fire",
                     suggest_move_fix(job, wp, "watched folder"))

    # 5 · log paths — can launchd even write them?
    err_log, out_log = p.get("StandardErrorPath"), p.get("StandardOutPath")
    for kind, lp in (("stderr log", err_log), ("stdout log", out_log)):
        if not lp:
            continue
        parent = Path(lp).parent
        if parent.is_dir():
            job.wire(True, kind, f"{lp} ({age_text(lp) if Path(lp).exists() else 'not written yet'})")
        else:
            job.wire(False, kind, lp)
            job.fail(f"{kind} folder is gone: {parent} — output vanishes, failures go invisible",
                     f"mkdir -p '{parent}'  (or repoint {kind} in {job.plist.name})")
    if not err_log and not out_log:
        job.warn("no StandardOutPath/StandardErrorPath — this job can die with no trace",
                 f"add a StandardErrorPath to {job.plist.name} (e.g. ~/Library/Logs/{job.label.split('.')[-1]}.log)")

    # 6 · loaded state + last exit (launchctl evidence)
    pid = None
    if job.label in lmap:
        pid, status = lmap[job.label]
        if pid:
            job.runtime = f"loaded · running (pid {pid})"
        elif status is not None and status > 0:
            job.runtime = f"loaded · last run exited {status}"
            job.fail(f"last run exited {status} — the job is failing",
                     f"run it by hand and read the log: "
                     f"'{args[0] if args else '?'}' {' '.join(chr(39) + a + chr(39) for a in args[1:3])} ; "
                     f"then tail '{err_log or out_log or '(no log configured)'}'")
        elif status is not None and status < 0:
            job.runtime = f"loaded · last run ended by signal {-status}"
            job.warn(f"last run was killed by signal {-status} (manual stop or a supervisor) — "
                     "fine if intentional")
        else:
            job.runtime = "loaded · idle, last exit 0"
            if p.get("KeepAlive") and not pid:
                job.warn("KeepAlive is set but nothing is running — launchd should be respawning it",
                         f"launchctl kickstart gui/$UID/{job.label}")
    else:
        job.runtime = "NOT loaded"
        job.warn("plist on disk but not loaded — this job will never run",
                 f"launchctl bootstrap gui/$UID ~/Library/LaunchAgents/{job.plist.name}  "
                 "(or delete the plist if retired)")

    # 7 · error-log tail — actual evidence, dated against the plist's last edit
    #     AND the job's own cadence (an error 150 clean cycles ago is history, not a break)
    scanned = set()
    plist_mtime = plist_path.stat().st_mtime
    window = fresh_window(p)
    for lp in (err_log, out_log):
        if not lp or lp in scanned:
            continue
        scanned.add(lp)
        lines, log_mtime = tail_of(lp)
        idx = [i for i, ln in enumerate(lines) if ERROR_RE.search(ln)]
        if not idx:
            continue
        hits = [lines[i].strip() for i in idx]
        job.tail_hits = hits[-5:]
        recovered = (pid is not None
                     and any(ln.strip() and not ERROR_RE.search(ln) for ln in lines[idx[-1] + 1:]))
        if log_mtime and log_mtime >= plist_mtime and (NOW - log_mtime) <= window and not recovered:
            job.fail(f"error evidence in {Path(lp).name} tail, written {age_text(lp)} — "
                     f"within the job's own cadence and after the plist's last edit: a LIVE break",
                     "read the evidence lines below; the failing reference is named in them")
            # name the exact broken reference from inside the log (script-internal wires
            # the plist can't show — the script-internal class); catches python's quoted paths AND
            # bash's unquoted "prog: /path: Operation not permitted" format
            refs = []
            for ln in hits:
                refs += re.findall(r"'(/[^']+)'", ln)
                refs += re.findall(r":\s(/[^:]+):\s*(?:Operation not permitted|No such file)", ln)
            for ref in dict.fromkeys(refs):
                if not Path(ref).exists():
                    job.wire(False, "path named in log", ref)
                    job.fail(f"the log names a gone path: {ref} — a reference INSIDE the "
                             f"script (the plist's own paths resolve)",
                             suggest_move_fix(job, ref, "script-internal reference",
                                              inside=job.script))
                elif any("Operation not permitted" in ln for ln in hits if ref in ln):
                    job.wire(False, "path named in log", f"{ref} (exists, but read DENIED)")
                    job.fail(f"{Path(ref).name} exists but {args[0] if args else 'the program'} "
                             f"is denied reading it under launchd — the TCC class: a SYSTEM "
                             f"interpreter (/bin/*, /usr/bin/*) touching a Desktop/Documents "
                             f"script has no Full Disk Access",
                             f"either run it via an FDA-granted interpreter (the homebrew ones "
                             f"the green jobs use), or move the script out of Desktop/Documents "
                             f"(e.g. into ~/Library/Application Support/<your app>/), or grant "
                             f"FDA to '{args[0] if args else '?'}'")
        elif recovered:
            job.tail_note = (f"errors in {Path(lp).name} tail but healthy output follows and the "
                             f"process is alive (pid {pid}) — transient, recovered")
        else:
            job.tail_note = (f"stale errors in {Path(lp).name} tail (last written {age_text(lp)}) — "
                             f"predates the last plist edit or many clean cycles since; "
                             f"history, not a live break")
    return job


# ── check #2 · Claude hooks (settings.json wires) ────────────────────────────

SETTINGS_FILES = [HOME / ".claude/settings.json", HOME / ".claude/settings.local.json"]
PARSE_AS_PY = re.compile(r"^python[\d.]*$")
PARSE_AS_SH = {"bash", "sh", "zsh", "dash", "ksh"}


def parse_check(script, interp_name):
    """Does the referenced script PARSE? ast for python, `bash -n` for shell.
    Returns (ok|None, evidence) — None = no parser for this file type (existence only)."""
    sp = Path(script)
    if PARSE_AS_PY.match(interp_name) or sp.suffix == ".py":
        try:
            ast.parse(sp.read_text(encoding="utf-8", errors="replace"), filename=str(sp))
            return True, "parses clean (ast)"
        except SyntaxError as e:
            return False, f"SyntaxError line {e.lineno}: {e.msg}"
        except OSError as e:
            return False, f"unreadable: {e}"
    if interp_name in PARSE_AS_SH or sp.suffix in (".sh", ".command", ".zsh"):
        try:
            r = subprocess.run(["bash", "-n", str(sp)], capture_output=True, text=True, timeout=10)
            return (True, "bash -n clean") if r.returncode == 0 else \
                   (False, f"bash -n: {(r.stderr or '').strip().splitlines()[-1][:160]}")
        except Exception as e:
            return False, f"bash -n failed to run: {e}"
    return None, "no parser for this type — existence only"


def safely(build, fallback_label, src):
    """One pathological input must never kill the whole report — contain, confess, continue."""
    try:
        return build()
    except Exception as e:
        j = Job(Path(src))
        j.label = fallback_label
        j.fail(f"integrity_watch itself crashed checking this: {e!r}",
               "a watch bug — please file an issue with this line")
        return j


def check_command_item(name, when, cmd, src_file):
    """One hook/statusLine command → a Job-shaped item with every wire resolved."""
    item = Job(src_file)
    item.label = name
    item.schedule = when
    verdicts = []

    # the command string itself must be valid shell (quote-rot in settings.json)
    try:
        toks = shlex.split(cmd)
    except ValueError as e:
        item.fail(f"command string is broken shell ({e}): {cmd[:120]}",
                  f"fix the quoting of this command in {src_file.name}")
        return item
    try:
        r = subprocess.run(["bash", "-n", "-c", cmd], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            item.fail(f"command string fails bash -n: {(r.stderr or '').strip()[:160]}",
                      f"fix the command syntax in {src_file.name}")
    except Exception:
        pass

    # walk the command like a shell: segments split on && || ; | & — each segment has its
    # own interpreter and its own script; redirect targets get the parent-folder rule
    SEPS = {"&&", "||", ";", "|", "&"}
    REDIR = re.compile(r"^\d*>{1,2}(&\d*)?$")
    INLINE_REDIR = re.compile(r"^\d*>{1,2}(?P<path>/.+)$")

    def check_interp(tok):
        name = Path(tok).name
        if tok.startswith(("/", "~")):
            ip = Path(os.path.expanduser(tok))
            ok = ip.is_file() and os.access(ip, os.X_OK)
            item.wire(ok, "interpreter", tok)
            if not ok:
                item.fail(f"interpreter missing or not executable: {tok}",
                          suggest_move_fix(item, str(ip), "interpreter", inside=src_file.name,
                                           after="hooks re-read at session start"))
        else:
            ok = shutil.which(tok) is not None
            item.wire(ok, "interpreter", f"{tok} ({'on PATH' if ok else 'NOT on PATH'})")
            if not ok:
                item.fail(f"'{tok}' is not on PATH — the hook errors on every fire",
                          f"use an absolute path in {src_file.name}")
        return name

    def check_redirect(tok):
        if not tok.startswith(("/", "~")):
            return
        tp = Path(os.path.expanduser(tok))
        if tp.parent.exists():
            item.wire(True, "redirect", f"{tok} ({'exists' if tp.exists() else 'created at runtime'})")
        else:
            item.wire(False, "redirect", tok)
            item.fail(f"redirect target's folder is gone: {tok} — the output vanishes",
                      suggest_move_fix(item, tok, "redirect target", inside=src_file.name,
                                       after="hooks re-read at session start"))

    k = 0
    while k < len(toks) and re.match(r"^\w+=", toks[k]):
        k += 1
    if k >= len(toks):
        item.fail("empty command", f"remove or fill this hook in {src_file.name}")
        return item
    interp_name = check_interp(toks[k])
    k += 1
    script_seen = False
    expect_out = False
    while k < len(toks):
        tok = toks[k]
        if tok in SEPS:                       # next segment: fresh interpreter, fresh script
            k += 1
            while k < len(toks) and re.match(r"^\w+=", toks[k]):
                k += 1
            if k < len(toks):
                interp_name = check_interp(toks[k])
                script_seen = False
                expect_out = False
                k += 1
            continue
        if expect_out:
            check_redirect(tok)
            expect_out = False
            k += 1
            continue
        if REDIR.match(tok):
            expect_out = "&" not in tok       # 2>&1 has no target token
            k += 1
            continue
        m = INLINE_REDIR.match(tok)
        if m:
            check_redirect(m.group("path"))
            k += 1
            continue
        if tok.startswith(("/", "~")):
            tp = Path(os.path.expanduser(tok))
            if not script_seen:
                script_seen = True
                if tp.is_file():
                    item.wire(True, "script", tok)
                    item.script = str(tp)
                    ok, ev = parse_check(tp, interp_name)
                    verdicts.append(ev)
                    if ok is False:
                        item.wire(False, "parse", ev)
                        item.fail(f"script exists but does not parse — the hook errors on "
                                  f"every fire: {ev}", f"open {tok} at the named line and repair it")
                else:
                    item.wire(False, "script", tok)
                    item.fail(f"script missing: {tok}",
                              suggest_move_fix(item, str(tp), "script", inside=src_file.name,
                                               after="hooks re-read at session start"))
            elif tp.exists():
                item.wire(True, "arg path", tok)
            elif not tp.parent.exists():
                item.wire(False, "arg path", tok)
                item.fail(f"argument path's folder is gone: {tok}",
                          suggest_move_fix(item, tok, "argument target", inside=src_file.name,
                                           after="hooks re-read at session start"))
            else:
                item.wire(True, "arg path", f"{tok} (absent, folder exists — may be created at runtime)")
        k += 1
    item.runtime = " · ".join(verdicts) if verdicts else ("command syntax ok" if not item.findings else "")
    return item


def check_hooks():
    """Every hook + statusLine/apiKeyHelper in the Claude settings files."""
    items = []
    for sf in SETTINGS_FILES:
        if not sf.exists():
            continue
        meta = Job(sf)
        meta.label = f"{sf.name} (the file itself)"
        meta.schedule = "read at session start"
        try:
            d = json.loads(sf.read_text(encoding="utf-8"))
        except Exception as e:
            meta.fail(f"settings file does not parse as JSON: {e} — EVERY hook in it is dead",
                      f"plutil or python3 -m json.tool '{sf}' to find the break")
            items.append(meta)
            continue
        hooks = d.get("hooks") or {}
        n = sum(len(g.get("hooks", [])) for groups in hooks.values() for g in groups)
        extras = [k for k in ("statusLine", "apiKeyHelper") if k in d]
        adirs = (d.get("permissions") or {}).get("additionalDirectories") or []
        meta.wire(True, "json", f"parses · {n} hook command(s) · {' + '.join(extras) or 'no statusLine/apiKeyHelper'}")
        meta.runtime = "valid JSON"
        items.append(meta)

        for event, groups in hooks.items():
            for g in groups:
                matcher = g.get("matcher", "*")
                when = f"on {event}" + (f" ({matcher})" if matcher not in ("*", "") else "")
                if matcher not in ("*", ""):     # harness wildcards — everything else is regex
                    try:
                        re.compile(matcher)
                    except re.error as e:
                        mi = Job(sf)
                        mi.label = f"{event} · matcher"
                        mi.schedule = f"on {event}"
                        mi.wire(False, "matcher", matcher)
                        mi.fail(f"matcher regex does not compile ({e}) — every hook under it "
                                f"NEVER fires, silently", f"fix the matcher string in {sf.name}")
                        items.append(mi)
                for h in g.get("hooks", []):
                    cmd = h.get("command", "")
                    try:
                        toks = shlex.split(cmd) if cmd else []
                    except ValueError:
                        toks = []
                    paths = [t for t in toks if t.startswith(("/", "~")) or t.endswith(".py")]
                    base = next((Path(t).name for t in paths
                                 if not INTERP_RE.match(Path(t).name)),
                                Path(paths[0]).name if paths else None)
                    name = f"{event} · {base or (cmd.split(' ')[0] if cmd.strip() else '(empty)')}"
                    items.append(safely(lambda: check_command_item(name, when, cmd, sf), name, sf))
        if "statusLine" in d and isinstance(d["statusLine"], dict) and d["statusLine"].get("command"):
            items.append(safely(lambda: check_command_item(
                "statusLine", "every prompt render", d["statusLine"]["command"], sf),
                "statusLine", sf))
        if "apiKeyHelper" in d and isinstance(d["apiKeyHelper"], str):
            items.append(safely(lambda: check_command_item(
                "apiKeyHelper", "on auth", d["apiKeyHelper"], sf), "apiKeyHelper", sf))
        for ad in adirs:
            adp = Path(os.path.expanduser(ad))
            if not adp.is_dir():
                meta.wire(False, "additionalDirectory", ad)
                meta.fail(f"permissions.additionalDirectories names a gone folder: {ad}",
                          suggest_move_fix(meta, str(adp), "directory", inside=sf.name,
                                           after="hooks re-read at session start"))
    return items


# ── report ───────────────────────────────────────────────────────────────────

def esc(s):
    return html.escape(str(s), quote=True)


def render_html(sections, inert, foreign, report_path):
    stamp = datetime.now().strftime("%A %Y-%m-%d %H:%M")
    alljobs = [j for _, js in sections for j in js]
    fails = [j for j in alljobs if j.status == "FAIL"]
    warns = [j for j in alljobs if j.status == "WARN"]
    passes = [j for j in alljobs if j.status == "PASS"]
    verdict = (f"{len(fails)} BROKEN WIRE{'S' if len(fails) != 1 else ''}" if fails
               else (f"ALL WIRES CONNECT — {len(warns)} advisory" if warns
                     else "ALL WIRES CONNECT"))
    vclass = "red" if fails else ("amber" if warns else "green")

    body = []
    for title, js in sections:
        sf = sum(1 for j in js if j.status == "FAIL")
        sw = sum(1 for j in js if j.status == "WARN")
        body.append(f'<h2 class="section">{esc(title)} <span class="seccount">'
                    f'{len(js) - sf - sw} green · {sw} advisory · {sf} red</span></h2>')
        body.extend(card_html(j) for j in sorted(
            js, key=lambda j: {"FAIL": 0, "WARN": 1, "PASS": 2}[j.status]))
    return finish_html(body, verdict, vclass, len(alljobs), passes, warns, fails,
                       inert, foreign, stamp, report_path)


def card_html(j):
    s = j.status.lower()
    rows = "".join(
        f'<tr><td class="mark {"ok" if m == "ok" else "bad"}">{"✓" if m == "ok" else "✗"}</td>'
        f'<td class="kind">{esc(k)}</td><td class="path">{esc(d)}</td></tr>'
        for m, k, d in j.wires)
    finds = "".join(
        f'<div class="finding {lv.lower()}"><span class="what">{esc(txt)}</span>'
        + (f'<div class="fix"><b>THE FIX →</b> {esc(fix)}</div>' if fix else "")
        + "</div>"
        for lv, txt, fix in j.findings)
    tail = (f'<pre class="tail">{esc(chr(10).join(j.tail_hits))}</pre>' if j.tail_hits else "")
    note = f'<div class="note">{esc(j.tail_note)}</div>' if j.tail_note else ""
    return f"""
<section class="card {s}">
  <header><span class="pill {s}">{j.status}</span>
    <h2>{esc(j.label)}</h2>
    <span class="chip">{esc(j.schedule)}</span><span class="chip">{esc(j.runtime)}</span>
  </header>
  {finds}{tail}{note}
  <table class="wires">{rows}</table>
</section>"""


def finish_html(body, verdict, vclass, total, passes, warns, fails,
                inert, foreign, stamp, report_path):
    inert_html = "".join(f"<li>{esc(s)}</li>" for s in inert)
    foreign_html = "".join(f"<li>{esc(s)}</li>" for s in foreign)
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>System Integrity Watch — the machine's wires</title>
<style>
  :root {{ --bg:#0b0f0c; --card:#111813; --line:#1f2b22; --txt:#c9d6cc; --dim:#7a8a7e;
          --green:#39d353; --red:#f85149; --amber:#d9a62e; }}
  * {{ box-sizing:border-box; margin:0; }}
  body {{ background:var(--bg); color:var(--txt); font:15px/1.55 ui-monospace,Menlo,monospace;
         max-width:1080px; margin:0 auto; padding:32px 20px 60px; }}
  h1 {{ font-size:20px; letter-spacing:.06em; color:#e8f0ea; }}
  .sub {{ color:var(--dim); margin:4px 0 18px; }}
  .verdict {{ font-size:26px; font-weight:700; letter-spacing:.05em; padding:18px 22px;
             border-radius:10px; margin-bottom:14px; border:1px solid var(--line); }}
  .verdict.green {{ color:var(--green); background:#0e1a11; border-color:#1e4428; }}
  .verdict.red   {{ color:var(--red);   background:#1a0e0e; border-color:#5c2020; }}
  .verdict.amber {{ color:var(--amber); background:#1a1608; border-color:#4d3d10; }}
  .counts {{ color:var(--dim); margin-bottom:26px; }}
  .counts b.g {{ color:var(--green); }} .counts b.a {{ color:var(--amber); }} .counts b.r {{ color:var(--red); }}
  h2.section {{ font-size:15px; color:#9fe8ae; letter-spacing:.08em; margin:30px 0 12px;
               border-bottom:1px solid var(--line); padding-bottom:6px; }}
  .seccount {{ color:var(--dim); font-weight:400; font-size:13px; margin-left:8px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--green);
          border-radius:10px; padding:14px 18px; margin-bottom:14px; }}
  .card.fail {{ border-left-color:var(--red); }}
  .card.warn {{ border-left-color:var(--amber); }}
  .card header {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .card h2 {{ font-size:15px; color:#e8f0ea; font-weight:600; }}
  .pill {{ font-size:11px; font-weight:700; padding:2px 9px; border-radius:20px; letter-spacing:.08em; }}
  .pill.pass {{ background:#12351c; color:var(--green); }}
  .pill.fail {{ background:#3d1412; color:var(--red); }}
  .pill.warn {{ background:#3a2e0a; color:var(--amber); }}
  .chip {{ font-size:12px; color:var(--dim); border:1px solid var(--line); border-radius:20px; padding:1px 9px; }}
  .finding {{ margin:10px 0 4px; padding:9px 12px; border-radius:8px; background:#161d18; }}
  .finding.fail {{ background:#20100f; }} .finding.warn {{ background:#201a0b; }}
  .finding .what {{ color:#e8f0ea; }}
  .fix {{ margin-top:6px; color:var(--green); font-size:13.5px; word-break:break-all; }}
  .fix b {{ color:#9fe8ae; }}
  .tail {{ background:#000; border:1px solid var(--line); border-radius:8px; padding:10px 12px;
          margin:8px 0 2px; color:#e0b4b0; font-size:12.5px; overflow-x:auto; }}
  .note {{ color:var(--dim); font-size:13px; margin:8px 0 2px; }}
  table.wires {{ width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }}
  .wires td {{ padding:2px 8px 2px 0; vertical-align:top; }}
  .wires .mark.ok {{ color:var(--green); }} .wires .mark.bad {{ color:var(--red); font-weight:700; }}
  .wires .kind {{ color:var(--dim); white-space:nowrap; }}
  .wires .path {{ color:var(--txt); word-break:break-all; }}
  footer {{ margin-top:34px; color:var(--dim); font-size:13px; border-top:1px solid var(--line); padding-top:16px; }}
  footer ul {{ margin:6px 0 12px 22px; }}
</style></head><body>
<h1>SYSTEM INTEGRITY WATCH · do the wires still connect?</h1>
<p class="sub">Checks #1 launchd jobs + #2 Claude hooks · generated {esc(stamp)} · read-only diagnosis, fixes are proposed, never applied</p>
<div class="verdict {vclass}">{esc(verdict)}</div>
<p class="counts">{total} wires checked — <b class="g">{len(passes)} green</b> · <b class="a">{len(warns)} advisory</b> · <b class="r">{len(fails)} red</b>. Red cards first in each section; every red names the exact broken reference and the one-line fix.</p>
{''.join(body)}
<footer>
  <p>Ours but inert — launchd only loads *.plist, so .bak_* / .disabled files never run:</p><ul>{inert_html or '<li>none</li>'}</ul>
  <p>Third-party jobs on this machine (not ours — out of scope, not checked):</p><ul>{foreign_html or '<li>none</li>'}</ul>
  <p>Coverage: check #1 (launchd jobs matching your configured prefixes) + check #2 (Claude hooks · statusLine · additionalDirectories). Not covered: permission allow-rules, project-level .claude dirs. If you schedule this tool under launchd, its own job should appear above and check itself.</p>
  <p>Generated by integrity_watch.py (truth-watch) · exit 2 = red present, 1 = advisories, 0 = clean</p>
</footer>
</body></html>"""
    report_path.write_text(doc, encoding="utf-8")


# ── main ─────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="launchd reference-integrity check")
    ap.add_argument("--report", default=str(Path(__file__).resolve().parent / "integrity_report.html"))
    a = ap.parse_args()

    if OWNED_PREFIXES and AGENTS_DIR.is_dir():
        plists = sorted(p for p in AGENTS_DIR.glob("*.plist")
                        if p.name.startswith(OWNED_PREFIXES))
        inert = sorted(f.name for f in AGENTS_DIR.iterdir()
                       if f.is_file() and f.name.startswith(OWNED_PREFIXES)
                       and f not in plists)
        foreign = sorted(f.name for f in AGENTS_DIR.iterdir()
                         if f.is_file() and f.name.endswith(".plist")
                         and not f.name.startswith(OWNED_PREFIXES))
    else:
        plists, inert, foreign = [], [], []
        print("integrity_watch: no launchd_prefixes configured — check #1 audits no jobs "
              "(add yours to truth_watch.config.json)", file=sys.stderr)
    lmap = launchctl_map()

    def show(j):
        mark = {"PASS": "✓", "WARN": "⚠", "FAIL": "✗"}[j.status]
        if j.status == "PASS":
            ev = " · ".join(x for x in (j.runtime, j.schedule, j.tail_note) if x)
        else:
            ev = " | ".join(t for _, t, _ in j.findings)
        print(f" {mark} {j.status:<4} {j.label:<36} {ev[:120]}")

    print(f"INTEGRITY WATCH — check #1 · launchd wires · {len(plists)} jobs")
    print("─" * 78)
    jobs = []
    for pl in plists:
        jobs.append(safely(lambda: check_job(pl, lmap), pl.stem, pl))
        show(jobs[-1])

    hook_items = check_hooks()
    print(f"\nINTEGRITY WATCH — check #2 · Claude hooks · {len(hook_items)} wires")
    print("─" * 78)
    for j in hook_items:
        show(j)

    report = Path(a.report)
    report.parent.mkdir(parents=True, exist_ok=True)
    render_html([(f"Check #1 · launchd jobs ({len(jobs)})", jobs),
                 (f"Check #2 · Claude hooks — settings.json ({len(hook_items)})", hook_items)],
                inert, foreign, report)
    everything = jobs + hook_items
    fails = sum(1 for j in everything if j.status == "FAIL")
    warns = sum(1 for j in everything if j.status == "WARN")
    print("─" * 78)
    print(f"  {len(everything) - fails - warns} green · {warns} advisory · {fails} red")
    print(f"  report → {report}")
    raise SystemExit(2 if fails else (1 if warns else 0))


if __name__ == "__main__":
    main()
