# Truth Watch

**Most monitoring asks "is it running?" This asks "is it lying?"**

Truth Watch audits whether a system's *description of itself* is true — not whether the code
runs. Configs that parse, daemons that show `loaded`, docs that point at real paths: all of
that can be green while the story it tells is false. This pair of tools reads what your
machine *says* about itself, probes what is actually *true*, and reports only the
contradictions.

Two siblings, one config:

- **`integrity_watch.py`** catches what is **broken** — a launchd job whose script moved, a
  Claude Code hook that no longer parses, a plist pointing at air. Reference integrity.
- **`truth_watch.py`** catches what is **false** — config that resolves perfectly and is
  simply not true. Claim integrity.

Pure stdlib. Read-only (fixes are proposed, never applied). No network beyond probes of
endpoints you configure. macOS-flavored where it touches launchd; the claim checks are
platform-neutral.

---

## The stories that forced each check to exist

This tool wasn't designed; it accreted around failures. Each check exists because something
passed every conventional monitor while being wrong.

**The phantom model.** A model config said one role runs a local Llama. The model file was on
disk. The config parsed. Health checks passed. Nothing had *ever loaded it* — the role was
pure code and never read the config. Reference checking can't catch this, because every
reference resolves. Only comparing the claim ("this role runs this model") against behavior
("what does the running server say is loaded? what does the code actually import?") finds it.
Three more like it surfaced the same hour: a cleanup record claiming ~17GB deleted while ~26GB
sat on disk, a server advertising an embedder it never loaded, and a status file whose daemon
kept the mtime fresh while the narrative froze a week stale. **Four false claims, one hour,
zero alarms.** That was the day this tool got written.

**The watcher that died reporting a birth.** A desktop widget carried a fleet monitor that
published every agent session's state as JSON. One field — seconds idle — used a sentinel
value (`greatestFiniteMagnitude`) for "transcript not readable yet," which is the state every
*freshly created* session is in. Casting that sentinel to an integer traps. So the monitor
died at the exact moment a new session was born, reporting it — **four crashes in one day,
none noticed**, because the thing that would have noticed was the thing dying. The fix in the
widget was to publish *no number rather than a wrong one* — and that is this tool's design
law, applied to its own output: a count that cannot be sourced is not shown.

**The auditor that lied to itself.** Early on, Truth Watch flagged a model as unreferenced —
correctly. On the next run, the model showed as *referenced*: the reference was **Truth
Watch's own report naming it**. It unflagged, then re-flagged, oscillating every cycle. The
lesson is baked in as a rule: *runtime state is output, never evidence.* The auditor's own
files are excluded from the code index, and a feed-liveness check refuses to grade the
auditor's output.

**The flag on correct code.** A path check flagged a launcher for referencing an app that
isn't installed. But the same file *tests for that app's existence* and prints a fallback —
the code already knew, and was handling it honestly. The check had to be taught the
difference between **a fault and a decision**: a *guarded* stale path is a feature that is
off, degrading correctly; an *unguarded* one is broken wiring. The same distinction runs
through the launchd checks — `launchctl disable` marks a decision, and a disabled job is
never reported as a break.

---

## The three laws

1. **Green is silent.** A quiet report means the description matches the machine. Confirmed
   claims are never listed; a wall of green is how real reds get ignored.
2. **Evidence, never inference.** Every verdict cites the probe that produced it — a health
   endpoint's answer, a shim's argv record, an exit code, a diff count.
3. **Unprobeable is UNVERIFIED, never CONFIRMED.** The tool is allowed to say "I don't know."
   It is not allowed to guess and sound sure.

A note on what this does *not* prove: a CONFIRMED verdict means every probed predicate held —
it does not mean the claim is attached to the right subject, and it cannot rescue a question
the probes never asked. This catches invention, not misattribution. Treat groundedness as a
floor, never a guarantee.

## What truth_watch checks

| # | Check | The false claim it catches |
|---|-------|---------------------------|
| 1 | Model roles | A configured model nothing loads; an advertised embedder that is never resident |
| 2 | Daemons | `loaded` jobs that are failing; plists installed but never bootstrapped |
| 3 | Ports | An architecture that says a service is up when nothing listens (honoring disables) |
| 4 | Stale bodies | Files whose mtime a daemon keeps fresh while the narrative rots |
| 5 | Orphan models | Multi-GB weights zero live code references |
| 6 | Doc paths | Instructions pointing at directories that no longer exist |
| 7a | Resolver obedience | Config says model A; the resolver everyone calls returns model B |
| 7b | Behavior doors | Config says cloud; the code, instrumented and *run*, opens a local backend — or the reverse: silent spend on a role marked local |
| 7c | Dead code paths | Hardcoded paths in things that *execute* which resolve to nothing — severity by reachability, guarded paths respected |
| 7d | Feed usefulness | A "live" feed writing the same normalized event on a timer — loaded, running, saying nothing |

Check 7b deserves a sentence: it runs your role's real entrypoint in a subprocess with every
backend door instrumented — local imports are recorded then refused (no gigabyte loads), the
cloud CLI is a shim that records its argv and answers instantly (no tokens). What it proves is
the *routing decision*, which is exactly the thing config can lie about. It also knows when it
may have *caused* a fallback (a refused local door pushing `try/except` code down its cloud
branch) and says "not a verdict either way" instead of convicting.

## Quick start

```
python3 truth_watch.py --init     # writes truth_watch.config.json — describe your system
python3 truth_watch.py --print    # audit, write state + html ledger
python3 integrity_watch.py        # launchd + Claude-hook wire check (shares the config)
```

With **no config**, `truth_watch.py` runs, audits nothing, and says so — on a machine it
knows nothing about, the honest report is empty, not invented. `integrity_watch.py` still
audits `~/.claude/settings.json` hooks out of the box if you use Claude Code, because those
wires are self-describing.

Everything machine-specific — code roots, launchd label prefixes, ports, model config,
behavior entrypoints, folders never to enter — lives in the config. The comments in the
generated starter file document every key; `truth_watch.config.example.json` in this repo
shows a filled-in shape.

Outputs: `<state_dir>/truth.json` (machine-readable; `false_count` is designed to drive an
indicator light) and `truth_report.html` (the full ledger — worst first, every finding with
its evidence and a `→ FIX:` next action).

## Working a finding

Read **[HOW TO WORK A FINDING.md](HOW%20TO%20WORK%20A%20FINDING.md)** — the five steps and
the two traps, learned by taking real findings from red to fixed. The short version:
*reproduce it, decide fault-or-decision, suspect the watchdog first, fix the writer not the
reader, verify by running it three times.*

## License

MIT.
