# How to work a finding

*Written after taking four findings from red to fixed in one sitting. This is the method that
actually worked, including the two places it nearly went wrong.*

---

## First: what the three verdicts mean

| | What it means | Is it a to-do? |
|---|---|---|
| **✗ FALSE** | The system says something that is not true. | **Yes.** |
| **? UNVERIFIED** | The tool could not probe it and refuses to guess. | **No.** This is the tool being honest. |
| **✓ CONFIRMED** | Probed and true. Never printed — green is silent. | No. |

**Unverified is not a backlog.** A typical clean board still carries a few: a config block that
is read directly by its consumer rather than resolved through the model socket, or a model that
loads on demand so it isn't resident to check. Nothing is broken in either case. A tool that
said CONFIRMED there would be guessing, and guessing is how you get a watchdog nobody believes.

---

## The five steps

### 1. Read the EVIDENCE line, not the claim
The claim says what is wrong. The evidence says *why it concluded that* — and about half the time
the evidence tells you it isn't a fault. The `→ FIX:` line under a finding names the next action.

### 2. Ask: is this a fault, or a DECISION?
A daemon that is off because you killed it is not a break. The tool already knows the
difference when you tell it: **`launchctl disable` marks a decision**, and a disabled job stops
being reported as broken. If something is off on purpose, say so in the system's own language.

### 3. Ask: is the WATCHDOG wrong?
This matters more than the finding. Truth Watch once flagged a launcher for naming an app that
isn't installed — but the same file *guards* that path and prints "not installed — falling back."
Correct code, flagged as a break. **Fixing a false positive is worth more than fixing a real
finding**, because a watchdog that cries wolf gets ignored, and then the real one is missed.

### 4. REPRODUCE before fixing
One daemon exited 2. Run by hand: worked fine. Run under launchd's own environment
(`env -i PATH=/usr/bin:/bin HOME=$HOME <interp> <script>`): failed. The error said `Errno 1`,
which reads like "missing" and is actually **EPERM — macOS TCC**. The real cause was the
interpreter: Apple's `/usr/bin/python3` cannot read the Desktop under launchd; the working
daemons all used a Homebrew python with Full Disk Access. **You cannot fix what you haven't
reproduced.**

### 5. Fix the ROOT, then verify by RUNNING
One witness feed was 48-of-50 identical lines. The tempting fix is to dedupe where you read it.
That fails, because each line carries a fresh timestamp so nothing is ever byte-identical. The
real fix was at the writer: **emit on change, not on run.** Then verify — run the writer three
times and confirm it appends at most once. Run the audit three times and confirm the counts are
identical.

---

## The traps, both of which nearly caught us

**Do not prove a file is dead by grepping its name.** Grepping for `serve.py` returned **15,318
"references"** because it matched the word "serve" everywhere. Absence of evidence is not
evidence of absence — a reviewer once refused to delete three files on exactly this reasoning
and was right to.

**Check reachability before chasing a big number.** "69 stale paths across 48 files" reads like
an emergency. Investigated: all the owning files were research scripts, one-off mockups and an
unused ML stack, **none installed in any launchd job**, stale for six weeks with nothing
observed to fail. That is debt to schedule, not a fault to chase — and the finding now says so
itself.

---

## The one-line version

**Reproduce it, decide whether it is a fault or a decision, suspect the watchdog first, fix the
writer not the reader, and verify by running it three times.**

Green is silent. Evidence never inference. Unprobeable is UNVERIFIED, never CONFIRMED.
