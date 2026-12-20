# firewatcher: progress

Open work lives here and nowhere else (RULES, "Long work: the progress file"). Edit rows in place, in the commit that changes the work.

## Goal
- 2026-11-05, for every cas tool: "we improve the cas scripts iteratively. feel free to add scope / tasks if when doing some work, you noticed some other thing that can be improved with cas scripts." (the user; no goal for this repo alone is written in the repo)

## Open work

### Full gates passed, waiting for a cas-toolbox roll-up to pin them
Each row closes when a roll-up pins its version (cas/CLAUDE.md, the Monday roll-up's gate; cas-toolbox 2026.51.1 pins 1.75). Their records: docs/progress/firewatcher-gates.md.
- **1.76's full gate.** State: passed 2026-12-14 at first runs, no RERUN or FAILED line, the issue's reproduction on the EL7 VM's systemd 219 included. Master's CI for its push (run 49440499236) is green in all five jobs at the first attempt. A roll-up may pin 1.76.
- **1.77's full gate.** State: passed 2026-12-14 at first runs, no RERUN or FAILED line. Master's CI for its push (run 49463415223) is green at the first attempt. A roll-up may pin 1.77.
- **1.78's full gate.** State: passed 2026-12-15 at first runs, no RERUN or FAILED line, a real install on the EL7 VM's systemd 219 included. Master's CI for its push (run 49488683576) and for the docs push after it (run 49494445574) are green at the first attempt. A roll-up may pin 1.78.
- **1.79's full gate.** State: passed 2026-12-15 at first runs, no RERUN or FAILED line, a real run in a PID namespace on systemd 219 included. Master's CI for its push (run 49568755586) is green at the first attempt. A roll-up may pin 1.79.
- **1.80's full gate.** State: passed 2026-12-15 at first runs, no RERUN or FAILED line, a real unit on systemd 219 included. Master's CI for its push (run 49607583162) is green at the first attempt. A roll-up may pin 1.80.
- **1.81's full gate.** State: passed 2026-12-15 at first runs, no RERUN or FAILED line, real units on systemd 219 included. Master's CI for its push (run 49685341759) is green at the first attempt. A roll-up may pin 1.81.

### Standing rows
- **Deferred work** is in `docs/limitations.md` (entries of kind "deferred"); each names when it is revisited. From 1.81 the file holds known limitations only and no deferral.

## Standing decisions
The user's rulings on how the cas repos are worked, one line each; a line changes only on the user's word. The cas monorepo's CLAUDE.md holds the same list, with how to reach the test machines.
- Deferrals (2026-11-05): "please do not ask me about features you think should defer to next version anymore. instead, note them down and after getting the current version done, start the next version right away. only ask me to approve things that are going into limitations that we do not have plans to fix it any time soon."
- The release gate (2026-11-09): "releasing a new version gate is only if it does not make an existing issue worse. even if the fix does not completely resolve the problem, if it makes the result more tolerable, we shall not gate it for release because there are still issues."
- Review before upload (2026-10-18): "commit and push is fine but when packaging, please follow the rule that need a code review before uvpack / upload to pypi".
- A test that passed only on a rerun (2026-11-06, "Green with a warning (Recommended)"): CI stays green with a warning, and "Before any upload, every such test still needs a written cause either way."
- Release pushes (2026-11-10, "Release OK covers it (Recommended)"): an OK for a release covers its push of main, the version tag and the GitHub release.
- Tests (2026-11-12, "Core per release, full at roll-up (Recommended)"): CI's own command on Python 3.14 and 3.11 in Docker before each release; the full gate (every Python in CI, macOS, EL7 on Python 3.11) before a Monday roll-up pin moves.
- CentOS 7 (2026-11-04): "for centos 7, which is already EOL, we only target all the last packages released for it. this also includes EPEL which is also in archive right now."
- EL8 (2026-11-05): "yes rocky 8 it is. let's also only test on them when you think test on real kernel is needed."
- macOS (2026-11-11): tests run on the user's own always-on Mac, as a standard user made for them, never with sudo.

## Questions waiting for the user
- Decided, answered and withdrawn questions, and the Calls to confirm of 1.70 to 1.74, are in docs/progress/questions-decided.md (moved there word for word on 2026-12-19). The one open question is the systemd report, below.
- **Calls to confirm from 1.81 (released 2026-12-15, told to the user 2026-12-16; no answer needed unless you would reverse one):** your pick for U477 read "about 10 lines fewer than today's rule (cas's estimate)": the design commit was 17 lines fewer than 1.80, and the release is 17 lines more than 1.80, from chief's decisions C844 (the unit's name in the stream's header) and C845 (the send buffer) and the review rounds.
- **Calls to confirm from 1.78 (released 2026-12-14; no answer needed unless you would reverse one):** (1) your answer of 2026-11-30 on the put-back ("Put back only an old unit that names nothing but --config (one 1.74 or 1.75 wrote)") now also covers the unit 1.78 itself writes, a Python (a program named `python*`, `pypy*` or `platform-python*`) and the file it runs, which names no setting; a hand-written unit with a pattern path is still not put back (the main session's reading; chief's C769 covers a unit under another interpreter's name). (2) R1 (an identifier the writer chooses) is unchanged: the main session ruled it Not an issue (a writer that sets `firewatcher` hides only its own lines). (3) Where `sys.executable` is empty (`env -i python3 FILE`), the unit names the executable the kernel ran, a resolved path (`/usr/bin/python3.12`, not `python3`), the step back's design answer after three reviews found faults in that state. (4) The main session first ruled the container case (a host process with firewatcher's PID number) Not an issue on a wrong premise; it is the 1.79 deferral.
- **Post an upstream report to systemd: journalctl's `--follow` sometimes leaves the last entry of a burst unprinted until the journal changes again?** (Written 2026-11-25 by the main session, from the 1.71 build.) Seen with journalctl 257 reading a journal written by systemd-journal-remote: 1 in 2,400 bursts of 40 entries, without firewatcher; not tested with journald itself. firewatcher's own test now writes one more entry every 2 s until the burst is read, so nothing in firewatcher waits on it. The draft is in the main session's notes (the 1.71 builder's hand-back). Options: **don't post it until it is shown with journald (recommended)** / post it as drafted. Since then (1.72's design check, 2026-11-25): not reproduced at all, 0 misses in 44,400 bursts with journald writing and 0 in 47,400 with journal-remote, 7,200 of them the 1.71 build's own script, so there is no reproducer to send. Waits on it: nothing. Posting outside is your word.

## Closed
- Closed rows, one line each, newest first: docs/progress-closed.md.
