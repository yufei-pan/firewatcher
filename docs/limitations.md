# Limitations

Approved known limitations and deferrals. Reviewers: read this first, and don't raise these again.

### Where firewatcher reads text, it tells its own lines by name
- Kind: known limitation
- What the operator sees: on the journal read through a position file (the default, a first start included), firewatcher
  tells its own entries by their journal fields. Where it reads text instead (`--log-file`, a syslog file, and the journal
  with `--position-file ''`, `--filter-only`, a position file another firewatcher holds, or a journalctl that cannot
  resume), it goes by the identifier: (a) a copy named after another program (`sshd`) takes that program's lines for its
  own and never matches them (on the journal read through a position file, only those of a program of that name which the
  same Python runs); (b) a line with no syslog prefix (a continuation line of a multi-line message, a plain log
  line) that holds `firewatcher-self`, or `NAME[PID]:` for `firewatcher`, `firewatcher.py` or the name it was started
  under, is taken as firewatcher's own, whoever wrote it, and is not matched.
  - However it reads, what it prints can be matched where it does not carry the tag `firewatcher`. From 1.83 its startup
    lines hold no pattern's text, so what is left is the echo of a match (`Matched pattern:`, `Matched line:`, the
    capture's file name), and an error line, its own or of a program it starts (`journalctl`, `tar`), that names a capture
    or a pattern file. Such a line that arrives while a capture is open only goes into it, marked `->` (from 1.86 a
    watch pattern's line, this one too, starts its own where the last one in that capture is more than `--capture-time`
    old); from 1.84 one that also matches `always_notify` is pushed at once as well. One that arrives while
    none is open opens a capture at once, and so does one that a start reads again (a first start, which reads the last
    `--tail-lines` lines, or from a recent boot on (1.84), or one after a hard kill, after a stop before journald had
    delivered the last lines, or after the journal lost the saved entry). That capture is pushed like any other.
  - The lines without the tag are: what another program writes to the log for it (a container runtime's journald driver,
    which docker's tags with the container's id, or `logger`) and output sent straight into the log file it reads; the
    lines of a unit that hides journald's socket from it or allows it no Unix socket, which it says at start (there an
    entry this process wrote is still told by its boot id, PID and process name, but not in a PID namespace other than
    journald's, as with `PrivatePIDs=yes`; an earlier run's only under the copy's own name, with this process's executable
    or the one the position file records); and the lines of a run of 1.80 or earlier. A startup line of 1.82 or earlier
    without the tag still holds the patterns. The unit `--install-service` writes sets the tag;
    `SyslogIdentifier=firewatcher` in a unit written by hand and `--log-opt tag=firewatcher` for docker do the same.
- Why: a line of text has no boot id, process name or executable beside its PID, and on a central syslog file identical
  nodes share boot-time PIDs, so a PID rule there would hide one node's lines on every node. On the journal, an entry that
  another process wrote carries that process's fields, and an earlier run's or a child's its own, so only the tag tells it,
  and that only where journald recorded root or the user firewatcher runs as.
- Revisit when: an operator hits it.
- Approved: chief's decisions, not the user's words (each undo is in docs/progress/questions-decided.md): C763,
  2026-12-14, text told by name; C806 and C808, 2026-12-15, lines written by another process, and a first start among the
  starts that read an earlier run's lines back; C830 and C842, 2026-12-15, a unit in a PID namespace of its own; C1351, 2026-12-25, that such
  a line opens a capture at once, in a normal run too, and that it is pushed like any other; C1373, 2026-12-25, that from
  1.84 such a line that also matches `always_notify` is pushed at once as well. Until 1.82
  these were three entries, as the startup line held the patterns' text and was read back as an incident at every start;
  1.83 prints how many patterns there are instead, which also ends the case of C817 (systemd's own child before the exec).

### firewatcher's own journal stream is not the one its unit was given
- Kind: known limitation
- What the operator sees: from 1.81, where firewatcher's output is the stream journald made for it (a unit's by default),
  it prints to a stream of its own under the tag `firewatcher`. Three things of the unit's stream do not come with it:
  - **The unit's other settings.** `SyslogLevel=`, `SyslogFacility=`, `SyslogLevelPrefix=no` and a `+console` or `kmsg`
    copy do not apply to what it and its children print: the lines are stored at `PRIORITY=6` and `SYSLOG_FACILITY=3`, and
    no copy goes to the console or the kernel log (measured on systemd 239 and 257). journald.conf's own `ForwardTo...=`
    settings still apply, and what it sends through `syslog(3)`, a capture error among it, keeps its own level.
    `LogLevelMax=` and `LogExtraFields=` were not measured.
  - **On systemd 219 (EL7), the unit's name on the last lines of a unit not run as root** (`User=`): what journald reads
    only after firewatcher has exited (`Exiting.`, `Processed ... lines.`, when journald is busy at the stop) is missing
    from `journalctl -u UNIT`; `journalctl -t firewatcher` finds it. Lines read while it runs carry the unit.
  - **Without `CAP_NET_ADMIN` (a unit not run as root, or a container or `CapabilityBoundingSet=` that lacks it), the
    8 MiB send buffer** that systemd gives a unit: the stream has the kernel's default (212,992 bytes on most hosts), so
    while journald does not read, a print blocks after about 27,600 bytes of 100-byte lines (about 276 lines), and
    firewatcher waits until journald reads again. Nothing is lost.
  None of the three touches the unit that `--install-service` writes: it runs as root and sets none of those settings.
- Why: systemd writes a unit's settings into the start of the stream it makes, where firewatcher cannot read them back, and
  reading them from the unit would copy systemd's rules; journald 219 takes a unit's name from a stream only when root opened
  it, and the process's cgroup is gone once it has exited; the kernel lets only `CAP_NET_ADMIN` pass `net.core.wmem_max`.
- Revisit when: an operator needs one of the three.
- Approved: chief's decisions of 2026-12-15, not the user's words (each undo is in docs/progress/questions-decided.md): C843
  (the settings), C844 (the 219 unit's name), C845, widened by C855 and confirmed by C860 (the send buffer).

### While the events receiver is down, each alert waits one timeout before ntfy
- Kind: known limitation
- What the operator sees: with `events_url` set and its receiver not answering (the host down, its packets
  dropped), each alert (only lines of `always_notify` fall back to ntfy) is pushed one `ntfy_timeout` late (10 s by
  default), because firewatcher tries the POST first and pushes to ntfy only when it fails. Finished captures are not
  pushed then; they stay in the capture folder and the journal. A finished capture that the receiver does not take, or that
  ends while 64 wait, is not posted again later.
- Why: the POST and the push run one after the other. A separate short timeout, or skipping the POST for a while
  after a failure, would shorten the wait at the cost of a second setting or of state; a few seconds' delay while
  the receiver is down was judged acceptable.
- Revisit when: the delay matters in practice (a burst of alerts while the receiver is down).
- Approved: 2026-11-01, the user chose "Known limitation". (In 1.83 an alert also waited behind other captures, by chief's decision
  C1351, 2026-12-25, not the user's words, whose undo is in docs/progress/questions-decided.md; from 1.84 a line of `always_notify`
  waits behind none.) The sentence on a finished capture that is not
  posted again: chief's decision C1373, 2026-12-25, not the user's words.

### A URL whose password starts with digits and a `/` shows those digits as the port
- Kind: known limitation
- What the operator sees: in a URL such as `http://u:2024/<rest>@h/e` (a `user:password` whose password starts
  with digits followed by `/`), the text up to the `/` is a valid host and port (`u`, port 2024), so firewatcher
  accepts it and its log lines show `http://u:2024`: the leading digits of the password appear as the port, and the
  request goes to host `u`. The same holds for a password that starts with `/`, `?` or `#` (`http://usr:/…@h/e`
  goes to host `usr`). Because such a URL reads as a host and port, firewatcher gives it no user:password warning.
- Why: such a URL is valid as written; refusing it would mean refusing an `@` in a URL's path, which valid LLM URLs
  use. Credentials in a URL are never sent anyway (README: use `events_token`, `token` or `api_key`).
- Revisit when: a way to tell such a URL from a real host and path appears, or someone hits it.
- Approved: 2026-11-01, the user ticked "fw: digits shown as port". The no-warning sentence added 2026-11-04, the user: "Add it to the wording".

### After a boot with the clock far behind, a restart does not read the lines logged before the clock was corrected
- Kind: known limitation
- What the operator sees: when the journal lost the saved line (as a volatile journal does at a reboot), a restart
  reads from `--capture-time` (300 s by default) before the saved line; lines logged while firewatcher was stopped
  and stamped earlier than that are not read. That needs the clock set back by more than `--capture-time` while
  firewatcher was stopped, and firewatcher started with the clock no more than a minute behind the saved line: most
  often a boot whose hardware clock was that far behind and was corrected before firewatcher started; a clock set
  back by hand does it too (shown without a reboot on systemd 219 to 257, 2026-11-25). Started while the clock is
  still more than a minute behind the saved line, firewatcher takes the position for one from the future and reads
  only from the boot (1.84), or the last `--tail-lines` lines where that was longer than `--resume-max` ago. 1.68 read
  only the last lines there, and was worse (it skipped the whole second it could not find).
- Why: where the saved line is gone, firewatcher can only go by time, and so does journalctl: a cursor from another
  boot lands by its time (tested on systemd 219, 2026-11-23). Where the saved line is still there (a persistent
  journal), a clock set back does not change where the resume starts; the age of the position (`--resume-max`) is
  judged by the clock, and one that looks older than that is read by time, as when the saved line is gone.
- Revisit when: an operator hits it. The route then: a fallback that reads by boot instead of by time.
- Approved: chief's decision C224, 2026-11-24: "(a) known limitation" with one README line.

### `--install-service` refuses a pattern path that holds a comma
- Kind: known limitation
- What the operator sees: `--install-service --always-notify '/a,b'` (or a pattern path with a comma, as a flag or a
  pattern argument) exits 2 with a message naming the key and saying to rename the file, and writes nothing. Over a config
  that already exists, 1.73 put such a path on the unit's `ExecStart`, where it worked, and where every local user could
  read it and the settings beside it. For a new config 1.73 wrote the comma into the file, which the config's reader splits,
  so the service read another path without a word; 1.74 refuses it there too.
- Why: the config's list format splits on commas, so no config line can hold such a path; only a new list syntax would.
  Writing it to `ExecStart` again is the leak 1.74 removes.
- Revisit when: an operator needs a pattern path with a comma.
- Approved: chief's decision C284, 2026-11-29: "(a) known limitation, with one README line".

### `--install-service` given settings for a config it cannot write stops with exit 1
- Kind: known limitation
- What the operator sees: where the config is on a read-only file system, is a file mounted on its own (a container's
  bind mount, which cannot be renamed over), or is on a mount that refuses a chown or chmod to another owner or mode
  (NFS with root_squash, CIFS), an install given a setting that changes it exits 1 with `cannot write config ...` and
  the remedy it prints, `set the settings in it by hand and install without them`. The config and the unit are as they
  were; the output folder and the example patterns may already be made. 1.73 put the settings on the unit's `ExecStart`,
  where they worked.
  Since 1.75 the unit is written the same way, so a unit file mounted on its own stops an install that has to change it:
  exit 1 with `cannot write unit ...` (`Device or resource busy`) and the old unit as it was; a changed setting is
  written to the config first. 1.74 wrote the unit in place there. Put the text `--print-unit` prints (with the same
  flags) into it by hand, then run the same command again, which does not write a unit that holds its text and goes on
  to the `systemctl` steps.
- Why: putting settings back on the unit is the leak 1.74 removes, and another place for them (a drop-in beside the
  unit) would be a second `0600` file for them. A unit written in place is left cut short by a full disk or a crash, and
  systemd then loads what is there; renamed into place, the old unit stays whole until the new one is complete.
- Revisit when: an operator installs onto a read-only config, or into a unit file mounted on its own.
- Approved: chief's decision C285, 2026-11-29: "(a) known limitation"; the unit file mounted on its own was added to this
  entry under the same decision ("the same entry widened under C285").

### A crash after a failed install over a unit with settings on its ExecStart starts the new unit
- Kind: known limitation
- What the operator sees: an install over a running firewatcher whose unit has the settings on its `ExecStart` (as 1.73
  and earlier wrote it, the ntfy URL among them), where `enable --now` fails, exits 1, says the
  service still runs and that the old unit is not put back, and leaves the process running. If it dies, or the host reboots, before the operator fixes the cause and runs the same command again,
  systemd starts the new unit, which fails the same way, and the service stays down. 1.74 put the old unit back, and the
  service came back. A running service whose unit has no flag but `--config` on its `ExecStart` (the program, then the
  file it runs where the program's name starts with `python`, `pypy` or `platform-python`, then `--config PATH`) is put
  back, and comes back as with 1.74. A hand-written unit with a word of its own after a program whose name starts with
  none of those is not, and neither is a unit 1.78 wrote under an interpreter of another name (GraalPy's `graalpy`, a
  renamed binary), which 1.77, writing the file alone, put back.
- Why: put back, such a unit brings its settings, the ntfy URL among them, back onto `ExecStart`, where every local user
  reads them; 1.74 took them off.
- Revisit when: an operator meets it.
- Approved: the user's answer, 2026-11-30, "Config-only unit back (Recommended)": "Put back only an old unit that names
  nothing but --config (one 1.74 or 1.75 wrote), reload and start it. Comes back after a crash as in 1.74; no flags
  return. A 1.73-era unit is not put back." The clause on a unit under an interpreter of another name: chief's decision
  C769, 2026-12-14, "(A) one clause in the approved entry".

### The unit runs the Python the install ran under
- Kind: known limitation
- What the operator sees: from 1.78 a copy started through an interpreter (`python3.11 firewatcher.py
  --install-service`, `python3 -m firewatcher`) gets `ExecStart=<that interpreter, by the path that started it> <the
  file> --config PATH`. When that Python goes away later (a retired HPC `module` Python, a deleted venv, `python3.11`
  removed at an OS upgrade), the service fails at every start (status 203) until `--install-service` runs again, which
  writes the unit for the Python then in use. 1.77 ran such a copy through its own `#!` line, so a copy with
  `#!/usr/bin/env python3` followed whatever `python3` systemd found. The `firewatcher` command pip or uv wrote is tied
  to its venv's Python by its own `#!` line, in 1.77 and 1.78 alike.
- Why: it is the price of the two failures 1.78 ends: on EL7, 1.77 ran a copy installed under a self-built Python 3.11
  with the system's 3.6 (through `#!/usr/bin/env python3`), and refused, or failed with status 127, where systemd's PATH
  had no `python3`; following the `#!` line again brings back the parse of it that 1.77's reviews found faults in round
  after round.
- Revisit when: an operator reports a service stopped after a Python was removed.
- Approved: chief's decision C770, 2026-12-14, "(A) known limitation, with the README line 1.78 has".

### What is not told yet is kept only where there is a position file
- Kind: known limitation
- What the operator sees: with a log or syslog file, `--position-file ''`, a journalctl that cannot resume, or a position
  file another firewatcher holds, what no push has told is lost at a kill or power cut, and at a stop whose last push
  fails (the journal names it). The captures stay. A log file does not say who wrote a line, so a flood of one pattern can
  leave a real kill of it only counted.
- Why: the position file is the only state kept between runs; 1.83 lost the open capture's alert there too.
- Revisit when: an operator reads a log file on a host where pushes fail.
- Approved: chief's decision C1373, 2026-12-25, not the user's words. To undo, the user says: "keep untold alerts for log
  files too".

### A line of `always_notify` can reach you six minutes late, and past a number only as a number
- Kind: known limitation
- What the operator sees: once the four pushes have gone, or after a push of such a line failed, the next goes 6 minutes
  later, however brief the fault. Once 16 alerts wait, whatever they are, a further one of a kind that is among them (the
  same patterns from the same user) is only counted; the first of another kind finds a place up to 24, or up to 32 where
  it is a line of `always_notify` from the kernel or root. A push names 32 lines. The rest is a number; they are in the
  capture files and the journal.
- Why: the limit stays under ntfy.sh's 250 a day, and a flood cannot buy a way past it (the user, 2026-12-25: "A limit,
  the rest merged").
- Revisit when: an operator needs a late or counted line sooner.
- Approved: chief's decision C1373, 2026-12-25, not the user's words. To undo, the user says: "a kill's push must never
  wait".

### After a restart, what was not judged is told without the model
- Kind: known limitation
- What the operator sees: after a kill, a power cut or a stop that could not tell them, the next start tells open and
  waiting captures by their lines in one push, also those that the model would have held back. An events service gets one
  merged event with the first one's path and excerpt (from 1.85 with the paths of all in `paths`); a capture whose lines were
  all told is not posted.
- Why: asking the model again needs more saved state.
- Revisit when: an operator gets such pushes after restarts.
- Approved: chief's decision C1373, 2026-12-25, not the user's words. To undo, the user says: "ask the model again after a
  restart".

### A capture that ended while the clock was far behind counts as old once the clock is right
- Kind: known limitation
- What the operator sees: the next run archives it and, with `delete_after_months` (off by default), deletes it.
- Why: its name and file times come from the same clock. 1.83 does the same.
- Revisit when: an operator meets it.
- Approved: chief's decision C1373, 2026-12-25, not the user's words. To undo, the user says: "never delete a capture by a
  clock that jumped".

### Where journald keeps nothing but an old journal file is left, firewatcher follows that journal
- Kind: known limitation
- What the operator sees: with `Storage=none` in journald's settings and a file left in `/var/log/journal` or `/run/log/journal`, no capture and no push; the
  first lines of a start name `journalctl` in `Monitoring [...]`. On CentOS 7 and EL8 that is the usual case, as the initramfs leaves such a file at each boot.
  Up to 1.84 it is so with or without that file; from 1.85 on `/var/log/syslog` or `/var/log/messages` is read where there is none.
- The way out: `Storage=volatile`, or `log_file` where the syslog daemon does not itself read the journal (README names both).
- Why: firewatcher would have to read journald's own settings with all their drop-in files. On those two systems it would gain nothing: their rsyslog reads the
  journal too, and writes nothing either then.
- Revisit when: somebody runs `Storage=none` beside a syslog daemon that does not read the journal.
- Approved: chief's decision C1673, 2026-12-27, not the user's words. To undo, the user says: "read journald's settings".

### What comes behind the last match of a capture that reaches `--capture-time-max` is not kept
- Kind: deferred
- What the operator sees: a capture that matching lines keep open ends `--capture-time-max` (an hour) after it opened, in the middle of
  its last match's window. Where nothing matches after that, the lines behind that match are in no file: of 13 lines in the five
  minutes behind a kill 10 s before the end, none. Any pattern does it, in 1.85 too; from 1.86 lines that only `always_notify` matches
  keep a capture open as well, also one that a watched line comes into.
- Why: that end goes by the clock. It could come with the next matching line, which opens the next capture, so that every match keeps
  its window; a capture then runs up to `--capture-time` longer.
- Revisit when: 1.87.
- Noted: 2026-12-28.

### A watched line that comes into a capture of a line of `always_notify` has what is left of it
- Kind: deferred
- What the operator sees: only with a pattern that stands in the `always_notify` file and in no watch file. A line that a watch pattern
  matches can come into a capture that such a line opened or held open. The capture then keeps, behind it, what is left of the hour and of
  `--capture-line-count-max`, and the excerpt for the model or the events service is cut around the line that opened it. Where it starts a
  capture of its own instead, the lines right before it are in the earlier file, which a note in the new one names. It is pushed and
  captured all the same. Up to 1.85 such lines of `always_notify` did nothing, and the watched line had a capture of its own.
- The way out: put the pattern into a watch file too, or make it narrower.
- Why: two watched lines have always shared a capture so.
- Revisit when: 1.87: the watched line takes the capture over.
- Noted: 2026-12-28.
