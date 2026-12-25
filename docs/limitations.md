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
    or a pattern file. Such a line that arrives while a capture is open only goes into it, marked `->`. One that arrives
    while none is open opens a capture at once, and so does one that a start reads again (a first start, which reads the
    last `--tail-lines` lines, or one after a hard kill, after a stop before journald had delivered the last lines, or
    after the journal lost the saved entry). That capture is pushed like any other.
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
  a line opens a capture at once, in a normal run too, and that it is pushed like any other. Until 1.82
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

### On systemd 229 and older, some mount paths are written wrong
- Kind: known limitation
- What the operator sees: on systemd 229 and older (CentOS/RHEL 7's 219, Ubuntu 16.04's 229), a
  `--requires-mounts-for` path holding `%`, `"` or `\` is written into `RequiresMountsFor=` in a form those
  versions read as a different path: they keep 1.64's `%%` and its backslash escapes as they are. The unit then
  does not wait for that mount. 1.63 wrote such a path unchanged, which those versions read correctly. Paths
  with spaces work there too.
- Why: those versions neither expand `%` specifiers nor unescape in `RequiresMountsFor=` (systemd 219's
  `config_parse_unit_requires_mounts_for` splits on whitespace and quotes, nothing more); newer ones (239 and
  later) do both, and 1.64 writes for them. Writing per systemd version would mean detecting the version, for
  an end-of-life systemd and a mount path that holds one of these three characters.
- Revisit when: someone runs firewatcher on such a systemd with such a mount path.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)".

### While the events receiver is down, each alert waits one timeout before ntfy
- Kind: known limitation
- What the operator sees: with `events_url` set and its receiver not answering (the host down, its packets
  dropped), each alert (only `always_notify` captures fall back to ntfy) is pushed one `ntfy_timeout` late (10 s by
  default; 5 s while four or more captures wait), because firewatcher tries the POST first and pushes to ntfy only when
  it fails, and later still by the tries of the captures that wait ahead of it (64 at most, so about 5 minutes after a
  flood). Other captures are not pushed then; they stay in the capture folder and the journal.
- Why: the POST and the push run one after the other. A separate short timeout, or skipping the POST for a while
  after a failure, would shorten the wait at the cost of a second setting or of state; a few seconds' delay while
  the receiver is down was judged acceptable.
- Revisit when: the delay matters in practice (a burst of alerts while the receiver is down).
- Approved: 2026-11-01, the user chose "Known limitation". The wait behind other captures: chief's decision C1351, 2026-12-25, not the user's
  words. To undo it, the user says: "hold a firewatcher release until an alert can never wait behind other captures".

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
  only the last `--tail-lines` lines. 1.68 did the same, and was worse (it skipped the whole second it could not find).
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
  and earlier wrote it, the ntfy URL among them), where `enable --now` fails (for example on a `--requires-mounts-for`
  mount that cannot be made), exits 1, says the service still runs and that the old unit is not put back, and leaves the
  process running. If it dies, or the host reboots, before the operator fixes the cause and runs the same command again,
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
