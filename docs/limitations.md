# Limitations

Approved known limitations and deferrals. Reviewers: read this first, and don't raise these again.

### Where firewatcher reads text, it tells its own lines by name
- Kind: known limitation
- What the operator sees: on the journal read through a position file (the default, a first start included),
  firewatcher tells its own entries by their journal fields. Where it reads text instead (`--log-file`, a syslog file, and the journal with
  `--position-file ''`, `--filter-only`, a position file another firewatcher holds, or a journalctl that cannot resume),
  it goes by the identifier, as 1.76 did, but no longer by the path text (on a line with no syslog prefix, one holding
  `/` and the script's file name, which 1.76 took as its own): (a) a unit that starts the interpreter, `env` or a wrapper
  (`ExecStart=/usr/bin/python3 /path/firewatch`) is tagged by systemd with that program's file name (`python3`, `env`),
  which is not firewatcher's own, so its startup lines (`Monitoring ... for patterns: ...`) are read back as an incident
  when a pattern occurs in them, and a capture that one opens is pushed (with notifications on) at every start when the
  line also holds an `always_notify` pattern; (b) a copy named after another program (`sshd`) takes that program's lines
  for its own and never matches them; (c) a line with no syslog prefix (a continuation line of a multi-line message, a
  plain log line) that holds `firewatcher-self` or `NAME[PID]:` for one of those names is taken as firewatcher's own,
  whoever wrote it, and is not matched (1.76 the same).
  - What the unit's `SyslogIdentifier=firewatcher` covers: the unit `--install-service` writes sets it. It ends (a) in
    every mode, and an earlier run's lines (they carry the same tag). The service's children (`journalctl`, `tar`)
    carry it too, so their lines are firewatcher's own, and a child's error line that holds a pattern gives no incident
    (1.76 the same). That is how it works, not a limit: a capture's own `tar` error naming a capture file whose slug
    holds `panic` would otherwise open another capture. It does not end (b) in a text read (the copy's name stays among
    the names taken as its own), and on the journal it does not end a Python program run by the same interpreter (or the
    one the position file records, for the whole run) under a copy's name, which counts as that copy's own. The README
    says to set the tag in a unit written by hand; a unit 1.76 installed has it only when `--install-service` runs
    again.
  - Under any other tag, on the journal: an earlier run's lines are firewatcher's own only when the tag is the copy's name
    and journald's executable is this process's or the one the position file records for the run that saved it (1.78).
    An earlier run tagged `python3` (1.76 the same), or a copy's earlier run whose interpreter's path is neither (a run
    before the one that saved the position, or a position file 1.77 wrote, across an upgrade or a change of Python; 1.76
    took it by its name), is another program's, so its startup line and its `Matched line:` echo are read again by a
    start that reads from before them (a first start, with no position file, which reads the last `--tail-lines` entries,
    where R2 cannot judge entries from before this process started; after a hard kill, a stop within the journal's
    delivery delay, or a journal that lost the saved entry) and open one more capture. The context read back from before the saved
    entry is judged the same
    way, so a capture that a later match opens can also mark such a line `->` where it falls within `--capture-time`
    before that entry. The executable test holds only where journald recorded the executable: an earlier run of a copy
    killed before journald read it has its echo read back. In a container with its own PID namespace, journald records
    the host's PID, not the one this process sees, so the PID test does not hold there; from 1.79 the command line
    test does, where the entry has one (an empty one counts as none) and this process's command line is printable ASCII
    and ended by its NUL (a command line cut short is not): where the two cannot be compared, its own lines there are
    another program's, as in 1.78 (the executable test there is not measured). The PID also counts in this process's
    first second: journald looks at a process again only once a second, so a wrapper on the same interpreter that logs
    and then execs firewatcher leaves its own command line on firewatcher's first entries (journald's cache measured on
    239 to 257; 219 kept none), which the PID tells outside a PID namespace; inside one, such a line is another program's, as in 1.78. A
    service's children
    carry their own `_PID` on systemd 257 (the 1.77 design check, 2026-12-14, on journald 257: parent and child on one
    stream got different `_PID`) and 247 (measured 2026-12-15), so a child's error line that holds a pattern is matched
    (1.76 took it as the copy's own under the copy's name); on 219 a child's output on the service's stream carries the
    service's `_PID`, process name and command line (measured 2026-12-15; for a child's `_PID` the versions between 219
    and 247 are not measured), and then
    R2 takes it as its own, and an interpreter-tagged unit does not match it (1.76 matched it). Reinstalling with `--install-service` tags the lines the new unit writes; older lines keep their tag: one tagged `python3` is
    another program's to a later start that reads back over it, and one tagged with the copy's name is firewatcher's own
    where journald recorded this process's executable or the saved one, as above.
- Why: a line of text has no boot id, process name or executable beside its PID, and on a central syslog file
  identical nodes share boot-time PIDs, so a PID rule there would hide one node's lines on every node. On the journal,
  an earlier run's lines and a child's are told only by the tag, by a copy's name with its executable, or (a child's,
  on 219) by R2, this process's boot id, process name and command line or PID. The entry's `_SYSTEMD_UNIT` would tell a
  unit's own too, but it names the whole unit and would hide every other program that shares it (cron's jobs run in one
  unit); the code does not read it.
- Revisit when: an operator hits it, or reading every journal source through `journalctl -o export` is wanted (it would end
  the journal cases and leave a log file with the name rule).
- Noted: 2026-12-14, the 1.77 design check and build (1.76's three cases: the path text is gone everywhere, the name
  rule stays for text only), and its final review (the same day); 1.78 (the same day) narrowed the executable case with
  the position file's record of it.
- Approved: chief's decision C763, 2026-12-14 (not the user's words; the user may reverse it): option (A), a known limitation
  with the README line to set `SyslogIdentifier=firewatcher`. Undo: "read every journal source through journalctl's export
  format".
- Widened: chief's decision C808, 2026-12-15 (not the user's words; the user may reverse it): option (A), a first start
  among the starts that read an earlier run's lines back (1.77 and 1.78 the same). Undo: "leave a first start's read-back
  of an earlier run's lines an open finding".

### firewatcher's own lines written to the journal by another process are read back unless tagged
- Kind: known limitation
- What the operator sees: a firewatcher whose output another process writes to the journal, such as docker's journald
  log driver (which tags a container's lines with the container id by default) or, on systemd 219, a stream connected
  outside its container (journald credits the stream's process), reads its own `Monitoring ... for patterns: ...` line
  back as an incident when a pattern occurs in it, unless the tag is `firewatcher` (`--log-opt tag=firewatcher`). So
  does a wrapper of another process name that logs within about a second before it execs firewatcher (`sh -c 'echo ...;
  exec python3 firewatcher.py'`): journald's cached name and command line are on firewatcher's first entries (measured
  on 239 and 257), unless the unit sets `SyslogIdentifier=firewatcher`. 1.76 to 1.78 the same.
- Why: the entry is that other process's (its PID, process name and command line), so no field tells firewatcher's text
  from that process's own; the tag (R1) is the one the operator sets.
- Revisit when: an operator reports it with a runtime that cannot set the tag.
- Approved: chief's decision C806, 2026-12-15 (not the user's words; the user may reverse it): option (A), a known
  limitation with the README line naming `--log-opt tag=firewatcher`. Undo: "leave firewatcher's lines written by another
  process an open finding".

### In a PID namespace, the PID decides where command lines cannot be compared, and in the first second
- Kind: known limitation
- What the operator sees: a firewatcher in a container with its own PID namespace that reads the host's journal takes
  a host process with its PID number, process name and boot for itself, so that process's lines that hold a pattern
  are missed, where the two command lines cannot be compared: the entry has no `_CMDLINE` (a writer that exited right
  after writing; an empty one counts as none), or firewatcher's own command line holds a byte that is not printable
  ASCII (`--llm-notes "café"`, a non-ASCII path) or is cut short. The same for every entry journald received from such a
  process in firewatcher's first second (its own lines there are still told by the command line first). Where the
  command lines cannot be compared, its own lines there are another program's, as the entry "Where firewatcher reads
  text, it tells its own lines by name" says. Outside such a container these cases are as in 1.78, and 1.78 took such a
  process for itself everywhere in it.
- Why: an absent field is no evidence, so the PID is the only test left there; journald renders bytes that are not
  printable differently by version (219 blanks them), so comparing them needs a rendering rule per version; and in the
  first second journald can still show the command line of the program that exec'd firewatcher, so a matching PID must
  count then.
- Revisit when: an operator reports it.
- Approved: chief's decision C807, 2026-12-15 (not the user's words; the user may reverse it): option (A), a known
  limitation. Undo: "add a rendering rule for non-ASCII command lines per journald version".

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
  default; 5 s for a capture that overflows the analysis queue), because firewatcher tries the POST first and pushes
  to ntfy only when it fails. Other captures are not pushed then; they stay in the capture folder and the journal.
- Why: the POST and the push run one after the other. A separate short timeout, or skipping the POST for a while
  after a failure, would shorten the wait at the cost of a second setting or of state; a few seconds' delay while
  the receiver is down was judged acceptable.
- Revisit when: the delay matters in practice (a burst of alerts while the receiver is down).
- Approved: 2026-11-01, the user chose "Known limitation".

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
