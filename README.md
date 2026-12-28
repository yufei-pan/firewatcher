# firewatcher

Watch a log stream (journald, syslog, or any file) for incident patterns, then persist a window of surrounding messages to a durable location — including a network filesystem — so the record survives even if the machine later dies.

The watcher reads the journal with `journalctl --follow` when there is one: when a file of it is in `/var/log/journal` or `/run/log/journal`, which journald makes as it starts (or a host's, mounted into a container: see [Its own lines](#its-own-lines) for how it tells its own lines there; what a container runtime writes into that journal for a container, such as docker's journald log driver, is the runtime's own entry, so set the tag there: `docker run --log-driver=journald --log-opt tag=firewatcher`). Otherwise it follows `/var/log/syslog`, then `/var/log/messages`, even when `journalctl` is installed; `--log-file` picks a file. With no syslog file either, it falls back to `journalctl`. So it reads the syslog file where journald is told to keep nothing (`Storage=none`), but not while files of an earlier journal are still there: name the log file with `--log-file` then, if the syslog daemon does not itself read the journal. Running the daemon does not require systemd; only `--install-service` / `--uninstall-service` do.

Everything but [resuming after a restart](#resuming-after-a-restart) works with every source: the compressed context before a match, leaving out context already captured, the free-space floor, SIGHUP reload, and LLM analysis and pushes. Resuming needs the journal; with a log file, firewatcher reads the last `--tail-lines` lines at every start, as before.

## Install

```bash
pip install firewatcher
```

From a clone of this repository:

```bash
pip install .
```

Requires **Python 3.6+**. No third-party runtime dependencies.

## Quick start

```bash
firewatcher /etc/firewatcher/patterns.d
firewatcher -t 300 -o /var/log/captured_messages/ /etc/firewatcher/patterns.d
```

A directory argument loads every non-hidden pattern file inside it; a link there that leads nowhere is named at a start and at a reload (`Pattern file not found`). Files ending in `.regex` are compiled as regular expressions. Any other pattern file is treated as fnmatch (bash-like) substrings, with `*` added on both ends. Lines starting with `#` are comments; to match text that starts with `#`, such as the kernel's `#PF:`, write `[#]PF:` in a plain file or `\#PF:` in a `.regex` file. A plain pattern with `[...]` in it also matches its own text, so a line copied from the log (`mce: [Hardware Error]: Machine check`) works as it is. Matching is case-sensitive; for a case-insensitive pattern, put it in a `.regex` file with `(?i)` in front. A `.regex` pattern is tried on every line anybody logs, so write it to take time in proportion to the line: between two parts, say what may stand there, as `examples/nvme_failure.regex` does, or how much of it (`.{0,200}`). The `nvme_failure.regex` that an install of 1.82 or earlier wrote is read as the one of now, which matches the same lines.

`firewatcher` exits with an error when no watch pattern loads, for example when a pattern path is mistyped or every regex is invalid, instead of running while matching nothing. Patterns of `always_notify` do not stand in for them.

`--install-service` seeds `/etc/firewatcher/patterns.d` with example patterns when it holds no pattern file. The `examples/` directory in the source tree is not installed onto `PATH` by `pip install`; copy the pattern files from a clone, or let `--install-service` write them.

On a match, `firewatcher` writes:

- a per-incident capture under `{output-folder}/{YYYY-MM}/…`
- a line in `{output-folder}/journal.log`

Live capture is written as lines arrive, so a copy can already be on another filesystem if the host then disappears. Each captured line is flushed as it is written, and the capture file is fsynced at most once a second and when the capture closes, so a host crash loses at most about the last second of it.

A capture holds the whole `--capture-time` window before its match, so on a busy host one capture can be tens of megabytes; a lower `--capture-time` or `--buffer-max-mb` keeps captures smaller.

When a capture opens, lines of its window that an earlier capture of the same run already holds are left out, with a note naming that file and how many lines it holds. In an error storm, where each capture opens right after the last one closes, that saves writing the same context again and again; lines that no capture holds are always written. Such a capture is not complete on its own: its LLM excerpt and push see the note, not the lines in the earlier file. A capture that moved to the fallback folder, or lost lines on the way, is never pointed to: later captures write its lines again.

A capture ends `--capture-time` seconds after its last matching line. One that is older than `--capture-time-max` (default 3600 seconds) ends at the next matching line, which starts a new one, so a pattern that keeps repeating still produces a finished capture, and its analysis and push, about once an hour, and no match loses the lines behind it to that end. Lines that only `always_notify` matches keep a capture open too, but it goes by its watched lines: the first line in it that a watch pattern matches has all of `--capture-time-max` and `--capture-line-count-max` before it again, and one that comes more than `--capture-time` after the last such line ends it and starts its own, with its whole window in it.

If the output folder cannot be written (a full disk, a read-only remount, an NFS server that returns errors), the capture continues under `--fallback-folder` (default `/var/lib/firewatcher/captured_messages/`), starting with every line written since the last successful fsync and a note naming the file it moved from. That capture is listed in the fallback folder's own `journal.log`, and the fallback folder is compressed and pruned like the output folder. If no folder can be written, `firewatcher` keeps running, logs the error, and still hands the incident to the notifier.

Put the fallback folder on a different filesystem from the output folder. The default is under `/var/lib`, which shares a disk with `/var/log` on most systems, so it covers a failed NFS output folder but not a full local disk.

The fallback needs the failure to come back as an error. On an NFS mount with the default `hard` option, writes to an unreachable server wait instead of failing, and `firewatcher` waits with them. To fall back instead, mount the output folder with `soft` (or `softerr`) and a short `timeo`.

On SIGINT or SIGTERM, `firewatcher` handles the lines it has already read from the log, finishes the open capture, tries once more to tell what no push has told ([When you are told](#when-you-are-told)), and exits. A second SIGINT or SIGTERM ends it at once.

SIGHUP reloads the pattern files and the `--always-notify` files from the paths given at startup, so after editing `/etc/firewatcher/patterns.d/`, run `sudo systemctl reload firewatcher`. The new patterns apply from the next log line, and the journal says how many loaded. If no watch pattern loads, the old ones stay and the error is logged; so do the old `--always-notify` patterns where none of those loads. The config file and other settings are not re-read; restart for those. In a terminal, SIGHUP keeps its usual meaning (the terminal went away) and ends `firewatcher`. Two SIGHUPs close together reload once.

### Resuming after a restart

When firewatcher follows the journal (not a log file), it saves how far it has read in `--position-file` (default `/var/lib/firewatcher/journal.position`): about once a second while lines arrive and a second after the last one (the open capture is fsynced first, so a saved position never covers lines of a capture file that are not on disk), as soon as a match opens a capture, and when it stops. After a restart it reads on from there instead of the last `--tail-lines` lines; after a crash or `kill -9`, that can be up to about a second before the last line it read. Each save is fsynced before it replaces the old one, so a hard reset or power loss leaves the last or the previous position, never an empty file. The file (mode `0600`) also holds what no push has told yet, the open capture among it, and the next start with notifications or `events_url` on tells it (one without leaves it there), so an incident that took the host with it is still told; a kill within the second after its push tells it once more. Lines logged while it was stopped are still matched, in every boot the journal holds, so after a reboot also what the old boot logged after firewatcher stopped; not what a reboot drops from a volatile journal. While the journal still holds the saved entry, the `--capture-time` seconds before it are read again only to refill the context kept before a match, and the lines after it are matched: a match is captured again only if it was read in the second before a crash, or came after a save that failed. At most `--resume-max` seconds (default 3600) are read back, so after a longer stop only the last hour is matched.

A start with no saved position (the first one, and the first after each boot on a node that keeps nothing from one boot to the next) matches every line of this boot when the host booted less than `--resume-max` ago, whatever the clock did since, so what the kernel says of the hardware at boot is not missed; on a host that has been up longer it reads the last `--tail-lines` lines.

To tell where it stopped, firewatcher reads the journal with `journalctl -o export` and writes each line as `journalctl -o short-iso` does, so journal lines in captures carry the year and time zone: `2026-10-23T17:52:41+00:00 host sshd[812]: …` instead of `Oct 23 17:52:41 host sshd[812]: …` (the offset is always `+HH:MM`; journalctl 219, 239 and 252 print it without the colon, `+0000`). Lines logged while firewatcher was stopped arrive all at once. A capture opened by one of them takes its context from the `--capture-time` before that line by the time each line was stored, and holds the lines after it as they are read, up to `--capture-line-count-max`.

The position is the journal cursor of the last entry read, the second journald stored it, the executable of the run that saved it (see [Its own lines](#its-own-lines), R3) and what no push has told yet. At a restart, firewatcher reads the journal from that entry to its end without `--follow`, then follows from the last entry read. When the first entry journalctl prints is the saved one, the journal still holds it: the lines after it are matched, whatever the clock did in between, and the lines before it are read back from it into the context, newest first, as far as `--capture-time` (by the time journald stored each) or `--buffer-max-mb` reaches. When the journal no longer holds that entry (its file was rotated away while firewatcher was stopped, a volatile journal after a reboot, a crash that lost it, a position file from 1.69), every line from `--capture-time` before its second is matched, no further back than `--resume-max`: lines are read again, never skipped, and an incident open at the stop can be captured again. In that case only, a position more than a minute ahead of the clock is ignored, and the start is one with no saved position. A journalctl that fails while firewatcher reads on from the saved entry ends the run, so the service's restart reads on from the last line handled; one slow to print its first entry is waited for, and after 30 seconds the log says so. A failed save is logged once, and a restart then reads again from the last position saved. When the journal lost the saved entry and the clock was set back by more than `--capture-time` while firewatcher was stopped (such as a boot whose clock was far behind until corrected), the lines stamped more than `--capture-time` before the saved entry are not read ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#after-a-boot-with-the-clock-far-behind-a-restart-does-not-read-the-lines-logged-before-the-clock-was-corrected)).

Only one firewatcher uses a position file at a time: another one started with the same file, such as a test run in a terminal with the default settings, reads the last `--tail-lines` lines and saves nothing. An empty `--position-file` turns resuming off, and so does a journalctl that does not accept `-o export` and `--since=@`, which firewatcher checks at start.

### Disk and memory limits

firewatcher keeps the filesystems it writes captures to above `--min-free-percent` free (default 1%, counted as `df` does, so the root-reserved blocks are left alone). It asks the filesystem when a capture opens, about once a second, and before its own writes could come within 64 KiB of the floor (at least every 8 MiB), fsyncing first so an NFS server counts every byte; a line that would cross that margin is not written there. firewatcher's own writes never take the disk past the floor; another program filling it between two checks can.

Near the floor, firewatcher may delete its own oldest months in that folder, so a new incident can be recorded, under these rules:

- **What:** only what firewatcher itself creates: `YYYY-MM` folders, `YYYY-MM[.N].tar.xz` archives, and their `.partial` files, each of the kind it should be (a folder, or a regular file). A month counts as a whole.
- **Never:** the current month, the month being written, a month with anything in it changed in the last day (another firewatcher may be writing there), a month being compressed, or a month with another filesystem mounted inside it.
- **How much:** first a `.partial` file that has not changed for a day goes (a stop left it), and the room it frees counts. Then only as many months as it takes, counted by their size on disk, and no month at all if deleting every one of them still could not make room. That happens when something else filled the disk, and then the history is kept.
- **How often:** at most once per `--purge-interval` per folder (default an hour), so a disk that something else keeps filling drains firewatcher's history slowly. A purge that could not help is not tried again for five minutes (or the interval, if shorter). Each deletion is logged.

After deleting, firewatcher syncs that filesystem alone (syncfs; none on macOS, where APFS shows freed space at once) and reads the free space again. A filesystem that shows freed space late costs a move to the fallback folder, never the floor. If there is still no room, the capture moves to the fallback folder with a note, or, with no folder left, stops being written, which is logged; the incident is still pushed. Compression keeps to the floor too: a month whose archive could cross it is left uncompressed for now. Purging and compression never wait for each other, so log reading never waits for `tar`. `--delete-after-months 0` means nothing is deleted by age; the floor can still delete the oldest months. Set `--min-free-percent 0` to turn all of this off.

Memory is bounded too. The `--capture-time` seconds before a match are kept compressed (zlib, about 3 times smaller for a busy host's varied lines) within `--buffer-max-mb` (default 16 MiB); past it the oldest lines are dropped, and the capture says so. The newest lines, up to 256 KiB before they are compressed, are always kept, so the buffer can go over the limit by about that much. Written out, those lines are at most eight times the limit (128 MiB by default), which only long lines that repeat reach. A line longer than 64 KiB (journald itself cuts what a service prints at 48 KiB) is read and matched in pieces, so a pattern split across a 64 KiB boundary is missed. From the journal, the first 256 KiB of a message are read, its later lines are indented by the width of the first one's prefix, at most 128, and what follows its first 10,000 lines is written as one.

Monthly directories are compressed on a background thread, so log reading never waits for `tar`. Each month becomes `YYYY-MM.tar.xz` holding `YYYY-MM/…`. The directory is removed only after `tar` succeeds and the archive and its folder are synced to disk; if a sync fails, the month stays and is archived again later, nothing lost. An existing archive is never overwritten: the new one becomes `YYYY-MM.1.tar.xz`, and so on. While `tar` writes, the archive is `YYYY-MM.tar.xz.N.partial`: N is the pid, or the next number free, so no two compressions write one file (a firewatcher on another host or in another container sharing the folder can have the same pid). A compression run first removes any such file that has not changed for a day: one a stop or a crash left. Compression runs at each start and then every two days. A month in which anything changed within the last day is neither archived nor deleted, whatever its name says. Files take their time from the host's clock, so a capture that ended before a clock that was far behind was put right is not covered.

## systemd service

```bash
sudo firewatcher --install-service
sudo firewatcher --print-unit
sudo firewatcher --uninstall-service
```

The service runs, as root and at every start, the file and the Python the install was started with, so install both where only root can write:

```bash
sudo python3 -m venv /opt/firewatcher
sudo /opt/firewatcher/bin/pip install firewatcher
sudo /opt/firewatcher/bin/firewatcher --install-service
```

Installed from a clone, a venv, `pipx` or `uv tool` in a home folder, or from a shared folder, whoever can write there decides what root runs (the install names such a place in one line, and goes on). The `firewatcher` command that `pip install --user` writes cannot be the service, as root does not find its module: install it as above. Keep the config, the pattern files and the output folder to root too: whoever can write into the output folder can read, change and delete captures. Follow a `--log-file` only where root alone can put a file in its place. On an NFS export that maps root to another user (`root_squash`), give the output folder to that user, not to everyone.

`--install-service` writes `/etc/systemd/system/firewatcher.service` (its `ExecStart` runs the file the install was started as with the Python that ran the install, by the path that started it (where `sys.executable` is empty, as under `env -i python3 FILE`, the executable the kernel ran), such as `/usr/bin/python3.11 /opt/clone/firewatcher.py --config ...`; the `firewatcher` command pip or uv wrote for that Python runs by itself where `sys.executable` is set and the kernel can read its `#!` line, so its process keeps the name `firewatcher`; `ExecStart` names only `--config` besides, and the service's lines are tagged `firewatcher`), creates the output directory, seeds `/etc/firewatcher/patterns.d/` with example patterns **only if it holds no pattern file**, and writes the settings given into `/etc/firewatcher/firewatcher.conf` (see [Config file](#config-file)), then `systemctl daemon-reload && systemctl enable --now firewatcher`, or restarts a running service so that it runs the new settings (a capture in progress is finished and sent first), and looks 3 seconds later whether the service still runs: one that ended is a failed start. It names on stderr what the unit it replaces had and the new one has not (a `UMask=` added by hand, another `--config`); put a line of your own, such as that `UMask=`, into a drop-in (`systemctl edit firewatcher`), which keeps it across installs. It refuses first, and writes nothing (exit 2), what the service could not start from: a pattern source it would exit on (see [Upgrading to 1.74](#upgrading-to-174-from-173)), a start with no file for the unit to run (`python3 -c`), both warnings under `--no-enable`. The config and the unit are each written whole before the `systemctl` steps: a step that fails leaves them (the unit not loaded, where the first `daemon-reload` fails), with one line saying what to run, and the same command, run again, finishes the install, writing neither file again when it holds its text already. A restart that fails is followed by one `systemctl start`; where that fails too, the line says how to start the service. Where `enable --now` or the restart (and that start) fails over a running service whose unit's `ExecStart` has no flag but `--config` (the program, then the file it runs where the program's name starts with `python`, `pypy` or `platform-python`, then `--config PATH`), that unit is put back as it was, reloaded and, where the restart stopped the service, started (the line says which of these failed), so a crash starts the service with it, running the config it names (not the new one where this install was given another `--config`), until the same command is run again. A service that was not running keeps the new unit, and so does one whose unit has the settings on its `ExecStart` (as 1.73 and earlier wrote it): put back, they would be readable by every local user again ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#a-crash-after-a-failed-install-over-a-unit-with-settings-on-its-execstart-starts-the-new-unit)).

`systemctl reload firewatcher` reloads the pattern files without a restart; see SIGHUP above.

Captures, their month folders, `journal.log` and the archives are for the user firewatcher runs as and for its group, or the output folder's where that folder has the setgid bit; other users get no access, whatever the umask, as the journal they copy from is not for them either. The group gets what the umask gives it (read, under systemd's default). To let a group read them, here `adm`, give it the folder and the setgid bit, which passes the group on to whatever is made there (the fallback folder the same way, with `/var/lib/firewatcher`, which holds it):

```bash
sudo chgrp -R adm /var/log/captured_messages
sudo find /var/log/captured_messages -type d -exec chmod g+s {} +
```

What 1.82 and earlier made is open to every local user until its folder is closed: `sudo chmod o-rwx /var/log/captured_messages`, and the same for `/var/lib/firewatcher/captured_messages` where a capture ever went there. firewatcher changes no folder that is there, as it may be open on purpose; it names an open one at start, and the output folder at an install too.

If systemd is not available, `--install-service` and `--uninstall-service` print a warning and exit. `--print-unit` still works so you can copy the unit elsewhere. It writes nothing: the settings given to it go into the config only at an install, as it says on stderr.

Useful flags:

| Flag | Description |
|------|-------------|
| `--unit-name NAME` | Unit name (default: `firewatcher`) |
| `--requires-mounts-for PATH` | Have the mount that holds PATH started and tried before the service, which starts in any case (repeat for more; [below](#an-output-folder-on-a-network-share)) |
| `--no-enable` | Write the unit and the settings given, and reload, but do not enable, start or restart (restart a running service yourself). A pattern source with no pattern file or none usable, or no file for the unit to run, is then a warning, not a refusal |

```bash
sudo firewatcher --install-service -o /mnt/logs/captured_messages /etc/firewatcher/patterns.d
```

### An output folder on a network share

The unit waits at boot until the mounts were tried that the output folder, the fallback folder, the position file and a log file can lie on, `nofail` ones too, then starts whether they came or not: a file server that is down does not keep firewatcher down, and one that holds nothing of firewatcher's does not hold its start back. One that does not answer holds it back until its mount gives up (90 seconds by default); what the journal holds from that time is read then. `--requires-mounts-for PATH` starts a mount that nothing else starts (`noauto`); on CentOS 7 systemd then says of each folder above it that is no mount `Cannot add dependency job for unit mnt.mount, ignoring`, which does no harm. Symlinks are not followed: where your output folder is one that leads to a share, name the path that the share is mounted on with that flag. The unit names the mounts by the paths of the day it was written: after a change of one in the config, run `--install-service` again with the `--unit-name`, `--config` and `--requires-mounts-for` of the first time and no other flag (a flag is written over what the config says). While the share is not mounted, its mount point is an ordinary folder: captures written there are hidden once the share is mounted over them. Make the mount point read-only, once, while nothing is under the share, and they go to the fallback folder instead (with `fallback_folder` blank they are not saved), and to the share as soon as it is there:

```bash
sudo umount /mnt/logs      # busy? stop firewatcher first; go on only once this worked
sudo ls -A /mnt/logs       # must print nothing: move away what is there
mountpoint -q /mnt/logs || sudo chattr +i /mnt/logs   # the folder under the share, never the share
sudo mount /mnt/logs
sudo systemctl start firewatcher   # where you stopped it
```

### Its own lines

firewatcher's startup lines say how many patterns it loaded, never their text, so reading them back opens no capture. The echo of a match holds the line that matched. So where its stdout or stderr is the stream journald made for it (a systemd unit's output by default, and `systemd-cat`'s), firewatcher opens a journal stream of its own at start, under the tag `firewatcher`, and prints there: what it and the programs it starts (`journalctl`, `tar`) print is tagged `firewatcher`, whatever the unit, the interpreter or the file's name would tag it. `journalctl -t firewatcher` and `journalctl -u UNIT` find those lines (on systemd 219, not the last ones of a unit run as another user: [limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#firewatchers-own-journal-stream-is-not-the-one-its-unit-was-given)). Any other output stays as it is (a terminal, a file, a pipe, a unit's `LogNamespace=` stream), and what a pipe's reader writes to the journal (`logger`, `systemd-cat`, a container runtime's journald driver) carries that reader's tag. Its stream carries a unit's defaults (priority info, facility daemon) and asks for no copy of its own, so a unit's `SyslogIdentifier=`, `SyslogFacility=`, `SyslogLevel=`, `SyslogLevelPrefix=` and a `+console` or `kmsg` copy no longer apply to its lines; journald.conf's own `ForwardTo...=` settings still do ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#firewatchers-own-journal-stream-is-not-the-one-its-unit-was-given)). Where it cannot open one (a unit that hides journald's socket with `InaccessiblePaths=` or `TemporaryFileSystem=`, or allows no Unix socket with `RestrictAddressFamilies=`), its lines keep the unit's tag and one line at start says so: set `SyslogIdentifier=firewatcher` in such a unit. The notices it also sends through `syslog(3)` carry `firewatcher` wherever `/dev/log` is reachable. It tells its own lines by source:

| Read from | A line is its own when |
|---|---|
| The journal read with a position file (the default, a first start included) | By the fields journald records for the entry, never its text: (R1) its identifier is `firewatcher` or `firewatcher.py`, which the writer chooses, and journald recorded root or the user firewatcher runs as for it (or no user; a line that another user writes under that name is matched like any other): its own lines in this run and in earlier ones; (R2) only where it could not open its own stream: journald's boot id, PID and process name are this process's and journald received it since this process started, under any identifier (as when the unit starts the interpreter); R2 compares journald's PID with the number this process sees, so in a PID namespace other than journald's, where journald records the host's number, it does not tell its own lines; (R3) its identifier is the file name the process was started under, its user one of R1's, and journald's executable is this process's, or the one the position file records for the run that saved it (the run before a restart of a copy named `firewatch`, also after its Python's path changed; an older run with neither executable is another program's). R2's fields and R3's executable are journald's own, not the writer's |
| Text: `--log-file`, a syslog file, and the journal with `--position-file ''`, `--filter-only`, a position file another firewatcher holds, or a journalctl that cannot resume | The identifier after the timestamp and host is `firewatcher`, `firewatcher.py` or the file name it was started under (each with or without `[PID]`), not a name elsewhere in the line; a line with no such prefix, when it holds `firewatcher-self` (only firewatcher's notices carry it, not its startup lines or the echo of a match) or `NAME[PID]:` for one of those names |

A log file that firewatcher's own output is written into directly (`StandardOutput=file:`, a shell redirect) is read as text: the echo of a match carries neither marker, so it can be matched; in a syslog file that holds the journal's copy it carries `firewatcher[PID]:` and is its own where the copy is tagged `firewatcher` (its own stream open, or `SyslogIdentifier=firewatcher` in the unit). The unit `--install-service` writes sets `SyslogIdentifier=firewatcher` too, which tags its lines where it cannot open its own stream. What each rule gets wrong is in [limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#where-firewatcher-reads-text-it-tells-its-own-lines-by-name). The capture files themselves stay in the log stream's original format, but for control characters: a color code is left out, as `journalctl` leaves it out, and any other but a tab is written as `\xNN`. So a line cannot act on the terminal a capture is shown in, and what is colored there is firewatcher's own mark. Patterns are matched against that text, and alerts carry it.

## Options

| Flag | Description |
|------|-------------|
| `pattern_file …` | Pattern files or directories |
| `--log-file` | Log file to follow (default: the journal when one is kept, else `/var/log/syslog`, else `/var/log/messages`) |
| `-t`, `--capture-time` | Seconds of context after a match (default: 300; 0 counts as 1) |
| `--capture-time-max` | Seconds after which a capture that is still open ends at the next match, which starts a new one (default: 3600; 0 = never) |
| `-o`, `--output-folder` | Where to write captures (default: `/var/log/captured_messages/`) |
| `--fallback-folder` | Where a capture continues when the output folder cannot be written (default: `/var/lib/firewatcher/captured_messages/`; `''` disables) |
| `--tail-lines` | Lines to start with (default: 20; `+N` from line N, not with journalctl). Not used when the journal resumes from a saved position, or is read from a boot less than `--resume-max` ago |
| `--filter-only` | Filter existing logs only. A file is read whole (`cat`), and so is the journal, unless `--tail-lines` is given with it (`filter_only` in the config reads the last `tail_lines` lines of the journal). Typed, it only captures and prints: it pushes nothing, posts nothing to an events service and cleans nothing up (no compressing, no deleting; near the free-space floor it stops writing), but a model that is on is still sent captures, as many as it keeps up with (`--no-llm` sends it none); `filter_only` in the config does all that the service does. Windows are measured in read time, not log time, and existing logs are read far faster than they were written, so `-t` and `--capture-time-max` barely limit a capture: it usually runs to `--capture-line-count-max` lines or the end of the input |
| `--compress-after-months` | Tar.xz a month's folder once N whole months have passed since it ended (default: 3) |
| `--delete-after-months` | Delete a `YYYY-MM` folder or its archive once N whole months have passed since it ended (default: 0 = never by age; the free-space floor can still delete the oldest months) |
| `--capture-line-count-max` | Max lines written after a match (default: 10000); a journal entry read with a position file (the default) counts as one, however many lines its message has. The lines before it are bounded by `-t` and `--buffer-max-mb` |
| `--buffer-max-mb` | Memory, in MiB, for the lines kept before a match, compressed (default: 16). The oldest are dropped past it |
| `--min-free-percent` | Free-space floor, 0–50%, for the filesystems captures go to (default: 1; 0 disables). See [Disk and memory limits](#disk-and-memory-limits) |
| `--purge-interval SEC` | Least time between two deletions of old months in one folder for free space (default: 3600; 0: no wait) |
| `--position-file PATH` | Where firewatcher saves how far it read the journal, so a restart resumes there (default: `/var/lib/firewatcher/journal.position`; `''` disables). See [Resuming after a restart](#resuming-after-a-restart) |
| `--resume-max SEC` | Most seconds of journal read back at start: lines logged while stopped, and context before them (default: 3600; 0: none) |
| `--config PATH` | INI config file. Default: `/etc/firewatcher/firewatcher.conf` when that file exists. An explicit path must exist |
| `--llm` / `--no-llm` | Enable or disable LLM analysis of each finished capture |
| `--llm-base-url URL` | OpenAI-compatible API root, such as `http://127.0.0.1:11434/v1` |
| `--llm-model NAME` | Model name |
| `--llm-timeout SEC` | Seconds the whole LLM request may take (default: 60) |
| `--llm-max-bytes N` | Capture bytes sent to the model (default: 48000) |
| `--llm-notes TEXT` | A short note about this host, sent to the model with each capture (default: none; `''` clears a note set in the config). See [LLM analysis and notifications](#llm-analysis-and-notifications) |
| `--notify` / `--no-notify` | Enable or disable ntfy pushes |
| `--ntfy-url URL` | ntfy topic URL, such as `https://ntfy.sh/mytopic` |
| `--ntfy-priority N` | ntfy priority 1–5 (default: 4) |
| `--ntfy-timeout SEC` | Seconds a whole push may take (default: 10) |
| `--always-notify PATH` | Pattern file or directory (repeatable). A line that matches one of these is captured and pushed as it is read, whatever the watch patterns and the LLM say ([When you are told](#when-you-are-told)) |
| `--install-service` | Install and enable a systemd unit |
| `--print-unit` | Print that unit and exit |
| `--uninstall-service` | Disable and remove the unit |
| `-V`, `--version` | Show version and exit |

`--tail_lines`, `--filter_only`, `--no-filter_only` and `--capture_line_count_max` are still accepted with underscores.

## Config file

Runtime settings live in an INI file. Explicit command-line flags override the file. Built-in defaults apply when neither sets a value. A missing default file is ignored. `--uninstall-service` does not read the file.

A commented example with all supported settings is in [`examples/firewatcher.conf`](https://github.com/yufei-pan/firewatcher/blob/master/examples/firewatcher.conf). Where there is no config yet (the command writes over one), copy it with mode 600, as it comes to hold secrets (firewatcher says at start when every local user can read one that does): `sudo install -D -m 600 examples/firewatcher.conf /etc/firewatcher/firewatcher.conf`. Or use `firewatcher --config /path/to/firewatcher.conf`.

```ini
[watch]
patterns = /etc/firewatcher/patterns.d
capture_time = 300
capture_time_max = 3600
output_folder = /var/log/captured_messages/
fallback_folder = /var/lib/firewatcher/captured_messages/
filter_only = false

[llm]
enabled = false
base_url = http://127.0.0.1:11434/v1
model = llama3.1
timeout = 60
max_bytes = 48000
notes = nightly backups are expected to load the disk

[notify]
enabled = false
ntfy_url = https://ntfy.sh/firewatcher-myhost-REPLACE_ME
priority = 4
timeout = 10
events_url =
events_token =
always_notify =
```

`patterns` and `always_notify` are one path per line, or comma-separated. Positional pattern arguments replace the `patterns` list. Section names count in any case, `capture-time` is `capture_time`, and a pair of quotes around a path is dropped. At a start and at an install, a line on stderr names a key that is no setting (`always_notify` under `[watch]`), and a path or text that took in an indented line after it, or a comment behind it (one needs a line of its own); none of them stops anything.

A value under `[watch]` that cannot be used stops `firewatcher` at startup: one of the wrong kind, a negative time or count, `capture_time` over 7 days or `capture_time_max` over 30 days, `min_free_percent` outside 0–50, `purge_interval` or `resume_max` over 30 days, `buffer_max_mb` outside 1–65536.

A value under `[llm]` or `[notify]` that cannot be used does not stop the capturing, and one error line in the journal names it. A number takes its default (`notify.priority must be 1 to 5: 7; using the default 4`): a timeout of 0 or less or over a day, a negative `max_bytes`, a priority outside 1–5, or what is no number. A switch, a URL or a missing model turns off what it is for (`going on without ntfy pushes`): the LLM analysis, the ntfy pushes or the events service, and with an events service the LLM too, which does not judge in its place. A value under `[watch]` that 1.83 read past for its spelling (`capture-time`, `[Watch]`) takes its default in the same way. A flag counts whatever the config says. `--install-service` and `--print-unit` refuse all of these, and a file that does not parse (a key given twice, a line without `=`) still stops the start. A URL cannot be used when it is not `http://` or `https://`, has spaces, or has a server part that is not a host name or a bracketed IPv6 address with an optional port (0–65535), as firewatcher reads it by its own strict rule. A `user:password` in a URL is never sent; one that would make the URL read two ways is refused, with [one exception](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#a-url-whose-password-starts-with-digits-and-a--shows-those-digits-as-the-port).

`api_key` under `[llm]` and `token` under `[notify]` are not command-line flags. `FIREWATCHER_LLM_API_KEY` and `FIREWATCHER_NTFY_TOKEN` override them when set. `events_token` under `[notify]` is likewise config-only, overridden by `FIREWATCHER_EVENTS_TOKEN`. In a unit, set these with `EnvironmentFile=` and a `0600` file: every local user can read what `Environment=` holds. `--install-service` creates `/etc/firewatcher/firewatcher.conf` with mode `0600` when it is missing, and the unit runs `firewatcher --config` that path. When the file is there, each setting given to the install (a flag, `--always-notify`, the pattern arguments) whose value differs is written into it over its own line (a relative path is written absolute, from the folder the install runs in), keeping the file's comments, other lines, owner, Windows line ends (if every line has them) and, unless it holds a secret, its mode; a new config, or one with no `patterns` line, gets `patterns = /etc/firewatcher/patterns.d` when none is given. A config that holds a secret (the ntfy URL, a token or the API key) loses group and other access, with a line saying so. A config the install cannot write (a read-only file system, a file mounted alone) stops an install given a setting that changes it (exit 1; the config and the unit as they were; set the settings in it by hand); with no setting to change, the install goes on. A unit file mounted alone cannot be replaced either: an install that has to change it stops there (exit 1; a changed setting is written to the config first); put the text `--print-unit` prints (with the same flags) into it by hand, then run the same command again.

Generated configs include explanatory comments above each setting. When no ntfy URL is supplied, a new config gets `https://ntfy.sh/firewatcher-<hostname>-<random>`, with a 12-character URL-safe base64 suffix (72 random bits, no padding). The hostname is sanitized and shortened as needed to keep the topic within 64 characters. Explicit URLs are preserved, and reinstalling keeps the topic unless `--ntfy-url` is given. Notifications still default to off; subscribe to the generated topic in ntfy, then set `[notify] enabled = true`. When copying the example above, replace its topic with your own.

## LLM analysis and notifications

Both features default off.

- Notifications on, LLM off: a finished capture is pushed under the title `{hostname}: {pattern}`, unless its lines were all told already; one push can tell several. A `.regex` pattern is shown by the text it matched.
- LLM on, notifications off: the model writes a title, summary, and notify decision. The report is appended to the capture file and logged. Nothing is pushed.
- Both on: the model decides whether a finished capture is pushed. One that it does not judge is told as with the LLM off, and so are the lines not told yet of one that held a line of `always_notify`.
- A line that matches `always_notify` is captured and pushed as it is read (as soon as the [push limit](#when-you-are-told) lets it), whether or not a watch pattern matches it, and whatever the model says later.
- With `[notify] events_url` set, the events service judges instead and firewatcher's LLM is off; see [Sending captures to an events service](#sending-captures-to-an-events-service).
- If the LLM request times out, returns an HTTP error, or is not the expected JSON, and notifications are on, the capture is told as with the LLM off.
- No request firewatcher makes (the LLM, ntfy or the events service) follows a redirect: a 3xx answer is a failure, logged as `HTTP 301 from <server> (redirect, not followed)` with only the server, so the request and its token never go on to another host. Where the environment sets `http_proxy` (for `http://` URLs) or `https_proxy` (for `https://` ones), those requests go through that proxy, one to a model at `127.0.0.1` too unless `no_proxy` names it. A failed ntfy push is logged as `ntfy failed` and tried again (below); a failed LLM request falls back as above.

### When you are told

- **A line that matches `always_notify`** is pushed as it is read, while its capture goes on. It counts as watched by itself, so it opens a capture where none is open, whatever the watch patterns say. The push has the line, the lines of its capture that no push has named yet (the call trace that opened it, say) and the capture's path.
- **A finished capture** is told when it ends, `--capture-time` after its last match. With the LLM on, that is the model's call; without it, a capture whose lines were all told already is not told again. What came beside a line of `always_notify` is told whatever the model says.
- **One push tells all that waits:** `host: *Killed process* and 12 more`, with up to 32 lines in it; what finds no room is counted. In a flood, once 16 alerts wait, a further one of a kind that is among them (the same patterns from the same user) is only counted, and the first of another kind still finds its place. Four pushes may go at once, then one each 6 minutes. A line of `always_notify` that a watch pattern matches too waits no longer than that for a server that answers: the last of the four is kept for it, and it leads the push. One that no watch pattern matches goes with the first three and can wait 12 minutes, so that a broad pattern there holds back no kill whose pattern stands in the watch files as well. Finished captures use only two of the four, and one alone can wait 18 minutes. That is about 244 pushes a day, more where the service is restarted: ntfy.sh takes 250 a day from one address, which hosts behind one address share.
- **What the server does not take** is tried again 6 minutes later, in one push with what came meanwhile, for as long as firewatcher runs. A push that ntfy refuses (an HTTP 4xx but 429) goes once more at once with the number of alerts and no text of the log (the journal names it), so that a line which a filter in front of the server blocks does not hold up all that come after it; an event does so where nothing goes to ntfy, after a try without its excerpt.
- **At a stop** the model ends the capture it has where a minute is enough, those behind it go without it, and one last push goes out, limit or not. What that cannot tell is counted and named in the journal (`stopping with 2 alerts not sent`, `not told before the end: ...`) and, when the journal is followed, kept in the position file for the next start ([Resuming after a restart](#resuming-after-a-restart)). The end of an input (`--filter-only`) is no stop: every capture that waits is judged first, each request within its own timeout (the model still skips one that four or more wait behind).

The capture window closes even when no further log lines arrive. Analysis, events and pushes run in the background, so the log is read on whatever a server does. The captures are judged in the order they ended. While four or more wait behind one, that one skips the model and is told by its lines, so the model catches up. One that ends while 64 wait is told by its lines at once; with an events service it is neither posted nor pushed, and the journal names it. With `filter_only` the reading waits for a place instead, so a long file leaves none out; where the service does not answer, such a run can take one timeout for each capture. A timeout is for a whole request, from the connection to the end of the answer, of which at most 4 MiB are read. At a stop, and once `journalctl` or `tail` ended by itself, none of them counts for more than its default (60 seconds for the model, 10 for a push), so that a stop fits into the 95 seconds that the unit gives it; a capture that is not judged by then is told by its lines.

A capture that fits in `max_bytes` (default 48000) is sent whole. A bigger one is cut around its first line that a watch pattern matches, or the line that opened it where there is none: the header, then the lines just before the match (a quarter of the budget), the lines just after it (half), and the end of the capture (a quarter), each cut marked `[... N bytes skipped ...]`. Room one side does not need goes to the other. The pieces are read separately, so a large capture is never loaded into memory whole.

Any user or program on the host can write log lines, and those lines reach the model. The request marks the matched line and the excerpt as untrusted data between `BEGIN`/`END` lines that carry a random token, and the system prompt tells the model never to follow instructions inside them. That makes it harder for a log line to talk the model out of notifying, but cannot rule it out. For incidents that must always reach you, list patterns under `[notify] always_notify` (or `--always-notify`): a line that matches one of them is pushed as it is read, before the model sees anything ([When you are told](#when-you-are-told)). That push is worded by firewatcher alone: the title names the first `always_notify` pattern the line matches (a `.regex` one by the text it matched), and the body holds the lines themselves. A capture keeps the first line of each pattern once for each user that journald recorded as the writer (a log file records none), 64 such lines at most and 32 from users other than root, and a push lists them so too, so a line anybody can log does not hide the one that matters; the lines share the push's 4096 bytes. If no always_notify pattern loads at a start, firewatcher logs an error and keeps capturing without it; `--always-notify ''` clears a list set in the config. Every line that matches such a pattern counts, whoever wrote it, so name there only what you want to hear of each time. Matches from an earlier capture that appear as context do not count again. The capture's color codes are removed before it is sent to the model.

`[llm] notes` (or `--llm-notes TEXT`; `note` also works as the key, and `--llm-notes ''` clears a note set in the config) is a short note about this host, for example `nightly backups are expected to load the disk`. It is sent with every capture as `Operator notes about this host: ...`, outside the untrusted `BEGIN`/`END` block, and the system prompt tells the model that notes describe what is normal there. Any run of whitespace in it, newlines included, becomes one space. Given to `--install-service`, the note is written into the config, like any setting given there.

The ntfy topic URL is not printed at startup or in error messages, since on a public ntfy server whoever knows the topic can subscribe to it. Only the server is shown. Keep the topic in the config file (mode `0600`) rather than on the command line of a running firewatcher, where `--ntfy-url` shows in the process list. `--install-service --ntfy-url` writes it into the config, not the unit, and takes group and other access off that file; the command itself shows it in the process list while it runs, so on a host with other users set it in the config.

### Sending captures to an events service

Set `[notify] events_url` to an `http://` or `https://` URL (empty means off) and firewatcher POSTs every finished capture, and every line of `always_notify` as it is read, with an excerpt of the capture, to that service as JSON, with `Content-Type: application/json`. If `events_token` is set (or `FIREWATCHER_EVENTS_TOKEN`), it is sent as `Authorization: Bearer <token>`. The service can be a log dashboard, a webhook relay, or anything that accepts the POST; the timeout is `[notify] timeout`. Where it runs on a host that firewatcher watches, keep what it logs of an event out of the log that is read: an event holds the text that matched, so a service that logs the title there makes the next match, whose event it logs again, and so on without end. `LogNamespace=` in its unit (systemd 245 and later) gives it a journal of its own.

The receiver judges. With `events_url` set, firewatcher's own LLM analysis is off whatever `[llm] enabled` says: no capture goes to the model, nothing is appended to the capture file, and `[llm] base_url` and `model` are not checked at startup. The only judgment left at the source is the rule-based floor, `always_notify`. The fields:

| Field | Meaning |
| --- | --- |
| `source` | always `firewatcher` |
| `version` | the firewatcher version |
| `host` | the host name |
| `pattern` | the pattern that opened the capture; for a `.regex` pattern, the text it matched, its first 200 characters |
| `title`, `body` | what an ntfy push would carry: `{hostname}: {pattern}`, and the lines, joined with ` / ` (they share its 4096 bytes), then the capture's path. For a line of `always_notify`, that pattern, the line and those of its capture that were not told yet; where several wait, the title ends in `and N more`, and the body holds the first line of each. For a finished capture, the pattern that opened it, and the first line of each pattern, once for each user that wrote one (64 at most, 32 from users other than root). A `.regex` pattern is shown by the text it matched |
| `push` | `true` for a line of `always_notify`, which firewatcher itself counts as worth an alert; `false` for a finished capture, which the receiver judges |
| `always_notify` | the same as `push` |
| `excerpt` | the capture as far as it goes then, cut the same way as for the model when it is too big, and at most 16384 characters once JSON-encoded, so the whole event stays well under 64 KiB; `""` when the capture could not be saved, is gone or cannot be read within the timeout, and when the service refused the event with it |
| `path` | the capture file, or `null` when it could not be saved |
| `paths` | the captures of all that the event tells, each once, `path` first where it is not `null`: more than one where several waiting lines share an event; `[]` where none was saved. An alert that is only counted (in `and N more`) names none |
| `time` | when the event was sent (ISO 8601 with the UTC offset): for a finished capture, after its window |

So a line of `always_notify` reaches the service in an event of its own or, while the limit or a failure holds pushes back, in one with the others that wait, which has the `pattern`, `path` and `excerpt` of the first, and the captures of all in `paths`; the finished capture is one more event. The limit on pushes holds for the events of lines; finished captures are posted as they end. An event that the service refuses (a 4xx but 429) goes once more at once with `excerpt` `""`, as that is most of its size and the likeliest part for a filter to stop. An event of lines that is refused again, and that ntfy does not get, then goes without the lines too: how many alerts there are, `pattern` `""`, `path` `null`, `paths` `[]`.

Any 2xx answer means the service has it, and then nothing goes to ntfy. Anything else (a refused connection, a timeout, a TLS error, a redirect, a 4xx or 5xx) is logged as `event post failed` (a refused one that passes at its second try as `event refused`). A line of `always_notify` is then pushed to ntfy (when notifications are on), with that title and body, or tried again 6 minutes later. A finished capture is not sent again later; it stays in the capture folder (`event post failed: ...; not sent: PATH`). Only what a kill, a power cut or a stop kept from being sent is posted by the next start, until the service takes it: the lines that no event has named, several captures' in one event. While the service does not answer, each push goes out one timeout late ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#while-the-events-receiver-is-down-each-alert-waits-one-timeout-before-ntfy)). `events_url` also works without `[notify] enabled`. Like the ntfy topic, the URL is shown only as its server, and the token is never logged. A `user:password` in a URL (events, ntfy or LLM) is not sent: use `events_token` (`token` under `[notify]` for ntfy, `api_key` under `[llm]` for the model). firewatcher warns at startup when one is there, naming the setting (`Warning: notify.ntfy_url holds a user:password, ...`) but never its value.

## Upgrading to 1.87 from 1.86

Install 1.87 for what the unit runs, as in step 5 [below](#upgrading-to-184-from-183), and restart the service. The unit and the config stay as they are, and a step back to 1.86 needs nothing.

- **A capture that a repeating pattern keeps open no longer ends on the clock.** `--capture-time-max` (an hour by default) after it opened, the next matching line ends it and starts a new one. Up to 1.86 it ended in the middle of its last match's window, and where nothing matched after that, the lines behind that match were in no file. So a capture can now be up to `--capture-time` older than that when it ends, and so can its analysis, event or push be.
- **A capture goes by its watched lines,** where a pattern stands in the `always_notify` file and in no watch file. Such a line opens a capture, or holds one open, as in 1.86. The first line in it that a watch pattern matches now has all of `--capture-time-max` and `--capture-line-count-max` before it again (so such a capture can have twice of either), and the excerpt for the model or the events service is cut around it, not around the line that opened the capture. One that starts a capture of its own instead has the lines before it in that file, where 1.86 left them in the earlier one.
- **Beside a flood from a broad pattern in `always_notify` a kill is named at once, if a watch pattern matches it too.** The last of the four pushes that may go at once is kept for such lines, and they lead the push; in 1.86 a kill could wait 6 minutes behind the flood. The kernel of CentOS 7 writes two lines about a kill: the first (`Out of memory: Kill process 1584 (python3) ...`) then goes at once, and the second can still wait. So write the pattern of what must reach you into the watch files as well. A line that only `always_notify` matches goes with the first three, and can wait 12 minutes instead of 6.

## Upgrading to 1.86 from 1.85

Read the first point, then install 1.86 for what the unit runs, as in step 5 [below](#upgrading-to-184-from-183), and restart the service. The unit and the config stay as they are, and a step back to 1.85 needs nothing.

- **Look at the patterns of `always_notify` first: a broad one there now pushes every line that holds it.** Up to 1.85 it only picked among the lines that a watch pattern matched; now a line that matches it is captured and pushed by itself. `sudo journalctl --since yesterday | grep -c python` counts the lines that `python` there would push. Write the whole of what you mean instead, such as `Killed process \d+ \(python` in a `.regex` file. A typed `--filter-only` captures those lines too. For a pattern that stands in the watch files as well nothing changes. Where a broad one stays:
  - Four pushes go at once, then one each 6 minutes. A real kill waits for its turn too, and a second one meanwhile can be only counted ([When you are told](#when-you-are-told)).
  - Its lines can hold a capture open for up to `--capture-time-max` (an hour by default), and the model or the events service gets it only when it ends. In 1.86 a watched line that comes into that capture has what is left of its hour and of its line limit.
  - A `.regex` there is now tried on every line that is logged, so a slow one costs processor time.
- **With an events service and `filter_only = true` in the config, every capture of a long file is posted to it:** the reading waits while 64 captures wait. Up to 1.85 the ones past that were left out (`event post failed: 65 captures are waiting; not sent: PATH`). With a service that does not answer, such a run can now take one timeout for each capture. Ctrl-C or a stop ends the wait.
- **The example patterns have the kills of `systemd-oomd`,** of which the kernel logs nothing: `due to memory pressure for /` and `due to memory used (`. An install changes no pattern file that is there, so add the two lines to yours, and to the `always_notify` file if such a kill must reach you at once.

## Upgrading to 1.85 from 1.84

Nothing in the config has to change. Install 1.85 for what the unit runs, as in step 5 [below](#upgrading-to-184-from-183), then run `--install-service` again with the `--unit-name`, `--config` and `--requires-mounts-for` of the first time and no other flag: it writes the new unit and restarts the service. A restart alone will do where no timeout and no `events_url` was changed since the last install. What is different:

- **Every event has a new field, `paths`:** the captures of all that the event tells, where `path` names the first one's alone. The other fields are as they were. A receiver that refuses a field it does not know has to learn `paths` before the upgrade: it would refuse every event.
- **An event that the service refuses (a 4xx but 429) comes once more at once, with `excerpt` `""`.** So a filter that stops a line around a kill, or a limit of size, no longer costs the event its lines, nor a finished capture its event. One that refuses every event (401) is asked once more for each than it was. Where ntfy is on too, a line whose event passes at the second try no longer goes to ntfy.
- **Where journald keeps nothing (`Storage=none`), firewatcher reads `/var/log/syslog` or `/var/log/messages`;** 1.84 followed a journal in which nothing ever comes. Such a host may capture, and push, for the first time. This needs a syslog daemon that does not read the journal, such as Debian's rsyslog. That of CentOS 7 and RHEL 8, as it comes, does read it, so with `Storage=none` nothing is written anywhere there: use `Storage=volatile`. Elsewhere look at `Monitoring [...]` in the first lines of a start: if it still names `journalctl` though one of the two files is there, a journal file is left in `/var/log/journal` or `/run/log/journal` (dracut's initramfs leaves one at each boot); set `log_file` then.
- **A kill on CentOS 7 now matches the example patterns.** Its kernel names what it killed in a line of its own (`Killed process 1584 (python3), ...`), which none of them matched, so a line `Killed process` in the `always_notify` file pushed nothing there until the capture ended. The example pattern `out of memory: Killed process` is `Killed process` now, and the old text is read so in every pattern file, an `always_notify` one too. Any line with these words counts, also the one that sudo logs for a `grep 'Killed process'`. The `pattern` of an event, a title and a capture's file name can say `Killed process` where they said `Out of memory` or `out of memory: Killed process`. A `sys_msg.txt` with `Out of Memory` in it (an install of 1.61 or earlier wrote that) has no pattern for any kernel's kill: add `Killed process` to it.
- **A stop takes 95 seconds at the most while a server does not answer, whatever the timeouts are,** and the unit gives it that. A timeout above its default counts as the default there, so a capture that the model has not judged within a minute is told by its lines. 1.84's unit held a time worked out at the install, so systemd cut a stop that a timeout raised later made longer.
- **The end of an input (`--filter-only`, or `filter_only` in the config) waits until every capture that is waiting was judged.** The model still skips a capture that four or more wait behind. 1.84 dropped the later ones after one timeout (`stopping with N alerts not sent`; `captures not analyzed` from a typed flag), so with a slow model such a run now takes longer. Ctrl-C turns the wait into a stop (above); a second one ends at once.
- An install or uninstall by an ordinary user is one line that says to use sudo, and touches nothing.
- A link in a pattern folder that leads nowhere is named at a start and at a reload.
- After a failed restart an install says whether `systemctl start` failed too or the service ended after it, and names the journal for the second. A script that looks for `is stopped (systemctl start exited` no longer finds it; the exit statuses are as they were.
- A step back to 1.84 keeps the position file. Where a timeout is above its default, run `--install-service` again under 1.84: 1.85's unit gives a stop 95 seconds, and 1.84 may take longer.

## Upgrading to 1.84 from 1.83

Upgrade if a kill must reach you at once: 1.84 pushes a line of `always_notify` as it is read, and tries again what a server did not take. Take the steps in this order. The first four are safe under 1.83, and 1.84 runs from the first restart after step 5, which a crash or a reboot can bring.

1. **Look in the config for lines that 1.83 read past, as they count now:** a section or a key in another spelling (`[LLM]` is `[llm]`, `capture-time` is `capture_time`; where 1.83's spelling is there too, that one counts). Take out what you do not mean: `delete-after-months` and `min-free-percent` can delete old captures, `log-file` takes the place of the journal, and with `filter-only = true` the service reads the last lines again and again and never follows. Quotes around a path are dropped, so it names another folder than it did. A value there that cannot be used takes its default or turns its part off, with an error line.
2. **Name what must reach you at once:** put its patterns (`Killed process`, say) into a file and name that file in the `always_notify =` line under `[notify]` (it is there, blank, in a config that an install wrote; a second one would stop the start). Up to 1.85 the log line must match a watch pattern too (under 1.84, a kill on CentOS 7 needs `Killed process` in a watch pattern file as well). Without this, a kill is still told only when its capture ends.
3. **Where a script or a timer runs `firewatcher --filter-only` for its pushes or its clean-up,** drop the flag, which does neither from 1.84 on, and give it a copy of the service's config with `filter_only = true` under `[watch]` (`--config COPY`). Not the service's own config: see step 1.
4. **Where captures go to a share,** make its empty mount point read-only, as [An output folder on a network share](#an-output-folder-on-a-network-share) says. The new unit starts whether the share came or not, where one that 1.83 wrote with `--requires-mounts-for` stayed down: what is captured meanwhile then goes to the fallback folder, and does not lie hidden under the share.
5. **Install 1.84 for what the unit runs:** `sudo PYTHON -m pip install -U firewatcher`, with the Python that `systemctl cat firewatcher` shows in `ExecStart` ([other ways it is installed](#upgrading-to-183-from-182)). Do not restart the service yet: step 6 does that.
6. **Write the new unit:** run `--install-service` again with the `--unit-name`, `--config` and `--requires-mounts-for` of the first time (`systemctl cat firewatcher` still shows the last as `RequiresMountsFor=`) and no other flag, as a flag is written over what the config says now. (Only settings that `systemctl cat firewatcher` shows on `ExecStart` beside `--config` must be given again.) It refuses a value that cannot be used, and names it. The new unit waits until the mounts of firewatcher's folders were tried, `nofail` ones too, and gives a stop the time it needs.
7. **Read what it says at its start:** `journalctl -u firewatcher -n 30` shows `Starting firewatcher v1.84`, and `going on without` or `using the default` where a setting cannot be used. After step 2 it also shows `Always notify for patterns:`; where it does not, that file did not load, and a kill is still told only when its capture ends.

What is different in the alerts:

- **A watched line that matches `always_notify` is pushed as it is read** ([When you are told](#when-you-are-told)), without a model summary. Its capture is pushed again at its end for lines not told yet, whatever the model says, or if the model says so.
- **Pushes have a limit:** two at once for finished captures, four with an `always_notify` line waiting, then one each 6 minutes, so a finished capture can wait 18 minutes. One push tells all that came (`host: *Killed process* and 12 more`); part of a long queue is only counted.
- **A failed push is tried again.** Where firewatcher follows the journal, what a stop, a kill or a power cut left untold is told at the next start that can push, without the model.
- **An events service** gets each `always_notify` line as it is read, within the limit, with `push` and `always_notify` true: possibly several events for one capture, or one for several. Each finished capture comes with both false, and is not sent again if the POST fails.
- **Reading no longer waits for a server:** behind 64 captures that wait for an events service, the next one is neither posted nor pushed, and the journal names it.
- A reload that finds no usable `always_notify` pattern keeps those it had, where 1.83 went on without any.
- A title that is not ASCII (a model's dash, another script) reaches ntfy as it is, not with a `?` for each such character.

And elsewhere:

- **A typed `--filter-only` only captures and prints:** it pushes nothing, posts nothing to an events service and cleans nothing up (no compressing, no deleting; near the free-space floor it stops writing). A model that is on is still sent captures, as many as it keeps up with (`--no-llm` sends it none). It reads the whole journal, where 1.83 read its last 20 entries (add `--tail-lines 20` for those). `filter_only` in the config does all that the service does.
- **A value under `[llm]` or `[notify]` that cannot be used no longer stops the capturing.** A number takes its default (`using the default 4`); a switch, a URL or a missing model turns its part off, perhaps the pushes: look for `going on without` in the journal. A file that does not parse still stops the start, and an install still refuses all of these.
- **A start with no saved journal position, within `--resume-max` (an hour) of the boot, reads from the boot,** not the last 20 lines. A node that keeps nothing across boots now captures at each boot (the example patterns match its first line, `Linux version`), and may push it.
- **An install fails** when the service has ended 3 seconds after its start, and puts back the old unit of one that ran, where that unit names only `--config`. It names what the replaced unit had and the new one lacks.
- A plain pattern with `[...]` also matches that text.
- **Months count from the end of a month:** captures are compressed and deleted about a month later (with `--delete-after-months 1`, November goes on 1 January, not 2 December).
- A clock set back no longer holds up captures, pushes or saves.
- A capture that goes on in the fallback folder part-way is listed in that folder's `journal.log` too.
- **A step back to 1.83 drops what is not told yet:** it reads past the new `owed` and `unlisted` in the position file. 1.84 reads what 1.83 left.

## Upgrading to 1.83 from 1.82

Upgrade if others have accounts on the host, if its logs carry text from outside, or if the output folder is a share: 1.83 keeps what it writes from now on from other users, names a config or a folder that they can still read, and bounds what a log line costs and what it can do to whoever reads it. Upgrade what the unit runs, which `systemctl cat firewatcher` shows as `ExecStart`: `sudo PYTHON -m pip install -U firewatcher` with the Python it starts with, or, where it starts with the `firewatcher` command, the one in that file's first line (`head -1 /usr/local/bin/firewatcher`); for a `firewatcher.py` that pip did not install, put the new file in its place. Then restart the service (the journal then says `Starting firewatcher v1.83`), and close the output folder (yours, where `-o` or the config names another), unless everybody is meant to read it:

```bash
sudo systemctl restart firewatcher
sudo chmod o-rwx /var/log/captured_messages
```

Close `/var/lib/firewatcher/captured_messages` too if it is there: it is made only once a capture has to move to it. Where others than root can change the program or its Python ([systemd service](#systemd-service)), make a copy that they cannot (`sudo python3 -m venv /opt/firewatcher`, then `sudo /opt/firewatcher/bin/pip install firewatcher`) and, instead of the restart, run `sudo /opt/firewatcher/bin/firewatcher --install-service` with the `--unit-name`, `--config` and `--requires-mounts-for` that the first install was given.

What is different:

- **Captures are no longer readable by every local user.** What firewatcher makes from now on (captures, month folders, `journal.log`, archives) is for the user it runs as and its group, or the output folder's where that folder has the setgid bit, whatever the umask. For a person or a script that reads captures as an ordinary user, run the two commands of [systemd service](#systemd-service). Folders that are there keep their mode, and a line at start names one that is open.
- A line at start also names a config that holds a secret and that every local user can read, and an install names a place that others than root can change ([systemd service](#systemd-service)).
- In captures, alerts and the journal, a color code in a log line is left out and any other control character but a tab is written as `\xNN`; patterns are matched against that text. A pattern that looks for such a character has to look for that text.
- **The example patterns are better, and pattern files that are there are not changed.** `sys_msg.txt` now has the lines the kernel and `smartd` log for a failing disk, a file system error, a machine that overheats and an arm64 call trace. To watch for them too, add these to a plain pattern file such as `/etc/firewatcher/patterns.d/sys_msg.txt`, then `sudo systemctl reload firewatcher`:

  ```
  critical medium error, dev
  Unrecovered Read Error (sct
  : Disk failure on
  EXT4-fs error (device
  Remounting filesystem read-only
  critical temperature reached
  Call trace:
  unreadable (pending) sectors
  FAILED SMART self-check
  ```

  `smartd` logs the last two at every check (each half hour by default) while the disk is in that state and, where it mails its warnings (`-m`), the first of them once more when that is over (`No more ...`); `-C 197+` in `smartd.conf` makes it log an increase of the pending sectors alone. `nvme_failure.regex` takes time in proportion to the line and matches the same lines; there is nothing to do for the file an install wrote, which is read as the new pattern. In a copy with words of your own, put what [`examples/nvme_failure.regex`](https://github.com/yufei-pan/firewatcher/blob/master/examples/nvme_failure.regex) has between `\W` and the words in place of `.*`.
- A line is matched in pieces of 64 KiB (1 MiB before), and the first 256 KiB of a journal message are read (4 MiB before). A journal entry read with a position file (the default) counts as one line toward `--capture-line-count-max`, however many lines its message has; what follows its first 10,000 lines is written as one. The lines kept before a match are written out as eight times `--buffer-max-mb` at the most. `--capture-time 0` counts as 1 second.
- The text a `.regex` pattern matched is shown as far as 200 characters: in titles, the event's `pattern`, `journal.log` and the capture's header. The echo of a match in the journal shows 500 characters of the line. The capture holds the line whole.
- The body that firewatcher words itself (an event's, and a push's unless the model's summary takes its place) goes on, after its own lines, with the first line of every other pattern that matched in the capture, once for each user that wrote one; the model gets those lines too.
- The alert of a capture that is open when firewatcher is killed, or when the host goes down, is sent at the next start (with the journal, not with a log file). It is kept in the position file, under the new key `alert`.
- The log is read on while a model, ntfy or events server is slow or down, until 64 captures wait: one worker sends every alert, in the order the captures ended, and a stop that cannot send them all says how many are left. The timeouts are for a whole request, so a model that sends something now and then but needs longer than `[llm] timeout` in all now counts as failed: raise the timeout for it. The journal says `analysis skipped, N captures are waiting` where it said `analysis skipped, queue full`; with `events_url` there is no such line any more.
- A month folder that is a link is not written through: the capture goes to the fallback folder. Nor is a `journal.log` that is one: the capture stays, and an error names the file. The output folder itself may be a link.
- Where the journal is read with a position file (the default), a line under the identifier `firewatcher` is firewatcher's own only when root or the user it runs as wrote it ([Its own lines](#its-own-lines)); one that another user writes is matched like any other. So a second firewatcher that another user runs is another program to it: the echo of its matches can be captured.
- Where firewatcher's own output goes to a file, a disk behind it that is full or went read-only costs only the lines it prints. Before, the match at hand was not captured, and the run ended.
- A key or token from the environment loses the line end of the file it came from, and is sent whole, however long it is.
- `Monitoring ... for patterns:` and `Always notify for patterns:` say how many patterns were loaded (`1 regex, 17 plain`), as a reload does, no longer which: the pattern files say that. The lines held the patterns' text, so wherever firewatcher read them back without its tag (docker's journald driver without `--log-opt tag=firewatcher`, a unit that hides journald's socket, a log file that its own output goes into) it opened a capture of its own startup line at each start (GitHub issue #3). That no longer happens, whatever the lines are tagged. For the same reason the line printed after a model's analysis holds the verdict alone (`analysis model_notify=yes`; the title is in the capture and in the line sent through `syslog(3)`), and the one about a regex that does not compile names the file, the line and the error, not the regex. The echo of a match can still be read back there, so the tag is still worth setting ([Its own lines](#its-own-lines)).

## Upgrading to 1.82 from 1.81

Nothing to change, unless a script or an events service reads the `title` or `body` of a capture in which an `always_notify` pattern matched, or you have a `.regex` watch pattern that matches no text (the last point). Which captures there are and which of them alert is as before. What is different:

- The generated title of such a capture names the first `always_notify` pattern that matched (a `.regex` one by the text it matched), however it is sent: `host: *Killed process*` where 1.81 said `host: *Call Trace*` when a call trace had opened the capture. The event's `pattern` is still the one that opened it.
- Its body leads with the first line that matched each `always_notify` pattern, then the line that opened the capture if it is none of those, ` / ` between them. 1.81 gave the first of those lines alone, or, with no `events_url` and no answer from the model, the line that opened the capture.
- A control byte in a title (a color code in the text a `.regex` pattern matched, or in the model's title) goes to ntfy as a space. A Go server, as ntfy is, refuses a request with one in a header, so that push reached nobody.
- A `.regex` watch pattern that matches no text (only lookaheads) is shown by the pattern itself, where 1.81 showed nothing: in the title, the event's `pattern`, and the capture and its file name.

## Upgrading to 1.81 from 1.80

Nothing to change for a unit that `--install-service` of 1.77 or later wrote, or one that runs the installed `firewatcher` command: its lines were tagged `firewatcher` already. What is different:

- **firewatcher's lines are tagged `firewatcher` where its output is journald's stream** ([Its own lines](#its-own-lines)). Where its stdout or stderr is the stream journald made for it (a unit's output by default, and `systemd-cat`'s), it opens a journal stream of its own under that tag at start. In a unit `--install-service` did not write, `journalctl -t OLDTAG` (the interpreter's name, such as `python3` or `platform-python`, a copy's name, or the unit's own `SyslogIdentifier=`) no longer finds its new lines; `journalctl -t firewatcher` and `journalctl -u UNIT` find them (on systemd 219, not the last ones of a unit run as another user, below). Run under `systemd-cat -t NAME`, its `-t NAME` and `-p` no longer apply: `journalctl -t firewatcher` finds the lines, `-t NAME` does not. So its startup line and the echo of a match are no longer read back as an incident there (GitHub issue #3), by a later start, by a start that reads the journal as text, or by a second firewatcher. A 1.80 run's lines keep their old tag, so a start that reads back over them (a first start, one after a hard kill) can still capture one of them once ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#where-firewatcher-reads-text-it-tells-its-own-lines-by-name)).
- Where its own stream is open, the lines it prints are stored at priority info and facility daemon, and its stream asks for no copy of its own: a unit's `SyslogFacility=`, `SyslogLevel=`, `SyslogLevelPrefix=` and a `+console` or `kmsg` copy no longer apply to them, and journald.conf's `ForwardTo...=` settings still do; what it sends through `syslog(3)` keeps its own level ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#firewatchers-own-journal-stream-is-not-the-one-its-unit-was-given)).
- A line of a program it starts (`journalctl`, `tar`) carries the tag too, so one that holds a pattern opens no capture where its stream opened or the unit sets the tag, as in the unit `--install-service` writes (1.80 matched it in an untagged unit on systemd 247 and later).
- Where it cannot open its own stream (a unit with `InaccessiblePaths=` or `TemporaryFileSystem=` over `/run/systemd/journal`, or `RestrictAddressFamilies=` without `AF_UNIX`), it says so in one line at start, its lines keep the unit's tag, and R2 tells them by boot id, PID, process name and receive time, as 1.78 did. In such a unit that also has `PrivatePIDs=yes`, and that systemd tags with the interpreter's, `env`'s or a wrapper's name (R3 takes a copy's own), its startup line is read back at every start: set `SyslogIdentifier=firewatcher` there (1.83 ends it: [Upgrading to 1.83](#upgrading-to-183-from-182); 1.80 told such lines by their command line where it was printable ASCII).
- Where it opened its own stream, or its output is not journald's stream, R2 is off: its lines are told by the tag, and an entry with firewatcher's PID number, boot id and process name (a host process, seen from a container given the host's journal or from a unit with `PrivatePIDs=yes`) is another program's from its first entry.
- Run as a user other than root (`User=`): on systemd 219 (EL7), its last lines that journald reads after it exited carry no unit, so `journalctl -u UNIT` misses them and `journalctl -t firewatcher` finds them ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#firewatchers-own-journal-stream-is-not-the-one-its-unit-was-given)).
- Without `CAP_NET_ADMIN` (a unit run as a user other than root, or as root where `CapabilityBoundingSet=` drops it or a container lacks it), its stream has the kernel's default send buffer, where 1.80's lines went through the stream systemd connects for a unit's output, which systemd sets to 8 MiB where it has that capability itself (`fd_inc_sndbuf`; measured on systemd 257, also for a unit run as another user) ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#firewatchers-own-journal-stream-is-not-the-one-its-unit-was-given)).

## Upgrading to 1.80 from 1.79

Nothing to change. What is different:

- On the journal read through a position file, R2 ([Its own lines](#its-own-lines)) counts an entry's PID only where journald numbers processes as firewatcher does, and takes the command line as a second way in. Firewatcher reads that once at start, from where its own output goes: a unit's output is by default a stream journald made, and the stream says whether journald is in firewatcher's PID namespace; with any other output (a terminal, a pipe, a file), whether firewatcher is in the first PID namespace, a host's. Where journald runs outside firewatcher's PID namespace (a container given the host's journal or its socket, a unit with `PrivatePIDs=yes`), a host process with the PID number firewatcher sees, its process name and its boot is another program from its first entry, so its lines that hold a pattern are matched, also where journald recorded no command line for it or firewatcher's own command line is not printable ASCII (1.79 took such a process for firewatcher in those cases, and in firewatcher's first second). Where journald numbers processes as firewatcher does (on a host, or a unit whose journald stream is made in its own PID namespace, not one with `PrivatePIDs=yes`), a matching PID counts whatever the command line, as in 1.78 (1.79 let a different command line overrule it after firewatcher's first second): no other process holds firewatcher's PID while it runs.

## Upgrading to 1.79 from 1.78

Nothing to change, unless a container's runtime writes firewatcher's output to the journal: then set its tag (`--log-opt tag=firewatcher`). What is different:

- On the journal read through a position file, R2 ([Its own lines](#its-own-lines)) compares journald's command line of an entry with this process's, in place of the PID, where it can: in a container with its own PID namespace that reads the host's journal, where journald records the host's PID numbers, a host process with the PID number firewatcher sees, its process name and its boot is another program for the entries journald received after firewatcher's first second, so its lines that hold a pattern are matched (1.78 took them for its own), and firewatcher's own lines that journald records as its process's under the host's number are its own where the command lines can be compared, so its startup line there is not read back as an incident (1.78 read it back; what a container runtime writes for it is the runtime's own entry: set its tag, as [the opening of this README](#firewatcher) shows). Where the command lines cannot be compared the PID decides, as in 1.78, and in the first second after firewatcher started it counts too (journald can still show the command line of a wrapper that logged and then started firewatcher in its place) (1.80 ends both: [Upgrading to 1.80](#upgrading-to-180-from-179)).
- So a second firewatcher started with the same command line, in the same boot and under the same process name, is its own by R2 too, for the entries journald received after this one started (one tagged `firewatcher` already was, by R1).

## Upgrading to 1.78 from 1.77

A unit an earlier version installed keeps running as it is. Run the same `--install-service` command again to get the new `ExecStart`: the install rewrites the unit and restarts a running service. What is different:

- The unit runs the file the install was started as with the Python that ran the install, by the path that started it: `python3.11 /opt/clone/firewatcher.py --install-service` writes `ExecStart=/usr/bin/python3.11 /opt/clone/firewatcher.py --config ...`. The file's mode and `#!` line no longer matter: a copy without the execute bit, or whose `#!/usr/bin/env python3` finds no `python3` where systemd looks (a host with only `python3.11`), installs and runs, where 1.77 refused it, and so does a copy with a CRLF `#!` line, which 1.77 installed to fail at every start. `python3 -m firewatcher` installs the module file through that Python, where 1.77 took `firewatcher` from PATH first. The `firewatcher` command pip or uv wrote for that Python (an executable file whose first line is `#!` and that Python's path, where the kernel can read that line) still runs by itself.
- So, for every start but that command, `ps`, `top`, `pgrep -x`, `pidof` and journald's `_COMM` show the service as the interpreter's file name (`python3.11`, a venv's `python`), not as `firewatcher` or the copy's name; `systemctl status firewatcher`, `journalctl -u firewatcher`, `journalctl -t firewatcher` and `pgrep -f` find it as before. Options on the file's `#!` line no longer apply.
- The interpreter is fixed at install by that path. When that Python goes away (a removed venv, an upgrade that moves it), the service fails at each start until `--install-service` runs again with a Python that is there. The pip command is tied to its Python the same way, by its `#!` line ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#the-unit-runs-the-python-the-install-ran-under)).
- Of the unit's start command, the install refuses a start with no file to run (`python3 -c`; a warning under `--no-enable`), a Python whose path neither `sys.executable` nor `/proc/self/exe` gives (a refusal under `--no-enable` too) and, as for every path it writes, a path that is not UTF-8; the refusals of a file without the execute bit and of a `#!` interpreter systemd cannot find, and their `chmod +x` and pip hints, are gone.
- On the journal read through a position file (the default, a first start included), a capture marks (`->`) the lines before the match, the one that opened it among them, by what decided the match, as it marks the lines after it: firewatcher's own lines are not marked for the pattern text they hold, from this run and from any earlier run the own-line rules recognise (every run under the unit `--install-service` writes is tagged `firewatcher`, which covers them; under another tag, such as a unit that starts the interpreter without `SyslogIdentifier=firewatcher`, an earlier run's lines are another program's unless the tag is the copy's name and their executable is this process's or the one the position file saved, [limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#where-firewatcher-reads-text-it-tells-its-own-lines-by-name)), and another program's line is marked under a name the copy shares (a copy named `sshd`). The excerpt the model and the events receiver get shows the same marks. Where text is read (a log file, `--position-file ''`, `--filter-only`, a position file another firewatcher holds, a journalctl that cannot resume), the marks follow the text rule as before.
- The position file holds a third key, `exe`: the executable of the run that saved it. A copy's run under its own tag is its own by that executable too, so after its Python's path changed (a uv-managed Python's folder carries its patch level) a restart no longer captures the `Matched line:` echo of the run that saved the position again; a copy's older run under its own tag is another program's only where its executable is neither this process's nor the one the position file saved. 1.77 reads a 1.78 file and ignores the key; a 1.77 file reads as in 1.77.

## Upgrading to 1.77 from 1.76

Nothing to change for a unit installed as `firewatcher`. A copy installed under another name (`firewatch`) gets the tag `firewatcher` when its `--install-service` runs again (third point). What is different:

- On the journal read from a saved position, firewatcher tells its own entries by their journal fields (see [Its own lines](#its-own-lines)): a unit that starts the interpreter (`ExecStart=/usr/bin/python3 /path/firewatch`) no longer reads its own startup line back as an incident (an earlier run's lines under that tag are still another program's: [limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#where-firewatcher-reads-text-it-tells-its-own-lines-by-name)); a copy named after another program (`sshd`) no longer takes that program's lines for its own, so it checks them; and the second line of another program's entry no longer counts as its own for the `firewatcher-self` it holds.
- In a log file, a line without a syslog prefix (timestamp, host, identifier) that holds `/` followed by the script's file name is no longer taken as firewatcher's own: for a copy named `fw`, the line `ERROR write failed on /fwdata/db: ...` in a `--log-file` is matched.
- The unit `--install-service` writes has `SyslogIdentifier=firewatcher`, so what the service and its children print is tagged `firewatcher` whatever the executable's file name. A copy installed as `firewatch` by 1.76 keeps its old tag until its `--install-service` runs again with 1.77; the install then rewrites the unit and restarts a running service, and `journalctl -t firewatch` finds only the lines from before, where `journalctl -t firewatcher` and `journalctl -u firewatcher` find the new ones.
- Every syslog line of a watch goes out as `firewatcher`; 1.76 used the name the process was started under unless LLM analysis, notifications or events were on.
- `--install-service` writes into the unit the file it was started as: `/opt/site/firewatch --install-service` installs a unit that runs that copy, whose checks the install ran, where 1.76 took `firewatcher` from PATH first. A copy without the execute bit, which 1.76 replaced in silence by PATH's `firewatcher`, is refused (`chmod +x` it). The exception is `python3 -m firewatcher`, which takes PATH's `firewatcher`, else the module file (refused the same way when it is not executable, as the wheel's is not: install with pip so `firewatcher` is on PATH, or run a copy by its path). The install also refuses (exit 2, nothing written; a warning under `--no-enable`) a script whose `#!` interpreter systemd cannot find: an absolute interpreter that is not an executable file, or `#!/usr/bin/env python3` where `python3` is in none of the folders `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` (a superset of systemd's own: 257 never searches `/bin` or `/sbin`). It reads the `#!` line by its words, not as the kernel does, and only systemd's built-in PATH, so it passes some scripts that fail at every start (a CR at the end of the line, `env NAME ARG` without `-S`) and refuses a script whose `env` interpreter only a PATH set outside the unit finds (1.78 removes the check: [Upgrading to 1.78](#upgrading-to-178-from-177)). On a host with only `python3.11`, `python3.11 /opt/clone/firewatcher.py --install-service` would otherwise write a unit that fails with status 127 at every start.

## Upgrading to 1.75 from 1.74

Nothing to change. What is different:

- `--install-service` writes the config and the unit each in full and synced (the unit, and a config that is there, through a file beside it that is renamed into place) before `daemon-reload`, `enable --now` and the restart. When one of those fails, the new config and unit stay (a unit that `enable --now` enabled stays enabled, and one that the first `daemon-reload` could not load stays unloaded), and one line says what is there and what to run. The same command, run again, finishes the install and leaves a config or unit that holds its text as it is. A restart that fails is followed by one `systemctl start` with the new files: when that works, the install exits 0 with a line on stderr. The one thing put back is the old unit of a service that was running, when `enable --now`, or the restart and that start, fails over it and its `ExecStart` names only `--config` (one 1.74 or 1.75 wrote): it is reloaded and, where the restart stopped the service, started (the line says which of these failed), so a crash starts the service with it, as with 1.74, and with what its own config holds, without this run's unit settings until the same command is run again. A unit with the settings on its `ExecStart` (as 1.73 and earlier wrote it) stays replaced. 1.74 removed a config or unit it had made, put back the old config and unit, whatever the unit held, and disabled what it had enabled.
- The unit keeps the owner and mode of the file it replaces (through a link, its target); a new unit is `0644` whatever the umask. A unit file mounted alone cannot be renamed over: an install that has to change it exits 1 (a changed setting is written to the config first); put the text `--print-unit` prints (with the same flags) into it by hand, then run the same command again ([limitations](https://github.com/yufei-pan/firewatcher/blob/master/docs/limitations.md#--install-service-given-settings-for-a-config-it-cannot-write-stops-with-exit-1)).
- A relative `-o`, `--fallback-folder`, `--position-file` or `--log-file` given to `--install-service` is written into the config absolute, from the folder the install runs in, and the output folder is made there; one the config already holds is read and made from `/`, where the service starts. 1.74 wrote them as given, and the service wrote under `/`. `--print-unit` with such a path from a folder that was removed is a message (exit 2), as for a pattern path.
- A pattern file given with a trailing slash (`p.txt/`) where `p.txt` is a file is no longer taken for a folder to make; the line says to drop the slash, and the install refuses it (exit 2, nothing written) only where no other pattern loads, and not under `--no-enable`, where it is a warning. 1.74 took it for a folder to make and stopped with a traceback. An output folder the install cannot make is a warning, and the install goes on (each capture tries again); 1.74 stopped with a traceback.

## Upgrading to 1.74 from 1.73

- A unit installed with setting flags by 1.73 or earlier while the config was there (or by 1.57 and earlier, which wrote no config) holds them on its `ExecStart`, the ntfy URL among them, where any local user can read them, and so does the running service's process list. `systemctl cat firewatcher` shows them when `ExecStart=` names more than `--config PATH`. Run the same `--install-service` command again with 1.74: it writes them into the config, rewrites the unit with `--config` only and restarts the running service, so neither holds a setting. Run without those flags, the install rewrites the unit without them, and only what the config holds stays: give them again to move them into it. The old unit showed the topic: if it must stay private, take a new one.
- `--install-service` takes group and other access off a config that holds a secret (the ntfy URL, a token or the API key) and says so. 1.73 left its mode as it was.
- If the config has notifications on and names no topic, an install without `--ntfy-url` is refused (exit 2, nothing written) and the 1.73 unit stays: run it again with `--ntfy-url`. Afterwards `systemctl cat firewatcher` shows `--config` only on `ExecStart`.
- `--print-unit` given setting flags prints a unit without them, and says on stderr that `--install-service` would write the settings into the config. It runs the config checks only, not the pattern and executable checks below, and writes nothing.
- `--install-service` refuses (exit 2, nothing written) a setting given as a flag or a pattern argument whose value the install cannot write: a newline, or in a list of paths a comma. 1.73 wrote a new config without the newline, or with the comma, which the config's reader splits, so the service read another path. Whitespace at either end of a path or text is dropped, as the config's reader drops it.
- `--install-service` also refuses (exit 2, before it writes anything, with one line on stderr) what the service could not start from: a pattern source it would exit on at start, such as a path that does not exist or a file with no usable pattern (`No usable patterns in [...]`; a missing path also prints `Pattern file not found: PATH` on stdout; a source that is missing next to one that loads is no reason to refuse), and a unit executable that does not exist (no hint is printed) or has no execute bit (`chmod +x` it). 1.73 installed both, and the service then exited at once and was started again every 5 seconds; with 1.74's restart that would have stopped a service that worked. Under `--no-enable`, which starts nothing, each is a warning and the install goes on. A reinstall can now stop on these where 1.73 did not: fix the path or the bit, or add `--no-enable`.
- `--install-service` also refuses (exit 2, nothing written, one line on stderr) a unit path that leads to something that is not a file. A masked unit (`systemctl mask` makes it a link to `/dev/null`) says so and names `systemctl unmask -- UNIT`; run the install again after it. 1.70 to 1.73 wrote the unit into the link, and when `enable --now` then failed, removed `/dev/null`. A link to `/dev/null` is a masked unit also where `/dev/null` is missing (a reboot makes it again); a link to a file, or to any other path that is not there, is written through as before.
- A pattern or `--always-notify` path given as a flag to `--install-service` is written into the config absolute, from the folder the install runs in, as `--config` and `--requires-mounts-for` are, and checked there. The service starts in `/`, so 1.73's bare `p.txt` was read from `/`, where the install had not looked. A relative path the config already holds is checked, and read by the service, from `/`. 1.74 did not make a relative `-o`, `--fallback-folder`, `--position-file` or `--log-file` absolute; 1.75 does.
- A config file that is not UTF-8 stops firewatcher with a message (exit 2); 1.73 stopped with a traceback.
- A section header with text after it is the section on every Python. Python 3.10 and later read `[notify] # see [docs]`, with a `]` later in the line, as a section named `notify] # see [docs`, so its settings did not apply there (with `enabled = true` under it, notifications stayed off); they do now, from the restart of the upgrade. Look at such a line in a config you wrote by hand.

## Upgrading to 1.71 from 1.70

Nothing to change. What is different:

- A restart reads the journal from the saved entry to its end without `--follow`, then follows from the last entry read. On systemd 252 and later, what the old boot logged after firewatcher stopped is now matched after a reboot (within `--resume-max`); 1.70 followed from the saved entry, and journalctl's follow shows only the newest boot there.
- The context before the saved entry is read back from it, so it holds the newest lines of the window up to `--buffer-max-mb`, also after a clock that was ahead was set back, and never a line logged after the stop. The note says how many lines (`Resuming the journal after …, with N lines of context …`) and comes after the `Monitoring` line.
- A journalctl that fails while firewatcher reads on from the saved entry ends the run, so the service's restart reads on from the last line handled; 1.70 matched the window again as if the saved entry were gone when it failed before its first entry. Run by hand, firewatcher then exits with one line saying so.
- The start-up check and the restart's reads are waited for however long journalctl takes; 1.70 gave up after 30 seconds, and a late answer to the check turned resuming off for that run.

## Upgrading to 1.70 from 1.69

Nothing to change. What is different:

- The position file holds the journal cursor of the last entry read, so a restart resumes exactly where the journal still holds that entry, even when the clock was set back: no line is skipped, except after a reboot on systemd 252 and later, and a match is captured again only in the cases named in [Resuming after a restart](#resuming-after-a-restart). A 1.69 position file is read by its time, as when the journal lost the saved line: the lines from `--capture-time` before it are matched once more at the upgrade. A 1.69 started on a 1.70 file says it cannot read the journal position and reads the last `--tail-lines` lines.
- firewatcher writes the journal lines in captures itself (from `journalctl -o export`): the time zone offset is always written `+HH:MM` (systemd 219, 239 and 252, as on CentOS 7, EL8 and Debian 12, print it without the colon, `+0000`), and journalctl's `-- Boot <id> --` lines no longer appear among them.
- A pattern file saved with a UTF-8 byte-order mark now matches its first pattern; 1.69 kept the mark in it.
- `--print-unit` runs the install's config checks: a unit name or config text that `--install-service` refuses is refused there too (exit 2); 1.69 printed the unit.
- A failed `--install-service` through a dangling symlink at the unit path removes the file it wrote at the link's target and leaves the link; 1.69 kept that file.

## Upgrading to 1.69 from 1.68

Nothing to change under a UTF-8 or C locale. What is different:

- After deleting old months to keep the free-space floor, firewatcher syncs only that filesystem (none on macOS), so a hard-mounted NFS share that is not answering, other than the one the captures are on, no longer stalls log reading. 1.68 synced every filesystem.
- When writing the unit, `daemon-reload` or `enable --now` fails, `--install-service` removes the config and the unit it created, puts back a unit it replaced as it was, and disables a unit it enabled, so the same command can run again. 1.68 left them, and the rerun put the command-line flags, the ntfy URL among them, on the unit's `ExecStart`. A config that does not fit on the disk is the same kind of failure; 1.68 wrote part of it and went on.
- At a restart, firewatcher first finds the saved line in the journal as it is now. When the journal lost the start of that second, the lines after the saved one are still matched; when it lost the line itself, every line from `--capture-time` before it is matched (no further back than `--resume-max`). 1.68 replayed them as context only, and with the clock set back by up to a minute, every line stamped before the saved second.
- `--tail-lines ''` is as if the flag were not given (the config's `tail_lines`, else 20), as an empty `tail_lines` in the config is. 1.68 passed it on, and `tail` or `journalctl` exited at once.
- Under a locale that is neither UTF-8 nor C (such as `en_US.ISO-8859-1`), a non-ASCII path in the config now names the file by its UTF-8 bytes, and a pattern file is read as UTF-8, where 1.68 used the locale's encoding for both: rename such a folder or file to its UTF-8 name, and save a pattern file as UTF-8 (one that is not is skipped, with a message). `--install-service` refuses a path or note typed there in the locale's own encoding (exit 2); 1.68 wrote it.
- On Python 3.6 under a C locale, non-ASCII paths (from the config, the command line or the unit), matched log lines and pattern files no longer stop firewatcher with `UnicodeEncodeError` or go unread, and `--install-service` writes a non-ASCII path or note given there as UTF-8, where 1.68 refused it. `--print-unit` writes the unit as UTF-8 in every locale (1.68 stopped on a non-ASCII `--requires-mounts-for` path) and refuses a value that is not UTF-8 (exit 2), which 1.68 printed or stopped on. On any Python, a path that is not UTF-8 no longer stops it at the first capture.

## Upgrading to 1.68 from 1.67

Nothing to change. What is different:

- `--install-service` refuses a unit name systemd cannot load, and a path or value that is not UTF-8, before it writes anything (exit 2). 1.67 could write the config first and then stop with a traceback, or install a unit under a name systemd skips. A blank `--unit-name` now means `firewatcher`, as an empty one did.
- `systemctl enable --now` and `disable --now` get `--` before the unit name, so a name starting with `-` works.
- On Python 3.6 under a C locale, `--install-service` refuses a non-ASCII path or note given on the command line (exit 2, nothing written) and says to run under a UTF-8 locale; 1.67 stopped there with `UnicodeEncodeError`. 1.69 installs it.
- The package declares its license as the SPDX expression `GPL-3.0-or-later` when built with setuptools 77 or later.
- `--uninstall-service --unit-name` with a path (`a/b`) now prints a message and exits 2; 1.67 stopped with a traceback. It still takes any other name an older firewatcher may have installed.
- Dead code and duplicated rules are gone; nothing else an operator sees changed.

## Development

```bash
pip install -r requirements-dev.txt
pytest
pytest --cov=firewatcher --cov-fail-under=95 --cov-report=term-missing
```

The restarts on a real journalctl (`tests/test_real_journal.py`) need `journalctl` and `systemd-journal-remote` (the Debian and Ubuntu package of that name); without them they are skipped, unless `FIREWATCHER_REQUIRE_JOURNALCTL` is set, as CI does.

## Author

Yufei Pan (pan@zopyr.us)

## License

GPL-3.0-or-later
