# Limitations

Approved known limitations and deferrals. Reviewers: read this first, and don't raise these again.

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
  read it and the settings beside it. For a new config 1.73 wrote the path split at its comma, so the service read another
  path without a word; 1.74 refuses it there too.
- Why: the config's list format splits on commas, so no config line can hold such a path; only a new list syntax would.
  Writing it to `ExecStart` again is the leak 1.74 removes.
- Revisit when: an operator needs a pattern path with a comma.
- Approved: chief's decision C284, 2026-11-29: "(a) known limitation, with one README line".

### `--install-service` given settings for a config it cannot write stops with exit 1
- Kind: known limitation
- What the operator sees: where the config is on a read-only file system, is a file mounted on its own (a container's
  bind mount, which cannot be renamed over), or is on a mount that refuses chown or chmod (NFS with root_squash, CIFS),
  an install given a setting that changes it exits 1 with `cannot write config ...` and the remedy it prints,
  `set the settings in it by hand and install without them`. The config and the unit are as they were; the output
  folder and the example patterns may already be made. 1.73 put the settings on the unit's `ExecStart`, where they worked.
- Why: putting settings back on the unit is the leak 1.74 removes, and another place for them (a drop-in beside the
  unit) would be a second `0600` file for them, which this release does not build.
- Revisit when: an operator installs onto a read-only config.
- Approved: chief's decision C285, 2026-11-29: "(a) known limitation".

### After a failed `systemctl` step, `--install-service` puts the config back as it was
- Kind: deferred (1.75)
- What the operator sees: when `daemon-reload`, `enable --now` or the restart fails (a unit or a service it needs that
  fails), the install undoes what it did: the unit and the config it changed go back to their old text (a config that
  holds a secret goes back, or stays, with group and other access off), a config or unit it created is removed, and
  a service the restart stopped is started again (if that start fails too, a line says the service is stopped and how to
  start it). The settings the operator gave are
  therefore not in the config afterwards; the same command, run again, writes them again. Where the put-back itself
  fails (a full disk, a file that became immutable), a line says `cannot put back ...` and the config keeps the new
  settings while the unit is the old one.
- Why: 1.69 added the undo because a rerun read what a failed step had left (a config there made the rerun put the
  flags on the unit's `ExecStart`). The undo carries state through the install's steps (what it created, whether the
  config changed and from which mode, whether the unit was enabled and loaded, whether a restart stopped the
  service), and that state is where the put-back has been fragile: the mode it writes, a put-back that rewrites the
  same bytes, the undo of a restart. Since 1.74 writes the settings into the config and
  its rewrite is idempotent, the put-back of the config is not needed for the reason it was added.
- Plan (1.75): redesign the undo from the goal, not as another patch on these steps: leave the validated new config in
  place after a failed `systemctl` step and say so (the same command again writes
  nothing new); write the unit by rename, as the config is written; undo only by starting what a failed restart
  stopped. That drops `changed_config`, the old and the put-back mode, the secret flag of the old text, the put-back's
  rename and its failure line, and it reverses part of 1.69's undo and of its lessons entry. A test that makes
  `os.fchown` fail (the replaced config keeps its owner; no test makes that call fail now).
- Revisit when: 1.75 starts.

### A relative `-o`, fallback, position or log-file path given to `--install-service` is read by the service from `/`
- Kind: deferred (1.75)
- What the operator sees: `--install-service -o captures` writes `output_folder = captures` into the config, and the
  service, which systemd starts in `/`, writes under `/captures`; the install itself makes `captures` in the folder it
  runs in. The same holds for `--fallback-folder`, `--position-file` and `--log-file`. 1.73 did the same; since 1.74 the
  pattern and `--always-notify` paths given as flags are written absolute, and these four are not.
- Why: the pattern paths were made absolute because the install now checks them before it restarts a running service;
  nothing checks these four, and the same change for them touches the config text of every install that gives one.
- Plan (1.75): write these four absolute from the install's folder too, as `--config`, `--requires-mounts-for` and the
  pattern paths are, and make the output folder there.
- Also deferred (1.75), another path case: a trailing `/` on a path that is a file (`--install-service sys.txt/`) ends in a
  `FileExistsError` traceback before the config or unit is written (1.73 the same, after making the output folder). Today
  `_looks_like_pattern_dir` takes `sys.txt/` for a folder to make, because `isfile` does not see a file under its slash; the
  1.75 fix tests the path without the slash.
- Revisit when: 1.75 starts.
