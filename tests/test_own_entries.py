"""firewatcher's own lines on the journal read with a position (1.77, GitHub issue #3): each entry is judged once, by
the fields journald and the writer give it, never by its text; text sources keep the name rule (test_matching.py)."""
import io
import os
import re
import sys
import time

import pytest

import firewatcher as fw
from conftest import incident_logs
from test_matching import loaded_as
from test_position import FakeJournalctl, FOLLOW, T, cursor

# The facts of the process the tests below pretend to be: a copy started as firewatch, run by Python 3.11, since 5000000
# microseconds on journald's monotonic clock
THIS = dict(pid='4242', boot='c' * 32, comm='python3', exe='/usr/bin/python3.11', started_as='firewatch')
STARTED = 5000000
AFTER = str(STARTED + 1)


def judge(**facts):
    values = dict(THIS, **facts)
    return fw._OwnEntries(*(None if values[name] is None else values[name].encode()
                            for name in ('pid', 'boot', 'comm', 'exe', 'started_as')), started=STARTED)


def fields(**values):
    return dict((name.encode(), value.encode()) for name, value in values.items())


# --- the rules, every outcome forced ---

@pytest.mark.parametrize('entry, own', [
    # R1: firewatcher's names, from any process and boot
    (dict(SYSLOG_IDENTIFIER='firewatcher', _PID='9', _BOOT_ID='d' * 32, _COMM='tar', _EXE='/usr/bin/tar'), True),
    (dict(SYSLOG_IDENTIFIER='firewatcher.py', _PID='9'), True),
    (dict(SYSLOG_IDENTIFIER='firewatcher'), True),
    # R2: this process, under any name, received by journald since it started (at its start, or after)
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', _EXE='/usr/bin/python3.11',
          __MONOTONIC_TIMESTAMP=AFTER), True),
    (dict(SYSLOG_IDENTIFIER='env', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER), True),
    (dict(_PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER), True),
    (dict(_PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=str(STARTED)), True),
    # its PID in another boot; a container's PID 1 and the host's systemd[1] (another process name); a field missing
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='d' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER), False),
    (dict(SYSLOG_IDENTIFIER='systemd', _PID='4242', _BOOT_ID='c' * 32, _COMM='systemd', _EXE='/usr/lib/systemd/systemd',
          __MONOTONIC_TIMESTAMP=AFTER), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, __MONOTONIC_TIMESTAMP=AFTER), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER), False),
    (dict(SYSLOG_IDENTIFIER='python3', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER), False),
    # the same PID, boot and process name before this process started (PIDs repeat within a boot): another process; and a
    # timestamp that is missing or is no number
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=str(STARTED - 1)), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3'), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=''), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP='-' + AFTER), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP='6e6'), False),
    # a writer can name any PID: only journald's _PID counts
    (dict(SYSLOG_IDENTIFIER='python3', SYSLOG_PID='4242', _PID='77', _BOOT_ID='c' * 32, _COMM='python3',
          __MONOTONIC_TIMESTAMP=AFTER), False),
    # R3: an earlier run of the copy, under the name it was started as, with its executable
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _BOOT_ID='d' * 32, _COMM='python3', _EXE='/usr/bin/python3.11'), True),
    # a program of that name: another executable, or none recorded (it ended before journald looked)
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _BOOT_ID='c' * 32, _COMM='firewatch', _EXE='/usr/sbin/firewatch'), False),
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _COMM='firewatch'), False),
    # the interpreter under another name: another Python program
    (dict(SYSLOG_IDENTIFIER='python3', _PID='77', _COMM='python3', _EXE='/usr/bin/python3.11'), False),
    (dict(SYSLOG_IDENTIFIER='sshd', _PID='77', _COMM='sshd', _EXE='/usr/sbin/sshd'), False),
    # no name at all: this process's executable alone says nothing, whatever else the entry has
    (dict(_PID='77', _EXE='/usr/bin/python3.11'), False),
    (dict(_PID='77', _BOOT_ID='d' * 32, _COMM='python3', _EXE='/usr/bin/python3.11'), False),
    # names that only look like firewatcher's
    (dict(SYSLOG_IDENTIFIER='Firewatcher', _PID='9'), False),
    (dict(SYSLOG_IDENTIFIER='firewatcher-self', _PID='9'), False),
    (dict(SYSLOG_IDENTIFIER='firewatchdog', _PID='77', _EXE='/usr/bin/python3.11'), False),
    (dict(), False),
])
def test_an_entry_is_own_by_its_fields(entry, own):
    assert judge()(fields(**entry)) is own


@pytest.mark.parametrize('missing, field', [('boot', '_BOOT_ID'), ('comm', '_COMM')])
def test_this_process_must_be_known_for_r2(missing, field):
    # a fact that cannot be read (no /proc) matches no entry, not even one without that field
    entry = dict(SYSLOG_IDENTIFIER='python3', _PID='4242', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER)
    assert judge()(fields(**entry)) is True
    assert judge(**{missing: None})(fields(**entry)) is False
    del entry[field]
    assert judge(**{missing: None})(fields(**entry)) is False


@pytest.mark.parametrize('missing', ['exe', 'started_as'])
def test_this_process_must_be_known_for_r3(missing):
    assert judge()(fields(SYSLOG_IDENTIFIER='firewatch', _PID='77', _EXE='/usr/bin/python3.11')) is True
    for entry in (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _EXE='/usr/bin/python3.11'),
                  dict(SYSLOG_IDENTIFIER='firewatch', _PID='77'), dict(_PID='77', _EXE='/usr/bin/python3.11'), dict(_PID='77')):
        assert judge(**{missing: None})(fields(**entry)) is False, entry


@pytest.mark.skipif(not os.path.exists('/proc/self/comm'), reason='needs /proc')
def test_this_process_is_read_as_journald_reads_it(monkeypatch):
    this = fw._OwnEntries.of_this_process()
    assert this.pid == str(os.getpid()).encode()
    with open('/proc/self/comm', 'rb') as handle:
        assert this.comm == handle.read().rstrip(b'\n')
    with open('/proc/sys/kernel/random/boot_id', 'rb') as handle:
        assert this.boot == handle.read().strip().replace(b'-', b'') and len(this.boot) == 32
    assert this.exe == os.readlink(b'/proc/self/exe')
    assert this.started_as == os.fsencode(os.path.basename(sys.argv[0]))
    # its start, on the clock and in the unit of journald's __MONOTONIC_TIMESTAMP, taken once as the module was imported:
    # in microseconds it is above the clock in milliseconds and not after now; in seconds or milliseconds it is not, at
    # any uptime
    assert this.started == fw._STARTED_MONOTONIC
    assert int(time.monotonic() * 1000) < this.started <= int(time.monotonic() * 1000000)
    # an executable replaced while it runs (a package upgrade) reads with ' (deleted)', which journald drops
    real = os.readlink
    monkeypatch.setattr(fw.os, 'readlink', lambda path: b'/usr/bin/python3.11 (deleted)' if path == b'/proc/self/exe' else real(path))
    assert fw._OwnEntries.of_this_process().exe == b'/usr/bin/python3.11'


def test_without_proc_only_the_names_count(monkeypatch):
    def no_proc(path, *args, **kwargs):
        raise FileNotFoundError(path)

    monkeypatch.setattr(fw, 'open', no_proc, raising=False)
    monkeypatch.setattr(fw.os, 'readlink', no_proc)
    this = fw._OwnEntries.of_this_process()
    assert (this.boot, this.comm, this.exe) == (None, None, None)
    assert this(fields(SYSLOG_IDENTIFIER='python3', _PID=str(os.getpid()))) is False
    assert this(fields(SYSLOG_IDENTIFIER=os.path.basename(sys.argv[0]) or 'x', _PID='77')) is False
    assert this(fields(SYSLOG_IDENTIFIER='firewatcher')) is True


# --- the reader ---

def export(offset, text, **values):
    """journalctl -o export of one entry stored at T + offset with that MESSAGE (a binary field when it has a newline)
    and those fields"""
    data = ('__CURSOR=%s\n__REALTIME_TIMESTAMP=%d\n_HOSTNAME=host\n' % (cursor(offset, text), (T + offset) * 1000000)).encode()
    for name, value in sorted(values.items()):
        data += ('%s=%s\n' % (name, value)).encode()
    body = text.encode('utf-8')
    if b'\n' in body:
        return data + b'MESSAGE\n' + len(body).to_bytes(8, 'little') + body + b'\n\n'
    return data + b'MESSAGE=' + body + b'\n\n'


def test_the_reader_judges_each_entry_once_and_its_lines_share_the_answer():
    asked = []

    def own(entry):
        asked.append(entry[b'MESSAGE'])
        return entry.get(b'SYSLOG_IDENTIFIER') == b'firewatcher'

    data = (export(1, 'one', SYSLOG_IDENTIFIER='app', _PID='7') +
            export(2, 'two\nits second line', SYSLOG_IDENTIFIER='firewatcher', _PID='8') +
            export(3, 'three\nHIT firewatcher-self in its second line', SYSLOG_IDENTIFIER='app', _PID='7'))
    reader = fw._ExportReader(io.BytesIO(data), own=own)
    seen = []
    while True:
        line = reader.readline()
        if not line:
            break
        seen.append((line.split(': ', 1)[-1].strip(), reader.own))
    assert seen == [('one', False), ('two', True), ('its second line', True), ('three', False),
                    ('HIT firewatcher-self in its second line', False)]
    assert asked == [b'one', b'two\nits second line', b'three\nHIT firewatcher-self in its second line']
    # without a judge (the read back that only fills the context), no entry is own
    reader = fw._ExportReader(io.BytesIO(data))
    owns = []
    while reader.readline():
        owns.append(reader.own)
    assert owns == [False] * 5


# --- the capture loop on the journal, as this process: its real PID, boot, process name and executable ---

needs_proc = pytest.mark.skipif(not os.path.exists('/proc/self/comm'), reason='needs /proc')


def this_process():
    """(pid, boot id, process name, executable) of the process running the tests, as journald records them, and a pid
    and a boot id of others"""
    with open('/proc/sys/kernel/random/boot_id') as handle:
        boot = handle.read().strip().replace('-', '')
    with open('/proc/self/comm') as handle:
        comm = handle.read().rstrip('\n')
    return str(os.getpid()), boot, comm, os.readlink('/proc/self/exe')


def other(value, k=1):
    """A pid, or a boot id, that is not value."""
    if value.isdigit():
        return str(int(value) + k)
    return ('0' if value[0] != '0' else '1') + value[1:]


def watch(tmp_path, monkeypatch, *entries, module=fw):
    """capture_messages of module (firewatcher, or a copy loaded under another name) on a first start that reads entries
    from journalctl -o export; the lines that opened a capture, and, after them, the lines marked as matched."""
    if module is not fw:
        monkeypatch.setattr(module, 'select', fw.select)  # the tests' feeds, as for firewatcher itself
    FakeJournalctl(monkeypatch, first=(list(entries), 0))
    pattern = tmp_path / 'p.txt'
    pattern.write_text('HIT\n')
    out = tmp_path / 'out'
    position = module.JournalPosition(str(tmp_path / 'journal.position'), now=T)
    module.capture_messages(FOLLOW, module.load_patterns([str(pattern)]), capture_time=60, output_folder=str(out),
                            compress_after_months=0, delete_after_months=0, journal_position=position)
    openers, marked = [], []
    for log in incident_logs(out):
        shown = re.sub(r'\x1b\[[0-9;]*m', '', log.read_text(encoding='utf-8')).splitlines()
        opener = next(line.split('Matched line:', 1)[1].strip() for line in shown if line.startswith('Matched line:'))
        openers.append(opener.split(': ', 1)[1] if ']: ' in opener else opener)
        # the context, the opener's own line among it (marked by the text rule, as display only), then the lines after
        body = shown[next(n for n, line in enumerate(shown) if line.startswith('Logs since')) + 1:]
        at = next(n for n, line in enumerate(body) if (line[3:] if line.startswith('-> ') else line).strip() == opener)
        marked.extend(line[3:].split(': ', 1)[1] for line in body[at + 1:] if line.startswith('-> '))
    return openers, marked


@needs_proc
def test_its_own_entry_under_the_interpreters_name_is_not_matched(tmp_path, monkeypatch):
    # (a): ExecStart=/usr/bin/python3 /path/firewatch tags the service python3; 1.76 read its startup line back
    pid, boot, comm, exe = this_process()
    own = dict(SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=boot, _COMM=comm, _EXE=exe,
               __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + 1))
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, "Monitoring ['journalctl'] for patterns: {'fnmatch': {'*HIT*'}}", **own),
        export(2, 'HIT from another process', SYSLOG_IDENTIFIER='app', _PID=other(pid), _BOOT_ID=boot, _COMM='app'),
        export(3, 'Matched line:    HIT from another process', **own))
    assert openers == ['HIT from another process'] and marked == []


@needs_proc
def test_its_pid_in_another_boot_or_with_another_process_name_or_a_field_missing_is_matched(tmp_path, monkeypatch):
    # each entry is received since this process started, so that the field it differs in is what makes it another's
    pid, boot, comm, exe = this_process()
    later = str(fw._STARTED_MONOTONIC + 1)
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, 'HIT in another boot', SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=other(boot), _COMM=comm,
               __MONOTONIC_TIMESTAMP=later),
        # a container's PID 1 reading the host's journal, and the host's systemd[1]
        export(2, 'HIT from the host systemd', SYSLOG_IDENTIFIER='systemd', _PID=pid, _BOOT_ID=boot,
               _COMM='systemd' if comm != 'systemd' else 'init', __MONOTONIC_TIMESTAMP=later),
        export(3, 'HIT without a process name', SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=boot,
               __MONOTONIC_TIMESTAMP=later),
        export(4, 'HIT without a boot id', SYSLOG_IDENTIFIER='python3', _PID=pid, _COMM=comm, __MONOTONIC_TIMESTAMP=later),
        # a writer names a PID of its choice; journald's own is another
        export(5, 'HIT naming its PID', SYSLOG_IDENTIFIER='python3', SYSLOG_PID=pid, _PID=other(pid), _BOOT_ID=boot,
               _COMM=comm, __MONOTONIC_TIMESTAMP=later))
    assert openers == ['HIT in another boot']
    assert marked == ['HIT from the host systemd', 'HIT without a process name', 'HIT without a boot id', 'HIT naming its PID']


@needs_proc
def test_an_entry_of_its_pid_logged_before_it_started_or_without_a_time_is_matched(tmp_path, monkeypatch):
    # PIDs repeat within a boot, and a resume reads every entry after the saved one: another python3 that had this PID
    # earlier in the boot is another process (1.77 as first built took its lines for its own and skipped them)
    pid, boot, comm, exe = this_process()
    same = dict(SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=boot, _COMM=comm, _EXE=exe)
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, 'HIT from an earlier process with this PID', __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC - 1), **same),
        export(2, 'HIT with no time', **same),
        export(3, 'HIT with a time that is no number', __MONOTONIC_TIMESTAMP='soon', **same),
        export(4, 'HIT at the very start of this process', __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC), **same),
        export(5, 'HIT from this process, a moment later', __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + 1), **same))
    assert openers == ['HIT from an earlier process with this PID']
    assert marked == ['HIT with no time', 'HIT with a time that is no number']


@needs_proc
def test_an_earlier_run_of_the_copy_is_not_matched_and_a_program_of_its_name_is(tmp_path, monkeypatch):
    # R3, a copy started as firewatch: an earlier run's echo, read again after a hard kill, is its own, as in 1.76; the
    # same name with another executable is another program, which 1.76 took for its own
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/site/firewatch'])
    pid, boot, comm, exe = this_process()
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, 'Matched line:    HIT echoed by an earlier run', SYSLOG_IDENTIFIER='firewatch', _PID=other(pid, 1),
               _BOOT_ID=other(boot), _COMM=comm, _EXE=exe),
        export(2, 'HIT from a program named firewatch', SYSLOG_IDENTIFIER='firewatch', _PID=other(pid, 2), _BOOT_ID=boot,
               _COMM='firewatch', _EXE='/usr/local/sbin/firewatch'),
        export(3, 'HIT from firewatcher before an upgrade', SYSLOG_IDENTIFIER='firewatcher', _PID=other(pid, 3),
               _BOOT_ID=other(boot), _COMM='firewatcher', _EXE='/usr/bin/python3.9'),
        export(4, 'HIT from another Python program', SYSLOG_IDENTIFIER='python3', _PID=other(pid, 4), _BOOT_ID=boot,
               _COMM=comm, _EXE=exe),
        export(5, 'HIT from firewatch, no executable recorded', SYSLOG_IDENTIFIER='firewatch', _PID=other(pid, 5),
               _BOOT_ID=boot),
        module=copy)
    assert openers == ['HIT from a program named firewatch']
    assert marked == ['HIT from another Python program', 'HIT from firewatch, no executable recorded']


def test_text_in_another_programs_entry_never_makes_it_own(tmp_path, monkeypatch):
    # D: the second line of a two-line entry has no prefix; 1.76 took it as its own for the marker text in it
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, 'trace follows\n  user firewatcher-self: HIT in the second line', SYSLOG_IDENTIFIER='app', _PID='7'),
        export(2, 'kernel: firewatcher[12]: HIT quoted by another program', SYSLOG_IDENTIFIER='app', _PID='7'))
    assert openers == ['user firewatcher-self: HIT in the second line']
    assert marked == ['kernel: firewatcher[12]: HIT quoted by another program']


def test_a_copy_named_after_another_program_matches_that_programs_entries(tmp_path, monkeypatch):
    # (b): a copy started as sshd; 1.76 took sshd's lines for its own and never matched them
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/site/sshd'])
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, 'error: HIT from the real sshd', SYSLOG_IDENTIFIER='sshd', _PID='4242', _COMM='sshd', _EXE='/usr/sbin/sshd'),
        export(2, 'HIT again from sshd', SYSLOG_IDENTIFIER='sshd', _PID='4242', _COMM='sshd'),
        module=copy)
    assert openers == ['error: HIT from the real sshd'] and marked == ['HIT again from sshd']


# --- syslog: firewatcher's name from the start of the watch ---

def test_a_watch_without_llm_notify_or_events_logs_to_syslog_as_firewatcher(tmp_path, monkeypatch):
    # 1.76 called openlog only when a dispatcher started, so a copy's syslog lines went out under its own name
    calls = []
    monkeypatch.setattr(fw.syslog, 'openlog', lambda *args: calls.append(('openlog',) + args))
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: calls.append(('syslog',) + args))
    src = tmp_path / 'src.log'
    src.write_text('quiet\n')
    pattern = tmp_path / 'p.txt'
    pattern.write_text('HIT\n')
    blank = tmp_path / 'blank.txt'
    blank.write_text('')
    assert fw.main(['--filter_only', '--log-file', str(src), '-o', str(tmp_path / 'out'), '--always-notify', str(blank),
                    str(pattern)]) == 0
    assert calls[0] == ('openlog', 'firewatcher', fw.syslog.LOG_PID | fw.syslog.LOG_NDELAY, fw.syslog.LOG_DAEMON)
    assert [call[0] for call in calls] == ['openlog', 'syslog'] and 'no usable always_notify patterns' in calls[1][2]
