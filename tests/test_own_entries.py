"""firewatcher's own lines on the journal read with a position (1.77, GitHub issue #3): each entry is judged once, by
the fields journald and the writer give it, never by its text; text sources keep the name rule (test_matching.py). A
capture marks each line by that answer (1.78), and the position file records the executable of the run that saved it
(1.78). R2 takes the PID only where journald numbers processes as this process does, and journald's command line
everywhere, as a second way in (1.80; 1.79 took the command line in place of the PID where it could)."""
import contextlib
import errno
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import pytest

import firewatcher as fw
from conftest import REAL_JOURNALD_NUMBERS_AS_HERE, incident_logs
from test_matching import loaded_as
from test_position import FakeJournalctl, FOLLOW, T, cursor, this_exe

# The facts of the process the tests below pretend to be: a copy started as firewatch, run by Python 3.11, since 5000000
# microseconds on journald's monotonic clock, with this command line (as /proc gives it: each argument ended by a NUL)
THIS = dict(pid='4242', boot='c' * 32, comm='python3', exe='/usr/bin/python3.11', started_as='firewatch',
            cmdline='/usr/bin/python3.11\0/opt/site/firewatch\0--config\0/etc/firewatcher.conf\0')
STARTED = 5000000
AFTER = str(STARTED + 1)
# the interpreter of an earlier run, before an upgrade changed its path (uv's Python folders carry the patch level)
OLD_EXE = '/opt/old-python/cpython-3.14.10/bin/python3.14'
# that command line as journald shows it in _CMDLINE, and another program's
SHOWN = '/usr/bin/python3.11 /opt/site/firewatch --config /etc/firewatcher.conf'
OTHER = '/usr/bin/python3.11 /usr/local/bin/other-tool --serve'


def judge(saved_exe=None, pid_counts=True, **facts):
    """This process, where journald numbers processes as it does (pid_counts: a host), or not (a PID namespace)."""
    values = dict(THIS, **facts)
    values = dict((name, value.encode('utf-8', 'surrogateescape') if isinstance(value, str) else value)
                  for name, value in values.items())
    return fw._OwnEntries(*(values[name] for name in ('pid', 'boot', 'comm', 'exe', 'started_as')), started=STARTED,
                          saved_exe=saved_exe, cmdline=values['cmdline'], pid_counts=pid_counts)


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


@pytest.mark.parametrize('entry, own', [
    # this process's executable, and the one of the run that saved the position (1.77 knew only the first)
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _EXE='/usr/bin/python3.11'), True),
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _EXE=OLD_EXE), True),
    # a third executable, none recorded, or another name with the saved one
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _EXE='/usr/local/sbin/firewatch'), False),
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77'), False),
    (dict(SYSLOG_IDENTIFIER='python3', _PID='77', _EXE=OLD_EXE), False),
    (dict(_PID='77', _EXE=OLD_EXE), False),
])
def test_r3_also_takes_the_executable_of_the_run_that_saved_the_position(entry, own):
    assert judge(saved_exe=OLD_EXE.encode())(fields(**entry)) is own
    # where this process's own cannot be read, the saved one still counts, and only it
    assert judge(saved_exe=OLD_EXE.encode(), exe=None)(fields(**entry)) is (own and entry.get('_EXE') == OLD_EXE)
    # without a saved one (a file 1.77 wrote, or none), as 1.77
    assert judge()(fields(**entry)) is (own and entry.get('_EXE') == THIS['exe'])
    # and never without the name it was started under
    assert judge(saved_exe=OLD_EXE.encode(), started_as=None)(fields(**entry)) is False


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
    # the command line, as /proc gives it to journald: this process's entry under another PID number (a container's, seen
    # from the host) is its own by it, where it can be compared
    with open('/proc/self/cmdline', 'rb') as handle:
        raw = handle.read()
    entry = {b'_PID': str(os.getpid() + 1).encode(), b'_BOOT_ID': this.boot, b'_COMM': this.comm,
             b'__MONOTONIC_TIMESTAMP': str(int(time.monotonic() * 1000000)).encode(),
             b'_CMDLINE': raw[:-1].replace(b'\0', b' ')}
    comparable = raw.endswith(b'\0') and all(32 <= byte < 127 or byte == 0 for byte in raw)
    assert (this.cmdline is not None) is comparable and this(entry) is comparable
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
    assert (this.boot, this.comm, this.exe, this.cmdline) == (None, None, None, None)
    assert this(fields(SYSLOG_IDENTIFIER='python3', _PID=str(os.getpid()))) is False
    assert this(fields(SYSLOG_IDENTIFIER=os.path.basename(sys.argv[0]) or 'x', _PID='77')) is False
    assert this(fields(SYSLOG_IDENTIFIER='firewatcher')) is True


# --- R2: the PID where journald numbers processes as this process does, the command line everywhere (1.80) ---

# received since this process started, in its boot, under its process name; and the same a minute later: the answer does
# not change with the time since the start (1.79 took the PID in the first second only)
SAME = dict(SYSLOG_IDENTIFIER='python3', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER)
MINUTE = dict(SAME, __MONOTONIC_TIMESTAMP=str(STARTED + 60 * 1000000))


@pytest.mark.parametrize('entry, on_a_host, in_a_pid_namespace', [
    # its PID number with another command line: on a host (journald numbers processes as this process does) this process,
    # as 1.78 took it, whatever command line journald shows (a wrapper's that logged and then exec'd it); in a container
    # with its own PID namespace that reads the host's journal, a host process with the number this process sees, from
    # its first entry (1.78 took it for its own and never matched its lines; 1.79 did so in this process's first second)
    (dict(SAME, _PID='4242', _CMDLINE=OTHER), True, False),
    (dict(SAME, _PID='4242', _CMDLINE=OTHER, __MONOTONIC_TIMESTAMP=str(STARTED)), True, False),
    (dict(MINUTE, _PID='4242', _CMDLINE=OTHER), True, False),
    # with its command line: its own in either; with none recorded (a writer that ended before journald read it): only by
    # the PID
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN), True, True),
    (dict(SAME, _PID='4242'), True, False),
    (dict(MINUTE, _PID='4242'), True, False),
    # another PID number with its command line: this process in a container, which journald records under the host's PID
    # (1.78 took it for another program's), or on a host a second firewatcher started with the same command line; with
    # another command line, or none: another process
    (dict(SAME, _PID='77', _CMDLINE=SHOWN), True, True),
    (dict(MINUTE, _PID='77', _CMDLINE=SHOWN), True, True),
    (dict(SAME, _PID='77', _CMDLINE=OTHER), False, False),
    (dict(SAME, _PID='77'), False, False),
    # its command line or its PID, but another process name or boot, or received before this process started, or at no
    # time given
    (dict(SAME, _PID='77', _CMDLINE=SHOWN, _COMM='firewatch'), False, False),
    (dict(SAME, _PID='77', _CMDLINE=SHOWN, _BOOT_ID='d' * 32), False, False),
    (dict(SAME, _PID='77', _CMDLINE=SHOWN, __MONOTONIC_TIMESTAMP=str(STARTED - 1)), False, False),
    (dict(SAME, _PID='77', _CMDLINE=SHOWN, __MONOTONIC_TIMESTAMP=''), False, False),
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN, _COMM='systemd'), False, False),
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN, _BOOT_ID='d' * 32), False, False),
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN, __MONOTONIC_TIMESTAMP=str(STARTED - 1)), False, False),
    # a command line that only begins like it, one that adds to it
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN[:-1]), True, False),
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN + ' --filter-only'), True, False),
    (dict(SAME, _PID='77', _CMDLINE=SHOWN[:-1]), False, False),
    # one with nothing in it (a lone empty argument shown as "" by 249 and later; only spaces, as 219 shows unprintable
    # bytes; an empty field, which journald does not write: measured absent on all seven versions) is no evidence, as an
    # absent one is none
    (dict(SAME, _PID='4242', _CMDLINE=''), True, False),
    (dict(SAME, _PID='4242', _CMDLINE='""'), True, False),
    (dict(SAME, _PID='4242', _CMDLINE='  '), True, False),
    (dict(SAME, _PID='77', _CMDLINE=''), False, False),
    (dict(SAME, _PID='77', _CMDLINE='""'), False, False),
    (dict(SAME, _PID='77', _CMDLINE='  '), False, False),
    # a field the writer names is not journald's
    (dict(SAME, _PID='77', CMDLINE=SHOWN), False, False),
    (dict(SAME, _PID='77', SYSLOG_PID='4242'), False, False),
])
def test_r2_takes_the_pid_where_journald_numbers_as_here_and_the_command_line_everywhere(entry, on_a_host,
                                                                                         in_a_pid_namespace):
    assert judge()(fields(**entry)) is on_a_host
    assert judge(pid_counts=False)(fields(**entry)) is in_a_pid_namespace


# The arguments of one writer and the _CMDLINE journald stored for it (the 1.79 measurement, 2026-12-15, on systemd 219,
# 239, 247, 249, 252, 255 and 257; by the sources 240 to 242 fold as 239, and 243 to 248 show it as 247 does)
ODD = ['/usr/bin/python3', '/opt/w.py', 'a b', '', 'x$y"z\\w', '*.txt', "it's", '(p)|q;r!', 'tail ']
TRAILING = ['/usr/bin/python3', '/opt/w.py', 'trailing', '', '']
EMPTY = ['/usr/bin/python3', '/opt/w.py', '']


@pytest.mark.parametrize('args, shown', [
    # 249 and later quote (252 to 257 drop empty arguments at the end, 249 shows them as "")
    (ODD, '/usr/bin/python3 /opt/w.py "a b" "" "x\\$y\\"z\\\\w" "*.txt" "it\'s" "(p)|q;r!" "tail "'),
    (TRAILING, '/usr/bin/python3 /opt/w.py trailing'),
    (TRAILING, '/usr/bin/python3 /opt/w.py trailing "" ""'),
    (EMPTY, '/usr/bin/python3 /opt/w.py'),
    (EMPTY, '/usr/bin/python3 /opt/w.py ""'),
    # 219 shows each NUL but the last as a space, so the trailing empty arguments leave spaces; 239 folds a run of them
    # into one space, drops the trailing empty arguments and keeps the last argument's own trailing space; 247 drops it too
    (ODD, '/usr/bin/python3 /opt/w.py a b  x$y"z\\w *.txt it\'s (p)|q;r! tail '),
    (TRAILING, '/usr/bin/python3 /opt/w.py trailing  '),
    (EMPTY, '/usr/bin/python3 /opt/w.py '),
    (ODD, '/usr/bin/python3 /opt/w.py a b x$y"z\\w *.txt it\'s (p)|q;r! tail '),
    (ODD, '/usr/bin/python3 /opt/w.py a b  x$y"z\\w *.txt it\'s (p)|q;r! tail'),
], ids=['257', 'trailing empty 252 to 257 and 239, 247', 'trailing empty 249', 'one empty 239 to 257', 'one empty 249',
        '219', 'trailing empty 219', 'one empty 219', '239', '247'])
def test_r2_reads_the_command_line_as_each_journald_shows_it(args, shown):
    this = judge(cmdline=''.join(arg + '\0' for arg in args))
    assert this(fields(**dict(SAME, _PID='77', _CMDLINE=shown))) is True
    assert this(fields(**dict(SAME, _PID='77', _CMDLINE=shown.replace('w.py', 'v.py')))) is False
    # an argument with a space is not two without one
    assert this(fields(**dict(SAME, _PID='77', _CMDLINE=shown.replace('a b', 'ab')))) is ('a b' not in shown)


@pytest.mark.parametrize('args, shown, alike', [
    # alike (accepted: the process is in effect a firewatcher, and R2 needs its process name and boot too): the arguments'
    # boundaries and quotes, runs of spaces, an empty argument against none, spaces at the ends
    (['/p', 'a b'], '/p a b', True),
    (['/p', 'a', 'b'], '/p "a b"', True),
    (['/p', 'it"s'], '/p its', True),
    (['/p', 'x\\y'], '/p xy', True),
    (['/p', 'a  b'], '/p a b', True),
    (['/p', 'a', '', 'b'], '/p a b', True),
    (['/p', 'a', ''], '/p a', True),
    (['/p', ' a'], '/p a', True),
    (['/p', 'a b'], '/p a  b  ', True),
    # not alike: another word, their order, an extra or a missing one, a space that is not there, another program
    (['/p', 'ab'], '/p a b', False),
    (['/p', 'a b'], '/p ab', False),
    (['/p', 'a', 'b'], '/p b a', False),
    (['/p', 'a'], '/p a b', False),
    (['/p', 'a', 'b'], '/p a', False),
    (['/p', 'a'], '/q a', False),
])
def test_command_lines_that_read_alike_are_the_same_to_r2(args, shown, alike):
    this = judge(cmdline=''.join(arg + '\0' for arg in args))
    assert this(fields(**dict(SAME, _PID='77', _CMDLINE=shown))) is alike


@pytest.mark.parametrize('cmdline', [
    '/usr/bin/python3\0/opt/café/firewatch\0',
    '/usr/bin/python3\0/opt/firewatch\0--llm-notes\0tab\there\0',
    '/usr/bin/python3\0/opt/firewatch\0--con',
    '\0',
    None,
], ids=['not ASCII', 'a control character', 'not ended by its NUL', 'empty', 'unknown'])
def test_where_its_command_line_cannot_be_compared_only_a_pid_that_counts_tells(cmdline):
    # 219 shows each byte that is not printable ASCII as a space, 257 a character as it is and a control character
    # escaped; a command line cut short (or changed by the process) has no NUL at its end, and 219 shows one byte less
    shown = '' if cmdline is None else cmdline.rstrip('\0').replace('\0', ' ')
    for pid_counts in (True, False):
        this = judge(cmdline=cmdline, pid_counts=pid_counts)
        assert this(fields(**dict(SAME, _PID='4242', _CMDLINE=OTHER))) is pid_counts
        assert this(fields(**dict(SAME, _PID='4242', _CMDLINE=shown))) is pid_counts
        assert this(fields(**dict(SAME, _PID='77', _CMDLINE=shown))) is False
        assert this(fields(**dict(SAME, _PID='77'))) is False


# --- whether journald numbers processes as this process does, asked once at start (1.80) ---

# the inode of a PID namespace that is not the first (a container's): any value but the first's
OTHER_PID_NS = 4026532836
needs_peercred = pytest.mark.skipif(not hasattr(socket, 'SO_PEERCRED'),
                                    reason='no peer credentials here (macOS): the gate asks no socket')

# A child that makes journald's stream socket (binds and listens, for the one connection a test makes) and waits until its
# stdin ends: a socket made by another process, as journald's (or the systemd's that made it for journald) is.
STREAM_MAKER = ('import socket, sys\n'
                's = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n'
                's.bind(sys.argv[1])\n'
                's.listen(1)\n'
                'print("listening", flush=True)\n'
                'sys.stdin.read()\n')


@pytest.fixture
def stdout_path(monkeypatch):
    """A path for journald's stream socket, set as JOURNALD_STDOUT, in a folder of its own under /tmp, whatever TMPDIR is:
    a socket's path holds 104 bytes on macOS and 108 on Linux, which a long TMPDIR passes (this one is about 30). So the
    socket tests need a writable /tmp."""
    folder = tempfile.mkdtemp(prefix='fw-', dir='/tmp')
    path = os.path.join(folder, 'stdout')
    monkeypatch.setattr(fw, 'JOURNALD_STDOUT', path)
    yield path
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def journald_stdout(stdout_path):
    """The child that listens at JOURNALD_STDOUT: a journald (or the systemd that made its socket) in this PID namespace,
    a process other than this one."""
    child = subprocess.Popen([sys.executable, '-c', STREAM_MAKER, stdout_path], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, universal_newlines=True)
    try:
        assert child.stdout.readline() == 'listening\n'
        yield child
    finally:
        child.stdin.close()
        child.stdout.close()
        # it ends at once when its stdin ends; the bound only keeps a hung child from holding the run, and is the 20 s the
        # suite already gives a child to end (test_real_journal.py), far past a loaded start
        child.wait(20)


@pytest.fixture
def journald_stream(journald_stdout, stdout_path):
    """This process connected to that socket, as systemd connects a unit's output before it starts the process."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(stdout_path)
    yield sock
    sock.close()


@pytest.fixture
def a_pipe():
    """The write end of a pipe: what fd 1 or fd 2 is when the process was started from a shell, or a container's runtime."""
    read_end, write_end = os.pipe()
    yield write_end
    os.close(read_end)
    os.close(write_end)


def another_stream(path):
    """(listener, client): a stream socket that is not journald's, listening at path, and this process connected to it,
    for the one connection made here. This process made the socket, so the kernel gives its PID as the peer's. The
    caller closes both."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)  # the one connection made below
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(path)
    return listener, client


@contextlib.contextmanager
def standard_fds(out, err):
    """This process's fd 1 and fd 2 made the given descriptors for a moment (None: closed), as a unit's are what systemd
    connected before it started the process; what they were is back after."""
    saved = (os.dup(1), os.dup(2))
    try:
        for fd, given in ((1, out), (2, err)):
            if given is None:
                os.close(fd)
            else:
                os.dup2(given, fd)
        yield
    finally:
        for fd, old in zip((1, 2), saved):
            os.dup2(old, fd)
            os.close(old)


def identity(fd):
    """What fd is, as the kernel tells it (device and inode), or None where it is closed."""
    try:
        info = os.fstat(fd)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def asked_with(out, err):
    """What the real gate answers with fd 1 and fd 2 made those descriptors. They are the same files after the gate as
    before it, checked here before standard_fds puts the old ones back (a gate that closed the socket it looked at would
    close the unit's own stdout, which the restore would hide)."""
    with standard_fds(out, err):
        before = identity(1), identity(2)
        answer = REAL_JOURNALD_NUMBERS_AS_HERE()
        assert (identity(1), identity(2)) == before, 'the gate changed fd 1 or fd 2'
    return answer


def pid_namespace(monkeypatch, inode):
    """/proc/self/ns/pid as the gate reads it: that inode, or, with None, not readable (no /proc)."""
    real = os.stat

    def stat(path, *args, **kwargs):
        if path == '/proc/self/ns/pid':
            if inode is None:
                raise FileNotFoundError(path)
            return os.stat_result((0o444, inode, 4, 1, 0, 0, 0, 0, 0, 0))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(fw.os, 'stat', stat)


def peer_pid(sock):
    """The PID the kernel gives the process that made the socket this one is connected to."""
    # 12 bytes: struct ucred, the pid, uid and gid as three 4-byte ints
    return int.from_bytes(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)[:4], sys.byteorder, signed=True)


PID_NAMESPACES = pytest.mark.parametrize('inode', [fw._PROC_PID_INIT_INO, OTHER_PID_NS, None],
                                         ids=['first', 'another', 'no /proc'])


@needs_peercred
@PID_NAMESPACES
@pytest.mark.parametrize('fd', [1, 2])
def test_where_stdout_or_stderr_is_journalds_stream_its_makers_pid_decides(journald_stdout, journald_stream, a_pipe,
                                                                           monkeypatch, fd, inode):
    # a unit's output is journald's stream by default, and the maker of that socket is another process of this PID
    # namespace (journald in a system container, numbering as it sees itself): its PID is not this process's, so a gate that
    # compared the two would say no; whichever namespace this is, the socket decides, not /proc.
    assert peer_pid(journald_stream) == journald_stdout.pid != os.getpid()
    pid_namespace(monkeypatch, inode)
    stream = journald_stream.fileno()
    assert asked_with(stream if fd == 1 else a_pipe, a_pipe if fd == 1 else stream) is True


@needs_peercred
@pytest.mark.parametrize('fd', [1, 2])
def test_a_socket_hidden_from_this_process_is_still_told_by_the_stream_it_was_given(journald_stream, stdout_path, a_pipe,
                                                                                    monkeypatch, fd):
    # a unit that cuts journald's folder off (InaccessiblePaths=, TemporaryFileSystem=) cannot connect to the socket, but its
    # output was connected before the cut (measured on systemd 257, fr180fw): in a system container, which is not the first
    # PID namespace, a gate that connected would find no socket and answer no, and the unit's own startup line would be
    # read back where its command line cannot be compared (1.80 as first built did)
    os.unlink(stdout_path)
    pid_namespace(monkeypatch, OTHER_PID_NS)
    stream = journald_stream.fileno()
    assert asked_with(stream if fd == 1 else a_pipe, a_pipe if fd == 1 else stream) is True


@needs_peercred
@PID_NAMESPACES
@pytest.mark.parametrize('fd', [1, 2])
def test_a_stream_made_outside_this_pid_namespace_says_the_pid_does_not_count(journald_stream, a_pipe, monkeypatch, fd,
                                                                              inode):
    # the kernel gives the maker of a socket that is outside this PID namespace as PID 0 (the host's journald seen from a
    # container given the host's socket, or the systemd that made it for a unit with PrivatePIDs=yes: measured on systemd
    # 257, fr180fw); the uid and gid after it are the maker's (here the same user as this process). The socket beats /proc
    # here too. (The row with the first namespace pairs a maker outside with a namespace that has no outside, which the
    # kernel never gives: it is there to show the stream is asked before /proc.)
    real = socket.socket.getsockopt
    monkeypatch.setattr(socket.socket, 'getsockopt', lambda self, *args: bytes(4) + real(self, *args)[4:])
    pid_namespace(monkeypatch, inode)
    stream = journald_stream.fileno()
    assert asked_with(stream if fd == 1 else a_pipe, a_pipe if fd == 1 else stream) is False


@needs_peercred
@pytest.mark.parametrize('outside', [False, True], ids=['journald in this namespace', 'journald outside it'])
@pytest.mark.parametrize('fd', [1, 2])
def test_a_socket_that_is_not_journalds_does_not_end_the_look_at_the_other_fd(journald_stream, stdout_path, monkeypatch,
                                                                             fd, outside):
    # a service's own socket on one of fd 1 and fd 2 and journald's stream on the other, in both orders: the stream decides,
    # as /proc says the opposite here (a gate that went to /proc at the first socket it did not know would be wrong in both;
    # the 'outside' row pairs a maker outside with the first namespace, which the kernel never gives, so that the two
    # disagree)
    if outside:
        real = socket.socket.getsockopt
        monkeypatch.setattr(socket.socket, 'getsockopt', lambda self, *args: bytes(4) + real(self, *args)[4:])
    pid_namespace(monkeypatch, fw._PROC_PID_INIT_INO if outside else OTHER_PID_NS)
    listener, client = another_stream(stdout_path + '-other')
    try:
        stream, other = journald_stream.fileno(), client.fileno()
        answer = asked_with(stream if fd == 1 else other, other if fd == 1 else stream)
    finally:
        client.close()
        listener.close()
    assert answer is (not outside)


@needs_peercred
@PID_NAMESPACES
@pytest.mark.parametrize('fd', [1, 2])
def test_a_stream_whose_credentials_cannot_be_read_is_no_answer_and_the_pid_namespace_decides(journald_stream, a_pipe,
                                                                                            monkeypatch, fd, inode):
    # the kernel refuses the peer credentials (a unit's system call filter, say): the gate neither fails nor takes the
    # stream for an answer, but goes on, past the other fd, to the PID namespace as for any output that is not journald's
    # stream (in another PID namespace that is no, where the stream itself would have said yes)
    def refused(self, *args):
        raise OSError(errno.EPERM, 'Operation not permitted')

    monkeypatch.setattr(socket.socket, 'getsockopt', refused)
    pid_namespace(monkeypatch, inode)
    stream = journald_stream.fileno()
    assert asked_with(stream if fd == 1 else a_pipe, a_pipe if fd == 1 else stream) is (inode != OTHER_PID_NS)


@PID_NAMESPACES
@pytest.mark.parametrize('kind', ['pipes', 'closed', 'an unnamed stream', 'a stream of another service'])
def test_where_neither_is_journalds_stream_the_pid_namespace_decides(stdout_path, a_pipe, monkeypatch, kind, inode):
    # the output is a pipe (run by hand, or from a container's runtime), closed, a socket with no name, or a socket that is
    # not journald's stream (here one made by this process: its PID counts as the peer's, so a gate that took any stream,
    # whatever its name, would say yes where the namespace says no): the first PID namespace is a host's, whose journald
    # numbers processes as it does; where /proc cannot tell, as 1.78 took it
    keep = []
    if kind == 'pipes':
        out = err = a_pipe
    elif kind == 'closed':
        out = err = None
    elif kind == 'an unnamed stream':
        keep = list(socket.socketpair())
        out = err = keep[0].fileno()
    else:
        keep = list(another_stream(stdout_path + '-other'))
        out = err = keep[1].fileno()
    pid_namespace(monkeypatch, inode)
    try:
        answer = asked_with(out, err)
    finally:
        for sock in keep:
            sock.close()
    assert answer is (inode != OTHER_PID_NS)


@PID_NAMESPACES
def test_without_peer_credentials_the_streams_are_not_asked(journald_stream, monkeypatch, inode):
    # macOS has no SO_PEERCRED (and reads no journal): the gate goes on to the PID namespace, and fails nowhere
    monkeypatch.delattr(socket, 'SO_PEERCRED', raising=False)
    pid_namespace(monkeypatch, inode)
    assert asked_with(journald_stream.fileno(), journald_stream.fileno()) is (inode != OTHER_PID_NS)


def in_the_first_pid_namespace():
    """Whether this process is in the first PID namespace, told by /proc and nothing the code under test knows: PID 2 there
    is kthreadd (the kernel's own thread, which no other PID namespace shows), and /proc numbers this process as getpid()
    does, so it is the /proc of this process's own namespace and not a host's mounted into a child. False where /proc
    cannot say. (The kernel's own link, /proc/2/ns/pid, is readable only with CAP_SYS_PTRACE: not by a CI user, nor by
    root in a container with Docker's default capabilities.)"""
    try:
        with open('/proc/2/comm') as handle:
            kernel_thread = handle.read().strip() == 'kthreadd'
        return kernel_thread and os.readlink('/proc/self') == str(os.getpid())
    except OSError:
        return False


def test_the_first_pid_namespace_is_the_inode_the_kernel_gives_it(a_pipe):
    # The constant is checked against the real inode of a namespace that /proc shows to be the first (a host's, or a
    # container's with --pid=host), not against a copy of itself. In another PID namespace (a container's) this
    # namespace's inode says nothing of the constant, so the test skips there; the gate's answer in each namespace is
    # tested above with the inode given. fd 1 and fd 2 are pipes here, so the gate reads /proc and no run's capture or
    # unit decides.
    if not in_the_first_pid_namespace():
        pytest.skip("/proc does not show this process to be in the first PID namespace (kthreadd as PID 2, and this "
                    "process's own PID), or cannot (hidepid hides PID 2 from a user): run on a host as root or without "
                    "hidepid, or in Docker with --pid=host")
    assert os.stat('/proc/self/ns/pid').st_ino == fw._PROC_PID_INIT_INO
    assert asked_with(a_pipe, a_pipe) is True


def test_a_loaded_copy_is_pinned_as_the_module_is(tmp_path, monkeypatch):
    # conftest pins firewatcher's gate to a host's, so no test but the one on the real /proc above depends on the PID
    # namespace it runs in; loaded_as makes a copy of the module, which would run the real gate, and answer no in another
    # PID namespace
    pid_namespace(monkeypatch, OTHER_PID_NS)
    assert fw._journald_numbers_as_here() is True
    assert loaded_as(tmp_path, monkeypatch, ['/opt/site/firewatch'])._journald_numbers_as_here() is True


# --- its own journal stream, opened under its identifier where its output is journald's stream (1.81) ---

# the seven lines a stream begins with (sd_journal_stream_fd(3)): the identifier, no unit, priority 30 (daemon.info),
# level prefixes read, nothing forwarded to syslog, kmsg or the console
HEADER = b'firewatcher\n\n30\n1\n0\n0\n0\n'


@pytest.fixture
def fake_journald(stdout_path):
    """A socket listening at JOURNALD_STDOUT, as journald's: the test accepts each connection made to it."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(stdout_path)
    listener.listen(4)  # the given stream and firewatcher's own, and room for a wrong extra one to be seen
    yield listener
    listener.close()


def connected(listener):
    """(client, server): this process connected to listener, as systemd connects a unit's output before it starts it."""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(listener.getsockname())
    server = listener.accept()[0]
    return client, server


def next_connection(listener):
    """The server end of the next connection made to listener, or None where none was made."""
    listener.settimeout(0)
    try:
        return listener.accept()[0]
    except (BlockingIOError, socket.timeout):
        return None
    finally:
        listener.settimeout(None)


def received(sock, size):
    """What sock received, up to size bytes, waiting at most 10 s for them (far past a loaded machine's delivery)."""
    sock.settimeout(10)
    data = b''
    try:
        while len(data) < size:
            more = sock.recv(size - len(data))
            if not more:
                break
            data += more
    except socket.timeout:
        pass
    return data


def nothing_waiting(sock):
    sock.settimeout(0)
    try:
        return sock.recv(1) == b''
    except BlockingIOError:
        return True


@pytest.mark.parametrize('on', ['stdout', 'stderr', 'both'])
def test_where_its_output_is_journalds_stream_a_stream_of_its_own_takes_its_place(fake_journald, a_pipe, capsys, on):
    # a unit's output (fd 1 and fd 2 on one stream, as systemd gives it, or either alone): one new stream to journald,
    # opened under firewatcher's identifier, is put on the fds that were journald's, and everything printed there after,
    # this process's and a child's (which inherits the fd: journalctl's errors, tar's), goes on it; the stream the unit was
    # given gets nothing more, and a pipe on the other fd stays as it is
    client, given = connected(fake_journald)
    fds = (1, 2) if on == 'both' else (1,) if on == 'stdout' else (2,)
    out = client.fileno() if 1 in fds else a_pipe
    err = client.fileno() if 2 in fds else a_pipe
    try:
        with standard_fds(out, err):
            before = identity(1), identity(2)
            fw._tag_own_output()
            after = identity(1), identity(2)
            for fd in fds:
                os.write(fd, b'printed on fd %d\n' % fd)
                subprocess.run(['sh', '-c', 'echo from a child on fd %d >&%d' % (fd, fd)], check=True)
        own = next_connection(fake_journald)
        assert own is not None
        try:
            expected = HEADER + b''.join(b'printed on fd %d\nfrom a child on fd %d\n' % (fd, fd) for fd in fds)
            assert received(own, len(expected)) == expected
            # and no more: fd 1 and fd 2 are back as they were, so the stream has ended
            assert nothing_waiting(own)
            assert next_connection(fake_journald) is None
        finally:
            own.close()
        for fd in (1, 2):
            assert (after[fd - 1] != before[fd - 1]) is (fd in fds)
        if on == 'both':
            assert after[0] == after[1]
        assert nothing_waiting(given)
    finally:
        client.close()
        given.close()
    assert capsys.readouterr().err == ''


@pytest.mark.parametrize('kind', ['pipes', 'closed', 'an unnamed stream', 'a stream of another service'])
def test_any_other_output_stays_as_it_is(fake_journald, stdout_path, a_pipe, capsys, kind):
    # run by hand or from a container's runtime (a pipe, a terminal), closed, or a socket that is not journald's stream:
    # nothing is opened, nothing said, and fd 1 and fd 2 are the same files after as before
    keep = []
    if kind == 'pipes':
        out = err = a_pipe
    elif kind == 'closed':
        out = err = None
    elif kind == 'an unnamed stream':
        keep = list(socket.socketpair())
        out = err = keep[0].fileno()
    else:
        keep = list(another_stream(stdout_path + '-other'))
        out = err = keep[1].fileno()
    try:
        with standard_fds(out, err):
            before = identity(1), identity(2)
            fw._tag_own_output()
            assert (identity(1), identity(2)) == before
    finally:
        for sock in keep:
            sock.close()
    assert next_connection(fake_journald) is None
    assert capsys.readouterr().err == ''


class _NoUnixSockets(socket.socket):
    """A new AF_UNIX socket refused, as a unit's RestrictAddressFamilies= refuses it; an existing fd taken as before."""

    def __init__(self, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
        if fileno is None and family == socket.AF_UNIX:
            raise OSError(errno.EAFNOSUPPORT, 'Address family not supported by protocol')
        super().__init__(family, type, proto, fileno)


@pytest.mark.parametrize('why', ['hidden', 'refused', 'no AF_UNIX'])
def test_where_its_own_stream_cannot_be_opened_the_output_stays_and_one_line_says_so(fake_journald, stdout_path, capsys,
                                                                                    monkeypatch, why):
    # a unit that hides journald's folder (InaccessiblePaths=, TemporaryFileSystem=: the path is not there), a socket no one
    # listens at, or a unit that allows no AF_UNIX socket (RestrictAddressFamilies=): fd 1 and fd 2 stay the stream the unit
    # was given, which gets nothing from the attempt, and one line on stderr says why and names the tag, in words that
    # hold whether or not the unit already sets it
    client, given = connected(fake_journald)
    try:
        if why == 'hidden':
            os.unlink(stdout_path)
        elif why == 'refused':
            fake_journald.close()
        else:
            monkeypatch.setattr(fw.socket, 'socket', _NoUnixSockets)
        with standard_fds(client.fileno(), client.fileno()):
            before = identity(1), identity(2)
            fw._tag_own_output()
            assert (identity(1), identity(2)) == before
        assert nothing_waiting(given)
    finally:
        client.close()
        given.close()
    err = capsys.readouterr().err
    assert err.count('\n') == 1 and err.startswith('firewatcher-self cannot open a journal stream of its own (')
    assert "its lines keep the unit's tag (SyslogIdentifier=firewatcher in the unit tags them firewatcher)" in err


def test_main_opens_its_stream_before_anything_else(monkeypatch):
    # first in main, before the options are read, so that every line of the run carries the identifier: --version's and
    # a refused option's included
    calls = []
    real_parser = fw.build_parser
    monkeypatch.setattr(fw, '_tag_own_output', lambda: calls.append('stream'))
    monkeypatch.setattr(fw, 'build_parser', lambda: calls.append('options') or real_parser())
    with pytest.raises(SystemExit):
        fw.main(['--version'])
    assert calls == ['stream', 'options']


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


def watched(tmp_path, monkeypatch, *entries, module=fw, position=None):
    """capture_messages of module (firewatcher, or a copy loaded under another name) on the journal: a first start that
    reads entries from journalctl -o export, or, with position (a JournalPosition), a start from it, for which the caller
    has set up FakeJournalctl; the output folder."""
    if module is not fw:
        monkeypatch.setattr(module, 'select', fw.select)  # the tests' feeds, as for firewatcher itself
    if position is None:
        FakeJournalctl(monkeypatch, first=(list(entries), 0))
        position = module.JournalPosition(str(tmp_path / 'journal.position'), now=T)
    pattern = tmp_path / 'p.txt'
    pattern.write_text('HIT\n')
    out = tmp_path / 'out'
    module.capture_messages(FOLLOW, module.load_patterns([str(pattern)]), capture_time=60, output_folder=str(out),
                            compress_after_months=0, delete_after_months=0, journal_position=position)
    return out


def watch(tmp_path, monkeypatch, *entries, module=fw):
    """watched() on a first start; the lines that opened a capture, and, after them, the lines marked as matched."""
    out = watched(tmp_path, monkeypatch, *entries, module=module)
    openers, marked = [], []
    for log in incident_logs(out):
        shown = re.sub(r'\x1b\[[0-9;]*m', '', log.read_text(encoding='utf-8')).splitlines()
        opener = next(line.split('Matched line:', 1)[1].strip() for line in shown if line.startswith('Matched line:'))
        openers.append(opener.split(': ', 1)[1] if ']: ' in opener else opener)
        # the context, the opener's own line among it, then the lines after
        body = shown[next(n for n, line in enumerate(shown) if line.startswith('Logs since')) + 1:]
        at = next(n for n, line in enumerate(body) if (line[3:] if line.startswith('-> ') else line).strip() == opener)
        marked.extend(line[3:].split(': ', 1)[1] for line in body[at + 1:] if line.startswith('-> '))
    return openers, marked


def openers_of(out):
    """The message of the line that opened each capture, after its identifier."""
    found = []
    for log in incident_logs(out):
        shown = re.sub(r'\x1b\[[0-9;]*m', '', log.read_text(encoding='utf-8')).splitlines()
        found.append(next(line.split('Matched line:', 1)[1].strip() for line in shown
                          if line.startswith('Matched line:')).split(': ', 1)[1])
    return found


def bodies(out):
    """Each capture's lines from its context to its end, in the order written: (marked ->, the message after the
    identifier)."""
    found = []
    for log in incident_logs(out):
        shown = re.sub(r'\x1b\[[0-9;]*m', '', log.read_text(encoding='utf-8')).splitlines()
        body = []
        for line in shown[next(n for n, line in enumerate(shown) if line.startswith('Logs since')) + 1:]:
            if line.startswith('-' * 80):
                break
            marked = line.startswith('-> ')
            body.append((marked, (line[3:] if marked else line).split(': ', 1)[1].strip()))
        found.append(body)
    return found


def resumed(tmp_path, monkeypatch, record, cursor_run, reverse_run, module=fw):
    """watched() from a position file that holds record (the cursor of the entry stored at T with the text 'saved'):
    journalctl prints cursor_run from that entry on and reverse_run back from it, then follows with nothing more."""
    FakeJournalctl(monkeypatch, cursor=(cursor_run, 0), reverse=(reverse_run, 0), follow=([], 0))
    path = tmp_path / 'journal.position'
    path.write_text(json.dumps(record))
    return watched(tmp_path, monkeypatch, module=module,
                   position=module.JournalPosition(str(path), context_time=60, now=T + 10))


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
def test_in_a_pid_namespace_a_process_with_its_pid_number_is_matched_from_its_first_entry(tmp_path, monkeypatch):
    # In a container with its own PID namespace that reads the host's journal, journald records the host's PID: a host
    # process can have the number this process sees, with its process name and boot. 1.78 took that process's entries for
    # its own and never matched them, and took this process's own entries, under the host's number, for another's: its
    # startup line opened a capture; 1.79 told both by the command line after this process's first second. Where journald
    # does not number processes as this process does, the PID never counts, and its own entries are told by the command
    # line (here as journald 219 shows it; 257 is in the tests above), from the first entry on.
    monkeypatch.setattr(fw, '_journald_numbers_as_here', lambda: False)
    pid, boot, comm, exe = this_process()
    with open('/proc/self/cmdline', 'rb') as handle:
        raw = handle.read()
    if not (raw.endswith(b'\0') and all(32 <= byte < 127 or byte == 0 for byte in raw)):
        pytest.skip('the command line of this test run is not printable ASCII, which R2 does not compare')
    shown = raw[:-1].replace(b'\0', b' ').decode('ascii')
    same = dict(SYSLOG_IDENTIFIER='python3', _BOOT_ID=boot, _COMM=comm, _EXE=exe,
                __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + 1))
    host_tool = '/usr/bin/python3 /usr/local/bin/other'
    host_pid = other(pid, 7)
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, STARTUP_HIT, _PID=host_pid, _CMDLINE=shown, **same),
        export(2, 'HIT from a host process with its PID number', _PID=pid, _CMDLINE=host_tool, **same),
        export(3, 'Matched line:    HIT from a host process with its PID number', _PID=host_pid, _CMDLINE=shown, **same),
        export(4, 'HIT again from the host process', _PID=pid, _CMDLINE=host_tool, **same),
        # no command line recorded (a writer that ended before journald read it): no evidence, and the PID does not count
        export(5, 'HIT under its PID with no command line', _PID=pid, **same),
        export(6, 'HIT under another PID with no command line', _PID=host_pid, **same))
    assert openers == ['HIT from a host process with its PID number']
    assert marked == ['HIT again from the host process', 'HIT under its PID with no command line',
                      'HIT under another PID with no command line']


@needs_proc
def test_on_a_host_its_pid_is_its_own_whatever_command_line_journald_shows(tmp_path, monkeypatch):
    # Where journald numbers processes as this process does (a host), an entry of its PID, process name and boot since its
    # start is its own, as in 1.78, at any time: under the command line of a wrapper on the same interpreter that logged
    # and then exec'd it (journald keeps a process's command line about a second: measured on 239 to 257), or none. 1.79
    # took such an entry for another program's after this process's first second. Its own command line under another PID
    # is its own too (a second way in).
    monkeypatch.setattr(fw, '_journald_numbers_as_here', lambda: True)
    pid, boot, comm, exe = this_process()
    same = dict(SYSLOG_IDENTIFIER='python3', _BOOT_ID=boot, _COMM=comm, _EXE=exe)
    wrapper = '/usr/bin/python3 /usr/local/bin/wrapper'

    def at(seconds):
        return str(fw._STARTED_MONOTONIC + int(seconds * 1000000))

    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, "HIT startup line under the command line of the wrapper that exec'd it", _PID=pid, _CMDLINE=wrapper,
               __MONOTONIC_TIMESTAMP=at(0.5), **same),
        export(2, 'HIT under its PID and the same command line, later', _PID=pid, _CMDLINE=wrapper,
               __MONOTONIC_TIMESTAMP=at(5), **same),
        export(3, 'HIT under its PID with no command line, later', _PID=pid, __MONOTONIC_TIMESTAMP=at(5), **same),
        export(4, 'HIT from another process', _PID=other(pid), _CMDLINE=wrapper, __MONOTONIC_TIMESTAMP=at(6), **same),
        export(5, 'Matched line:    HIT from another process', _PID=pid, _CMDLINE=wrapper, __MONOTONIC_TIMESTAMP=at(6),
               **same))
    assert openers == ['HIT from another process'] and marked == []


@needs_proc
@pytest.mark.parametrize('answer', [True, False])
def test_the_gate_is_asked_once_a_run_and_its_answer_kept(tmp_path, monkeypatch, answer):
    # asked once at start, not once per entry, and every entry is judged by that answer: entries of this process's PID, boot
    # and process name since its start, with no command line, are its own where the PID counts (a host's journald) and
    # another process's where it does not (a PID namespace's)
    asked = []
    monkeypatch.setattr(fw, '_journald_numbers_as_here', lambda: asked.append(answer) or answer)
    assert fw._OwnEntries.of_this_process().pid_counts is answer
    del asked[:]
    pid, boot, comm, exe = this_process()
    openers, marked = watch(tmp_path, monkeypatch, *[
        export(k, 'HIT %d' % k, SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=boot, _COMM=comm,
               __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + k)) for k in range(1, 30)])
    assert (openers, len(marked)) == (([], 0) if answer else (['HIT 1'], 28))
    assert asked == [answer]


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


# --- the marks on a capture's lines: each by the reader's answer for it (1.78) ---

STARTUP_HIT = "Monitoring ['journalctl'] for patterns: {'fnmatch': {'*HIT*'}}"


@needs_proc
@pytest.mark.parametrize('block_bytes', [fw.BUFFER_BLOCK_BYTES, 1], ids=['open block', 'sealed blocks'])
def test_context_lines_are_marked_by_the_readers_answer_not_by_their_text(tmp_path, monkeypatch, block_bytes):
    # 1.77 marked the lines before the match by the text rule: its own startup line under the interpreter's name was
    # marked -> as if it matched, in the capture file and in the excerpt the LLM and the events receiver get. With a block
    # of one byte, every line is sealed (compressed) as it comes.
    monkeypatch.setattr(fw, 'BUFFER_BLOCK_BYTES', block_bytes)
    pid, boot, comm, exe = this_process()
    own = dict(SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=boot, _COMM=comm, _EXE=exe,
               __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + 1))
    out = watched(
        tmp_path, monkeypatch,
        export(1, STARTUP_HIT, **own),
        export(2, 'quiet', SYSLOG_IDENTIFIER='app', _PID='7'),
        export(3, 'Matched line:    HIT echoed under its tag', SYSLOG_IDENTIFIER='firewatcher', _PID='9'),
        export(4, 'HIT from another process', SYSLOG_IDENTIFIER='app', _PID='7'),
        export(5, 'Matched line:    HIT from another process', **own),
        export(6, 'HIT again', SYSLOG_IDENTIFIER='app', _PID='7'))
    assert bodies(out) == [[(False, STARTUP_HIT), (False, 'quiet'), (False, 'Matched line:    HIT echoed under its tag'),
                            (True, 'HIT from another process'), (False, 'Matched line:    HIT from another process'),
                            (True, 'HIT again')]]


def test_the_line_that_opens_a_capture_is_marked_under_a_name_the_text_rule_takes_as_its_own(tmp_path, monkeypatch):
    # a copy started as sshd: the real sshd's line opens the capture by its fields, and 1.77 left it unmarked by the text
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/site/sshd'])
    out = watched(
        tmp_path, monkeypatch,
        export(1, 'quiet', SYSLOG_IDENTIFIER='app', _PID='7'),
        export(2, 'error: HIT from the real sshd', SYSLOG_IDENTIFIER='sshd', _PID='4242', _COMM='sshd', _EXE='/usr/sbin/sshd'),
        module=copy)
    assert bodies(out) == [[(False, 'quiet'), (True, 'error: HIT from the real sshd')]]


def test_lines_read_back_from_before_the_saved_entry_are_marked_by_the_readers_answer(tmp_path, monkeypatch):
    # the read back at a restart judges its entries as the read on from there does (R2 cannot hold for them: they are older
    # than this process): firewatcher's tag is its own, the real sshd's line is not, for a copy started as sshd
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/site/sshd'])
    saved = export(0, 'saved', SYSLOG_IDENTIFIER='app', _PID='7')
    out = resumed(
        tmp_path, monkeypatch, {'cursor': cursor(0, 'saved'), 'time': T},
        cursor_run=[saved, export(5, 'HIT after the restart', SYSLOG_IDENTIFIER='app', _PID='7')],
        reverse_run=[saved,
                     export(-10, 'error: HIT from the real sshd before the stop', SYSLOG_IDENTIFIER='sshd', _PID='4242',
                            _COMM='sshd', _EXE='/usr/sbin/sshd'),
                     export(-20, 'Matched line:    HIT echoed by the run before', SYSLOG_IDENTIFIER='firewatcher', _PID='9')],
        module=copy)
    assert bodies(out) == [[(False, 'Matched line:    HIT echoed by the run before'),
                            (True, 'error: HIT from the real sshd before the stop'), (False, 'saved'),
                            (True, 'HIT after the restart')]]


def test_a_text_source_keeps_the_text_rule_for_its_marks(tmp_path):
    # a log file has only the text: a line tagged firewatcher's way is its own there, as in 1.77
    src = tmp_path / 'src.log'
    src.write_text('Dec 14 10:00:00 host firewatcher[12]: Matched line:    HIT echoed\n'
                   'Dec 14 10:00:01 host app[7]: HIT earlier\nDec 14 10:00:02 host app[7]: quiet\n'
                   'Dec 14 10:00:03 host app[7]: HIT now\n')
    pattern = tmp_path / 'p.txt'
    pattern.write_text('HIT\n')
    out = tmp_path / 'out'
    fw.capture_messages(['cat', str(src)], fw.load_patterns([str(pattern)]), capture_time=60, output_folder=str(out),
                        compress_after_months=0, delete_after_months=0)
    assert bodies(out) == [[(False, 'Matched line:    HIT echoed'), (True, 'HIT earlier'), (False, 'quiet'),
                            (True, 'HIT now')]]


# --- the executable of the run that saved the position (1.78) ---

@pytest.mark.parametrize('exe', [b'/usr/bin/python3.11', b'/opt/py \xff\xfe/bin/python3', None],
                         ids=['utf-8', 'not utf-8', 'unknown'])
def test_each_save_records_the_runs_executable_and_the_next_start_reads_it_back(tmp_path, exe):
    path = tmp_path / 'journal.position'
    position = fw.JournalPosition(str(path), now=T)
    assert position.saved_exe is None and position.exe is None
    position.exe = exe
    shown = None if exe is None else exe.decode('utf-8', 'surrogateescape')
    for k in (1, 2):
        position.saw(cursor(k, 'a'), T + k, 100.0 * k)
        position.save()
        text = path.read_text(encoding='utf-8')
        # a path's bytes in any encoding, written as JSON's ASCII
        assert all(ord(ch) < 128 for ch in text) and json.loads(text) == {'cursor': cursor(k, 'a'), 'time': T + k, 'exe': shown}
        assert fw.JournalPosition(str(path), now=T + 5).saved_exe == exe


@pytest.mark.parametrize('record', [
    {'cursor': cursor(0, 'a'), 'time': T},
    # read by time: a position too old, or a 1.69 file with no cursor; and a time that is no number (the last lines)
    {'cursor': cursor(0, 'a'), 'time': T - 7200},
    {'time': T, 'line': 1, 'sha1': 'x' * 40},
    {'cursor': cursor(0, 'a'), 'time': 'soon'},
], ids=['resumes', 'too old', '1.69', 'no time'])
def test_the_saved_executable_is_read_however_the_start_reads_the_journal(tmp_path, record):
    # each of these reads the key, however the start then reads the journal (from the cursor, by time, or the last lines)
    path = tmp_path / 'journal.position'
    path.write_text(json.dumps(dict(record, exe=OLD_EXE)))
    assert fw.JournalPosition(str(path), now=T + 10).saved_exe == OLD_EXE.encode()


@pytest.mark.parametrize('exe', ['absent', None, '', 7, ['/usr/bin/python3'], '\ud800'],
                         ids=['1.77 file', 'null', 'empty', 'number', 'list', 'no surrogateescape'])
def test_a_missing_or_damaged_executable_is_none_and_the_rest_of_the_file_still_counts(tmp_path, exe):
    record = {'cursor': cursor(0, 'a'), 'time': T}
    if exe != 'absent':
        record['exe'] = exe
    path = tmp_path / 'journal.position'
    path.write_text(json.dumps(record))
    position = fw.JournalPosition(str(path), context_time=60, now=T + 10)
    assert position.saved_exe is None and position.cursor == cursor(0, 'a') and position.note is None


@pytest.mark.parametrize('saved_exe', [OLD_EXE, 'absent'], ids=['recorded', '1.77 file'])
def test_a_copys_run_before_an_interpreter_upgrade_is_told_by_the_executable_the_position_records(tmp_path, monkeypatch,
                                                                                                 saved_exe):
    # a copy started as firewatch, under its own tag, killed after it saved its position; its Python was upgraded to
    # another path before the restart (uv's Python folders carry the patch level), so its echo carries the old _EXE.
    # 1.77 knew only this process's executable and captured that echo again; a program of that name run by a third
    # executable is another program
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/site/firewatch'])
    before = dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _BOOT_ID='d' * 32, _COMM='python3', _EXE=OLD_EXE)
    record = {'cursor': cursor(0, 'saved'), 'time': T}
    if saved_exe != 'absent':
        record['exe'] = saved_exe
    saved = export(0, 'saved', SYSLOG_IDENTIFIER='app', _PID='7')
    out = resumed(
        tmp_path, monkeypatch, record,
        cursor_run=[saved, export(1, 'Matched line:    HIT echoed by the killed run', **before),
                    export(2, 'HIT from a program named firewatch', **dict(before, _EXE='/usr/local/sbin/firewatch')),
                    export(3, 'after', SYSLOG_IDENTIFIER='app', _PID='7')],
        reverse_run=[saved, export(-10, 'Matched line:    HIT echoed before the stop', **before)],
        module=copy)
    recorded = saved_exe != 'absent'
    assert bodies(out) == [[(not recorded, 'Matched line:    HIT echoed before the stop'), (False, 'saved'),
                            (not recorded, 'Matched line:    HIT echoed by the killed run'),
                            (True, 'HIT from a program named firewatch'), (False, 'after')]]
    # the capture opened at the first line that is not its own
    assert openers_of(out) == ['HIT from a program named firewatch' if recorded else
                               'Matched line:    HIT echoed by the killed run']
    # and the position this run saved records its own executable for the next start
    assert json.loads((tmp_path / 'journal.position').read_text())['exe'] == this_exe()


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
