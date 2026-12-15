"""firewatcher's own lines on the journal read with a position (1.77, GitHub issue #3): each entry is judged once, by
the fields journald and the writer give it, never by its text; text sources keep the name rule (test_matching.py). A
capture marks each line by that answer (1.78), and the position file records the executable of the run that saved it
(1.78). R2 takes the PID only where journald numbers processes as this process does, and journald's command line
everywhere, as a second way in (1.80; 1.79 took the command line in place of the PID where it could)."""
import errno
import io
import json
import os
import re
import shutil
import signal
import socket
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
def test_where_its_command_line_cannot_be_compared_only_the_pid_tells(cmdline):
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

# the inode of the first PID namespace (a host's), and of another (a container's)
FIRST_PID_NS = 0xEFFFFFFC
OTHER_PID_NS = 4026532836
needs_peercred = pytest.mark.skipif(not hasattr(socket, 'SO_PEERCRED'),
                                    reason='no peer credentials here (macOS): the gate asks no socket')


@pytest.fixture
def stdout_path(monkeypatch):
    """A path for journald's stream socket, set as JOURNALD_STDOUT, in a folder of its own with a short name: a socket's
    path holds 104 bytes on macOS and 108 on Linux, which a test's own folder can pass on macOS."""
    folder = tempfile.mkdtemp(prefix='fw-')
    path = os.path.join(folder, 'stdout')
    monkeypatch.setattr(fw, 'JOURNALD_STDOUT', path)
    yield path
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def journald_stdout(stdout_path):
    """A stream socket listening at JOURNALD_STDOUT, made by this process: a journald in this PID namespace."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(stdout_path)
    listener.listen(1)
    yield listener
    listener.close()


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


@needs_peercred
@pytest.mark.parametrize('inode', [FIRST_PID_NS, OTHER_PID_NS, None], ids=['first', 'another', 'no /proc'])
def test_where_journalds_socket_answers_the_pid_of_its_maker_decides(journald_stdout, monkeypatch, inode):
    # the socket's maker is this process, so in this PID namespace, whichever namespace this is (journald in a system
    # container, numbering its processes as they see themselves)
    pid_namespace(monkeypatch, inode)
    assert REAL_JOURNALD_NUMBERS_AS_HERE() is True
    # a maker outside this PID namespace (the host's journald, or the systemd that made its socket, seen from a container
    # given that socket or from a unit with PrivatePIDs=yes), whose PID the kernel gives as 0 (measured on systemd 219, 239
    # and 257); the uid and gid after it are this process's
    real = socket.socket.getsockopt
    monkeypatch.setattr(socket.socket, 'getsockopt', lambda self, *args: bytes(4) + real(self, *args)[4:])
    assert REAL_JOURNALD_NUMBERS_AS_HERE() is False


@pytest.mark.parametrize('socket_there', [False, True], ids=['no socket', 'nobody listening'])
@pytest.mark.parametrize('inode, answer', [(FIRST_PID_NS, True), (OTHER_PID_NS, False), (None, True)],
                         ids=['first', 'another', 'no /proc'])
def test_with_no_socket_to_ask_the_pid_namespace_decides(stdout_path, monkeypatch, socket_there, inode, answer):
    # no journald here (a journal folder mounted into a container), or its socket left by a journald that ended: the first
    # PID namespace is a host's, whose journald numbers processes as it does; where /proc cannot tell, as 1.78 took it
    if socket_there:
        left = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        left.bind(stdout_path)
        left.close()
    pid_namespace(monkeypatch, inode)
    assert REAL_JOURNALD_NUMBERS_AS_HERE() is answer


def test_without_peer_credentials_the_socket_is_not_asked(journald_stdout, monkeypatch):
    # macOS has no SO_PEERCRED (and reads no journal): the gate goes on to the PID namespace, and fails nowhere
    monkeypatch.delattr(socket, 'SO_PEERCRED', raising=False)
    for inode, answer in ((FIRST_PID_NS, True), (OTHER_PID_NS, False), (None, True)):
        pid_namespace(monkeypatch, inode)
        assert REAL_JOURNALD_NUMBERS_AS_HERE() is answer


# A connect to a journald that accepts nothing more would otherwise wait while it hangs: a bound far above the
# microseconds a refused connect takes
FULL_QUEUE_LIMIT = 5


@needs_peercred
def test_a_journald_that_accepts_nothing_more_is_not_waited_for(stdout_path, monkeypatch):
    # its queue of connections full (journald stopped reading): the connect is refused at once (EAGAIN); journald is there
    # but cannot be asked, so the PID counts, as 1.78 took it, in another PID namespace too
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(stdout_path)
    listener.listen(0)
    # the one connection a queue of 0 holds (the kernel takes one more than the backlog)
    waiting = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    waiting.connect(stdout_path)
    pid_namespace(monkeypatch, OTHER_PID_NS)

    def alarm(signum, frame):
        pytest.fail('the gate waited %d s for journald' % FULL_QUEUE_LIMIT, pytrace=False)

    before = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, FULL_QUEUE_LIMIT)
    try:
        assert REAL_JOURNALD_NUMBERS_AS_HERE() is True
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
        waiting.close()
        listener.close()


@needs_peercred
@pytest.mark.parametrize('step, refusal', [
    ('socket', errno.EAFNOSUPPORT), ('socket', errno.EPERM), ('connect', errno.EACCES), ('connect', errno.EPERM),
    ('connect', errno.ENOTDIR), ('getsockopt', errno.ENOPROTOOPT),
], ids=['AF_UNIX not allowed', 'socket refused', 'connect denied', 'connect refused by a filter', 'a file in the path',
        'no credentials'])
def test_a_socket_that_cannot_be_asked_counts_the_pid_as_1_78(journald_stdout, monkeypatch, step, refusal):
    # journald's socket is there, but this process may not ask it: a unit's sandbox (RestrictAddressFamilies= without
    # AF_UNIX gives EAFNOSUPPORT, measured on systemd 257; a seccomp filter EPERM; a socket this user may not write,
    # EACCES), or the answer cannot be read. journald may number processes as here (a unit in a system container, which is
    # not the first PID namespace), so the PID counts, as 1.78 took it; only "no socket" (ENOENT) and "nobody
    # listening" (ECONNREFUSED) go on to the PID namespace
    def refuse(*args, **kwargs):
        raise OSError(refusal, os.strerror(refusal))

    if step == 'socket':
        monkeypatch.setattr(fw.socket, 'socket', refuse)
    else:
        monkeypatch.setattr(socket.socket, step, refuse)
    # in another PID namespace than the first, where "no socket" would answer no
    pid_namespace(monkeypatch, OTHER_PID_NS)
    assert REAL_JOURNALD_NUMBERS_AS_HERE() is True


@needs_peercred
@pytest.mark.skipif(hasattr(os, 'geteuid') and os.geteuid() == 0, reason='root may connect whatever the mode')
def test_a_socket_this_user_may_not_write_counts_the_pid(journald_stdout, stdout_path, monkeypatch):
    # the real refusal: connecting needs write access to the socket (EACCES without it)
    os.chmod(stdout_path, 0)
    pid_namespace(monkeypatch, OTHER_PID_NS)
    assert REAL_JOURNALD_NUMBERS_AS_HERE() is True


@pytest.mark.skipif(not os.path.exists('/proc/self/ns/pid'), reason='needs /proc')
def test_the_pid_namespace_is_read_from_proc():
    # no journald socket (the fixture's path): the answer is whether the tests run in the first PID namespace
    assert REAL_JOURNALD_NUMBERS_AS_HERE() is (os.stat('/proc/self/ns/pid').st_ino == FIRST_PID_NS)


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
    # one connect to journald's socket at start, not one per entry, whatever R2 has to judge: entries of another PID in
    # this process's boot, under its process name, since its start
    asked = []
    monkeypatch.setattr(fw, '_journald_numbers_as_here', lambda: asked.append(answer) or answer)
    assert fw._OwnEntries.of_this_process().pid_counts is answer
    del asked[:]
    pid, boot, comm, exe = this_process()
    openers, marked = watch(tmp_path, monkeypatch, *[
        export(k, 'HIT %d' % k, SYSLOG_IDENTIFIER='python3', _PID=other(pid), _BOOT_ID=boot, _COMM=comm,
               __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + k)) for k in range(1, 30)])
    assert openers == ['HIT 1'] and len(marked) == 28 and asked == [answer]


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
