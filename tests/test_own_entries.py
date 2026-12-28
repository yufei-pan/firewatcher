"""firewatcher's own lines on the journal read with a position (1.77, GitHub issue #3): each entry is judged once, by
the fields journald and the writer give it, never by its text; text sources keep the name rule (test_matching.py). A
capture marks each line by that answer (1.78), and the position file records the executable of the run that saved it
(1.78). Where its output is journald's stream it opens a stream of its own under its identifier (1.81), and R2 takes the
PID only where that stream could not be opened, as 1.78 took it (1.79 compared the command line, 1.80 also asked journald's
numbering)."""
import contextlib
import errno
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

import pytest

import firewatcher as fw
from conftest import REAL_JOURNALD_STDOUT, REAL_PROC_SELF_CGROUP, incident_logs
from test_matching import loaded_as
from test_position import FakeJournalctl, FOLLOW, T, cursor, this_exe

# The facts of the process the tests below pretend to be: a copy started as firewatch, run by Python 3.11, since 5000000
# microseconds on journald's monotonic clock
THIS = dict(pid='4242', boot='c' * 32, comm='python3', exe='/usr/bin/python3.11', started_as='firewatch')
STARTED = 5000000
AFTER = str(STARTED + 1)
# the interpreter of an earlier run, before an upgrade changed its path (uv's Python folders carry the patch level)
OLD_EXE = '/opt/old-python/cpython-3.14.10/bin/python3.14'


def judge(saved_exe=None, untagged=True, **facts):
    """This process, whose output reaches the journal under another name than firewatcher's (untagged: its own stream
    could not be opened), or not (its own stream, or an output that is not journald's). A fact that is not one of THIS's
    fails the test: a keyword of an older judge would otherwise be dropped and the test run as if it were not there."""
    assert set(facts) <= set(THIS), 'not a fact of the process: %s' % ', '.join(sorted(set(facts) - set(THIS)))
    values = dict(THIS, **facts)
    values = dict((name, value.encode('utf-8', 'surrogateescape') if isinstance(value, str) else value)
                  for name, value in values.items())
    return fw._OwnEntries(*(values[name] for name in ('pid', 'boot', 'comm', 'exe', 'started_as')), started=STARTED,
                          saved_exe=saved_exe, untagged=untagged, uids=[b'1234'])


def fields(**values):
    return dict((name.encode(), value.encode()) for name, value in values.items())


# --- the rules, every outcome forced ---

@pytest.mark.parametrize('entry, own', [
    # R1: firewatcher's names, from any process and boot
    (dict(SYSLOG_IDENTIFIER='firewatcher', _PID='9', _BOOT_ID='d' * 32, _COMM='tar', _EXE='/usr/bin/tar'), True),
    (dict(SYSLOG_IDENTIFIER='firewatcher.py', _PID='9'), True),
    (dict(SYSLOG_IDENTIFIER='firewatcher'), True),
    # root's and this process's own user's (1234 below), no other's
    (dict(SYSLOG_IDENTIFIER='firewatcher', _PID='9', _UID='0'), True),
    (dict(SYSLOG_IDENTIFIER='firewatcher', _PID='9', _UID='1234'), True),
    (dict(SYSLOG_IDENTIFIER='firewatcher', _PID='9', _UID='1000'), False),
    (dict(SYSLOG_IDENTIFIER='firewatcher', _PID='9', _UID=''), False),
    # R2 (the judge is made untagged here, as after a stream that could not be opened): this process, under any name,
    # received by journald since it started (at its start, or after)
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
    # and by the users of R1, no other
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _UID='0', _EXE='/usr/bin/python3.11'), True),
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _UID='1234', _EXE='/usr/bin/python3.11'), True),
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _UID='1000', _EXE='/usr/bin/python3.11'), False),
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
    assert this.uids >= {b'0', None, b'%d' % os.getuid()}
    # by its own map, which says the same id on both sides where the tests run in no user namespace
    monkeypatch.setattr(fw, '_user_ids', lambda uid, uid_map: [b'%d' % uid, uid_map])
    with open('/proc/self/uid_map', 'rb') as handle:
        assert fw._OwnEntries.of_this_process().uids == {b'0', None, b'%d' % os.getuid(), handle.read()}
    # whether its output is untagged, as _tag_own_output() left it, read when the judge is made
    assert this.untagged is True
    monkeypatch.setattr(fw, '_output_untagged', False)
    assert fw._OwnEntries.of_this_process().untagged is False
    # its start, on the clock and in the unit of journald's __MONOTONIC_TIMESTAMP, taken once as the module was imported:
    # in microseconds it is above the clock in milliseconds and not after now; in seconds or milliseconds it is not, at
    # any uptime
    assert this.started == fw._STARTED_MONOTONIC
    assert int(time.monotonic() * 1000) < this.started <= int(time.monotonic() * 1000000)
    # an executable replaced while it runs (a package upgrade) reads with ' (deleted)', which journald drops (the source
    # of get_process_exe in systemd 219 and 257, read 2026-12-15, takes it off)
    real = os.readlink
    monkeypatch.setattr(fw.os, 'readlink', lambda path: b'/usr/bin/python3.11 (deleted)' if path == b'/proc/self/exe' else real(path))
    assert fw._OwnEntries.of_this_process().exe == b'/usr/bin/python3.11'


@pytest.mark.parametrize('uid, uid_map, ids', [
    (990, b'         0          0 4294967295\n', {b'990'}),
    # a container's own user namespace: root there is user 1000 outside, and its other users are from 100000 on
    (0, b'0 1000 1\n1 100000 65536\n', {b'0', b'1000'}),
    (33, b'0 1000 1\n1 100000 65536\n', {b'33', b'100032'}),
    (70000, b'0 1000 1\n1 100000 65536\n', {b'70000'}),
    (0, b'', {b'0'}),
], ids=['no namespace', 'root in one', 'a user in one', 'a user without a place in it', 'no /proc'])
def test_a_process_is_known_by_its_user_id_on_both_sides_of_a_user_namespace(uid, uid_map, ids):
    assert set(fw._user_ids(uid, uid_map)) == ids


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


# --- R2: the PID, only where its output reaches the journal under another name (1.81; 1.78 had the rule always on) ---

# received since this process started, in its boot, under its process name
SAME = dict(SYSLOG_IDENTIFIER='python3', _BOOT_ID='c' * 32, _COMM='python3', __MONOTONIC_TIMESTAMP=AFTER)
# its command line as journald shows it, and another program's: neither counts any more (1.79 and 1.80 compared them)
SHOWN = '/usr/bin/python3.11 /opt/site/firewatch --config /etc/firewatcher.conf'
OTHER = '/usr/bin/python3.11 /usr/local/bin/other-tool --serve'


@pytest.mark.parametrize('entry, untagged, tagged', [
    # its PID number, process name and boot, since it started, at any time after: its own where its output is untagged
    # (its own stream could not be opened, so its lines carry the unit's tag: the interpreter's, a wrapper's), as 1.78
    # took it, whatever command line journald shows (a wrapper's that logged and then exec'd it); where its output is
    # tagged, or is not journald's stream, a process with that PID number is another (a host's, seen from a PID
    # namespace), from its first entry
    (dict(SAME, _PID='4242'), True, False),
    (dict(SAME, _PID='4242', __MONOTONIC_TIMESTAMP=str(STARTED)), True, False),
    (dict(SAME, _PID='4242', __MONOTONIC_TIMESTAMP=str(STARTED + 60 * 1000000)), True, False),
    (dict(SAME, _PID='4242', _CMDLINE=OTHER), True, False),
    (dict(SAME, _PID='4242', _CMDLINE=SHOWN), True, False),
    # its command line under another PID number: another process either way (1.79 and 1.80 took it for this process in
    # a PID namespace, journald recording the host's number); under no command line too
    (dict(SAME, _PID='77', _CMDLINE=SHOWN), False, False),
    (dict(SAME, _PID='77'), False, False),
    # R1 and R3 hold either way
    (dict(SAME, SYSLOG_IDENTIFIER='firewatcher', _PID='77'), True, True),
    (dict(SYSLOG_IDENTIFIER='firewatch', _PID='77', _EXE='/usr/bin/python3.11'), True, True),
])
def test_r2_takes_the_pid_only_where_its_output_is_untagged(entry, untagged, tagged):
    assert judge()(fields(**entry)) is untagged
    assert judge(untagged=False)(fields(**entry)) is tagged


@pytest.mark.skipif(not os.path.exists('/proc/self/cmdline'), reason='needs /proc')
def test_r2_reads_no_command_line_not_even_this_processs_own():
    # 1.79 and 1.80 took an entry under this process's own command line, as journald shows it in _CMDLINE (the arguments
    # of /proc/PID/cmdline with spaces for the NULs), for this process's under any PID number. R2 does not read it: under
    # another PID number that entry is another process's, tagged or untagged
    with open('/proc/self/cmdline', 'rb') as handle:
        shown = handle.read().rstrip(b'\0').replace(b'\0', b' ').decode('utf-8', 'replace')
    assert shown
    for untagged in (True, False):
        assert judge(untagged=untagged)(fields(**dict(SAME, _PID='77', _CMDLINE=shown))) is False
    assert judge()(fields(**dict(SAME, _PID='4242', _CMDLINE=shown))) is True


# --- its own journal stream, opened under its identifier where its output is journald's stream (1.81) ---

@pytest.fixture
def stdout_path(monkeypatch):
    """A path for journald's stream socket, set as JOURNALD_STDOUT, in a folder of its own under /tmp, whatever TMPDIR is:
    a socket's path holds 104 bytes on macOS and 108 on Linux, which a long TMPDIR passes (this one is 23). So the
    socket tests need a writable /tmp."""
    folder = tempfile.mkdtemp(prefix='fw-', dir='/tmp')
    path = os.path.join(folder, 'stdout')
    monkeypatch.setattr(fw, 'JOURNALD_STDOUT', path)
    yield path
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def a_pipe():
    """The write end of a pipe: what fd 1 or fd 2 is when the process was started from a shell, or a container's runtime."""
    read_end, write_end = os.pipe()
    yield write_end
    os.close(read_end)
    os.close(write_end)


def another_stream(path):
    """(listener, client): a stream socket that is not journald's, listening at path, and this process connected to it,
    for the one connection made here. The caller closes both."""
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
    """What sock received, up to size bytes, waiting at most 10 s for them: a write queues its data on the socket itself, so
    the wait only ends at 10 s for a run that wrote less than size."""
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
    """Whether sock has nothing to read now: an open stream with no data, or one that has ended."""
    sock.settimeout(0)
    try:
        return sock.recv(1) == b''
    except BlockingIOError:
        return True


def ended(sock):
    """Whether the stream sock reads has ended: every copy of its other end is closed, which the kernel tells at once,
    where an open stream with no data raises BlockingIOError (a leaked descriptor)."""
    sock.settimeout(0)
    try:
        return sock.recv(1) == b''
    except BlockingIOError:
        return False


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
            assert ended(own)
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
    # R2 is off: what it prints is its own by the tag
    assert fw._output_untagged is False


@pytest.mark.parametrize('kind', ['pipes', 'closed', 'an unnamed stream', 'a stream of another service'])
def test_any_other_output_stays_as_it_is(fake_journald, stdout_path, a_pipe, capsys, kind):
    # run by hand or from a container's runtime (a pipe), closed, or a socket that is not journald's stream:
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
    # R2 is off: such output does not reach the journal as this process's
    assert fw._output_untagged is False


@pytest.mark.parametrize('kind', ['a pipe', 'a file'])
def test_output_that_is_no_socket_is_looked_at_without_leaving_a_descriptor_open(a_pipe, tmp_path, kind):
    # socket.fromfd() dups the fd, and on Python 3.7 and later leaves the dup open when the fd is no socket (ENOTSOCK): two
    # descriptors a call, with a pipe or a file for output (1.81 as first built; a process that calls main() again and
    # again, a test run or a wrapper, would pile them up). A descriptor that stays open takes the lowest free number.
    def lowest_free():
        fd = os.dup(0)
        os.close(fd)
        return fd

    with open(str(tmp_path / 'output.txt'), 'w') as handle:
        given = a_pipe if kind == 'a pipe' else handle.fileno()
        with standard_fds(given, given):
            before = lowest_free()
            fw._tag_own_output()
            assert lowest_free() == before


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
    # hold whether or not the unit already sets it; R2 stays on, and tells this run's entries by the PID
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
    assert fw._output_untagged is True


@pytest.mark.skipif(not sys.platform.startswith('linux'), reason="SO_SNDBUFFORCE is Linux's (and journald with it)")
def test_its_own_stream_gets_the_send_buffer_systemd_gives_a_units_where_the_kernel_allows_it(fake_journald, capsys):
    # systemd gives a unit's stream 8 MiB with SO_SNDBUFFORCE (32), which needs CAP_NET_ADMIN; firewatcher asks the same
    # for its own, and keeps the kernel's default where it may not (no error, no line): what the real kernel answers here
    # decides which this run sees (the kernel doubles a buffer it is given, for its own bookkeeping)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        default = probe.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        try:
            probe.setsockopt(socket.SOL_SOCKET, 32, 8 * 1024 * 1024)
            allowed = True
        except PermissionError:
            allowed = False
    client, given = connected(fake_journald)
    try:
        with standard_fds(client.fileno(), client.fileno()):
            fw._tag_own_output()
            with socket.fromfd(1, socket.AF_UNIX, socket.SOCK_STREAM) as own:
                sndbuf = own.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        own = next_connection(fake_journald)
        assert own is not None and received(own, len(HEADER)) == HEADER
        own.close()
    finally:
        client.close()
        given.close()
    assert sndbuf == (2 * 8 * 1024 * 1024 if allowed else default)
    assert capsys.readouterr().err == '' and fw._output_untagged is False


def test_a_send_buffer_refused_leaves_the_stream_as_the_kernel_gives_it(fake_journald, monkeypatch, capsys):
    # the option is asked once, on the new stream before it connects, and a refusal (EPERM, or a kernel without the option)
    # is not a failure to open the stream
    asked = []
    real = socket.socket.setsockopt

    def refused(self, level, option, value):
        asked.append((level, option, value))
        if option == 32:
            raise OSError(errno.EPERM, 'Operation not permitted')
        return real(self, level, option, value)

    monkeypatch.setattr(socket.socket, 'setsockopt', refused)
    client, given = connected(fake_journald)
    try:
        with standard_fds(client.fileno(), client.fileno()):
            before = identity(1)
            fw._tag_own_output()
            assert identity(1) != before
        own = next_connection(fake_journald)
        assert own is not None and received(own, len(HEADER)) == HEADER
        own.close()
    finally:
        client.close()
        given.close()
    assert asked == [(socket.SOL_SOCKET, 32, 8 * 1024 * 1024)]
    assert capsys.readouterr().err == '' and fw._output_untagged is False


@pytest.mark.parametrize('cgroup, unit', [
    # cgroup v1 (systemd 219 on EL7): systemd's own hierarchy names the unit; the controllers' lines are not read
    ('11:cpuset:/\n4:cpu,cpuacct:/system.slice/other.service\n1:name=systemd:/system.slice/fw.service\n', b'fw.service'),
    # cgroup v2
    ('0::/system.slice/fw.service\n', b'fw.service'),
    # the hybrid layout has both: v1's line names the unit, the unified line is the root where systemd tracks in v1
    ('1:name=systemd:/system.slice/fw.service\n0::/\n', b'fw.service'),
    # a template unit, alone and below a slice of its own
    ('1:name=systemd:/system.slice/fw@a.service\n0::/system.slice/fw@a.service\n', b'fw@a.service'),
    ('0::/system.slice/system-getty.slice/getty@tty1.service\n', b'getty@tty1.service'),
    # the last part that ends in .service: a cgroup the service made below its own (Delegate=yes) is none, and a .service
    # below another belongs to a systemd that runs inside it, which is the one that sends the header
    ('0::/system.slice/fw.service/payload\n', b'fw.service'),
    ('1:name=systemd:/system.slice/fw.service/payload\n0::/system.slice/fw.service/payload\n', b'fw.service'),
    ('0::/system.slice/fw.service/other.service\n', b'other.service'),
    # a service of a user manager (user@1000.service), which sends its own header
    ('0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.service\n', b'app-x.service'),
    # a container with systemd as PID 1 that shares the host's cgroup tree (no cgroup namespace) shows the whole path, with
    # the container's own cgroups above its unit and, under nspawn, a .service among them: journald cuts such a path at its
    # own systemd's root (cg_pid_get_path_shifted) and the header, sent by that systemd, names the unit
    ('1:name=systemd:/system.slice/docker-0123abcd.scope/system.slice/fw.service\n', b'fw.service'),
    ('1:name=systemd:/docker/0123abcd/system.slice/fw.service\n', b'fw.service'),
    ('1:name=systemd:/machine.slice/machine-el7.scope/system.slice/fw.service\n', b'fw.service'),
    ('1:name=systemd:/machine.slice/systemd-nspawn@el7.service/system.slice/fw.service\n', b'fw.service'),
    ('1:name=systemd:/lxc/el7/system.slice/fw.service\n', b'fw.service'),
    # a name that starts with _ (or .) has one more _ in front of it in the path (cg_escape), which systemd takes off
    # (cg_unescape): the unit's own name is what journald looks for
    ('0::/system.slice/__watch.service\n', b'_watch.service'),
    ('0::/system.slice/_.hidden.service\n', b'.hidden.service'),
    # not a service: a scope (systemd-run --scope, a login session), a slice, the root (a container's own cgroup namespace
    # shows it), a line with no path, an empty file, no file
    ('0::/user.slice/user-0.slice/session-3.scope\n', b''),
    ('0::/system.slice\n', b''),
    ('0::/\n', b''),
    ('1:name=systemd:/\n0::/\n', b''),
    ('0:\n', b''),
    ('', b''),
    (None, b''),
], ids=['v1', 'v2', 'hybrid, v2 at the root', 'a template, hybrid', 'a template below a slice', 'below the service',
        'below the service, hybrid', 'a nested other.service', 'a user manager', 'a container, docker systemd driver',
        'a container, docker cgroupfs driver', 'a container, nspawn scope', 'a container, nspawn service',
        'a container, LXC', 'a _ name', 'a . name', 'a scope', 'a slice', 'the root', 'the root, hybrid', 'no path',
        'empty', 'no file'])
def test_its_streams_header_names_the_service_it_runs_as(tmp_path, monkeypatch, fake_journald, cgroup, unit):
    # as systemd's header for a unit's stream does: journald 219 takes it (from root) for the lines it reads after the
    # process is gone, whose cgroup it can no longer read, so journalctl -u still finds firewatcher's last lines there
    path = tmp_path / 'cgroup-of-this-process'
    if cgroup is not None:
        path.write_text(cgroup)
    monkeypatch.setattr(fw, '_PROC_SELF_CGROUP', str(path))
    assert fw._own_service() == unit
    client, given = connected(fake_journald)
    try:
        with standard_fds(client.fileno(), client.fileno()):
            fw._tag_own_output()
        own = next_connection(fake_journald)
        assert own is not None
        expected = b'firewatcher\n' + unit + b'\n30\n1\n0\n0\n0\n'
        assert received(own, len(expected)) == expected and ended(own)
        own.close()
    finally:
        client.close()
        given.close()


def test_the_paths_the_tests_pin_are_the_real_ones():
    # conftest points both at the test's folder; a wrong value in the module would pass every other test, and the stream
    # would never be found (R2 off, the issue back) or the unit never named
    assert REAL_JOURNALD_STDOUT == '/run/systemd/journal/stdout'
    assert REAL_PROC_SELF_CGROUP == '/proc/self/cgroup'
    # where journald runs, what is there is a socket; where /proc has the kernel's files, every line is ID:CONTROLLERS:PATH
    if os.path.lexists(REAL_JOURNALD_STDOUT):
        assert stat.S_ISSOCK(os.stat(REAL_JOURNALD_STDOUT).st_mode)
    if os.path.exists('/proc/self/comm'):
        with open(REAL_PROC_SELF_CGROUP) as handle:
            lines = handle.read().splitlines()
        assert lines and all(re.match(r'\d+:[^:]*:/', line) for line in lines), lines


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
    """(pid, boot id, process name, executable) of the process running the tests, as journald records them"""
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


def watched(tmp_path, monkeypatch, *entries, module=fw, position=None, **options):
    """capture_messages of module (firewatcher, or a copy loaded under another name) on the journal: a first start that
    reads entries from journalctl -o export, or, with position (a JournalPosition), a start from it, for which the caller
    has set up FakeJournalctl; the output folder. options go to capture_messages."""
    if module is not fw:
        monkeypatch.setattr(module, 'select', fw.select)  # the tests' feeds, as for firewatcher itself
    if position is None:
        FakeJournalctl(monkeypatch, first=(list(entries), 0))
        position = module.JournalPosition(str(tmp_path / 'journal.position'), now=T)
    pattern = tmp_path / 'p.txt'
    pattern.write_text('HIT\n')
    out = tmp_path / 'out'
    module.capture_messages(FOLLOW, module.load_patterns([str(pattern)]), capture_time=60, output_folder=str(out),
                            compress_after_months=0, delete_after_months=0, journal_position=position, **options)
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
    # (a): ExecStart=/usr/bin/python3 /path/firewatch tags the service python3 where firewatcher's own stream could not be
    # opened (conftest's R2 state); 1.76 read its startup line back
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
def test_where_its_output_is_tagged_a_process_with_its_pid_number_is_matched_from_its_first_entry(tmp_path, monkeypatch):
    # In a container with its own PID namespace that reads the host's journal, or a unit with PrivatePIDs=yes, journald
    # records the host's PID: a host process can have the number this process sees, with its process name and boot.
    # Where firewatcher opened its own stream (or its output is not journald's), R2 is off: that process is another
    # program from its first entry, and this process's own entries, under the host's number, are its own by the tag
    # (1.78 took the host process for itself and read its own startup line back; 1.79 told the two apart by the command
    # line, where it could be compared; 1.80 by journald's PID numbering first, the command line a second way in).
    monkeypatch.setattr(fw, '_output_untagged', False)
    pid, boot, comm, exe = this_process()
    same = dict(_BOOT_ID=boot, _COMM=comm, _EXE=exe, __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + 1))
    host_pid = other(pid, 7)
    openers, marked = watch(
        tmp_path, monkeypatch,
        export(1, STARTUP_HIT, SYSLOG_IDENTIFIER='firewatcher', _PID=host_pid, **same),
        export(2, 'HIT from a host process with its PID number', SYSLOG_IDENTIFIER='python3', _PID=pid, **same),
        export(3, 'Matched line:    HIT from a host process with its PID number', SYSLOG_IDENTIFIER='firewatcher',
               _PID=host_pid, **same),
        export(4, 'HIT again from the host process', SYSLOG_IDENTIFIER='python3', _PID=pid, **same))
    assert openers == ['HIT from a host process with its PID number']
    assert marked == ['HIT again from the host process']


@needs_proc
def test_where_its_output_is_untagged_its_pid_is_its_own_whatever_command_line_journald_shows(tmp_path, monkeypatch):
    # Where its own stream could not be opened (a unit that hides journald's socket), an entry of its PID, process name and
    # boot since its start is its own, as in 1.78, at any time: under the command line of a wrapper on the same interpreter
    # that logged and then exec'd it (journald keeps a process's command line about a second: measured on 239 and 257), or
    # none. An entry under another PID is another process's whatever command line it shows (1.80 took this process's own as
    # a second way in; the reader keeps no command line, so the entries here carry it as journald writes it and the judge
    # is tested with this process's real one in test_r2_reads_no_command_line_not_even_this_processs_own).
    monkeypatch.setattr(fw, '_output_untagged', True)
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
@pytest.mark.parametrize('untagged', [True, False])
def test_r2_judges_every_entry_by_what_the_stream_left(tmp_path, monkeypatch, untagged):
    # the flag _tag_own_output() left at the start is read when the reader is made, and every entry is judged by it:
    # entries of this process's PID, boot and process name since its start are its own where its output is untagged
    # (its stream could not be opened) and another process's where it is tagged. Both runs end with an entry of another
    # process, which opens a capture where the others are skipped, so that a run that read nothing cannot pass
    monkeypatch.setattr(fw, '_output_untagged', untagged)
    assert fw._OwnEntries.of_this_process().untagged is untagged
    pid, boot, comm, exe = this_process()
    own = ['HIT %d' % k for k in range(1, 30)]
    openers, marked = watch(tmp_path, monkeypatch, *[
        export(k, 'HIT %d' % k, SYSLOG_IDENTIFIER='python3', _PID=pid, _BOOT_ID=boot, _COMM=comm,
               __MONOTONIC_TIMESTAMP=str(fw._STARTED_MONOTONIC + k)) for k in range(1, 30)] +
        [export(30, 'HIT from another process', SYSLOG_IDENTIFIER='app', _PID=other(pid), _BOOT_ID=boot, _COMM='app')])
    if untagged:
        assert (openers, marked) == (['HIT from another process'], [])
    else:
        assert (openers, marked) == (['HIT 1'], own[1:] + ['HIT from another process'])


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


def test_its_own_entry_is_no_line_of_always_notify_either(tmp_path, monkeypatch):
    # it would be pushed, logged as it is told, and pushed again
    owed = []
    monkeypatch.setattr(fw, '_start_dispatcher', lambda settings: types.SimpleNamespace(
        tells=True, submit=lambda job: None, owe=owed.extend, untold=lambda incident=None: {}, captures=[], close=lambda: None))
    out = watched(tmp_path, monkeypatch,
                  export(1, 'Matched line:    Killed process 1', SYSLOG_IDENTIFIER='firewatcher', _PID='9'),
                  export(2, 'Killed process 2', SYSLOG_IDENTIFIER='app', _PID='7'),
                  always_notify_patterns={'fnmatch': {'*Killed process*'}})
    assert openers_of(out) == ['Killed process 2']
    assert [line.split(': ', 1)[1] for alert in owed for line in alert['lines']] == ['Killed process 2']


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
