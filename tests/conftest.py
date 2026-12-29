import atexit
import contextlib
import os
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import firewatcher as fw  # noqa: E402

# the real defaults, before the fixture below points them into each test's directory
REAL_OUTPUT_FOLDER = fw.DEFAULT_OUTPUT_FOLDER
REAL_JOURNALD_STDOUT = fw.JOURNALD_STDOUT
REAL_PROC_SELF_CGROUP = fw._PROC_SELF_CGROUP
REAL_PLACE_OTHERS_CAN_CHANGE = fw._place_others_can_change
REAL_LACKS_RIGHTS = fw._lacks_rights

# P and Q: two pattern files, each with one line, in a folder of their own (made by pytest_configure, before the test files
# are imported, and removed when the run ends; not in a test's tmp_path, which a test lists). Absolute paths, as the service
# reads them.
P = Q = None


def pytest_configure(config):
    """Make the folder of P and Q beside --basetemp when one is given, else in the temp folder: pytest empties basetemp
    itself when it first uses it, so not inside it, and a run kept off the machine's temp folder keeps this out of it too."""
    global P, Q
    basetemp = getattr(config.option, 'basetemp', None)
    if basetemp:
        parent, leaf = os.path.split(os.path.abspath(str(basetemp)))
        os.makedirs(parent, exist_ok=True)
        folder = tempfile.mkdtemp(prefix=leaf + '-patterns-', dir=parent)
    else:
        folder = tempfile.mkdtemp(prefix='fw-test-patterns-')
    atexit.register(shutil.rmtree, folder, True)
    P, Q = (os.path.join(folder, name) for name in ('p.txt', 'q.txt'))
    for path in (P, Q):
        with open(path, 'w') as handle:
            handle.write('HIT\n')
    # Tests write a script (a stand-in journalctl, a child for a stop test) into their temp folder and run it. On a mount
    # with noexec, which Docker's plain --tmpfs /tmp and hardened hosts have, those tests fail with errors that name no
    # mount: refuse the run here, once, with what to set.
    probe = os.path.join(folder, 'exec-check.sh')
    with open(probe, 'w') as handle:
        handle.write('#!/bin/sh\n')
    os.chmod(probe, 0o755)
    if not os.access(probe, os.X_OK):
        raise pytest.UsageError('%s does not allow running a file (a noexec mount), and the tests run scripts they write '
                                'there: set TMPDIR or --basetemp to a folder on a mount without noexec' % folder)


@pytest.fixture(autouse=True)
def isolated_firewatcher_config(tmp_path, monkeypatch):
    """Keep tests off the host config, output and pattern folders, journal position, journald, the R2 state a main() run leaves, any secret environment variables, and each other's SIGHUP."""
    monkeypatch.setattr(fw, 'DEFAULT_CONFIG_PATH', str(tmp_path / 'firewatcher.conf'))
    monkeypatch.setattr(fw, 'DEFAULT_OUTPUT_FOLDER', str(tmp_path / 'captured_messages') + os.sep)
    monkeypatch.setattr(fw, 'DEFAULT_FALLBACK_FOLDER', str(tmp_path / 'fallback') + os.sep)
    monkeypatch.setattr(fw, 'DEFAULT_PATTERNS_DIR', str(tmp_path / 'patterns.d'))
    monkeypatch.setattr(fw, 'DEFAULT_POSITION_FILE', str(tmp_path / 'journal.position'))
    # no journal unless a test says so, whatever runs on the machine running the tests
    monkeypatch.setattr(fw, 'JOURNALD_STDOUT', str(tmp_path / 'journald.stdout'))
    # in no unit, whatever cgroup the tests run in (a stream's header names none unless a test says so)
    monkeypatch.setattr(fw, '_PROC_SELF_CGROUP', str(tmp_path / 'cgroup'))
    monkeypatch.setattr(fw, 'JOURNAL_DIRS', (str(tmp_path / 'journal'),))
    # R2 as where firewatcher's own stream could not be opened (the module's value until main() runs), whatever a main()
    # run by an earlier test left: R2 takes the PID unless a test says not
    monkeypatch.setattr(fw, '_output_untagged', True)
    # a host that has been up for ten days, however long the machine running the tests has been: a start with no saved
    # position then reads the last lines
    monkeypatch.setattr(fw, '_uptime', lambda: 864000.0)
    # whatever the modes of the folders the tests and their Python are in
    monkeypatch.setattr(fw, '_place_others_can_change', lambda command: None)
    # whoever runs the tests may install, on a host with systemd too
    monkeypatch.setattr(fw, '_lacks_rights', lambda flag: False)
    # an install that leaves its unit_dir out writes here, not into /etc/systemd/system
    monkeypatch.setattr(fw, 'SYSTEMD_UNIT_DIR', str(tmp_path / 'system'))
    # the doubles of systemctl know at once whether the service stays up
    monkeypatch.setattr(fw, 'START_LOOK', 0)
    monkeypatch.delenv(fw.LLM_API_KEY_ENV, raising=False)
    monkeypatch.delenv(fw.NTFY_TOKEN_ENV, raising=False)
    monkeypatch.delenv(fw.EVENTS_TOKEN_ENV, raising=False)
    # a SIGHUP flag left set by one test must not reload patterns in the next, nor a stop flag stop it
    monkeypatch.setattr(fw, '_reload_requested', False)
    monkeypatch.setattr(fw, '_stop_requested', False)


@pytest.fixture(autouse=True)
def the_real_systemctl_is_never_run(monkeypatch):
    """A test that installs without a systemctl of its own, and has not replaced subprocess.run either, fails instead of
    running the host's systemctl."""
    real_run, real_run_systemctl = subprocess.run, fw._run_systemctl

    def guarded(systemctl, *cmd):
        assert systemctl is not None or fw.subprocess.run is not real_run, \
            'this test would run the real systemctl: pass systemctl= or replace subprocess.run'
        return real_run_systemctl(systemctl, *cmd)

    monkeypatch.setattr(fw, '_run_systemctl', guarded)


# What a test's call of fw.main may take, in seconds: the slowest takes about 3 s (a test of the bound lowers it)
MAIN_LIMIT = 20


@pytest.fixture(autouse=True)
def a_run_that_does_not_end_fails_its_test(monkeypatch):
    """A call of fw.main in a test has MAIN_LIMIT seconds. A watcher that follows its log because a flag that ends the run
    (--filter_only) was not applied, or an install through main that hangs, would otherwise run until the job's own limit.
    Only fw.main is bounded, not a direct call of install_service or another function. The alarm raises in the test's
    own thread (SIGTERM would be a graceful stop, which main returns from with 0, or, outside a watch run, kill pytest),
    and a main that returns after it fired fails the test too."""
    real_main = fw.main

    def bounded_main(argv=None):
        if threading.current_thread() is not threading.main_thread():
            return real_main(argv)
        fired = []

        def alarm(signum, frame):
            fired.append(True)
            pytest.fail('fw.main did not end in %g s' % MAIN_LIMIT, pytrace=False)

        before = signal.signal(signal.SIGALRM, alarm)
        signal.setitimer(signal.ITIMER_REAL, MAIN_LIMIT)
        try:
            result = real_main(argv)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, before)
        if fired:
            pytest.fail('fw.main did not end in %g s' % MAIN_LIMIT, pytrace=False)
        return result

    monkeypatch.setattr(fw, 'main', bounded_main)


@pytest.fixture(autouse=True)
def scripted_streams_through_pipes(monkeypatch):
    """firewatcher's waits for a process's output see a Feed's pipe filled as they wait on it; the feeds a test left
    open are closed after it."""
    monkeypatch.setattr(fw, 'select', types.SimpleNamespace(select=_select))
    yield
    for feed in list(_FEEDS.values()):
        feed.close()


def parse_cli(argv):
    return fw.build_parser().parse_args(argv)


def install_service(args, **kw):
    """The install on a parsed command line, as main() runs it."""
    try:
        settings = fw.resolve_settings(args)
    except fw.ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    return fw.install_service(settings, **kw)


def render_unit_file(args, command=None):
    """The text of the unit for a parsed command line."""
    settings = fw.resolve_settings(args)
    fw._prepare_unit_settings(settings)
    return fw.render_unit_file(settings, command=command)


def log_source_command(args):
    return fw.log_source_command(fw.resolve_settings(args))


def ok_systemctl(*cmd):
    class R:
        returncode = 0
    return R()


def filter_only_in_config(tmp_path):
    """--config of a file that says filter_only: a run that ends with its input and does all that a watch does, which a typed
    --filter-only does not (it only captures and prints)."""
    conf = tmp_path / 'filter_only.conf'
    conf.write_text('[watch]\nfilter_only = true\n')
    return ['--config', str(conf)]


def exec_start_words(unit):
    """The words of a unit's ExecStart as shlex splits them (double quotes, \\ and \" escapes), then %% and $$ undone.
    systemd also reads C escapes such as \\n there, which this keeps as two characters."""
    line = next(line for line in unit.splitlines() if line.startswith('ExecStart='))
    return [word.replace('%%', '%').replace('$$', '$') for word in shlex.split(line[len('ExecStart='):])]


def service_settings(unit):
    """The settings the service of a unit starts with, from its ExecStart."""
    words = exec_start_words(unit)
    return fw.resolve_settings(parse_cli(words[words.index('--config'):]), environ={})


def install_over(conf, argv, unit_dir, systemctl=None):
    """Install with argv over the config file conf, with a systemctl that says yes to everything; (exit status, the unit file's text as it is after the call,
    None when there is no unit file). A test of a refused install over a unit that is there compares it with the text before
    the call."""
    args = parse_cli(['--install-service', '--config', str(conf)] + list(argv))
    rc = install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl or ok_systemctl,
                         command=['/bin/sh'])
    unit = os.path.join(str(unit_dir), 'firewatcher.service')
    return rc, (open(unit, encoding='utf-8').read() if os.path.exists(unit) else None)


def systemctl_recorder(calls, returncode=0):
    def fake(*cmd):
        calls.append(cmd)
        class R:
            pass
        R.returncode = returncode if not callable(returncode) else returncode(cmd)
        return R()
    return fake


@contextlib.contextmanager
def file_size_limit(size):
    """A disk that fills: a file that grows past size bytes gets its first size bytes, then OSError EFBIG (Python
    ignores the SIGXFSZ the kernel sends). Keep the block short: whatever the process writes meanwhile is limited too."""
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (size, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def use_journal(monkeypatch):
    """A host with journalctl on PATH and journald running."""
    monkeypatch.setattr(fw.shutil, 'which', lambda name: '/usr/bin/journalctl' if name == 'journalctl' else None)
    monkeypatch.setattr(fw, '_journal_kept', lambda: True)


def write_log(tmp_path, text, name='src.log'):
    src = tmp_path / name
    if isinstance(text, bytes):
        src.write_bytes(text)
    else:
        src.write_text(text, encoding='utf-8')
    return src


def capture(tmp_path, lines, pattern='HIT', regex=False, **kw):
    pat = tmp_path / ('p.regex' if regex else 'p.txt')
    pat.write_text(pattern if pattern.endswith('\n') else pattern + '\n')
    src = write_log(tmp_path, lines)
    out = tmp_path / 'out'
    patterns = fw.load_patterns([str(pat)])
    opts = dict(
        capture_time=60,
        output_folder=str(out),
        compress_after_months=0,
        delete_after_months=0,
        capture_line_count_max=10000,
    )
    opts.update(kw)
    fw.capture_messages(['cat', str(src)], patterns, **opts)
    return out


def finished(path='/tmp/cap.log', pattern='HIT', line='HIT now', **extra):
    """A finished capture as the capture loop hands it to the notifier, on a host named box: line opened it."""
    return dict({'path': None if path is None else str(path), 'pattern': pattern, 'matched_line': line, 'hostname': 'box',
                 'first_lines': {(pattern, None): line}, 'untold': {line: (pattern, [pattern, None])}}, **extra)


def kill_alert(line='HIT now', label='HIT', others=(), incident=None, watched=True):
    """The alert of a line that matched always_notify in a capture, and a watch pattern too where watched."""
    return fw._alert(incident or finished(), label, [line] + list(others), True, [[label, None]], watched)


def tell(settings, *incidents, **kw):
    """A notifier that was handed these captures and owes these alerts, and was closed: each capture is judged, the alerts told."""
    worker = fw.IncidentDispatcher(settings)
    worker.owe(list(kw.get('alerts', ())))
    for incident in incidents:
        worker.submit(incident)
    worker.close()
    return worker


def old_month(out, name='2001-01'):
    """A month folder with a capture in it, both last changed two days ago, as one that is over is."""
    folder, then = out / name, time.time() - 2 * 86400
    folder.mkdir(parents=True)
    (folder / 'old.log').write_text('old\n')
    for path in (folder / 'old.log', folder):
        os.utime(str(path), (then, then))


def incident_logs(out):
    # in the order they were opened: name_SECOND.log, then name_SECOND-1.log, name_SECOND-2.log, ...
    def opened(path):
        base, _, n = path.stem.rpartition('-')
        return (str(path.parent), base, int(n)) if n.isdigit() and base.count('T') else (str(path.parent), path.stem, 0)
    return sorted((p for p in out.rglob('*.log') if p.name != 'journal.log'), key=opened)


def fake_exists(syslog=False, messages=False):
    real = os.path.exists
    def exists(path):
        if path == '/var/log/syslog':
            return syslog
        if path == '/var/log/messages':
            return messages
        return real(path)
    return exists


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = float(t)

    def time(self):
        return self.t

    def install(self, monkeypatch):
        """Both clocks firewatcher reads go by this one: the time of day, and the one it measures intervals by."""
        monkeypatch.setattr(fw.time, 'time', self.time)
        monkeypatch.setattr(fw.time, 'monotonic', self.time)


_FEEDS = {}  # the descriptor firewatcher reads: its Feed
_real_select = select.select


class Feed(object):
    """A scripted stream behind a real pipe, which firewatcher reads as a process's output (fileno(), close()).
    script.readline() gives what comes next: text or bytes, '' or b'' at the end, or it raises. It is asked only when
    firewatcher waits on the empty pipe, on a thread of its own, so a script that sleeps or polls (a quiet source)
    leaves firewatcher's deadlines running, and the order of lines, clock moves and exceptions is the script's. What it
    raises is raised in that wait (_select)."""

    def __init__(self, script):
        self.script = script
        self.read_fd, self.write_fd = os.pipe()
        self.raised_r, self.raised_w = os.pipe()
        self.wanted = threading.Event()
        self.asked = self.ended = self.closed = False
        self.error = None
        _FEEDS[self.read_fd] = self
        threading.Thread(target=self._feed, name='test-feed', daemon=True).start()

    def fileno(self):
        return self.read_fd

    def close(self):
        if not self.closed:
            self.closed = True
            del _FEEDS[self.read_fd]
            os.close(self.read_fd)
            os.close(self.raised_r)
            # the thread closes its own ends
            self.wanted.set()

    def ask(self):
        if not (self.asked or self.ended) and not _real_select([self.read_fd], [], [], 0)[0]:
            self.asked = True
            self.wanted.set()

    def _feed(self):
        try:
            while True:
                self.wanted.wait()
                self.wanted.clear()
                if self.closed:
                    return
                try:
                    line = self.script.readline()
                    # inside the try: a line that cannot be encoded is raised in firewatcher's wait like any other error
                    data = line.encode('utf-8', 'surrogateescape') if isinstance(line, str) else line
                except BaseException as exc:
                    self.error = exc
                    self.asked = False
                    os.write(self.raised_w, b'!')
                    continue
                if self.closed:
                    return
                if not data:
                    # the end of the output; the pipe that carries what the script raises stays open until close()
                    self.ended = True
                    os.close(self.write_fd)
                    self.write_fd = None
                    continue
                # cleared before the bytes are there, so firewatcher's next wait asks again
                self.asked = False
                while data:
                    data = data[os.write(self.write_fd, data):]
        except OSError:
            pass  # firewatcher closed its end
        finally:
            if self.write_fd is not None:
                os.close(self.write_fd)
            os.close(self.raised_w)


def _select(rlist, wlist, xlist, timeout=None):
    """select.select for firewatcher: a Feed's pipe is fed as firewatcher waits on it, and what its script raised is
    raised here, in that wait."""
    feeds = [_FEEDS[fd] for fd in rlist if fd in _FEEDS]
    if not feeds:
        return _real_select(rlist, wlist, xlist, timeout)
    for feed in feeds:
        feed.ask()
    ready, written, failed = _real_select(list(rlist) + [feed.raised_r for feed in feeds], wlist, xlist, timeout)
    for feed in feeds:
        if feed.raised_r in ready:
            os.read(feed.raised_r, 1)
            error, feed.error = feed.error, None
            raise error
    return [fd for fd in ready if fd in rlist], written, failed


class ScriptedStdout:
    """stdout.readline() script: str, BaseException, or (str_or_exc, dt) to advance clock."""

    def __init__(self, events, clock=None):
        self.events = list(events)
        self.clock = clock

    def readline(self, size=-1):
        if not self.events:
            return ''
        ev = self.events.pop(0)
        if isinstance(ev, tuple):
            ev, dt = ev
            if self.clock is not None:
                self.clock.t += dt
        if isinstance(ev, BaseException):
            raise ev
        return ev

    def close(self):
        pass


class ScriptedPopen:
    def __init__(self, events, terminate_raises=False, clock=None):
        self.stdout = ScriptedStdout(events, clock=clock)
        self.terminated = False
        self.terminate_raises = terminate_raises
        self.clock = clock

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def terminate(self):
        if self.terminate_raises:
            raise OSError('already gone')
        self.terminated = True

    def kill(self):
        self.terminated = True

    def wait(self):
        return 0


def patch_popen(monkeypatch, popen):
    """Each start of a process gives popen, whose stdout script (popen.stdout as set) is read through a pipe of its own."""
    def start(*args, **kwargs):
        popen.stdout = Feed(getattr(popen.stdout, 'script', popen.stdout))
        return popen

    monkeypatch.setattr(fw.subprocess, 'Popen', start)
    return popen
