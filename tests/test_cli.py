import io
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

import conftest
import firewatcher as fw
from conftest import ROOT, parse_cli, fake_exists, filter_only_in_config, incident_logs, ok_systemctl, old_month

# --- CLI / main ---

def test_print_unit_via_main(capsys):
    rc = fw.main(['--print-unit', '/etc/firewatcher/patterns.d'])
    assert rc == 0
    out = capsys.readouterr().out
    assert '[Service]' in out
    assert 'nebula' not in out.lower()


def test_print_unit_into_a_stdout_that_takes_text_only(monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(sys, 'stdout', out)
    assert fw.main(['--print-unit', '/etc/firewatcher/patterns.d']) == 0
    assert '[Service]' in out.getvalue()


def test_print_unit_defaults_pattern_dir(capsys):
    rc = fw.main(['--print-unit'])
    assert rc == 0
    out = capsys.readouterr().out
    assert '--config' in out
    assert fw.DEFAULT_CONFIG_PATH in out


def test_main_requires_pattern_file():
    with pytest.raises(SystemExit) as exc:
        fw.main([])
    assert exc.value.code != 0


def test_main_dispatches_install_and_uninstall(monkeypatch):
    seen = {}

    def fake_install(args, raw=None):
        seen['install'] = args
        return 0
    def fake_uninstall(args):
        seen['uninstall'] = args
        return 9
    monkeypatch.setattr(fw, 'install_service', fake_install)
    monkeypatch.setattr(fw, 'uninstall_service', fake_uninstall)
    assert fw.main(['--install-service', 'p.txt']) == 0
    assert 'install' in seen
    assert fw.main(['--uninstall-service']) == 9
    assert 'uninstall' in seen


def test_main_filter_only_captures(tmp_path, capsys):
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    src = tmp_path / 'src.log'
    src.write_text('noise\nHIT the fan\n')
    out = tmp_path / 'out'
    rc = fw.main([
        '--filter_only', '--log-file', str(src),
        '-o', str(out), '-t', '5',
        str(pat),
    ])
    assert rc == 0
    printed = capsys.readouterr().out
    assert f'Starting firewatcher v{fw.version}' in printed
    assert 'only captures and prints' in printed
    assert 'years' not in printed
    assert incident_logs(out)


def told_and_asked(monkeypatch):
    """(what went to ntfy, what to the events service, what the model was asked), none of which leaves the test."""
    monkeypatch.setattr(fw.syslog, 'openlog', lambda *args: None)
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: None)
    pushes, posts, asked = [], [], []
    monkeypatch.setattr(fw, 'send_ntfy', lambda *args: pushes.append(args))
    monkeypatch.setattr(fw, 'post_event', lambda *args: posts.append(args))
    monkeypatch.setattr(fw, 'call_llm', lambda *args: asked.append(args) or {'notify': True, 'title': 't', 'summary': 's'})
    return pushes, posts, asked


def run_over(tmp_path, config, typed):
    """A run over a log file with one match, ending at its end: --filter-only typed, or filter_only in the config."""
    src, conf, out = tmp_path / 'src.log', tmp_path / 'fw.conf', tmp_path / 'out'
    src.write_text('HIT the disk\n')
    conf.write_text(config + ('' if typed else '[WATCH]\nfilter_only = true\n'))
    assert fw.main(['--config', str(conf), '--log-file', str(src), '-o', str(out), '--fallback-folder', str(tmp_path / 'fallback'),
                    conftest.P] + (['--filter-only'] if typed else [])) == 0
    return out


@pytest.mark.parametrize('typed', [True, False], ids=['typed', 'in the config'])
def test_a_typed_filter_only_only_captures_and_prints(tmp_path, monkeypatch, capsys, typed):
    # a typed one reads the whole journal to try patterns out: as a watch does, it would push old kills and clean up the folder
    pushes, posts, asked = told_and_asked(monkeypatch)
    out, fallback, always = tmp_path / 'out', tmp_path / 'fallback', tmp_path / 'always.txt'
    always.write_text('HIT\n')
    old_month(out, '2001-01')  # old enough to be deleted
    old_month(out, '2020-01')  # old enough to be compressed
    old_month(fallback, '2001-01')
    partial = out / '2020-02.tar.xz.1.partial'
    partial.write_text('cut short')
    then = time.time() - 2 * 86400
    os.utime(str(partial), (then, then))
    # with an events service the model is off, and a run that does not post to it does not ask the model in its place
    run_over(tmp_path, '[watch]\ncompress_after_months = 1\ndelete_after_months = 240\n'
             '[llm]\nenabled = true\nbase_url = http://llm.example/v1\nmodel = m\n'
             '[notify]\nenabled = true\nntfy_url = https://ntfy.example/t\nevents_url = http://events.example/e\n'
             'always_notify = %s\n' % always, typed)
    assert len(list(out.rglob('hit_*.log'))) == 1
    printed = capsys.readouterr().out
    assert ('only captures and prints' in printed) == typed and ('Compress logs after' in printed) != typed
    kept = [(out / '2001-01').is_dir(), (out / '2020-01').is_dir(), partial.exists(), (fallback / '2001-01').is_dir()]
    assert kept == [typed] * 4
    assert (out / '2020-01.tar.xz').exists() != typed
    assert bool(posts) != typed and pushes == [] and asked == []


def test_a_typed_filter_only_asks_the_model_still_and_pushes_nothing(tmp_path, monkeypatch):
    pushes, posts, asked = told_and_asked(monkeypatch)
    out = run_over(tmp_path, '[llm]\nenabled = true\nbase_url = http://llm.example/v1\nmodel = m\n'
                   '[notify]\nenabled = true\nntfy_url = https://ntfy.example/t\n', True)
    (log,) = out.rglob('hit_*.log')
    assert len(asked) == 1 and 'LLM analysis' in log.read_text() and pushes == [] and posts == []


@pytest.mark.parametrize('typed', [True, False], ids=['typed', 'in the config'])
def test_a_typed_filter_only_stops_at_the_free_space_floor_and_deletes_nothing_for_it(tmp_path, monkeypatch, typed):
    told_and_asked(monkeypatch)
    out = tmp_path / 'out'
    old_month(out, '2001-01')
    then = time.time() - 2 * 86400
    (out / '2001-01' / 'big.log').write_bytes(os.urandom(1 << 20))  # more than the room that is missing
    for path in (out / '2001-01' / 'big.log', out / '2001-01'):
        os.utime(str(path), (then, then))
    monkeypatch.setattr(fw, '_free_space', lambda path: (0, 10 ** 6))  # disks that stay full whatever goes
    # without the compressor, which may have the month in hand just when the capture asks for room
    assert not list(run_over(tmp_path, '[watch]\ncompress_after_months = 0\n', typed).rglob('hit_*.log'))
    assert (out / '2001-01').is_dir() == typed


@pytest.mark.parametrize('umask, folders, files', [(0o022, 0o750, 0o640), (0o002, 0o770, 0o660), (0o077, 0o700, 0o600)])
def test_what_a_watch_makes_is_not_for_other_users(tmp_path, umask, folders, files):
    src = tmp_path / 'src.log'
    src.write_text('HIT now\n')
    out = tmp_path / 'made' / 'out'
    kept = os.umask(umask)
    try:
        assert fw.main(['--filter_only', '--log-file', str(src), '-o', str(out), conftest.P]) == 0
        assert os.umask(umask) == umask  # as it was before the run
    finally:
        os.umask(kept)
    (log,) = incident_logs(out)
    modes = {path: stat.S_IMODE(path.stat().st_mode) for path in (out, log.parent, log, out / 'journal.log')}
    assert modes == {out: folders, log.parent: folders, log: files, out / 'journal.log': files}


def test_a_group_given_the_output_folder_reads_what_is_made_in_it(tmp_path):
    # the way README names: the folder's group and the setgid bit. An old month is compressed for the group too.
    src = tmp_path / 'src.log'
    src.write_text('HIT now\n')
    out = tmp_path / 'out'
    old_month(out, '2020-01')
    group = 4321 if os.geteuid() == 0 else os.getegid()
    os.chown(str(out), -1, group)
    os.chmod(str(out), 0o2750)
    kept = os.umask(0o022)
    try:
        assert fw.main(filter_only_in_config(tmp_path) + ['--log-file', str(src), '-o', str(out), conftest.P]) == 0
    finally:
        os.umask(kept)
    (log,) = incident_logs(out)
    # Linux passes the bit on to a folder made there; elsewhere what is made in a folder may take its group without it
    bits = 0o7777 if sys.platform.startswith('linux') else 0o777
    made = {path: (path.stat().st_mode & bits, path.stat().st_gid) for path in (log.parent, log, out / 'journal.log', out / '2020-01.tar.xz')}
    assert made == {log.parent: (0o2750 & bits, group), log: (0o640, group), out / 'journal.log': (0o640, group),
                    out / '2020-01.tar.xz': (0o640, group)}


def test_a_folder_whose_captures_other_users_can_read_is_named_with_what_closes_it(tmp_path, capsys):
    out = tmp_path / 'the out'
    month = time.strftime('%Y-%m')  # one that is not compressed yet
    (out / month).mkdir(parents=True)
    (out / 'journal.log').write_text('')
    (out / 'notes').write_text('')  # not firewatcher's
    for path, mode in ((out, 0o755), (out / month, 0o755), (out / 'journal.log', 0o644), (out / 'notes', 0o644)):
        os.chmod(str(path), mode)

    src = tmp_path / 'src.log'
    src.write_text('noise\n')

    def said():
        found = []
        # a start looks from the compressor's thread, which a share that hangs may hold up; an install has the folder in hand
        assert fw.main(filter_only_in_config(tmp_path) + ['--log-file', str(src), '-o', str(out), conftest.P]) == 0
        found.append([row for row in capsys.readouterr().out.splitlines() if 'every local user' in row])
        args = parse_cli(['--install-service', '-o', str(out), conftest.P])
        assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl, command=['/bin/sh']) == 0
        found.append([row for row in capsys.readouterr().err.splitlines() if 'every local user' in row])
        assert found[0] == found[1]
        return found[0]

    assert said() == ["Warning: every local user can read %s and 1 more in %s (made by 1.82 or earlier); to close them: chmod o-rwx '%s'"
                      % (month, out, out)]
    assert stat.S_IMODE(out.stat().st_mode) == 0o755  # nothing is changed
    os.chmod(str(out), 0o750)
    assert said() == []
    # an open folder with nothing open in it
    os.chmod(str(out), 0o755)
    os.chmod(str(out / month), 0o750)
    os.chmod(str(out / 'journal.log'), 0o640)
    assert said() == []
    shutil.rmtree(str(out))
    assert said() == []


def test_a_config_with_a_secret_that_other_users_can_read_is_named(tmp_path, monkeypatch, capsys):
    conf = tmp_path / 'fire watcher.conf'
    monkeypatch.setattr(fw, 'install_service', lambda args, raw=None: 0)

    def said(text, mode, *argv):
        conf.write_text(text)
        os.chmod(str(conf), mode)
        assert fw.main(['--config', str(conf)] + list(argv or ['--print-unit']) + ['p.txt']) == 0
        captured = capsys.readouterr()
        assert 'private-topic' not in captured.out + captured.err
        return [row for row in captured.err.splitlines() if 'every local user' in row]

    secret = '[notify]\nntfy_url = https://ntfy.example/private-topic\n'
    assert said(secret, 0o644) == ["Warning: every local user can read %s, which holds a secret (the ntfy URL, a token or the API key): "
                                   "chmod o-r '%s'" % (conf, conf)]
    assert said(secret, 0o640) == said('[notify]\nntfy_url =\n', 0o644) == []
    # an install closes the file itself, and says so
    assert said(secret, 0o644, '--install-service') == []


def test_main_no_log_source(tmp_path, monkeypatch, capsys):
    pat = tmp_path / 'p.txt'
    pat.write_text('x\n')
    monkeypatch.setattr(fw.shutil, 'which', lambda name: None)
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists())
    rc = fw.main(['--filter_only', str(pat)])
    assert rc == 1
    assert 'No log file specified' in capsys.readouterr().out


def test_main_empty_pattern_dir(tmp_path, capsys):
    d = tmp_path / 'empty.d'
    d.mkdir()
    src = tmp_path / 'log'
    src.write_text('x\n')
    rc = fw.main(['--filter_only', '--log-file', str(src), str(d)])
    assert rc == 1
    assert 'No pattern files found' in capsys.readouterr().err


def test_main_version():
    with pytest.raises(SystemExit) as exc:
        fw.main(['-V'])
    assert exc.value.code == 0


def test_parser_rejects_conflicting_service_flags():
    with pytest.raises(SystemExit):
        parse_cli(['--install-service', '--print-unit', 'p.txt'])


def test_module_has_no_nebula_product_name():
    src = open(fw.__file__, encoding='utf-8').read().lower()
    assert 'nebula' not in src
    assert re.match(r'\d+\.\d\d\Z', fw.version)  # N.NN, as pip sorts them
    assert fw.__version__ == fw.version


def test_print_flushes_by_default(monkeypatch):
    seen = []
    monkeypatch.setattr(fw.builtins, 'print', lambda *args, **kwargs: seen.append(kwargs.get('flush')))
    fw.print('hello-flush')
    fw.print('no-force', flush=False)
    assert seen == [True, False]


def test_module_entrypoint_version():
    result = subprocess.run(
        [sys.executable, str(ROOT / 'firewatcher.py'), '-V'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )
    assert result.returncode == 0
    assert fw.version in (result.stdout + result.stderr)


def test_parser_accepts_the_hidden_workers_flag():
    # never implemented; accepted so units that pass it keep starting
    assert parse_cli(['--workers', '0', 'p.txt']).workers == 0
    assert '--workers' not in fw.build_parser().format_help()


def test_main_install_defaults_pattern_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(fw, 'systemd_is_available', lambda: True)
    monkeypatch.setattr(fw, 'SYSTEMD_UNIT_DIR', str(tmp_path / 'units'))
    monkeypatch.setattr(fw, 'resolve_command', lambda: ['/bin/sh'])
    calls = []
    monkeypatch.setattr(fw, '_run_systemctl', lambda systemctl, *cmd: calls.append(cmd) or ok_systemctl())
    assert fw.main(['--install-service', '--no-enable', '-o', str(tmp_path / 'out')]) == 0
    assert '\npatterns = %s\n' % fw.DEFAULT_PATTERNS_DIR in open(fw.DEFAULT_CONFIG_PATH, encoding='utf-8').read()
    assert calls == [('daemon-reload',)]


def test_import_leaves_http_and_secret_modules_unloaded():
    heavy = ('urllib.request', 'http.client', 'ssl', 'json', 'secrets')
    code = (
        'import sys; sys.path.insert(0, %r); import firewatcher; '
        'print(" ".join(m for m in %r if m in sys.modules))'
    ) % (os.path.dirname(os.path.abspath(fw.__file__)), heavy)
    loaded = subprocess.run([sys.executable, '-I', '-S', '-c', code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, check=True).stdout.split()
    assert loaded == []


@pytest.mark.parametrize('name, content', [
    ('pattern.d', None),
    ('comments.txt', '# watch for nothing yet\n\n'),
    ('broken.regex', '(\n'),
])
def test_main_exits_when_no_pattern_loads(tmp_path, capsys, name, content):
    # a mistyped path, a file of comments, or only invalid regexes must not leave a daemon watching for nothing
    pat = tmp_path / name
    if content is not None:
        pat.write_text(content)
    src = tmp_path / 'log'
    src.write_text('x\n')
    # nor one that watches for the lines of always_notify alone: whoever mistyped the path is told at once
    for always in ([], ['--always-notify', conftest.P]):
        assert fw.main(['--filter_only', '--log-file', str(src), str(pat)] + always) == 1
        assert 'No usable patterns' in capsys.readouterr().err


def test_a_typed_filter_only_captures_what_always_notify_matches(tmp_path):
    # so an operator sees what a pattern there would push, before a service does it
    src, always, out = tmp_path / 'log', tmp_path / 'always.txt', tmp_path / 'out'
    src.write_text('Killed process 1\n')
    always.write_text('Killed process\n')
    assert fw.main(['--filter-only', '--log-file', str(src), '-o', str(out), '--always-notify', str(always), conftest.P]) == 0
    assert [path.name[:15] for path in incident_logs(out)] == ['killed-process_']


def test_main_keeps_capturing_when_always_notify_loads_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: None)
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    src = tmp_path / 'log'
    src.write_text('HIT now\n')
    out = tmp_path / 'out'
    rc = fw.main(['--filter_only', '--log-file', str(src), '-o', str(out),
                  '--always-notify', str(tmp_path / 'missing.d'), str(pat)])
    assert rc == 0
    assert 'no usable always_notify patterns' in capsys.readouterr().out
    assert incident_logs(out)


def test_main_passes_always_notify_and_restores_the_stop_handlers(tmp_path, monkeypatch, capsys):
    seen = {}

    def fake_capture(command, patterns, **kwargs):
        seen.update(kwargs)
        seen['handlers'] = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
        seen['wakeup'] = fw._wakeup_fd

    monkeypatch.setattr(fw, 'capture_messages', fake_capture)
    before = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    always = tmp_path / 'always.txt'
    always.write_text('# pushed whatever the model says\nI/O error\n')
    src = tmp_path / 'log'
    src.write_text('x\n')
    rc = fw.main(['--filter_only', '--log-file', str(src), '--always-notify', str(always),
                  '--capture-time-max', '90', '--fallback-folder', '', str(pat)])
    assert rc == 0
    assert seen['always_notify_patterns'] == {'fnmatch': {'*I/O error*'}}
    assert seen['capture_time_max'] == 90
    assert seen['fallback_folder'] is None
    # a stop only sets a flag, and its byte on the wakeup pipe ends the wait for the log (tests/test_stop.py)
    assert seen['handlers'] == (fw._request_stop, fw._request_stop) and seen['wakeup'] is not None
    assert (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)) == before and fw._wakeup_fd is None
    printed = capsys.readouterr().out
    assert 'Always notify for patterns: 0 regex, 1 plain\n' in printed and 'I/O error' not in printed


def test_sigterm_finishes_the_open_capture(tmp_path):
    live = tmp_path / 'live.log'
    live.write_text('HIT now\n')
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    conf = tmp_path / 'empty.conf'
    conf.write_text('')
    out = tmp_path / 'out'
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / 'firewatcher.py'), '--config', str(conf), '--log-file', str(live),
         '-o', str(out), '--fallback-folder', '', str(pat)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
    )
    try:
        deadline = time.time() + 20
        while not list(out.rglob('hit_*.log')) and time.time() < deadline:
            time.sleep(0.05)
        assert list(out.rglob('hit_*.log'))
        proc.send_signal(signal.SIGTERM)
        output, _ = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0, output
    assert 'Exiting.' in output
    assert 'End of capture' in next(out.rglob('hit_*.log')).read_text()


def run_script(script, *args):
    """A copy of firewatcher.py run by the interpreter (sys.executable SCRIPT, so sys.argv[0] is the copy's own path): (exit
    status, its output)."""
    proc = subprocess.run([sys.executable, str(script)] + [str(arg) for arg in args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
    return proc.returncode, proc.stdout


def test_a_copy_does_not_capture_its_own_startup_lines_whatever_tag_they_carry(tmp_path):
    # GitHub issue 3: systemd tags what a service prints with its executable's file name, so a copy named firewatch has
    # its "Monitoring ... for patterns: ..." line in the journal as firewatch[PID]; a unit that starts the interpreter
    # has it as python3[PID], a container as its id, a log file that the output goes into with no tag at all. 1.75 read
    # it back as an incident, as it held the patterns' text, and 1.76 to 1.82 told it by who wrote it, where they could.
    # Here the copy runs as `sys.executable COPY` and the tag is simulated: its output is fed back as a log file.
    copy = tmp_path / 'bin' / 'firewatch'
    copy.parent.mkdir()
    copy.write_bytes((ROOT / 'firewatcher.py').read_bytes())
    pat = tmp_path / 'p.txt'
    pat.write_text('Hardware error\n')
    conf = tmp_path / 'empty.conf'
    conf.write_text('')

    def watch(log_text, name):
        log = tmp_path / (name + '.log')
        log.write_text(log_text)
        out = tmp_path / name
        rc, output = run_script(copy, '--config', conf, '--filter-only', '-t', '1', '--log-file', log, '-o', out,
                                '--fallback-folder', '', '--always-notify', pat, pat)
        assert rc == 0 and 'Traceback' not in output, output
        return incident_logs(out), output

    # what the copy prints at its start (its real output), then fed back under each tag (simulated)
    _, startup = watch('nothing\n', 'first')
    assert 'Monitoring' in startup and 'Always notify' in startup
    for number, tag in enumerate(('', 'Dec 14 10:00:00 host python3[123]: ', 'Dec 14 10:00:00 host 0a1b2c3d4e5f[123]: ',
                                  'Dec 14 10:00:00 host firewatch[123]: ')):
        own = ''.join(tag + line + '\n' for line in startup.splitlines())
        logs, _ = watch(own, 'own%d' % number)
        assert logs == [], tag
    # the echo of a match holds the line that matched: the copy's own by its name
    own += 'Dec 14 10:00:00 host firewatch[123]:   Matched line:    kernel: mce: Hardware error on cpu 2\n'
    logs, _ = watch(own, 'echo')
    assert logs == []
    # another program's line is still a capture, with the copy's own lines around it
    logs, _ = watch(own + 'Dec 14 10:00:01 host kernel: mce: Hardware error on cpu 3\n', 'other')
    assert len(logs) == 1
    assert 'kernel: mce: Hardware error on cpu 3' in logs[0].read_text()


class _Stdin(object):
    def __init__(self, tty):
        self.tty = tty

    def isatty(self):
        if self.tty is None:
            raise ValueError('I/O operation on closed file')
        return self.tty


def test_main_reloads_pattern_files_on_sighup_and_restores_the_handler(tmp_path, monkeypatch):
    seen = {}

    def fake_capture(command, patterns, **kwargs):
        seen['sighup'] = signal.getsignal(signal.SIGHUP)
        pat.write_text('NEW\n')
        always.write_text('ALWAYS\n')
        seen['reloaded'] = kwargs['reload_patterns']()

    monkeypatch.setattr(fw, 'capture_messages', fake_capture)
    monkeypatch.setattr(sys, 'stdin', _Stdin(False))
    before = signal.getsignal(signal.SIGHUP)
    pat = tmp_path / 'p.txt'
    pat.write_text('OLD\n')
    always = tmp_path / 'always.txt'
    always.write_text('# none yet\n')
    src = tmp_path / 'log'
    src.write_text('x\n')
    rc = fw.main(['--filter_only', '--log-file', str(src), '--always-notify', str(always), str(pat)])
    assert rc == 0
    assert seen['sighup'] is fw._request_reload
    assert seen['reloaded'] == ({'fnmatch': {'*NEW*'}}, {'fnmatch': {'*ALWAYS*'}})
    assert signal.getsignal(signal.SIGHUP) == before


@pytest.mark.parametrize('tty', [True, None])
def test_main_leaves_sighup_alone_in_a_terminal(tmp_path, monkeypatch, tty):
    seen = {}
    monkeypatch.setattr(fw, 'capture_messages', lambda *a, **k: seen.setdefault('sighup', signal.getsignal(signal.SIGHUP)))
    # None: a closed stdin, which counts as no terminal
    monkeypatch.setattr(sys, 'stdin', _Stdin(tty))
    before = signal.getsignal(signal.SIGHUP)
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    src = tmp_path / 'log'
    src.write_text('x\n')
    assert fw.main(['--filter_only', '--log-file', str(src), str(pat)]) == 0
    assert (seen['sighup'] is fw._request_reload) == (tty is None)
    assert signal.getsignal(signal.SIGHUP) == before


def test_sighup_reloads_the_pattern_files_of_a_running_daemon(tmp_path):
    live = tmp_path / 'live.log'
    live.write_text('OLD first\n')
    pat = tmp_path / 'p.txt'
    pat.write_text('OLD\n')
    conf = tmp_path / 'empty.conf'
    conf.write_text('')
    out = tmp_path / 'out'
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / 'firewatcher.py'), '--config', str(conf), '--log-file', str(live),
         '-o', str(out), '--fallback-folder', '', str(pat)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
    )
    try:
        deadline = time.time() + 20
        # the first capture exists only after the handler is in place
        while not list(out.rglob('old_*.log')) and time.time() < deadline:
            time.sleep(0.05)
        assert list(out.rglob('old_*.log'))
        pat.write_text('NEW\n')
        proc.send_signal(signal.SIGHUP)
        with live.open('a') as f:
            f.write('NEW second\n')
        capture_file = next(out.rglob('old_*.log'))
        while 'NEW second' not in capture_file.read_text() and time.time() < deadline:
            time.sleep(0.05)
        proc.send_signal(signal.SIGTERM)
        output, _ = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0, output
    assert 'reloaded patterns: 0 regex, 1 plain' in output
    assert '-> NEW second' in capture_file.read_text()


def test_parser_accepts_hyphenated_spellings():
    parsed = parse_cli(['--tail-lines', '5', '--filter-only', '--capture-line-count-max', '7', 'p.txt'])
    assert parsed.tail_lines == '5'
    assert parsed.filter_only is True
    assert parsed.capture_line_count_max == 7
    assert parse_cli(['--no-filter-only', 'p.txt']).filter_only is False


def test_sighup_is_handled_from_the_start(tmp_path, monkeypatch):
    # a reload right after a start must not end the process while it loads patterns or probes journalctl
    seen = {}

    def source(resolved):
        seen['sighup'] = signal.getsignal(signal.SIGHUP)
        return None

    monkeypatch.setattr(fw, 'log_source_command', source)
    monkeypatch.setattr(sys, 'stdin', _Stdin(False))
    before = signal.getsignal(signal.SIGHUP)
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    assert fw.main([str(pat)]) == 1
    assert seen['sighup'] is fw._request_reload
    assert signal.getsignal(signal.SIGHUP) == before


@pytest.mark.parametrize('swallowed', [False, True], ids=['the alarm ends the call', 'the call swallows the alarm'])
def test_a_call_of_main_that_does_not_end_fails_its_test_at_the_limit(monkeypatch, swallowed):
    # the bound of conftest.py itself: a lowered limit and an install through main that never returns
    monkeypatch.setattr(conftest, 'MAIN_LIMIT', 0.3)

    def hangs(*args, **kwargs):
        try:
            time.sleep(30)
        except BaseException:
            if not swallowed:
                raise
            return 0

    monkeypatch.setattr(fw, 'install_service', hangs)
    started = time.monotonic()
    with pytest.raises(pytest.fail.Exception, match='did not end in 0.3 s'):
        fw.main(['--install-service', 'p.txt'])
    assert time.monotonic() - started < 10
