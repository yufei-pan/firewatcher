import contextlib
import errno
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import firewatcher as fw
from conftest import (P, Q, REAL_PLACE_OTHERS_CAN_CHANGE, ROOT, exec_start_words, file_size_limit, install_over, parse_cli, ok_systemctl, service_settings,
                      systemctl_recorder)

def no_warning(capsys):
    """The install printed no Warning: line. Under --no-enable a refusal is a warning and the install goes on with exit
    status 0, so the status alone would not show one."""
    err = capsys.readouterr().err
    assert 'Warning' not in err, err


# --- systemd unit rendering ---

def test_unit_resolves_relative_config_path_before_systemd_changes_directory(tmp_path, monkeypatch):
    conf = tmp_path / 'firewatcher.conf'
    conf.write_text('[watch]\npatterns = /etc/firewatcher/patterns.d\n')
    monkeypatch.chdir(tmp_path)
    unit = fw.render_unit_file(parse_cli(['--print-unit', '--config', 'firewatcher.conf']), command=['/bin/fw'])
    command = next(line.partition('=')[2] for line in unit.splitlines() if line.startswith('ExecStart='))
    monkeypatch.chdir('/')
    resolved = fw.resolve_settings(parse_cli(shlex.split(command)[1:]), environ={})
    assert resolved.config_path == str(conf)
    assert resolved.pattern_file == ['/etc/firewatcher/patterns.d']


def test_install_over_a_config_without_patterns_writes_the_default_pattern_directory_into_it(tmp_path, monkeypatch):
    # 1.73 put the folder on ExecStart, where it overrode a patterns line the operator added to the config later
    patterns = tmp_path / 'patterns.d'
    monkeypatch.setattr(fw, 'DEFAULT_PATTERNS_DIR', str(patterns))
    conf = tmp_path / 'firewatcher.conf'
    conf.write_text('[llm]\nenabled = false\n')
    rc, unit = install_over(conf, ['-o', str(tmp_path / 'out')], tmp_path / 'units')
    assert rc == 0
    assert exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert conf.read_text() == '[llm]\nenabled = false\n\n[watch]\npatterns = %s\noutput_folder = %s\n' % (
        patterns, tmp_path / 'out')
    resolved = service_settings(unit)
    assert resolved.pattern_file == [str(patterns)] and resolved.output_folder == str(tmp_path / 'out')


def test_render_unit_file_has_the_unit_settings_and_names_only_the_config():
    parsed = parse_cli([
        '--print-unit',
        '-o', '/mnt/logs/captured_messages',
        '--requires-mounts-for', '/mnt/logs/captured_messages',
        '/etc/firewatcher/patterns.d',
    ])
    unit = fw.render_unit_file(parsed, command=['/usr/local/bin/firewatcher'])
    assert 'Description=firewatcher:' in unit
    assert 'nebula' not in unit.lower()
    assert 'After=systemd-journald.socket' in unit
    assert 'RequiresMountsFor=/mnt/logs/captured_messages' in unit
    assert 'remote-fs.target' in unit
    assert 'KillSignal=SIGINT' in unit
    assert 'ExecReload=/bin/kill -HUP $MAINPID' in unit
    assert 'Restart=always' in unit
    assert 'TimeoutStopSec=85' in unit
    assert '--config' in unit
    assert exec_start_words(unit) == ['/usr/local/bin/firewatcher', '--config', fw.DEFAULT_CONFIG_PATH]
    assert unit.strip().endswith('WantedBy=multi-user.target')


def test_with_a_config_there_execstart_still_names_only_the_config(tmp_path):
    # 1.73 and earlier added the setting flags there, the ntfy URL among them, which any local user can read
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\ncapture_time = 10\n')
    parsed = parse_cli(['--print-unit', '--config', str(conf), '-t', '15', '--ntfy-url', 'https://ntfy.example/private-topic',
                        '--llm-notes', 'a note', '--always-notify', '/a', '/etc/x.d'])
    unit = fw.render_unit_file(parsed, command=['/bin/fw'])
    assert exec_start_words(unit) == ['/bin/fw', '--config', str(conf)]
    assert 'private-topic' not in unit and 'a note' not in unit and '/etc/x.d' not in unit


def test_render_unit_skips_journald_after_when_log_file_set(tmp_path):
    parsed = parse_cli(['--print-unit', '--log-file', '/var/log/messages', P])
    fresh = fw.render_unit_file(parsed, command=['/usr/bin/firewatcher'])
    assert 'systemd-journald.socket' not in fresh
    assert '--log-file' not in fresh
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\nlog_file = /var/log/messages\n')
    unit = fw.render_unit_file(parse_cli(['--print-unit', '--config', str(conf)]), command=['/usr/bin/firewatcher'])
    assert 'systemd-journald.socket' not in unit and '--log-file' not in unit


def test_render_unit_quotes_a_config_path_with_spaces_and_specifiers(tmp_path):
    folder = tmp_path / 'My Conf 100%'
    folder.mkdir()
    conf = folder / 'fw $X.conf'
    conf.write_text('')
    unit = fw.render_unit_file(parse_cli(['--print-unit', '--config', str(conf)]), command=['/bin/fw'])
    assert '"%s"' % str(conf).replace('%', '%%').replace('$', '$$') in unit
    assert exec_start_words(unit) == ['/bin/fw', '--config', str(conf)]


def test_render_unit_repeatable_requires_mounts():
    parsed = parse_cli([
        '--print-unit',
        '--requires-mounts-for', '/mnt/a',
        '--requires-mounts-for', '/mnt/b',
        P,
    ])
    unit = fw.render_unit_file(parsed, command=['/bin/fw'])
    assert 'RequiresMountsFor=/mnt/a' in unit
    assert 'RequiresMountsFor=/mnt/b' in unit
    assert unit.count('remote-fs.target') == 1


def test_unit_name_sanitized():
    parsed = parse_cli(['--print-unit', '--unit-name', 'firewatcher.service', P])
    assert fw.unit_filename(parsed.unit_name) == 'firewatcher.service'
    assert fw.unit_filename('custom') == 'custom.service'
    assert fw.unit_filename('') == 'firewatcher.service'
    with pytest.raises(ValueError):
        fw.unit_filename('../evil.service')
    with pytest.raises(ValueError):
        fw.unit_filename('/etc/systemd/system/x.service')


def started_as(monkeypatch, argv, interpreter=None):
    """This process as the install sees it when started with argv (python3 FILE, python3 -m firewatcher, or a file run by
    itself: argv[0] is that file in each), with sys.executable set to interpreter when one is given."""
    monkeypatch.setattr(fw.sys, 'argv', argv)
    if interpreter is not None:
        monkeypatch.setattr(fw.sys, 'executable', interpreter)


def a_copy(path, mode=0o755, first_line=None):
    """A copy of firewatcher.py at path, in that mode, with first_line (bytes, b'' for none) in place of its #! line."""
    with open(fw.__file__, 'rb') as handle:
        data = handle.read()
    if first_line is not None:
        data = first_line + data.split(b'\n', 1)[1]
    path.write_bytes(data)
    path.chmod(mode)
    return path


# an interpreter as sys.executable gives it: a venv's python, a link the unit must name as it is (a venv runs only
# through it)
PY = '/opt/venv/bin/python3'


def test_the_unit_runs_the_installs_interpreter_with_the_file_it_was_started_as(tmp_path, monkeypatch):
    # 1.77 ran the file by itself, so it refused one without the execute bit and one whose #! interpreter systemd could not
    # find, and passed some that fail at every start (a CR at the end of the #! line): the mode and #! line no longer matter
    monkeypatch.chdir(tmp_path)
    for name, mode, first_line in (('firewatch', 0o755, None), ('firewatch-644', 0o644, None),
                                   ('crlf', 0o755, b'#!/usr/bin/env python3\r\n'), ('no-line', 0o755, b''),
                                   ('missing', 0o755, b'#!/usr/bin/env fw-no-such-interpreter\n')):
        copy = a_copy(tmp_path / name, mode, first_line)
        for argv0 in (str(copy), './' + name):
            started_as(monkeypatch, [argv0, '--install-service'], PY)
            assert fw.resolve_command() == [PY, str(copy)], (name, argv0)
    # python3 -m firewatcher: argv[0] is its module file, which it runs (1.76 and 1.77 took PATH's firewatcher first)
    module = a_copy(tmp_path / 'firewatcher.py', 0o644)
    started_as(monkeypatch, [str(module), '--install-service'], PY)
    assert fw.resolve_command() == [PY, str(module)]
    # no file (python3 -c, a folder): that name as it is, which the install refuses
    for started in ('-c', str(tmp_path)):
        started_as(monkeypatch, [started], PY)
        assert fw.resolve_command() == [PY, os.path.abspath(started)], started


@pytest.mark.parametrize('text, mode, alone', [
    ('#!{py}\nimport firewatcher\n', 0o755, True),
    # anything else runs through the interpreter: no execute bit, an option or a CR on the line, another interpreter, a
    # longer path, a space after #!, a line with no end, no #! line
    ('#!{py}\nimport firewatcher\n', 0o644, False),
    ('#!{py} -s\nimport firewatcher\n', 0o755, False),
    ('#!{py}\r\nimport firewatcher\n', 0o755, False),
    ('#!/usr/bin/env python3\nimport firewatcher\n', 0o755, False),
    ('#!{py}3\nimport firewatcher\n', 0o755, False),
    ('#! {py}\nimport firewatcher\n', 0o755, False),
    ('#!{py}', 0o755, False),
    ('import firewatcher\n', 0o755, False),
], ids=['pip', '0644', 'option', 'crlf', 'env', 'longer', 'space', 'no-newline', 'no-line'])
def test_the_pip_command_is_the_program_alone(tmp_path, monkeypatch, text, mode, alone):
    # pip and uv write the firewatcher command with #! and the path of the interpreter that runs it, as sys.executable
    # gives it: run by itself it is the same exec, under its own name (ps, pgrep -x, journald's _COMM)
    command = tmp_path / 'firewatcher'
    command.write_text(text.format(py=PY))
    command.chmod(mode)
    started_as(monkeypatch, [str(command), '--install-service'], PY)
    assert fw.resolve_command() == ([str(command)] if alone else [PY, str(command)])


@pytest.mark.parametrize('interpreter, how', [
    # a space or a tab: the kernel ends the interpreter's name there, so the line runs another program
    ('/opt/my venv/bin/python3', 'space'),
    ('/opt/my\tvenv/bin/python3', 'tab'),
    ('/opt/my\nvenv/bin/python3', 'newline'),
    # the longest line (#!, the path and the newline) pip and uv write as #!INTERPRETER is 127 bytes (distlib's rule,
    # _SHEBANG_LINE_MAX: 124 for the path); the kernel reads 128 bytes on EL7's 3.10 and 256 since Linux 5.1
    ('/' + 'a' * 123, 'longest'),
    ('/' + 'a' * 124, 'one byte too long'),
    ('/' + 'a' * 300, 'far too long'),
], ids=['space', 'tab', 'newline', 'longest', 'one-byte-too-long', 'far-too-long'])
def test_a_first_line_the_kernel_cannot_run_is_no_pip_command(tmp_path, monkeypatch, interpreter, how):
    # An executable file whose first line is exactly #! and the interpreter is the pip command only where the kernel reads
    # that interpreter from the line, which systemd's exec of the file needs. A space, or a line over 127 bytes, gets pip's
    # and uv's #!/bin/sh form instead; a tab or a newline in the path gets distlib's plain line (it checks only for a
    # space), which the kernel splits, and a unit that ran that alone would fail at every start. The interpreter form runs
    # while its interpreter is there.
    command = tmp_path / 'firewatcher'
    command.write_bytes(b'#!' + os.fsencode(interpreter) + b'\nimport firewatcher\n')
    command.chmod(0o755)
    started_as(monkeypatch, [str(command), '--install-service'], interpreter)
    assert fw.resolve_command() == ([str(command)] if how == 'longest' else [interpreter, str(command)])


def kernel_exe(monkeypatch, link):
    """/proc/self/exe reads as link (bytes, as os.readlink gives it), or cannot be read when link is None."""
    real = os.readlink

    def readlink(path, *args, **kwargs):
        if path != b'/proc/self/exe':
            return real(path, *args, **kwargs)
        if link is None:
            raise FileNotFoundError(errno.ENOENT, 'No such file or directory', path)
        return link

    monkeypatch.setattr(fw.os, 'readlink', readlink)


@pytest.mark.parametrize('interpreter', ['', None])
def test_with_no_interpreter_path_the_unit_names_the_executable_the_kernel_ran(tmp_path, monkeypatch, interpreter):
    # sys.executable is empty where Python cannot tell its own path (`env -i python3 FILE`: the real-process test below
    # runs one, and skips on a Python that finds its path anyway), and /proc/self/exe, which _OwnEntries reads too, is the
    # executable the kernel ran: the unit names that (without the ' (deleted)' a replaced one shows). A '#!' line alone is
    # no pip command then, an executable file included: no interpreter is known to compare it with, and it would run
    # alone, by whatever its own #! line names.
    kernel_exe(monkeypatch, b'/usr/bin/python3.11 (deleted)')
    for mode in (0o755, 0o644):
        command = tmp_path / ('firewatcher-%o' % mode)
        command.write_text('#!\nimport firewatcher\n')
        command.chmod(mode)
        started_as(monkeypatch, [str(command)], interpreter)
        monkeypatch.setattr(fw.sys, 'executable', interpreter)
        assert fw.resolve_command() == ['/usr/bin/python3.11', str(command)], mode
        # where the link cannot be read either, no interpreter is known: the word is empty, which no unit is rendered with
        kernel_exe(monkeypatch, None)
        assert fw.resolve_command() == ['', str(command)], mode
        kernel_exe(monkeypatch, b'/usr/bin/python3.11 (deleted)')


@pytest.mark.skipif(not os.path.exists('/proc/self/exe'), reason='needs /proc')
def test_the_executable_the_kernel_ran_is_the_one_the_link_names(tmp_path, monkeypatch):
    started_as(monkeypatch, [str(tmp_path / 'firewatcher'), '--install-service'], '')
    assert fw.resolve_command() == [os.readlink('/proc/self/exe'), str(tmp_path / 'firewatcher')]


@pytest.fixture(scope='module')
def venv(tmp_path_factory):
    """A venv this Python makes (without pip), with firewatcher.py in its site-packages as the module fwvenvprobe (a name
    the venv's base Python cannot import, whatever it has installed) and the command pip writes for it, bin/fwvenvprobe,
    whose #! line names bin/python3: (bin/python, the venv's other name for that interpreter, the command, the module)."""
    folder = tmp_path_factory.mktemp('venv') / 'v'
    subprocess.run([sys.executable, '-m', 'venv', '--without-pip', str(folder)], stdin=subprocess.DEVNULL, check=True,
                   timeout=300)
    python = folder / 'bin' / 'python'
    site = subprocess.run([str(python), '-c', 'import sysconfig; print(sysconfig.get_paths()["purelib"])'],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, universal_newlines=True, check=True,
                          timeout=120).stdout.strip()
    module = a_copy(Path(site) / 'fwvenvprobe.py', 0o644)
    command = folder / 'bin' / 'fwvenvprobe'
    # as pip 25 writes it
    command.write_text("#!%s\n# -*- coding: utf-8 -*-\nimport re\nimport sys\nfrom fwvenvprobe import main\n"
                       "if __name__ == '__main__':\n    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n"
                       "    sys.exit(main())\n" % (folder / 'bin' / 'python3'))
    command.chmod(0o755)
    return str(python), str(command), str(module)


@pytest.mark.parametrize('how', ['pip command', 'pip command by its #! interpreter', 'pip command by the venv python',
                                 'venv -m', '-m on PATH', '0644 copy', 'crlf copy', 'copy without #!'])
def test_the_unit_the_real_command_prints_runs_what_the_install_ran(tmp_path, venv, how):
    # each start in its own process, with the real venv, file modes and #! lines: the unit's command, run as it is, starts
    # the same code with the same Python. A firewatcher on PATH that fails shows that none takes PATH's
    python, command, module = venv
    line = '#!%s3\n' % python
    if how in ('pip command', 'pip command by its #! interpreter') and (len(line) > 127 or any(c.isspace() for c in python)):
        # pip and uv write their #!/bin/sh form here (a space, or a line over 127 bytes; a tab or newline gets distlib's plain
        # line, which the kernel splits), so the unit names the interpreter and the file (the tests above) and these rows
        # have no command to run by itself
        pytest.skip('the temp path (%s) is too long or holds whitespace for a #! line' % python)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    (bin_dir / 'firewatcher').write_text('#!/bin/sh\nexit 3\n')
    (bin_dir / 'firewatcher').chmod(0o755)
    env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
    env.pop('PYTHONPATH', None)
    env.pop('PYTHONHOME', None)
    if how == 'pip command':
        start = expected = [command]
    elif how == 'pip command by its #! interpreter':
        start, expected = [python + '3', command], [command]
    elif how == 'pip command by the venv python':
        start = expected = [python, command]
    elif how == 'venv -m':
        start, expected = [python, '-m', 'fwvenvprobe'], [python, module]
    elif how == '-m on PATH':
        env['PYTHONPATH'] = str(ROOT)
        start, expected = [sys.executable, '-m', 'firewatcher'], [sys.executable, str(ROOT / 'firewatcher.py')]
    else:
        copy = {'0644 copy': lambda: a_copy(tmp_path / 'firewatch', 0o644),
                'crlf copy': lambda: a_copy(tmp_path / 'firewatch', 0o755, b'#!/usr/bin/env python3\r\n'),
                'copy without #!': lambda: a_copy(tmp_path / 'firewatch', 0o755, b'')}[how]()
        start = expected = [sys.executable, str(copy)]
    conf = tmp_path / 'empty.conf'
    conf.write_text('')
    printed = subprocess.run(start + ['--print-unit', '--config', str(conf), P], cwd=str(tmp_path), env=env,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             universal_newlines=True, timeout=120)
    assert printed.returncode == 0, printed.stderr
    words = exec_start_words(printed.stdout)
    assert words == expected + ['--config', str(conf)]
    # the unit's command, as systemd runs it: no PATH lookup, its own folder no part of it
    env.pop('PYTHONPATH', None)
    ran = subprocess.run(words[:-2] + ['-V'], cwd='/', env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
    assert ran.returncode == 0 and ran.stdout.split()[-1] == fw.version, ran.stdout
    if how == 'pip command by the venv python':
        # (bin/python: by bin/python3, as its #! line names it, the command would be the program alone.) The venv's python
        # as given, not the file it links to: that one cannot import the venv's module
        resolved = subprocess.run([os.path.realpath(python)] + words[1:-2] + ['-V'], cwd='/', env=env,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  universal_newlines=True, timeout=120)
        assert os.path.realpath(python) != python
        assert resolved.returncode != 0 and 'fwvenvprobe' in resolved.stdout, resolved.stdout


def test_a_copy_installs_through_the_installs_interpreter_whatever_its_mode_and_first_line(tmp_path, monkeypatch, capsys):
    # 1.77 refused this one twice over: no execute bit (chmod +x), and an #!/usr/bin/env interpreter in none of systemd's
    # folders (a host with only python3.11, where 1.76 installed a unit that failed with status 127 at every start)
    copy = a_copy(tmp_path / 'firewatch', 0o644, b'#!/usr/bin/env fw-no-such-interpreter\n')
    started_as(monkeypatch, [str(copy), '--install-service'], sys.executable)
    unit_dir = tmp_path / 'system'
    calls = []
    args = parse_cli(['--install-service', '-o', str(tmp_path / 'captures'), P])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl_recorder(calls)) == 0
    no_warning(capsys)
    assert exec_start_words((unit_dir / 'firewatcher.service').read_text()) == [
        sys.executable, str(copy), '--config', fw.DEFAULT_CONFIG_PATH]
    assert [call[0] for call in calls] == ['daemon-reload', 'enable']


@pytest.mark.parametrize('mode, first_line', [
    (0o644, None),
    (0o755, None),
    # a copy whose #! line names an interpreter this host has no file for (fw-no-such-interpreter here; in life
    # `#!/usr/bin/env python3` on a host with only python3.11): the file alone in the unit would fail at every start, which
    # 1.77 refused by reading the #! line, and the unit now runs it through the executable the kernel ran
    (0o755, b'#!/usr/bin/env fw-no-such-interpreter\n'),
], ids=['not-executable', 'executable', 'executable-with-a-missing-interpreter'])
def test_with_no_interpreter_path_the_install_runs_any_copy_through_the_executable_the_kernel_ran(
        tmp_path, monkeypatch, capsys, mode, first_line):
    # (the folder's name has a space, which the unit quotes)
    folder = tmp_path / 'a dir'
    folder.mkdir()
    copy = a_copy(folder / 'firewatch', mode, first_line)
    started_as(monkeypatch, [str(copy), '--install-service'], '')
    kernel_exe(monkeypatch, b'/usr/bin/python3.11')
    unit_dir = tmp_path / 'system'
    calls = []
    args = parse_cli(['--install-service', '-o', str(tmp_path / 'captures'), P])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl_recorder(calls)) == 0
    no_warning(capsys)
    assert exec_start_words((unit_dir / 'firewatcher.service').read_text()) == [
        '/usr/bin/python3.11', str(copy), '--config', fw.DEFAULT_CONFIG_PATH]
    assert [call[0] for call in calls] == ['daemon-reload', 'enable']


@pytest.mark.parametrize('route', ['install', 'no-enable', 'no-enable-over-a-unit', 'print-unit'])
def test_with_no_interpreter_known_at_all_no_route_makes_a_unit_with_an_empty_program(tmp_path, monkeypatch, capsys, route):
    # sys.executable is empty and /proc/self/exe cannot be read: nothing a later deploy brings says what runs the file, and
    # systemd rejects an ExecStart whose program is empty ("Empty path in command line"), so the install, --no-enable and
    # --print-unit all refuse (exit 2, nothing written) with the remedy, which names the option that was run (a bare
    # `python3 FILE` would start the monitor, not the install)
    folder = tmp_path / 'a dir'  # (a space, which the hint's command line quotes)
    folder.mkdir()
    copy = a_copy(folder / 'firewatch', 0o755)
    started_as(monkeypatch, [str(copy), '--install-service'], '')
    kernel_exe(monkeypatch, None)
    unit_dir = tmp_path / 'system'
    unit = unit_dir / 'firewatcher.service'
    if route == 'no-enable-over-a-unit':
        unit_dir.mkdir()
        unit.write_text(OLD_UNIT)
    calls = []
    options = {'install': '--install-service', 'no-enable': '--install-service --no-enable',
               'no-enable-over-a-unit': '--install-service --no-enable', 'print-unit': '--print-unit'}[route]
    problem = ("the unit would run %s with this process's Python, whose path is not known (sys.executable is empty and "
               "/proc/self/exe cannot be read; start it as /path/to/python3 %s %s)" % (copy, shlex.quote(str(copy)), options))
    flags = ['--no-enable'] if route.startswith('no-enable') else []
    if route == 'print-unit':
        assert fw.main(['--print-unit', '-o', str(tmp_path / 'captures'), P]) == 2
    else:
        args = parse_cli(['--install-service'] + flags + ['-o', str(tmp_path / 'captures'), P])
        assert fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir),
                                  systemctl=systemctl_recorder(calls)) == 2
        assert calls == []
    captured = capsys.readouterr()
    assert captured.err == problem + '\n' and captured.out == ''
    assert not os.path.exists(fw.DEFAULT_CONFIG_PATH) and not os.path.exists(str(tmp_path / 'captures'))
    assert (unit.read_text() == OLD_UNIT) if route == 'no-enable-over-a-unit' else not unit_dir.exists()


@pytest.mark.skipif(not os.path.exists('/proc/self/exe'), reason='needs /proc')
def test_the_unit_printed_where_python_cannot_tell_its_own_path_runs_the_file(tmp_path):
    # `env -i python3 FILE` as env does it: this Python executed with argv[0] python3 and no PATH to find it in, so
    # sys.executable is empty (1.78 as first built printed `ExecStart="" FILE`, which systemd rejects at load). The unit
    # names the executable the kernel ran, and running its command as systemd does (no PATH, no environment) starts the file.
    def run(args):
        return subprocess.run(args, executable=sys.executable, env={}, cwd=str(tmp_path), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)

    probe = run(['python3', '-c', 'import sys; print(repr(sys.executable))'])
    if probe.stdout.strip() not in ("''", 'None'):
        pytest.skip('this Python finds its own path without PATH (%s)' % probe.stdout.strip())
    copy = a_copy(tmp_path / 'firewatch', 0o644, b'#!/usr/bin/env fw-no-such-interpreter\n')
    conf = tmp_path / 'empty.conf'
    conf.write_text('')
    printed = run(['python3', str(copy), '--print-unit', '--config', str(conf), P])
    assert printed.returncode == 0, printed.stderr
    words = exec_start_words(printed.stdout)
    assert words == [os.path.realpath(sys.executable), str(copy), '--config', str(conf)]
    ran = run(words[:-2] + ['-V'])
    assert ran.returncode == 0 and ran.stdout.split()[-1] == fw.version, ran.stderr


def test_the_unit_tags_what_the_service_prints_firewatcher():
    # systemd tags a service's lines with its executable's file name unless told otherwise: an install of a copy named
    # firewatch printed under that name until 1.77 (GitHub issue #3)
    unit = fw.render_unit_file(parse_cli(['--print-unit', P]), command=['/opt/site/firewatch'])
    service = unit.split('\n[Service]\n', 1)[1].split('\n[', 1)[0].splitlines()
    assert 'SyslogIdentifier=firewatcher' in service


# --- install / uninstall ---

def test_install_service_without_systemd_warns(tmp_path, capsys):
    parsed = parse_cli(['--install-service', str(tmp_path / 'p.txt')])
    rc = fw.install_service(parsed, systemd_available=False)
    assert rc == 1
    err = capsys.readouterr().err
    assert 'systemd is not available' in err
    assert 'Warning' in err


def test_uninstall_service_without_systemd_warns(capsys):
    parsed = parse_cli(['--uninstall-service'])
    rc = fw.uninstall_service(parsed, systemd_available=False)
    assert rc == 1
    assert 'systemd is not available' in capsys.readouterr().err


def test_an_install_names_a_place_that_others_than_root_can_change_and_goes_on(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fw, '_place_others_can_change', REAL_PLACE_OTHERS_CAN_CHANGE)
    home = tmp_path / 'home'
    (home / 'bin').mkdir(parents=True)
    program, link = home / 'bin' / 'firewatcher', tmp_path / 'firewatcher'
    program.write_text('#!/bin/sh\n')
    link.symlink_to(program)
    for path, mode in ((tmp_path, 0o755), (home, 0o755), (home / 'bin', 0o755), (program, 0o755)):
        os.chmod(str(path), mode)
    module, checkout = tmp_path / 'firewatcher.py', tmp_path / 'checkout'
    monkeypatch.setattr(fw, '__file__', str(module))

    def said(*command):
        args = parse_cli(['--install-service', '-o', str(tmp_path / 'out'), P])
        assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                                  command=[str(word) for word in command]) == 0
        return capsys.readouterr().err

    assert said(link) == said('/bin/sh', program) == ''
    # a folder above the file, the file a link leads to, a file that all may write
    os.chmod(str(home), 0o777)
    for command in ((program,), (link,), ('/bin/sh', program)):
        assert said(*command) == ('Warning: the service runs %s as root at every start, and accounts other than root can change %s: '
                                  'install firewatcher where only root can write (README, "systemd service")\n'
                                  % (' '.join(str(word) for word in command), home))
    os.chmod(str(home), 0o1777)
    assert said(program) == ''
    # the folder of a link, whatever it leads to, and the file a program only imports
    checkout.mkdir()
    (checkout / 'python3').symlink_to('/bin/sh')
    os.chmod(str(checkout), 0o777)
    assert 'can change %s:' % checkout in said(checkout / 'python3', program)
    monkeypatch.setattr(fw, '__file__', str(checkout / 'firewatcher.py'))
    (checkout / 'firewatcher.py').write_text('')
    os.chmod(str(checkout / 'firewatcher.py'), 0o644)  # under umask 0002 its group could write to it, and it would be the place named
    assert 'can change %s:' % checkout in said(program)
    monkeypatch.setattr(fw, '__file__', str(module))
    os.chmod(str(program), 0o757)
    assert 'can change %s:' % program in said(program)
    if os.geteuid() == 0:
        os.chmod(str(program), 0o755)
        os.chown(str(home / 'bin'), 4321, -1)
        assert 'can change %s:' % (home / 'bin') in said(program)
        # a group that may write, root's aside
        os.chown(str(home / 'bin'), 0, 4321)
        assert said(program) == ''
        os.chmod(str(home / 'bin'), 0o775)
        assert 'can change %s:' % (home / 'bin') in said(program)
        os.chown(str(home / 'bin'), 0, 0)
        assert said(program) == said(link) == ''
        # a link that another user can put another in the place of
        os.chown(str(link), 4321, -1, follow_symlinks=False)
        assert 'can change %s:' % link in said(link)


def test_install_service_writes_unit_and_seeds_examples(tmp_path):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    patterns = tmp_path / 'patterns.d'
    out = tmp_path / 'captures'
    calls = []
    parsed = parse_cli(['--install-service', '-o', str(out), str(patterns)])
    rc = fw.install_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=systemctl_recorder(calls),
        command=['/bin/sh'],
    )
    assert rc == 0
    unit_path = unit_dir / 'firewatcher.service'
    assert unit_path.is_file()
    text = unit_path.read_text()
    assert 'ExecStart=/bin/sh' in text
    assert '--config' in text
    cfg_path = fw.DEFAULT_CONFIG_PATH
    cfg = open(cfg_path, encoding='utf-8').read()
    assert str(patterns) in cfg
    assert str(out) in cfg
    assert (os.stat(cfg_path).st_mode & 0o777) == 0o600
    assert str(patterns) not in text
    assert out.is_dir()
    assert (patterns / 'sys_msg.txt').is_file()
    assert (patterns / 'nvme_failure.regex').is_file()
    assert (patterns / 'nvme_failure.regex').read_text() == fw.EXAMPLE_PATTERNS['nvme_failure.regex']
    assert any('daemon-reload' in cmd for cmd in calls)
    assert any('enable' in cmd for cmd in calls)
    assert 'nebula' not in text.lower()


def test_install_service_does_not_clobber_existing_patterns(tmp_path):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    patterns = tmp_path / 'patterns.d'
    patterns.mkdir()
    existing = patterns / 'custom.txt'
    existing.write_text('only-mine\n')
    parsed = parse_cli(['--install-service', '--no-enable', str(patterns)])
    rc = fw.install_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=ok_systemctl,
        command=['/bin/sh'],
    )
    assert rc == 0
    assert existing.read_text() == 'only-mine\n'
    assert not (patterns / 'sys_msg.txt').exists()


def test_install_service_no_enable_skips_enable(tmp_path):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    calls = []
    parsed = parse_cli(['--install-service', '--no-enable', '--unit-name', 'fw-custom', str(tmp_path / 'p.d')])
    rc = fw.install_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=systemctl_recorder(calls),
        command=['/bin/sh'],
    )
    assert rc == 0
    assert (unit_dir / 'fw-custom.service').is_file()
    assert any('daemon-reload' in cmd for cmd in calls)
    assert not any('enable' in cmd for cmd in calls)


class Systemctl(object):
    """A systemctl that records each call with whether the unit file and the config exist at that moment (and, in texts
    and configs, the unit file's and the config's text then, None when it is not there), and fails the calls
    fails(cmd) names: with an exit status, or with the OSError a systemctl that cannot be run raises."""

    def __init__(self, unit_path, fails=lambda cmd: 0):
        self.unit_path, self.fails, self.calls, self.texts, self.configs = unit_path, fails, [], [], []

    def __call__(self, *cmd):
        self.calls.append((cmd, os.path.exists(self.unit_path), os.path.exists(fw.DEFAULT_CONFIG_PATH)))
        for path, texts in ((self.unit_path, self.texts), (fw.DEFAULT_CONFIG_PATH, self.configs)):
            try:
                with open(path) as handle:
                    texts.append(handle.read())
            except OSError:
                texts.append(None)
        outcome = self.fails(cmd)
        if isinstance(outcome, BaseException):
            raise outcome

        class Result:
            returncode = outcome
        return Result()

    def verbs(self):
        return [cmd[0] for cmd, _, _ in self.calls]


def enabling(cmd):
    return 'enable' in cmd


def stamp(path):
    """What a rewrite of the file at path would change: its inode, mtime, mode and bytes."""
    info = os.stat(str(path))
    with open(str(path), 'rb') as handle:
        return info.st_ino, info.st_mtime_ns, info.st_mode, handle.read()


def aged_stamp(path):
    """stamp(path) after the file's mtime is set to a long gone time, so that a rewrite of it shows in the mtime whatever
    tick of the clock it falls in (on a coarse clock two writes in one tick have the same mtime)."""
    os.utime(str(path), ns=(10 ** 9, 10 ** 9))
    return stamp(path)


@pytest.mark.parametrize('failing', ['daemon-reload', 'enable'])
def test_a_failed_step_of_a_new_install_leaves_the_config_and_unit_and_the_same_command_writes_nothing_new(tmp_path, capsys,
                                                                                                         failing):
    # Nothing is undone: each file is whole and valid by itself, and the same command, run again, finds the config holding
    # what it was given. 1.68 left the files too, but its rerun put the flags, the ntfy URL among them, on the unit's
    # ExecStart; 1.69 to 1.74 removed them, and the generated topic with them.
    unit_dir = tmp_path / 'system'
    unit = unit_dir / 'firewatcher.service'
    argv = ['--install-service', '--ntfy-url', 'https://ntfy.example/private-topic', '-t', '120', str(tmp_path / 'p.d')]
    systemctl = Systemctl(str(unit), lambda cmd: 7 if failing in cmd else 0)
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl,
                              command=['/bin/sh']) == 7
    # no disable, no second reload, no start
    assert systemctl.verbs() == (['daemon-reload'] if failing == 'daemon-reload' else ['daemon-reload', 'enable'])
    err = capsys.readouterr().err
    assert err.count('\n') == 1 and 'failed (exit 7): %s and %s are written' % (fw.DEFAULT_CONFIG_PATH, unit) in err
    assert 'run the same command again' in err and 'private-topic' not in err
    if failing == 'enable':
        # the whole line: there was no unit before, so there is none to put back, and none is said not to be
        assert err == ('systemctl enable --now failed (exit 7): %s and %s are written, and firewatcher.service is not '
                       'started. When what stopped it is fixed, run the same command again, or: systemctl enable --now -- '
                       'firewatcher.service\n' % (fw.DEFAULT_CONFIG_PATH, unit))
    assert os.listdir(str(unit_dir)) == ['firewatcher.service']
    assert exec_start_line(unit.read_text()) == 'ExecStart=/bin/sh --config %s' % fw.DEFAULT_CONFIG_PATH
    config, written = aged_stamp(fw.DEFAULT_CONFIG_PATH), aged_stamp(unit)
    assert config[2] & 0o777 == 0o600 and b'private-topic' in config[3] and b'capture_time = 120' in config[3]
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    # neither file is written again: one that holds the text is left as it is (inode, time, mode and bytes)
    assert stamp(fw.DEFAULT_CONFIG_PATH) == config and stamp(unit) == written


OLD_UNIT = '[Service]\nExecStart=/bin/sh -t 60 --ntfy-url https://ntfy.example/old /etc/old.d\n'


@pytest.mark.parametrize('running', [True, False])
def test_a_failed_enable_over_a_unit_leaves_the_new_files_and_says_whether_the_old_service_runs(tmp_path, capsys, running):
    # enable --now starts a unit that is stopped and leaves a running one alone, so a failure there (a mount the new unit
    # needs that cannot be made) leaves its process running with the settings it started with. 1.74 put the old unit and
    # config back; 1.75 puts back only the unit of a service that was running, and only where it names nothing but the
    # config. This one, as 1.73 and earlier wrote it over a config, has the settings on its ExecStart, where any local
    # user reads them; a service that is not running has nothing to put back for, so its line says nothing of it.
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    unit.write_text(OLD_UNIT)
    with open(fw.DEFAULT_CONFIG_PATH, 'w') as config:
        config.write('[watch]\npatterns = %s\n' % P)
    systemctl = Systemctl(str(unit), lambda cmd: 3 if enabling(cmd) else 0 if running or 'is-active' not in cmd else 3)
    assert fw.install_service(parse_cli(['--install-service', '-t', '15']), systemd_available=True, unit_dir=str(unit_dir),
                              command=['/bin/sh'], systemctl=systemctl) == 3
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable']
    assert systemctl.calls[1][0] == ('is-active', '--quiet', '--', 'firewatcher.service')
    assert exec_start_line(unit.read_text()) == 'ExecStart=/bin/sh --config %s' % fw.DEFAULT_CONFIG_PATH
    with open(fw.DEFAULT_CONFIG_PATH) as config:
        assert config.read() == '[watch]\npatterns = %s\ncapture_time = 15\n' % P
    err = capsys.readouterr().err
    assert err == ('systemctl enable --now failed (exit 3): %s and %s are written%s, and firewatcher.service %s. When what '
                   'stopped it is fixed, run the same command again, or: systemctl enable --now -- firewatcher.service%s\n'
                   % (fw.DEFAULT_CONFIG_PATH, unit, ' (the old unit is not put back: its ExecStart is not the form 1.74 and '
                      'later write)' if running else '', 'still runs with the settings it started with' if running else
                      'is not started', ' && systemctl restart -- firewatcher.service' if running else ''))
    assert 'ntfy.example' not in unit.read_text()


def test_a_failed_daemon_reload_over_a_unit_leaves_the_new_files_and_stops_nothing(tmp_path, capsys):
    # systemd has not loaded the new unit: the old process runs on, and the same command, run again, loads it
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit_path = unit_dir / 'firewatcher.service'
    unit_path.write_text(OLD_UNIT)
    systemctl = Systemctl(str(unit_path), lambda cmd: 3 if 'daemon-reload' in cmd else 0)
    rc = fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                            unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl)
    assert rc == 3 and systemctl.verbs() == ['daemon-reload']
    assert unit_path.read_text() != OLD_UNIT and os.path.isfile(fw.DEFAULT_CONFIG_PATH)
    err = capsys.readouterr().err
    assert err == ('systemctl daemon-reload failed (exit 3): %s and %s are written, and systemd has not loaded the unit: run '
                   'the same command again when systemctl daemon-reload works\n' % (fw.DEFAULT_CONFIG_PATH, unit_path))


@pytest.mark.parametrize('running', [True, False])
def test_an_install_restarts_a_unit_that_was_running_and_starts_one_that_was_not(tmp_path, capsys, running):
    # `enable --now` leaves a running unit alone: it kept the command line and settings it started with, a 1.73 unit's
    # ntfy topic in the process list among them, until something restarted it
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text(OLD_UNIT)
    systemctl = Systemctl(str(unit_dir / 'firewatcher.service'), lambda cmd: 0 if running or 'is-active' not in cmd else 3)
    assert fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                              unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl) == 0
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable'] + (['restart'] if running else [])
    assert systemctl.calls[-1][0] == (('restart', '--', 'firewatcher.service') if running else
                                      ('enable', '--now', '--', 'firewatcher.service'))
    # the unit systemd restarts it with is the new one, already loaded
    assert systemctl.texts[-1] != OLD_UNIT
    out = capsys.readouterr().out
    assert ('Enabled and restarted firewatcher.service' in out) == running
    assert ('Enabled and started firewatcher.service' in out) != running


def test_an_install_without_a_unit_before_it_has_nothing_to_restart(tmp_path):
    systemctl = Systemctl(str(tmp_path / 'system' / 'firewatcher.service'))
    assert fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                              unit_dir=str(tmp_path / 'system'), command=['/bin/sh'], systemctl=systemctl) == 0
    assert systemctl.verbs() == ['daemon-reload', 'enable']


def test_a_failed_restart_starts_the_service_again_with_the_new_files(tmp_path, capsys):
    # a restart is a stop and a start: one that fails has stopped the service, so it is started once more, with the files
    # this install wrote, and the install has done what it was asked (1.74 put the old files back first, and exited with
    # the restart's status)
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit_path = unit_dir / 'firewatcher.service'
    unit_path.write_text(OLD_UNIT)
    with open(fw.DEFAULT_CONFIG_PATH, 'w') as config:
        config.write('[watch]\npatterns = %s\n' % (tmp_path / 'p.d'))
    systemctl = Systemctl(str(unit_path), lambda cmd: 6 if 'restart' in cmd else 0)
    rc = fw.install_service(parse_cli(['--install-service', '-t', '15']), systemd_available=True,
                            unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl)
    assert rc == 0
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable', 'restart', 'start']
    assert systemctl.calls[-1][0] == ('start', '--', 'firewatcher.service')
    # the start sees the new unit and the new config
    assert systemctl.texts[-1] == unit_path.read_text() != OLD_UNIT and 'capture_time = 15' in systemctl.configs[-1]
    captured = capsys.readouterr()
    assert captured.err == ('systemctl restart failed (exit 6); started firewatcher.service again with systemctl start, with '
                            'the new settings\n')
    assert 'Enabled and' not in captured.out


def test_a_restart_that_fails_and_a_start_that_fails_too_says_the_service_is_stopped(tmp_path, capsys):
    # the old unit, as 1.73 and earlier wrote it over a config, has the settings on its ExecStart: it is not put back
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit_path = unit_dir / 'firewatcher.service'
    unit_path.write_text(OLD_UNIT)
    systemctl = Systemctl(str(unit_path), lambda cmd: 6 if 'restart' in cmd else 5 if 'start' in cmd else 0)
    rc = fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                            unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl)
    assert rc == 6 and systemctl.verbs() == ['daemon-reload', 'is-active', 'enable', 'restart', 'start']
    assert unit_path.read_text() != OLD_UNIT
    err = capsys.readouterr().err
    assert err == ('systemctl restart failed (exit 6), and firewatcher.service is stopped (systemctl start exited 5): %s and '
                   '%s are written (the old unit is not put back: its ExecStart is not the form 1.74 and later write); start '
                   'it with: systemctl reset-failed -- firewatcher.service, then systemctl start -- firewatcher.service\n'
                   % (fw.DEFAULT_CONFIG_PATH, unit_path))


# the program, or the interpreter and the file, of a unit 1.74 to 1.77 wrote, and of one 1.78 writes (a space in the file's
# folder, quoted), under the other interpreter names the rule knows too
COMMANDS = {'1.74': ('/usr/local/bin/firewatcher',), '1.78': ('/usr/local/bin/python3.11', '/opt/fw tools/firewatch'),
            '1.78-pypy': ('/usr/bin/pypy3', '/opt/fw tools/firewatch'),
            '1.78-platform-python': ('/usr/libexec/platform-python3.6', '/opt/fw tools/firewatch')}


def unit_174(config_path, command=COMMANDS['1.74']):
    """A unit as 1.74 wrote it: its ExecStart names only the config. Its program is not the one the tests install, so an
    install replaces it. With a command of two words, as 1.78 writes it."""
    return ('[Unit]\nDescription=firewatcher: persist log context around incident patterns\nAfter=systemd-journald.socket '
            'network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nUser=root\nExecStart=%s --config '
            '%s\nRestart=always\nRestartSec=5\nTimeoutStopSec=30\nKillSignal=SIGINT\nExecReload=/bin/kill -HUP $MAINPID\n'
            'StandardOutput=journal\nStandardError=journal\n\n[Install]\nWantedBy=multi-user.target\n'
            % (' '.join([fw._quote_unit_arg(command[0], program=True)] + [fw._quote_unit_arg(word) for word in command[1:]]),
               fw._quote_unit_arg(str(config_path))))


def over_a_174_unit(tmp_path, mode=0o640, form='1.74'):
    """(the unit's path, its text, the install's command line) for an install whose new unit differs from the unit there,
    which names the config the install writes into, in the form 1.74 or 1.78 writes"""
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    old = unit_174(fw.DEFAULT_CONFIG_PATH, COMMANDS[form])
    unit.write_text(old)
    os.chmod(str(unit), mode)
    with open(fw.DEFAULT_CONFIG_PATH, 'w') as config:
        config.write('[watch]\npatterns = %s\n' % P)
    return unit, old, parse_cli(['--install-service', '-t', '15', '--requires-mounts-for', '/mnt/nas'])


# what the line says of a unit that is put back: what its command line holds, the config it runs, and what it lacks
PUT_BACK = "(its ExecStart has no flag but --config, so it runs the config it names, without this run's unit settings)"


@pytest.mark.parametrize('form', ['1.74', '1.78', '1.78-pypy', '1.78-platform-python'])
def test_a_failed_enable_puts_back_the_old_unit_of_a_running_service_that_names_only_the_config_and_starts_nothing(
        tmp_path, capsys, form):
    # The new unit needs a mount that cannot be made. 1.75 as first built left it, so a crash of the running service
    # started the new unit, which failed, and the service stayed down; 1.74 put back both files. The old unit holds no
    # setting, so it goes back, by the same rename, and is loaded: the process enable --now left running runs on, and
    # comes back with it after a crash, with the config's new settings and without the new unit's RequiresMountsFor=.
    # A unit 1.78 wrote (the interpreter and the file) is one too: without that, a failed reinstall over it stays down.
    unit, old, args = over_a_174_unit(tmp_path, form=form)
    systemctl = Systemctl(str(unit), lambda cmd: 3 if enabling(cmd) else 0)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 3
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable', 'daemon-reload']
    # enable --now saw the new unit, the reload after it the old one, as it was, with its mode
    assert 'RequiresMountsFor=/mnt/nas' in systemctl.texts[2] and systemctl.texts[3] == old
    assert unit.read_text() == old and unit.stat().st_mode & 0o7777 == 0o640 and os.listdir(str(unit.parent)) == [unit.name]
    with open(fw.DEFAULT_CONFIG_PATH) as config:
        assert config.read() == '[watch]\npatterns = %s\ncapture_time = 15\n' % P
    assert capsys.readouterr().err == (
        'systemctl enable --now failed (exit 3): %s is written, %s is put back as it was %s, and firewatcher.service still '
        'runs with the settings it started with. When what stopped it is fixed, run the same command again\n'
        % (fw.DEFAULT_CONFIG_PATH, unit, PUT_BACK))
    # the same command, run again once the mount works, writes the new unit and restarts the service with it
    systemctl = Systemctl(str(unit))
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 0
    assert 'RequiresMountsFor=/mnt/nas' in unit.read_text() and systemctl.verbs()[-1] == 'restart'


def test_a_unit_put_back_runs_the_config_it_names_where_the_install_changed_the_config(tmp_path, capsys):
    # The old unit names the config at the default path; the install is given --config OTHER, so the new unit names that.
    # After a failed enable --now the old unit is back as it was, and a crash starts it with the config it names, not the
    # one this install wrote: the line must not say it runs the new config (it did, in 1.78)
    unit, old, _args = over_a_174_unit(tmp_path)
    other = tmp_path / 'other.conf'
    other.write_text('[watch]\npatterns = %s\n' % P)
    args = parse_cli(['--install-service', '--config', str(other), '--requires-mounts-for', '/mnt/nas'])
    systemctl = Systemctl(str(unit), lambda cmd: 3 if enabling(cmd) else 0)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 3
    assert exec_start_words(systemctl.texts[2])[-1] == str(other)
    assert unit.read_text() == old and exec_start_words(old)[-1] == fw.DEFAULT_CONFIG_PATH != str(other)
    err = capsys.readouterr().err
    assert err == (
        'systemctl enable --now failed (exit 3): %s is written, %s is put back as it was %s, and firewatcher.service still '
        'runs with the settings it started with. When what stopped it is fixed, run the same command again\n'
        % (other, unit, PUT_BACK))
    assert 'new config' not in err


def test_a_failed_enable_over_a_stopped_service_leaves_the_new_unit_and_puts_nothing_back(tmp_path, capsys):
    # A service that is not running gains nothing from the old unit: enable has made the link, so a put-back would leave the
    # old unit enabled without the RequiresMountsFor= this run adds, and a boot would start it ungated, with the new
    # config. The new unit stays, and the line says so as it does over no unit (nothing is "not put back").
    unit, old, args = over_a_174_unit(tmp_path)
    systemctl = Systemctl(str(unit), lambda cmd: 3 if enabling(cmd) or 'is-active' in cmd else 0)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 3
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable']
    assert 'RequiresMountsFor=/mnt/nas' in unit.read_text() and unit.read_text() != old
    assert capsys.readouterr().err == (
        'systemctl enable --now failed (exit 3): %s and %s are written, and firewatcher.service is not started. When what '
        'stopped it is fixed, run the same command again, or: systemctl enable --now -- firewatcher.service\n'
        % (fw.DEFAULT_CONFIG_PATH, unit))
    # the same command, run again once the mount works, starts it
    systemctl = Systemctl(str(unit), lambda cmd: 3 if 'is-active' in cmd else 0)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 0
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable']


@pytest.mark.parametrize('form', ['1.74', '1.78'])
def test_a_failed_restart_and_start_put_back_an_old_unit_that_names_only_the_config_and_start_it(tmp_path, capsys, form):
    # a restart is a stop and a start: after both failed, the service is stopped, and the unit it ran with is put back and
    # started, as 1.74 did with both files
    unit, old, args = over_a_174_unit(tmp_path, form=form)
    starts = []

    def fails(cmd):
        if cmd[0] == 'restart':
            return 6
        if cmd[0] == 'start':
            starts.append(cmd)
            return 5 if len(starts) == 1 else 0
        return 0

    systemctl = Systemctl(str(unit), fails)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 6
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable', 'restart', 'start', 'daemon-reload', 'start']
    assert systemctl.calls[-1][0] == ('start', '--', 'firewatcher.service')
    # the first start had the new unit, the reload and the second start the old one
    assert systemctl.texts[4] != old and systemctl.texts[5] == systemctl.texts[6] == old == unit.read_text()
    assert 'capture_time = 15' in systemctl.configs[-1]
    captured = capsys.readouterr()
    assert captured.err == (
        'systemctl restart failed (exit 6), and so did systemctl start (exit 5): %s is written, %s is put back as it was '
        '%s, and firewatcher.service is started again with it. When what stopped it is fixed, run the same command again\n'
        % (fw.DEFAULT_CONFIG_PATH, unit, PUT_BACK))
    assert 'Enabled and' not in captured.out


def test_a_unit_that_holds_the_new_text_already_is_not_put_back(tmp_path, capsys):
    # this run did not replace it, so there is nothing to put back: no write, no second reload
    unit_dir = tmp_path / 'system'
    unit = unit_dir / 'firewatcher.service'
    argv = ['--install-service', '--no-enable', P]
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    assert fw._names_only_config(unit.read_bytes())
    before = aged_stamp(unit)
    capsys.readouterr()
    systemctl = Systemctl(str(unit), lambda cmd: 3 if enabling(cmd) else 0)
    assert fw.install_service(parse_cli(argv[:1] + argv[2:]), systemd_available=True, unit_dir=str(unit_dir),
                              systemctl=systemctl, command=['/bin/sh']) == 3
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable'] and stamp(unit) == before
    assert capsys.readouterr().err.startswith('systemctl enable --now failed (exit 3): %s and %s are written, and '
                                              % (fw.DEFAULT_CONFIG_PATH, unit))


def test_an_old_unit_that_cannot_be_read_is_not_put_back(tmp_path, capsys, monkeypatch):
    # what it held is not known: it is replaced, as a rename needs no read access, and stays replaced
    unit, old, args = over_a_174_unit(tmp_path)
    real_open = open

    def refused_for_the_unit(path, *a, **kw):
        if str(path) == str(unit):
            raise PermissionError(errno.EACCES, 'Permission denied', str(path))
        return real_open(path, *a, **kw)

    monkeypatch.setattr(fw, 'open', refused_for_the_unit, raising=False)
    systemctl = Systemctl(str(unit), lambda cmd: 3 if enabling(cmd) else 0)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == 3
    assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable'] and unit.read_text() != old
    assert '%s and %s are written (the old unit is not put back: it cannot be read), and' % (fw.DEFAULT_CONFIG_PATH, unit) \
        in capsys.readouterr().err


@pytest.mark.parametrize('failing, refused', [('enable', 'rename'), ('enable', 'reload'), ('restart', 'rename'),
                                              ('restart', 'reload'), ('restart', 'start')])
def test_a_put_back_that_is_refused_says_so_and_what_to_run(tmp_path, capsys, monkeypatch, failing, refused):
    unit, old, args = over_a_174_unit(tmp_path)
    renames = []
    real_replace = os.replace

    def replace(src, dst):
        if dst == str(unit):
            renames.append(dst)
            if refused == 'rename' and len(renames) == 2:
                raise OSError(errno.ENOSPC, 'No space left on device')
        return real_replace(src, dst)

    monkeypatch.setattr(fw.os, 'replace', replace)
    counts = {}

    def fails(cmd):
        counts[cmd[0]] = counts.get(cmd[0], 0) + 1
        if cmd[0] == failing:
            return 3 if failing == 'enable' else 6
        if cmd[0] == 'start':
            return 5 if counts['start'] == 1 else 4
        if cmd[0] == 'daemon-reload' and counts['daemon-reload'] == 2 and refused == 'reload':
            return 7
        return 0

    systemctl = Systemctl(str(unit), fails)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit.parent), command=['/bin/sh'],
                              systemctl=systemctl) == (3 if failing == 'enable' else 6)
    assert len(renames) == 2 and [name for name in os.listdir(str(unit.parent))] == [unit.name]
    assert (unit.read_text() == old) == (refused != 'rename')
    verbs = ['daemon-reload', 'is-active', 'enable'] + (['restart', 'start'] if failing == 'restart' else [])
    if refused != 'rename':
        verbs.append('daemon-reload')
    if refused == 'start':
        verbs.append('start')
    assert systemctl.verbs() == verbs
    conf, name = fw.DEFAULT_CONFIG_PATH, 'firewatcher.service'
    files = {'rename': '%s and %s are written (the old unit cannot be put back: [Errno 28] No space left on device)'
                       % (conf, unit),
             'reload': '%s is written, %s is put back as it was %s but not loaded (systemctl daemon-reload exited 7)'
                       % (conf, unit, PUT_BACK),
             'start': '%s is written, %s is put back as it was %s' % (conf, unit, PUT_BACK)}[refused]
    if failing == 'enable':
        expected = ('systemctl enable --now failed (exit 3): %s, and %s still runs with the settings it started with. When '
                    'what stopped it is fixed, run the same command again%s\n'
                    % (files, name, ', or: systemctl enable --now -- %s && systemctl restart -- %s' % (name, name)
                       if refused == 'rename' else ''))
    else:
        # where the old unit is back, the line also says what to run once what stopped it is fixed
        expected = ('systemctl restart failed (exit 6), and %s is stopped (systemctl start exited 5%s): %s; start it with: '
                    '%ssystemctl reset-failed -- %s, then systemctl start -- %s%s\n'
                    % (name, ', then 4 with the old unit' if refused == 'start' else '', files,
                       'systemctl daemon-reload, then ' if refused == 'reload' else '', name, name,
                       '; when what stopped it is fixed, run the same command again' if refused != 'rename' else ''))
    assert capsys.readouterr().err == expected


@pytest.mark.parametrize('text', [
    'ExecStart=/usr/bin/firewatcher --config /etc/firewatcher/firewatcher.conf',
    'ExecStart="/opt/my tools/firewatcher" --config "/etc/fw dir/a \\"b\\" 100%%.conf"',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw/$$HOME.conf',
    '[Unit]\nDescription=x\n\n[Service]\nExecStart=/usr/bin/firewatcher --config /etc/fw.conf\nExecReload=/bin/kill -HUP '
    '$MAINPID\n# ExecStart=/usr/bin/firewatcher -t 60 --config /etc/fw.conf\n',
    # the line itself, as the 1.74 tag printed it (--print-unit with a program and a config whose names have a space, quotes,
    # a percent sign, a dollar sign and a backslash), so that a change to how this version quotes cannot move the test with it
    r'ExecStart="/tmp/my tools/firewatcher" --config "/tmp/etc/fw dir/q\"c\" 100%% $$x \\ d.conf"',
    # 1.78: the interpreter (a program whose base name starts with python) and the file it runs, one word that is no flag
    'ExecStart=/usr/local/bin/python3.11 /usr/local/bin/firewatcher --config /etc/firewatcher/firewatcher.conf',
    'ExecStart=/usr/bin/python3 "/opt/a dir/fire$$watch%%1" --config /etc/fw.conf',
    'ExecStart="/opt/my tools/python3.11" /opt/clone/firewatcher.py --config /etc/fw.conf',
    r'ExecStart="/opt/my \"py\" 100%% $dir/python3" /opt/clone/firewatcher.py --config /etc/fw.conf',
    'ExecStart=/opt/venv/bin/python /opt/clone/firewatcher.py --config /etc/fw.conf',
    # the other interpreter names the rule knows: PyPy, and EL8's platform-python (1.77 put these back, as a program
    # with --config alone, and 1.78 writes the file after them)
    'ExecStart=/usr/bin/pypy3 /opt/clone/firewatcher.py --config /etc/fw.conf',
    'ExecStart=/usr/libexec/platform-python3.6 /opt/clone/firewatcher.py --config /etc/fw.conf',
    'ExecStart="/opt/my tools/pypy3.10" /opt/clone/firewatcher.py --config /etc/fw.conf',
    'ExecStart="/opt/my tools/platform-python" /opt/clone/firewatcher.py --config /etc/fw.conf',
], ids=['bare', 'quoted', 'dollar', 'commented-out', 'as-1.74-wrote-it', 'interpreter-and-file', 'quoted-file',
        'quoted-interpreter-with-a-space', 'quoted-interpreter-with-quotes', 'venv-python', 'pypy', 'platform-python',
        'quoted-pypy', 'quoted-platform-python'])
def test_a_unit_whose_exec_start_names_only_the_config_is_one_to_put_back(text):
    assert fw._names_only_config(text.encode('utf-8'))


@pytest.mark.parametrize('text', [
    OLD_UNIT,
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf -t 60',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf --ntfy-url https://ntfy.example/topic',
    'ExecStart=/usr/bin/firewatcher -t 60 --config /etc/fw.conf',
    'ExecStart=/usr/bin/firewatcher /etc/firewatcher/patterns.d',
    'ExecStart=/usr/bin/firewatcher --config=/etc/fw.conf',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf ',
    'ExecStart=/usr/bin/firewatcher  --config /etc/fw.conf',
    ' ExecStart=/usr/bin/firewatcher --config /etc/fw.conf',
    'ExecStart = /usr/bin/firewatcher --config /etc/fw.conf',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf\r\n',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf \\\n  --ntfy-url https://ntfy.example/topic',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf\\\n--ntfy-url=https://ntfy.example/topic',
    'ExecStart=/usr/bin/firewatcher --config "/etc/fw.conf" "-t" "60"',
    'ExecStart=/usr/bin/firewatcher --config "/etc/fw.conf --ntfy-url x',
    "ExecStart=/usr/bin/firewatcher --config '/etc/fw.conf' -t 60",
    'ExecStart=\nExecStart=/usr/bin/firewatcher --config /etc/fw.conf',
    'ExecStartPre=/usr/bin/firewatcher --ntfy-url https://ntfy.example/topic\n'
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf',
    # systemd runs the last: an empty ExecStart= empties the list before it
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf\nExecStart=\nExecStart=/usr/bin/firewatcher -t 60 /etc/p.d',
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf\nExecStartPost=/usr/bin/firewatcher -t 60 /etc/p.d',
    # systemd takes an indented line as a line: two ExecStart lines, which a service of Type=simple refuses
    'ExecStart=/usr/bin/firewatcher --config /etc/fw.conf\n  ExecStart=/usr/bin/firewatcher -t 60 /etc/p.d',
    # a quote is no part of a word that does not start with one: systemd reads an open quote
    "ExecStart=/usr/bin/firewatcher --config /etc/a'b.conf",
    'ExecStart=/usr/bin/firewatcher --config /etc/a"b.conf',
    '[Service]\nType=simple\n',
    '',
    # the word before --config is a flag (bare, quoted, or with its value after =), or there are two words before it, or
    # anything after the path, as 1.73 and hand-written units have them
    'ExecStart=/usr/bin/firewatcher --ntfy-url=https://ntfy.example/topic --config /etc/fw.conf',
    'ExecStart=/usr/bin/firewatcher "-t" --config /etc/fw.conf',
    'ExecStart=/usr/bin/firewatcher -v --config /etc/fw.conf',
    'ExecStart=/usr/bin/python3 /opt/fw /etc/p.d --config /etc/fw.conf',
    'ExecStart=/usr/bin/python3 /opt/fw --config /etc/fw.conf -t 60',
    # no program (1.78 as first built printed this where Python could not tell its own path, which systemd rejects at load),
    # or an empty file or config word
    'ExecStart="" /opt/clone/firewatcher.py --config /etc/fw.conf',
    'ExecStart="" --config /etc/fw.conf',
    'ExecStart=/usr/bin/python3 "" --config /etc/fw.conf',
    'ExecStart=/usr/bin/python3 /opt/fw --config ""',
    # a word of its own after a program that is no interpreter: a hand-written unit, whose word is the patterns setting
    # (it replaces the config's), not the file 1.78 has an interpreter run
    'ExecStart=/usr/bin/firewatcher /etc/firewatcher/patterns.d --config /etc/fw.conf',
    'ExecStart="/opt/my tools/firewatcher" /etc/firewatcher/patterns.d --config /etc/fw.conf',
    # python in the folder's name, not the program's
    'ExecStart=/opt/python3/firewatcher /etc/firewatcher/patterns.d --config /etc/fw.conf',
    'ExecStart="/opt/python3/my tools/firewatcher" /etc/firewatcher/patterns.d --config /etc/fw.conf',
    # a flag between an interpreter and --config (bare, quoted, or with its value after =) is a setting, as for any program:
    # put back, it would bring the URL onto a line every local user reads
    'ExecStart=/usr/bin/python3 --ntfy-url=https://ntfy.example/topic --config /etc/fw.conf',
    'ExecStart="/usr/bin/python3" "-t" --config /etc/fw.conf',
    'ExecStart=/usr/bin/pypy3 --ntfy-url=https://ntfy.example/topic --config /etc/fw.conf',
    'ExecStart=/usr/libexec/platform-python3.6 -t 60 --config /etc/fw.conf',
    # a bare ; word ends the command in systemd, and _quote_unit_arg never writes one (it quotes it): a hand-written line
    'ExecStart=; --config /etc/fw.conf',
    'ExecStart=/usr/bin/python3 ; --config /etc/fw.conf',
    'ExecStart=/usr/bin/firewatcher --config ;',
], ids=['1.73', 'a-flag-after', 'the-topic-after', 'a-flag-before', 'no-config', 'config-equals', 'trailing-space',
        'two-spaces', 'indented', 'spaced-equals', 'windows-line-ends', 'continued', 'continued-in-a-word', 'quoted-flags',
        'open-quote', 'single-quotes', 'two-exec-starts', 'exec-start-pre', 'emptied-and-set-again', 'exec-start-post',
        'indented-second-exec-start', 'single-quote-in-a-word', 'double-quote-in-a-word', 'no-exec-start', 'empty',
        'flag-equals-before', 'quoted-flag-before', 'lone-flag-before', 'two-words-before', 'interpreter-and-a-flag-after',
        'empty-program-and-file', 'empty-program', 'empty-file', 'empty-config', 'a-word-before-a-program-that-is-no-interpreter',
        'a-word-before-a-quoted-program-that-is-no-interpreter', 'python-in-the-folder', 'python-in-the-quoted-folder',
        'python-and-a-flag-equals', 'python-and-a-quoted-flag', 'pypy-and-a-flag', 'platform-python-and-a-flag',
        'a-lone-semicolon-for-the-program', 'a-lone-semicolon-for-the-file', 'a-lone-semicolon-for-the-config'])
def test_a_unit_whose_exec_start_names_more_than_the_config_is_not(text):
    assert not fw._names_only_config(text.encode('utf-8'))


def test_a_unit_that_is_not_utf8_is_not_one_to_put_back():
    assert not fw._names_only_config(b'ExecStart=/usr/bin/firewatcher --config /etc/fw\xff.conf')


def test_every_unit_this_version_writes_is_one_to_put_back(tmp_path):
    # the next install's put-back reads what this one wrote
    for path in (str(tmp_path / 'fw.conf'), str(tmp_path / 'a b "c" 100% $x \\ d.conf')):
        with open(path, 'w') as config:
            config.write('[watch]\npatterns = %s\n' % P)
        # (the interpreter names the rule knows: python*, pypy*, platform-python*, as sys.executable or the kernel's
        # link gives it; and a word that is only a ;, which is quoted)
        for command in (['/usr/local/bin/firewatcher'], ['/opt/my "fw" 100% $dir/firewatcher'], [';'],
                        ['/usr/local/bin/python3.11', '/opt/my "fw" 100% $dir/-firewatcher'],
                        ['/opt/my "py" 100% $dir/python3', '/usr/local/bin/firewatcher'],
                        ['/usr/bin/pypy3', '/opt/clone/firewatcher.py'],
                        ['/opt/my "py" 100% $dir/pypy3.10', '/opt/clone/firewatcher.py'],
                        ['/usr/libexec/platform-python3.6', '/opt/clone/firewatcher.py'],
                        ['/opt/my "py" 100% $dir/platform-python', '/opt/clone/firewatcher.py'],
                        ['/usr/bin/python3', ';']):
            text = fw.render_unit_file(parse_cli(['--print-unit', '--config', path]), command=command)
            assert fw._names_only_config(text.encode('utf-8')), text
            # and its ExecStart is read back as these words
            assert exec_start_words(text) == command + ['--config', path]


@pytest.mark.parametrize('failing', ['enable', 'daemon-reload'])
def test_a_failed_step_before_the_restart_starts_nothing(tmp_path, capsys, failing):
    # only a restart stops a service; the old process of an install that failed earlier is running still
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text(OLD_UNIT)
    systemctl = Systemctl(str(unit_dir / 'firewatcher.service'), lambda cmd: 6 if failing in cmd else 0)
    assert fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                              unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl) == 6
    assert 'start' not in systemctl.verbs() and 'restart' not in systemctl.verbs()


def test_no_enable_says_a_running_unit_needs_a_restart(tmp_path, capsys):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    for there in (False, True):  # the unit is there for the second install
        if there:
            (unit_dir / 'firewatcher.service').write_text(OLD_UNIT)
        systemctl = Systemctl(str(unit_dir / 'firewatcher.service'))
        assert fw.install_service(parse_cli(['--install-service', '--no-enable', str(tmp_path / 'p.d')]),
                                  systemd_available=True, unit_dir=str(unit_dir), command=['/bin/sh'],
                                  systemctl=systemctl) == 0
        assert systemctl.verbs() == ['daemon-reload']
        assert ('keeps its old settings until it restarts: systemctl restart -- firewatcher.service'
                in capsys.readouterr().out) == there


@pytest.mark.parametrize('cannot_run', ['daemon-reload', 'enable'])
def test_a_systemctl_that_cannot_be_run_ends_the_install_like_one_that_fails(tmp_path, capsys, cannot_run):
    # 1.69 as built: a traceback
    unit_dir = tmp_path / 'system'
    gone = FileNotFoundError(errno.ENOENT, 'No such file or directory', 'systemctl')
    systemctl = Systemctl(str(unit_dir / 'firewatcher.service'), lambda cmd: gone if cannot_run in cmd else 0)
    rc = fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                            unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl)
    assert rc == 1
    assert os.path.isfile(fw.DEFAULT_CONFIG_PATH) and os.listdir(str(unit_dir)) == ['firewatcher.service']
    err = capsys.readouterr().err
    assert 'cannot run systemctl' in err and 'failed (exit 1)' in err and 'Traceback' not in err


def test_a_systemctl_that_is_not_installed_is_an_exit_status_not_a_traceback(monkeypatch, capsys):
    def missing(cmd, **kwargs):
        raise FileNotFoundError(errno.ENOENT, 'No such file or directory', 'systemctl')

    monkeypatch.setattr(fw.subprocess, 'run', missing)
    assert fw._run_systemctl(None, 'daemon-reload').returncode == 1
    assert 'cannot run systemctl' in capsys.readouterr().err


@pytest.mark.parametrize('existing', [False, True])
def test_a_unit_that_fills_the_disk_leaves_no_half_written_unit(tmp_path, capsys, existing):
    # a real partial write: the first bytes land, then EFBIG. The unit is written beside its place and renamed there, so
    # the old one is whole (1.74 wrote over it, then put it back), and nothing is left beside it.
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit_path = unit_dir / 'firewatcher.service'
    if existing:
        unit_path.write_text(OLD_UNIT)
    patterns = tmp_path / 'p.txt'
    patterns.write_text('HIT\n')
    with open(fw.DEFAULT_CONFIG_PATH, 'w') as config:
        config.write('[watch]\npatterns = %s\n' % patterns)
    with file_size_limit(len(OLD_UNIT) + 10):
        rc = fw.install_service(parse_cli(['--install-service', '--no-enable', str(patterns)]), systemd_available=True,
                                unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=ok_systemctl)
    assert rc == 1
    assert (unit_path.read_text() == OLD_UNIT) if existing else not unit_path.exists()
    assert os.listdir(str(unit_dir)) == (['firewatcher.service'] if existing else [])
    err = capsys.readouterr().err
    assert err.startswith('cannot write unit %s: ' % unit_path) and err.count('\n') == 1
    assert err.endswith('%s holds the settings: run the same command again once the unit can be written\n'
                        % fw.DEFAULT_CONFIG_PATH)


def test_a_config_that_fills_the_disk_leaves_no_partial_config(tmp_path, capsys):
    # 1.69 as built: one os.write, whose short count went unnoticed, and a partial file kept when it failed
    path = tmp_path / 'etc' / 'firewatcher.conf'
    with file_size_limit(100):
        with pytest.raises(OSError) as raised:
            fw.write_config_file(str(path), '[watch]\n' + 'x = %s\n' % ('y' * 500))
    assert raised.value.errno == errno.EFBIG
    assert not path.exists()
    patterns = tmp_path / 'p.txt'
    patterns.write_text('HIT\n')
    with file_size_limit(100):
        rc = fw.install_service(parse_cli(['--install-service', str(patterns)]), systemd_available=True,
                                unit_dir=str(tmp_path / 'system'), command=['/bin/sh'], systemctl=ok_systemctl)
    assert rc == 1 and not os.path.exists(fw.DEFAULT_CONFIG_PATH)
    assert 'cannot write config' in capsys.readouterr().err


@contextlib.contextmanager
def mounted_alone(monkeypatch, tmp_path, unit, really):
    """The file at unit, holding OLD_UNIT, mounted on its own as a container's bind mount of one file is: rename(2) over it
    gives EBUSY. Really bind-mounted where this process can mount (it takes root and CAP_SYS_ADMIN, which a container has
    with --cap-add SYS_ADMIN), else rename over it is made to give the error."""
    if not really:
        unit.write_text(OLD_UNIT)
        real_replace = os.replace

        def replace(src, dst):
            if dst == str(unit):
                raise OSError(errno.EBUSY, 'Device or resource busy', src, dst)
            return real_replace(src, dst)

        monkeypatch.setattr(fw.os, 'replace', replace)
        yield
        return
    source = tmp_path / 'mounted.service'
    source.write_text(OLD_UNIT)
    unit.write_text('')  # the mount point is a file
    try:
        mount = subprocess.run(['mount', '--bind', str(source), str(unit)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        pytest.skip('no mount command here: %s' % exc)
    if mount.returncode:
        pytest.skip('this process cannot bind-mount a file: %s' % mount.stderr.decode('utf-8', 'replace').strip())
    try:
        yield
    finally:
        subprocess.run(['umount', str(unit)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)


@pytest.mark.parametrize('really', [False, True], ids=['rename-gives-EBUSY', 'bind-mount'])
def test_a_unit_mounted_on_its_own_stops_the_install_with_a_remedy_and_the_same_command_finishes_after_it(
        tmp_path, capsys, monkeypatch, really):
    # a unit file bind-mounted alone into a container: rename(2) over it gives EBUSY. The config, written first, keeps the
    # settings given; the old unit is whole, nothing is beside it. The line names what to do by hand, and once the unit
    # holds the text by hand, the same command goes on to the systemctl steps (1.75 as built wrote the unit every time, and
    # so ended in the same error however the unit was made right).
    monkeypatch.setattr(fw, 'resolve_command', lambda: ['/bin/sh'])
    unit_dir = tmp_path / 'units'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    argv = ['--ntfy-url', 'https://ntfy.example/secret-topic']
    with mounted_alone(monkeypatch, tmp_path, unit, really):
        old = stamp(unit)
        systemctl = Systemctl(str(unit))
        rc, _text = install_over(conf, argv, unit_dir, systemctl=systemctl)
        assert rc == 1 and systemctl.calls == [] and stamp(unit) == old and os.listdir(str(unit_dir)) == ['firewatcher.service']
        assert 'secret-topic' in conf.read_text() and conf.stat().st_mode & 0o777 == 0o600
        err = capsys.readouterr().err
        assert err.count('\n') == 1 and err.startswith('cannot write unit %s: [Errno 16] Device or resource busy' % unit)
        assert err.endswith('; %s holds the settings. A file mounted on its own cannot be replaced: put the text --print-unit '
                            'prints (with the same flags) into it by hand, then run the same command again\n'
                            % conf) and 'secret-topic' not in err
        # by hand: the text --print-unit prints, put into the file where it is mounted
        assert fw.main(['--print-unit', '--config', str(conf)] + argv) == 0
        printed = capsys.readouterr().out
        unit.write_text(printed)
        config = aged_stamp(conf)
        systemctl = Systemctl(str(unit))
        rc, text = install_over(conf, argv, unit_dir, systemctl=systemctl)
        assert rc == 0 and text == printed
        assert systemctl.verbs() == ['daemon-reload', 'is-active', 'enable', 'restart'] and stamp(conf) == config
        captured = capsys.readouterr()
        assert captured.err == '' and 'Wrote %s' % unit not in captured.out and 'Enabled and restarted' in captured.out


def test_a_unit_folder_that_cannot_be_made_leaves_the_new_config_and_the_same_command_finishes_the_install(tmp_path, capsys):
    blocker = tmp_path / 'system'
    blocker.write_text('')  # a file where the unit folder should be
    argv = ['--install-service', '-t', '45', str(tmp_path / 'p.d')]
    rc = fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(blocker), systemctl=ok_systemctl,
                            command=['/bin/sh'])
    assert rc == 1
    err = capsys.readouterr().err
    assert err.startswith('cannot write unit %s: ' % (blocker / 'firewatcher.service')) and 'Traceback' not in err
    config = aged_stamp(fw.DEFAULT_CONFIG_PATH)
    assert b'capture_time = 45' in config[3] and config[2] & 0o777 == 0o600
    blocker.unlink()
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(blocker), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    assert stamp(fw.DEFAULT_CONFIG_PATH) == config and (blocker / 'firewatcher.service').is_file()


def test_seed_skips_missing_pattern_file(tmp_path, capsys):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    missing = tmp_path / 'patterns.txt'
    # --no-enable starts nothing, so a file that is not there yet is a warning, and the install goes on
    parsed = parse_cli(['--install-service', '--no-enable', str(missing)])
    rc = fw.install_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=ok_systemctl,
        command=['/bin/sh'],
    )
    err = capsys.readouterr().err
    assert rc == 0 and (unit_dir / 'firewatcher.service').exists()
    assert err == "Warning: No usable patterns in ['%s']: the service would exit at start until the files are there\n" % missing
    # no folder is made for a file
    assert not missing.exists()


def test_looks_like_pattern_dir(tmp_path):
    f = tmp_path / 'p.txt'
    f.write_text('x\n')
    assert fw._looks_like_pattern_dir(str(f)) is False
    # a file named with a slash after it is still that file (1.74 took it for a folder to make, and the install ended in a
    # FileExistsError traceback)
    assert fw._looks_like_pattern_dir(str(f) + '/') is False and fw._looks_like_pattern_dir(str(f) + '//') is False
    d = tmp_path / 'patterns.d'
    d.mkdir()
    assert fw._looks_like_pattern_dir(str(d)) is True
    assert fw._looks_like_pattern_dir(str(d) + '/') is True
    assert fw._looks_like_pattern_dir(str(tmp_path / 'future.d')) is True
    assert fw._looks_like_pattern_dir(str(tmp_path / 'future') + '/') is True
    assert fw._looks_like_pattern_dir('/') is True


def test_uninstall_service_removes_unit_leaves_patterns(tmp_path, capsys):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    unit.write_text('[Service]\n')
    patterns = tmp_path / 'patterns.d'
    patterns.mkdir()
    (patterns / 'custom.txt').write_text('keep\n')
    calls = []
    parsed = parse_cli(['--uninstall-service'])
    rc = fw.uninstall_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=systemctl_recorder(calls),
    )
    assert rc == 0
    assert not unit.exists()
    assert (patterns / 'custom.txt').read_text() == 'keep\n'
    assert any('disable' in cmd for cmd in calls)
    assert any('daemon-reload' in cmd for cmd in calls)
    assert 'left in place' in capsys.readouterr().out


def test_uninstall_service_missing_unit_still_reloads(tmp_path):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    calls = []
    parsed = parse_cli(['--uninstall-service', '--unit-name', 'gone'])
    rc = fw.uninstall_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=systemctl_recorder(calls),
    )
    assert rc == 0
    assert any('daemon-reload' in cmd for cmd in calls)


def test_uninstall_service_reload_failure(tmp_path):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text('x')
    parsed = parse_cli(['--uninstall-service'])
    rc = fw.uninstall_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=systemctl_recorder([], returncode=4),
    )
    assert rc == 4


def test_systemd_is_available(monkeypatch, tmp_path):
    monkeypatch.setattr(fw, 'SYSTEMD_RUNTIME_DIR', str(tmp_path))
    assert fw.systemd_is_available() is True
    monkeypatch.setattr(fw, 'SYSTEMD_RUNTIME_DIR', str(tmp_path / 'missing'))
    assert fw.systemd_is_available() is False


def test_run_systemctl_defaults_to_subprocess(monkeypatch):
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        class R:
            returncode = 0
        return R()

    monkeypatch.setattr(fw.subprocess, 'run', fake_run)
    result = fw._run_systemctl(None, 'daemon-reload')
    assert seen == [['systemctl', 'daemon-reload']]
    assert result.returncode == 0


def test_install_service_probes_systemd_when_unspecified(monkeypatch):
    monkeypatch.setattr(fw, 'systemd_is_available', lambda: False)
    parsed = parse_cli(['--install-service', P])
    assert fw.install_service(parsed) == 1


def test_uninstall_service_probes_systemd_when_unspecified(monkeypatch):
    monkeypatch.setattr(fw, 'systemd_is_available', lambda: False)
    parsed = parse_cli(['--uninstall-service'])
    assert fw.uninstall_service(parsed) == 1


def test_install_service_default_unit_dir(tmp_path, monkeypatch):
    unit_dir = tmp_path / 'system'
    monkeypatch.setattr(fw, 'SYSTEMD_UNIT_DIR', str(unit_dir))
    parsed = parse_cli(['--install-service', '--no-enable', str(tmp_path / 'p.d')])
    rc = fw.install_service(
        parsed,
        systemd_available=True,
        systemctl=ok_systemctl,
        command=['/bin/sh'],
    )
    assert rc == 0
    assert (unit_dir / 'firewatcher.service').is_file()


def test_uninstall_service_default_unit_dir(tmp_path, monkeypatch):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text('[Service]\n')
    monkeypatch.setattr(fw, 'SYSTEMD_UNIT_DIR', str(unit_dir))
    parsed = parse_cli(['--uninstall-service'])
    rc = fw.uninstall_service(parsed, systemd_available=True, systemctl=ok_systemctl)
    assert rc == 0
    assert not (unit_dir / 'firewatcher.service').exists()


def test_uninstall_disable_failure_still_removes_unit(tmp_path, capsys):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    unit.write_text('[Service]\n')

    def rc_for(cmd):
        return 5 if 'disable' in cmd else 0

    parsed = parse_cli(['--uninstall-service'])
    rc = fw.uninstall_service(
        parsed,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=systemctl_recorder([], returncode=rc_for),
    )
    assert rc == 0
    assert not unit.exists()
    assert 'exited 5' in capsys.readouterr().err


def test_unit_filename_none_and_whitespace():
    assert fw.unit_filename(None) == 'firewatcher.service'
    # a blank name means the default, as an empty one does
    assert fw.unit_filename('   ') == 'firewatcher.service'
    assert fw.unit_filename('fw@a:b_c-1.d') == 'fw@a:b_c-1.d.service'


def test_the_unit_name_check_accepts_and_refuses_what_systemd_257_does():
    for good in ('firewatcher.service', 'fw@a:b_c-1.d.service', 'fw-2.service', 'fw@a@b.service', '-fw.service',
                 'x' * 247 + '.service'):
        fw._check_new_unit_name(good)
    for bad in ('fw\u00e9.service', 'my fw.service', '@fw.service', 'fw@.service', 'x' * 248 + '.service'):
        with pytest.raises(ValueError):
            fw._check_new_unit_name(bad)


def test_a_refused_unit_name_leaves_nothing_behind(tmp_path, monkeypatch, capsys):
    # The default config path does not exist yet, so the install would write one: a refusal must come first.
    root = tmp_path / 'root'
    root.mkdir()
    monkeypatch.setattr(fw, 'DEFAULT_PATTERNS_DIR', str(root / 'patterns.d'))
    monkeypatch.setattr(fw, 'DEFAULT_CONFIG_PATH', str(root / 'etc' / 'firewatcher.conf'))
    for name in ('sub/fw', 'fw\u00e9', 'my fw', '@fw', 'fw@', 'x' * 248):
        args = parse_cli(['--install-service', '-o', str(root / 'out'), '--unit-name=' + name])
        assert fw.install_service(args, systemd_available=True, unit_dir=str(root / 'units'),
                                  systemctl=ok_systemctl, command=['/bin/sh']) == 2, name
        assert os.listdir(str(root)) == [], name
        assert 'unit name must be' in capsys.readouterr().err
    monkeypatch.setattr(fw, 'systemd_is_available', lambda: True)
    assert fw.main(['--install-service', '-o', str(root / 'out'), '--unit-name', 'a/b']) == 2
    assert 'Traceback' not in capsys.readouterr().err and os.listdir(str(root)) == []


def test_unit_names_reach_systemctl_after_a_double_dash(tmp_path):
    # A name starting with '-' (which systemd loads) is a name to systemctl, not an option.
    calls = []
    args = parse_cli(['--install-service', '-o', str(tmp_path / 'out'), '--unit-name=-fw', str(tmp_path / 'p.d')])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=systemctl_recorder(calls), command=['/bin/sh']) == 0
    assert ('enable', '--now', '--', '-fw.service') in calls
    del calls[:]
    args = parse_cli(['--uninstall-service', '--unit-name=-fw'])
    assert fw.uninstall_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'),
                                systemctl=systemctl_recorder(calls)) == 0
    assert ('disable', '--now', '--', '-fw.service') in calls


def test_uninstall_still_removes_a_unit_an_older_firewatcher_named_freely(tmp_path):
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit = unit_dir / 'my fw.service'
    unit.write_text('[Service]\n')
    parsed = parse_cli(['--uninstall-service', '--unit-name', 'my fw'])
    assert fw.uninstall_service(parsed, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl_recorder([])) == 0
    assert not unit.exists()
    # a path is refused there too, without a traceback
    parsed = parse_cli(['--uninstall-service', '--unit-name', '../fw'])
    assert fw.uninstall_service(parsed, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl_recorder([])) == 2


def test_render_unit_resolves_the_command_when_omitted(monkeypatch):
    monkeypatch.setattr(fw, 'resolve_command', lambda: ['/opt/bin/firewatcher'])
    unit = fw.render_unit_file(parse_cli(['--print-unit', P]))
    assert 'ExecStart=/opt/bin/firewatcher' in unit


def exec_start_line(unit):
    return next(line for line in unit.splitlines() if line.startswith('ExecStart='))


# --- the settings given, written into an existing config ---

def test_the_settings_given_go_into_the_config_and_the_service_reads_what_they_gave(tmp_path):
    conf = tmp_path / 'fw.conf'
    before = ('# my config\n[watch]\npatterns = ' + P + '\ncapture_time = 10\n\n[llm]\n# off for now\n'
              'enabled = false\n\n[notify]\nenabled = false\n')
    conf.write_text(before)
    os.chmod(str(conf), 0o600)
    flags = ['-t', '15', '--capture-time-max', '600', '--fallback-folder', '', '--always-notify', P,
             '--always-notify', Q, '--ntfy-url', 'https://ntfy.example/private-topic', '--notify']
    # what 1.73's unit ran: the old config with the flags on the command line
    as_flags = fw.resolve_settings(parse_cli(['--config', str(conf)] + flags), environ={})
    rc, unit = install_over(conf, flags, tmp_path / 'units')
    assert rc == 0
    assert exec_start_words(unit) == ['/bin/sh', '--config', str(conf)] and 'private-topic' not in unit
    assert conf.read_text() == (
        '# my config\n[watch]\npatterns = ' + P + '\ncapture_time = 15\ncapture_time_max = 600\nfallback_folder = \n'
        '\n[llm]\n# off for now\nenabled = false\n'
        '\n[notify]\nenabled = true\nntfy_url = https://ntfy.example/private-topic\nalways_notify = ' + P + '\n\t' + Q + '\n')
    assert os.stat(str(conf)).st_mode & 0o777 == 0o600
    resolved = service_settings(unit)
    for attr in ('capture_time', 'capture_time_max', 'fallback_folder', 'always_notify', 'ntfy_url', 'notify_enabled',
                 'pattern_file'):
        assert getattr(resolved, attr) == getattr(as_flags, attr), attr


def test_every_setting_flag_has_a_config_key():
    # an install writes each setting flag into the config by this table
    attrs = [{'llm': 'llm_enabled', 'notify': 'notify_enabled'}.get(dest, dest) for dest, _flag in fw._SETTING_FLAGS]
    assert set(attrs + ['always_notify', 'pattern_file']) <= set(fw._KIND)


# the setting each flag in every_flag() sets, listed here and not taken from the table the install goes by
SETTING_ATTRS = (
    'log_file', 'capture_time', 'capture_time_max', 'output_folder', 'fallback_folder', 'tail_lines', 'filter_only',
    'compress_after_months', 'capture_line_count_max', 'buffer_max_mb', 'min_free_percent', 'purge_interval',
    'position_file', 'resume_max', 'delete_after_months', 'llm_enabled', 'llm_base_url', 'llm_model', 'llm_timeout',
    'llm_max_bytes', 'llm_notes', 'notify_enabled', 'ntfy_url', 'ntfy_priority', 'ntfy_timeout', 'always_notify',
    'pattern_file')


def every_flag(root):
    """A value for each setting flag, none of them the default, as the command line gives it."""
    return ['--log-file', '/var/log/other', '-t', '17', '--capture-time-max', '1800', '-o', str(root / 'out'),
            '--fallback-folder', '/srv/fallback', '--tail_lines', '+5', '--filter_only', '--compress-after-months', '4',
            '--capture_line_count_max', '77', '--buffer-max-mb', '3', '--min-free-percent', '2.5%',
            '--purge-interval', '120', '--position-file', '/srv/pos', '--resume-max', '60',
            '--delete-after-months', '9', '--llm', '--llm-base-url', 'http://llm.example/v1', '--llm-model', 'm',
            '--llm-timeout', '9', '--llm-max-bytes', '1000', '--llm-notes', 'what is normal', '--notify',
            '--ntfy-url', 'https://ntfy.example/private-topic', '--ntfy-priority', '5', '--ntfy-timeout', '3',
            '--always-notify', str(root / 'always.d'), str(root / 'watch.d')]


@pytest.mark.parametrize('before', [
    '',
    '[watch]\n',
    # a config with every key set otherwise, laid out as an operator might: keys in another case, ':' for '=',
    # indented keys, a list over several lines, comments between them, and [llm] note for notes
    '# mine\n[watch]\n  Patterns: /etc/a.d\n  \t/etc/b.d\n  # the rest\n  log_file = /x\ncapture_time = 1\n'
    'capture_time_max = 2\noutput_folder = /o\nfallback_folder = /f\ntail_lines = 3\nfilter_only = false\n'
    'compress_after_months = 1\ncapture_line_count_max = 1\nbuffer_max_mb = 1\nmin_free_percent = 1\n'
    'purge_interval = 1\nposition_file = /p\nresume_max = 1\ndelete_after_months = 1\n'
    '[llm]\nenabled = false\nbase_url = http://old.example/v1\nmodel = old\ntimeout = 1\nmax_bytes = 1\nnote = old\n'
    '[notify]\nenabled = false\nntfy_url = https://ntfy.example/old\npriority = 1\ntimeout = 1\nalways_notify = /old\n',
])
def test_every_setting_flag_reaches_the_service_through_the_config(tmp_path, before):
    conf = tmp_path / 'fw.conf'
    conf.write_text(before)
    # an always_notify folder with a pattern in it: the install-time check of one that loads nothing writes a syslog line
    (tmp_path / 'always.d').mkdir()
    (tmp_path / 'always.d' / 'a.txt').write_text('HIT\n')
    flags = every_flag(tmp_path)
    as_flags = fw.resolve_settings(parse_cli(['--config', str(conf)] + flags), environ={})
    # each flag changes its setting: a flag the resolver ignored would be written as what the config says already
    plain = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    for attr in SETTING_ATTRS:
        assert getattr(as_flags, attr) != getattr(plain, attr), attr
    rc, unit = install_over(conf, flags, tmp_path / 'units')
    assert rc == 0
    assert exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    def settings(resolved):  # whether the patterns came from the file is bookkeeping, not a setting
        return dict((key, value) for key, value in vars(resolved).items() if key not in ('raw', 'config_has_patterns', 'config_open'))
    assert settings(service_settings(unit)) == settings(as_flags)
    # and again: nothing left to change, so the file is not written
    stamp = os.stat(str(conf))
    assert install_over(conf, flags, tmp_path / 'units')[0] == 0
    again = os.stat(str(conf))
    assert (again.st_ino, again.st_mtime_ns) == (stamp.st_ino, stamp.st_mtime_ns)


def test_a_key_given_replaces_its_line_in_place_with_its_continuation_lines(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\n    patterns = /a\n    \t/b\n    # between\n    \t/c\n  log_file = /l\n'
                    '[llm]\nNOTES: old\n')
    rc, unit = install_over(conf, ['--llm-notes', 'new note', P, Q], tmp_path / 'units')
    assert rc == 0
    # at the old line's indent, so the less indented line after it is still a key of its own
    assert conf.read_text() == ('[watch]\n    patterns = ' + P + '\n    \t' + Q + '\n    # between\n  log_file = /l\n'
                                '[llm]\nnotes = new note\n')
    resolved = service_settings(unit)
    assert (resolved.pattern_file, resolved.log_file, resolved.llm_notes) == ([P, Q], '/l', 'new note')


def test_a_key_added_to_an_indented_section_is_indented_like_its_keys(tmp_path):
    # at column 0, the indented header after it would be read as part of its value
    conf = tmp_path / 'fw.conf'
    conf.write_text('  [watch]\n  capture_time = 1\n  [llm]\n  model = m\n')
    rc, unit = install_over(conf, [P, Q], tmp_path / 'units')
    assert rc == 0
    assert conf.read_text() == '  [watch]\n  capture_time = 1\n  patterns = ' + P + '\n  \t' + Q + '\n  [llm]\n  model = m\n'
    resolved = service_settings(unit)
    assert (resolved.pattern_file, resolved.capture_time, resolved.llm_model) == ([P, Q], 1, 'm')


def test_a_key_added_after_a_list_goes_after_the_list_s_continuation_lines(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n\t' + Q + '\n\n[llm]\nenabled = false\n')
    rc, unit = install_over(conf, ['-t', '5'], tmp_path / 'units')
    assert rc == 0 and conf.read_text() == '[watch]\npatterns = ' + P + '\n\t' + Q + '\ncapture_time = 5\n\n[llm]\nenabled = false\n'
    assert service_settings(unit).pattern_file == [P, Q]


def test_a_number_goes_into_the_config_as_the_unit_gave_it(tmp_path):
    # '%g', as 1.73's ExecStart and a new config write it
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    rc, unit = install_over(conf, ['--min-free-percent', '1.2345678'], tmp_path / 'units')
    assert rc == 0 and conf.read_text() == '[watch]\npatterns = ' + P + '\nmin_free_percent = 1.23457\n'
    assert service_settings(unit).min_free_percent == 1.23457


@pytest.mark.parametrize('before, after', [
    ('[llm]\nnote = old\n', '[llm]\nnote = \n'),
    ('[llm]\nnotes =\nnote = old\n', '[llm]\nnotes = \nnote = \n'),
])
def test_a_cleared_note_clears_both_spellings(tmp_path, before, after):
    # [llm] note is read when notes is empty: a cleared notes alone would let it through
    conf = tmp_path / 'fw.conf'
    conf.write_text(before)
    rc, unit = install_over(conf, ['--llm-notes', '', P], tmp_path / 'units')
    assert rc == 0 and conf.read_text() == after + '\n[watch]\npatterns = ' + P + '\n'
    assert service_settings(unit).llm_notes == ''


def test_a_note_given_goes_over_the_spelling_the_config_uses(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n[llm]\nnote = old\n')
    rc, unit = install_over(conf, ['--llm-notes=-noisy'], tmp_path / 'units')
    assert rc == 0 and conf.read_text() == '[watch]\npatterns = ' + P + '\n[llm]\nnote = -noisy\n'
    assert service_settings(unit).llm_notes == '-noisy'


def test_an_install_keeps_the_config_mode_and_owner_and_a_symlink(tmp_path):
    etc = tmp_path / 'etc'
    etc.mkdir()
    target = etc / 'real.conf'
    target.write_text('[watch]\npatterns = ' + P + '\n')
    os.chmod(str(target), 0o640)
    link = etc / 'fw.conf'
    link.symlink_to(target)
    before = os.stat(str(target))
    rc, _unit = install_over(link, ['-t', '5'], tmp_path / 'units')
    assert rc == 0
    assert os.path.islink(str(link)) and target.read_text() == '[watch]\npatterns = ' + P + '\ncapture_time = 5\n'
    after = os.stat(str(target))
    assert after.st_mode & 0o7777 == 0o640 and (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert after.st_ino != before.st_ino and sorted(os.listdir(str(etc))) == ['fw.conf', 'real.conf']


def test_the_new_text_is_on_disk_before_it_replaces_the_config_or_the_unit(tmp_path, monkeypatch):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    events = []
    real_fsync, real_replace = fw._fsync_fd, os.replace
    # synced with every byte in the file: a sync before the write would leave the data to the next flush
    monkeypatch.setattr(fw, '_fsync_fd', lambda fd: events.append(('fsync', os.fstat(fd).st_size)) or real_fsync(fd))
    monkeypatch.setattr(fw.os, 'replace', lambda a, b: events.append(('replace', os.stat(a).st_size)) or real_replace(a, b))
    rc, unit = install_over(conf, ['-t', '5'], tmp_path / 'units')
    assert rc == 0
    size = len(('[watch]\npatterns = ' + P + '\ncapture_time = 5\n').encode('utf-8'))
    # the config first, then the unit, each the same way
    assert events == [('fsync', size), ('replace', size)] + [('fsync', len(unit.encode('utf-8'))), ('replace', len(unit.encode('utf-8')))]


def test_a_new_config_is_synced_with_its_text_in_it(tmp_path, monkeypatch):
    # else a crash right after leaves an empty config, which the next install takes for the operator's own
    seen = []
    real_fsync = fw._fsync_fd
    monkeypatch.setattr(fw, '_fsync_fd', lambda fd: seen.append(os.fstat(fd).st_size) or real_fsync(fd))
    text = '[watch]\npatterns = ' + P + '\n'
    fw.write_config_file(str(tmp_path / 'new.conf'), text)
    assert seen == [len(text.encode('utf-8'))]


def test_the_file_beside_the_config_has_one_name_and_a_leftover_of_it_is_removed_first(tmp_path):
    # a kill between the write and the rename leaves the new settings, the topic among them, in it
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    leftover = tmp_path / 'fw.conf.install.tmp'
    leftover.write_text('[notify]\nntfy_url = https://ntfy.example/stale-topic\n')
    os.chmod(str(leftover), 0o666)
    assert install_over(conf, ['-t', '5'], tmp_path / 'units')[0] == 0
    assert not leftover.exists() and [name for name in os.listdir(str(tmp_path)) if 'tmp' in name] == []
    # a link planted at that name is replaced, not written through
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text('keep\n')
    leftover.symlink_to(elsewhere)
    assert install_over(conf, ['-t', '6'], tmp_path / 'units')[0] == 0
    assert elsewhere.read_text() == 'keep\n' and not os.path.lexists(str(leftover))
    assert conf.read_text() == '[watch]\npatterns = ' + P + '\ncapture_time = 6\n'


def test_a_config_that_cannot_be_renamed_over_is_refused_with_what_to_do_and_nothing_is_written(tmp_path, capsys, monkeypatch):
    # a file bind-mounted alone into a container: rename(2) gives EBUSY. It is not written in place: a write that is cut
    # short would leave the settings, the topic among them, truncated.
    conf = tmp_path / 'fw.conf'
    before = b'[watch]\npatterns = ' + P.encode() + b'\n[notify]\nntfy_url = https://ntfy.example/old-topic\n'
    conf.write_bytes(before)
    os.chmod(str(conf), 0o640)
    stamp = os.stat(str(conf))
    real_replace = os.replace

    def replace(src, dst):
        if dst == str(conf):
            raise OSError(errno.EBUSY, 'Device or resource busy', dst)
        return real_replace(src, dst)

    monkeypatch.setattr(fw.os, 'replace', replace)
    rc, unit = install_over(conf, ['-t', '5', '--ntfy-url', 'https://ntfy.example/new-topic'], tmp_path / 'units')
    assert rc == 1 and unit is None
    after = os.stat(str(conf))
    assert conf.read_bytes() == before and (after.st_ino, after.st_mtime_ns, after.st_mode) == (stamp.st_ino, stamp.st_mtime_ns, stamp.st_mode)
    # nothing else of the install: no file beside the config, no unit
    assert [name for name in os.listdir(str(tmp_path)) if name.startswith('fw.conf')] == ['fw.conf']
    assert not (tmp_path / 'units').exists()
    err = capsys.readouterr().err
    assert err.count('cannot write config %s' % conf) == 1 and 'Device or resource busy' in err
    assert 'set the settings in it by hand and install without them' in err
    assert 'topic' not in err and 'Traceback' not in err


def test_the_new_file_that_cannot_be_synced_is_not_renamed_over_the_config(tmp_path, capsys, monkeypatch):
    # the failing sync is the new file's, picked by what it is (a regular file that is not the config's own inode), not by
    # how many syncs came before
    conf = tmp_path / 'fw.conf'
    before = '[watch]\npatterns = ' + P + '\n'
    conf.write_text(before)
    config_inode = os.stat(str(conf)).st_ino
    real_fsync = fw._fsync_fd
    failed = []

    def fsync(fd):
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode) and info.st_ino != config_inode:
            failed.append(info.st_size)
            raise OSError(errno.EIO, 'Input/output error')
        return real_fsync(fd)

    monkeypatch.setattr(fw, '_fsync_fd', fsync)
    rc, unit = install_over(conf, ['-t', '5'], tmp_path / 'units')
    assert rc == 1 and unit is None and failed == [len(('[watch]\npatterns = ' + P + '\ncapture_time = 5\n').encode('utf-8'))]
    assert conf.read_text() == before and not (tmp_path / 'units').exists()
    assert [name for name in os.listdir(str(tmp_path)) if name.startswith('fw.conf')] == ['fw.conf']
    assert 'cannot write config %s' % conf in capsys.readouterr().err


def test_a_file_that_appears_at_the_name_beside_the_config_is_not_written_through(tmp_path, capsys, monkeypatch):
    # the leftover is removed first; a link put there after that is refused, not followed
    conf = tmp_path / 'fw.conf'
    before = '[watch]\npatterns = ' + P + '\n'
    conf.write_text(before)
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text('keep\n')
    real_remove = fw._remove_if_there

    def planted(path):
        real_remove(path)
        os.symlink(str(elsewhere), path)

    monkeypatch.setattr(fw, '_remove_if_there', planted)
    rc, unit = install_over(conf, ['-t', '5'], tmp_path / 'units')
    assert rc == 1 and unit is None and elsewhere.read_text() == 'keep\n' and conf.read_text() == before
    assert 'cannot write config %s' % conf in capsys.readouterr().err


def test_a_config_that_cannot_be_written_says_what_to_do_but_a_new_one_has_no_such_remedy(tmp_path, capsys):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    with file_size_limit(10):
        rc, _unit = install_over(conf, ['-t', '5'], tmp_path / 'units')
    assert rc == 1
    err = capsys.readouterr().err
    assert err.count('cannot write config %s' % conf) == 1
    assert 'set the settings in it by hand and install without them' in err
    with file_size_limit(10):
        rc = fw.install_service(parse_cli(['--install-service', '--no-enable', P]),
                                systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                                command=['/bin/sh'])
    assert rc == 1
    err = capsys.readouterr().err
    assert 'cannot write config %s' % fw.DEFAULT_CONFIG_PATH in err and 'by hand' not in err


def test_a_config_path_that_is_a_dangling_link_is_not_written_through(tmp_path, capsys):
    # the exclusive create refuses a link, as it refuses any name that is taken: nothing appears at the link's target
    target = tmp_path / 'gone.conf'
    link = tmp_path / 'firewatcher.conf'  # the default config path conftest points into tmp_path
    assert fw.DEFAULT_CONFIG_PATH == str(link)
    link.symlink_to(target)
    args = parse_cli(['--install-service', P])
    rc = fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                            command=['/bin/sh'])
    assert rc == 1 and not target.exists() and os.path.islink(str(link))
    assert not (tmp_path / 'units').exists() and 'cannot write config %s' % link in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() != 0,
                    reason="giving a file to another user takes root; as any other user the config is the user's own, "
                           'which a replacement that took the installer\'s owner keeps too, so the test would pass without checking it')
@pytest.mark.parametrize('owner', [(4321, 8765), (0, 8765), (4321, 0)], ids=['user-and-group', 'group-only', 'user-only'])
def test_the_replaced_config_keeps_its_owner(tmp_path, owner):
    # the new file is made by root: where only the group, or only the user, differs from the old file's, that one is set
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    os.chown(str(conf), *owner)
    assert install_over(conf, ['-t', '5'], tmp_path / 'units')[0] == 0
    after = os.stat(str(conf))
    assert (after.st_uid, after.st_gid) == owner and conf.read_text().endswith('capture_time = 5\n')


def test_a_config_that_cannot_be_written_is_left_whole_and_nothing_else_is_written(tmp_path, capsys):
    conf = tmp_path / 'etc' / 'fw.conf'
    conf.parent.mkdir()
    before = '[watch]\npatterns = ' + P + '\n'
    conf.write_text(before)
    with file_size_limit(len(before.encode('utf-8')) + 5):
        rc, unit = install_over(conf, ['--llm-notes', 'a note that does not fit'], tmp_path / 'units')
    assert rc == 1 and unit is None and not (tmp_path / 'units').exists()
    assert conf.read_text() == before and os.listdir(str(conf.parent)) == ['fw.conf']
    assert 'cannot write config %s' % conf in capsys.readouterr().err


@pytest.mark.parametrize('failing', ['daemon-reload', 'enable'])
def test_a_failed_step_after_the_config_was_rewritten_leaves_the_new_text_and_the_same_command_leaves_it_alone(tmp_path, capsys,
                                                                                                              failing):
    (tmp_path / 'etc').mkdir()
    conf = tmp_path / 'etc' / 'fw.conf'
    before = b'# mine\r\n[watch]\r\npatterns = ' + P.encode() + b'\r\n'
    conf.write_bytes(before)
    os.chmod(str(conf), 0o600)
    args = ['--install-service', '--config', str(conf), '--ntfy-url', 'https://ntfy.example/private-topic']
    systemctl = Systemctl(str(tmp_path / 'units' / 'firewatcher.service'), lambda cmd: 4 if failing in cmd else 0)
    assert fw.install_service(parse_cli(args), systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=systemctl,
                              command=['/bin/sh']) == 4
    after = b'# mine\r\n[watch]\r\npatterns = ' + P.encode() + b'\r\n\r\n[notify]\r\nntfy_url = https://ntfy.example/private-topic\r\n'
    assert conf.read_bytes() == after and os.stat(str(conf)).st_mode & 0o777 == 0o600
    assert os.listdir(str(tmp_path / 'etc')) == ['fw.conf']
    config = aged_stamp(conf)
    assert fw.install_service(parse_cli(args), systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    assert stamp(conf) == config


@pytest.mark.parametrize('before, flags, after', [
    # every line ends with CRLF: the lines written do too, the one replaced and the one added, the list's continuation
    # lines and a section added at the end
    (b'[watch]\r\npatterns = ' + P.encode() + b'\r\n', ['-t', '5'], b'[watch]\r\npatterns = ' + P.encode() + b'\r\ncapture_time = 5\r\n'),
    (b'# mine\r\n[watch]\r\npatterns = /a\r\n\t/b\r\ncapture_time = 1\r\n',
     ['-t', '5', P, Q], b'# mine\r\n[watch]\r\npatterns = ' + P.encode() + b'\r\n\t' + Q.encode() + b'\r\ncapture_time = 5\r\n'),
    (b'[watch]\r\npatterns = ' + P.encode() + b'\r\n', ['--llm-notes', 'n'], b'[watch]\r\npatterns = ' + P.encode() + b'\r\n\r\n[llm]\r\nnotes = n\r\n'),
    # not every line: the file is read and written with LF, as a file with no line end at all is
    (b'[watch]\r\npatterns = ' + P.encode() + b'\ncapture_time = 1\r\n', ['-t', '5'], b'[watch]\npatterns = ' + P.encode() + b'\ncapture_time = 5\n'),
    (b'[watch]\npatterns = ' + P.encode() + b'', ['-t', '5'], b'[watch]\npatterns = ' + P.encode() + b'\ncapture_time = 5\n'),
    (b'[watch]', ['-t', '5', P], b'[watch]\npatterns = ' + P.encode() + b'\ncapture_time = 5\n'),
    (b'', ['-t', '5', P], b'[watch]\npatterns = ' + P.encode() + b'\ncapture_time = 5\n'),
], ids=['CRLF: a line added', 'CRLF: a list and a line replaced', 'CRLF: a section added', 'mixed line ends: LF',
        'LF, the last line unended', 'a section header alone', 'an empty file'])
def test_a_config_keeps_its_windows_line_ends_when_the_settings_are_written(tmp_path, before, flags, after):
    conf = tmp_path / 'fw.conf'
    conf.write_bytes(before)
    rc, unit = install_over(conf, flags, tmp_path / 'units')
    assert rc == 0 and conf.read_bytes() == after
    assert service_settings(unit).capture_time == (5 if '-t' in flags else 300)


@pytest.mark.parametrize('flags, key', [
    (['-o', '{root}/a\nb'], 'watch.output_folder'),
    (['{root}/a,b.txt'], 'watch.patterns'),
    (['{root}/a.txt', '{root}/b\nc.txt'], 'watch.patterns'),
    (['--tail-lines', '5\n6'], 'watch.tail_lines'),
])
@pytest.mark.parametrize('config_there', [True, False])
def test_a_value_the_config_cannot_hold_is_refused_before_anything_is_written(tmp_path, monkeypatch, capsys, flags, key,
                                                                             config_there):
    # 1.73 wrote a new config without the newline, or with a pattern path split at the comma, so the service read
    # another path; with a config there it put the value on ExecStart
    root = tmp_path / 'root'
    root.mkdir()
    conf = root / 'fw.conf'
    before = '[watch]\npatterns = ' + P + '\n'
    if config_there:
        conf.write_text(before)
    args = parse_cli(['--install-service', '--ntfy-url', 'https://ntfy.example/private-topic'] + [flag.format(root=root) for flag in flags])
    if config_there:
        args.config = str(conf)
    else:
        monkeypatch.setattr(fw, 'DEFAULT_CONFIG_PATH', str(conf))
    rc = fw.install_service(args, systemd_available=True, unit_dir=str(root / 'units'), systemctl=ok_systemctl,
                            command=['/bin/sh'])
    err = capsys.readouterr().err
    assert rc == 2, err
    # the check comes before every write: the folders the install would make, the example patterns, the unit, the config
    assert os.listdir(str(root)) == (['fw.conf'] if config_there else [])
    assert not os.path.exists(fw.DEFAULT_OUTPUT_FOLDER) and not os.path.exists(fw.DEFAULT_PATTERNS_DIR)
    if config_there:
        assert conf.read_text() == before
    assert key in err and 'Nothing was written' in err and 'private-topic' not in err and 'Traceback' not in err
    # the message gives both causes, each with its own remedy: a value the install cannot write is renamed or left off (a
    # comma in a list path set by hand is split too), and only a layout in which a line takes in the next is set by hand
    held, layout = err.split('; or ')
    assert 'newline' in held and 'comma' in held and 'rename the file' in held and 'by hand' not in held
    assert 'indented' in layout and 'set them in it by hand' in layout and 'rename' not in layout


@pytest.mark.parametrize('config_there', [True, False])
def test_a_stray_space_at_either_end_of_a_path_or_text_is_dropped_as_1_73_wrote_it(tmp_path, monkeypatch, capsys, config_there):
    root = tmp_path / 'root'
    root.mkdir()
    for name in ('watch.txt', 'always.txt'):
        (root / name).write_text('HIT\n')
    conf = root / 'fw.conf'
    if config_there:
        conf.write_text('[watch]\npatterns = ' + P + '\n')
    flags = ['--log-file', ' %s/log ' % root, '-o', ' %s/out ' % root, '--fallback-folder', ' %s/fb' % root,
             '--position-file', '%s/pos ' % root, '--tail-lines', ' +5 ', '--always-notify', ' %s/always.txt ' % root,
             ' %s/watch.txt ' % root]
    if config_there:
        flags = ['--config', str(conf)] + flags
    else:
        monkeypatch.setattr(fw, 'DEFAULT_CONFIG_PATH', str(conf))
    args = parse_cli(['--install-service', '--no-enable'] + flags)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(root / 'units'), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    no_warning(capsys)
    got = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    assert (got.log_file, got.output_folder, got.fallback_folder, got.position_file, got.tail_lines) == (
        '%s/log' % root, '%s/out' % root, '%s/fb' % root, '%s/pos' % root, '+5')
    assert (got.always_notify, got.pattern_file) == (['%s/always.txt' % root], ['%s/watch.txt' % root])
    # and a service started from the flags themselves has them too
    again = fw.resolve_settings(args, environ={})
    assert again.output_folder == '%s/out' % root and again.pattern_file == ['%s/watch.txt' % root]


def test_a_layout_the_written_lines_would_change_is_refused(tmp_path, capsys):
    # after a section with no key, a deeper indented line is a line of its own; after a key, it is part of its value
    conf = tmp_path / 'fw.conf'
    before = '[llm]\n  [notify]\nenabled = false\n'
    conf.write_text(before)
    # a unit that is there stays as it is
    (tmp_path / 'units').mkdir()
    (tmp_path / 'units' / 'firewatcher.service').write_text(OLD_UNIT)
    # the key is the section's only one, so the line after it is its value, which is no number: the reader refuses at once
    rc, unit = install_over(conf, ['--llm-timeout', '9', P], tmp_path / 'units')
    assert rc == 2 and unit == OLD_UNIT and conf.read_text() == before
    err = capsys.readouterr().err
    assert 'the way its lines are indented, they would not read back' in err and 'Traceback' not in err
    # a text, which the reader takes: it reads it as another one, and the section after it is gone
    rc, unit = install_over(conf, ['--llm-notes', 'x', P], tmp_path / 'units')
    assert rc == 2 and unit == OLD_UNIT and conf.read_text() == before
    err = capsys.readouterr().err
    assert 'llm.notes' in err and 'notify.enabled' in err and 'indented' in err
    # with the topic: the message does not blame a value, and does not show it
    conf.write_text('[notify]\n  [watch]\npatterns = ' + P + '\n')
    rc, unit = install_over(conf, ['--ntfy-url', 'https://ntfy.example/secret-topic'], tmp_path / 'units')
    assert rc == 2 and unit == OLD_UNIT
    err = capsys.readouterr().err
    assert 'watch.patterns' in err and 'indented' in err and 'secret-topic' not in err


def test_a_key_is_written_under_a_header_with_text_after_it_as_every_python_reads_it(tmp_path):
    # `[notify] # see [docs]` is the section notify on 3.6 to 3.9 and a section of another name on 3.10 and later; one rule
    # on all: the key goes under the header, and no second [notify] is added for a service on another Python to refuse
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n[notify] # see [docs]\nenabled = false\n')
    rc, unit = install_over(conf, ['--ntfy-url', 'https://ntfy.example/t', '--notify'], tmp_path / 'units')
    assert rc == 0
    assert conf.read_text() == ('[watch]\npatterns = ' + P + '\n[notify] # see [docs]\nenabled = true\n'
                                'ntfy_url = https://ntfy.example/t\n')
    assert service_settings(unit).notify_enabled is True


def test_a_new_config_with_an_empty_ntfy_url_still_gets_a_topic_of_its_own(tmp_path, capsys):
    args = parse_cli(['--install-service', '--no-enable', '--ntfy-url', '', P])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    no_warning(capsys)
    with open(fw.DEFAULT_CONFIG_PATH) as config:
        assert '\nntfy_url = https://ntfy.sh/firewatcher-' in config.read()


@pytest.mark.parametrize('before, after', [(0o640, 0o600), (0o644, 0o600), (0o604, 0o600), (0o755, 0o700), (0o664, 0o600)])
def test_a_topic_written_into_a_config_others_can_read_takes_group_and_other_access_off_it(tmp_path, capsys, before, after):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = %s\n' % (tmp_path / 'patterns.d'))
    os.chmod(str(conf), before)
    rc, unit = install_over(conf, ['--ntfy-url', 'https://ntfy.example/secret-topic'], tmp_path / 'units')
    assert rc == 0 and 'secret-topic' not in unit and 'secret-topic' in conf.read_text()
    assert os.stat(str(conf)).st_mode & 0o7777 == after
    captured = capsys.readouterr()
    assert 'Took group and other access off %s (mode %04o, now %04o)' % (conf, before, after) in captured.out
    assert 'secret-topic' not in captured.out + captured.err
    # one line, once: the same install again finds nothing to change
    assert install_over(conf, ['--ntfy-url', 'https://ntfy.example/secret-topic'], tmp_path / 'units')[0] == 0
    assert 'Took group' not in capsys.readouterr().out


@pytest.mark.parametrize('secret', ['[notify]\nntfy_url = https://ntfy.example/secret-topic\n', '[notify]\ntoken = tk_abc\n',
                                    '[llm]\napi_key = sk-abc\n', '[notify]\nevents_token = ev-abc\n'])
def test_a_secret_a_config_holds_already_takes_group_and_other_access_off_it_without_a_rewrite(tmp_path, capsys, secret):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n' + secret)
    os.chmod(str(conf), 0o644)
    stamp = os.stat(str(conf))
    rc, unit = install_over(conf, [], tmp_path / 'units')
    assert rc == 0
    after = os.stat(str(conf))
    assert after.st_mode & 0o7777 == 0o600
    assert (after.st_ino, after.st_mtime_ns) == (stamp.st_ino, stamp.st_mtime_ns)
    out = capsys.readouterr().out
    assert 'Took group and other access off %s (mode 0644, now 0600)' % conf in out and 'Wrote the settings' not in out


def test_a_config_with_no_secret_keeps_its_mode(tmp_path, capsys):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n[notify]\nntfy_url =\ntoken =\n')
    os.chmod(str(conf), 0o644)
    for flags in ([], ['-t', '9'], ['--ntfy-url', '']):
        assert install_over(conf, flags, tmp_path / 'units')[0] == 0
        assert os.stat(str(conf)).st_mode & 0o7777 == 0o644
    assert 'Took group' not in capsys.readouterr().out
    # a config made private by hand is left as it is, and says nothing
    conf.write_text('[notify]\ntoken = tk_abc\n')
    os.chmod(str(conf), 0o600)
    assert install_over(conf, ['-t', '9'], tmp_path / 'units')[0] == 0
    assert 'Took group' not in capsys.readouterr().out


def test_the_new_file_is_private_until_the_settings_are_in_it(tmp_path, monkeypatch):
    # the settings given can be the topic: the file beside the config is 0600 from its creation until it holds them
    # all, and only then takes the mode the config is to have (a chmod only where that differs from 0600); the unit's file
    # beside it is made the same way
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    os.chmod(str(conf), 0o644)
    seen, renamed = [], []
    real_fchmod, real_replace = os.fchmod, os.replace
    monkeypatch.setattr(fw.os, 'fchmod', lambda fd, mode: seen.append((os.fstat(fd).st_mode & 0o7777, os.fstat(fd).st_size, mode))
                        or real_fchmod(fd, mode))
    monkeypatch.setattr(fw.os, 'replace', lambda src, dst: renamed.append((os.stat(src).st_mode & 0o7777, os.stat(src).st_size))
                        or real_replace(src, dst))
    rc, unit = install_over(conf, ['--ntfy-url', 'https://ntfy.example/secret-topic'], tmp_path / 'units')
    assert rc == 0
    # the config's file is 0600 already and takes no chmod; each file is renamed into place whole, at its mode
    assert seen == [(0o600, len(unit.encode('utf-8')), 0o644)]
    assert renamed == [(0o600, conf.stat().st_size), (0o644, len(unit.encode('utf-8')))]
    # a config that is not private to begin with and holds no secret gets its settings in a 0600 file too
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    os.chmod(str(conf), 0o644)
    del seen[:]
    assert install_over(conf, ['-t', '9'], tmp_path / 'units')[0] == 0
    # the unit holds its text already and is not written
    assert seen == [(0o600, conf.stat().st_size, 0o644)] and conf.stat().st_mode & 0o7777 == 0o644


@pytest.mark.parametrize('had_secret, text_changes', [(True, True), (True, False), (False, True)])
@pytest.mark.parametrize('failing', ['daemon-reload', 'enable'])
def test_a_failed_step_leaves_the_config_as_private_as_its_secret_needs(tmp_path, capsys, failing, had_secret, text_changes):
    # what the install made private stays so after a failed step: nothing is put back (1.74 put back the old text, at the
    # mode the secret in it needed)
    conf = tmp_path / 'fw.conf'
    before = b'[watch]\npatterns = ' + P.encode() + b'\n' + (b'[notify]\nntfy_url = https://ntfy.example/old-topic\n' if had_secret else b'')
    conf.write_bytes(before)
    os.chmod(str(conf), 0o644)
    # a mode-only change needs the secret to be there already; without one, the install adds it
    argv = ['--install-service', '--config', str(conf)] + (['-t', '9'] if text_changes else [])
    if not had_secret:
        argv += ['--ntfy-url', 'https://ntfy.example/new-topic']
    systemctl = Systemctl(str(tmp_path / 'units' / 'firewatcher.service'), lambda cmd: 4 if failing in cmd else 0)
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=systemctl, command=['/bin/sh']) == 4
    assert (conf.read_bytes() == before) != text_changes and os.stat(str(conf)).st_mode & 0o7777 == 0o600
    assert [name for name in os.listdir(str(tmp_path)) if name.startswith('fw.conf')] == ['fw.conf']
    capsys.readouterr()
    config = aged_stamp(conf)
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    assert stamp(conf) == config and 'Took group' not in capsys.readouterr().out


@pytest.mark.parametrize('failing', ['daemon-reload', 'enable'])
def test_a_topic_cleared_by_the_install_stays_cleared_after_a_failed_step(tmp_path, capsys, failing):
    # `--ntfy-url ''` takes the old topic out of the config; a step that fails after it does not put it back (1.74 did), and
    # the same command, run again, finds the config as it is
    conf = tmp_path / 'fw.conf'
    before = b'[watch]\npatterns = ' + P.encode() + b'\n[notify]\nntfy_url = https://ntfy.example/old-topic\n'
    conf.write_bytes(before)
    os.chmod(str(conf), 0o644)
    argv = ['--install-service', '--config', str(conf), '--ntfy-url', '']
    systemctl = Systemctl(str(tmp_path / 'units' / 'firewatcher.service'), lambda cmd: 4 if failing in cmd else 0)
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=systemctl,
                              command=['/bin/sh']) == 4
    assert b'old-topic' not in conf.read_bytes() and conf.read_bytes() != before
    # no secret is left in it, so it keeps its mode
    assert os.stat(str(conf)).st_mode & 0o7777 == 0o644
    assert 'old-topic' not in (tmp_path / 'units' / 'firewatcher.service').read_text()
    capsys.readouterr()
    config = aged_stamp(conf)
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    assert stamp(conf) == config and 'old-topic' not in ''.join(capsys.readouterr())


def test_a_mode_taken_off_by_itself_is_a_chmod_so_a_config_mounted_alone_still_installs(tmp_path, capsys, monkeypatch):
    # the install has no text to write, only group and other access to take off a secret the config holds already: that is
    # a chmod, never a rename, which a file mounted alone refuses (EBUSY)
    conf = tmp_path / 'fw.conf'
    before = b'[watch]\npatterns = ' + P.encode() + b'\n[notify]\nntfy_url = https://ntfy.example/old-topic\n'
    conf.write_bytes(before)
    os.chmod(str(conf), 0o644)
    real_replace = os.replace

    def replace(src, dst):
        if dst == str(conf):
            raise OSError(errno.EBUSY, 'Device or resource busy', src, dst)
        return real_replace(src, dst)

    monkeypatch.setattr(fw.os, 'replace', replace)
    rc, _unit = install_over(conf, [], tmp_path / 'units')
    captured = capsys.readouterr()
    assert rc == 0 and 'Device or resource' not in captured.err
    assert 'Took group and other access off %s (mode 0644, now 0600)' % conf in captured.out
    assert conf.read_bytes() == before and os.stat(str(conf)).st_mode & 0o7777 == 0o600


@pytest.mark.parametrize('flags', [[], ['--ntfy-url', 'https://ntfy.example/old-topic']])
def test_a_config_whose_mode_cannot_be_changed_is_said_in_one_line_and_the_install_goes_on(tmp_path, capsys, monkeypatch, flags):
    # a read-only mount, an immutable file, a root_squash share: the settings given (none, or the config's own) have
    # nothing to write, and stopping would protect nothing: 1.73 went on
    conf = tmp_path / 'my fw.conf'  # the remedy is a command line: its path is quoted
    text = '[watch]\npatterns = ' + P + '\n[notify]\nntfy_url = https://ntfy.example/old-topic\n'
    conf.write_text(text)
    os.chmod(str(conf), 0o644)
    stamp = os.stat(str(conf))

    def refused(path, mode):
        raise OSError(errno.EROFS, 'Read-only file system', str(path))

    monkeypatch.setattr(fw.os, 'chmod', refused)
    rc, unit = install_over(conf, flags, tmp_path / 'units')
    assert rc == 0 and unit is not None and exec_start_words(unit)[1:] == ['--config', str(conf)]
    assert 'old-topic' not in unit
    captured = capsys.readouterr()
    assert captured.err.count('\n') == 1
    assert captured.err == ('cannot take group and other access off %s: Read-only file system; chmod go-rwx %s\n'
                            % (conf, shlex.quote(str(conf))))
    assert 'by hand' not in captured.err and 'Took group' not in captured.out + captured.err
    assert 'old-topic' not in captured.out + captured.err
    # the config is as it was: nothing was written into it
    assert conf.read_text() == text and os.stat(str(conf)).st_mode == stamp.st_mode


def test_an_install_that_names_no_unit_folder_or_systemctl_reaches_neither_the_hosts(tmp_path):
    # the isolation in conftest: the unit goes into the test's folder, and the real systemctl is not run (the guard fails
    # the call that would run it, after the unit was written)
    args = parse_cli(['--install-service', str(tmp_path / 'p.d')])
    with pytest.raises(AssertionError, match='real systemctl'):
        fw.install_service(args, systemd_available=True, command=['/bin/sh'])
    assert (tmp_path / 'system' / 'firewatcher.service').is_file()


def test_a_config_whose_mode_cannot_be_changed_is_still_a_failure_where_settings_were_to_be_written(tmp_path, capsys, monkeypatch):
    # the new file's mode is the one it is made with: if even that fails, the settings have nowhere to go
    conf = tmp_path / 'fw.conf'
    text = '[watch]\npatterns = ' + P + '\n'
    conf.write_text(text)

    def refused(fd, mode):
        raise OSError(errno.EPERM, 'Operation not permitted')

    monkeypatch.setattr(fw.os, 'fchmod', refused)
    rc, unit = install_over(conf, ['-t', '5'], tmp_path / 'units')
    assert rc == 1 and unit is None and conf.read_text() == text
    assert 'set the settings in it by hand and install without them' in capsys.readouterr().err


def test_a_reinstall_without_flags_over_a_unit_with_them_rewrites_the_unit_and_leaves_the_config_alone(tmp_path):
    # 1.73's unit holds the flags and the topic; the config holds neither. The install has no flags to move, so the
    # unit loses them, and the next install that gives them writes them into the config (README, upgrading).
    conf = tmp_path / 'fw.conf'
    before = '[watch]\npatterns = ' + P + '\n'
    conf.write_text(before)
    unit_dir = tmp_path / 'units'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text(
        '[Service]\nExecStart=/bin/sh --config %s -t 60 --ntfy-url https://ntfy.example/old-topic p.txt\n' % conf)
    rc, unit = install_over(conf, [], unit_dir)
    assert rc == 0 and 'old-topic' not in unit and exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert conf.read_text() == before


def test_a_reinstall_over_a_unit_with_the_flags_on_execstart_moves_them_into_the_config(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    unit_dir = tmp_path / 'units'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text(
        '[Service]\nExecStart=/bin/sh --config %s -t 60 --ntfy-url https://ntfy.example/old-topic p.txt\n' % conf)
    rc, unit = install_over(conf, ['-t', '60', '--ntfy-url', 'https://ntfy.example/old-topic'], unit_dir)
    assert rc == 0 and 'old-topic' not in unit and exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert conf.read_text() == '[watch]\npatterns = ' + P + '\ncapture_time = 60\n\n[notify]\nntfy_url = https://ntfy.example/old-topic\n'


def test_print_unit_says_the_install_also_writes_the_config_and_writes_nothing(tmp_path, capsys):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    assert fw.main(['--print-unit', '--config', str(conf), '-t', '5', '--ntfy-url', 'https://ntfy.example/private-topic']) == 0
    captured = capsys.readouterr()
    assert exec_start_words(captured.out) == fw.resolve_command() + ['--config', str(conf)]
    assert 'private-topic' not in captured.out + captured.err
    assert '--install-service would also write the settings into %s' % conf in captured.err
    assert conf.read_text() == '[watch]\npatterns = ' + P + '\n'
    # nothing to write: no note
    assert fw.main(['--print-unit', '--config', str(conf)]) == 0
    assert capsys.readouterr().err == ''


def test_a_config_that_is_not_utf8_is_a_message_not_a_traceback(tmp_path, capsys):
    conf = tmp_path / 'fw.conf'
    conf.write_bytes(b'[llm]\nnotes = caf\xe9\n')
    with pytest.raises(SystemExit) as exit_info:
        fw.main(['--install-service', '--config', str(conf), P])
    assert exit_info.value.code == 2
    assert 'is not UTF-8' in capsys.readouterr().err


def test_quote_unit_arg_escapes_for_systemd():
    assert fw._quote_unit_arg('/usr/bin/firewatcher') == '/usr/bin/firewatcher'
    assert fw._quote_unit_arg('/mnt/My Logs/out') == '"/mnt/My Logs/out"'
    assert fw._quote_unit_arg('a"b') == '"a\\"b"'
    assert fw._quote_unit_arg('a\\b') == '"a\\\\b"'
    assert fw._quote_unit_arg('') == '""'
    assert fw._quote_unit_arg('100%') == '100%%'
    assert fw._quote_unit_arg('$HOME') == '$$HOME'
    assert fw._quote_unit_arg("don't") == '"don\'t"'
    assert fw._quote_unit_arg('a b%$') == '"a b%%$$"'
    # The program path is not $-expanded by systemd, only %-expanded.
    assert fw._quote_unit_arg('/opt/f$w/fw 1%', program=True) == '"/opt/f$w/fw 1%%"'
    assert fw._quote_unit_arg('/opt/f$w/fw', program=True) == '/opt/f$w/fw'


def test_a_note_with_quotes_specifiers_and_a_newline_goes_into_the_config_as_one_line_and_reads_back(tmp_path):
    # 1.73 quoted it onto ExecStart as one word
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n[llm]\nnotes = from file\n')
    note = '  a  "b"\n c \\ don\'t; 100% $HOME '
    rc, unit = install_over(conf, ['--llm-notes', note], tmp_path / 'units')
    assert rc == 0 and 'HOME' not in unit
    assert conf.read_text() == '[watch]\npatterns = ' + P + '\n[llm]\nnotes = a "b" c \\ don\'t; 100% $HOME\n'
    assert service_settings(unit).llm_notes == 'a "b" c \\ don\'t; 100% $HOME'


def test_install_with_notes_and_no_config_writes_them_to_the_new_config(tmp_path, capsys):
    conf = tmp_path / 'firewatcher.conf'  # the default config path conftest points into tmp_path
    assert not conf.exists()
    args = parse_cli(['--install-service', '--no-enable', '-o', str(tmp_path / 'out'), '--llm-notes', "don't; 100% $HOME", P])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    no_warning(capsys)
    assert "\nnotes = don't; 100% $HOME\n" in conf.read_text()
    assert 'llm-notes' not in (tmp_path / 'units' / 'firewatcher.service').read_text()


def test_a_rendered_unit_passes_systemd_analyze_verify(tmp_path):
    import shutil
    import subprocess
    analyze = shutil.which('systemd-analyze')
    if not analyze:
        pytest.skip('systemd-analyze is not installed')
    folder = tmp_path / "don't 100% $HOME"
    folder.mkdir()
    conf = folder / 'fw.conf'
    conf.write_text('[llm]\nenabled = false\n')
    unit = tmp_path / 'fwtest.service'
    # the program alone (the pip command), and the interpreter with the file it runs, in a folder with odd characters
    script = folder / 'fire$watch%1'
    script.write_text('')
    for command in (['/bin/true'], [sys.executable, str(script)]):
        unit.write_text(fw.render_unit_file(parse_cli(['--config', str(conf), P]), command=command))
        done = subprocess.run([analyze, 'verify', str(unit)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        assert done.returncode == 0, done.stdout


def test_quote_unit_arg_keeps_a_bare_semicolon_and_newlines_inside_one_argument():
    # A bare ';' ends an ExecStart command, and a raw newline would end the line (or add a directive).
    assert fw._quote_unit_arg(';') == '";"'
    assert fw._quote_unit_arg('m\nExecStartPre=/bin/false\r') == '"m\\nExecStartPre=/bin/false\\r"'


# --- RequiresMountsFor= paths ---
# Checked against systemd 257: a bind mount at each path, then which mount unit the unit's After= named.

def _mounts_line(*paths):
    argv = ['--print-unit']
    for path in paths:
        argv += ['--requires-mounts-for', path]
    unit = fw.render_unit_file(parse_cli(argv + ['/etc/firewatcher/patterns.d']), command=['/bin/sh'])
    return [line for line in unit.splitlines() if line.startswith('RequiresMountsFor=')]


def _systemd_reads(value):
    """How systemd reads one RequiresMountsFor= value: words split on whitespace, quotes group, a backslash
    inside double quotes takes the next character, %% is one %."""
    words, word, quoted, started, chars = [], '', False, False, iter(value)
    for ch in chars:
        if quoted and ch == '\\':
            word += next(chars)
        elif ch == '"':
            quoted, started = not quoted, True
        elif ch.isspace() and not quoted:
            if started or word:
                words.append(word)
            word, started = '', False
        else:
            word += ch
    if started or word:
        words.append(word)
    return [w.replace('%%', '%') for w in words]


@pytest.mark.parametrize('path, line', [
    ('/mnt/logs/captured_messages', 'RequiresMountsFor=/mnt/logs/captured_messages'),
    ('/mnt/a$b', 'RequiresMountsFor=/mnt/a$b'),
    ('/mnt/a;b', 'RequiresMountsFor=/mnt/a;b'),
    ('/mnt/a#b', 'RequiresMountsFor=/mnt/a#b'),
    ('/mnt/my logs', 'RequiresMountsFor="/mnt/my logs"'),
    ('/mnt/a\tb', 'RequiresMountsFor="/mnt/a\tb"'),
    ('/mnt/100%', 'RequiresMountsFor=/mnt/100%%'),
    ('/mnt/%h y', 'RequiresMountsFor="/mnt/%%h y"'),
    ('/mnt/a"b', 'RequiresMountsFor="/mnt/a\\"b"'),
    ('/mnt/a\\b', 'RequiresMountsFor="/mnt/a\\\\b"'),
    ("/mnt/a'b", 'RequiresMountsFor="/mnt/a\'b"'),
    ('/mnt/a b\\', 'RequiresMountsFor="/mnt/a b\\\\"'),
    ('/mnt/a"b c\\d', 'RequiresMountsFor="/mnt/a\\"b c\\\\d"'),
])
def test_requires_mounts_for_line_is_quoted_so_systemd_reads_the_path_back(path, line):
    assert _mounts_line(path) == [line]
    assert _systemd_reads(line.partition('=')[2]) == [path]


def test_requires_mounts_for_paths_are_normalized_as_text(tmp_path):
    # systemd ignores '..', '//' and '.' ("not normalized"); normalize as text, follow no symlinks.
    assert _mounts_line('/mnt/logs/') == ['RequiresMountsFor=/mnt/logs']
    assert _mounts_line('//mnt/./logs') == ['RequiresMountsFor=/mnt/logs']
    assert _mounts_line('/mnt/nfs/../logs') == ['RequiresMountsFor=/mnt/logs']
    assert _mounts_line('/mnt/a..b') == ['RequiresMountsFor=/mnt/a..b']
    (tmp_path / 'nfs').mkdir()
    (tmp_path / 'data').symlink_to(tmp_path / 'nfs')
    assert _mounts_line(str(tmp_path / 'data' / 'logs')) == ['RequiresMountsFor=%s' % (tmp_path / 'data' / 'logs')]


def test_requires_mounts_for_touches_no_file(monkeypatch):
    # A hung hard NFS mount or an automount point must not stall or trigger anything.
    def no_fs(*args, **kwargs):
        raise AssertionError('the file system was touched')

    for name in ('lstat', 'stat', 'readlink'):
        monkeypatch.setattr(fw.os, name, no_fs)
    assert fw._mount_paths(['/mnt/nfs/../logs', '/mnt/x']) == ['/mnt/logs', '/mnt/x']


def test_requires_mounts_for_refuses_a_newline_the_current_directory_brings_in(tmp_path, monkeypatch):
    odd = tmp_path / 'a\nb'
    odd.mkdir()
    monkeypatch.chdir(str(odd))
    with pytest.raises(fw.ConfigError) as err:
        fw.resolve_settings(parse_cli(['--print-unit', '--requires-mounts-for', 'logs', 'p.d']), environ={})
    assert 'newline' in str(err.value)


def test_requires_mounts_for_keeps_a_utf8_path_whatever_python_decoded(tmp_path):
    # Python 3.6 under a C locale hands over 'caf\u00e9' as surrogate-escaped bytes; the unit gets the text.
    path = b'/mnt/caf\xc3\xa9'.decode('ascii', 'surrogateescape')
    # render_unit_file keeps the escaped bytes of a locale that cannot spell the text; what is written is the text
    assert [fw._strict_utf8(line) for line in _mounts_line(path)] == ['RequiresMountsFor=/mnt/caf\u00e9']


def test_requires_mounts_for_refuses_a_path_that_is_not_utf8():
    path = b'/mnt/caf\xe9'.decode('utf-8', 'surrogateescape')
    with pytest.raises(fw.ConfigError) as err:
        fw.resolve_settings(parse_cli(['--print-unit', '--requires-mounts-for', path, 'p.d']), environ={})
    assert 'not UTF-8' in str(err.value)


def test_requires_mounts_for_relative_path_with_the_current_directory_gone(monkeypatch):
    def gone():
        raise FileNotFoundError(2, 'No such file or directory')

    monkeypatch.setattr(fw.os, 'getcwd', gone)
    monkeypatch.setattr(fw.os, 'getcwdb', gone)
    with pytest.raises(fw.ConfigError) as err:
        fw.resolve_settings(parse_cli(['--print-unit', '--requires-mounts-for', 'logs', 'p.d']), environ={})
    assert 'cannot make' in str(err.value)


def test_requires_mounts_for_relative_path_in_a_non_utf8_directory_is_refused(tmp_path, monkeypatch):
    # The current directory's bytes count too: the resolved path must be UTF-8 as a whole.
    odd = os.path.join(os.fsencode(str(tmp_path)), b'caf\xe9')
    try:
        os.mkdir(odd)
    except OSError as exc:
        if exc.errno != errno.EILSEQ:
            raise
        pytest.skip('this filesystem refuses a name that is not UTF-8 (APFS on macOS)')
    monkeypatch.chdir(odd)
    with pytest.raises(fw.ConfigError) as err:
        fw.resolve_settings(parse_cli(['--print-unit', '--requires-mounts-for', 'logs', 'p.d']), environ={})
    assert 'not UTF-8' in str(err.value)


def test_requires_mounts_for_keeps_each_path_a_separate_line_and_adds_remote_fs():
    lines = _mounts_line('/mnt/my logs', '/mnt/b')
    assert lines == ['RequiresMountsFor="/mnt/my logs"', 'RequiresMountsFor=/mnt/b']
    unit = fw.render_unit_file(parse_cli(['--print-unit', '--requires-mounts-for', '/mnt/my logs', 'p.d']),
                               command=['/bin/sh'])
    assert 'remote-fs.target' in unit


def test_requires_mounts_for_makes_a_relative_path_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _mounts_line('nfs/logs') == ['RequiresMountsFor=' + str(tmp_path / 'nfs' / 'logs')]
    assert _mounts_line('./a b') == ['RequiresMountsFor="%s"' % (tmp_path / 'a b')]
    assert fw.resolve_settings(parse_cli(['--requires-mounts-for', 'x', 'p.d']),
                               environ={}).requires_mounts_for == [str(tmp_path / 'x')]


def test_requires_mounts_for_empty_path_is_dropped():
    assert _mounts_line('') == []


def test_requires_mounts_for_strips_a_space_at_either_end_as_every_other_path_is(tmp_path, monkeypatch):
    # 1.73 read ' /mnt/nas' as a relative path, '<current directory>/ /mnt/nas', a mount the unit then waited for in vain
    monkeypatch.chdir(tmp_path)
    # a newline at either end goes too, as any whitespace does (the help says so); one inside the path is refused
    assert _mounts_line(' /mnt/nas', '/mnt/logs ', '\t/mnt/a b\t', '/mnt/c\n', '\n/mnt/d') == [
        'RequiresMountsFor=/mnt/nas', 'RequiresMountsFor=/mnt/logs', 'RequiresMountsFor="/mnt/a b"',
        'RequiresMountsFor=/mnt/c', 'RequiresMountsFor=/mnt/d']
    assert _mounts_line('  ', '\t', '\n') == []


@pytest.mark.parametrize('path', ['/mnt/a\nb', '/mnt/a\rb', 'rel\nx'])
def test_requires_mounts_for_refuses_a_newline_or_carriage_return(path, capsys):
    with pytest.raises(fw.ConfigError) as exc:
        fw.resolve_settings(parse_cli(['--requires-mounts-for', path, 'p.d']), environ={})
    assert '--requires-mounts-for' in str(exc.value)
    assert 'newline' in str(exc.value)
    with pytest.raises(SystemExit) as exit_info:
        fw.main(['--print-unit', '--requires-mounts-for', path])
    assert exit_info.value.code == 2
    assert '--requires-mounts-for' in capsys.readouterr().err


def test_install_refuses_a_bad_mount_path_before_writing_anything(tmp_path, capsys):
    unit_dir = tmp_path / 'system'
    patterns = tmp_path / 'patterns.d'
    out = tmp_path / 'captures'
    calls = []
    parsed = parse_cli(['--install-service', '-o', str(out), '--requires-mounts-for', '/mnt/a\nb', str(patterns)])
    rc = fw.install_service(parsed, systemd_available=True, unit_dir=str(unit_dir),
                            systemctl=systemctl_recorder(calls), command=['/bin/sh'])
    assert rc == 2
    err = capsys.readouterr().err
    assert '--requires-mounts-for' in err and 'newline' in err
    assert not unit_dir.exists() and not patterns.exists() and not out.exists()
    assert not os.path.exists(fw.DEFAULT_CONFIG_PATH)
    assert calls == []


@pytest.mark.parametrize('content', [None, '', '# only a comment\n', '(\n'], ids=['missing', 'empty', 'comments', 'invalid regex'])
def test_a_pattern_source_the_service_could_not_load_refuses_the_install_over_a_running_unit(tmp_path, capsys, content):
    # the install restarted a healthy service for one that exits at its start ("No usable patterns"), which
    # Restart=always then started every 5 s, and said it had worked
    root = tmp_path / 'root'
    root.mkdir()
    good = root / 'good.txt'
    good.write_text('HIT\n')
    source = root / ('bad.regex' if content == '(\n' else 'bad.txt')
    if content is not None:
        source.write_text(content)
    conf = root / 'fw.conf'
    conf.write_text('[watch]\npatterns = %s\n' % good)
    unit_dir = root / 'units'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').write_text(OLD_UNIT)
    systemctl = Systemctl(str(unit_dir / 'firewatcher.service'))
    rc = fw.install_service(parse_cli(['--install-service', '--config', str(conf), '-o', str(root / 'captures'), str(source)]),
                            systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl, command=['/bin/sh'])
    assert rc == 2 and systemctl.calls == []
    err = capsys.readouterr().err
    # one line, with the source in it
    assert err.count('\n') == 1 and err.startswith('No usable patterns in %s' % [str(source)]) and 'would exit at start' in err
    assert conf.read_text() == '[watch]\npatterns = %s\n' % good and (unit_dir / 'firewatcher.service').read_text() == OLD_UNIT
    assert sorted(os.listdir(str(root))) == sorted(['good.txt', 'fw.conf', 'units'] + ([] if content is None else [source.name]))


def test_a_pattern_source_that_is_missing_next_to_one_that_loads_does_not_refuse_the_install(tmp_path, capsys):
    # the service goes on with the one it loads (and says the other is missing): refusing would stop what runs today
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    rc, unit = install_over(conf, [P, str(tmp_path / 'typo.txt')], tmp_path / 'units')
    assert rc == 0 and unit is not None
    assert 'Pattern file not found: %s' % (tmp_path / 'typo.txt') in capsys.readouterr().out


def test_an_always_notify_source_that_loads_nothing_does_not_refuse_the_install(tmp_path, capsys, monkeypatch):
    # the service goes on as if always_notify were blank, and says so; it is no reason to refuse
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: None)
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    rc, unit = install_over(conf, ['--always-notify', str(tmp_path / 'typo.txt'), P], tmp_path / 'units')
    assert rc == 0 and unit is not None
    assert 'no usable always_notify patterns in' in capsys.readouterr().out


def over_a_running_unit(tmp_path, argv, config_text=None, command=('/bin/sh',)):
    """Install over a unit that is there and running (the Systemctl double says yes to is-active), with a
    config that watches P; (exit status, the double, the config, the unit folder)."""
    conf = tmp_path / 'fw.conf'
    conf.write_text(config_text if config_text is not None else '[watch]\npatterns = ' + P + '\n')
    unit_dir = tmp_path / 'units'
    unit_dir.mkdir(exist_ok=True)
    (unit_dir / 'firewatcher.service').write_text(OLD_UNIT)
    systemctl = Systemctl(str(unit_dir / 'firewatcher.service'))
    rc = fw.install_service(parse_cli(['--install-service', '--config', str(conf)] + argv), systemd_available=True,
                            unit_dir=str(unit_dir), systemctl=systemctl, command=list(command))
    return rc, systemctl, conf, unit_dir


def test_a_pattern_path_given_as_a_flag_is_written_absolute_and_the_service_finds_it_from_the_root(tmp_path, monkeypatch):
    # systemd starts the service in /: a bare p.txt checked in the installer's folder was found there and not by the service
    # (the install restarted a running service into a loop of exits)
    folder = tmp_path / 'folder'
    folder.mkdir()
    (folder / 'p.txt').write_text('HIT\n')
    (folder / 'a.txt').write_text('HIT\n')
    monkeypatch.chdir(folder)
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['p.txt', './sub/../a.txt', '--always-notify', 'a.txt'])
    assert rc == 0 and 'restart' in systemctl.verbs()
    assert conf.read_text() == ('[watch]\npatterns = %s/p.txt\n\t%s/a.txt\n\n[notify]\nalways_notify = %s/a.txt\n' % (
        (folder,) * 3))
    monkeypatch.chdir('/')
    service = service_settings((unit_dir / 'firewatcher.service').read_text())
    patterns, always = fw._startup_pattern_sets(service)
    assert patterns and always


def test_a_pattern_path_given_as_a_flag_that_the_installers_folder_lacks_refuses_the_install(tmp_path, capsys, monkeypatch):
    # p.txt is in another folder than the installer's: the bare name is not found from there (nor by the service)
    here = tmp_path / 'here'
    here.mkdir()
    monkeypatch.chdir(here)
    assert not os.path.exists('p.txt')
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['p.txt'])
    assert rc == 2 and systemctl.calls == []
    assert capsys.readouterr().err == "No usable patterns in ['%s/p.txt']: the service would exit at start, so it is not installed\n" % here
    assert (unit_dir / 'firewatcher.service').read_text() == OLD_UNIT and conf.read_text() == '[watch]\npatterns = ' + P + '\n'


def test_a_pattern_path_in_the_config_is_checked_as_the_service_reads_it_from_the_root(tmp_path, capsys, monkeypatch):
    # the config's path is read by the service as it stands, from /: a path that exists from there is no reason to refuse
    # (the installer's folder, which lacks it, is no part of it), and one that exists only in the installer's folder is
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: None)
    monkeypatch.chdir(tmp_path)  # a run that starts in / finds the path from there too
    relative = os.path.relpath(P, '/')
    assert not os.path.isabs(relative) and not os.path.exists(relative)
    text = '[watch]\npatterns = %s\n[notify]\nalways_notify = %s\n' % (relative, relative)
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, [], text)
    assert rc == 0 and 'restart' in systemctl.verbs()
    assert conf.read_text() == text
    # the always_notify path is found from / too: the install-time load of it did not say a file was missing
    assert 'not found' not in capsys.readouterr().out
    folder = tmp_path / 'folder'
    folder.mkdir()
    (folder / 'only-here.txt').write_text('HIT\n')
    monkeypatch.chdir(folder)
    capsys.readouterr()
    other = tmp_path / 'other'
    other.mkdir()
    rc, systemctl, conf, unit_dir = over_a_running_unit(other, [], '[watch]\npatterns = only-here.txt\n')
    assert rc == 2 and systemctl.calls == []
    assert capsys.readouterr().err == "No usable patterns in ['/only-here.txt']: the service would exit at start, so it is not installed\n"


def test_a_pattern_folder_with_a_trailing_slash_in_the_config_is_made_and_seeded_from_the_root(tmp_path):
    # the slash that says "a folder to make" is kept for a path the config holds too, read from /
    relative = os.path.relpath(str(tmp_path / 'mine'), '/') + '/'
    text = '[watch]\npatterns = %s\n' % relative
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, [], text)
    assert rc == 0 and conf.read_text() == text
    assert sorted(os.listdir(str(tmp_path / 'mine'))) == sorted(fw.EXAMPLE_PATTERNS)


def test_a_symlinked_working_folder_is_written_as_its_physical_path(tmp_path, monkeypatch):
    # what the code does (as --config does): getcwd names the folder the link points to, so the config names that, and a
    # link repointed later leaves the service on the old folder
    real = tmp_path / 'real'
    real.mkdir()
    (real / 'p.txt').write_text('HIT\n')
    os.symlink(str(real), str(tmp_path / 'link'))
    monkeypatch.chdir(str(tmp_path / 'link'))
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['p.txt'])
    assert rc == 0
    assert conf.read_text() == '[watch]\npatterns = %s\n' % os.path.join(os.path.realpath(str(real)), 'p.txt')


def test_a_quoted_tilde_is_a_folder_name_under_the_working_folder(tmp_path, monkeypatch, capsys):
    # what the code does: a path is never expanded (the shell does that), so '~/x.txt' is the folder named ~ here
    monkeypatch.chdir(str(tmp_path))
    here = os.path.realpath(str(tmp_path))
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['~/x.txt'])
    assert rc == 2 and systemctl.calls == []
    assert capsys.readouterr().err == ("No usable patterns in ['%s/~/x.txt']: the service would exit at start, so it is not installed\n" % here)
    (tmp_path / '~').mkdir()
    (tmp_path / '~' / 'x.txt').write_text('HIT\n')
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['~/x.txt'])
    assert rc == 0 and conf.read_text() == '[watch]\npatterns = %s/~/x.txt\n' % here


def test_an_empty_pattern_path_is_not_the_working_folder(tmp_path, capsys, monkeypatch):
    # "$PATTERNS" with PATTERNS unset: joined to the folder it would be that folder, and every file in it a pattern source
    folder = tmp_path / 'folder'
    folder.mkdir()
    (folder / 'p.txt').write_text('HIT\n')
    monkeypatch.chdir(folder)
    rc = fw.install_service(parse_cli(['--install-service', '']), systemd_available=True, unit_dir=str(tmp_path / 'units'),
                            systemctl=ok_systemctl, command=['/bin/sh'])
    assert rc == 2 and not os.path.exists(fw.DEFAULT_CONFIG_PATH) and not (tmp_path / 'units').exists()
    assert capsys.readouterr().err.count('\n') == 1


def install_at_the_default_config(tmp_path, argv, config_text=None):
    """Install with argv, over the default config path (the test's own) with config_text there when it is given; (exit
    status, the unit file's text or None)."""
    if config_text is not None:
        with open(fw.DEFAULT_CONFIG_PATH, 'w') as handle:
            handle.write(config_text)
    rc = fw.install_service(parse_cli(['--install-service'] + argv), systemd_available=True, unit_dir=str(tmp_path / 'units'),
                            systemctl=ok_systemctl, command=['/bin/sh'])
    unit = tmp_path / 'units' / 'firewatcher.service'
    return rc, (unit.read_text() if unit.exists() else None)


@pytest.mark.parametrize('config_text', [None, '[watch]\npatterns = ' + P + '\n'], ids=['new config', 'config with the path'])
def test_an_empty_pattern_path_beside_a_good_one_is_dropped_as_the_reader_drops_it(tmp_path, capsys, config_text):
    # "$A" "$B" with one unset: the config reads the empty path back as nothing, so the install is not refused for it (1.73
    # installed it, and the service ran)
    rc, unit = install_at_the_default_config(tmp_path, ['--always-notify', Q, '--always-notify', '', P, ''], config_text)
    assert rc == 0 and unit is not None
    service = service_settings(unit)
    assert service.pattern_file == [P] and service.always_notify == [Q]
    assert fw._startup_pattern_sets(service)[1]
    # an empty name is no file: not reported as a missing one ("Pattern file not found: ")
    assert 'Pattern file not found' not in capsys.readouterr().out


@pytest.mark.parametrize('config_text', [None, '[watch]\npatterns = ' + P + '\n'], ids=['new config', 'config with the path'])
def test_an_empty_pattern_path_alone_is_refused_by_the_pattern_check_in_its_own_words(tmp_path, capsys, config_text):
    # not by the config check, whose message blames a newline, a comma or indentation
    rc, unit = install_at_the_default_config(tmp_path, [''], config_text)
    assert rc == 2 and unit is None
    captured = capsys.readouterr()
    assert captured.err == "No usable patterns in ['']: the service would exit at start, so it is not installed\n"
    assert captured.out == ''  # an empty name is no file: not reported as a missing one ("Pattern file not found: ")
    assert not (tmp_path / 'units').exists()
    if config_text is None:
        assert not os.path.exists(fw.DEFAULT_CONFIG_PATH)
    else:
        assert open(fw.DEFAULT_CONFIG_PATH).read() == config_text


def removed_working_folder(tmp_path, monkeypatch):
    """Leave the test in a folder that is gone: where a shell is left by `rm -r` of its own folder."""
    folder = tmp_path / 'gone'
    folder.mkdir()
    monkeypatch.chdir(folder)
    folder.rmdir()


def test_a_removed_working_folder_does_not_stop_an_install_or_a_print_that_names_absolute_paths(tmp_path, capsys, monkeypatch):
    # the folder is read only for a relative flag path: from here, 1.73 installed and printed, and 1.74 as first built
    # ended in a FileNotFoundError traceback
    removed_working_folder(tmp_path, monkeypatch)
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, [P, '--always-notify', Q])
    assert rc == 0 and 'restart' in systemctl.verbs()
    assert conf.read_text() == '[watch]\npatterns = %s\n\n[notify]\nalways_notify = %s\n' % (P, Q)
    capsys.readouterr()
    assert fw.main(['--print-unit', P, '--always-notify', Q]) == 0
    assert 'ExecStart=' in capsys.readouterr().out


@pytest.mark.parametrize('flags', [['p.txt'], [P, '--always-notify', 'q.txt'], [P, '-o', 'captures']],
                         ids=['pattern', 'always-notify', 'output folder'])
@pytest.mark.parametrize('print_unit', [False, True], ids=['install', 'print-unit'])
def test_a_removed_working_folder_with_a_relative_flag_path_is_a_message_that_names_the_path(tmp_path, capsys, monkeypatch,
                                                                                            flags, print_unit):
    removed_working_folder(tmp_path, monkeypatch)
    relative = flags[-1]
    if print_unit:
        rc = fw.main(['--print-unit'] + flags)
        assert not os.path.exists(fw.DEFAULT_CONFIG_PATH)
    else:
        rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, flags)
        assert systemctl.calls == []
        assert conf.read_text() == '[watch]\npatterns = ' + P + '\n'
        assert (unit_dir / 'firewatcher.service').read_text() == OLD_UNIT
    captured = capsys.readouterr()
    assert rc == 2 and captured.out == ''
    assert captured.err == "cannot make the path '%s' absolute: the folder the install runs in is gone (No such file or directory)\n" % relative


def test_a_removed_working_folder_does_not_stop_an_install_over_a_config_that_holds_a_relative_path(tmp_path, monkeypatch):
    # the config's path is read from /, as the service reads it: the folder is not looked up for it, so it is no reason to
    # refuse (a lookup for every relative path would refuse this one, and no other test would fail)
    relative = os.path.relpath(P, '/')
    assert not os.path.isabs(relative)
    removed_working_folder(tmp_path, monkeypatch)
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['-t', '60'], '[watch]\npatterns = %s\n' % relative)
    assert rc == 0 and 'restart' in systemctl.verbs()
    assert conf.read_text() == '[watch]\npatterns = %s\ncapture_time = 60\n' % relative


@pytest.mark.parametrize('argv', [['--install-service'], ['--print-unit'], []], ids=['install', 'print-unit', 'watch'])
def test_a_relative_config_path_from_a_removed_working_folder_is_a_message_that_names_the_path(tmp_path, capsys, monkeypatch, argv):
    # a message, as for --requires-mounts-for (1.73: a traceback for --config)
    removed_working_folder(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as exit_info:
        fw.main(argv + ['--config', 'site.conf', P])
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == '' and captured.err.endswith(
        "--config cannot make 'site.conf' absolute: [Errno 2] No such file or directory\n")
    assert 'Traceback' not in captured.err and os.listdir(str(tmp_path)) == []


def test_a_relative_path_that_starts_with_a_comment_character_is_written_absolute_and_read_back(tmp_path, monkeypatch):
    # after the first path of a list the config's reader would take `#b.txt` for a comment; as <folder>/#b.txt it is a path
    folder = tmp_path / 'folder'
    folder.mkdir()
    for name in ('#b.txt', ';c.txt'):
        (folder / name).write_text('HIT\n')
    monkeypatch.chdir(folder)
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, [P, '#b.txt', ';c.txt'])
    assert rc == 0
    assert service_settings((unit_dir / 'firewatcher.service').read_text()).pattern_file == [P, '%s/#b.txt' % folder, '%s/;c.txt' % folder]


def test_a_pattern_folder_with_a_trailing_slash_that_is_not_there_is_made_and_seeded_where_the_flag_names_it(tmp_path, monkeypatch):
    # abspath drops the slash that says the path is a folder to make: the seeding looks for it
    monkeypatch.chdir(tmp_path)
    rc, systemctl, conf, unit_dir = over_a_running_unit(tmp_path, ['mine/'])
    assert rc == 0
    assert sorted(os.listdir(str(tmp_path / 'mine'))) == sorted(fw.EXAMPLE_PATTERNS)
    assert 'patterns = %s/mine/\n' % tmp_path in conf.read_text()


def test_a_pattern_refusal_makes_no_folder(tmp_path, capsys):
    out = tmp_path / 'captures'
    rc = fw.install_service(parse_cli(['--install-service', '-o', str(out), str(tmp_path / 'typo.txt')]),
                            systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                            command=['/bin/sh'])
    assert rc == 2 and 'No usable patterns' in capsys.readouterr().err
    assert not out.exists() and not (tmp_path / 'units').exists() and not os.path.exists(fw.DEFAULT_CONFIG_PATH)
    # tmp_path is where the test points the default config, output and pattern folders: none of them is made
    assert os.listdir(str(tmp_path)) == []


def not_a_file(path):
    return ('the unit would run %s, which is not a file (start the install from the file the service is to run: '
            'firewatcher --install-service, or python3 FILE --install-service)' % path)


def test_under_no_enable_a_missing_pattern_file_and_a_program_file_that_is_not_there_are_warnings(tmp_path, capsys):
    # an install staged before the files are deployed: nothing starts, so nothing exits (1.73 wrote it, exit 0)
    exe = tmp_path / 'fw'
    out = tmp_path / 'captures'
    calls = []
    later = tmp_path / 'site.regex'
    rc = fw.install_service(parse_cli(['--install-service', '--no-enable', '-o', str(out), str(later)]),
                            systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=systemctl_recorder(calls),
                            command=[sys.executable, str(exe)])
    err = capsys.readouterr().err
    assert rc == 0, err
    assert err.splitlines() == [
        'Warning: %s: the service cannot start until it can be run' % not_a_file(exe),
        "Warning: No usable patterns in ['%s']: the service would exit at start until the files are there" % later]
    assert [call[0] for call in calls] == ['daemon-reload'] and out.is_dir()
    assert (tmp_path / 'units' / 'firewatcher.service').exists() and os.path.exists(fw.DEFAULT_CONFIG_PATH)


def test_print_unit_runs_neither_the_pattern_check_nor_the_program_check_and_writes_nothing(tmp_path, capsys, monkeypatch):
    # it prints the unit an install would write, and works where the files are not (a host that copies the unit elsewhere)
    exe = tmp_path / 'fw'
    monkeypatch.setattr(fw, 'resolve_command', lambda: [sys.executable, str(exe)])
    # a folder an install would make and seed, and the output folder it would make
    assert fw.main(['--print-unit', '-o', str(tmp_path / 'captures'), str(tmp_path / 'typo.txt'), str(tmp_path / 'new.d')]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith('[Unit]') and exec_start_words(captured.out)[:2] == [sys.executable, str(exe)]
    assert 'No usable patterns' not in captured.err and 'not a file' not in captured.err
    assert os.listdir(str(tmp_path)) == []


@pytest.mark.parametrize('given', [True, False], ids=['command given', 'command resolved'])
@pytest.mark.parametrize('how', ['-c', 'missing', 'a folder'])
def test_a_start_from_no_file_refuses_the_install_before_anything_is_written(tmp_path, capsys, monkeypatch, how, given):
    # python3 -c has no file for the unit to run (its argv[0] is '-c'); the restart at the end would stop a running service
    # for one that cannot start. python3 FOLDER --install-service runs a __main__.py in it, which the unit is not to guess.
    monkeypatch.chdir(tmp_path)
    exe = tmp_path / ('-c' if how == '-c' else 'fw')
    if how == 'a folder':
        exe.mkdir()
    unit_dir = tmp_path / 'system'
    out = tmp_path / 'captures'
    calls = []
    kwargs = {}
    if given:
        kwargs['command'] = [sys.executable, str(exe)]
    else:
        started_as(monkeypatch, ['-c' if how == '-c' else str(exe), '--install-service'], sys.executable)
    args = parse_cli(['--install-service', '-o', str(out), P])
    rc = fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl_recorder(calls), **kwargs)
    assert rc == 2 and capsys.readouterr().err == 'cannot install: %s\n' % not_a_file(exe)
    assert calls == [] and not unit_dir.exists() and not out.exists() and not os.path.exists(fw.DEFAULT_CONFIG_PATH)
    # made a file, the same command goes through, whatever its mode
    if how == 'a folder':
        exe.rmdir()
    a_copy(exe, 0o644)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl_recorder(calls),
                              **kwargs) == 0
    assert exec_start_words((unit_dir / 'firewatcher.service').read_text())[:2] == [sys.executable, str(exe)]


def test_main_install_refuses_a_bad_mount_path_with_exit_2_and_no_traceback(tmp_path, capsys):
    out = tmp_path / 'captures'
    with pytest.raises(SystemExit) as exit_info:
        fw.main(['--install-service', '-o', str(out), '--requires-mounts-for', '/mnt/a\rb', str(tmp_path / 'p.d')])
    assert exit_info.value.code == 2
    assert 'Traceback' not in capsys.readouterr().err
    assert not out.exists() and not os.path.exists(fw.DEFAULT_CONFIG_PATH)


def test_install_writes_a_quoted_mount_path_to_the_unit(tmp_path):
    unit_dir = tmp_path / 'system'
    parsed = parse_cli(['--install-service', '--no-enable', '-o', str(tmp_path / 'out'),
                        '--requires-mounts-for', '/mnt/my logs', str(tmp_path / 'p.d')])
    assert fw.install_service(parsed, systemd_available=True, unit_dir=str(unit_dir),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    assert 'RequiresMountsFor="/mnt/my logs"\n' in (unit_dir / 'firewatcher.service').read_text()


# --- values that are not UTF-8 ---
# Python decodes argv, paths and the environment with surrogateescape: bytes the locale cannot decode (every
# non-ASCII byte on Python 3.6 under a C locale) arrive as lone surrogates. An install writes them as the UTF-8
# text they spell, and refuses bytes that are not UTF-8, which no config or unit file can hold.

def not_utf8(path):
    return (str(path).encode() + b'/caf\xe9').decode('utf-8', 'surrogateescape')


def c_locale_utf8(path):
    # valid UTF-8 that Python 3.6 under a C locale reads as escaped bytes
    return (str(path).encode() + b'/caf\xc3\xa9').decode('ascii', 'surrogateescape')


def install_refused_and_nothing_written(root, flags, capsys):
    args = parse_cli(['--install-service', '--ntfy-url', 'https://ntfy.example/private-topic'] + flags)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(root / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 2, flags
    assert os.listdir(str(root)) == [], flags
    err = capsys.readouterr().err
    # the message never shows a secret: one value may be the private ntfy topic
    assert 'UTF-8' in err and 'private-topic' not in err and 'Traceback' not in err, flags
    return err


def test_a_value_that_is_not_utf8_is_refused_before_anything_is_written(tmp_path, monkeypatch, capsys):
    root = tmp_path / 'root'
    root.mkdir()
    monkeypatch.setattr(fw, 'DEFAULT_PATTERNS_DIR', str(root / 'patterns.d'))
    monkeypatch.setattr(fw, 'DEFAULT_CONFIG_PATH', str(root / 'etc' / 'firewatcher.conf'))
    for flags in (['-o', not_utf8(root)], ['--llm-notes', not_utf8('note')], [not_utf8(root)],
                  ['-o', str(root / 'out'), '--requires-mounts-for', not_utf8(root)]):
        install_refused_and_nothing_written(root, flags, capsys)


def test_a_value_that_is_not_utf8_is_refused_with_a_config_that_exists(tmp_path, capsys):
    # The folder goes into the config then, as UTF-8 text: a value that is not UTF-8 is refused there too.
    root = tmp_path / 'root'
    root.mkdir()
    conf = tmp_path / 'fw.conf'
    before = '[watch]\npatterns = ' + P + '\n'
    conf.write_text(before)
    args = parse_cli(['--install-service', '--no-enable', '--config', str(conf), '-o', not_utf8(root)])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(root / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 2
    assert os.listdir(str(root)) == [] and not os.path.exists(not_utf8(root)) and conf.read_text() == before
    assert 'UTF-8' in capsys.readouterr().err
    # escaped UTF-8 goes into the config as the text it spells
    args = parse_cli(['--install-service', '--no-enable', '--config', str(conf), '-o', c_locale_utf8(root)])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(root / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    no_warning(capsys)
    assert conf.read_bytes().decode('utf-8') == before + 'output_folder = %s/caf\u00e9\n' % root


def test_a_path_python_3_6_hands_over_escaped_goes_into_the_unit_as_the_utf8_it_spells(tmp_path, capsys):
    # Python 3.6 under a C locale hands every non-ASCII byte over as an escaped surrogate. The unit is text in UTF-8: the
    # escaped bytes become the characters they spell, or the write raises (a ValueError, not an OSError: a traceback). The
    # unit's and the config's bytes are read back here as UTF-8, not converted by the test.
    escaped = c_locale_utf8(tmp_path)
    here = os.fsencode(str(tmp_path))
    args = parse_cli(['--install-service', '--no-enable', '--requires-mounts-for', escaped, '-o', escaped,
                      str(tmp_path / 'p.d')])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    no_warning(capsys)
    unit = (tmp_path / 'units' / 'firewatcher.service').read_bytes().decode('utf-8')
    assert 'RequiresMountsFor=%s/caf\u00e9\n' % tmp_path in unit
    with open(fw.DEFAULT_CONFIG_PATH, 'rb') as config:
        assert 'output_folder = %s/caf\u00e9\n' % tmp_path in config.read().decode('utf-8')
    # over a config whose own name is such a path: the unit names it as the text it spells
    with open(here + b'/caf\xc3\xa9.conf', 'wb') as config:
        config.write(b'[watch]\npatterns = ' + P.encode() + b'\n')
    args = parse_cli(['--install-service', '--no-enable', '--config', escaped + '.conf', '-t', '5'])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    no_warning(capsys)
    unit = (tmp_path / 'units' / 'firewatcher.service').read_bytes().decode('utf-8')
    assert 'ExecStart=/bin/sh --config %s/caf\u00e9.conf\n' % tmp_path in unit


def test_a_non_ascii_path_and_note_are_written_as_utf8(tmp_path, capsys):
    # Under a UTF-8 locale (Python 3.7 and later under a C locale too) 'café' arrives as text and is installed.
    try:
        folder = str(tmp_path / 'café')
        os.fsencode(folder)
    except UnicodeEncodeError:
        pytest.skip('this locale cannot spell it (Python 3.6 under a C locale hands over escaped bytes instead)')
    args = parse_cli(['--install-service', '--no-enable', '-o', folder, '--llm-notes', 'café build box',
                      str(tmp_path / 'p.d')])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    no_warning(capsys)
    again = fw.resolve_settings(parse_cli(['--config', fw.DEFAULT_CONFIG_PATH]), environ={})
    assert again.output_folder == folder and again.llm_notes == 'café build box'
    # with the config there, they are its values already: the file is not written
    stamp = os.stat(fw.DEFAULT_CONFIG_PATH)
    args = parse_cli(['--install-service', '--no-enable', '-o', folder, '--llm-notes', 'café build box'])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    no_warning(capsys)
    again = os.stat(fw.DEFAULT_CONFIG_PATH)
    assert (again.st_ino, again.st_mtime_ns) == (stamp.st_ino, stamp.st_mtime_ns)


@pytest.mark.parametrize('key', [b'k\xe9'.decode('utf-8', 'surrogateescape'), 'sk-secret-key'])
def test_a_secret_that_is_not_written_is_no_reason_to_refuse(tmp_path, monkeypatch, capsys, key):
    # With a config already there, the API key from the environment goes into neither file: the service takes it from
    # its own environment, and a key that is not UTF-8 is no reason to refuse an install that never writes it.
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    monkeypatch.setenv('FIREWATCHER_LLM_API_KEY', key)
    args = parse_cli(['--install-service', '--no-enable', '--config', str(conf), '-o', str(tmp_path / 'out')])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(tmp_path / 'units'),
                              systemctl=ok_systemctl, command=['/bin/sh']) == 0
    no_warning(capsys)
    unit = (tmp_path / 'units' / 'firewatcher.service').read_text()
    assert conf.read_text() == '[watch]\npatterns = ' + P + '\noutput_folder = %s\n' % (tmp_path / 'out')
    assert key not in unit
    assert fw.main(['--print-unit', '--config', str(conf), P]) == 0


def test_print_unit_refuses_what_the_install_refuses(tmp_path, capsys):
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    conf = tmp_path / 'firewatcher.conf'
    conf.write_text('')
    assert fw.main(['--print-unit', '--config', str(conf), '--unit-name', 'a b', str(pat)]) == 2
    assert 'unit name must be one systemd can load' in capsys.readouterr().err
    assert fw.main(['--print-unit', '--config', str(conf), '--unit-name', 'good', str(pat)]) == 0


def refused_with_nothing_written(tmp_path, argv, unit_dir, capsys):
    """The install of argv over unit_dir is exit 2 with one line on stderr, which is returned; no systemctl ran, and the
    folders it would make (the default pattern folder, which it would seed, and -o) are not there."""
    unit = unit_dir / 'firewatcher.service'
    systemctl = Systemctl(str(unit))
    args = parse_cli(['--install-service', '-o', str(tmp_path / 'out')] + argv)
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=systemctl, command=['/bin/sh']) == 2
    err = capsys.readouterr().err
    assert len(err.splitlines()) == 1 and 'Traceback' not in err, err
    assert systemctl.calls == [] and not os.path.exists(fw.DEFAULT_CONFIG_PATH) and not (tmp_path / 'out').exists()
    assert not os.path.exists(fw.DEFAULT_PATTERNS_DIR)
    assert os.listdir(str(unit_dir)) == ['firewatcher.service']
    return err


@pytest.mark.parametrize('no_enable', [[], ['--no-enable']])
def test_a_masked_unit_is_refused_before_anything_is_written_and_dev_null_stays(tmp_path, monkeypatch, capsys, no_enable):
    # `systemctl mask` makes the unit file a link to /dev/null, which cannot be enabled. 1.70 to 1.73 wrote the unit into it,
    # and the undo of the failed enable then removed /dev/null as a file the install had created; the unit's rename would
    # replace /dev/null itself. As root a device made in tmp_path stands for /dev/null (named by os.devnull, which the
    # install compares with), so a slip here never touches the machine's own; as any other user the real one is used,
    # which that user could not replace or remove either.
    null = os.devnull
    if os.geteuid() == 0:
        null = str(tmp_path / 'null')
        try:
            os.mknod(null, 0o666 | stat.S_IFCHR, os.makedev(1, 3))
        except OSError as exc:
            pytest.skip('this container cannot make a device: %s' % exc)
        monkeypatch.setattr(os, 'devnull', null)
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').symlink_to(null)
    err = refused_with_nothing_written(tmp_path, no_enable, unit_dir, capsys)
    assert err == 'cannot install: %s is masked (a link to %s): systemctl unmask -- firewatcher.service\n' % (
        unit_dir / 'firewatcher.service', null)
    assert os.readlink(str(unit_dir / 'firewatcher.service')) == null and stat.S_ISCHR(os.stat(null).st_mode)


@pytest.mark.parametrize('no_enable', [[], ['--no-enable']])
def test_a_link_to_a_missing_dev_null_is_refused_too_and_nothing_is_made_there(tmp_path, monkeypatch, capsys, no_enable):
    # A host whose /dev/null an earlier version removed (the undo of a failed enable did) keeps the masked unit's link, and
    # writing through it would make a regular file at /dev/null. os.devnull names a path in tmp_path that is not there, never
    # the machine's own device; the message adds that it is missing, which a reboot makes again.
    gone = str(tmp_path / 'gone')
    monkeypatch.setattr(os, 'devnull', gone)
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    (unit_dir / 'firewatcher.service').symlink_to(gone)
    err = refused_with_nothing_written(tmp_path, no_enable, unit_dir, capsys)
    assert err == ('cannot install: %s is masked (a link to %s): systemctl unmask -- firewatcher.service (%s is missing here; '
                   'a reboot makes it again)\n' % (unit_dir / 'firewatcher.service', gone, gone))
    assert os.readlink(str(unit_dir / 'firewatcher.service')) == gone and not os.path.lexists(gone)


@pytest.mark.parametrize('link', [False, True])
@pytest.mark.parametrize('no_enable', [[], ['--no-enable']])
def test_a_unit_path_that_is_a_folder_is_refused_before_anything_is_written(tmp_path, capsys, link, no_enable):
    # exit 1 after the config was written, in 1.70 to 1.73
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    folder = unit_dir / 'firewatcher.service'
    if link:
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir()
        folder.symlink_to(elsewhere)
    else:
        folder.mkdir()
    err = refused_with_nothing_written(tmp_path, no_enable, unit_dir, capsys)
    assert err.startswith('cannot install: %s is not a file (' % folder) and 'unmask' not in err
    assert os.path.islink(str(folder)) == link and folder.is_dir() and os.listdir(str(folder)) == []


def test_a_link_to_a_file_at_the_unit_path_is_written_through_and_stays_a_link(tmp_path, capsys):
    # what the refusal of a unit path that is no file must not take: `systemctl link` and `ln -s` leave one like this
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    target = tmp_path / 'elsewhere.service'
    target.write_text(OLD_UNIT)
    link = unit_dir / 'firewatcher.service'
    link.symlink_to(target)
    args = parse_cli(['--install-service', '--no-enable', '-o', str(tmp_path / 'out'), P])
    assert fw.install_service(args, systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    assert os.path.islink(str(link)) and os.readlink(str(link)) == str(target)
    assert exec_start_words(target.read_text()) == ['/bin/sh', '--config', fw.DEFAULT_CONFIG_PATH]
    assert 'cannot install' not in capsys.readouterr().err


@pytest.mark.parametrize('dangling', [True, False])
def test_a_link_at_the_unit_path_is_written_through_and_stays_after_a_failed_step(tmp_path, dangling):
    # the unit is renamed over the link's target, never over the link; nothing is undone (1.70 to 1.74 removed the file a
    # failed step had made at a dangling link's target). A new unit is 0644, one that was there keeps its mode.
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    target = tmp_path / 'elsewhere.service'
    if not dangling:
        target.write_text(OLD_UNIT)
        os.chmod(str(target), 0o640)
    link = unit_dir / 'firewatcher.service'
    link.symlink_to(target)
    systemctl = Systemctl(str(link), lambda cmd: 7 if 'daemon-reload' in cmd else 0)
    rc = fw.install_service(parse_cli(['--install-service', str(tmp_path / 'p.d')]), systemd_available=True,
                            unit_dir=str(unit_dir), command=['/bin/sh'], systemctl=systemctl)
    assert rc == 7
    assert os.path.islink(str(link)) and os.readlink(str(link)) == str(target)
    assert exec_start_words(target.read_text()) == ['/bin/sh', '--config', fw.DEFAULT_CONFIG_PATH]
    assert os.stat(str(target)).st_mode & 0o7777 == (0o644 if dangling else 0o640)
    assert [name for name in os.listdir(str(tmp_path)) if name.endswith('.install.tmp')] == []


def test_a_new_unit_is_0644_whatever_the_umask_and_one_that_was_there_keeps_its_mode(tmp_path):
    # any local user may read a unit (systemctl cat shows it), and it holds no setting: 1.74 made a new one 0666 less the
    # umask, and wrote one that was there in place
    unit_dir = tmp_path / 'system'
    unit = unit_dir / 'firewatcher.service'
    argv = ['--install-service', '--no-enable', P]
    umask = os.umask(0o077)
    try:
        assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                                  command=['/bin/sh']) == 0
    finally:
        os.umask(umask)
    assert unit.stat().st_mode & 0o7777 == 0o644
    # one with another text is replaced; the mode it had stays
    text = unit.read_text()
    os.chmod(str(unit), 0o600)
    unit.write_text(OLD_UNIT)
    inode = unit.stat().st_ino
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    assert unit.read_text() == text and unit.stat().st_mode & 0o7777 == 0o600 and unit.stat().st_ino != inode


def test_a_unit_that_holds_the_text_and_one_more_line_is_replaced(tmp_path):
    # only a unit that holds exactly the text is current: a line added by hand is not kept (1.74 wrote the unit every time)
    unit_dir = tmp_path / 'system'
    unit = unit_dir / 'firewatcher.service'
    argv = ['--install-service', '--no-enable', P]
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    text = unit.read_text()
    unit.write_text(text + 'Environment=BY_HAND=1\n')
    assert fw.install_service(parse_cli(argv), systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl,
                              command=['/bin/sh']) == 0
    assert unit.read_text() == text


def test_a_unit_that_cannot_be_read_is_replaced_not_taken_for_current(tmp_path, monkeypatch):
    # what it holds is not known, and a rename needs no read access to the file it replaces. The read is refused here
    # for whoever runs the tests: as root a mode of 0 still reads
    unit_dir = tmp_path / 'system'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    unit.write_text(OLD_UNIT)
    real_open = open
    refused = []

    def refused_for_the_unit(path, *args, **kwargs):
        if str(path) == str(unit):
            refused.append(path)
            raise PermissionError(errno.EACCES, 'Permission denied', str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(fw, 'open', refused_for_the_unit, raising=False)
    assert fw.install_service(parse_cli(['--install-service', '--no-enable', P]), systemd_available=True,
                              unit_dir=str(unit_dir), systemctl=ok_systemctl, command=['/bin/sh']) == 0
    assert refused == [str(unit)]
    assert unit.read_text() != OLD_UNIT and unit.read_text().startswith('[Unit]')


@pytest.mark.parametrize('refused', ['chown', 'chmod'])
@pytest.mark.parametrize('which', ['config', 'unit'])
def test_an_owner_or_mode_that_cannot_be_set_stops_that_write_and_leaves_the_old_file_whole(tmp_path, capsys, monkeypatch,
                                                                                            which, refused):
    # each new file takes the owner and mode of the file it replaces before it takes its place, where they differ from its
    # own: where that is refused (a mount that refuses chown or chmod), the write stops there, the old file is whole, and
    # nothing is left beside it
    unit_dir = tmp_path / 'units'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    unit.write_text(OLD_UNIT)
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    # the new file is made 0600: the config is 0600 too when the unit is under test, so that the unit's write is the one that
    # needs the chmod (with the config under test the unit's write is not reached: the config's stops the install first)
    os.chmod(str(unit), 0o644)
    os.chmod(str(conf), 0o644 if which == 'config' else 0o600)
    before = {'config': stamp(conf), 'unit': stamp(unit)}
    under_test = str(conf if which == 'config' else unit)
    calls = []
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if refused == 'chown' and str(path) == under_test:
            # a file that belongs to someone else, so that the new one has to take its owner
            fields = list(info)
            fields[4] += 1
            return os.stat_result(fields)
        return info

    def refuse(fd, *args):
        calls.append(args)
        raise PermissionError(errno.EPERM, 'Operation not permitted')

    systemctl = Systemctl(str(unit))
    with monkeypatch.context() as patched:
        patched.setattr(fw.os, 'f' + refused, refuse)
        patched.setattr(fw.os, 'stat', stat)
        rc, _text = install_over(conf, ['-t', '15'], unit_dir, systemctl=systemctl)
    assert rc == 1 and systemctl.calls == [] and len(calls) == 1
    err = capsys.readouterr().err
    assert err.count('\n') == 1 and 'cannot write %s ' % which in err and 'Operation not permitted' in err
    assert stamp(unit) == before['unit'] and (stamp(conf) == before['config']) == (which == 'config')
    assert os.listdir(str(unit_dir)) == ['firewatcher.service']
    assert [name for name in os.listdir(str(tmp_path)) if name.endswith('.install.tmp')] == []


def test_a_file_that_has_the_owner_and_mode_its_new_one_is_made_with_needs_no_chown_or_chmod(tmp_path, monkeypatch):
    # a mount that refuses a chown or a chmod (NFS with root_squash, CIFS) takes a file that has the owner and the mode
    # already, and 1.74 wrote the unit in place with neither: 1.75 as first built stopped there with exit 1
    unit_dir = tmp_path / 'units'
    unit_dir.mkdir()
    unit = unit_dir / 'firewatcher.service'
    unit.write_text(OLD_UNIT)
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    for path in (unit, conf):
        os.chmod(str(path), 0o600)
    calls = []

    def refuse(fd, *args):
        calls.append(args)
        raise PermissionError(errno.EPERM, 'Operation not permitted')

    monkeypatch.setattr(fw.os, 'fchown', refuse)
    monkeypatch.setattr(fw.os, 'fchmod', refuse)
    umask = os.umask(0o022)
    try:
        rc, text = install_over(conf, ['-t', '15'], unit_dir)
    finally:
        os.umask(umask)
    assert rc == 0 and calls == [] and text != OLD_UNIT
    assert conf.read_text() == '[watch]\npatterns = %s\ncapture_time = 15\n' % P


@pytest.mark.parametrize('flag, key', [('-o', 'output_folder'), ('--fallback-folder', 'fallback_folder'),
                                       ('--position-file', 'position_file'), ('--log-file', 'log_file')])
def test_a_relative_path_given_to_the_install_is_written_absolute_from_its_folder(tmp_path, monkeypatch, flag, key):
    # the service starts in /: 1.74 wrote `sub/x` as given, and the service wrote under /sub/x while the install made
    # the output folder in the folder it ran in
    here = tmp_path / 'here'
    here.mkdir()
    monkeypatch.chdir(here)
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = ' + P + '\n')
    rc, _unit = install_over(conf, [flag, 'sub/x'], tmp_path / 'units')
    assert rc == 0 and '%s = %s' % (key, here / 'sub' / 'x') in conf.read_text().splitlines()
    assert getattr(fw.resolve_settings(parse_cli(['--config', str(conf)])), key) == str(here / 'sub' / 'x')
    # the output folder is made where the service writes, and nothing else is made
    assert (here / 'sub' / 'x').is_dir() == (flag == '-o') and os.listdir(str(here)) == (['sub'] if flag == '-o' else [])
    config = aged_stamp(conf)
    assert install_over(conf, [flag, 'sub/x'], tmp_path / 'units')[0] == 0 and stamp(conf) == config


def test_a_relative_output_folder_the_config_holds_is_made_where_the_service_writes(tmp_path, monkeypatch):
    here = tmp_path / 'here'
    here.mkdir()
    monkeypatch.chdir(here)
    conf = tmp_path / 'fw.conf'
    text = '[watch]\npatterns = %s\noutput_folder = %s\n' % (P, os.path.relpath(str(tmp_path / 'out'), '/'))
    conf.write_text(text)
    rc, _unit = install_over(conf, ['-t', '15'], tmp_path / 'units')
    assert rc == 0 and (tmp_path / 'out').is_dir() and os.listdir(str(here)) == []
    # the config keeps the path as it holds it: the service reads it from / too
    assert conf.read_text() == text + 'capture_time = 15\n'


def test_an_empty_output_folder_flag_is_not_given_so_the_configs_relative_folder_is_made_where_the_service_writes(
        tmp_path, monkeypatch):
    # `-o ''` means the default, as the config's reader takes an empty value, so it leaves the config's folder as it is,
    # which the service reads from /: made where it writes, not under the folder the install runs in
    here = tmp_path / 'here'
    here.mkdir()
    monkeypatch.chdir(here)
    conf = tmp_path / 'fw.conf'
    text = '[watch]\npatterns = %s\noutput_folder = %s\n' % (P, os.path.relpath(str(tmp_path / 'out'), '/'))
    conf.write_text(text)
    rc, _unit = install_over(conf, ['-o', ''], tmp_path / 'units')
    assert rc == 0 and (tmp_path / 'out').is_dir() and os.listdir(str(here)) == [] and conf.read_text() == text


@pytest.mark.parametrize('no_enable', [[], ['--no-enable']])
def test_a_pattern_file_given_with_a_trailing_slash_is_not_made_a_folder(tmp_path, capsys, no_enable):
    # 1.74 took `p.txt/` for a folder to make, and the install ended in a FileExistsError traceback; now it is the pattern
    # source the service could not load (exit 2), or under --no-enable a warning
    unit_dir = tmp_path / 'system'
    rc = fw.install_service(parse_cli(['--install-service', '-o', str(tmp_path / 'out')] + no_enable + [P + '/']),
                            systemd_available=True, unit_dir=str(unit_dir), systemctl=ok_systemctl, command=['/bin/sh'])
    captured = capsys.readouterr()
    assert 'Traceback' not in captured.err and open(P).read() == 'HIT\n'
    assert captured.err == ("%sNo usable patterns in ['%s/']: the service would exit at start%s\n"
                            % ('Warning: ' if no_enable else '', P, ' until the files are there' if no_enable else ', so it is not installed'))
    assert rc == (0 if no_enable else 2) and os.path.exists(fw.DEFAULT_CONFIG_PATH) == bool(no_enable)
    # the file is there, so the line says what is wrong with the path, not that it is missing
    assert 'Pattern file %s/ is a file, not a folder: drop the trailing slash\n' % P in captured.out
    assert 'not found' not in captured.out


def test_an_output_folder_that_cannot_be_made_is_a_warning_and_the_install_goes_on(tmp_path, capsys):
    # a capture makes its month folder, and the output folder with it, at each capture, and goes on in the fallback folder
    # where it cannot: an install is no reason to stop on it (1.73 and 1.74 ended in a traceback)
    blocker = tmp_path / 'captures'
    blocker.write_text('')  # a file where a folder should be
    out = blocker / 'sub'
    systemctl = Systemctl(str(tmp_path / 'system' / 'firewatcher.service'))
    rc = fw.install_service(parse_cli(['--install-service', '-o', str(out), P]), systemd_available=True,
                            unit_dir=str(tmp_path / 'system'), systemctl=systemctl, command=['/bin/sh'])
    assert rc == 0 and systemctl.verbs() == ['daemon-reload', 'enable']
    assert capsys.readouterr().err == 'Warning: cannot make the output folder %s: Not a directory; each capture tries again\n' % out
    assert 'output_folder = %s' % out in open(fw.DEFAULT_CONFIG_PATH).read()
