import errno
import os

import pytest

import firewatcher as fw
from conftest import P, exec_start_words, fake_exists, install_over, parse_cli, use_journal

# --- log source ---

def test_log_source_command_filter_only_journalctl(monkeypatch):
    use_journal(monkeypatch)
    parsed = parse_cli(['--filter_only', 'p.txt'])
    cmd = fw.log_source_command(parsed)
    assert cmd[0] == 'journalctl'
    assert '--follow' not in cmd
    assert '--no-pager' in cmd
    cmd2 = fw.log_source_command(parse_cli(['p.txt']))
    assert '--follow' in cmd2
    assert '--no-pager' in cmd2
    assert '--lines=20' in cmd2


def test_a_typed_filter_only_reads_the_whole_journal_as_it_reads_a_whole_file(tmp_path, monkeypatch):
    # 1.83 read its last 20 entries, where a file was read whole
    use_journal(monkeypatch)
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\ntail_lines = 20\n')  # as every config an install writes has it
    whole = ['journalctl', '--all', '--no-pager']
    assert fw.log_source_command(parse_cli(['--config', str(conf), '--filter-only', 'p.txt'])) == whole
    assert fw.log_source_command(parse_cli(['--config', str(conf), '--filter-only', '--tail-lines', '5', 'p.txt'])) == whole + ['--lines=5']
    # in the config it may be a service's, which systemd starts again each time it ends
    conf.write_text('[watch]\nfilter_only = true\n')
    assert fw.log_source_command(parse_cli(['--config', str(conf), 'p.txt'])) == whole + ['--lines=20']


def test_log_source_command_log_file_cat_vs_tail(monkeypatch):
    monkeypatch.setattr(fw.shutil, 'which', lambda name: None)
    parsed = parse_cli(['--filter_only', '--log-file', '/tmp/x.log', 'p.txt'])
    assert fw.log_source_command(parsed) == ['cat', '/tmp/x.log']
    parsed = parse_cli(['--log-file', '/tmp/x.log', '--tail_lines', '+5', 'p.txt'])
    assert fw.log_source_command(parsed) == ['tail', '-n', '+5', '-F', '/tmp/x.log']


def test_log_source_command_falls_back_to_syslog(monkeypatch):
    monkeypatch.setattr(fw.shutil, 'which', lambda name: None)
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists(syslog=True))
    cmd = fw.log_source_command(parse_cli(['p.txt']))
    assert cmd == ['tail', '-n', '20', '-F', '/var/log/syslog']
    cmd = fw.log_source_command(parse_cli(['--filter_only', 'p.txt']))
    assert cmd == ['cat', '/var/log/syslog']


def test_log_source_command_falls_back_to_messages_or_none(monkeypatch):
    monkeypatch.setattr(fw.shutil, 'which', lambda name: None)
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists(messages=True))
    assert fw.log_source_command(parse_cli(['p.txt']))[-1] == '/var/log/messages'
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists())
    assert fw.log_source_command(parse_cli(['p.txt'])) is None


def test_log_source_log_file_wins_over_journalctl(monkeypatch):
    use_journal(monkeypatch)
    cmd = fw.log_source_command(parse_cli(['--log-file', '/tmp/x.log', 'p.txt']))
    assert cmd == ['tail', '-n', '20', '-F', '/tmp/x.log']


def test_log_source_journalctl_custom_tail_lines(monkeypatch):
    use_journal(monkeypatch)
    cmd = fw.log_source_command(parse_cli(['--tail_lines', '7', 'p.txt']))
    assert '--lines=7' in cmd
    assert '--follow' in cmd


def test_journalctl_without_journald_falls_back_to_syslog_files(monkeypatch):
    # journalctl installed, but another init and rsyslog run the host
    monkeypatch.setattr(fw.shutil, 'which', lambda name: '/usr/bin/journalctl' if name == 'journalctl' else None)
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists(syslog=True))
    assert fw.log_source_command(parse_cli(['p.txt'])) == ['tail', '-n', '20', '-F', '/var/log/syslog']
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists(messages=True))
    assert fw.log_source_command(parse_cli(['p.txt'])) == ['tail', '-n', '20', '-F', '/var/log/messages']
    # with no syslog file either, journalctl is still the best guess
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists())
    assert fw.log_source_command(parse_cli(['p.txt']))[0] == 'journalctl'


@pytest.mark.parametrize('name', ['system.journal', '0123456789abcdef0123456789abcdef/system.journal'])
def test_a_journal_is_kept_where_a_file_of_it_is(tmp_path, monkeypatch, name):
    # a journald told to keep nothing (Storage=none) leaves the folders empty; up to 1.84 firewatcher followed that journal, in which
    # nothing ever comes, beside a syslog file that had it all
    monkeypatch.setattr(fw.shutil, 'which', lambda name: '/usr/bin/journalctl')
    monkeypatch.setattr(fw.os.path, 'exists', fake_exists(messages=True))
    file = tmp_path / 'journal' / name
    for step in (lambda: None, lambda: file.parent.mkdir(parents=True), lambda: (file.parent / 'notes.txt').write_text('')):
        step()
        assert fw.log_source_command(parse_cli(['p.txt'])) == ['tail', '-n', '20', '-F', '/var/log/messages']
    file.write_bytes(b'')
    assert fw.log_source_command(parse_cli(['p.txt']))[0] == 'journalctl'


def test_a_journal_that_this_user_may_not_look_for_counts_as_kept(tmp_path, monkeypatch):
    # /run/log/journal/ID is for root and the group systemd-journal: journalctl then says what is missing
    folder = tmp_path / 'journal' / '0123456789abcdef0123456789abcdef'
    folder.mkdir(parents=True)
    real_listdir = os.listdir

    def listdir(path):
        if str(path) == str(folder):
            raise PermissionError(errno.EACCES, 'Permission denied', str(path))
        return real_listdir(path)

    assert not fw._journal_kept()
    monkeypatch.setattr(fw.os, 'listdir', listdir)
    assert fw._journal_kept()


def test_an_empty_tail_lines_flag_is_not_passed_as_in_the_config(tmp_path, monkeypatch):
    # 1.68 started `tail -n ''` and `journalctl --lines=''`, which exit at once; the config's empty value was ignored
    monkeypatch.setattr(fw.shutil, 'which', lambda name: None)
    for flag in ('--tail-lines', '--tail_lines'):
        cmd = fw.log_source_command(parse_cli(['--log-file', '/tmp/x.log', flag, '', 'p.txt']))
        assert cmd == ['tail', '-n', '20', '-F', '/tmp/x.log']
    use_journal(monkeypatch)
    assert '--lines=20' in fw.log_source_command(parse_cli(['--tail-lines', '', 'p.txt']))
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\ntail_lines = 7\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), '--tail-lines', '', 'p.txt']), environ={})
    assert settings.tail_lines == '7'
    # nor does an install with it write it into the config
    rc, unit = install_over(conf, ['--tail-lines', '', P], tmp_path / 'units')
    assert rc == 0 and exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert conf.read_text() == '[watch]\ntail_lines = 7\npatterns = ' + P + '\n'
