import os
import re

import pytest

import firewatcher as fw
from conftest import (P, REAL_OUTPUT_FOLDER, exec_start_words, filter_only_in_config, install_over, install_service, ok_systemctl, parse_cli,
                      render_unit_file, service_settings)


def test_missing_default_config_uses_builtins():
    args = parse_cli(['p.txt'])
    settings = fw.resolve_settings(args, environ={})
    assert settings.capture_time == 300
    assert settings.output_folder == fw.DEFAULT_OUTPUT_FOLDER
    assert settings.tail_lines == '20'
    assert settings.filter_only is False
    assert settings.llm_enabled is False
    assert settings.notify_enabled is False


def test_explicit_missing_config_is_an_error(tmp_path):
    missing = tmp_path / 'missing.conf'
    with pytest.raises(fw.ConfigError, match='not found'):
        fw.resolve_settings(parse_cli(['--config', str(missing), 'p.txt']), environ={})


def test_main_explicit_missing_config(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        fw.main(['--config', str(tmp_path / 'missing.conf')])
    assert exc.value.code != 0
    assert 'not found' in capsys.readouterr().err


def test_cli_overrides_config_and_patterns_replace(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text(
        '[watch]\n'
        'capture_time = 10\n'
        'filter_only = true\n'
        'patterns = /from/config\n'
        '[llm]\n'
        'enabled = true\n'
        'base_url = http://config/v1\n'
        'model = config-model\n'
    )
    settings = fw.resolve_settings(parse_cli([
        '--config', str(conf),
        '-t', '15',
        '--no-filter_only',
        '--llm-model', 'cli-model',
        '/from/cli',
    ]), environ={})
    assert settings.capture_time == 15
    assert settings.filter_only is False
    assert settings.pattern_file == ['/from/cli']
    assert settings.llm_enabled is True
    assert settings.llm_base_url == 'http://config/v1'
    assert settings.llm_model == 'cli-model'


def test_no_llm_overrides_enabled_config_without_model(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[llm]\nenabled = true\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), '--no-llm', 'p.txt']), environ={})
    assert settings.llm_enabled is False


def test_env_overrides_secrets_and_percent_roundtrips(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[llm]\napi_key = fromfile\n[notify]\ntoken = filetoken\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={
        fw.LLM_API_KEY_ENV: 'abc%def',
        fw.NTFY_TOKEN_ENV: 'tok%en',
    })
    assert settings.llm_api_key == 'abc%def'
    assert settings.ntfy_token == 'tok%en'
    dest = tmp_path / 'written.conf'
    fw.write_config_file(str(dest), fw.render_config_text(settings))
    assert (os.stat(dest).st_mode & 0o777) == 0o600
    again = fw.resolve_settings(parse_cli(['--config', str(dest)]), environ={})
    assert again.llm_api_key == 'abc%def'
    assert again.ntfy_token == 'tok%en'


def test_the_line_end_of_a_key_file_is_no_part_of_the_key(tmp_path):
    names = (fw.LLM_API_KEY_ENV, fw.NTFY_TOKEN_ENV, fw.EVENTS_TOKEN_ENV)
    settings = fw.resolve_settings(parse_cli(['p.txt']), environ=dict((name, 'key%d\r\n' % n) for n, name in enumerate(names)))
    assert (settings.llm_api_key, settings.ntfy_token, settings.events_token) == ('key0', 'key1', 'key2')


@pytest.mark.parametrize('hostname, topic_host', [
    ('testhost', 'testhost'),
    ('node.example/\u03c0', 'node-example'),
    ('n' * 80, 'n' * 39),
    ('...///', 'localhost'),
])
def test_generated_config_prefills_compact_valid_ntfy_topic(tmp_path, monkeypatch, hostname, topic_host):
    monkeypatch.setattr(fw.socket, 'gethostname', lambda: hostname)
    conf = tmp_path / 'generated.conf'
    settings = fw.resolve_settings(parse_cli(['p.txt']), environ={})
    fw.write_config_file(str(conf), fw.render_config_text(settings))

    loaded = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    prefix = 'https://ntfy.sh/firewatcher-' + topic_host + '-'
    assert loaded.ntfy_url.startswith(prefix)
    suffix = loaded.ntfy_url[len(prefix):]
    assert re.fullmatch(r'[A-Za-z0-9_-]{12}', suffix)
    topic = loaded.ntfy_url.rsplit('/', 1)[1]
    assert len(topic) <= 64
    assert loaded.notify_enabled is False
    assert loaded.llm_enabled is False
    assert loaded.pattern_file == ['p.txt']


def test_new_configs_get_distinct_topics_without_overwriting_existing_config(tmp_path):
    settings = fw.resolve_settings(parse_cli(['p.txt']), environ={})
    first = tmp_path / 'first.conf'
    second = tmp_path / 'second.conf'
    fw.write_config_file(str(first), fw.render_config_text(settings))
    fw.write_config_file(str(second), fw.render_config_text(settings))
    first_settings = fw.resolve_settings(parse_cli(['--config', str(first)]), environ={})
    second_settings = fw.resolve_settings(parse_cli(['--config', str(second)]), environ={})
    assert first_settings.ntfy_url != second_settings.ntfy_url

    original = first.read_bytes()
    with pytest.raises(FileExistsError):
        fw.write_config_file(str(first), fw.render_config_text(settings))
    assert first.read_bytes() == original


def test_generated_config_preserves_explicit_url_and_special_values(tmp_path):
    settings = fw.resolve_settings(parse_cli([
        '--ntfy-url', 'https://ntfy.example/my-topic', '--notify',
        '/patterns with spaces', '/patterns#hash',
    ]), environ={
        fw.LLM_API_KEY_ENV: 'key%with#hash ; literal',
        fw.NTFY_TOKEN_ENV: 'token%with;semicolon # literal',
    })
    conf = tmp_path / 'generated.conf'
    fw.write_config_file(str(conf), fw.render_config_text(settings))
    loaded = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    assert loaded.ntfy_url == 'https://ntfy.example/my-topic'
    assert loaded.notify_enabled is True
    assert loaded.pattern_file == ['/patterns with spaces', '/patterns#hash']
    assert loaded.llm_api_key == 'key%with#hash ; literal'
    assert loaded.ntfy_token == 'token%with;semicolon # literal'


def test_config_patterns_split_on_commas_and_lines(tmp_path):
    assert fw._ini_patterns([]) == ''
    assert fw._ini_patterns(['/a', '/b']) == '/a\n\t/b'
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = /one, /two\n\t/three\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    assert settings.pattern_file == ['/one', '/two', '/three']


def test_invalid_config_values(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\nfilter_only = maybe\n')
    with pytest.raises(fw.ConfigError, match='boolean'):
        fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    conf.write_text('[watch]\ncapture_time = no\n')
    with pytest.raises(fw.ConfigError, match='integer'):
        fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})


def test_llm_and_notify_require_their_endpoints():
    for flags in (['--llm'], ['--notify'], ['--llm', '--llm-base-url', 'http://127.0.0.1:9/v1']):
        with pytest.raises(fw.ConfigError):
            fw.resolve_settings(parse_cli(flags + ['p.txt']), environ={})


@pytest.mark.parametrize('text, lines', [
    ('[notify]\nenabled = true\nntfy_url = https://ntfy.example/secret-topic-123\npriority = 7\n',
     ['notify.priority must be 1 to 5: 7; using the default 4']),
    ('[notify]\nenabled = true\nntfy_url = ntfy.example/secret-topic-123\n', ['notify.ntfy_url must be .*; going on without ntfy pushes']),
    ('[notify]\nenabled = true\npriority = https://ntfy.example/secret-topic-123\n',
     ['invalid integer for notify.priority; using the default 4', 'notifications require an ntfy topic URL .*; going on without ntfy pushes']),
    ('[notify]\nenabled = yes, please\n', ['invalid boolean for notify.enabled: not true or false; going on without ntfy pushes']),
    ('[notify]\nevents_url = http://ho st/secret-topic-123\n', ['notify.events_url must be .*; going on without the events service']),
    ('[notify]\nevents_url = http://host/\ntimeout = 0\n', ['notify.timeout must be positive: 0; using the default 10']),
    ('[llm]\nenabled = true\n', ['LLM analysis requires base_url and model .*; going on without LLM analysis']),
    ('[llm]\ntimeout = 1m\nmax_bytes = -1\n[notify]\npriority = 0\n',
     ['invalid integer for llm.timeout; using the default 60', 'llm.max_bytes must not be negative: -1; using the default 48000',
      'notify.priority must be 1 to 5: 0; using the default 4']),
    # with an events service the model is off, and a mistake in that URL does not turn it on
    ('[llm]\nenabled = true\nbase_url = http://llm.example/v1\nmodel = m\n[notify]\nevents_url = htps://ho.st/secret-topic-123\n',
     ['notify.events_url must be .*; going on without LLM analysis and the events service']),
    # what 1.83 read past, for its section or its key, does not stop a service that ran
    ('[watch]\ncapture-time = 5m\ndelete-after-months = -1\n', ['invalid integer for watch.capture_time; using the default 300',
                                                                'watch.delete_after_months must not be negative: -1; using the default 0']),
    ('[Watch]\nbuffer_max_mb = lots\nmin_free_percent = 90\n', ['invalid integer for watch.buffer_max_mb; using the default 16',
                                                                   'watch.min_free_percent must be 0 to 50: 90.0; using the default 1']),
])
def test_a_value_that_cannot_be_used_does_not_stop_the_capturing(tmp_path, monkeypatch, capsys, text, lines):
    # 1.83 ended with exit 2, and under a unit was started again every 5 s: nothing was captured for a wrong ntfy priority
    records = []
    monkeypatch.setattr(fw.syslog, 'openlog', lambda *args: None)
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: records.append(args))
    pushes, posts = [], []
    monkeypatch.setattr(fw, 'send_ntfy', lambda url, title, body, priority, token, timeout: pushes.append((priority, timeout)))
    monkeypatch.setattr(fw, 'post_event', lambda url, token, payload, timeout: posts.append(timeout))
    monkeypatch.setattr(fw, 'call_llm', lambda *args: pytest.fail('the model was asked'))
    conf, src, pat = tmp_path / 'fw.conf', tmp_path / 'src.log', tmp_path / 'p.txt'
    # filter_only in the config, under a spelling of [watch] that no case here uses: the run ends with its input and tells as a watch does
    conf.write_text(text + '[WATCH]\nfilter_only = true\n')
    src.write_text('HIT the disk\n')
    pat.write_text('HIT\n')
    assert fw.main(['--config', str(conf), '--log-file', str(src), '-o', str(tmp_path / 'out'), str(pat)]) == 0
    assert len(list((tmp_path / 'out').rglob('hit*.log'))) == 1
    errors = [line for priority, line in records if priority == fw.syslog.LOG_ERR]
    assert len(errors) == len(lines) and all(re.match('firewatcher-self %s$' % line, error) for line, error in zip(lines, errors))
    printed = capsys.readouterr()
    assert 'secret-topic' not in printed.out + printed.err + str(records)
    # a wrong number has a default that does; a switch, a URL or a model has none
    assert pushes == ([(4, 10)] if 'ntfy_url = https' in text else []) and posts == ([10] if 'events_url = http://host/' in text else [])
    # what writes a unit for it still refuses, before anything is written
    for route in (['--print-unit'], ['--install-service', '--no-enable']):
        with pytest.raises(SystemExit) as refused:
            fw.main(['--config', str(conf), str(pat)] + route)
        assert refused.value.code == 2 and lines[0].split(' ')[0] in capsys.readouterr().err


def test_a_mistake_under_watch_still_stops_the_start(tmp_path):
    conf = tmp_path / 'fw.conf'
    for text in ('capture_time = 5m', 'capture_time = -1'):
        conf.write_text('[watch]\n%s\n[notify]\npriority = 7\n' % text)
        with pytest.raises(SystemExit) as refused:
            fw.main(['--config', str(conf), 'p.txt'])
        assert refused.value.code == 2


def test_a_flag_counts_where_the_value_in_the_config_cannot_be_used(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\ncapture-time = 5m\n[notify]\nenabled = ture\nntfy_url = https://ntfy.example/t\npriority = high\ntimeout = 0\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), '--notify', '--ntfy-priority', '5', '--ntfy-timeout', '3', '-t', '60', 'p.txt']),
                                   environ={}, watching=True)
    assert settings.wrong == []
    assert (settings.notify_enabled, settings.ntfy_priority, settings.ntfy_timeout, settings.capture_time) == (True, 5, 3, 60)


@pytest.mark.parametrize('llm', [
    '[llm]\nenabled = true\nbase_url = http://127.0.0.1:9/v1\n',  # no model
    '[llm]\nenabled = true\nbase_url =\nmodel = m\n',  # no base_url
    '[llm]\nenabled = true\nbase_url = https://u:k@gw.example/v1/@cf\nmodel = m\n',  # a URL 1.65 refuses
])
def test_events_url_skips_the_llm_checks(tmp_path, llm):
    # The LLM never runs with events_url set, so a broken [llm] section must not stop firewatcher.
    conf = tmp_path / 'fw.conf'
    conf.write_text(llm + '[notify]\nevents_url = http://127.0.0.1:9/api/events\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    assert settings.llm_enabled and settings.events_url
    # Without events_url the same [llm] section is still refused.
    conf.write_text(llm)
    with pytest.raises(fw.ConfigError, match='llm'):
        fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})


def test_tri_state_flags_reject_both_directions():
    with pytest.raises(SystemExit):
        parse_cli(['--llm', '--no-llm', 'p.txt'])
    with pytest.raises(SystemExit):
        parse_cli(['--notify', '--no-notify', 'p.txt'])
    with pytest.raises(SystemExit):
        parse_cli(['--filter_only', '--no-filter_only', 'p.txt'])


def test_install_writes_the_flags_into_the_existing_config_and_keeps_its_other_lines(tmp_path):
    old_out = tmp_path / 'old-out'
    conf = tmp_path / 'keep.conf'
    conf.write_text('[watch]\n# mine\ncapture_time = 10\noutput_folder = %s\n' % old_out)
    unit_dir = tmp_path / 'system'
    patterns = tmp_path / 'patterns.d'
    rc, text = install_over(conf, ['-t', '15', str(patterns)], unit_dir)
    assert rc == 0
    assert conf.read_text() == '[watch]\n# mine\ncapture_time = 15\noutput_folder = %s\npatterns = %s\n' % (old_out, patterns)
    assert exec_start_words(text) == ['/bin/sh', '--config', str(conf)]


def test_install_rejects_enabled_llm_without_model(tmp_path):
    parsed = parse_cli(['--install-service', '--llm', str(tmp_path / 'p.d')])
    rc = install_service(parsed, systemd_available=True, unit_dir=str(tmp_path / 'system'), systemctl=ok_systemctl, command=['/bin/sh'])
    assert rc == 2
    assert not (tmp_path / 'system' / 'firewatcher.service').exists()


def test_explicit_feature_flags_resolve_and_go_into_an_existing_config_as_false(tmp_path):
    parsed = parse_cli([
        '--print-unit',
        '--llm-base-url', ' http://llm.example/v1 ',
        '--llm-model', ' m ',
        '--llm-timeout', '9',
        '--llm-max-bytes', '1000',
        '--llm',
        '--notify',
        '--ntfy-url', ' https://ntfy.example/t ',
        '--ntfy-priority', '5',
        '--ntfy-timeout', '3',
        '--no-filter_only',
        'p.txt',
    ])
    settings = fw.resolve_settings(parsed, environ={})
    assert settings.llm_base_url == 'http://llm.example/v1'
    assert settings.llm_model == 'm'
    assert settings.llm_timeout == 9
    assert settings.llm_max_bytes == 1000
    assert settings.ntfy_url == 'https://ntfy.example/t'
    assert settings.ntfy_priority == 5
    assert settings.ntfy_timeout == 3
    assert settings.filter_only is False
    # the negations go into an existing config as false
    conf = tmp_path / 'fw.conf'
    conf.write_text('[llm]\nenabled = true\nbase_url = http://llm.example/v1\nmodel = m\n'
                    '[notify]\nenabled = true\nntfy_url = https://ntfy.example/t\n')
    rc, unit = install_over(conf, ['--no-llm', '--no-notify', P], tmp_path / 'units')
    assert rc == 0 and '--no-' not in unit and 'ntfy.example' not in unit
    assert exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert '[llm]\nenabled = false\n' in conf.read_text() and '[notify]\nenabled = false\n' in conf.read_text()
    resolved = service_settings(unit)
    assert (resolved.llm_enabled, resolved.notify_enabled) == (False, False)


def test_print_unit_without_patterns_names_only_the_config():
    # the default pattern folder is written into a config that names none (test_systemd.py), never onto the unit
    unit = render_unit_file(parse_cli(['--print-unit']), command=['/bin/sh'])
    assert exec_start_words(unit) == ['/bin/sh', '--config', fw.DEFAULT_CONFIG_PATH]


def test_unreadable_and_duplicate_config(tmp_path):
    with pytest.raises(fw.ConfigError, match='cannot read'):
        fw._read_config(str(tmp_path / 'missing.conf'))
    conf = tmp_path / 'dup.conf'
    conf.write_text('[watch]\na = 1\n[watch]\nb = 2\n')
    with pytest.raises(fw.ConfigError, match='cannot read'):
        fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})


def test_a_section_header_is_read_the_same_on_every_python(tmp_path):
    # Python 3.6 to 3.9 take the first ] on the line as the header's end and 3.10 and later the last: the same line was
    # one section for one service and another for the install that wrote its file
    text = '[notify] # see [docs]\nenabled = true\nntfy_url = https://ntfy.example/t\n[watch]x]\ncapture_time = 7\n'
    parser = fw._ConfigParser(interpolation=None)
    parser.read_string(text)
    assert parser.sections() == ['notify', 'watch']
    values = fw._config_values(text, 'fw.conf')
    assert values == {'notify_enabled': True, 'ntfy_url': 'https://ntfy.example/t', 'capture_time': 7}
    conf = tmp_path / 'fw.conf'
    conf.write_text(text)
    assert fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={}).notify_enabled is True


@pytest.mark.parametrize('text, read', [
    ('[LLM]\nModel = m\n[ Watch ]\ncapture-time = 7\n', {'llm_model': 'm', 'capture_time': 7}),
    # of two spellings the one that 1.83 read, so an upgrade changes nothing that was set; else the last
    ('[watch]\ncapture_time = 5\ncapture-time = 6\n[WATCH]\ncapture_time = 7\n', {'capture_time': 5}),
    ('[watch]\ncapture-time = 6\n[WATCH]\ncapture_time = 7\n', {'capture_time': 7}),
    ('[watch]\noutput_folder = "/mnt/x"\nfallback_folder = \'\'\npatterns = "/a", /b\n\t\'/c\'\n',
     {'output_folder': '/mnt/x', 'fallback_folder': '', 'pattern_file': ['/a', '/b', '/c']}),
    ('[watch]\noutput_folder = "/mnt/x\nlog_file = "\npatterns = \'\'\n', {'output_folder': '"/mnt/x', 'log_file': '"', 'pattern_file': []}),
    ('[notify]\ntoken = "secret"\n[llm]\nnotes = "quiet" at night\n', {'ntfy_token': '"secret"', 'llm_notes': '"quiet" at night'}),
])
def test_a_config_is_read_as_it_is_meant(text, read):
    # 1.83 read [LLM] and capture-time as nothing, and "/mnt/x" as a folder of that name under /
    assert fw._config_values(text, 'fw.conf') == read and fw._config_oddities(text, 'fw.conf') == []


@pytest.mark.parametrize('spelled', ['[LLM]\nBase-URL = http://old/v1\n', '[llm]\nbase_url = http://old/v1\n'])
def test_an_install_writes_a_setting_over_its_own_line_however_that_is_spelled(tmp_path, spelled):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npatterns = %s\n%smodel = m\n' % (P, spelled))
    rc, _unit = install_over(conf, ['--llm-base-url', 'http://new/v1'], tmp_path / 'units')
    assert rc == 0 and 'http://old/v1' not in conf.read_text() and conf.read_text().count('http://new/v1') == 1
    assert fw._config_values(conf.read_text(), 'fw.conf')['llm_base_url'] == 'http://new/v1'


def test_what_a_config_does_not_do_is_named_at_start_and_at_an_install_without_its_value(tmp_path, monkeypatch, capsys):
    text = ('[watch]\npatterns = %s\noutput_folder = /private  # mine\nalways_notify = /private\n[notify]\nalways_notify = /private  # mine\nevents_token =\n always_notify = /private\n'
            '[llm]\nnotes = one # of\n two\nnote = three\n[mail]\nto = private@example\n' % P)
    conf = tmp_path / 'fw.conf'
    conf.write_text(text)
    monkeypatch.setattr(fw, '_watch', lambda resolved: 0)
    for route in ([], ['--print-unit']):
        assert fw.main(['--config', str(conf)] + route) == 0
        assert capsys.readouterr().err.splitlines()[:5] == [
            'Warning: %s: %s' % (conf, line) for line in (
                'watch.output_folder took in the comment behind it, which needs a line of its own',
                'watch.always_notify is not a setting of firewatcher, so it does nothing',
                'notify.always_notify took in the comment behind it, which needs a line of its own',
                'notify.events_token took in the line after it, which is indented',
                'mail.to is not a setting of firewatcher, so it does nothing')]


def test_a_config_an_install_writes_has_nothing_odd_in_it():
    settings = fw.Settings()
    settings.pattern_file, settings.always_notify = ['/a', '/b'], ['/c', '/d']
    assert fw._config_oddities(fw.render_config_text(settings), 'fw.conf') == []


def test_install_fills_empty_patterns_and_reports_config_write_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fw, 'DEFAULT_PATTERNS_DIR', str(tmp_path / 'patterns.d'))
    resolved = fw.resolve_settings(parse_cli(['--install-service']), environ={})
    resolved.pattern_file = []
    resolved.output_folder = str(tmp_path / 'out')
    unit_dir = tmp_path / 'units'
    rc = install_service(
        resolved,
        systemd_available=True,
        unit_dir=str(unit_dir),
        systemctl=ok_systemctl,
        command=['/bin/sh'],
    )
    assert rc == 0
    assert fw.DEFAULT_PATTERNS_DIR in open(fw.DEFAULT_CONFIG_PATH, encoding='utf-8').read()
    blocker = tmp_path / 'not-a-directory'
    blocker.write_text('x')
    monkeypatch.setattr(fw, 'DEFAULT_CONFIG_PATH', str(blocker / 'firewatcher.conf'))
    parsed = parse_cli(['--install-service', '--no-enable', str(tmp_path / 'p.d')])
    rc = install_service(
        parsed,
        systemd_available=True,
        unit_dir=str(tmp_path / 'units2'),
        systemctl=ok_systemctl,
        command=['/bin/sh'],
    )
    assert rc == 1
    assert 'cannot write config' in capsys.readouterr().err


def test_main_announces_enabled_llm_and_notify(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fw.syslog, 'openlog', lambda *args, **kwargs: None)
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args, **kwargs: None)
    src = tmp_path / 'src.log'
    src.write_text('quiet\n')
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    rc = fw.main([
        *filter_only_in_config(tmp_path), '--log-file', str(src), '-o', str(tmp_path / 'out'),
        '--llm', '--llm-base-url', 'http://127.0.0.1:9/v1', '--llm-model', 'm',
        '--notify', '--ntfy-url', 'https://ntfy.example/t',
        str(pat),
    ])
    assert rc == 0
    printed = capsys.readouterr().out
    assert 'LLM analysis enabled' in printed
    assert 'Notifications enabled' in printed


def test_log_source_honors_config_filter_only(tmp_path, monkeypatch):
    monkeypatch.setattr(fw.shutil, 'which', lambda name: None)
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\nfilter_only = true\nlog_file = /tmp/x.log\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    assert fw.log_source_command(settings) == ['cat', '/tmp/x.log']


def test_new_watch_and_notify_settings_default_and_load(tmp_path):
    defaults = fw.resolve_settings(parse_cli(['p.txt']), environ={})
    assert defaults.capture_time_max == fw.DEFAULT_CAPTURE_TIME_MAX
    assert defaults.fallback_folder == fw.DEFAULT_FALLBACK_FOLDER
    assert defaults.always_notify == []
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\ncapture_time_max = 600\nfallback_folder =\n[notify]\nalways_notify = /a, /b\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    assert settings.capture_time_max == 600
    assert settings.fallback_folder == ''
    assert settings.always_notify == ['/a', '/b']
    cli = fw.resolve_settings(parse_cli([
        '--config', str(conf), '--capture-time-max', '5', '--fallback-folder', '/spool',
        '--always-notify', '/c', '--always-notify', '/d', 'p.txt',
    ]), environ={})
    assert cli.capture_time_max == 5
    assert cli.fallback_folder == '/spool'
    assert cli.always_notify == ['/c', '/d']


def test_generated_config_round_trips_new_settings(tmp_path):
    settings = fw.resolve_settings(parse_cli([
        '--capture-time-max', '900', '--fallback-folder', '', '--always-notify', '/a', '--always-notify', '/b', 'p.txt',
    ]), environ={})
    conf = tmp_path / 'generated.conf'
    fw.write_config_file(str(conf), fw.render_config_text(settings))
    loaded = fw.resolve_settings(parse_cli(['--config', str(conf)]), environ={})
    assert loaded.capture_time_max == 900
    assert loaded.fallback_folder == ''
    assert loaded.always_notify == ['/a', '/b']


@pytest.mark.parametrize('text, message', [
    ('[notify]\npriority = 6\n', 'notify.priority'),
    ('[notify]\npriority = 0\n', 'notify.priority'),
    ('[watch]\ncapture_time = -1\n', 'watch.capture_time'),
    ('[watch]\ncapture_time_max = -5\n', 'watch.capture_time_max'),
    ('[watch]\ndelete_after_months = -1\n', 'watch.delete_after_months'),
    ('[llm]\ntimeout = 0\n', 'llm.timeout'),
    ('[notify]\ntimeout = -1\n', 'notify.timeout'),
    ('[llm]\nenabled = true\nbase_url = 127.0.0.1:11434/v1\nmodel = m\n', 'llm.base_url'),
    ('[notify]\nenabled = true\nntfy_url = ntfy.example/secret-topic-123\n', 'notify.ntfy_url'),
    ('[notify]\nenabled = true\nntfy_url = https://ntfy.example/secret topic-123\n', 'notify.ntfy_url'),
    ('[notify]\nenabled = true\nntfy_url = https://ntfy.example/secret-topic-123\x7f\n', 'notify.ntfy_url'),
    ('https://ntfy.example/secret-topic-123\n[notify]\n', 'line 1 is not inside a [section]'),
    ('[notify]\nntfy.example/secret-topic-123\n', 'cannot parse line 2'),
    # a value under the wrong key is the likeliest way a secret reaches a message: the key is named, never the value
    ('[notify]\nenabled = https://ntfy.example/secret-topic-123\n', 'invalid boolean for notify.enabled'),
    ('[watch]\ncapture_time = https://ntfy.example/secret-topic-123\n', 'invalid integer for watch.capture_time'),
    ('[watch]\nmin_free_percent = https://ntfy.example/secret-topic-123\n', 'invalid number for watch.min_free_percent'),
    ('[watch]\ncapture_time = 1000000000000\n', 'watch.capture_time must be at most'),
    ('[watch]\ncapture_time_max = 10000000000\n', 'watch.capture_time_max must be at most'),
    ('[llm]\ntimeout = 100000\n', 'llm.timeout must be at most'),
    ('[notify]\ntimeout = 100000\n', 'notify.timeout must be at most'),
])
def test_startup_rejects_out_of_range_settings(tmp_path, text, message):
    conf = tmp_path / 'fw.conf'
    conf.write_text(text)
    with pytest.raises(fw.ConfigError, match=re.escape(message)) as exc:
        fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    assert 'secret-topic' not in str(exc.value)
    # nor in an error it was raised from or while handling, which a traceback or a log of the chain would show
    error, chain = exc.value, []
    while error is not None:
        chain.append(str(error))
        error = error.__cause__ or error.__context__
    assert not [line for line in chain if 'secret-topic' in line]


def test_main_does_not_print_the_ntfy_topic(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fw.syslog, 'openlog', lambda *args, **kwargs: None)
    monkeypatch.setattr(fw.syslog, 'syslog', lambda *args, **kwargs: None)
    src = tmp_path / 'src.log'
    src.write_text('quiet\n')
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    rc = fw.main([
        *filter_only_in_config(tmp_path), '--log-file', str(src), '-o', str(tmp_path / 'out'),
        '--llm', '--llm-base-url', 'http://user:hunter2@127.0.0.1:9/v1', '--llm-model', 'm',
        '--notify', '--ntfy-url', 'https://ntfy.example/secret-topic-123',
        str(pat),
    ])
    assert rc == 0
    captured = capsys.readouterr()
    printed = captured.out
    assert 'Notifications enabled (https://ntfy.example, topic not shown)' in printed
    assert 'LLM analysis enabled (http://127.0.0.1:9, model m)' in printed
    # the service's standard error goes to the journal too
    assert 'secret-topic-123' not in printed + captured.err
    assert 'hunter2' not in printed + captured.err


def test_empty_always_notify_flag_clears_the_config_list(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[notify]\nalways_notify = /a\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), '--always-notify', '', 'p.txt']), environ={})
    assert settings.always_notify == []


def test_disk_and_memory_limits_load_and_validate(tmp_path):
    defaults = fw.resolve_settings(parse_cli(['p.txt']), environ={})
    assert defaults.min_free_percent == fw.DEFAULT_MIN_FREE_PERCENT == 1
    assert defaults.buffer_max_mb == fw.DEFAULT_BUFFER_MAX_MB
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\nmin_free_percent = 0.5%\nbuffer_max_mb = 4\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    assert settings.min_free_percent == 0.5
    assert settings.buffer_max_mb == 4
    cli = fw.resolve_settings(parse_cli(['--config', str(conf), '--min-free-percent', '2', '--buffer-max-mb', '8', 'p.txt']), environ={})
    assert (cli.min_free_percent, cli.buffer_max_mb) == (2, 8)
    generated = tmp_path / 'generated.conf'
    fw.write_config_file(str(generated), fw.render_config_text(cli))
    again = fw.resolve_settings(parse_cli(['--config', str(generated)]), environ={})
    assert (again.min_free_percent, again.buffer_max_mb) == (2, 8)
    rc, unit = install_over(conf, ['--min-free-percent', '0.25', '--buffer-max-mb', '8', P], tmp_path / 'units')
    assert rc == 0 and exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert 'min_free_percent = 0.25\nbuffer_max_mb = 8\n' in conf.read_text()


@pytest.mark.parametrize('text, message', [
    ('[watch]\nmin_free_percent = 100\n', 'watch.min_free_percent'),
    ('[watch]\nmin_free_percent = 51\n', 'watch.min_free_percent must be 0 to 50'),
    ('[watch]\nmin_free_percent = -1\n', 'watch.min_free_percent'),
    ('[watch]\nmin_free_percent = lots\n', 'invalid number for watch.min_free_percent'),
    ('[watch]\nbuffer_max_mb = 0\n', 'watch.buffer_max_mb'),
])
def test_disk_and_memory_limits_reject_bad_values(tmp_path, text, message):
    conf = tmp_path / 'fw.conf'
    conf.write_text(text)
    with pytest.raises(fw.ConfigError, match=re.escape(message)):
        fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})


def test_main_passes_the_disk_and_memory_limits(tmp_path, monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(fw, 'capture_messages', lambda command, patterns, **kwargs: seen.update(kwargs))
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    src = tmp_path / 'log'
    src.write_text('x\n')
    assert fw.main(filter_only_in_config(tmp_path) + ['--log-file', str(src), '--min-free-percent', '3', '--buffer-max-mb', '2', str(pat)]) == 0
    assert (seen['min_free_percent'], seen['buffer_max_mb']) == (3, 2)
    assert 'Keeping at least 3% free' in capsys.readouterr().out


def test_cli_accepts_a_percent_sign():
    assert parse_cli(['--min-free-percent', '1%', 'p.txt']).min_free_percent == 1
    with pytest.raises(SystemExit):
        parse_cli(['--min-free-percent', 'lots', 'p.txt'])


def test_purge_interval_loads_validates_and_round_trips(tmp_path, monkeypatch):
    assert fw.resolve_settings(parse_cli(['p.txt']), environ={}).purge_interval == 3600
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\npurge_interval = 600\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    assert settings.purge_interval == 600
    cli = fw.resolve_settings(parse_cli(['--config', str(conf), '--purge-interval', '0', 'p.txt']), environ={})
    assert cli.purge_interval == 0
    generated = tmp_path / 'generated.conf'
    fw.write_config_file(str(generated), fw.render_config_text(cli))
    assert fw.resolve_settings(parse_cli(['--config', str(generated)]), environ={}).purge_interval == 0
    rc, unit = install_over(conf, ['--purge-interval', '60', P], tmp_path / 'units')
    assert rc == 0 and exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert 'purge_interval = 60\n' in conf.read_text()
    conf.write_text('[watch]\npurge_interval = -1\n')
    with pytest.raises(fw.ConfigError, match='watch.purge_interval'):
        fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    seen = {}
    monkeypatch.setattr(fw, 'capture_messages', lambda command, patterns, **kwargs: seen.update(kwargs))
    pat = tmp_path / 'p.txt'
    pat.write_text('HIT\n')
    src = tmp_path / 'log'
    src.write_text('x\n')
    assert fw.main(['--filter_only', '--log-file', str(src), '--purge-interval', '90', str(pat)]) == 0
    assert seen['purge_interval'] == 90


def test_position_file_and_resume_max_load_validate_and_round_trip(tmp_path):
    defaults = fw.resolve_settings(parse_cli(['p.txt']), environ={})
    assert defaults.position_file == fw.DEFAULT_POSITION_FILE
    assert defaults.resume_max == 3600
    conf = tmp_path / 'fw.conf'
    conf.write_text('[watch]\nposition_file = /srv/fw/position\nresume_max = 600\n')
    settings = fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})
    assert (settings.position_file, settings.resume_max) == ('/srv/fw/position', 600)
    # an empty value turns resuming off, unlike output_folder
    conf.write_text('[watch]\nposition_file =\n')
    assert fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={}).position_file == ''
    cli = fw.resolve_settings(parse_cli(['--config', str(conf), '--position-file', '/x/pos', '--resume-max', '0', 'p.txt']), environ={})
    assert (cli.position_file, cli.resume_max) == ('/x/pos', 0)
    generated = tmp_path / 'generated.conf'
    fw.write_config_file(str(generated), fw.render_config_text(cli))
    again = fw.resolve_settings(parse_cli(['--config', str(generated)]), environ={})
    assert (again.position_file, again.resume_max) == ('/x/pos', 0)
    conf.write_text('[watch]\nposition_file = /srv/fw/position\n')
    rc, unit = install_over(conf, ['--position-file', '', '--resume-max', '60', P], tmp_path / 'units')
    assert rc == 0 and exec_start_words(unit) == ['/bin/sh', '--config', str(conf)]
    assert conf.read_text() == '[watch]\nposition_file = \npatterns = ' + P + '\nresume_max = 60\n'
    for bad in ('-1', str(30 * 86400 + 1)):
        conf.write_text('[watch]\nresume_max = %s\n' % bad)
        with pytest.raises(fw.ConfigError, match='watch.resume_max'):
            fw.resolve_settings(parse_cli(['--config', str(conf), 'p.txt']), environ={})


# --- operator notes ---

def notes_of(conf, *extra):
    return fw.resolve_settings(parse_cli(['--config', str(conf)] + list(extra) + ['p.txt']), environ={}).llm_notes


def test_notes_default_empty_and_read_from_the_config(tmp_path):
    assert fw.resolve_settings(parse_cli(['p.txt']), environ={}).llm_notes == ''
    conf = tmp_path / 'fw.conf'
    conf.write_text('[llm]\nnotes = loop devices are expected\n')
    assert notes_of(conf) == 'loop devices are expected'
    # Indented continuation lines are one note.
    conf.write_text('[llm]\nnotes = first line\n\tsecond line\n')
    assert notes_of(conf) == 'first line second line'


def test_config_accepts_note_for_notes(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[llm]\nnote = loop devices are expected\n')
    assert notes_of(conf) == 'loop devices are expected'
    # Every generated config has an empty `notes =`; it must not hide `note`.
    conf.write_text('[llm]\nnotes =\nnote = loop devices are expected\n')
    assert notes_of(conf) == 'loop devices are expected'
    conf.write_text('[llm]\nnote = loop devices are expected\nnotes =\n')
    assert notes_of(conf) == 'loop devices are expected'
    conf.write_text('[llm]\nnote = the other spelling\nnotes = the documented one\n')
    assert notes_of(conf) == 'the documented one'


def test_notes_cli_flag_beats_the_config_and_empty_clears_it(tmp_path):
    conf = tmp_path / 'fw.conf'
    conf.write_text('[llm]\nnotes = from file\n')
    assert notes_of(conf, '--llm-notes', '  a  "b"\n c \\ 100% $HOME ') == 'a "b" c \\ 100% $HOME'
    assert notes_of(conf, '--llm-notes', '') == ''
    assert notes_of(conf) == 'from file'


def test_notes_survive_a_generated_config_round_trip(tmp_path):
    note = 'nightly backups and /tmp/x-*/scratch; busy disks are expected. 50% # ; = [x] "q" \\'
    settings = fw.resolve_settings(parse_cli(['--llm-notes', note + '\nand a second line', 'p.txt']), environ={})
    dest = tmp_path / 'written.conf'
    fw.write_config_file(str(dest), fw.render_config_text(settings))
    text = dest.read_text()
    assert '# Optional note sent to the model' in text
    assert '\nnotes = ' + note + ' and a second line\n' in text
    assert notes_of(dest) == note + ' and a second line'
    # A settings object built by hand with a multi-line note still writes one line.
    settings.llm_notes = 'one\n\ttwo\r\nthree'
    again = tmp_path / 'again.conf'
    fw.write_config_file(str(again), fw.render_config_text(settings))
    assert '\nnotes = one two three\n' in again.read_text()
    assert notes_of(again) == 'one two three'
    empty = tmp_path / 'empty.conf'
    fw.write_config_file(str(empty), fw.render_config_text(fw.resolve_settings(parse_cli(['p.txt']), environ={})))
    assert '\nnotes = \n' in empty.read_text()
    assert notes_of(empty) == ''


def test_the_example_config_is_what_an_install_writes():
    # written by hand, it had lost events_url and events_token; below its own opening lines it is the text for these settings
    settings = fw.Settings()
    settings.pattern_file = ['/etc/firewatcher/patterns.d']
    settings.output_folder, settings.fallback_folder = REAL_OUTPUT_FOLDER, '/var/lib/firewatcher/captured_messages/'
    settings.position_file = '/var/lib/firewatcher/journal.position'
    settings.llm_base_url, settings.llm_model = 'http://127.0.0.1:11434/v1', 'llama3.1'
    settings.ntfy_url = 'https://ntfy.sh/firewatcher-myhost-REPLACE_ME'
    example = os.path.join(os.path.dirname(fw.__file__), 'examples', 'firewatcher.conf')
    with open(example, encoding='utf-8') as handle:
        written = [line.rstrip() for line in fw.render_config_text(settings).splitlines()]  # `key = ` where it has no value
        assert handle.read().partition('\n\n')[2].splitlines() == written
