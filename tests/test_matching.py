import importlib.machinery
import importlib.util
import os
import random
import re
import shutil
import sys
import time

import pytest

import firewatcher as fw

# --- matching ---

def test_match_fnmatch_and_regex():
    patterns = {
        'fnmatch': {'*I/O error*'},
        'regex': {re.compile(r'nvme\d+n\d+')},
    }
    assert fw.match_patterns('sd 0:0: I/O error', patterns)
    assert fw.match_patterns('nvme0n1: reset', patterns)
    assert not fw.match_patterns('nothing to see', patterns)


def test_get_matched_pattern_returns_regex_span_or_fnmatch():
    patterns = {
        'regex': {re.compile(r'nvme\d+n\d+')},
        'fnmatch': {'*panic*'},
    }
    assert fw.get_matched_pattern('host nvme0n1 timeout', patterns) == 'nvme0n1'
    assert fw.get_matched_pattern('kernel panic', {'fnmatch': {'*panic*'}}) == '*panic*'
    assert fw.get_matched_pattern('nope', patterns) is None
    # one that only looks ahead matches no text: it is named by itself, not by nothing
    kill = r'^(?=.*Killed process)(?=.*batch-job)'
    assert fw.get_matched_pattern('Killed process 1 (batch-job)', {'regex': {re.compile(kill)}}) == kill


def test_own_log_line_skips_syslog_identifier_not_random_substring():
    patterns = {'fnmatch': {'*error*'}}
    assert fw.match_patterns('host firewatcher[12]: Capturing logs to /tmp/error', patterns) is False
    assert fw.match_patterns('kernel: hardware error on disk', patterns) is True


def test_own_log_line_skips_self_marker_even_when_it_quotes_a_pattern():
    patterns = {'fnmatch': {'*panic*', '*I/O error*'}}
    assert fw.match_patterns('firewatcher-self panic in the summary', patterns) is False
    assert fw._is_own_log_line('continuation firewatcher-self I/O error')
    assert fw.match_patterns('kernel panic', patterns) is True


def test_own_log_line_is_not_told_by_the_scripts_path():
    # (c) of 1.76's limitations: '/' and the script's file name anywhere in a line made it own until 1.77
    base = os.path.basename(fw.__file__)
    assert not fw._is_own_log_line('Traceback in /usr/lib/' + base)
    assert not fw._is_own_log_line('kernel: watchdog sensor online')
    assert fw._is_own_log_line('box firewatcher[12]: x')
    assert not fw._is_own_log_line('box firewatcher: missing pid')


def test_a_copy_named_fw_matches_a_line_that_holds_a_path_starting_with_its_name(tmp_path, monkeypatch):
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/site/fw'], script='fw')
    line = 'ERROR write failed on /fwdata/db: Hardware error'
    assert not copy._is_own_log_line(line)
    assert copy.PatternMatcher({'fnmatch': {'*Hardware error*'}}).find(line) == '*Hardware error*'


def test_example_nvme_regex_matches_kernel_lines():
    pat = re.compile(fw.EXAMPLE_PATTERNS['nvme_failure.regex'].strip())
    assert pat.search('kernel: nvme timeout')
    assert pat.search('kernel: nvme0n1: I/O timeout')
    assert pat.search('nvme reset controller')
    assert pat.search('NVMe fail')
    assert pat.search('nvme1n1 abort')
    assert pat.search('kernel: nvme unable to')
    assert not pat.search('firewire timeout')
    assert not pat.search('<nvme> timeout')
    assert not pat.search('kernel: nvme')
    assert not pat.search('renamed vme timeout')


# the text of nvme_failure.regex that an install up to 1.82 wrote
NVME_182 = (r'(?i)(?:^|[\s:])nvme(?:\d+n\d+)?\W.*(timeout|abort|restart|reset|unable|cannot|invalid|froze|fail|down|above|cancel|dead|large|'
            r'bogus|could not|deprecate)')


def loaded_regex(tmp_path, text):
    """The one regex that a pattern file of this text loads as."""
    path = tmp_path / 'nvme_failure.regex'
    path.write_text(text + '\n')
    (regex,) = fw.load_patterns([str(path)])['regex']
    return regex


def test_the_nvme_pattern_matches_the_lines_it_matched_before():
    old, new = re.compile(NVME_182), re.compile(fw.EXAMPLE_PATTERNS['nvme_failure.regex'].strip())
    kernel = [
        'host kernel: nvme nvme0: I/O 12 QID 3 timeout, aborting',
        'host kernel: nvme nvme0: Abort status: 0x0',
        'host kernel: nvme 0000:01:00.0: enabling device; nvme nvme0: controller is down; will reset: CSTS=0xffffffff',
        'host kernel: nvme nvme1: Device not ready; aborting reset, CSTS=0x1',
        'host kernel: blk_update_request: I/O error, dev nvme0n1, sector 0; nvme0n1: detected capacity change',
        'host smartd[7]: Device: /dev/nvme0, FAILED',
    ]
    for line in kernel:
        assert (old.search(line) is None) == (new.search(line) is None), line
        if old.search(line) and line.count('nvme ') < 2:
            assert new.search(line).group(0) == old.search(line).group(0)
    # and whatever is put together from what the pattern looks at, a fixed 20,000 of them
    rng = random.Random(183)
    parts = [' ', ':', 'nvme', 'NVMe', 'nvme0n1', '0n1', 'timeout', 'out', 'fail', 'could not', 'x', '\t', '.', '\n', 'nvm', 'reset', '\r',
             '\x85', '0', '/dev/nvme0', 'nvme nvme0: ']
    lines = [''.join(rng.choice(parts) for _ in range(rng.randint(1, 12))) for _ in range(20000)]
    judged = [old.search(line) is not None for line in lines]
    assert judged == [new.search(line) is not None for line in lines] and sum(judged) > 500


def test_the_nvme_pattern_takes_time_in_proportion_to_the_line(tmp_path):
    # a file an install up to 1.82 wrote is read as the pattern of now; one with a text of its own is read as written
    regex = loaded_regex(tmp_path, NVME_182)
    assert regex.pattern == fw.EXAMPLE_PATTERNS['nvme_failure.regex'].strip()
    own = NVME_182.replace('timeout|', 'timeout|retry|')
    assert loaded_regex(tmp_path, own).pattern == own
    started = time.process_time()
    assert regex.search(' nvme ' * 5000) is None
    assert time.process_time() - started < 1


def test_the_kill_pattern_an_earlier_install_wrote_is_read_as_the_one_of_now(tmp_path):
    path = tmp_path / 'sys_msg.txt'
    path.write_text('Out of memory\nout of memory: Killed process\n')
    assert fw.load_patterns([str(path)]) == {'fnmatch': {'*Out of memory*', '*Killed process*'}}
    path.write_text('out of memory: Killed process 1\n')  # a text of its own is read as written
    assert fw.load_patterns([str(path)]) == {'fnmatch': {'*out of memory: Killed process 1*'}}


def example_messages():
    """The patterns of sys_msg.txt as they load."""
    return {'fnmatch': {'*%s*' % line for line in fw.EXAMPLE_PATTERNS['sys_msg.txt'].splitlines()}}


def test_example_sys_msg_fnmatch_hits():
    patterns = example_messages()
    assert fw.match_patterns('kernel panic - not syncing', patterns)
    assert fw.match_patterns('sd 1:0:0:0: I/O error', patterns)
    # the kernel's own wording: the old 'Out of Memory' and 'Hardware error' examples missed these
    assert fw.match_patterns('kernel: Out of memory: Killed process 4242 (java) total-vm:123kB', patterns)
    assert fw.match_patterns('kernel: Memory cgroup out of memory: Killed process 4242 (java)', patterns)
    # the kernel of CentOS 7 (3.10) names what it killed in a line of its own
    assert fw.match_patterns('kernel: Killed process 1584 (python3), UID 0, total-vm:534536kB, anon-rss:40788kB, file-rss:932kB', patterns)
    assert fw.match_patterns('kernel: mce: [Hardware Error]: Machine check events logged', patterns)
    assert fw.match_patterns('kernel: {1}[Hardware Error]: Hardware error from APEI Generic Hardware Error Source: 0', patterns)
    assert fw.match_patterns('Call Trace:', patterns)
    assert not fw.match_patterns('unrelated info line', patterns)


@pytest.mark.parametrize('line', [
    # block/blk-mq.c, and as older kernels began the line; a SAS disk and an NVMe drive alike
    'kernel: critical medium error, dev sdf, sector 123456 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2',
    'kernel: blk_update_request: critical medium error, dev nvme0n1, sector 123456',
    # drivers/nvme/host/core.c
    'kernel: nvme0n1: Read(0x2) @ LBA 1048576, 8 blocks, Unrecovered Read Error (sct 0x2 / sc 0x81) DNR',
    # drivers/md: raid1, raid4/5/6, raid0
    'kernel: md/raid1:md0: Disk failure on sdb1, disabling device.',
    'kernel: md/raid:md127: Disk failure on nvme1n1p1, disabling device.',
    'kernel: md/raid0:md1: Disk failure on sdc detected, failing array.',
    # fs/ext4/super.c
    'kernel: EXT4-fs error (device sda1): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0',
    'kernel: EXT4-fs (sda1): Remounting filesystem read-only',
    # drivers/thermal/thermal_core.c, today's words and older ones
    'kernel: thermal thermal_zone0: x86_pkg_temp: critical temperature reached',
    'kernel: thermal thermal_zone0: critical temperature reached (105 C), shutting down',
    # arch/arm64/kernel/stacktrace.c
    'kernel: Call trace:',
    # src/oom/oomd-manager.c, systemd 249 to 259 and from 260 on: the kernel logs no line of its own for these kills
    'systemd-oomd[812]: Killed /user.slice/user-1000.slice/user@1000.service/app.slice/a.scope due to memory pressure for '
    '/user.slice/user-1000.slice/user@1000.service being 62.31% > 50.00% for > 20s with reclaim activity',
    'systemd-oomd[812]: Killed /system.slice/batch.service due to memory used (15600000000) / total (16000000000) and '
    'swap used (7700000000) / total (8000000000) being more than 90.00%',
    'systemd-oomd[812]: Marked /system.slice/batch.service for killing due to memory pressure for /system.slice being 62.31% > 50.00% '
    'for > 20s with reclaim activity',
    'systemd-oomd[812]: Marked /system.slice/batch.service for killing due to memory used (15600000000) / total (16000000000) and '
    'swap used (7700000000) / total (8000000000) being more than 90.00%',
    # smartd.cpp of smartmontools; the second with -C 197+, the third once when it is over
    'smartd[812]: Device: /dev/sda [SAT], 8 Currently unreadable (pending) sectors',
    'smartd[812]: Device: /dev/sda [SAT], 9 Total unreadable (pending) sectors (changed +1)',
    'smartd[812]: Device: /dev/sda [SAT], No more Currently unreadable (pending) sectors, warning condition reset after 1 email',
    'smartd[812]: Device: /dev/sda [SAT], FAILED SMART self-check. BACK UP DATA NOW!',
])
def test_the_example_patterns_match_what_a_failing_disk_or_machine_logs(line):
    assert fw.match_patterns('Dec 25 00:00:00 host ' + line, example_messages())


@pytest.mark.parametrize('line', [
    'kernel: operation not supported error, dev sdf, sector 0 op 0x9:(WRITE_ZEROES) flags 0x800 phys_seg 0 prio class 2',
    'kernel: nvme0n1: Dataset Management(0x9) @ LBA 0, 8 blocks, Invalid Command Opcode (sct 0x0 / sc 0x1) DNR',
    'kernel: md/raid1:md0: active with 2 out of 2 mirrors',
    'kernel: EXT4-fs (sda1): mounted filesystem with ordered data mode. Opts: errors=remount-ro',
    'kernel: EXT4-fs (sda1): re-mounted 6e5b3c1e ro. Quota mode: none.',
    'kernel: mce: CPU0: Core temperature above threshold, cpu clock throttled (total events = 1)',
    'app[7]: Call traced to line 12',
    'systemd[1]: Starting systemd-oomd.service - Userspace Out-Of-Memory (OOM) Killer...',
    'systemd-journald[411]: Under memory pressure, flushing caches.',
    'kubelet[900]: The node was low on resource: memory. Evicted pod due to memory pressure',
    'smartd[812]: Device: /dev/sda [SAT], SMART Usage Attribute: 197 Current_Pending_Sector changed from 200 to 100',
    'smartd[812]: Device: /dev/sda [SAT], previous self-test completed without error',
])
def test_the_plain_example_patterns_pass_over_what_only_looks_like_it(line):
    assert not fw.match_patterns('Dec 25 00:00:00 host ' + line, example_messages())


def test_example_pattern_files_match_embedded_constants():
    root = os.path.dirname(os.path.abspath(fw.__file__))
    for name, content in fw.EXAMPLE_PATTERNS.items():
        path = os.path.join(root, 'examples', name)
        assert os.path.isfile(path)
        assert open(path, encoding='utf-8').read() == content
    assert 'nebula' not in fw.EXAMPLE_PATTERNS['sys_msg.txt'].lower()
    assert 'nebula' not in fw.EXAMPLE_PATTERNS['nvme_failure.regex'].lower()


def test_match_empty_patterns_is_false():
    assert fw.match_patterns('panic', {}) is False
    assert fw.get_matched_pattern('panic', {}) is None
    assert fw.get_matched_pattern('panic', {'regex': set()}) is None


def test_match_regex_miss_falls_through_to_fnmatch():
    patterns = {
        'regex': {re.compile(r'^ONLY$')},
        'fnmatch': {'*HIT*'},
    }
    assert fw.match_patterns('xx HIT yy', patterns)
    assert fw.get_matched_pattern('xx HIT yy', patterns) == '*HIT*'
    assert fw.match_patterns('nope', patterns) is False
    assert fw.get_matched_pattern('nope', patterns) is None


def test_pattern_matcher_agrees_with_fnmatch_for_wildcards_and_literals():
    import fnmatch
    pats = ['*I/O error*', '*a?c*', '*[0-9]x*', '*back\\slash*', '*100%*', 'exact', '*[unclosed*', '***']
    lines = ['sd I/O error', 'zzabczz', 'a?c', 'id 7x', 'back\\slash', 'at 100%', 'exact', 'exactly',
             '[unclosed', 'nothing', '', 'multi\nline a1c\n']
    for pat in pats:
        matcher = fw.PatternMatcher({'fnmatch': {pat}})
        for line in lines:
            expected = pat if fnmatch.fnmatch(line, pat) else None
            assert matcher.first_match(line) == expected, (pat, line)


@pytest.mark.parametrize('copied', ['mce: [Hardware Error]: Machine check events logged', 'systemd[1]: app.service: Failed', 'sd 2:0:0:0: [sdb]'])
def test_a_plain_pattern_copied_from_a_line_with_brackets_matches_that_line(tmp_path, copied):
    # [...] is a class of characters in a plain pattern, so 1.83 never matched such a line, and said nothing
    path = tmp_path / 'p.txt'
    path.write_text(copied + '\n[#]PF: err[0-9]\n')
    patterns = fw.load_patterns([str(path)])
    matcher = fw.PatternMatcher(patterns)
    assert matcher.first_match('host kernel: ' + copied + ' and more\n') == '*%s*' % copied
    # what the brackets mean still counts
    assert matcher.first_match('BUG: #PF: err7\n') == '*[#]PF: err[0-9]*' and matcher.first_match('BUG: #PF: errx\n') is None
    assert fw._pattern_counts(patterns) == '0 regex, 2 plain'


def test_matched_pattern_label_does_not_depend_on_pattern_order():
    for order in (['*error*', '*disk*'], ['*disk*', '*error*']):
        assert fw.get_matched_pattern('disk error', {'fnmatch': order}) == '*disk*'
    regexes = [re.compile(r'sd[a-z]'), re.compile(r'ata\d')]
    for order in (regexes, regexes[::-1]):
        assert fw.get_matched_pattern('ata3 sdb fail', {'regex': order}) == 'ata3'


def test_those_of_always_notify_come_after_all_watch_patterns():
    # so a capture that a watched line opens keeps the name it had
    matcher = fw.PatternMatcher({'fnmatch': {'*z*'}}, {'fnmatch': {'*b*', '*a*'}, 'regex': {re.compile('c+')}})
    assert [label for _pattern, label in matcher.matches('a b z')] == ['*z*', '*a*', '*b*']
    assert [label for _pattern, label in matcher.matches('a b ccc')] == ['ccc', '*a*', '*b*'] and matcher.first_match('b') == '*b*'
    assert matcher.first_match('x') is None and fw.PatternMatcher({}, {'fnmatch': {'*b*'}}).find('b') == '*b*'


def test_own_line_check_runs_only_for_candidate_matches(monkeypatch):
    calls = []
    real = fw._is_own_log_line
    monkeypatch.setattr(fw, '_is_own_log_line', lambda line: calls.append(line) or real(line))
    matcher = fw.PatternMatcher({'fnmatch': {'*panic*'}, 'regex': {re.compile(r'nvme\d')}})
    for line in ('quiet line', 'another quiet line', 'host firewatcher[12]: nothing'):
        assert matcher.find(line) is None
    assert calls == []
    assert matcher.find('host firewatcher[12]: panic') is None
    assert matcher.find('kernel panic') == '*panic*'
    assert len(calls) == 2


@pytest.mark.parametrize('line', [
    # a process named to look like firewatcher, a user-chosen sudo directory, a remote login name
    'Oct 23 05:44:51 host kernel: /firewatcher.py[3853]: segfault at 0 ip 0 sp 0 error 4',
    'Oct 23 05:44:51 host kernel: firewatcher[3853]: segfault at 0 ip 0 sp 0 error 4',
    'Oct  3 05:44:51 host sudo[1234]: bob : 3 incorrect password attempts ; PWD=/tmp/firewatcher-self ; COMMAND=/bin/sh',
    '2026-10-23T05:44:51.123456+00:00 host sshd[99]: Invalid user firewatcher-self from 203.0.113.9 port 22',
])
def test_text_in_a_message_cannot_pass_for_our_own_line(line):
    assert not fw._is_own_log_line(line)


@pytest.mark.parametrize('line', [
    'Oct 23 05:44:51 host firewatcher[12]: firewatcher-self analysis title=panic summary=I/O error',
    'Oct  3 05:44:51 host firewatcher: firewatcher-self LLM analysis failed: timed out',
    'Oct 23 05:44:51 host firewatcher.py[7]: firewatcher-self ntfy failed',
    '2026-10-23T05:44:51.123456+00:00 host firewatcher[12]:   Matched line:    kernel: panic',
])
def test_our_own_lines_are_recognized_by_identifier(line):
    assert fw._is_own_log_line(line)


# --- a copy run under another name: systemd tags what it prints with its executable's file name (issue #3) ---

def loaded_as(tmp_path, monkeypatch, argv, script='firewatcher.py'):
    """A fresh copy of firewatcher.py, saved as tmp_path/script and loaded in a process started with argv: the module
    that a copy or install under another name is."""
    path = str(tmp_path / script)
    shutil.copy(fw.__file__, path)
    monkeypatch.setattr(sys, 'argv', list(argv))
    loader = importlib.machinery.SourceFileLoader('firewatcher_copy', path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location('firewatcher_copy', path, loader=loader))
    loader.exec_module(module)
    module._uptime = fw._uptime  # conftest's, not the machine's, which may have been booted a minute ago, as every hosted CI runner is
    return module


# the line the daemon prints at its start (a real 1.76 run, one pattern file holding "Hardware error", journal source)
STARTUP = "Monitoring ['journalctl', '--all', '--no-pager', '--lines=20', '--follow'] for patterns: {'fnmatch': {'*Hardware error*'}}"


@pytest.mark.parametrize('line', [
    'Dec 14 10:00:00 host firewatch[123]: ' + STARTUP,
    '2026-12-14T10:00:00.123456+00:00 host firewatch[123]: ' + STARTUP,
    'Dec 14 10:00:00 host firewatch: ' + STARTUP,
    # a format with no timestamp and host: the identifier is found where it stands
    'firewatch[123]: ' + STARTUP,
    '2026-12-14 10:00:00 firewatch[123]: ' + STARTUP,
])
def test_a_copy_named_firewatch_owns_its_startup_line(tmp_path, monkeypatch, line):
    copy = loaded_as(tmp_path, monkeypatch, ['/usr/local/bin/firewatch', '--config', '/etc/fw.conf'])
    assert copy._is_own_log_line(line)
    assert copy.PatternMatcher({'fnmatch': {'*Hardware error*'}}).find(line) is None


@pytest.mark.parametrize('line, own', [
    ('Dec 14 10:00:00 host firewatcher[12]: firewatcher-self analysis', True),
    ('Dec 14 10:00:00 host firewatcher.py[7]: ' + STARTUP, True),
    ('Dec 14 10:00:00 host firewatcher: ' + STARTUP, True),
    ('firewatcher[12]: Capturing', True),
    ('firewatcher.py[12]: Capturing', True),
    # other programs, and names that only look like the copy's
    ('Dec 14 10:00:00 host kernel: mce: Hardware error', False),
    ('Dec 14 10:00:00 host sshd[99]: Hardware error', False),
    ('Dec 14 10:00:00 host firewatchdog[99]: Hardware error', False),
    ('Dec 14 10:00:00 host kernel: firewatch[99]: segfault at 0 ip 0 sp 0 error 4', False),
    ('Dec 14 10:00:00 host sudo[9]: bob : PWD=/tmp/firewatch ; COMMAND=/bin/sh', False),
    ('Dec 14 10:00:00 host sshd[99]: Invalid user firewatch from 203.0.113.9 port 22', False),
    ('xfirewatch[1]: Hardware error', False),
    ('firewatch: missing pid', False),
])
def test_a_copy_named_firewatch_still_owns_the_names_firewatcher_has_and_not_others(tmp_path, monkeypatch, line, own):
    copy = loaded_as(tmp_path, monkeypatch, ['/usr/local/bin/firewatch'])
    assert copy._is_own_log_line(line) is own


def test_a_copy_named_firewatch_still_captures_another_programs_line(tmp_path, monkeypatch):
    copy = loaded_as(tmp_path, monkeypatch, ['/usr/local/bin/firewatch'])
    matcher = copy.PatternMatcher({'fnmatch': {'*Hardware error*'}})
    assert matcher.find('Dec 14 10:00:00 host kernel: mce: Hardware error') == '*Hardware error*'
    assert matcher.find('Dec 14 10:00:00 host firewatchdog[99]: Hardware error') == '*Hardware error*'
    assert matcher.find('Dec 14 10:00:00 host firewatch[99]: ' + STARTUP) is None


def test_the_name_the_process_was_started_as_is_its_own_and_its_script_files_name_is_not(tmp_path, monkeypatch):
    # started as fw-daemon (a link or wrapper), from a file saved as watcher-copy.py: systemd and Python's syslog tag
    # the process's lines with the first, never with the second
    copy = loaded_as(tmp_path, monkeypatch, ['./fw-daemon'], script='watcher-copy.py')
    for ident in ('fw-daemon', 'firewatcher', 'firewatcher.py'):
        assert copy._is_own_log_line('Dec 14 10:00:00 host %s[5]: %s' % (ident, STARTUP)), ident
        assert copy._is_own_log_line('%s[5]: %s' % (ident, STARTUP)), ident
    assert not copy._is_own_log_line('Dec 14 10:00:00 host watcher-copy.py[5]: Hardware error')
    assert not copy._is_own_log_line('watcher-copy.py[5]: Hardware error')


def test_only_the_name_the_process_was_started_as_counts_not_its_other_arguments(tmp_path, monkeypatch):
    # a log or config path given as an argument is another program's name or file: its lines are not this process's own
    copy = loaded_as(tmp_path, monkeypatch, ['/usr/local/bin/firewatch', '--log-file', '/var/log/cron', 'cron'])
    assert copy._is_own_log_line('Dec 14 10:00:00 host firewatch[9]: x')
    for line in ('Dec 14 10:00:00 host cron[9]: Hardware error', 'cron[9]: Hardware error',
                 'Dec 14 10:00:00 host --log-file[9]: Hardware error', '--log-file[9]: Hardware error'):
        assert not copy._is_own_log_line(line), line


def test_a_name_is_matched_as_text_not_as_a_regular_expression(tmp_path, monkeypatch):
    copy = loaded_as(tmp_path, monkeypatch, ['/opt/fire.watch+1'])
    assert copy._is_own_log_line('fire.watch+1[5]: x')
    assert not copy._is_own_log_line('fireXwatch+1[5]: x')
    assert not copy._is_own_log_line('fire.watch1[5]: x')


@pytest.mark.parametrize('argv', [[], [''], ['/']])
def test_a_process_without_a_usable_name_owns_only_the_names_firewatcher_has(tmp_path, monkeypatch, argv):
    copy = loaded_as(tmp_path, monkeypatch, argv)
    assert copy._is_own_log_line('Dec 14 10:00:00 host firewatcher[5]: x')
    assert not copy._is_own_log_line('Dec 14 10:00:00 host kernel: x')
    assert not copy._is_own_log_line('[5]: x')
