"""When and how the operator is told: each line of always_notify as it is read, a finished capture, one push for all that waits."""
import json
import re
import stat
import threading
import time

import pytest

import firewatcher as fw
from conftest import finished, kill_alert, tell
from test_position import FOLLOW, FakeJournalctl, T, cursor, entry, jline, of_lines, run

NOTIFY = '[notify]\nenabled = true\nntfy_url = https://ntfy.example/alerts\ntimeout = 2\n'
EVENTS = 'events_url = http://127.0.0.1:1/e\n'
LLM = '[llm]\nenabled = true\nbase_url = http://llm.example/v1\nmodel = m\n'
KILLS = {'fnmatch': {'*Killed process*'}}
WATCH = 'Out of memory\nI/O error\nCall Trace'


def kill(pid, name='bash'):
    return 'kernel: Out of memory: Killed process %d (%s)' % (pid, name)


def settings(tmp_path, text=NOTIFY):
    path = tmp_path / 'tell.conf'
    path.write_text(text)
    return fw.resolve_settings(fw.build_parser().parse_args(['--config', str(path), 'p.txt']), environ={})


class Server(object):
    """ntfy and the events service: what each took, and when. Down while told so; a request takes so many seconds. first is a file that
    is there once something was taken."""

    def __init__(self, monkeypatch, first):
        self.pushes, self.events, self.records = [], [], []
        self.tries, self.takes, self.down, self.events_down, self.first = 0, 0, False, False, first
        monkeypatch.setattr(fw, 'send_ntfy', self.ntfy)
        monkeypatch.setattr(fw, 'post_event', self.event)
        monkeypatch.setattr(fw.syslog, 'openlog', lambda *args: None)
        monkeypatch.setattr(fw.syslog, 'syslog', lambda *args: self.records.append(args[1]))
        monkeypatch.setattr(fw, '_hostname', lambda: 'box')

    def ntfy(self, url, title, body, priority, token, timeout):
        self.tries += 1
        time.sleep(self.takes)
        if self.down:
            raise RuntimeError('HTTP 429 from https://ntfy.example')
        self.pushes.append((time.monotonic(), title, body))
        self.first.write_text('')

    def event(self, url, token, payload, timeout):
        time.sleep(self.takes)
        if self.events_down:
            raise RuntimeError('refused')
        self.events.append((time.monotonic(), payload))
        self.first.write_text('')


@pytest.fixture
def server(tmp_path, monkeypatch):
    return Server(monkeypatch, tmp_path / 'told')


def told(pushes):
    """How many lines and captures these pushes tell."""
    return sum(1 + int((re.search(r' and (\d+) more$', title) or [0, 0])[1]) for _at, title, _body in pushes)


def until(condition, seconds=5):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.01)
    assert condition()


def live(tmp_path, script, config=NOTIFY, **kw):
    """firewatcher on what a shell script prints, as it prints it; when it started. A capture stays open until the script ends. told in
    the script waits until something was told, 10 s at the most, and a script that waited in vain fails the test."""
    patterns, first, late = tmp_path / 'p.txt', tmp_path / 'told', tmp_path / 'late'
    patterns.write_text(WATCH + '\n')
    script = ('told() { n=0; while [ ! -e %s ] && [ $n -lt 200 ]; do sleep 0.05; n=$((n+1)); done; [ -e %s ] || echo > %s; }\n%s\n'
              % (first, first, late, script))
    opts = dict(capture_time=60, output_folder=str(tmp_path / 'out'), compress_after_months=0, notify_settings=settings(tmp_path, config),
                always_notify_patterns=KILLS)
    opts.update(kw)
    started = time.monotonic()
    fw.capture_messages(['sh', '-c', script], fw.load_patterns([str(patterns)]), **opts)
    assert not late.exists(), 'nothing was told while the capture was open'
    return started


# --- at the match ---

def test_a_kill_is_told_as_it_is_read_and_once(tmp_path, server):
    live(tmp_path, "echo 'kernel: Call Trace:'; echo '%s'; told" % kill(1))
    ((_at, title, body),) = server.pushes
    assert title == 'box: *Killed process*'
    assert body.startswith(kill(1) + ' / kernel: Call Trace:\n') and body.endswith('.log')


def test_what_came_after_the_kill_is_told_at_the_end_of_the_capture(tmp_path, server):
    live(tmp_path, "echo '%s'; told; echo '%s'; echo 'kernel: I/O error, dev sda'" % (kill(1), 'kernel: Out of memory: a cgroup'))
    (_at, title, _body), (_last, end_title, end_body) = server.pushes
    assert title == 'box: *Killed process*'
    assert end_title == 'box: *I/O error*' and end_body.startswith('kernel: I/O error, dev sda\n')


def test_ten_kills_in_one_capture_are_all_named(tmp_path, server):
    server.takes = 0.2
    live(tmp_path, "printf '%s\\n' " + ' '.join("'%s'" % kill(n, 'victim%d' % n) for n in range(10)))
    assert told(server.pushes) == 10 and len(server.pushes) <= fw.PUSH_BURST
    assert all('victim%d)' % n in ''.join(body for _at, _title, body in server.pushes) for n in range(10))


@pytest.mark.parametrize('down', [False, True], ids=['', 'the service is down'])
def test_the_events_service_gets_the_kill_at_once_and_the_capture_at_its_end(tmp_path, server, down):
    server.events_down = down
    live(tmp_path, "echo 'kernel: Call Trace:'; echo '%s'; told" % kill(1), NOTIFY + EVENTS)
    if down:
        assert [title for _at, title, _body in server.pushes] == ['box: *Killed process*']
        return
    assert not server.pushes
    (_first, now), (_last, then) = server.events
    assert (now['push'], now['title'], then['push'], then['title']) == (True, 'box: *Killed process*', False, 'box: *Call Trace*')
    assert now['path'] == then['path'] and now['pattern'] == then['pattern'] == '*Call Trace*'
    assert kill(1) in now['excerpt'] and kill(1) in then['body']


def test_a_model_that_hangs_holds_no_kill(tmp_path, monkeypatch, server):
    gate, asked = threading.Event(), []
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: asked.append(1) or gate.wait(5) and {'title': 't', 'summary': 's', 'notify': False})
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    worker = fw.IncidentDispatcher(settings(tmp_path, LLM + NOTIFY))
    worker.submit(finished())
    until(lambda: asked)
    worker.owe([kill_alert()])
    until(lambda: server.pushes)
    assert not gate.is_set()
    gate.set()
    worker.close()
    assert len(server.pushes) == 1


@pytest.mark.parametrize('verdict, titles', [(True, ['box: *Killed process*', 'Model title']), (False, ['box: *Killed process*'])])
def test_after_a_kills_own_push_the_model_decides_on_another(tmp_path, monkeypatch, server, verdict, titles):
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: {'title': 'Model title', 'summary': 'why', 'notify': verdict})
    live(tmp_path, "echo '%s'; told; echo 'kernel: I/O error, dev sda'" % kill(1), LLM + NOTIFY)
    assert [title for _at, title, _body in server.pushes] == titles
    if verdict:
        assert server.pushes[1][2].startswith('why\n')


# --- the limit ---

def test_a_storm_of_kills_is_told_whole_within_the_limit(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_GAP', 0.5)
    script = 'n=0; while [ $n -lt 20 ]; do yes "%s" | head -500; sleep 0.1; n=$((n+1)); done' % kill(7)
    started = live(tmp_path, script, capture_line_count_max=1500)
    took = time.monotonic() - started
    assert told(server.pushes) == 10000
    # four at once, one more each gap, and the last one at the end
    assert fw.PUSH_BURST < len(server.pushes) <= fw.PUSH_BURST + took / fw.PUSH_GAP + 1


def test_a_real_kill_is_named_beside_a_users_flood(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_BURST', 2)
    server.takes = 0.3

    def by(uid, offset, text):
        return entry(offset, text)[:-1] + (b'' if uid is None else b'_UID=%d\n' % uid) + b'\n'

    lines = [by(1000, n, 'HIT Killed process %d (fake)' % n) for n in range(200)] + [by(None, 200, 'HIT Killed process 9 (real)')]
    run(tmp_path, monkeypatch, lines, fw.JournalPosition(str(tmp_path / 'journal.position'), now=T),
        notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    assert told(server.pushes) == 201 and '(real)' in ''.join(body for _at, _title, body in server.pushes)


def test_captures_leave_half_of_the_pushes_and_of_the_places_to_kills(tmp_path, server):
    worker = fw.IncidentDispatcher(settings(tmp_path))
    for n in range(2):
        worker.owe([fw._untold_alert(finished(pattern='A%d' % n))])
        until(lambda: len(server.pushes) == n + 1)
    for n in range(20):
        worker.owe([fw._untold_alert(finished(pattern='P%d' % n, line='line %d' % n))])
    time.sleep(0.2)
    assert len(server.pushes) == 2 and len(worker.owed) == fw.ALERTS_LISTED // 2 and worker.unlisted == 4
    worker.owe([kill_alert(kill(9), '*Killed process*')])
    until(lambda: len(server.pushes) == 3)
    # the kill goes at once, and leads the push that tells the twenty captures held back
    assert server.pushes[-1][1] == 'box: *Killed process* and 20 more'
    assert server.pushes[-1][2].startswith(kill(9) + ' / box: P0: line 0 / box: P1: line 1 / ')
    worker.close()
    assert len(server.pushes) == 3


def test_other_kinds_find_a_place_beside_a_flood_of_one(tmp_path, server):
    server.down = True
    worker = fw.IncidentDispatcher(settings(tmp_path))
    until(lambda: not worker.owed)
    worker.owe([kill_alert('a%d' % n, 'A') for n in range(100)] + [kill_alert('b', 'B')])
    assert [alert['title'] for alert in worker.owed] == ['box: A'] * 16 + ['box: B'] and worker.unlisted == 84
    server.down = False
    worker.close()
    assert told(server.pushes) == 101


def test_a_push_names_as_many_lines_as_it_has_room_for(tmp_path, server):
    tell(settings(tmp_path), alerts=[kill_alert('kill %d.' % n + 'x' * 4000, 'P%d' % n) for n in range(32)])
    ((_at, title, body),) = server.pushes
    assert title == 'box: P0 and 31 more' and all('kill %d.' % n in body for n in range(31))
    assert len(body.encode('utf-8')) <= fw.NTFY_BODY_MAX
    # and a title that is as long as it may be keeps the count
    del server.pushes[:]
    tell(settings(tmp_path), alerts=[dict(kill_alert('a', 'A'), title='t' * fw.NTFY_TITLE_MAX), kill_alert('b', 'B')])
    assert server.pushes[0][1] == 't' * (fw.NTFY_TITLE_MAX - 11) + ' and 1 more'


# --- a server that does not take it ---

def test_what_ntfy_refused_is_told_in_one_push_once_it_answers(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_GAP', 0.3)
    server.down = True
    worker, started = fw.IncidentDispatcher(settings(tmp_path)), time.monotonic()
    for n in range(5):
        worker.owe([kill_alert(kill(n), '*Killed process*')])
    until(lambda: server.tries >= 3)
    # one try each gap, whatever came meanwhile
    assert server.tries <= 1 + (time.monotonic() - started) / 0.3 and not server.pushes
    server.down = False
    until(lambda: server.pushes)
    ((_at, title, body),) = server.pushes
    assert title == 'box: *Killed process* and 4 more' and all(kill(n) in body for n in range(5))
    until(lambda: not worker.owed and not worker.unlisted)
    assert any('ntfy failed: HTTP 429 from https://ntfy.example; not told yet: box: *Killed process*' in line for line in server.records)
    worker.close()


def test_an_outage_keeps_a_bounded_list_and_counts_the_rest(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_GAP', 0.05)
    server.down, server.takes = True, 0.05
    worker = fw.IncidentDispatcher(settings(tmp_path))
    for n in range(400):
        worker.owe([kill_alert(kill(n), 'P%d' % (n % 50))])
        time.sleep(0.004)
        assert len(worker.owed) <= 2 * fw.ALERTS_LISTED
    until(lambda: not worker.sending)
    server.down = False
    worker.close()
    assert told(server.pushes) == 400 and server.tries > 5


def test_a_stop_ends_in_the_time_the_unit_gives_it(tmp_path, monkeypatch, server):
    # the model, the events service and ntfy each take their whole time and fail
    def slow(seconds):
        time.sleep(seconds)
        raise RuntimeError('no answer')

    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: slow(settings.llm_timeout))
    monkeypatch.setattr(fw, 'send_ntfy', lambda *args: slow(args[-1]))
    monkeypatch.setattr(fw, 'post_event', lambda *args: slow(args[-1]))
    for text, waits in ((LLM + 'timeout = 2\n' + NOTIFY.replace('timeout = 2', 'timeout = 1'), 2 + 1),
                        (NOTIFY.replace('timeout = 2', 'timeout = 1') + EVENTS, 2 + 2)):
        given = settings(tmp_path, text)
        worker = fw.IncidentDispatcher(given)
        worker.owe([kill_alert()])
        for _ in range(3):
            worker.submit(finished())
        time.sleep(0.1)
        started = time.monotonic()
        worker.close()
        assert time.monotonic() - started < waits + fw.CLOSE_SPARE
    given = settings(tmp_path, LLM + 'timeout = 100\n' + NOTIFY.replace('timeout = 2', 'timeout = 20') + EVENTS)
    assert '\nTimeoutStopSec=%d\n' % (100 + 40 + fw.CLOSE_SPARE + 10) in fw.render_unit_file(given, command=['/bin/sh'])


def test_a_stop_ends_the_wait_for_a_place_among_the_captures_that_wait(tmp_path, monkeypatch, server):
    gate = threading.Event()
    monkeypatch.setattr(fw, 'CAPTURES_WAITING_MAX', 1)
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: gate.wait(20))
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    worker = fw.IncidentDispatcher(settings(tmp_path, LLM + NOTIFY))
    worker.submit(finished(pattern='P0'))
    worker.submit(finished(pattern='P1'))
    monkeypatch.setattr(fw, '_stop_requested', False)
    stop = threading.Timer(0.3, setattr, (fw, '_stop_requested', True))
    stop.start()
    started = time.monotonic()
    worker.submit(finished(pattern='P2'))
    assert 0.2 < time.monotonic() - started < 5
    gate.set()
    worker.close()
    assert told(server.pushes) == 3


# --- kept in the position file ---

def test_a_stop_that_cannot_tell_names_it_and_leaves_it_in_the_file(tmp_path, monkeypatch, server):
    server.down = True
    path = tmp_path / 'journal.position'
    lines = [entry(0, 'HIT ' + kill(1)), entry(1, 'HIT ' + kill(2))]
    run(tmp_path, monkeypatch, lines, fw.JournalPosition(str(path), now=T), notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    record = json.loads(path.read_text())
    assert [alert['lines'] for alert in record['owed']] == [[jline(n, 'HIT ' + kill(n + 1)).strip()] for n in (0, 1)]
    assert sum('not told before the end: box: *Killed process*, ' in line for line in server.records) == 2
    assert [line for line in server.records if 'stopping' in line] == ['firewatcher-self stopping with 2 alerts not sent']


SAVED = entry(0, 'HIT saved')


def start_again(tmp_path, monkeypatch, path, quiet=0.0, runs=None, **kw):
    """A start on that position file, whose journal holds nothing new and is quiet for so long, or whose journalctl does as runs say."""
    position = fw.JournalPosition(str(path), context_time=60, now=T + 10)
    assert json.loads(path.read_text())['cursor'] == cursor(0, 'HIT saved')
    FakeJournalctl(monkeypatch, **(runs or dict(cursor=([SAVED], 0), reverse=([SAVED], 0), follow=([quiet], 0))))
    opts = dict(output_folder=str(tmp_path / 'out'), compress_after_months=0, notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    opts.update(kw)
    fw.capture_messages(FOLLOW, {'fnmatch': {'*HIT*'}}, journal_position=position, **opts)


def test_a_start_tells_what_the_file_holds_and_takes_it_out_while_the_journal_is_quiet(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'POSITION_SAVE_INTERVAL', 0.1)
    path = tmp_path / 'journal.position'
    owed = [kill_alert(kill(n), '*Killed process*') for n in (1, 2)]
    path.write_text(json.dumps({'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None, 'owed': owed, 'unlisted': 3}))
    seen, real_save = [], fw.JournalPosition.save

    def save(self, now=None):
        real_save(self, now)
        seen.append((bool(server.pushes), 'owed' in json.loads(path.read_text())))

    monkeypatch.setattr(fw.JournalPosition, 'save', save)
    start_again(tmp_path, monkeypatch, path, quiet=1.0)
    ((_at, title, body),) = server.pushes
    assert title == 'box: *Killed process* and 4 more' and kill(1) in body and kill(2) in body
    assert (True, False) in seen[:-2]  # taken out by the wait's own look, not only by the saves at the end
    record = json.loads(path.read_text())
    assert 'owed' not in record and record['cursor'] == cursor(0, 'HIT saved')


@pytest.mark.parametrize('runs', [dict(cursor=([], 1)), dict(cursor=([SAVED], 0), reverse=([SAVED], 0), follow=([], 1))],
                         ids=['before the saved entry', 'after the saved entry'])
def test_starts_whose_journalctl_fails_tell_it_once(tmp_path, monkeypatch, server, runs):
    # systemd starts the service again every few seconds meanwhile
    path = tmp_path / 'journal.position'
    at = {'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': '/usr/bin/old'}
    left = dict(at, owed=[kill_alert()], unlisted=0)
    path.write_text(json.dumps(left))
    server.down = True
    start_again(tmp_path, monkeypatch, path, runs=runs)
    assert server.tries and json.loads(path.read_text()) == left
    server.down = False
    for _ in range(3):
        start_again(tmp_path, monkeypatch, path, runs=runs)
        assert len(server.pushes) == 1 and json.loads(path.read_text()) == at  # the position stays the one that was saved
    start_again(tmp_path, monkeypatch, path)
    assert len(server.pushes) == 1


def test_what_a_kill_leaves_at_any_moment_is_told_by_the_next_start(tmp_path, monkeypatch, server):
    # kill -9 or a power cut takes the process, and leaves the file as it was saved last
    path = tmp_path / 'journal.position'
    files, real_save = [], fw.JournalPosition.save

    def save(self, now=None):
        real_save(self, now)
        files.append(path.read_text())

    server.down = True  # so nothing is told while it runs, as with a push still under way
    with monkeypatch.context() as patch:
        patch.setattr(fw.JournalPosition, 'save', save)
        run(tmp_path, monkeypatch, [entry(0, 'HIT saved')], fw.JournalPosition(str(path), now=T), notify_settings=settings(tmp_path))
    assert 'owed' in json.loads(files[0])  # from the save that comes with the opening on
    assert stat.S_IMODE(path.stat().st_mode) == 0o600  # it holds log lines
    server.down = False
    for left in set(files):
        del server.pushes[:]
        path.write_text(left)
        start_again(tmp_path, monkeypatch, path)
        ((_at, title, body),) = server.pushes
        assert title == 'box: *HIT*' and body.startswith(jline(0, 'HIT saved').strip() + '\n') and body.endswith('.log')
        assert 'owed' not in json.loads(path.read_text())


def test_the_file_holds_a_match_on_a_later_line_of_an_entry(tmp_path, monkeypatch, server):
    # the entry's first line had its position saved, so the later ones call for no save by themselves
    path = tmp_path / 'journal.position'
    files, real_save = [], fw.JournalPosition.save

    def save(self, now=None):
        real_save(self, now)
        files.append(json.loads(path.read_text()))

    monkeypatch.setattr(fw.JournalPosition, 'save', save)
    run(tmp_path, monkeypatch, [of_lines(0, 'the first line\nHIT on the second\n')], fw.JournalPosition(str(path), now=T),
        notify_settings=settings(tmp_path))
    assert [alert['lines'] for record in files for alert in record.get('owed', [])][:1] == [['HIT on the second']]


def test_captures_that_wait_for_the_model_are_in_the_file(tmp_path, monkeypatch, server):
    gate = threading.Event()
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: gate.wait(5) and {'title': 't', 'summary': 's', 'notify': False})
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    worker = fw.IncidentDispatcher(settings(tmp_path, LLM + NOTIFY))
    for n in range(3):
        worker.submit(finished(pattern='P%d' % n))
    assert [alert['title'] for alert in worker.untold(finished(pattern='OPEN'))['owed']] == ['box: P0', 'box: P1', 'box: P2', 'box: OPEN']
    gate.set()
    until(lambda: not worker.captures)
    assert worker.untold() == {}  # judged, and not worth a push
    worker.close()


def test_with_notifications_turned_off_the_file_loses_what_it_held(tmp_path, monkeypatch, server):
    path = tmp_path / 'journal.position'
    path.write_text(json.dumps({'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None, 'owed': [kill_alert()], 'unlisted': 0}))
    start_again(tmp_path, monkeypatch, path, notify_settings=None)
    assert not server.pushes and 'owed' not in json.loads(path.read_text())


def test_a_file_of_183_is_told(tmp_path, monkeypatch, server):
    path = tmp_path / 'journal.position'
    alert = {'pattern': '*Call Trace*', 'matched_line': 'trace', 'hostname': 'box', 'alerts': [['*Killed process*', kill(1)]],
             'first_lines': ['trace', kill(1), 'io'], 'path': '/c.log', 'excerpt_marks': ['/c.log', 1, 2]}
    path.write_text(json.dumps({'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None, 'alert': alert}))
    start_again(tmp_path, monkeypatch, path)
    path.write_text(json.dumps({'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None, 'alert': dict(alert, alerts=[])}))
    start_again(tmp_path, monkeypatch, path)
    assert [push[1:] for push in server.pushes] == [
        ('box: *Killed process*', kill(1) + ' / trace / io\n/c.log'), ('box: *Call Trace*', 'trace / %s / io\n/c.log' % kill(1))]
    assert set(json.loads(path.read_text())) == {'cursor', 'time', 'exe'}


@pytest.mark.parametrize('held', [7, 'x', [], {'alert': 7}, {'alert': 'x'}, {'alert': []}, {'alert': {}}, {'alert': {'alerts': []}},
                                  {'alert': {'alerts': 'x', 'first_lines': []}}, {'owed': 'x'}, {'owed': [1]}, {'owed': {}}, {'owed': [{}]},
                                  {'unlisted': 3}, {'owed': [kill_alert()], 'unlisted': 'x'}, {'owed': [dict(kill_alert(), lines=[])]}])
def test_what_is_no_alert_in_the_position_file_is_passed_over(tmp_path, held):
    assert fw._alerts_in(held) == {}
    if isinstance(held, dict):
        path = tmp_path / 'journal.position'
        path.write_text(json.dumps(dict(held, cursor=cursor(0, 'saved'), time=T)))
        position = fw.JournalPosition(str(path), now=T + 10)
        assert position.kept == {} and position.cursor == cursor(0, 'saved')


def test_what_is_owed_reads_back_as_it_was_saved(tmp_path):
    held = {'owed': [kill_alert('caf\u00e9 \udcff', 'P', ['b'], finished(excerpt_marks=['/tmp/cap.log', 1, 2])), fw._untold_alert(finished(None))], 'unlisted': 5}
    assert fw._alerts_in(json.loads(json.dumps(held))) == held
