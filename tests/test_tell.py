"""When and how the operator is told: each line of always_notify as it is read, a finished capture, one push for all that waits."""
import json
import re
import stat
import threading
import time

import pytest

import firewatcher as fw
from conftest import capture, finished, kill_alert, tell
from test_position import FOLLOW, FakeJournalctl, T, cursor, entry, export_popen, jline, of_lines, run

NOTIFY = '[notify]\nenabled = true\nntfy_url = https://ntfy.example/alerts\ntimeout = 2\n'
EVENTS = 'events_url = http://127.0.0.1:1/e\n'
LLM = '[llm]\nenabled = true\nbase_url = http://llm.example/v1\nmodel = m\n'
KILLS = {'fnmatch': {'*Killed process*'}}
WATCH = 'Out of memory\nI/O error\nCall Trace'


def kill(pid, name='bash'):
    return 'kernel: Out of memory: Killed process %d (%s)' % (pid, name)


def settings(tmp_path, text=NOTIFY, **kw):
    path = tmp_path / 'tell.conf'
    path.write_text(text)
    return fw.resolve_settings(fw.build_parser().parse_args(['--config', str(path), 'p.txt']), environ={}, **kw)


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
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: asked.append(1) or gate.wait(15) and {'title': 't', 'summary': 's', 'notify': False})
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    worker = fw.IncidentDispatcher(settings(tmp_path, LLM + NOTIFY))
    worker.submit(finished())
    until(lambda: asked)
    started = time.monotonic()
    worker.owe([kill_alert()])
    until(lambda: server.pushes)
    assert time.monotonic() - started < 4
    gate.set()
    worker.close()
    assert len(server.pushes) == 1


@pytest.mark.parametrize('verdict, titles', [(True, ['box: *Killed process*', 'Model title']), (False, ['box: *Killed process*'])])
def test_after_a_kills_own_push_the_model_decides_on_another(tmp_path, monkeypatch, server, verdict, titles):
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: {'title': 'Model title', 'summary': 'why', 'notify': verdict})
    live(tmp_path, "echo '%s'; told" % kill(1), LLM + NOTIFY)
    assert [title for _at, title, _body in server.pushes] == titles
    if verdict:
        assert server.pushes[1][2].startswith('why\n')


@pytest.mark.parametrize('verdict', [True, False])
def test_what_comes_beside_a_kill_is_named_whatever_the_model_says(tmp_path, monkeypatch, server, verdict):
    # it may be the next kill, by a pattern that always_notify does not hold: any user can write lines that lead the model to a no
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: {'title': 'Model title', 'summary': 'why', 'notify': verdict})
    live(tmp_path, "echo '%s'; told; echo 'kernel: I/O error, dev sda'" % kill(1), LLM + NOTIFY)
    assert [title for _at, title, _body in server.pushes] == ['box: *Killed process*', 'box: *I/O error*']


# --- the limit ---

def by(uid, offset, text):
    """The entry stored at T + offset that journald recorded as that user's; the kernel's has none."""
    return entry(offset, text)[:-1] + (b'' if uid is None else b'_UID=%d\n' % uid) + b'\n'


def followed(tmp_path, monkeypatch, lines, **kw):
    """firewatcher on a journal that holds these entries, all there at once."""
    export_popen(monkeypatch, lines)
    opts = dict(capture_time=60, output_folder=str(tmp_path / 'out'), compress_after_months=0, notify_settings=settings(tmp_path),
                always_notify_patterns=KILLS, journal_position=fw.JournalPosition(str(tmp_path / 'journal.position'), now=T))
    opts.update(kw)
    fw.capture_messages(['unused'], {'fnmatch': {'*%s*' % text for text in WATCH.splitlines()}}, **opts)


@pytest.mark.parametrize('uid, cap', [(None, 10000), (1000, 10000), (None, 99)], ids=['in it', 'in what a user writes', 'after it'])
def test_a_storm_of_kills_hides_no_incident_of_another_kind(tmp_path, monkeypatch, server, uid, cap):
    # a push is under way, and more kills wait than it names, when the disk fails: its line is told by the next push, whether another
    # kill takes it along or its own capture ends
    server.takes = 0.3
    storm = [by(uid, n, kill(n)) for n in range(100)]
    then = [by(uid, 200 + n, kill(500 + n) if cap > 99 else 'quiet') for n in range(100)]
    followed(tmp_path, monkeypatch, storm + [by(None, 150, 'I/O error, dev sda')] + then, capture_line_count_max=cap)
    assert 'I/O error, dev sda' in ''.join(body for _at, _title, body in server.pushes)
    assert told(server.pushes) == len([line for line in storm + then if b'Killed' in line]) + (cap == 99)


def test_a_kill_is_named_beside_what_many_users_write_and_a_capture_keeps_a_bounded_part_of_that(tmp_path, monkeypatch, server):
    # one user can have thousands of ids (a user namespace), each of which is a writer of its own to journald
    server.takes = 0.3
    kept, real_end = [], fw._end_capture
    monkeypatch.setattr(fw, '_end_capture', lambda *args, **kw: kept.append(len(kw['incident']['first_lines'])) or real_end(*args, **kw))
    followed(tmp_path, monkeypatch, [by(100000 + n, n, kill(n, 'fake')) for n in range(300)] + [by(None, 400, kill(9, 'real'))])
    assert '(real)' in ''.join(body for _at, _title, body in server.pushes) and told(server.pushes) == 301
    assert kept[0] <= fw.FIRST_LINES_MAX

def test_a_storm_of_kills_is_told_whole_within_the_limit(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_GAP', 0.5)
    script = 'n=0; while [ $n -lt 20 ]; do yes "%s" | head -500; sleep 0.1; n=$((n+1)); done' % kill(7)
    started = live(tmp_path, script, capture_line_count_max=1500)
    took = time.monotonic() - started
    assert told(server.pushes) == 10000
    # four at once, one more each gap, and the last one at the end
    assert fw.PUSH_BURST < len(server.pushes) <= fw.PUSH_BURST + took / fw.PUSH_GAP + 1


def test_a_broad_pattern_of_always_notify_keeps_within_the_limit_and_hides_no_kill(tmp_path, server):
    # nobody watches for these lines but always_notify: each counts, and a kill among them is named
    server.takes = 0.05
    script = 'n=0; while [ $n -lt 100 ]; do echo "job $n: python"; sleep 0.01; n=$((n+1)); done; '
    live(tmp_path, script + "echo 'kernel: Killed process 7 (bash)'; " + script, always_notify_patterns={'fnmatch': {'*python*', '*Killed process*'}})
    assert told(server.pushes) == 201 and len(server.pushes) <= fw.PUSH_BURST + 1
    assert 'Killed process 7 (bash)' in ''.join(body for _at, _title, body in server.pushes)


def test_a_kill_is_named_beside_the_lines_of_its_own_report_that_a_broad_pattern_matches(tmp_path, server):
    # the kernel lists every process before it kills one: the kill, which a watch pattern matches too, is no repeat of those lines
    server.takes = 0.2
    report = ''.join("echo 'kernel: [%7d]  1000  123456 python3'; " % pid for pid in range(40)) + "echo '%s'" % kill(7, 'python3')
    live(tmp_path, report, always_notify_patterns={'fnmatch': {'*python*'}})
    assert told(server.pushes) == 41 and kill(7, 'python3') in ''.join(body for _at, _title, body in server.pushes)


def test_a_flood_of_a_broad_pattern_leaves_a_push_to_a_kill_that_a_watch_pattern_matches_too(tmp_path, server):
    # the flood has four pushes, as in 1.86, and the fifth is there for the kill; 1.86 named it 6 minutes later, here by the last push
    server.takes = 0.05
    flood = 'n=0; while [ $n -lt 100 ]; do echo "job $n: python3"; sleep 0.01; n=$((n+1)); done; '
    live(tmp_path, flood + "echo '%s'; sleep 0.5; %s" % (kill(7, 'python3'), flood), always_notify_patterns={'fnmatch': {'*python*'}})
    bodies = [body for _at, _title, body in server.pushes]
    assert [kill(7, 'python3') in body for body in bodies] == [False, False, False, False, True, False] and told(server.pushes) == 201
    assert bodies[4].startswith(kill(7, 'python3'))  # not behind the lines that waited


def test_what_is_kept_for_a_kill_comes_out_of_the_limit(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_GAP', 2)
    worker = fw.IncidentDispatcher(settings(tmp_path))

    def owe(count, watched, pushes):
        before = len(server.pushes)
        for n in range(count):
            worker.owe([kill_alert('%s %d' % (watched, n), str(watched), watched=watched)])
            until(lambda: len(server.pushes) >= min(pushes, before + n + 1))
        time.sleep(0.2)
        assert len(server.pushes) == pushes

    started = time.monotonic()
    owe(6, False, 4)
    owe(6, True, 5)
    until(lambda: len(server.pushes) == 6)  # the next kill waits for its turn, and takes along what waits
    until(lambda: not worker.owed and not worker.unlisted)
    assert server.pushes[5][0] - started >= 2 - 0.1
    # what only always_notify matches then waits one turn longer, so that the last push is there again for a kill
    owe(1, False, 6)
    until(lambda: len(server.pushes) == 7)
    assert server.pushes[6][0] - server.pushes[5][0] >= 4 - 0.1
    owe(1, False, 7)
    owe(1, True, 8)
    worker.close()


def test_a_watched_kill_is_not_only_counted_behind_lines_of_always_notify_alone(tmp_path, server):
    # one line of the flood takes along a kill that no push has named, and so has its kind: the next kill of that kind is no repeat of it
    worker = fw.IncidentDispatcher(settings(tmp_path))
    worker.full_at += (fw.PUSH_BURST - 1.5) * fw.PUSH_GAP  # the push that is kept for a watched line is left, and no other
    flood = {'pattern': 'python', 'hostname': 'box', 'path': '/c'}
    for n in range(20):
        kinds = [['python', None]] + ([['Killed', None]] if n == 5 else [])
        worker.owe([fw._alert(flood, 'python', ['job %d' % n], True, kinds)])
    assert not server.pushes
    worker.owe([fw._alert(flood, 'python', [kill(7, 'python3')], True, [['Killed', None], ['python', None]], True)])
    until(lambda: server.pushes)
    assert server.pushes[0][2].startswith(kill(7, 'python3'))
    worker.close()


def test_a_real_kill_is_named_beside_a_users_flood(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'PUSH_BURST', 2)
    server.takes = 0.3

    lines = [by(1000, n, 'HIT Killed process %d (fake)' % n) for n in range(200)] + [by(None, 200, 'HIT Killed process 9 (real)')]
    run(tmp_path, monkeypatch, lines, fw.JournalPosition(str(tmp_path / 'journal.position'), now=T),
        notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    assert told(server.pushes) == 201 and '(real)' in ''.join(body for _at, _title, body in server.pushes)


def test_two_kills_of_always_notify_alone_go_at_once_behind_two_captures(tmp_path, server):
    # no flood anywhere, and 1.86 told both at once
    worker = fw.IncidentDispatcher(settings(tmp_path))
    for n in range(2):
        worker.owe([fw._untold_alert(finished(pattern='A%d' % n))])
        until(lambda: len(server.pushes) == n + 1)
    for n in range(2):
        worker.owe([kill_alert(kill(n), '*Killed process*', watched=False)])
        until(lambda: len(server.pushes) == n + 3)
    worker.close()


def test_captures_leave_two_of_the_pushes_and_some_places_to_kills(tmp_path, server):
    worker = fw.IncidentDispatcher(settings(tmp_path))
    for n in range(3):
        worker.owe([fw._untold_alert(finished(pattern='A%d' % n))])
        until(lambda: len(server.pushes) == n + 1)
    for n in range(30):
        worker.owe([fw._untold_alert(finished(pattern='P%d' % n, line='line %d' % n))])
    time.sleep(0.2)
    assert len(server.pushes) == 3 and len(worker.owed) == fw.ALERTS_LISTED * 3 // 4 and worker.unlisted == 6
    worker.owe([kill_alert(kill(9), '*Killed process*')])
    until(lambda: len(server.pushes) == 4)
    # the kill goes at once, and leads the push that tells the thirty captures held back
    assert server.pushes[-1][1] == 'box: *Killed process* and 30 more'
    assert server.pushes[-1][2].startswith(kill(9) + ' / box: P0: line 0 / box: P1: line 1 / ')
    worker.close()
    assert len(server.pushes) == 4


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
    assert title == 'box: P0 and 31 more' and all('kill %d.' % n in body for n in range(32))
    assert len(body.encode('utf-8')) <= fw.NTFY_BODY_MAX
    # and a title that is as long as it may be keeps the count
    del server.pushes[:]
    tell(settings(tmp_path), alerts=[dict(kill_alert('a', 'A'), title='t' * fw.NTFY_TITLE_MAX), kill_alert('b', 'B')])
    assert server.pushes[0][1] == 't' * (fw.NTFY_TITLE_MAX - 11) + ' and 1 more'
    # what came beside a kill and finds no room is counted, as a kill is
    del server.pushes[:]
    tell(settings(tmp_path), alerts=[kill_alert('kill %d.' % n, 'P%d' % n, ['beside %d.' % n]) for n in range(20)])
    ((_at, title, body),) = server.pushes
    assert ['beside %d.' % n in body for n in range(20)] == [n < 12 for n in range(20)] and title == 'box: P0 and %d more' % (19 + 8)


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


FILTER = '[watch]\nfilter_only = true\n'


@pytest.mark.parametrize('config, call', [(FILTER + LLM + 'timeout = 1\n' + NOTIFY, 'call_llm'), (FILTER + '[llm]\ntimeout = 1\n' + NOTIFY + EVENTS, 'post_event')],
                         ids=['the model', 'the events service'])
def test_the_end_of_an_input_waits_until_every_capture_was_judged(tmp_path, monkeypatch, server, config, call):
    # up to 1.84 they shared the one timeout that a stop has, and the later ones were neither analyzed nor told
    judged = []

    def slow(*args):
        time.sleep(0.9)
        judged.append(args[1]['pattern'] if call == 'call_llm' else args[2]['pattern'])
        return {'title': 'Model title', 'summary': 's', 'notify': False}

    monkeypatch.setattr(fw, 'CLOSE_SPARE', 0.1)
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    monkeypatch.setattr(fw, call, slow)
    names = ['P%d' % n for n in range(5 if call == 'post_event' else 4)]
    tell(settings(tmp_path, config.replace('timeout = 2', 'timeout = 1')), *[finished(pattern=name) for name in names])
    assert judged == names and not server.pushes and not any('stopping' in line for line in server.records)


def test_the_reading_of_what_is_there_waits_for_a_place(tmp_path, monkeypatch, server):
    # a file is read faster than its events go out: up to 1.85 a capture that ended behind 64 others was not posted (5 of 80 in a run)
    monkeypatch.setattr(fw, 'CAPTURES_WAITING_MAX', 2)
    server.takes = 0.02
    capture(tmp_path, 'HIT\n' * 40, capture_line_count_max=0, notify_settings=settings(tmp_path, FILTER + NOTIFY + EVENTS))
    assert len(server.events) == 20 and not [line for line in server.records if 'not sent' in line]


def test_a_stop_ends_the_wait_for_a_place(tmp_path, monkeypatch, server):
    monkeypatch.setattr(fw, 'CAPTURES_WAITING_MAX', 1)
    gate, posts = threading.Event(), []
    monkeypatch.setattr(fw, 'post_event', lambda url, token, payload, timeout: gate.wait(20) and posts.append(payload['pattern']))
    worker = fw.IncidentDispatcher(settings(tmp_path, FILTER + NOTIFY + EVENTS))
    for name in ('P0', 'P1'):
        worker.submit(finished(pattern=name))
    started = time.monotonic()
    threading.Timer(0.5, setattr, (fw, '_stop_requested', True)).start()  # (the fixture of conftest.py puts it back)
    worker.submit(finished(pattern='P2'))
    took = time.monotonic() - started
    gate.set()
    worker.close()
    assert 0.5 <= took < 5 and posts == ['P0', 'P1']
    assert [line for line in server.records if 'not sent' in line] == ['firewatcher-self event post failed: 2 captures are waiting; not sent: /tmp/cap.log']


@pytest.mark.parametrize('config, stop', [(FILTER, True), ('', False)], ids=['a stop', 'a journalctl that died'])
def test_nothing_else_waits_as_the_end_of_an_input_does(tmp_path, monkeypatch, server, config, stop):
    # after either the service is started again, and has to read on
    gate, asked = threading.Event(), []
    monkeypatch.setattr(fw, 'CLOSE_SPARE', 0.3)
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: asked.append(incident['pattern']) or gate.wait(20) and {'title': 't', 'summary': 's', 'notify': False})
    worker = fw.IncidentDispatcher(settings(tmp_path, config + LLM + 'timeout = 1\n' + NOTIFY.replace('timeout = 2', 'timeout = 1')))
    for name in ('P0', 'P1'):
        worker.submit(finished(pattern=name))
    threading.Timer(0.5, setattr, (fw, '_stop_requested', stop)).start()  # (the fixture of conftest.py puts it back)
    started = time.monotonic()
    worker.close()
    took = time.monotonic() - started
    gate.set()
    for thread in worker.threads:
        thread.join(5)
    assert 0.5 <= took < 5 and asked == ['P0']
    assert [title for _at, title, _body in server.pushes] == ['box: P0 and 1 more']  # by their lines, without the model


def test_a_stop_ends_in_the_time_the_unit_gives_it(tmp_path, monkeypatch, server):
    # the model, the events service and ntfy each take their whole time and fail
    def slow(seconds):
        time.sleep(seconds)
        raise RuntimeError('no answer')

    monkeypatch.setattr(fw, '_stop_requested', True)
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: slow(settings.llm_timeout))
    monkeypatch.setattr(fw, 'send_ntfy', lambda *args: slow(args[-1]))
    monkeypatch.setattr(fw, 'post_event', lambda *args: slow(args[-1]))
    for text, waits in ((LLM + 'timeout = 2\n' + NOTIFY.replace('timeout = 2', 'timeout = 1'), 2 + 1),
                        (NOTIFY.replace('timeout = 2', 'timeout = 1') + EVENTS, 2 + 2)):
        given = settings(tmp_path, text)
        worker = fw.IncidentDispatcher(given)
        worker.owe([kill_alert()])
        for _ in range(3):
            worker.submit(finished(tmp_path / 'cap.log'))
        time.sleep(0.1)
        started = time.monotonic()
        worker.close()
        assert time.monotonic() - started < waits + fw.CLOSE_SPARE
    for given in (given, settings(tmp_path, LLM + 'timeout = 100\n' + NOTIFY.replace('timeout = 2', 'timeout = 20') + EVENTS)):
        assert '\nTimeoutStopSec=95\n' in fw.render_unit_file(given, command=['/bin/sh'])


@pytest.mark.parametrize('comes', ['before the end', 'while the end of a journalctl that died is waited for'])
@pytest.mark.parametrize('events', [False, True], ids=['the model and ntfy', 'the events service'])
def test_a_stop_waits_no_longer_for_a_timeout_that_was_raised_after_the_install(tmp_path, monkeypatch, server, events, comes):
    # systemd ends a stop after the time that the unit was written with, last push or not; up to 1.84 a raised timeout outgrew that
    class Quick(fw.Settings):
        def __init__(self):
            super().__init__()
            self.llm_timeout = self.ntfy_timeout = 1

    gate, waits = threading.Event(), []

    def hang(seconds):
        waits.append(seconds)
        gate.wait(seconds)
        raise RuntimeError('no answer')

    given = settings(tmp_path, (NOTIFY + EVENTS if events else LLM + 'timeout = 20\n' + NOTIFY).replace('timeout = 2\n', 'timeout = 20\n'))
    monkeypatch.setattr(fw, 'Settings', Quick)
    monkeypatch.setattr(fw, 'CLOSE_SPARE', 0.5)
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    monkeypatch.setattr(fw, 'call_llm', lambda settings, incident: hang(settings.llm_timeout))
    monkeypatch.setattr(fw, 'send_ntfy', lambda *args: hang(args[-1]))
    monkeypatch.setattr(fw, 'post_event', lambda *args: hang(args[-1]))
    worker = fw.IncidentDispatcher(given)
    worker.full_at = time.monotonic() + 10000  # the limit holds the kill back until the stop
    worker.submit(finished())
    worker.owe([kill_alert()])
    until(lambda: waits == [20])
    if comes == 'before the end':
        monkeypatch.setattr(fw, '_stop_requested', True)
    else:
        threading.Timer(0.3, setattr, (fw, '_stop_requested', True)).start()
    started = time.monotonic()
    worker.close()
    took = time.monotonic() - started
    gate.set()
    for thread in worker.threads:
        thread.join(5)
    assert took < 8 and waits == ([20, 1, 1] if events else [20, 1])


def test_a_stop_names_the_captures_that_the_events_service_did_not_get(tmp_path, monkeypatch, server):
    # one whose lines were all told, as a kill's are, is not told again by the last push: up to 1.84 it was counted ("stopping with N alerts
    # not sent"), not named
    gate, calls = threading.Event(), []
    monkeypatch.setattr(fw, 'CLOSE_SPARE', 0.3)
    monkeypatch.setattr(fw, '_stop_requested', True)
    monkeypatch.setattr(fw, 'post_event', lambda url, token, event, timeout: (calls.append(event['paths']), len(calls) > 1 or gate.wait(20)))
    worker = fw.IncidentDispatcher(settings(tmp_path, '[llm]\ntimeout = 1\n' + ALONE + 'timeout = 1\n'))
    for path, more in (('/c/a.log', {'untold': {}}), ('/c/b.log', {}), (None, {'untold': {}})):
        worker.submit(finished(path, **more))
    until(lambda: calls)
    worker.close()
    named = [line.split('firewatcher-self ')[1] for line in server.records if 'not sent' in line]
    gate.set()
    for thread in worker.threads:
        thread.join(5)
    assert named == ['event post failed: firewatcher ends; not sent: ' + of for of in ('/c/a.log', fw.NO_CAPTURE)]
    assert calls == [['/c/a.log'], ['/c/b.log']]  # the last push has the lines that nothing told yet


@pytest.mark.parametrize('hangs, waiting', [('call_llm', ['P0', 'P1']), ('send_ntfy', ['P0'])], ids=['the model', 'ntfy'])
def test_a_stop_goes_on_without_a_call_that_hangs_and_tells_or_names_what_waits(tmp_path, monkeypatch, server, hangs, waiting):
    # past every timeout, as a read of a capture on a share that does not answer
    gate, calls = threading.Event(), []
    monkeypatch.setattr(fw, 'CLOSE_SPARE', 0.3)
    monkeypatch.setattr(fw, '_stop_requested', True)
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    monkeypatch.setattr(fw, hangs, lambda *args: calls.append(1) or gate.wait(20) and {'title': 't', 'summary': 's', 'notify': False})
    text = (LLM if hangs == 'call_llm' else '[llm]\n') + 'timeout = 1\n' + NOTIFY.replace('timeout = 2', 'timeout = 1')
    worker = fw.IncidentDispatcher(settings(tmp_path, text))
    for pattern in waiting:
        worker.submit(finished(pattern=pattern))
    until(lambda: calls)
    started = time.monotonic()
    worker.close()
    took = time.monotonic() - started
    named = [line.split('firewatcher-self ')[1] for line in server.records if 'stopping' in line or 'before the end' in line]
    gate.set()
    for thread in worker.threads:
        thread.join(5)
    assert took < 5 and len(calls) == 1
    # what the model has or had not got to yet is told by its lines; up to 1.84 it was left for the next start, which knows of it
    # only from a position file
    assert named == ([] if hangs == 'call_llm' else ['stopping with 1 alerts not sent', 'not told before the end: box: P0, /tmp/cap.log'])
    assert [title for _at, title, _body in server.pushes] == (['box: P0 and 1 more'] if hangs == 'call_llm' else [])


def test_a_stop_tells_the_kill_that_the_limit_held_back_while_the_model_hangs(tmp_path, monkeypatch, server):
    gate, calls = threading.Event(), []
    monkeypatch.setattr(fw, 'CLOSE_SPARE', 0.3)
    monkeypatch.setattr(fw, '_stop_requested', True)
    monkeypatch.setattr(fw, '_append_note', lambda path, text: None)
    monkeypatch.setattr(fw, 'call_llm', lambda *args: calls.append(1) or gate.wait(20) and {'title': 't', 'summary': 's', 'notify': False})
    worker = fw.IncidentDispatcher(settings(tmp_path, LLM + 'timeout = 1\n' + NOTIFY.replace('timeout = 2', 'timeout = 1')))
    worker.full_at = time.monotonic() + 10000
    worker.submit(finished())
    until(lambda: calls)
    worker.owe([kill_alert(kill(1), '*Killed process*')])
    assert not server.pushes
    worker.close()
    gate.set()
    for thread in worker.threads:
        thread.join(5)
    assert [title for _at, title, _body in server.pushes] == ['box: *Killed process* and 1 more']


ALONE = '[notify]\n' + EVENTS  # no ntfy beside the events service


@pytest.mark.parametrize('config', [NOTIFY, ALONE], ids=['ntfy', 'the events service alone'])
def test_a_push_that_the_server_refuses_for_its_text_does_not_hold_up_the_later_ones(tmp_path, monkeypatch, server, config):
    # a filter in front of the server: with the line in it no push would ever go, and any user can write one. Behind a .regex pattern the
    # name of the capture is a line's text too
    def take(title, body, *more):
        if 'jndi' in str((title, body) + more):
            raise RuntimeError('HTTP 403 from https://ntfy.example: blocked')
        server.pushes.append((time.monotonic(), title, body))

    monkeypatch.setattr(fw, 'send_ntfy', lambda url, title, body, *args: take(title, body))
    monkeypatch.setattr(fw, 'post_event', lambda url, token, event, timeout: take(*(event[name] for name in ('title', 'body', 'pattern', 'path', 'excerpt'))))
    worker = fw.IncidentDispatcher(settings(tmp_path, config))
    of_the_line = finished('/c/jndix.log', '${jndi:x}')
    worker.owe([kill_alert(kill(1, '${jndi:x}'), 'P', incident=of_the_line), kill_alert(kill(2), 'P', incident=of_the_line)])
    until(lambda: server.pushes)
    worker.owe([kill_alert(kill(3), 'P')])
    until(lambda: len(server.pushes) == 2)
    worker.close()
    assert [push[1:] for push in server.pushes] == [
        ('box: 2 alert(s)', 'The server refused their text (HTTP 403); the journal and the captures hold it.'),
        ('box: P', kill(3) + '\n/tmp/cap.log')]
    # the journal, where that sends the reader, names what was refused and why
    assert [line for line in server.records if 'refused' in line] == [
        'firewatcher-self refused: HTTP 403 from https://ntfy.example: blocked; once more without the text: box: P and 1 more']


@pytest.mark.parametrize('config', [NOTIFY, ALONE], ids=['ntfy', 'the events service alone'])
def test_what_a_server_refuses_without_its_text_too_stays_owed(tmp_path, monkeypatch, server, config):
    # a token that ran out, a topic that is gone
    tries = []

    def refuse(*args):
        tries.append(args)
        raise RuntimeError('HTTP 401 from https://ntfy.example')

    monkeypatch.setattr(fw, 'send_ntfy', refuse)
    monkeypatch.setattr(fw, 'post_event', refuse)
    worker = tell(settings(tmp_path, config), alerts=[kill_alert(kill(1), 'P')])
    assert [alert['lines'] for alert in worker.owed] == [[kill(1)]] and tries and len(tries) % 2 == 0
    assert any('not told before the end: box: P, /tmp/cap.log' in line for line in server.records)


def test_an_event_names_the_captures_of_all_that_it_tells(tmp_path, server):
    # a program that files events by their capture; up to 1.84 it learned of the first one's only
    given = settings(tmp_path, ALONE)
    waiting = [kill_alert(kill(n), 'P', incident=finished(path)) for n, path in enumerate(['/c/a.log', '/c/b.log', None, '/c/a.log', '/c/caf\u00e9.log'])]
    for alerts in (waiting, waiting[1:2], waiting[2:3], []):
        tell(given, *([] if alerts else [finished('/c/end.log')]), alerts=alerts)
    assert [(event['path'], event['paths']) for _at, event in server.events] == [
        ('/c/a.log', ['/c/a.log', '/c/b.log', '/c/caf\u00e9.log']), ('/c/b.log', ['/c/b.log']), (None, []), ('/c/end.log', ['/c/end.log'])]
    assert [alert for alert in waiting if 'paths' in alert] == []  # nor does the position file get them twice
    # as many as wait by name, with lines and paths as long as they come, stay far below 64 KiB
    del server.events[:]
    path = tmp_path / 'cap.log'
    path.write_text('\u6f22' * 30000, encoding='utf-8')
    long_ones = [kill_alert('\u6f22' * 4000, 'P%d' % n, incident=finished('/mnt/%s/%d.log' % ('d' * 200, n) if n else path)) for n in range(fw.ALERTS_LISTED)]
    tell(given, alerts=long_ones)
    ((_at, event),) = server.events
    assert len(event['paths']) == fw.ALERTS_LISTED and event['excerpt'] and len(json.dumps(event)) < 48 * 1024


def filtered(tmp_path, monkeypatch, blocks, answer='HTTP 413 from http://127.0.0.1:1'):
    """(a capture with a line that a filter blocks beside its kill, the events that were tried): the service answers so to each event that
    holds what blocks says."""
    path, tries = tmp_path / 'cap.log', []
    path.write_text('header\n${jndi:x}\n%s\n' % kill(1))

    def post(url, token, event, timeout):
        tries.append(event)
        if blocks in str(event):
            raise RuntimeError(answer)

    monkeypatch.setattr(fw, 'post_event', post)
    return path, tries


@pytest.mark.parametrize('config, always', [(ALONE, True), (NOTIFY + EVENTS, True), (ALONE, False)],
                         ids=['the events service alone', 'beside ntfy', 'a finished capture'])
def test_an_event_that_is_refused_goes_once_more_without_its_excerpt(tmp_path, monkeypatch, server, config, always):
    # up to 1.84 an alert then went without a word of the log, or to ntfy, and a finished capture not at all
    path, tries = filtered(tmp_path, monkeypatch, 'jndi')
    capture, given = finished(path, line=kill(1)), settings(tmp_path, config)
    worker = tell(given, alerts=[kill_alert(kill(1), incident=capture)]) if always else tell(given, capture)
    first, again = tries
    assert 'jndi' in first['excerpt'] and again == dict(first, excerpt='')
    assert again['body'] == '%s\n%s' % (kill(1), path) and again['path'] == str(path) and again['push'] is always
    assert not worker.owed and not server.pushes
    assert [line for line in server.records if 'refused' in line] == [
        'firewatcher-self event refused: HTTP 413 from http://127.0.0.1:1; once more without the excerpt: box: HIT']


def test_an_event_that_is_refused_for_its_lines_too_goes_without_any_text_after_that(tmp_path, monkeypatch, server):
    path, tries = filtered(tmp_path, monkeypatch, 'Killed')
    worker = tell(settings(tmp_path, ALONE), alerts=[kill_alert(kill(1), incident=finished(path))])
    assert [(bool(event['excerpt']), kill(1) in event['body'], event['path'], event['paths']) for event in tries] == [
        (True, True, str(path), [str(path)]), (False, True, str(path), [str(path)]), (False, False, None, [])]
    assert not worker.owed


@pytest.mark.parametrize('answer', ['HTTP 429 from http://127.0.0.1:1', 'HTTP 503 from http://127.0.0.1:1', 'refused (http://127.0.0.1:1)'])
def test_an_event_that_fails_for_another_reason_is_not_tried_again_at_once(tmp_path, monkeypatch, server, answer):
    path, tries = filtered(tmp_path, monkeypatch, 'jndi', answer)
    tell(settings(tmp_path, ALONE), finished(path, line=kill(1)))
    assert len(tries) == 1 and any('; not sent: %s' % path in line for line in server.records)


def test_a_capture_that_cannot_be_read_in_time_costs_its_event_the_excerpt_and_no_more(tmp_path, monkeypatch, server):
    # on a share that does not answer; every later alert waited behind it
    gate = threading.Event()
    monkeypatch.setattr(fw, '_event_excerpt', lambda alert: gate.wait(20) and 'too late')
    started = time.monotonic()
    tell(settings(tmp_path, NOTIFY.replace('timeout = 2', 'timeout = 1') + EVENTS), alerts=[kill_alert(kill(1), 'P')])
    took = time.monotonic() - started
    gate.set()
    ((_at, event),) = server.events
    assert took < 10 and event['excerpt'] == '' and event['body'].startswith(kill(1)) and not server.pushes


# --- kept in the position file ---

def test_a_stop_that_cannot_tell_names_it_and_leaves_it_in_the_file(tmp_path, monkeypatch, server, capsys):
    server.down = True
    path = tmp_path / 'journal.position'
    lines = [entry(0, 'HIT ' + kill(1)), entry(1, 'HIT ' + kill(2))]
    run(tmp_path, monkeypatch, lines, fw.JournalPosition(str(path), now=T), notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    record = json.loads(path.read_text())
    assert [alert['lines'] for alert in record['owed']] == [[jline(n, 'HIT ' + kill(n + 1)).strip()] for n in (0, 1)]
    assert sum('not told before the end: box: *Killed process*, ' in line for line in server.records) == 2
    assert [line for line in server.records if 'stopping' in line] == ['firewatcher-self stopping with 2 alerts not sent']
    # printed without what matched, which would open a capture where firewatcher reads that line back
    printed = [line for line in capsys.readouterr().out.splitlines() if 'not told' in line]
    assert len(printed) == 2 and all('.log' in line and 'Killed' not in line for line in printed)


SAVED = entry(0, 'HIT saved')


def start_again(tmp_path, monkeypatch, path, quiet=0.0, runs=None, **kw):
    """A start on that position file, whose journal holds nothing new and is quiet for so long, or whose journalctl does as runs say."""
    position = fw.JournalPosition(str(path), context_time=60, now=T + 10)
    assert json.loads(path.read_text())['cursor'] == cursor(0, 'HIT saved')
    FakeJournalctl(monkeypatch, **(runs or dict(cursor=([SAVED], 0), reverse=([SAVED], 0), follow=([quiet], 0))))
    opts = dict(output_folder=str(tmp_path / 'out'), compress_after_months=0, notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    opts.update(kw)
    fw.capture_messages(FOLLOW, {'fnmatch': {'*HIT*'}}, journal_position=position, **opts)


def test_a_kill_that_the_run_before_read_is_marked_and_not_told_again(tmp_path, monkeypatch, server):
    path = tmp_path / 'journal.position'
    path.write_text(json.dumps({'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None}))
    start_again(tmp_path, monkeypatch, path, runs=dict(
        cursor=([SAVED, entry(5, 'HIT now')], 0), reverse=([SAVED, entry(-5, kill(1))], 0), follow=([], 0)))
    ((_at, title, body),) = server.pushes
    assert title == 'box: *HIT*' and 'HIT now' in body and 'Killed' not in body
    (log,) = (tmp_path / 'out').rglob('hit_*.log')
    assert '-> ' + jline(-5, kill(1)).strip() in log.read_text()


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


def test_the_file_holds_a_kill_on_a_later_line_of_an_entry(tmp_path, monkeypatch, server):
    # the entry's first line had its position saved, the capture that is open was synced with the line (else its next sync brings a save
    # too), and the journal goes quiet: nothing else calls for one
    monkeypatch.setattr(fw, 'POSITION_SAVE_INTERVAL', 0.1)
    monkeypatch.setattr(fw, 'CAPTURE_SYNC_INTERVAL', 0)
    path = tmp_path / 'journal.position'
    files, real_save = [], fw.JournalPosition.save

    def save(self, now=None):
        real_save(self, now)
        files.append(json.loads(path.read_text()))

    def ntfy(*args):
        server.down = bool(server.pushes)
        server.ntfy(*args)

    monkeypatch.setattr(fw.JournalPosition, 'save', save)
    monkeypatch.setattr(fw, 'send_ntfy', ntfy)
    run(tmp_path, monkeypatch, [entry(0, 'HIT ' + kill(1)), 0.5, of_lines(2, 'a line\nHIT %s\n' % kill(2)), 1.0],
        fw.JournalPosition(str(path), now=T), notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    assert len(server.pushes) == 1 and any(kill(2) in str(record.get('owed')) for record in files[:-2])  # not only by the saves at the end


@pytest.mark.parametrize('first', ['HIT opens', 'a line'], ids=['whose first line opens the capture', 'whose kill opens it'])
def test_no_file_says_that_an_entry_was_read_without_the_kill_on_its_last_line(tmp_path, monkeypatch, server, first):
    # a kill -9 or a power cut then would lose it: a start reads on after the entry that the file names
    path = tmp_path / 'journal.position'
    files, real_save = [], fw.JournalPosition.save

    def save(self, now=None):
        real_save(self, now)
        files.append(json.loads(path.read_text()) if path.exists() else {})

    server.down = True
    monkeypatch.setattr(fw.JournalPosition, 'save', save)
    body = '%s\nmore\nHIT %s\n' % (first, kill(2))
    # quiet for longer than a save's interval before it, so that one is due as its later lines are handled
    run(tmp_path, monkeypatch, [entry(0, 'quiet'), 1.2, of_lines(2, body)], fw.JournalPosition(str(path), now=T),
        notify_settings=settings(tmp_path), always_notify_patterns=KILLS)
    named = [record for record in files if record.get('cursor') == cursor(2, body[:8])]
    assert named and all(kill(2) in str(record.get('owed')) for record in named)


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


@pytest.mark.parametrize('config', ['', LLM, NOTIFY.replace('https', 'htps')], ids=['turned off', 'the model alone', 'a mistake'])
def test_a_start_that_cannot_tell_leaves_what_the_file_holds_for_one_that_can(tmp_path, monkeypatch, server, config):
    path = tmp_path / 'journal.position'
    path.write_text(json.dumps({'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None, 'owed': [kill_alert()], 'unlisted': 2}))
    given = settings(tmp_path, config, watching=True)
    start_again(tmp_path, monkeypatch, path, notify_settings=given, runs=dict(cursor=([SAVED, entry(1, 'more')], 0), reverse=([SAVED], 0)))
    record = json.loads(path.read_text())
    assert not server.pushes and record['owed'] == [kill_alert()] and record['cursor'] == cursor(1, 'more')
    path.write_text(json.dumps(dict(record, cursor=cursor(0, 'HIT saved'), time=T)))
    start_again(tmp_path, monkeypatch, path)
    assert [title for _at, title, _body in server.pushes] == ['box: HIT and 2 more']


def test_a_capture_that_a_killed_run_left_goes_to_the_events_service_alone(tmp_path, monkeypatch, server):
    # as when it ends in the run that took it: the service judges it, and the phone gets only the lines of always_notify
    path = tmp_path / 'journal.position'
    at = {'cursor': cursor(0, 'HIT saved'), 'time': T, 'exe': None}
    left = dict(at, owed=[fw._untold_alert(finished())], unlisted=0)
    path.write_text(json.dumps(left))
    server.events_down = True
    start_again(tmp_path, monkeypatch, path, notify_settings=settings(tmp_path, NOTIFY + EVENTS))
    assert not server.pushes and json.loads(path.read_text()) == left
    server.events_down = False
    start_again(tmp_path, monkeypatch, path, notify_settings=settings(tmp_path, NOTIFY + EVENTS))
    ((_at, event),) = server.events
    assert not server.pushes and event['title'] == 'box: HIT' and event['push'] is False
    assert json.loads(path.read_text()) == at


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
    # as 1.86 saved it
    old = [dict((name, alert[name]) for name in alert if name != 'watched') for alert in held['owed']]
    assert fw._alerts_in({'owed': old, 'unlisted': 5}) == dict(held, owed=[dict(alert, watched=False) for alert in held['owed']])
