import os
import re

import firewatcher as fw

# --- pattern files / directories ---

def test_expand_pattern_sources_directory(tmp_path):
    d = tmp_path / 'patterns.d'
    d.mkdir()
    (d / 'b.regex').write_text('foo\n')
    (d / 'a.txt').write_text('panic\n')
    (d / '.hidden').write_text('secret\n')
    (d / 'README.md').write_text('ignore\n')
    (d / 'keep.fnmatch').write_text('bar\n')
    files = fw.expand_pattern_sources([str(d)])
    assert [os.path.basename(p) for p in files] == ['a.txt', 'b.regex', 'keep.fnmatch']


def test_expand_pattern_sources_keeps_plain_files(tmp_path):
    f = tmp_path / 'patterns.txt'
    f.write_text('panic\n')
    assert fw.expand_pattern_sources([str(f)]) == [str(f)]


def test_expand_skips_backup_readme_and_hidden(tmp_path):
    d = tmp_path / 'patterns.d'
    d.mkdir()
    (d / 'keep.txt').write_text('panic\n')
    (d / 'keep.txt~').write_text('old\n')
    (d / 'keep.txt.bak').write_text('old\n')
    (d / 'README').write_text('no\n')
    (d / 'readme.txt').write_text('no\n')
    (d / '.secret.regex').write_text('x\n')
    (d / 'subdir').mkdir()
    files = fw.expand_pattern_sources([str(d)])
    assert [os.path.basename(p) for p in files] == ['keep.txt']


def test_expand_mixes_files_and_directories(tmp_path):
    d = tmp_path / 'patterns.d'
    d.mkdir()
    (d / 'dir.txt').write_text('a\n')
    f = tmp_path / 'extra.txt'
    f.write_text('b\n')
    files = fw.expand_pattern_sources([str(f), str(d)])
    assert files[0] == str(f)
    assert files[1].endswith('dir.txt')


def test_expand_empty_directory(tmp_path):
    d = tmp_path / 'empty.d'
    d.mkdir()
    assert fw.expand_pattern_sources([str(d)]) == []


def test_is_pattern_filename_edges():
    assert fw._is_pattern_filename('ok.txt')
    assert fw._is_pattern_filename('nvme.regex')
    assert not fw._is_pattern_filename('')
    assert not fw._is_pattern_filename('.hidden')
    assert not fw._is_pattern_filename('foo~')
    assert not fw._is_pattern_filename('foo.bak')
    assert not fw._is_pattern_filename('README')
    assert not fw._is_pattern_filename('README.md')
    assert not fw._is_pattern_filename('readme.TXT')


def test_load_patterns_from_directory(tmp_path):
    d = tmp_path / 'patterns.d'
    d.mkdir()
    (d / 'sys.txt').write_text('panic\nI/O error\n')
    (d / 'nvme.regex').write_text(r'(?i)\<nvme\>.*fail\n')
    patterns = fw.load_patterns([str(d)])
    assert any(fnmatch_pat == '*panic*' for fnmatch_pat in patterns.get('fnmatch', ()))
    assert patterns.get('regex')


def test_load_patterns_wraps_fnmatch_and_skips_blank_lines(tmp_path):
    f = tmp_path / 'p.txt'
    f.write_text('\n\npanic\n  \nI/O error\n')
    patterns = fw.load_patterns([str(f)])
    assert patterns['fnmatch'] == {'*panic*', '*I/O error*'}


def test_load_patterns_regex_vs_fnmatch_by_extension(tmp_path):
    rx = tmp_path / 'p.regex'
    rx.write_text('kernel: nvme\n')
    plain = tmp_path / 'p.fnmatch'
    plain.write_text('panic\n')
    patterns = fw.load_patterns([str(rx), str(plain)])
    assert any(r.search('kernel: nvme timeout') for r in patterns['regex'])
    assert '*panic*' in patterns['fnmatch']
    assert fw.match_patterns('xx panic yy', patterns)
    assert not fw.match_patterns('kernel: nvme timeout', {'fnmatch': patterns['fnmatch']})


def test_load_patterns_skips_missing_file(tmp_path, capsys):
    missing = tmp_path / 'nope.txt'
    assert fw.load_patterns([str(missing)]) == {}
    assert 'Pattern file not found' in capsys.readouterr().out


def test_a_link_in_a_pattern_folder_that_leads_nowhere_is_named(tmp_path, capsys):
    # its patterns are not watched for; up to 1.84 without a word
    folder = tmp_path / 'patterns.d'
    (folder / 'more').mkdir(parents=True)
    (folder / 'good.txt').write_text('panic\n')
    (tmp_path / 'site.txt').write_text('oops\n')
    (folder / 'site.txt').symlink_to(tmp_path / 'site.txt')
    (folder / 'gone.txt').symlink_to(tmp_path / 'gone.txt')
    (folder / 'loop.regex').symlink_to(folder / 'loop.regex')
    (folder / '.gone.txt').symlink_to(tmp_path / 'gone.txt')
    assert fw.load_patterns([str(folder)]) == {'fnmatch': {'*panic*', '*oops*'}}
    assert capsys.readouterr().out == ''.join('Pattern file not found: %s (a link that leads nowhere)\n' % (folder / name) for name in ('gone.txt', 'loop.regex'))


def test_load_patterns_says_a_trailing_slash_is_the_fault_for_a_file_that_is_there(tmp_path, capsys):
    # a slash names a folder: os.path.exists does not see a file behind one, and "not found" is wrong for a file that is there
    plain = tmp_path / 'p.txt'
    plain.write_text('HIT\n')
    assert fw.load_patterns([str(plain) + '/']) == {}
    assert capsys.readouterr().out == 'Pattern file %s/ is a file, not a folder: drop the trailing slash\n' % plain
    # a path with a slash that is not there is missing
    assert fw.load_patterns([str(tmp_path / 'nope.txt') + '/']) == {}
    assert capsys.readouterr().out == 'Pattern file not found: %s/\n' % (tmp_path / 'nope.txt')


def test_load_patterns_skips_invalid_regex(tmp_path, capsys):
    f = tmp_path / 'p.regex'
    f.write_text('# a comment\n\nI/O (error\nvalid_pattern\n')
    patterns = fw.load_patterns([str(f)])
    assert [r.pattern for r in patterns.pop('regex')] == ['valid_pattern'] and not patterns
    # where it is and what is wrong with it; not its text, which another pattern may look for where this line is read back
    out = capsys.readouterr().out
    assert re.match(r'Invalid regex pattern in %s, line 3: \S.* at position 4\n\Z' % re.escape(str(f)), out) and 'I/O' not in out


def test_load_patterns_unreadable_file(tmp_path, capsys):
    f = tmp_path / 'p.txt'
    f.write_text('panic\n')
    f.chmod(0)
    try:
        patterns = fw.load_patterns([str(f)])
    finally:
        f.chmod(0o644)
    if os.geteuid() == 0:
        # root can still read mode 000
        assert '*panic*' in patterns.get('fnmatch', set()) or patterns == {}
    else:
        assert patterns == {}
        assert 'Error reading pattern file' in capsys.readouterr().out


def test_a_pattern_file_that_is_not_utf8_is_skipped_with_a_message(tmp_path, capsys):
    # 1.69 as built loaded it with U+FFFD for the bad byte, a pattern that matches nothing, and said nothing
    bad = tmp_path / 'bad.txt'
    bad.write_bytes(b'panic\ncaf\xe9\n')
    good = tmp_path / 'good.txt'
    good.write_text('oops\n', encoding='utf-8')
    assert fw.load_patterns([str(bad), str(good)]) == {'fnmatch': {'*oops*'}}
    out = capsys.readouterr().out
    assert 'Error reading pattern file: %s' % bad in out and 'utf-8' in out


def test_expand_pattern_sources_empty_list():
    assert fw.expand_pattern_sources([]) == []


def test_load_patterns_empty_file(tmp_path):
    f = tmp_path / 'empty.txt'
    f.write_text('')
    assert fw.load_patterns([str(f)]) == {'fnmatch': set()}


def test_load_patterns_open_error(tmp_path, capsys, monkeypatch):
    import builtins
    f = tmp_path / 'p.txt'
    f.write_text('panic\n')
    real_open = builtins.open

    def fake_open(path, *a, **k):
        if os.path.abspath(str(path)) == os.path.abspath(str(f)):
            raise PermissionError('denied')
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, 'open', fake_open)
    assert fw.load_patterns([str(f)]) == {}
    assert 'Error reading pattern file' in capsys.readouterr().out


def test_seed_skips_existing_dest_even_if_not_a_pattern_file(tmp_path):
    d = tmp_path / 'patterns.d'
    d.mkdir()
    (d / 'sys_msg.txt').mkdir()
    fw._seed_example_patterns([str(d)])
    assert (d / 'sys_msg.txt').is_dir()
    assert (d / 'nvme_failure.regex').is_file()


def test_seed_does_not_write_through_a_link(tmp_path):
    d = tmp_path / 'patterns.d'
    d.mkdir()
    (d / 'sys_msg.txt').symlink_to(tmp_path / 'not there')
    fw._seed_example_patterns([str(d)])
    assert not (tmp_path / 'not there').exists() and (d / 'nvme_failure.regex').is_file()


def test_a_byte_order_mark_at_the_start_of_a_pattern_file_is_not_part_of_its_first_pattern(tmp_path):
    pat = tmp_path / 'p.txt'
    pat.write_bytes(b'\xef\xbb\xbfdisk failure\nother\n')
    patterns = fw.load_patterns([str(pat)])
    assert fw._as_matcher(patterns).find('kernel: disk failure on sda') is not None
