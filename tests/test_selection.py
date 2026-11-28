"""File ordering, selection limits, filters and chunking (selection.py)."""
import random

import pytest

from repo_security_reviewer.selection import (
    CONFIG_EXCLUDED,
    CONFIG_WITHOUT_SOURCE,
    IGNORED_DIR,
    LIMIT_MAX_FILE_BYTES,
    LIMIT_MAX_FILES,
    LIMIT_MAX_TOTAL_CHARS,
    MINIFIED_OR_GENERATED,
    OVERLAP_LINES,
    TOO_LARGE,
    UNSAFE_PATH,
    UNSUPPORTED_FILE_TYPE,
    select_and_chunk,
)
from repo_security_reviewer.validation import split_lines


def plain(n: int = 3) -> str:
    return "".join(f"value_{i} = {i}\n" for i in range(n))


def order(selection) -> list[str]:
    seen: list[str] = []
    for chunk in selection.chunks:
        for seg in chunk.segments:
            if seg.path not in seen:
                seen.append(seg.path)
    return seen


def layout(selection):
    return [(c.id, [(s.path, s.start, s.end, s.text) for s in c.segments]) for c in selection.chunks]


def chars_of(text: str, cfg) -> int:
    sel = select_and_chunk({"x.py": text}, cfg)
    return sum(c.chars for c in sel.chunks)


# ------------------------------------------------------------------------------
# Ordering
def test_risky_and_keyword_files_come_first_and_ties_break_by_path(cfg):
    snapshot = {
        "zzz_plain.py": plain(),
        "aaa_plain.py": plain(),
        "app/views.py": plain(),
        "danger.py": "result = eval(user_input)\n",
        "tests/test_danger.py": "result = eval(user_input)\n",
    }
    got = order(select_and_chunk(snapshot, cfg))
    assert set(got[:2]) == {"app/views.py", "danger.py"}
    assert got[2:4] == ["aaa_plain.py", "zzz_plain.py"]
    assert got[-1] == "tests/test_danger.py"  # risky, but under a deprioritized directory


def test_ordering_does_not_depend_on_input_order(cfg):
    items = [(f"pkg/mod_{i}.py", plain(i + 1)) for i in range(8)]
    items += [("auth.py", "x = eval(y)\n"), ("settings.py", "password = 'hunter2hunter2'\n"), (".env", 'KEY="abcdef123456"\n')]
    baseline = layout(select_and_chunk(dict(items), cfg))
    for seed in range(5):
        shuffled = items[:]
        random.Random(seed).shuffle(shuffled)
        assert layout(select_and_chunk(dict(shuffled), cfg)) == baseline


def test_env_file_outranks_other_config_and_source(cfg):
    snapshot = {"main.py": plain(), "settings.ini": "a = 1\n", ".env": 'SECRET="abcd1234"\n'}
    assert order(select_and_chunk(snapshot, cfg))[0] == ".env"


def test_risky_hit_bonus_is_capped(cfg):
    heavy = "".join("x = eval(a)\n" for _ in range(50))
    five = "".join("x = eval(a)\n" for _ in range(5))
    got = order(select_and_chunk({"b_five.py": five, "a_heavy.py": heavy}, cfg))
    assert got == ["a_heavy.py", "b_five.py"]  # equal capped score, so path order decides


def test_tiny_total_budget_keeps_the_highest_ranked_files(make_cfg):
    snapshot = {"zzz.py": plain(), "views.py": plain(), "aaa.py": plain()}
    one_file = chars_of(plain(), make_cfg())
    cfg = make_cfg(limits={"max_total_chars": one_file + 1})
    sel = select_and_chunk(snapshot, cfg)
    assert order(sel) == ["views.py"]  # keyword file wins the only slot


# ------------------------------------------------------------------------------
# Limits
def test_max_files_considered_keeps_the_top_files_and_reports_the_rest(make_cfg):
    cfg = make_cfg(limits={"max_files_considered": 3})
    snapshot = {name: plain() for name in ("a.py", "b.py", "c.py", "d.py", "e.py")}

    sel = select_and_chunk(snapshot, cfg)

    assert order(sel) == ["a.py", "b.py", "c.py"]
    assert [(s.path, s.reason) for s in sel.unreviewed] == [("d.py", LIMIT_MAX_FILES), ("e.py", LIMIT_MAX_FILES)]
    assert sel.limits_reached == [LIMIT_MAX_FILES]
    assert sel.files_reviewable == 5  # reviewable before the cap
    assert sel.skipped_counts == {}  # capped files are "unreviewed", not "skipped"


def test_max_total_chars_skips_what_does_not_fit_but_still_packs_smaller_files(make_cfg):
    big, small = plain(40), plain(3)
    snapshot = {"a_big.py": big, "b_big.py": big, "c_small.py": small}
    budget = chars_of(big, make_cfg()) + chars_of(small, make_cfg()) + 1
    cfg = make_cfg(limits={"max_total_chars": budget})

    sel = select_and_chunk(snapshot, cfg)

    assert order(sel) == ["a_big.py", "c_small.py"]
    assert [(s.path, s.reason) for s in sel.unreviewed] == [("b_big.py", LIMIT_MAX_TOTAL_CHARS)]
    assert sel.limits_reached == [LIMIT_MAX_TOTAL_CHARS]


def test_oversized_file_is_skipped_with_a_reason_and_never_chunked(make_cfg):
    cfg = make_cfg(limits={"max_file_bytes": 100})
    sel = select_and_chunk({"big.py": "x = 1\n" * 100, "small.py": "y = 2\n"}, cfg)
    assert sel.skipped_counts == {TOO_LARGE: 1}
    assert order(sel) == ["small.py"]
    assert sel.files_reviewable == 1


def test_oversized_source_file_records_the_max_file_bytes_limit(make_cfg):
    cfg = make_cfg(limits={"max_file_bytes": 100})
    sel = select_and_chunk({"big.py": "x = 1\n" * 100, "small.py": "y = 2\n", "data.json": '{"a": "' + "b" * 200 + '"}'}, cfg)
    assert LIMIT_MAX_FILE_BYTES in sel.limits_reached
    assert sel.skipped_counts == {TOO_LARGE: 2}


def test_file_size_limit_counts_bytes_not_characters(make_cfg):
    cfg = make_cfg(limits={"max_file_bytes": 100})
    exact = "a" * 100
    multibyte = "\u00e9" * 60  # 60 characters, 120 bytes
    sel = select_and_chunk({"exact.py": exact, "multi.py": multibyte, "over.py": exact + "a"}, cfg)
    assert order(sel) == ["exact.py"]
    assert sel.skipped_counts == {TOO_LARGE: 2}


# ------------------------------------------------------------------------------
# Filters
def test_ignored_directories_match_whole_path_segments_only(cfg):
    snapshot = {
        "node_modules/lib/x.py": plain(),
        "venv/lib/y.py": plain(),
        "pkg/.git/z.py": plain(),
        "src/venv_utils.py": plain(),
        "src/envoy/main.py": plain(),
    }
    sel = select_and_chunk(snapshot, cfg)
    assert sel.skipped_counts == {IGNORED_DIR: 3}
    assert set(order(sel)) == {"src/venv_utils.py", "src/envoy/main.py"}


def test_config_files_need_a_source_file_and_lock_files_are_excluded(cfg):
    only_config = select_and_chunk({".env": 'A="bbbbbbbb"\n', "settings.ini": "a = 1\n"}, cfg)
    assert only_config.chunks == [] and only_config.files_reviewable == 0
    assert only_config.skipped_counts == {CONFIG_WITHOUT_SOURCE: 2}

    mixed = select_and_chunk({"app.py": plain(), "package-lock.json": "{}", "conf.yaml": "a: 1\n"}, cfg)
    assert mixed.skipped_counts == {CONFIG_EXCLUDED: 1}
    assert set(order(mixed)) == {"app.py", "conf.yaml"}


def test_unsupported_types_are_counted(cfg):
    sel = select_and_chunk({"app.py": plain(), "index.js": "var a;", "notes.md": "# hi", "logo.png": "x"}, cfg)
    assert sel.skipped_counts == {UNSUPPORTED_FILE_TYPE: 3}
    assert order(sel) == ["app.py"]


@pytest.mark.parametrize("path", ["evil\nname.py", "tab\tname.py", "esc\x1bname.py", "del\x7fname.py", "node_modules/\nx.py"])
def test_paths_with_control_characters_are_unsafe(cfg, path):
    sel = select_and_chunk({path: plain(), "ok.py": plain()}, cfg)
    assert sel.skipped_counts == {UNSAFE_PATH: 1}
    assert order(sel) == ["ok.py"]


def test_generated_and_minified_files_are_skipped(cfg):
    snapshot = {
        "pb2.py": "# Generated by the protocol buffer compiler. DO NOT EDIT!\nx = 1\n",
        "mini.py": "x = '" + "a" * 2001 + "'\n",
        "fine.py": "x = '" + "a" * 1990 + "'\n",
    }
    sel = select_and_chunk(snapshot, cfg)
    assert sel.skipped_counts == {MINIFIED_OR_GENERATED: 2}
    assert order(sel) == ["fine.py"]


def test_empty_snapshot_gives_an_empty_selection(cfg):
    sel = select_and_chunk({}, cfg)
    assert sel.chunks == [] and sel.files_reviewable == 0 and sel.limits_reached == []


# ------------------------------------------------------------------------------
# Chunking
def test_every_line_is_covered_numbered_like_split_lines_and_chunks_stay_small(make_cfg):
    cfg = make_cfg(limits={"max_chunk_chars": 700})
    text = "".join(f"line_number_{i} = {i}\n" for i in range(1, 121))
    snapshot = {"a.py": text, "b.py": plain(80)}

    sel = select_and_chunk(snapshot, cfg)

    assert len(sel.chunks) > 2
    assert all(c.chars <= cfg.limits.max_chunk_chars for c in sel.chunks)
    for path, body in snapshot.items():
        lines = split_lines(body)
        segs = sorted((s for c in sel.chunks for s in c.segments if s.path == path), key=lambda s: s.start)
        covered = set()
        for seg in segs:
            rendered = seg.text.split("\n")
            assert len(rendered) == seg.end - seg.start + 1
            for offset, row in enumerate(rendered):
                n = seg.start + offset
                assert row == f"{n:>5} | {lines[n - 1]}"  # same numbering the validator uses
                covered.add(n)
        assert covered == set(range(1, len(lines) + 1))


def test_files_are_cut_before_top_level_definitions_when_possible(make_cfg):
    cfg = make_cfg(limits={"max_chunk_chars": 900})
    body = "".join(f"def func_{k}():\n" + "".join(f"    step_{k}_{i} = {i}\n" for i in range(12)) + "\n\n" for k in range(6))
    lines = split_lines(body)

    segs = [s for c in select_and_chunk({"funcs.py": body}, cfg).chunks for s in c.segments]

    assert len(segs) > 1
    assert all(lines[s.start - 1].startswith("def ") for s in segs[1:])


def test_mid_code_cuts_overlap_so_context_is_not_lost(make_cfg):
    cfg = make_cfg(limits={"max_chunk_chars": 500})
    body = "".join(f"item_{i:03d} = {i}\n" for i in range(200))  # no defs to cut at
    segs = [s for c in select_and_chunk({"data.py": body}, cfg).chunks for s in c.segments]

    assert len(segs) > 2
    for prev, nxt in zip(segs, segs[1:]):
        assert prev.end - nxt.start + 1 == OVERLAP_LINES


def test_trailing_newline_and_crlf_do_not_add_lines(cfg):
    for body in ("a = 1\nb = 2\n", "a = 1\r\nb = 2\r\n", "a = 1\nb = 2"):
        seg = select_and_chunk({"x.py": body}, cfg).chunks[0].segments[0]
        assert (seg.start, seg.end) == (1, 2)


HOSTILE_PYTHON = [
    "def (:\n" * 20,
    "(\n" * 5000,  # far too deeply nested for the parser
    "".join(" " * i + "if 1:\n" for i in range(150)),  # too many indentation levels
    "x = " + "(" * 150 + "1" + ")" * 150 + "\n",
    "\x0c\n" * 10,
]


@pytest.mark.parametrize("body", HOSTILE_PYTHON)
def test_hostile_or_unparseable_python_is_still_chunked(cfg, body):
    sel = select_and_chunk({"weird.py": body}, cfg)
    assert sel.chunks  # no exception; split points just fall back to plain cuts
