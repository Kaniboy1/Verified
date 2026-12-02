"""B4: flags matched on seller ID, unique on rule, subject and window."""

import threading
from datetime import datetime, timedelta, timezone

import pytest

from verified.flags import FlagError, FlagService, align_window

SELLER = "00000000-0000-0000-0000-0000000000a1"
OTHER = "00000000-0000-0000-0000-0000000000a2"
NOW = datetime(2026, 12, 2, 9, 17, 33, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)


@pytest.fixture
def flags(pg_clean):
    return FlagService(pg_clean)


def test_windows_are_fixed_and_contain_the_moment():
    start, end = align_window(NOW, HOUR)
    assert start == datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc) and end - start == HOUR
    assert align_window(NOW + timedelta(minutes=20), HOUR) == (start, end)
    assert align_window(start, HOUR) == (start, end)  # the start belongs to this window
    with pytest.raises(FlagError):
        align_window(NOW, timedelta(0))


def test_windows_follow_utc_whatever_the_zone_given():
    lagos = timezone(timedelta(hours=1))
    assert align_window(NOW.astimezone(lagos), HOUR) == align_window(NOW, HOUR)


def test_a_flag_is_raised_once_per_rule_subject_and_window(flags):
    window = align_window(NOW, HOUR)
    first, created = flags.raise_flag("rapid_scans", "SHOP-1", window, SELLER)
    again, created_again = flags.raise_flag("rapid_scans", "SHOP-1", window, SELLER)
    assert created and not created_again and again.id == first.id
    assert flags.count_for_seller(SELLER) == 1


def test_a_new_window_a_new_subject_or_a_new_rule_is_a_new_flag(flags):
    w = align_window(NOW, HOUR)
    flags.raise_flag("rapid_scans", "SHOP-1", w, SELLER)
    assert flags.raise_flag("rapid_scans", "SHOP-1", align_window(NOW + HOUR, HOUR), SELLER)[1]
    assert flags.raise_flag("rapid_scans", "SHOP-2", w, SELLER)[1]
    assert flags.raise_flag("copy_seen", "SHOP-1", w, SELLER)[1]
    assert flags.count_for_seller(SELLER) == 4


def test_flags_are_matched_on_the_seller(flags):
    w = align_window(NOW, HOUR)
    flags.raise_flag("rapid_scans", "SHOP-1", w, SELLER)
    flags.raise_flag("copy_seen", "SHOP-9", w, OTHER)
    mine = flags.for_seller(SELLER)
    assert [f.subject for f in mine] == ["SHOP-1"] and mine[0].seller_id == SELLER
    assert flags.count_for_seller(SELLER, rule="copy_seen") == 0
    assert flags.count_for_seller(OTHER, rule="copy_seen") == 1
    assert flags.for_seller("00000000-0000-0000-0000-0000000000ff") == []


def test_since_leaves_out_older_windows(flags):
    old = align_window(NOW - timedelta(days=3), HOUR)
    flags.raise_flag("rapid_scans", "SHOP-1", old, SELLER)
    flags.raise_flag("rapid_scans", "SHOP-1", align_window(NOW, HOUR), SELLER)
    assert len(flags.for_seller(SELLER)) == 2
    assert len(flags.for_seller(SELLER, since=NOW - timedelta(days=1))) == 1
    assert flags.count_for_seller(SELLER, since=NOW - timedelta(days=1)) == 1


def test_a_seller_found_later_is_filled_in_but_never_overwritten(flags):
    w = align_window(NOW, HOUR)
    first, _ = flags.raise_flag("rapid_scans", "SHOP-1", w)  # seller not known yet
    assert first.seller_id is None
    again, created = flags.raise_flag("rapid_scans", "SHOP-1", w, SELLER)
    assert not created and again.id == first.id and again.seller_id == SELLER
    final, _ = flags.raise_flag("rapid_scans", "SHOP-1", w, OTHER)
    assert final.seller_id == SELLER


def test_many_workers_raising_the_same_flag_make_one(flags):
    w = align_window(NOW, HOUR)
    created = []

    def worker():
        created.append(flags.raise_flag("rapid_scans", "SHOP-1", w, SELLER)[1])

    threads = [threading.Thread(target=worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert created.count(True) == 1 and flags.count_for_seller(SELLER) == 1


def test_bad_input_is_refused(flags):
    w = align_window(NOW, HOUR)
    with pytest.raises(FlagError):
        flags.raise_flag("", "SHOP-1", w, SELLER)
    with pytest.raises(FlagError):
        flags.raise_flag("r" * 65, "SHOP-1", w, SELLER)
    with pytest.raises(FlagError):
        flags.raise_flag("rapid_scans", " ", w, SELLER)
    with pytest.raises(FlagError):
        flags.raise_flag("rapid_scans", "SHOP-1", (w[1], w[0]), SELLER)
    with pytest.raises(FlagError):
        flags.raise_flag("rapid_scans", "SHOP-1", (datetime(2026, 1, 1), datetime(2026, 1, 2)), SELLER)
