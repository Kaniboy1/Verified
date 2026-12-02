"""A6: offline pack v2."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from verified.offline import (
    PACK_LIFETIME, PACK_MAX_UNITS, OfflineOutcome, OfflinePack, PackError, PgPackStore,
    build_pack, check_offline, recall_entry, sync_offline_sales, verify_pack,
)
from verified.registry import Outcome
from tests.conftest import GTIN, OTHER_GTIN

TILL = "00000000-0000-0000-0000-0000000000aa"
NOW = datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc)


def live_codes(registry, n, gtin=GTIN, batch="LOT1"):
    registry.register_batch(gtin, batch)
    block = registry.issue_block(gtin, batch, n)
    codes = registry.block_codes(block.block_id)
    registry.report_applied(block.block_id, codes, [])
    registry.release_batch(gtin, batch)
    return codes


@pytest.fixture
def pack_and_codes(registry, signer):
    codes = live_codes(registry, 5)
    return build_pack(registry, signer, "0", TILL, codes, now=NOW), codes


def test_pack_holds_serials_and_fingerprints_never_full_codes(pack_and_codes):
    pack, codes = pack_and_codes
    text = pack.to_json()
    for c in codes:
        assert c not in text and c[11:] not in text
    assert len(pack.serials) == len(pack.fingerprints) == 5
    assert all(len(f) == 8 for f in pack.fingerprints)
    assert pack.expires_at == NOW + PACK_LIFETIME == NOW + timedelta(hours=12)


def test_a_till_accepts_a_live_code_with_no_key(pack_and_codes):
    pack, codes = pack_and_codes
    assert check_offline(pack, codes[0], GTIN, "LOT1", now=NOW) is OfflineOutcome.ACCEPT


def test_pack_survives_the_json_trip(pack_and_codes, signer):
    pack, codes = pack_and_codes
    again = OfflinePack.from_json(pack.to_json())
    assert again == pack and verify_pack(again, signer)
    with pytest.raises(PackError):
        OfflinePack.from_json("{}")


def test_expires_after_twelve_hours(pack_and_codes):
    pack, codes = pack_and_codes
    just_before = NOW + PACK_LIFETIME - timedelta(seconds=1)
    assert check_offline(pack, codes[0], GTIN, "LOT1", now=just_before) is OfflineOutcome.ACCEPT
    assert check_offline(pack, codes[0], GTIN, "LOT1", now=NOW + PACK_LIFETIME) is OfflineOutcome.EXPIRED


def test_unknown_wrong_and_malformed_codes(pack_and_codes, registry):
    pack, codes = pack_and_codes
    other = live_codes(registry, 1, gtin=OTHER_GTIN, batch="LOT2")[0]
    assert check_offline(pack, other, OTHER_GTIN, "LOT2", now=NOW) is OfflineOutcome.NOT_IN_PACK
    forged = codes[0][:-1] + ("0" if codes[0][-1] != "0" else "1")
    assert check_offline(pack, forged, GTIN, "LOT1", now=NOW) is OfflineOutcome.MISMATCH
    assert check_offline(pack, "nonsense", GTIN, "LOT1", now=NOW) is OfflineOutcome.INVALID


def test_a_recalled_batch_is_refused(registry, signer):
    codes = live_codes(registry, 3)
    pack = build_pack(registry, signer, "0", TILL, codes, recalled=[(GTIN, "lot1")], now=NOW)
    assert recall_entry(GTIN, "lot1") in pack.recalled_batches
    assert check_offline(pack, codes[0], GTIN, "LOT1", now=NOW) is OfflineOutcome.RECALLED


def test_the_till_remembers_its_own_sales(pack_and_codes):
    from verified import crockford

    pack, codes = pack_and_codes
    sold = {crockford.decode_int(codes[0][:11])}
    assert check_offline(pack, codes[0], GTIN, "LOT1", now=NOW, sold_here=sold) is OfflineOutcome.SOLD_HERE
    assert check_offline(pack, codes[1], GTIN, "LOT1", now=NOW, sold_here=sold) is OfflineOutcome.ACCEPT


def test_a_pack_cannot_be_built_from_codes_that_are_not_live(registry, signer):
    registry.register_batch(GTIN, "LOT9")
    block = registry.issue_block(GTIN, "LOT9", 2)
    held = registry.block_codes(block.block_id)  # issued, batch not released
    with pytest.raises(PackError, match="not live"):
        build_pack(registry, signer, "0", TILL, held, now=NOW)
    sold = live_codes(registry, 2)
    registry.mark_sold(sold[0])
    with pytest.raises(PackError, match="not live"):
        build_pack(registry, signer, "0", TILL, sold, now=NOW)


def test_size_and_input_limits(registry, signer):
    codes = live_codes(registry, 2)
    with pytest.raises(PackError):
        build_pack(registry, signer, "0", TILL, [], now=NOW)
    with pytest.raises(PackError, match="twice"):
        build_pack(registry, signer, "0", TILL, [codes[0], codes[0]], now=NOW)
    with pytest.raises(PackError, match="well formed"):
        build_pack(registry, signer, "0", TILL, ["bad"], now=NOW)
    with pytest.raises(PackError):
        build_pack(registry, signer, "9", TILL, codes, now=NOW)
    assert PACK_MAX_UNITS == 500
    with pytest.raises(PackError):
        build_pack(registry, signer, "0", TILL, codes * 251, now=NOW)


def test_a_full_pack_of_500(registry, signer):
    codes = live_codes(registry, 500)
    pack = build_pack(registry, signer, "0", TILL, codes, now=NOW)
    assert len(pack.serials) == 500
    assert all(check_offline(pack, c, GTIN, "LOT1", now=NOW) is OfflineOutcome.ACCEPT for c in codes[:20])


def test_a_changed_pack_fails_verification(pack_and_codes, signer):
    pack, _ = pack_and_codes
    assert verify_pack(pack, signer)
    assert not verify_pack(replace(pack, expires_at=pack.expires_at + timedelta(days=30)), signer)
    assert not verify_pack(replace(pack, serials=pack.serials[:-1] + (1,)), signer)
    assert not verify_pack(replace(pack, recalled_batches=("x|y",)), signer)
    assert not verify_pack(replace(pack, till_id="00000000-0000-0000-0000-0000000000bb"), signer)
    assert not verify_pack(replace(pack, key_id="9"), signer)


def test_sync_marks_sales_and_reports_the_second_sale_of_a_copy(registry, signer):
    codes = live_codes(registry, 3)
    pack = build_pack(registry, signer, "0", TILL, codes, now=NOW)
    registry.mark_sold(codes[1])  # sold online while the till was offline
    result = sync_offline_sales(registry, signer, pack, [codes[0], codes[1], "nonsense"])
    assert result.accepted == [codes[0]]
    assert codes[1] in result.conflicts and "nonsense" in result.conflicts
    assert registry.check_by_code(codes[0]).outcome is Outcome.SOLD


def test_sync_refuses_a_changed_pack_and_codes_outside_it(registry, signer):
    codes = live_codes(registry, 2)
    other = live_codes(registry, 1, gtin=OTHER_GTIN, batch="LOT2")[0]
    pack = build_pack(registry, signer, "0", TILL, codes, now=NOW)
    with pytest.raises(PackError):
        sync_offline_sales(registry, signer, replace(pack, recalled_batches=("x|y",)), codes)
    result = sync_offline_sales(registry, signer, pack, [other])
    assert result.accepted == [] and result.conflicts == [other]
    assert registry.check_by_code(other).outcome is Outcome.LIVE


def test_pack_store_round_trip(pg_clean, signer):
    import psycopg
    from verified.db import PgCounter
    from verified.pg_registry import PgRegistry
    from verified.serials import SerialIssuer
    from tests.conftest import PERM_KEY
    from verified.interfaces import SoftwarePermuter

    reg = PgRegistry(pg_clean, SerialIssuer(SoftwarePermuter(PERM_KEY), PgCounter(pg_clean)), signer, "0")
    codes = live_codes(reg, 4)
    with psycopg.connect(pg_clean, autocommit=True) as c:
        party = c.execute("INSERT INTO parties (name) VALUES ('Shop') RETURNING id").fetchone()[0]
        till = str(c.execute(
            "INSERT INTO registered_devices (party_id, kind, serial_no) VALUES (%s,'till','T-1') RETURNING id",
            (party,)).fetchone()[0])
    pack = build_pack(reg, signer, "0", till, codes, recalled=[(GTIN, "LOT7")], now=NOW)
    store = PgPackStore(pg_clean)
    store.save(pack)
    with psycopg.connect(pg_clean) as c:
        stored = c.execute("SELECT serials, fingerprints FROM offline_packs").fetchone()
    assert len(stored[0]) == 4 and all(len(f) == 8 for f in stored[1])
    again = store.load(pack.pack_id, signer, "0")
    assert again == pack and verify_pack(again, signer)
    with pytest.raises(PackError):
        store.load("00000000-0000-0000-0000-0000000000ff", signer, "0")
