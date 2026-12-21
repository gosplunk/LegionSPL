from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest

from domain_field_catalog import catalog_revision, refresh_catalog, search_catalog


LINUX = ("linux", "linux_audit")
OTHER = ("other", "linux_audit")


def card(field, pair=LINUX, **kwargs):
    return {"index": pair[0], "sourcetype": pair[1], "field": field, **kwargs}


def search(path, q, *pairs, **kwargs):
    return search_catalog(path, q, allowed_pairs=pairs, **kwargs)


def test_case_path_roles_and_condition_survive_ranking(tmp_path):
    db = tmp_path / "fields.sqlite"
    rule = [{"field": "terminal", "value": "ssh"}]
    receipt = refresh_catalog(db, [
        card("ProcessID", description="identity of the writing process"),
        card("ProcessId", roles=["creator"], aliases=["parent process"],
             provenance="operator_field_note", raw_path="EventData/ProcessId", context=rule),
    ])
    assert [r["field"] for r in search(db, "ProcessID?", LINUX)] == ["ProcessID", "ProcessId"]
    assert search(db, "ProcessId?", LINUX)[0]["field"] == "ProcessId"
    chosen, = search(db, "Which parent launched it?", LINUX)
    assert chosen["field"] == "ProcessId"
    assert chosen["raw_path"] == "EventData/ProcessId"
    assert chosen["provenance"] == "operator_field_note" and chosen["context"] == rule
    assert chosen["revision"] == receipt["revision"]
    assert search(db, "ProcessId", LINUX, expected_revision="outdated") == []


def test_search_requires_pair_and_never_reanimates_removed_access(tmp_path):
    db = tmp_path / "fields.sqlite"
    refresh_catalog(db, [card("host", description="receiver desk"),
                        card("private_peer", OTHER, description="receiver desk")])
    assert [r["field"] for r in search(db, "receiver", LINUX)] == ["host"]
    assert [r["field"] for r in search(db, "receiver", OTHER)] == ["private_peer"]
    assert search(db, "receiver", ("linux", "other")) == []
    assert search(db, "receiver") == []
    assert search(db, '"NEAR"* OR :(', LINUX) == []


def test_wide_catalog_balances_populated_sources_and_caps_packet(tmp_path):
    db = tmp_path / "fields.sqlite"
    pairs = [(f"idx{i}", "label") for i in range(48)]
    rows = [card(f"code{n}", pair, aliases=["failure signal"]) for pair in pairs for n in range(4)]
    refresh_catalog(db, rows)
    r = search(db, "failure signal", *pairs, limit=75)
    assert len(r) == len({v["index"] for v in r}) == 32


def test_unchanged_updated_deleted_and_rollback(tmp_path):
    db = tmp_path / "fields.sqlite"
    initial = [card("one", aliases=["oldword"]), card("two"), card("peer", OTHER)]
    first = refresh_catalog(db, initial)
    assert refresh_catalog(db, reversed(initial)) == dict(first, inserted=0, unchanged=3)
    second = refresh_catalog(db, [card("one", aliases=["newword"]), card("peer", OTHER), card("three")])
    assert {k: second[k] for k in ["inserted","updated","deleted","unchanged"]} == {
        "inserted": 1, "updated": 1, "deleted": 1, "unchanged": 1}
    assert first["revision"] != second["revision"]
    assert search(db, "oldword", LINUX) == [] and search(db, "two", LINUX) == []
    # Force a storage failure after obsolete rows would have been deleted.
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TRIGGER reject_row BEFORE INSERT ON fields BEGIN SELECT RAISE(ABORT,'failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        refresh_catalog(db, [card("bad")])
    assert catalog_revision(db) == second["revision"]
    assert [r["field"] for r in search(db, "newword", LINUX)] == ["one"]
    assert not search(db, "bad", LINUX)
    empty = refresh_catalog(db, [])
    assert empty["deleted"] == 3 and not search(db, "peer", OTHER)


def test_generation_consistent_and_conflicting_duplicates_block_publication(tmp_path):
    db = tmp_path / "fields.sqlite"
    initial = [card("old", roles=["actor"])]
    refresh_catalog(db, initial)
    with pytest.raises(ValueError, match="Conflicting versions"):
        refresh_catalog(db, [card("old", roles=["principal"]), card("old", roles=["subject"])])
    assert search(db, "actor", LINUX)[0]["roles"] == ["actor"]
    snapshots = [[card(f"{prefix}{n}", roles=["actor"]) for n in range(4)] for prefix in ("left","right")]
    with ThreadPoolExecutor(max_workers=3) as pool:
        calls = [pool.submit(refresh_catalog, db, snapshot) for snapshot in snapshots]
        revisions = {c.result()["revision"] for c in calls}
    chosen = search(db, "actor", LINUX)
    assert len(chosen) == 4
    assert len({r["field"][:-1] for r in chosen}) == 1
    assert {r["revision"] for r in chosen} == {catalog_revision(db)} <= revisions
    assert db.stat().st_mode & 0o077 == 0


def test_whole_small_source_includes_opaque_rivals_only_when_the_scope_fits(tmp_path):
    path = tmp_path / "fields.sqlite"
    refresh_catalog(path, [card("z17", roles=["receiver"]), card("k03"), card("k04"),
                           card("private", OTHER)])
    opts = {"limit": 3, "include_small_source": True}
    assert [v["field"] for v in search(path, "receiver", LINUX, **opts)] == ["z17", "k03", "k04"]
    assert len(search(path, "unknown", LINUX, **opts)) == 3
    assert search(path, "unknown", LINUX, OTHER, **opts) == []
    assert search(path, "unknown", LINUX, limit=2, include_small_source=True) == []
    assert search(path, "unknown", LINUX) == []


def test_a_weak_hit_from_every_source_does_not_displace_the_decisive_rival(tmp_path):
    path = tmp_path / "fields.sqlite"
    scope = [LINUX, *((f"noise{n}", "other") for n in range(12))]
    cards = [card("x1", roles=["receiving party"], aliases=["approval"]),
             card("x2", roles=["receiving party"], aliases=["approval"])]
    cards.extend(card("count", pair, description="party") for pair in scope[1:])
    refresh_catalog(path, cards)
    choices = search(path, "Which receiving party granted approval?", *scope, limit=3)
    assert {x["field"] for x in choices[:2]} == {"x1", "x2"}


def test_general_vendor_and_conditioned_operator_meanings_remain_independent(tmp_path):
    db = tmp_path / "fields.sqlite"
    hint = {"roles": ["producer_marker"], "description": "Producer category identifier",
            "provenance": "vendor_alias_hint"}
    context = [{"field": "channel", "value": "auth"}]
    options = dict(roles=["outcome"], provenance="operator_domain_setting", context=context,
                   outcomes={"failure":"8","success":"9"})
    refresh_catalog(db, [card("X17", vendor_meaning=hint, **options)])
    result, = search(db, "producer category", LINUX)
    assert result == search(db, "outcome", LINUX)[0]
    assert result["vendor_meaning"] == hint and result["roles"] == ["outcome"] and result["context"] == context
    with pytest.raises(ValueError):
        refresh_catalog(db, [card("X17", vendor_meaning={**hint, "provenance":"verified"}, **options)])
    # Removing just the vendor hint removes the general interpretation on refresh.
    changed = refresh_catalog(db, [card("X17", **options)])
    assert changed["updated"] == 1 and search(db, "producer category", LINUX) == []
    assert "vendor_meaning" not in search(db, "outcome", LINUX)[0]


def test_native_format_role_has_separate_lineage_and_is_retrievable(tmp_path):
    db = tmp_path / "fields.sqlite"
    vendor = {"roles": ["event_code"], "description": "Producer code", "provenance": "vendor_alias_hint"}
    parser = {"roles": ["channel"], "description": "Event log category", "provenance": "native_format_hint"}
    context = [{"field": "svc", "value": "ssh"}]
    refresh_catalog(db, [card("q17", roles=["outcome"], context=context, vendor_meaning=vendor,
                              format_meaning=parser, provenance="operator_domain_setting")])
    row, = search(db, "Which channel?", LINUX)
    assert row["format_meaning"] == parser and row["vendor_meaning"] == vendor
    assert row["context"] == context and row["roles"] == ["outcome"]
    with pytest.raises(ValueError):
        refresh_catalog(db, [card("q17", format_meaning={**parser, "provenance":"operator_domain_setting"})])


def test_inputs_marker_commits_with_rows_and_rejects_failed_or_unproven_generation(tmp_path):
    path = tmp_path / "catalog.sqlite"
    original = [card("fresh", roles=["actor"])]
    first = refresh_catalog(path, original, inputs_revision="inputs-a")
    assert catalog_revision(path, inputs_revision="inputs-a") == first["revision"]
    assert catalog_revision(path, inputs_revision="inputs-b") == ""
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TRIGGER abort_marker BEFORE INSERT ON upstream BEGIN SELECT RAISE(ABORT, 'stop'); END")
    with pytest.raises(sqlite3.IntegrityError):
        refresh_catalog(path, [card("changed", roles=["actor"])], inputs_revision="inputs-b")
    assert catalog_revision(path, inputs_revision="inputs-b") == ""
    assert catalog_revision(path, inputs_revision="inputs-a") == first["revision"]
    assert search(path, "actor", LINUX)[0]["field"] == "fresh"
    # Even if a separate writer supplied identical payloads, it must establish
    # its own inputs marker before the adapter can skip reconciliation.
    refresh_catalog(path, original)
    assert catalog_revision(path, inputs_revision="inputs-a") == ""
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TRIGGER abort_marker")
    next_revision = refresh_catalog(path, [card("changed", roles=["actor"])], inputs_revision="inputs-b")["revision"]
    assert search(path, "actor", LINUX, expected_revision=first["revision"]) == []
    assert search(path, "actor", LINUX, expected_revision=next_revision)[0]["field"] == "changed"
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE state SET revision='damaged-generation'")
    assert catalog_revision(path, inputs_revision="inputs-b") == ""
