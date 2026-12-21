"""Derived, scope-local lexical index of Data Domains fields.

The caller supplies a complete snapshot for a single permission/environment
scope and chooses that scope's private file. A search also requires the current
exact source-pair allowlist. Results are candidate meanings, never native proof.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3


FORMAT = "domain-field-catalog-v1"
MAX_RESULTS = 32
STOP = frozenset("a an and are as at be by did do does for from had has have how in into is it me most of on or our show that the their these this to was were what which with".split())
KEY = ("index", "sourcetype", "field")
TEXT = ("description", "raw_path", "capability", "source_revision")


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False)


def _text(value):
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError("Expected catalog text")
    return value


def _card(row):
    card = {k: _text(row[k]) for k in KEY}
    if not all(v.strip() for v in card.values()):
        raise ValueError("Exact index, sourcetype and field are required")
    card.update({k: _text(row.get(k, "")) for k in TEXT})
    card["provenance"] = _text(row.get("provenance", "inventory_candidate"))
    for k in ("aliases", "roles"):
        values = row.get(k, [])
        if not isinstance(values, (tuple, list)):
            raise ValueError("Expected a list of " + k)
        card[k] = sorted({_text(x) for x in values if x != ""})
    context = row.get("context", [])
    if not isinstance(context, (tuple, list)):
        raise ValueError("Expected a list of context conditions")
    card["context"] = sorted(
        [{"field": _text(c["field"]), "value": _text(c["value"])} for c in context],
        key=lambda c: (c["field"], c["value"]),
    )
    card["outcomes"] = {_text(k): _text(v) for k, v in row.get("outcomes", {}).items()}
    for label, origin in (("vendor_meaning", "vendor_alias_hint"), ("format_meaning", "native_format_hint")):
        if label not in row:
            continue
        hint = row[label]
        if (not isinstance(hint, dict) or set(hint) - {"description", "roles", "provenance"}
                or hint.get("provenance", origin) != origin or not isinstance(hint.get("roles"), list)):
            raise ValueError("Invalid independent field hint")
        roles = sorted({_text(role) for role in hint["roles"] if role != ""})
        if not roles:
            raise ValueError("An independent field hint needs a role")
        card[label] = {"provenance": origin, "roles": roles, "description": _text(hint.get("description", ""))}
    return card


def _tokens(text):
    """Make camelCase, XML/path and underscored identifiers searchable."""
    text = re.sub(r"([A-Z])([A-Z][a-z])", r"\1 \2", text)
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return re.findall(r"[^\W_]+", text, flags=re.UNICODE)


def _ensure_schema(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), revision TEXT NOT NULL)")
    conn.execute("""CREATE TABLE IF NOT EXISTS upstream (
        id INTEGER PRIMARY KEY CHECK(id=1), inputs_revision TEXT NOT NULL, revision TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS fields (
        id INTEGER PRIMARY KEY, idx TEXT NOT NULL, st TEXT NOT NULL, field TEXT NOT NULL,
        digest TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(idx, st, field))""")
    conn.execute("""CREATE VIRTUAL TABLE IF NOT EXISTS search_fields USING fts5(
        field, roles, aliases, description, source, path, tokenize='porter unicode61')""")


def _reader(path):
    return sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)


def catalog_revision(path, *, inputs_revision=None):
    if not Path(path).is_file():
        return ""
    with closing(_reader(path)) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='state'").fetchone():
            return ""
        if inputs_revision is None:
            row = conn.execute("SELECT revision FROM state WHERE id=1").fetchone()
        else:
            # A legacy file has no attestation of its original projected inputs.
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='upstream'").fetchone():
                return ""
            row = conn.execute("""SELECT s.revision FROM state s JOIN upstream u
                ON u.id=s.id AND u.revision=s.revision WHERE s.id=1 AND u.inputs_revision=?""",
                (inputs_revision,)).fetchone()
        return row[0] if row else ""


def refresh_catalog(path, cards, *, inputs_revision=None):
    """Commit changed rows and deletions from one complete scope snapshot together.

    Any failure in materialization, validation or indexing preserves the last
    committed generation. The adapter serializes reading the upstream snapshot
    and publishing it when multiple processes rebuild the same scope.
    """
    incoming = {}
    for raw in cards:
        card = _card(raw)
        key = tuple(card[k] for k in KEY)
        payload = _json(card)
        digest = hashlib.sha256(payload.encode()).hexdigest()
        if key in incoming and incoming[key][0] != digest:
            raise ValueError("Conflicting versions of the same source field")
        incoming[key] = (digest, payload, card)
    signature = hashlib.sha256(FORMAT.encode())
    for key in sorted(incoming):
        signature.update(bytes.fromhex(incoming[key][0]))
    revision = signature.hexdigest()
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # SQLite inherits process umask on initial creation; domain definitions can
    # be sensitive even if the cache directory uses deployment-wide permissions.
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    os.close(fd)
    result = dict(revision=revision, inserted=0, updated=0, deleted=0, unchanged=0)
    with closing(sqlite3.connect(path, timeout=15)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        _ensure_schema(conn)
        before = {tuple(r[:3]): r[3:] for r in conn.execute("SELECT idx,st,field,id,digest FROM fields")}
        for key, (rowid, _) in before.items():
            if key not in incoming:
                conn.execute("DELETE FROM search_fields WHERE rowid=?", (rowid,))
                conn.execute("DELETE FROM fields WHERE id=?", (rowid,))
                result["deleted"] += 1
        for key, (digest, payload, card) in incoming.items():
            old = before.get(key)
            if old and old[1] == digest:
                result["unchanged"] += 1
                continue
            if old:
                rowid = old[0]
                conn.execute("UPDATE fields SET digest=?,payload=? WHERE id=?", (digest, payload, rowid))
                conn.execute("DELETE FROM search_fields WHERE rowid=?", (rowid,))
                result["updated"] += 1
            else:
                cursor = conn.execute("INSERT INTO fields(idx,st,field,digest,payload) VALUES(?,?,?,?,?)",
                                      (*key, digest, payload))
                rowid = cursor.lastrowid
                result["inserted"] += 1
            # Search either meaning; preserve their separate authorities and
            # event predicates in the immutable payload returned to the model.
            meanings = [card, *(card[k] for k in ("vendor_meaning", "format_meaning") if k in card)]
            roles = " ".join(role for m in meanings for role in m["roles"])
            description = " ".join(m["description"] for m in meanings)
            cols = [card["field"], roles, " ".join(card["aliases"]), description,
                    " ".join([key[0], key[1], card["capability"]]), card["raw_path"]]
            indexed = [" ".join(_tokens(c)) for c in cols]
            conn.execute("INSERT INTO search_fields(rowid,field,roles,aliases,description,source,path) "
                         "VALUES(?,?,?,?,?,?,?)", (rowid, *indexed))
        conn.execute("""INSERT INTO state(id,revision) VALUES(1,?) ON CONFLICT(id)
                        DO UPDATE SET revision=excluded.revision WHERE state.revision!=excluded.revision""", (revision,))
        if inputs_revision is None:
            # A direct rebuild has no upstream proof, even if it describes identical rows.
            conn.execute("DELETE FROM upstream WHERE id=1")
        else:
            conn.execute("INSERT OR REPLACE INTO upstream(id,inputs_revision,revision) VALUES(1,?,?)",
                         (_text(inputs_revision), revision))
    return result


def search_catalog(path, question, *, allowed_pairs, limit=12, expected_revision=None, include_small_source=False):
    """Return competing source-qualified records inside the freshly checked scope."""
    if not isinstance(question, str) or not Path(path).is_file():
        return []
    pairs = {
        (index, sourcetype) for index, sourcetype in allowed_pairs
        if isinstance(index, str) and isinstance(sourcetype, str) and index and sourcetype
    }
    limit = min(MAX_RESULTS, max(0, int(limit)))
    if not pairs or not limit:
        return []
    tokens = dict.fromkeys(t.casefold() for t in _tokens(question[:4096]) if t.casefold() not in STOP)
    if not tokens:
        return []
    mentioned = {v.rstrip(".:") for v in re.findall(r"[\w.:-]+", question[:4096])}
    terms = " OR ".join('"' + t + '"' for t in list(tokens)[:64])
    with closing(_reader(path)) as conn:
        conn.execute("BEGIN")
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='state'").fetchone():
            return []
        row = conn.execute("SELECT revision FROM state WHERE id=1").fetchone()
        if not row or (expected_revision is not None and row[0] != expected_revision):
            return []
        # TEMP scope avoids the bound-variable limit on large deployments.
        conn.execute("CREATE TEMP TABLE scope (idx TEXT, st TEXT, PRIMARY KEY(idx, st)) WITHOUT ROWID")
        conn.executemany("INSERT INTO scope VALUES (?,?)", sorted(pairs))
        # Carry row IDs through ranking and materialize only the selected payloads.
        # Discount repeated same-source hits gently. A weak first hit from another
        # source must not displace two well-supported but conflicting fields.
        conn.create_function("named", 1, lambda field: int(field in mentioned))
        rows = conn.execute("""WITH scored AS MATERIALIZED (
              SELECT f.id,f.idx,f.st,f.field,named(f.field) AS named,
                     bm25(search_fields,5.0,6.0,4.0,2.0,0.6,4.0) AS score
              FROM search_fields JOIN fields f ON f.id=search_fields.rowid
              JOIN scope s ON s.idx=f.idx AND s.st=f.st WHERE search_fields MATCH ?),
            ranked AS (SELECT *,row_number() OVER (PARTITION BY idx,st ORDER BY named DESC,score,field) AS pos
                       FROM scored)
            SELECT f.payload FROM ranked r JOIN fields f ON f.id=r.id
            ORDER BY r.named DESC, r.score / (1.0 + 0.5 * (r.pos - 1)), r.pos, r.idx, r.st, r.field LIMIT ?""", (terms,limit))
        result = [dict(json.loads(payload), revision=row[0]) for payload, in rows]
        if include_small_source and len(pairs) == 1 and len(result) < limit:
            # A tiny, explicitly scoped domain can be cheaper than a second
            # planner call. Include opaque rivals only if the whole set fits.
            small = conn.execute(
                "SELECT field,payload FROM fields WHERE idx=? AND st=? ORDER BY field LIMIT ?",
                (*next(iter(pairs)), limit + 1),
            ).fetchall()
            if len(small) <= limit:
                found = {card["field"] for card in result}
                result.extend(dict(json.loads(payload), revision=row[0])
                              for field, payload in small if field not in found)
        return result
