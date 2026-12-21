"""Small explicit proof rewrites. Returned SPL is for validation, never execution."""
from __future__ import annotations
import re

INDEXED_METADATA = frozenset({'index','sourcetype','source','host'})


def lower_non_internal_search(query, *, allow_non_internal=False):
    """Lower only the canonical non-internal selector for population proof."""
    if not allow_non_internal:
        return query, []
    # The deterministic compiler wraps each dataset branch in parentheses;
    # both spellings carry the same exact non-internal population predicate.
    pattern = r"^\s*search\s+\(?\s*index\s*=\s*\*\s+NOT\s+index\s*=\s*_\*\s*\)?(?=\s*\||\s*$)"
    if not re.search(pattern, str(query), re.I):
        return query, []
    normalized = re.sub(pattern, "search index=*", str(query), count=1, flags=re.I)
    return normalized, [{
        'kind': 'non_internal_search_selector',
        'effect': 'non_internal_population_preserving',
        'indexed_fields': ['index'],
    }]


def lower_indexed_tstats(query, *, allow_non_internal=False):
    """Count-only tstats over ordinary indexes, without acceleration/options.

    No FROM/datamodel, summariesonly, prestats, append, PREFIX or search-time
    fields are accepted. WHERE remains subject to every ordinary branch and
    authority check after this structural proof rewrite.
    """
    from spl_semantic_coverage import _predicate_stages
    from intent_scope import selection_atoms, UnprovenScope
    stages=[stage.strip() for stage in _predicate_stages(query) if stage.strip()]
    if not stages or not re.match(r'^\s*tstats\b',stages[0],re.I):return query,[]
    match=re.fullmatch(r'\s*tstats\s+count(?:\s+as\s+([A-Za-z_]\w*))?\s+where\s+(.+?)(?:\s+by\s+([A-Za-z_,\s]+))?\s*',stages[0],re.I)
    if not match:return query,[]
    alias,selection,groups=match.groups()
    non_internal = bool(re.fullmatch(
        r"index\s*=\s*\*\s+NOT\s+index\s*=\s*_\*",
        selection.strip(),
        re.I,
    ))
    if non_internal and not allow_non_internal:
        return query, []
    proof_selection = "index=*" if non_internal else selection
    try:
        branches=selection_atoms(proof_selection,branches=True)
    except UnprovenScope:return query,[]
    if not branches or any(f not in INDEXED_METADATA for b in branches for f,op,v in b):return query,[]
    dimensions=(groups or '').replace(',',' ').split()
    if any(f not in INDEXED_METADATA for f in dimensions) or len(set(dimensions))!=len(dimensions):return query,[]
    # Existing aggregate/branch/output proof applies to the normalized form.
    stats='stats count'+(' as '+alias if alias else '')+(' by '+' '.join(dimensions) if dimensions else '')
    normalized='search '+proof_selection+' | '+stats
    if stages[1:]:normalized+=' | '+' | '.join(stages[1:])
    return normalized,[{'kind':'indexed_tstats_count','effect':'non_internal_population_preserving' if non_internal else 'population_and_measure_preserving','indexed_fields':sorted({f for b in branches for f,op,v in b} | set(dimensions))}]


def literal_rename_pairs(expression):
    """Parse a complete literal rename list with comma or whitespace separators.

    Keep identifier case and simultaneous mapping. Wildcards, malformed tails,
    duplicate sources and duplicate targets stay unproven.
    """
    from intent_scope import UnprovenScope
    field = r"[A-Za-z_][\w.:-]*"
    operand = rf"(?:'({field})'|\"({field})\"|({field}))"
    clause = re.compile(rf"{operand}\s+(?i:as)\s+{operand}")
    pairs = []
    rest = expression.strip()
    while rest:
        match = clause.match(rest)
        if not match:
            raise UnprovenScope('rename_syntax')
        values = match.groups()
        pairs.append((next(value for value in values[:3] if value is not None),
                      next(value for value in values[3:] if value is not None)))
        tail = rest[match.end():]
        if not tail:
            break
        separator = re.match(r'(?:\s*,\s*|\s+)', tail)
        if not separator or not tail[separator.end():]:
            raise UnprovenScope('rename_syntax')
        rest = tail[separator.end():]
    if not pairs:
        raise UnprovenScope('rename_syntax')
    if len({source for source, _ in pairs}) != len(pairs):
        raise UnprovenScope('rename_unknown_or_duplicate_source')
    if len({target for _, target in pairs}) != len(pairs):
        raise UnprovenScope('rename_output_collision')
    return pairs


def identity_rename(expression):
    """An exact, fully parsed self-rename preserves even an open input schema.

    No field existence or case-insensitive alias equivalence is inferred.
    Duplicate/ambiguous lists retain the ordinary parser's rejection.
    """
    from intent_scope import UnprovenScope
    try:
        return all(source == target for source, target in literal_rename_pairs(expression))
    except UnprovenScope:
        return False


def rename_outputs(expression, visible, required):
    """Prove an injective post-aggregate schema rename, never overwrite values."""
    from intent_scope import UnprovenScope
    mapping={}
    for old,new in literal_rename_pairs(expression):
        if old not in visible or old in mapping:raise UnprovenScope('rename_unknown_or_duplicate_source')
        mapping[old]=new
    values=[mapping.get(field,field) for field in visible]
    if len(set(values))!=len(values):raise UnprovenScope('rename_output_collision')
    return set(values),{mapping.get(field,field) for field in required}
