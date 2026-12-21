"""Proof of an explicit, unbounded-by-command previous-event report.

Only the native pipeline shape below earns scope authority. User wording owns
the dataset, group, measure, population, ordering and output field names.
"""
import json
import re

from query_templates import _split_pipeline
from spl_semantic_coverage import _split_top_level_args

F = r"[A-Za-z_][A-Za-z0-9_.:]*"
DATASET = r"(?P<index>[\w.-]+)\s+sourcetype=(?P<sourcetype>[\w.:-]+)"
PROJECTION = rf"(?P<t>{F}),\s*(?P<group>{F}),\s*(?P<value>{F}),\s*(?P<prior>{F})"

DATASET_PREFIX = re.compile(rf"(?:from|in|using)\s+index={DATASET},\s*", re.I)
OMIT = re.compile(r"(?:omit|exclude|skip) (?:rows|readings|events) (?:with no |without (?:a |an )?)(?:earlier|preceding|previous) (?:reading|value|event)", re.I)
ORDER = re.compile(rf"(?:show|list|return) {PROJECTION}(?: in that order)?(?: and|, then) sort (?:the report )?by (?P=t) ascending, then (?P=group) ascending", re.I)
SAME = re.compile(
    rf"(?:(?:show|keep) only (?P<filter>{F}) (?P<values>\d+(?: or \d+)+) and )?"
    rf"(?:attach|include|show|return) the (?:immediately )?(?:previous|preceding) (?P<measure>{F}) "
    rf"on the same (?P<entity>{F}) (?:to|alongside|with) each (?:reading|event)"
    rf"(?:, in (?:increasing|ascending) timestamp order)?", re.I)
EACH = re.compile(
    rf"for each (?P<entity>{F}) (?:show|list|return) the [\w-]+ reading and the immediately "
    rf"(?:previous|preceding) (?P<measure>{F}) reading on that (?P=entity)", re.I)
ALIASES = re.compile(
    rf"(?:call epoch time|use the event timestamp as epoch seconds called) (?P<t_alias>{F}), "
    rf"(?:call )?the current (?P<measure>{F}) (?P<cur_alias>{F})(?:,)? and "
    rf"the (?:previous reading|earlier value) (?P<prev_alias>{F})", re.I)


def requested_history(question):
    text = " ".join(question.split())
    dataset = DATASET_PREFIX.match(text)
    if not dataset:
        return None
    parts = re.split(r"[.]\s+", text[dataset.end():].rstrip('.'))
    if len(parts) != 4:
        return None
    relation = SAME.fullmatch(parts[0]) or EACH.fullmatch(parts[0])
    if not relation or not OMIT.fullmatch(parts[1]):
        return None
    aliases, projection = ALIASES.fullmatch(parts[2]), ORDER.fullmatch(parts[3])
    if not aliases or not projection:
        return None
    d = dataset.groupdict() | relation.groupdict() | projection.groupdict()
    if any(d[a] != aliases[b] for a, b in (
        ("measure", "measure"), ("t", "t_alias"), ("value", "cur_alias"), ("prior", "prev_alias"),
    )) or d['group'] != d['entity']:
        return None
    if len({d[k] for k in ('t', 'group', 'value', 'prior')}) != 4:
        return None
    if d.get('filter') and d['filter'] != d['group']:
        return None
    return {k: d[k] for k in ('index','sourcetype','group','measure','t','value','prior')} | {
        'values': sorted(set((d.get('values') or '').split(' or ')) - {''})
    }


def _proof_request(contract):
    entries = [x.value for x in contract.required_literals if x.kind == 'verified_previous_event_request']
    if len(entries) != 1 or not contract.time.supported:
        return None
    try:
        request = json.loads(entries[0])
        if (len(contract.dataset_locks.indexes) != 1 or contract.dataset_locks.indexes[0] != request['index']
                or len(contract.dataset_locks.sourcetypes) != 1 or contract.dataset_locks.sourcetypes[0] != request['sourcetype']):
            return None
        return request
    except (ValueError, KeyError, TypeError):
        return None


def _filters_match(expression, expected, *, where):
    from selection_ast import SelectionSyntaxError, parse_selection

    if not expression:
        return not expected
    try:
        branches = parse_selection(expression, where=where).branches()
    except SelectionSyntaxError:
        return False
    return set(map(tuple, branches)) == {(term,) for term in expected}


def _assignments(command):
    if command.startswith('eval '):
        result = []
        for arg in _split_top_level_args(command[5:]):
            match = re.fullmatch(rf"\s*({F})\s*=\s*({F}|tonumber\(\s*{F}\s*\))\s*", arg)
            if not match:
                return None
            dest, src = match.groups()
            result.append((src.removeprefix('tonumber(').removesuffix(')').strip(), dest, False))
        return result
    if command.startswith('rename '):
        pattern = rf"({F})\s+as\s+({F})"
        if re.fullmatch(pattern + rf"(?:[\s,]+{pattern})*", command[7:], re.I):
            return [(*v, True) for v in re.findall(pattern, command[7:], re.I)]
    return None


def previous_event_proof(contract, args):
    r = _proof_request(contract)
    if r is None:
        return None
    stages = _split_pipeline(args.get('query', ''))
    if not stages:
        return None
    source = re.match(r"^search\s+index=(?:\"([^\"]+)\"|([^\s]+))\s+sourcetype=(?:\"([^\"]+)\"|([^\s]+))(?:\s+(.*))?$", stages[0], re.I)
    if not source or (source[1] or source[2], source[3] or source[4]) != (r['index'], r['sourcetype']):
        return None
    expected = {(r['group'], '=', v) for v in r['values']}
    filtered = bool(source[5])
    if filtered and not _filters_match(source[5], expected, where=False):
        return None
    known = {'_time':'_time', r['group']:r['group'], r['measure']:r['measure']}
    alias_sources = {r['t']:'_time',r['value']:r['measure'],r['prior']:r['prior']}
    chronological = previous = omit = table = final_sort = False
    for command in stages[1:]:
        fields = _assignments(command)
        if fields:
            if table:
                return None
            for src,dest,move in fields:
                if src not in known or alias_sources.get(dest) != known[src] or (dest in known and dest != src):
                    return None
                known[dest] = known[src]
                if move and src != dest:
                    del known[src]
            continue
        if command.startswith('sort '):
            order = re.fullmatch(rf"sort\s+0\s+\+?({F})(?:[\s,]+\+?({F}))?", command)
            if order and not previous and not chronological and known.get(order[1]) == '_time' and order[2] in (None,r['group']):
                chronological = True
            elif order and table and not final_sort and order.groups() == (r['t'],r['group']):
                final_sort = True
            else:
                return None
            continue
        window = re.fullmatch(rf"streamstats\s+current\s*=\s*f(?:alse)?\s+last\(\s*({F})\s*\)\s+as\s+({F})\s+by\s+({F})",command,re.I)
        if window:
            if previous or not chronological or (expected and not filtered) or known.get(window[1]) != r['measure'] or window[3] != r['group'] or window[2] in known:
                return None
            known[window[2]] = r['prior']
            previous = True
            continue
        if command.startswith('where '):
            if not previous and expected and not filtered and _filters_match(command[6:],expected,where=True):
                filtered = True
                continue
            present = re.fullmatch(rf"where\s+isnotnull\(\s*({F})\s*\)",command,re.I)
            if not table and previous and not omit and present and known.get(present[1]) == r['prior']:
                omit = True
                continue
            return None
        if command.startswith('table '):
            projection=tuple(re.split(r"[\s,]+",command[6:].strip()))
            cols=(r['t'],r['group'],r['value'],r['prior'])
            if table or not omit or projection != cols or not set(cols) <= set(known):
                return None
            table=True
            continue
        return None
    if not (previous and omit and table and final_sort):
        return None
    return {'operation':'previous_event','dataset':{'index':r['index'],'sourcetype':r['sourcetype']},
            'group':r['group'],'value':r['measure'],'order':['_time','asc'],'source_filter':sorted(expected)}

