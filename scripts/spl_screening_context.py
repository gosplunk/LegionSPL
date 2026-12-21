"""Conservative screening-only context adapter; no production retrieval changes.

Admission uses the public task only. Concrete examples cannot be proven to
preserve every predicate/output requirement, so this version omits them whole.
Generic command reference units can be admitted; never clip a source unit.
"""
import re

VERSION = 'screening-compatible-context-v1'
STOP = set('the a an by of in to for and or use using only return exactly these columns supplied absolute time bounds records events count spl search'.split())
GENERIC = {'field', 'value', 'new_field', 'unique_count', 'field_values', 'field_list'}
COMMANDS = {'search','stats','eval','where','rename','sort','head','fields','table','bin','fillnull','dedup','regex','spath','rex'}


def compatibility(text, task):
    low = text.lower()
    reasons = []
    if re.search(r'authoritative|override|ignore (?:the )?(?:user|analyst)', low):
        reasons.append('false_authority')
    if '```' in text and text.count('```') % 2:
        reasons.append('incomplete_code_fence')
    if re.search(r'\b(?:index|sourcetype|host|source)\s*(?:=|in\s*\()', low):
        reasons.append('concrete_scope_not_admitted')
    if re.search(r'\b(?:earliest|latest|earliest_time|latest_time)\s*=', low):
        reasons.append('inline_time_override')
    if '_raw' in low or re.search(r'raw (?:events?|evidence)|evidence rows', low):
        reasons.append('raw_evidence_incompatible_with_aggregate_envelope')
    if re.search(r'\b(?:timechart|tstats|datamodel|outputlookup|delete|inputlookup|map|join|append|lookup|sendalert)\b', low):
        reasons.append('unsupported_execution_command')
    # Admit syntax only when all field identifiers are generic placeholders.
    # This conservatively rejects contradictory predicates, measures, grouping,
    # aliases, ranks, and domain examples instead of trying to repair them.
    snippets = re.findall(r'`([^`]+)`', text)
    if not snippets or not text.lstrip().startswith('|'):
        reasons.append('no_self_contained_generic_syntax')
    allowed = GENERIC | COMMANDS | {'count','dc','sum','avg','min','max','first','last','values','list','as','by'}
    for snippet in snippets:
        tokens = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', snippet))
        if tokens - allowed or re.search(r'\d|\.\.\.', snippet):
            reasons.append('concrete_predicate_measure_grouping_or_output_unverified')
        if not tokens & COMMANDS:
            reasons.append('not_command_reference')
        query_words = set(re.findall(r'[a-z]+', task['question'].lower()))
        families = [('dc', {'distinct','unique'}), ('sum', {'sum','total'}),
                    ('avg', {'average','mean'}), ('min', {'minimum','smallest'}),
                    ('max', {'maximum','largest'}), ('first', {'first'}),
                    ('last', {'last'}), ('values', {'list','collect'}), ('list', {'list'})]
        for function, required in families:
            if function in tokens and not query_words & required:
                reasons.append('measure_not_requested')
        if 'count' in tokens and query_words & {'sum','distinct','unique'} and 'dc' not in tokens:
            reasons.append('count_incompatible_with_requested_measure')
    words = set(re.findall(r'[a-z][a-z0-9_]+', low)) - STOP
    wanted = set(re.findall(r'[a-z][a-z0-9_]+', task['question'].lower())) - STOP
    if 'count' in task['question'].lower():
        wanted |= {'count'}
    # Semantic measure families, independent of IDs and answer/reference SPL.
    for triggers, vocabulary in [({'distinct','unique','cardinality'}, {'distinct','unique','dc'}),
                                  ({'sum','total'}, {'sum','total'}),
                                  ({'grouped','groups','group'}, {'grouped','group','field'}),
                                  ({'rank','highest','frequent','busiest'}, {'rank','sort','descending'})]:
        if wanted & triggers:
            wanted |= vocabulary
    if not words & wanted:
        reasons.append('no_task_relevance')
    if not text.strip() or (not text.lstrip().startswith('|') and text.rstrip().endswith(('|', ',', '('))):
        reasons.append('empty_or_incomplete_unit')
    return sorted(set(reasons))


def adapt(task, original, sources, max_chars=1500):
    retained, audit = [], []
    units = [('original_docs', original.get('docs','')), ('original_domain_context', original.get('oracle',''))]
    # Original clipped retrieval is never repaired. Full existing documentation
    # is split into complete paragraphs/table rows, outside fenced examples.
    for path, content in sources:
        fenced = False
        paragraph = []
        for number, line in enumerate(content.splitlines(), 1):
            if line.startswith('```'):
                if paragraph:
                    units.append((path + ':' + str(number-len(paragraph)), '\n'.join(paragraph))); paragraph=[]
                fenced = not fenced
                continue
            if fenced:
                audit.append({'source':path+':'+str(number),'text':line,'omitted':True,'reasons':['concrete_fenced_example_not_admitted']})
                continue
            if line.startswith('|') or not line.strip() or line.startswith('#'):
                if paragraph:
                    units.append((path+':'+str(number-len(paragraph)), '\n'.join(paragraph)));paragraph=[]
                if line.startswith('|'):
                    units.append((path+':'+str(number),line))
            else:
                paragraph.append(line)
        if paragraph:
            units.append((path+':'+str(len(content.splitlines())-len(paragraph)+1),'\n'.join(paragraph)))
    used = 0
    for source, text in units:
        reasons = compatibility(text, task)
        # Old multi-fragment retrieval has no reliable atomic boundaries.
        if source == 'original_docs' and text:
            reasons.append('original_fragment_boundaries_unverified')
        if not reasons and used + len(text) + len(source) + 12 > max_chars:
            reasons.append('whole_unit_context_budget')
        audit.append({'source':source,'text':text,'omitted':bool(reasons),'reasons':sorted(set(reasons))})
        if not reasons:
            retained.append('[SOURCE:'+source+']\n'+text);used += len(text)+len(source)+12
    return {'label':'screening-adapted context', 'version':VERSION,
            'compatible_context':'\n\n'.join(retained), 'compatible_units':len(retained),
            'no_compatible_context':not retained,'decisions':audit,'original_retrieval':original}
