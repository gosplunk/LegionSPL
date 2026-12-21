"""Bounded concept vocabulary and relevance-only discovery; no completeness inference."""
from dataclasses import dataclass, asdict
import hashlib
import json
import re

CONCEPT_VERSION = '1.0'
CONCEPTS = {
    'AUTHENTICATION_ACTIVITY': 'Attempts to establish or verify an authenticated identity, successful or unsuccessful; not all identity administration.',
    'HTTP_ACTIVITY': 'HTTP requests/responses across the reviewed environment, independent of vendor or server/proxy role.',
    'PROCESS_EXECUTION_ACTIVITY': 'Process starts/execution; recognized for clarification, not enabled for certificate compilation in version1.',
}
RUNTIME_CONCEPTS = frozenset({'AUTHENTICATION_ACTIVITY','HTTP_ACTIVITY'})

@dataclass(frozen=True)
class ConceptRequest:
    concept_id: str
    operation: str
    qualifier: str = ''
    version: str = CONCEPT_VERSION
    coverage_requirement: str = ''
    source_context: str = ''
    measure_unit: str = ''
    def to_dict(self):
        result=asdict(self)
        if not self.coverage_requirement:result.pop('coverage_requirement')
        if not self.source_context:result.pop('source_context')
        if not self.measure_unit:result.pop('measure_unit')
        return result

def _validated_clarification_parts(question, context):
    if not isinstance(context, dict):return None
    original, response = context.get('original_question'), context.get('response')
    if not isinstance(original, str) or not isinstance(response, str):return None
    if context.get('interpretation') != 'combined_analyst_reply':return None
    parts=str(question).strip().split('\n\nAnalyst clarification: ')
    objective = original
    if context.get('identity_verification') in {'request', 'request_and_investigation', 'legacy_investigation_only'}:
        objective = context.get('effective_objective') or original
    if len(parts)<2 or parts[0]!=objective.strip() or parts[-1]!=response.strip():return None
    return parts[1:]


def _explicit_authentication_choice(response, request):
    """Consume one complete source/operation reply, never arbitrary SPL prose.

    This is an analyst's operation choice, not evidence that a field means
    authentication or has the proposed value. Native evidence still owns that
    decision. Any unconsumed restriction keeps the original reply unsupported.
    """
    if (request.concept_id != 'AUTHENTICATION_ACTIVITY'
            or request.qualifier not in {'failed', 'successful'}
            or not isinstance(response, str) or not 1 <= len(response) <= 500):return None
    literal=r'(?:"[A-Za-z0-9_.:/@+-]+"|\'[A-Za-z0-9_.:/@+-]+\'|[A-Za-z0-9_.:/@+-]+)'
    pair=rf'(index|sourcetype)\s*=\s*({literal})'
    match=re.fullmatch(rf'\s*(?:use|inspect|search|investigate)\s+{pair}\s+{pair}'
        rf'(?:\s+and\s+define\s+(failed|successful)\s+authentication\s+as\s+'
        rf'([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*({literal}))?'
        r'(\s+(?:for|in|over|during)\s+the\s+original(?:\s+(?:one|a|an|[1-9]\d*)[- ](?:minute|hour|day|week)s?)?\s+(?:time\s+)?window)?\s*[.?!]?\s*',
        response.strip().rstrip('.?!'), re.I)
    if not match or match[1].casefold()==match[3].casefold():return None
    def value(text):return text[1:-1] if text[:1] in {'"', "'"} else text
    dataset={match[1].casefold():value(match[2]), match[3].casefold():value(match[4])}
    if match[5] and match[5].casefold()!=request.qualifier:return None
    return {'dataset':dataset, 'field':match[6], 'value':value(match[7]) if match[7] else None,
            'required_outcome':'failure' if request.qualifier=='failed' else 'success',
            'source_descriptor':dataset['index']+'/'+dataset['sourcetype']+(match[8] or '')}


def clarified_authentication_outcome_selection(question, context, dataset):
    """Return an exact choice only from the saved-parent validated continuation."""
    parts=_validated_clarification_parts(question, context)
    if not parts or context.get('identity_verification') not in {
            'request_and_investigation', 'request', 'legacy_investigation_only'}:return None
    request=requested_concept(context['original_question'])
    if not request:return None
    choices=[_explicit_authentication_choice(part, request) for part in parts]
    selected=[choice for choice in choices if choice and choice['field']]
    if not selected:return None
    first=selected[0]
    if any((choice['dataset'],choice['field'],choice['value']) !=
           (first['dataset'],first['field'],first['value']) for choice in selected):return None
    if first['dataset'] != dataset:return None
    return {key:first[key] for key in ('dataset','field','value','required_outcome')}


def clarified_concept(question, context):
    """Retain intent from a server-validated continuation, never from a marker.

    The reply remains part of the immutable question. This carries its source
    restriction separately so unsupported replies cannot fall into a broader
    legacy discovery path. It supplies relevance, not dataset authority.
    """
    if not isinstance(context, dict):return None
    original, response = context.get('original_question'), context.get('response')
    if not isinstance(original, str) or not isinstance(response, str):return None
    if context.get('interpretation') != 'combined_analyst_reply':return None
    request = requested_concept(original)
    if not request:return None
    from dataclasses import replace
    if request.concept_id == 'HTTP_ACTIVITY' and request.operation == 'clarify_measure':
        selected = http_request(question, clarification_context=context)
        if selected:
            return replace(request, operation=selected['operation'])
        return replace(request, source_context='Unsupported continuation request')
    parts=_validated_clarification_parts(question, context)
    if (request.concept_id == 'AUTHENTICATION_ACTIVITY' and request.operation == 'count'
            and context.get('identity_verification') in {'request_and_investigation', 'request', 'legacy_investigation_only'}
            and parts and all(re.fullmatch(r'(?:count\s+)?(?:matching\s+)?(?:log\s+)?(?:records|events)[.!?]?',
                                          part.strip(), re.I) for part in parts)):
        # A verified measure reply is not a dataset name or evidence of event
        # semantics. Keep the original population/time; discovery must still
        # prove every source-specific authentication predicate independently.
        return replace(request, measure_unit='records', source_context='')
    # Retain every accepted source restriction on another clarification. A
    # complex prior restatement cannot be silently reinterpreted as broad scope.
    if not parts:
        return replace(request, source_context='Unsupported continuation source context')
    descriptions=[]
    choices=[]
    for part in parts:
        explicit=_explicit_authentication_choice(part, request)
        descriptions.append(explicit['source_descriptor'] if explicit else part)
        if explicit and explicit['field']:choices.append((explicit['dataset'],explicit['field'],explicit['value']))
    if choices and any(choice!=choices[0] for choice in choices):
        return replace(request, source_context='Unsupported continuation source context')
    return replace(request, source_context='\n'.join(descriptions))


def clarification_source_descriptors(response, *, earliest=None, latest=None, qualifier=None):
    """Consume complete source replies, preserving exact identities separately.

    Arbitrary instructions, predicates, alternatives and population changes
    are not silently erased. Unsupported replies yield no discovery scope.
    """
    if not isinstance(response, str) or not 1 <= len(response) <= 500:return None
    if '\n' in response:
        descriptions=[clarification_source_descriptors(part,earliest=earliest,latest=latest,qualifier=qualifier)
               for part in response.split('\n')]
        return tuple(description for group in descriptions for description in group) if all(descriptions) else None
    text=response.strip().rstrip('.?!')
    if re.search(r'\b(?:not|except|exclude|excluding|without|instead|or|all|every)\b|[=<>|;\[\]"\']', text, re.I):return None
    outcomes={'failed':{'failed','failure','failures'},'successful':{'successful','success','successes'}}
    outcome_words=set(re.findall(r'\b(?:failed|failure|failures|successful|success|successes)\b',text,re.I))
    if outcome_words and not {word.casefold() for word in outcome_words}<=outcomes.get(qualifier,set()):return None
    # A reference to the original window is inert; a new time range is not.
    window=re.search(r'\s+(?:for|in|over|during)\s+the\s+original(?:\s+(one|a|an|[1-9]\d*)[- ](minute|hour|day|week)s?)?\s+(?:time\s+)?window$', text, re.I)
    if window:
        if window[1] and earliest is not None:
            seconds=(1 if window[1].casefold() in {'one','a','an'} else int(window[1])) * {'minute':60,'hour':3600,'day':86400,'week':604800}[window[2].casefold()]
            relative=re.fullmatch(r'-(\d+)([smhdw])', str(earliest))
            actual=int(relative[1])*{'s':1,'m':60,'h':3600,'d':86400,'w':604800}[relative[2]] if relative and latest=='now' else None
            if actual is None:
                try:
                    from datetime import datetime
                    def epoch(bound):
                        try:return float(bound)
                        except (TypeError,ValueError):
                            instant=datetime.fromisoformat(str(bound).replace('Z','+00:00'))
                            if instant.tzinfo is None:raise ValueError('unresolved_local_time')
                            return instant.timestamp()
                    actual=epoch(latest)-epoch(earliest)
                except (TypeError,ValueError):return None
            if actual != seconds:return None
        text=text[:window.start()]
    text=re.sub(r'^(?:use|inspect|search|investigate)\s+', '', text, flags=re.I)
    text=re.sub(r'^(?:the\s+)?(?:available\s+)?', '', text, flags=re.I)
    text=re.sub(r'\s+(?:logs|records|events)$', '', text, flags=re.I)
    if not text or re.sub(r'[A-Za-z0-9\s_.:/@+-]', '', text):return None
    return (text,)


def clarification_descriptor_terms(text, *, concept_id=None, qualifier=None):
    """Prose may match cited descriptions; identity punctuation is not an alias."""
    terms=re.findall(r'[a-z][a-z0-9]*',text.casefold())
    if not terms or re.sub(r'[A-Za-z0-9\s_-]', '', text):return None
    # Authentication meaning is already owned by the original concept and its
    # predicate. Source descriptors must add at least one actual source term.
    inert={'activity','event','log'}
    if concept_id=='AUTHENTICATION_ACTIVITY':inert.add('authentication')
    inert.update({'failed':{'failed','failure','failures'},'successful':{'successful','success','successes'}}.get(qualifier,set()))
    terms=[t for t in terms if t not in inert]
    return tuple(dict.fromkeys(terms)) or None


def requested_concept(question):
    """Recognize a concept without discarding literal population constraints.

    Literal authentication follow-ups still need discovery of event meaning.
    Recognition grants no dataset or predicate authority: the untouched analyst
    contract owns every literal, and the normal final gates must prove them.
    Other literal queries retain their established explicit-population route.
    """
    text=str(question).strip().rstrip('.?!')
    # Explicit platform prose restricts discovery; it is never inferred from a
    # successful source. Consume only these complete grammatical placements.
    platform = re.match(r'^(show|find|list)\s+(?:(failed|successful)\s+)?(linux|windows|macos)(?:-only)?\s+(.*)$', text, re.I)
    suffix_platform = re.search(r'\s+(?:in|on)\s+(linux|windows|macos)(?:\s+only)?(?=\s+(?:in|over|during)\s+the\s+(?:last|past)\b)', text, re.I)
    if platform or suffix_platform:
        platform_name = platform[3] if platform else suffix_platform[1]
        unscoped = platform[1] + ' ' + ((platform[2] + ' ') if platform[2] else '') + platform[4] if platform else text[:suffix_platform.start()] + text[suffix_platform.end():]
        request = _requested_concept(unscoped)
        if request and request.concept_id == 'AUTHENTICATION_ACTIVITY':
            from dataclasses import replace
            return replace(request, source_context=platform_name)
    http = http_request(text)
    if http:
        return ConceptRequest('HTTP_ACTIVITY', http['operation'], 'server_error',
                              coverage_requirement='complete' if http['complete'] else '')
    if http_request_intent(text):
        return None  # Unsupported syntax cannot fall back to a broader HTTP population.
    if not re.search(r'\b(?:index|sourcetype)\s*(?:=|\s)', text, re.I):
        return _requested_concept(text)
    from intent_scope import _LITERAL
    literals = list(_LITERAL.finditer(text))
    if not any(match[1].casefold() in {'index', 'sourcetype'} for match in literals):
        return None
    masked = list(text)
    seen = {}
    for match in literals:
        field, operator, double, single, bare = match.groups()
        value = next(value for value in (double, single, bare) if value is not None)
        # Only exact conjunctions have this bounded discovery route. Leave
        # wildcards, alternatives, negation and complex comparisons to their
        # established fail-closed analytical paths.
        if (operator != '=' or not value or any(ord(c) < 32 for c in value)
                or any(c in value for c in '*?')
                or (bare is not None and not re.fullmatch(r'[A-Za-z0-9_.:/@+-]+', bare))):
            return None
        key = field.casefold()
        if key in {'earliest', 'latest', 'earliest_time', 'latest_time'}:
            return None
        if key in seen and seen[key] != value:
            return None
        seen[key] = value
        start, end = match.span()
        connective = re.search(r'\b(?:where|in|from|with)\s*$', text[:start], re.I)
        if connective:
            start = connective.start()
        masked[start:end] = ' ' * (end - start)
    request = _requested_concept(re.sub(r'\s+', ' ', ''.join(masked)).strip())
    if (request and request.concept_id == 'AUTHENTICATION_ACTIVITY'
            and request.operation in {'show', 'find'}
            and request.qualifier in {'failed', 'successful'}):
        return request
    return None


def http_request_intent(question):
    """Detect HTTP meaning that must retain unknown operation or modifiers.

    This is a failure guard, never a positive semantic or execution proof.
    Quoted log text and field values cannot create this request type.
    """
    from intent_scope import _LITERAL, raw_record_request
    if raw_record_request(question):
        return False
    text = _LITERAL.sub(' ', str(question))
    text = re.sub(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''', ' ', text, flags=re.X)
    return bool(re.search(r'\bHTTP\s+(?:server\s+errors?|5xx)\b', text, re.I))


def _without_supported_absolute_time_clause(text):
    """Remove only one time clause accepted by the shared time interpreter.

    This local recognition view never replaces the original analyst question.
    Malformed/ambiguous time and unrelated population text remain unconsumed.
    """
    from question_intelligence import (_match_utc_datetime_range,
        _DATETIME_RANGE_INTENT_RE, _DATETIME_ONE_SIDED_INTENT_RE)
    normalized = re.sub(r'\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+UTC\b',
        lambda m: m[1] + 'T' + m[2] + 'Z', text, flags=re.I).casefold()
    parsed, error = _match_utc_datetime_range(normalized)
    if parsed is None or error:
        return text
    return _DATETIME_ONE_SIDED_INTENT_RE.sub(' ', _DATETIME_RANGE_INTENT_RE.sub(' ', normalized))


def http_request(question, *, diagnostics=None, clarification_context=None):
    """Consume HTTP population, operation, measure, scope and time separately.

    Recognition only selects relevant evidence actions. Exact source mappings,
    field verification and final query validation remain required. Unrecognized
    filters, projections or extra questions are never discarded as suffixes.
    """
    from question_intelligence import (dataset_request_preface, dataset_request_preface_name, extract_explicit_dataset_locks)
    from intent_scope import _LITERAL
    from spl_summary_authority import strip_referential_interpretation_clause
    def unresolved(fragment):
        if isinstance(diagnostics, dict):
            diagnostics['unconsumed_request'] = str(fragment).strip()
        return None
    if isinstance(clarification_context, dict):
        parts = _validated_clarification_parts(question, clarification_context)
        original = http_request(clarification_context.get('original_question', ''))
        if (parts and original and original['operation'] == 'clarify_measure'
                and clarification_context.get('identity_verification') in {
                    'request_and_investigation', 'request', 'legacy_investigation_only'}):
            # A server-validated choice changes the measure alone. It cannot
            # supply dataset, event semantics, predicates or a wider window.
            if all(re.fullmatch(r'(?:please\s+)?(?:count\s+)?(?:the\s+)?(?:matching\s+)?'
                                r'(?:log\s+)?(?:records|events)[.!?]?', part.strip(), re.I) for part in parts):
                return {**original, 'operation': 'count', 'result_shape': 'count', 'explicit_record_measure': True}
            return unresolved('\n'.join(parts))
    text = strip_referential_interpretation_clause(str(question).strip()).rstrip('.?!')
    text = re.sub(r'\s+and\s+(?:explain|interpret)\s+(?:their|the)\s+response\s+times$',
                  '', text, flags=re.I)
    preface = dataset_request_preface(text)
    if preface:
        name = dataset_request_preface_name(preface)
        if name not in extract_explicit_dataset_locks(text)['indexes']:
            return unresolved(text)
        text = text[preface.end():]
    match = re.match(
        r'^(?P<operation>show|find|list|return|display|count|how\s+many|number\s+of)\s+'
        r'(?:(?P<all>all)\s+|up\s+to\s+(?P<cap>[1-9]\d*)\s+)?'
        r'(?P<population>HTTP\s+(?:server\s+errors?|5xx(?:\s+(?:response|server))?)'
        r'(?:\s+(?P<measure>(?:log\s+)?records?|events?|responses?|requests?|errors?))?)\b', text, re.I)
    if not match:
        return unresolved(text)
    cap = match['cap']
    counting = bool(re.fullmatch(r'count|how\s+many|number\s+of', match['operation'], re.I))
    if cap and (counting or len(cap) > 3 or not 1 <= int(cap) <= 200):
        return unresolved(text)
    explicit_record_measure = bool(re.fullmatch(r'(?:log\s+)?records?|events?', match['measure'] or '', re.I))
    operation = ('count' if explicit_record_measure else 'clarify_measure') if counting else (
        'find' if match['operation'].casefold() == 'find' else 'show')
    remainder = text[match.end():]
    remainder = re.sub(r'^\s+(?:occurred|were\s+there|are\s+there|have\s+occurred)\b', ' ', remainder, flags=re.I)
    masked = list(remainder)
    seen = {}
    for literal in _LITERAL.finditer(remainder):
        field, operator, double, single, bare = literal.groups()
        value = next(value for value in (double, single, bare) if value is not None)
        key = field.casefold()
        if (operator != '=' or not value or key in {'earliest', 'latest', 'earliest_time', 'latest_time'}
                or any(ord(c) < 32 or c in '*?' for c in value)
                or bare is not None and not re.fullmatch(r'[A-Za-z0-9_.:/@+-]+', bare)
                or key in seen and seen[key] != value):
            return unresolved(literal.group(0))
        seen[key] = value
        masked[literal.start():literal.end()] = ' ' * (literal.end() - literal.start())
    remainder = ''.join(masked)
    remainder = _without_supported_absolute_time_clause(remainder)
    remainder = re.sub(r'\b(?:last|past|previous)\s+(?:(?:[1-9]\d*|one|a|an)\s+)?'
                       r'(?:seconds?|minutes?|hours?|days?|weeks?)\b', ' ', remainder, flags=re.I)
    remainder = re.sub(r'\b(?:in|from|where|with|and|over|during|for|the)\b', ' ', remainder, flags=re.I)
    if remainder.strip(' \t\r\n.,?!'):
        return unresolved(re.sub(r'\s+', ' ', remainder).strip(' \t\r\n.,?!'))
    return {'operation': operation, 'qualifier': 'server_error',
            'result_shape': 'count' if counting else 'records', 'explicit_record_measure': explicit_record_measure,
            'record_limit': int(cap) if cap else None, 'complete': bool(match['all'])}


def _requested_concept(question):
    """Recognize entire bounded analytical sentence, not a keyword in RAG text."""
    text=str(question).strip().rstrip('.?!')
    # An explicit dataset is a literal population request, not a claim that the
    # named data completely covers a broad semantic concept.
    if re.search(r'''\b(?:index|sourcetype)\s*(?:=\s*|\s+)(?:"[^"\\]+"|'[^'\\]+'|[A-Za-z0-9_.:-]+)''', text, re.I):
        return None
    # A request to interpret the returned population does not change that
    # population. Recognize only a bounded, referential interpretation clause;
    # keep the original question for all requirement and evidence analysis.
    # Extra filters, comparisons, source clauses and arbitrary explanations
    # must not disappear into an unrestricted "and explain ..." wildcard.
    text = re.sub(
        r'\s+and\s+(?:explain|interpret|assess)\s+(?:its|their|the)\s+'
        r'(?:security|operational)\s+(?:significance|implications|meaning)$',
        '', text, flags=re.I,
    )
    text = re.sub(r'\s+and\s+(?:explain|interpret)\s+(?:their|the)\s+response\s+times$',
                  '', text, flags=re.I)
    # An occurrence question still needs an event population. Keep this
    # recognition bounded: unknown machine/tenant qualifiers must not disappear.
    # Login/logon occurrence forms retain the same event concept, with an
    # optional environment-wide occurrence scope. This is not a claim that
    # reviewed sources completely cover every system; the result retains its
    # exact verified sources and coverage limitations. Additional qualifiers
    # must still be resolved rather than swallowed by an alias.
    occurrence_population = (
        r'(?:(?:show|find|list)\s+(?:any\s+)?|'
        r'(?:have there been|were there|do i have|did i have)\s+any\s+)'
        r'(failed|successful)\s+(?:logins?|logons?)(?:\s+(?:activity|events))?'
        r'(?:\s+on\s+any\s+of\s+my\s+(?:machines|hosts|computers|systems))?')
    logon_occurrence = re.fullmatch(occurrence_population + r'\s+'
        r'(?:in|over|during)\s+the\s+(?:last|past)\s+'
        r'(?:(?:[1-9]\d*|one|a|an)\s+)?(?:minutes?|hours?|days?|weeks?|months?|years?)',
        text, re.I,
    )
    absolute_free = _without_supported_absolute_time_clause(text)
    if not logon_occurrence and absolute_free != text:
        logon_occurrence = re.fullmatch(occurrence_population, absolute_free.strip(), re.I)
    if logon_occurrence:
        operation = 'show' if re.match(r'(?:show|list)\b', text, re.I) else 'find'
        return ConceptRequest('AUTHENTICATION_ACTIVITY', operation,
                              logon_occurrence.group(1).casefold())
    count_population = r'how many (failed|successful) (?:logins|logons) (?:have i had|did i have)'
    count = re.fullmatch(count_population + ' '
        r'(?:in|over|during) the (?:last|past) \d+ (?:days?|hours?|weeks?)',
        text, re.I,
    )
    if not count and absolute_free != text:
        count = re.fullmatch(count_population, absolute_free.strip(), re.I)
    if count:
        return ConceptRequest('AUTHENTICATION_ACTIVITY', 'count', count.group(1).casefold())
    match=re.fullmatch(r'(count|show|find|how many)\s+(?:all\s+)?(?:(failed|successful)\s+)?(authentication (?:events|activity|failures?|success(?:es)?)|web (?:traffic|activity)|http (?:events|activity|traffic|server errors)|process execution (?:events|activity))(.*)',text,re.I)
    if not match:return None
    operation,qualifier,noun,suffix=match.groups()
    complete=bool(re.match(r'(?:count|show|find|how many)\s+all\b',text,re.I) or re.search(r'\b(?:entire (?:environment|fleet)|complete coverage|all (?:machines|hosts|systems))\b',text,re.I))
    suffix=re.sub(r'\b(?:across|on|for)\s+(?:the\s+)?(?:entire (?:environment|fleet)|all (?:machines|hosts|systems))\b',' ',suffix,flags=re.I)
    # Scope remains owned by original requirement extraction. Only recognize
    # simple dataset clauses and independently parsed time, never swallow unknown
    # qualifiers as if they were semantically inert.
    suffix=re.sub(r'''\b(?:(?:index|sourcetype)\s*=?|source\s*=)\s*(?:"[^"\\]+"|'[^'\\]+'|[A-Za-z0-9_.:-]+)''',' ',suffix,flags=re.I)
    suffix=_without_supported_absolute_time_clause(suffix)
    suffix=re.sub(r'\b(?:last|past|previous)\s+(?:(?:\d+|one|a|an)\s+)?(?:minutes?|hours?|days?|weeks?)\b',' ',suffix,flags=re.I)
    suffix=re.sub(r'\b(?:were|are|was|is)\s+there\b',' ',suffix,flags=re.I)
    suffix=re.sub(r'\b(?:in|from|with|the|over|during|for|and)\b',' ',suffix,flags=re.I)
    if suffix.strip(' ,'):return None
    noun=noun.casefold()
    concept='AUTHENTICATION_ACTIVITY' if noun.startswith('authentication') else 'PROCESS_EXECUTION_ACTIVITY' if noun.startswith('process') else 'HTTP_ACTIVITY'
    qualifier=qualifier.casefold() if qualifier else 'server_error' if noun.endswith('server errors') else ''
    noun_qualifier = ('failed' if re.fullmatch(r'authentication failures?', noun)
                      else 'successful' if re.fullmatch(r'authentication success(?:es)?', noun) else '')
    if qualifier and noun_qualifier and qualifier != noun_qualifier:
        return None
    qualifier = qualifier or noun_qualifier
    if qualifier in {'failed','successful'} and concept!='AUTHENTICATION_ACTIVITY':return None
    operation='count' if operation.casefold()=='how many' else operation.casefold()
    if operation=='count' and not noun.endswith('events'):
        operation='clarify_measure'
    return ConceptRequest(concept,operation,qualifier,coverage_requirement='complete' if complete else '')

def profile_revision(profile):
    """Any profile change invalidates review, including aliases, apps, counts and timestamps."""
    return hashlib.sha256(json.dumps(profile,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()

def discover_concept_candidates(profile,concept_id, *, limit=64):
    """Only relevance proposals. Even exhaustive observed inventory is not authority."""
    rows=[]
    semantic_hints={'AUTHENTICATION_ACTIVITY':('auth','login','logon','authentication'), 'HTTP_ACTIVITY':('http','web','access_combined','proxy')}.get(concept_id,())
    for index in profile.get('indexes',[]):
        if not isinstance(index,dict):continue
        for st in index.get('sourcetypes',[]):
            if not isinstance(st,str):continue
            semantics=(profile.get('sourcetype_semantics',{}) or {}).get(st,{})
            inventory=(profile.get('sourcetype_field_inventory',{}) or {}).get(st,{})
            evidence=[]
            if any(hint in st.casefold() for hint in semantic_hints):evidence.append({'kind':'SOURCETYPE_SEMANTICS','origin':'inventory_name','supports':'RELEVANCE_ONLY'})
            if semantic_hints and any(hint in json.dumps(semantics).casefold() for hint in semantic_hints):evidence.append({'kind':'SOURCE_CARD','origin':'profile_semantics','supports':'RELEVANCE_ONLY'})
            roles=('user','action','eventcode') if concept_id=='AUTHENTICATION_ACTIVITY' else ('method','status','uri') if concept_id=='HTTP_ACTIVITY' else ()
            if roles and any(role in json.dumps(inventory).casefold() for role in roles):evidence.append({'kind':'FIELD_ROLE_CANDIDATE','origin':'profile_field_inventory','supports':'RELEVANCE_ONLY'})
            # Absence of a familiar name/field is unknown relevance, not an
            # exclusion. The shared evidence ordering and explicit candidate
            # budget decide which of these sources can be assessed.
            rows.append({'dataset':{'index':str(index.get('index','')),'sourcetype':st},'concept_id':concept_id,'evidence':evidence or [{'kind':'INVENTORY','supports':'UNASSESSED'}],'coverage':'UNKNOWN','authority':False})
    retained = rows if limit is None else rows[:limit]
    return {'version':CONCEPT_VERSION,'concept_id':concept_id,'profile_revision':profile_revision(profile),'candidates':retained,'total_candidates':len(rows),'candidates_truncated':len(retained)<len(rows),'coverage':'UNKNOWN','completeness_inferred':False}
