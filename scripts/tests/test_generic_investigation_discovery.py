"""Independent native-source oracles through the production discovery cursor.

Only cached profile/model/transport boundaries are fictional. The transport
executes a deliberately small SPL subset against approved synthetic XML; it
never decides whether a source is semantically approved. Expected record IDs
and desired semantic decisions are not supplied to a model.
"""
from copy import deepcopy
from collections import Counter
from dataclasses import replace
from datetime import datetime
import fnmatch
import json
import re
import shlex
import xml.etree.ElementTree as ET

import pytest

import langgraph_multi_model_soc as graph
from investigation_discovery import discovery_enabled, discovery_step
from request_time_contract import request_time_bounds
from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle
from scripts.tests.test_investigation_native_analysis_context import record as network_record
from scripts.tests.specialist_provider_fixture import unit_interpretation


XMLNS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
ORACLE_NOW = datetime.fromisoformat('2026-10-23T13:00:00+00:00').timestamp()
# Independently qualified against Splunk using a namespaced synthetic record
# with empty Data before Image and a foreign-namespace Image sibling. Keep this
# oracle definition separate from the production query compiler.
QUALIFIED_IMAGE_XPATH = (
    "/*[local-name()='Event' and namespace-uri()='http://schemas.microsoft.com/win/2004/08/events/event']"
    "/*[local-name()='EventData' and namespace-uri()='http://schemas.microsoft.com/win/2004/08/events/event']"
    "/*[local-name()='Data' and namespace-uri()='http://schemas.microsoft.com/win/2004/08/events/event' and @Name='Image']/text()")


def epoch(value):
    if value == 'now':return ORACLE_NOW
    relative = re.fullmatch(r'-(\d+)([smhd])', str(value))
    if relative:return ORACLE_NOW - int(relative[1]) * {'s':1,'m':60,'h':3600,'d':86400}[relative[2]]
    try:return float(value)
    except ValueError:return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


def split_outside(text, separator):
    pieces, start, depth, quote, escaped = [], 0, 0, '', False
    for position, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == quote:
                quote = ''
        elif char in '\"\'':
            quote = char
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
        elif char == separator and depth == 0:
            pieces.append(text[start:position].strip())
            start = position + 1
    assert not quote and depth == 0, 'Unbalanced oracle query'
    return pieces + [text[start:].strip()]


def expression(text, row):
    text = text.strip()
    if text.startswith('"'):
        return json.loads(text)
    if re.fullmatch(r'-?\d+', text):
        return int(text)
    if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', text):
        return row.get(text)
    match = re.fullmatch(r'([a-z]+)\((.*)\)', text)
    assert match, 'Unsupported independent oracle expression: ' + text
    name, argument_text = match.groups()
    args = [expression(item, row) for item in split_outside(argument_text, ',')]
    if name == 'lower':return str(args[0]).lower() if args[0] is not None else None
    if name == 'trim':return str(args[0]).strip() if args[0] is not None else None
    if name == 'tostring':return str(args[0]) if args[0] is not None else None
    if name == 'tonumber':return float(args[0]) if args[0] is not None else None
    if name == 'coalesce':return next((value for value in args if value is not None), None)
    if name == 'split':return str(args[0]).split(args[1]) if args[0] is not None else None
    if name == 'replace':return re.sub(args[1], args[2], str(args[0])) if args[0] is not None else None
    if name == 'match':return bool(re.search(args[1], str(args[0]))) if args[0] is not None else False
    if name == 'mvfind':return next((i for i, value in enumerate(args[0] or []) if re.search(args[1], value)), None)
    if name == 'mvindex':
        if args[0] is None or args[1] is None:return None
        try:return args[0][int(args[1])]
        except IndexError:return None
    raise AssertionError('Unsupported independent oracle function: ' + name)


def matches(row, selection):
    for branch in re.split(r'\s+OR\s+', selection, flags=re.I):
        accepted = True
        for token in shlex.split(branch.strip(' ()')):
            if token.upper() == 'AND':continue
            item = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)(!=|=)(.*)', token)
            if not item:
                accepted &= token.casefold() in row.get('_raw', '').casefold()
                continue
            field, operator, value = item.groups()
            actual = row.get(field)
            equal = actual is not None and fnmatch.fnmatchcase(str(actual).casefold(), value.casefold())
            accepted &= equal if operator == '=' else not equal
        if accepted:return True
    return False


def xml_path(raw, path):
    root = ET.fromstring(raw)
    assert root.tag == XMLNS + 'Event'
    if path == 'Event.EventData.Data{@Name}':
        return [item.get('Name') for item in root.findall(XMLNS + 'EventData/' + XMLNS + 'Data')]
    if path == 'Event.EventData.Data':
        # Actual independent Splunk oracle established that empty Data values
        # are omitted while their Name attributes remain in the names array.
        return [item.text for item in root.findall(XMLNS + 'EventData/' + XMLNS + 'Data') if item.text]
    names = path.removeprefix('Event.').split('.')
    attribute = None
    if '{@' in names[-1]:
        names[-1], attribute = names[-1].split('{@', 1)
        attribute = attribute.removesuffix('}')
    item = root.find('/'.join(XMLNS + name for name in names))
    return None if item is None else item.get(attribute) if attribute else item.text


def execute_small_spl(rows, query):
    rows = deepcopy(rows)
    for segment in split_outside(query, '|'):
        command, _, body = segment.partition(' ')
        if command == 'search':
            rows = [row for row in rows if matches(row, body)]
        elif command == 'head':
            rows = rows[:int(body.removeprefix('limit='))]
        elif command == 'fields':
            if body != '*':
                names = shlex.split(body)
                assert names and all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) for name in names)
                rows = [{key:row[key] for key in names if key in row} for row in rows]
        elif command == 'table':
            if body != '*':rows = [{key: row[key] for key in body.split() if key in row} for row in rows]
        elif command == 'spath':
            options = dict(token.split('=', 1) for token in shlex.split(body))
            for row in rows:
                value = xml_path(row[options.get('input', '_raw')], options['path'])
                if value is not None:row[options['output']] = value
        elif command == 'eval':
            for assignment in split_outside(body, ','):
                target, value = assignment.split('=', 1)
                assert re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', target.strip())
                for row in rows:row[target.strip()] = expression(value, row)
        elif command == 'xpath':
            tokens = shlex.split(body)
            options = dict(token.split('=', 1) for token in tokens if token.startswith(('outfield=', 'field=')))
            paths = [token for token in tokens if not token.startswith(('outfield=', 'field='))]
            assert paths == [QUALIFIED_IMAGE_XPATH]
            for row in rows:
                root = ET.fromstring(row[options.get('field', '_raw')])
                values = [item.text for item in root.findall(XMLNS + 'EventData/' + XMLNS + 'Data')
                          if item.get('Name') == 'Image' and item.text]
                if values:row[options['outfield']] = values[0] if len(values) == 1 else values
        elif command == 'regex':
            item = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)=(".*")', body)
            assert item, 'Unsupported oracle regex command'
            field, regex = item.groups()
            rows = [row for row in rows if re.search(json.loads(regex), str(row.get(field, '')))]
        elif command == 'where':
            rows = [row for row in rows if (expression(body, row) if body.startswith('match(') else matches(row, body))]
        elif command == 'fieldsummary':
            rows = [{'field': key, 'count': sum(key in row for row in rows),
                     'distinct_count': len({str(row[key]) for row in rows if key in row}),
                     'sample_values': [str(row[key]) for row in rows[:3] if key in row]}
                    for key in sorted({key for row in rows for key in row})]
        elif command == 'stats':
            item = re.fullmatch(r'count(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?'
                               r'(?:\s+by\s+([A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)*))?', body, re.I)
            assert item, 'Unsupported independent oracle aggregate: ' + body
            if item.group(2):
                dimensions = item.group(2).split()
                groups = Counter(tuple(row[field] for field in dimensions)
                                 for row in rows if all(field in row for field in dimensions))
                rows = [{**dict(zip(dimensions, values)), item.group(1) or 'count':count}
                        for values,count in groups.items()]
            else:
                rows = [{item.group(1) or 'count':len(rows)}]
        else:
            raise AssertionError('Unsupported independent oracle SPL command: ' + command)
    return rows


class GenericNativeOracle(AbsoluteOracle):
    def __init__(self, *, irrelevant_sources=0, native_source='opaque_records_v4', unknown=False,
                 contradiction=False, empty_element=False, wrong_planner=False):
        super().__init__('documented_powershell_behavior', hours=1)
        self.index, self.native_source = 'fixture_archive', native_source
        self.wrong_planner = wrong_planner
        self.sources = [f'performance_snapshot_{i:03}' for i in range(irrelevant_sources)] + [native_source]
        process_rows = [{key: deepcopy(row[key]) for key in ('_raw', '_time', 'record_id', 'host') if key in row}
                        for row in self.records]
        for row in process_rows:
            row.update(index=self.index, sourcetype=native_source)
            if empty_element:
                row['_raw'] = row['_raw'].replace('<EventData>', '<EventData><Data Name="RuleName"></Data>', 1)
        network = network_record()
        network.update(_time='2026-10-23T12:30:00Z', index=self.index, sourcetype=native_source)
        networks = [{**network, 'record_id':f'network-before-process-{i}'} for i in range(50)]
        self.records = networks + process_rows
        if unknown:
            self.records = [{'_time':'2026-10-23T12:30:00Z', 'record_id':'opaque-one',
                             '_raw':'operation=Z9 result=Q3', 'index':self.index, 'sourcetype':native_source}]
        if contradiction:
            for row in self.records:row['EventID'] = '999'
        self.process_ids = [row['record_id'] for row in process_rows]
        self.question = ('Show up to 20 PowerShell process creation records in index=fixture_archive '
                         'from 2026-10-23T12:00:00Z inclusive to 2026-10-23T13:00:00Z exclusive.')
        profile = deepcopy(self.inputs.profile)
        profile.update(indexes=[{'index':self.index, 'sourcetypes':list(self.sources)}],
                       sourcetype_to_indexes={source:[self.index] for source in self.sources},
                       sourcetype_semantics={}, sourcetype_field_inventory={},
                       index_sourcetype_field_inventory={self.index:{}})
        for source in self.sources:
            native = source == native_source
            profile['sourcetype_semantics'][source] = {
                'description':'Native endpoint event records' if native else 'Process CPU and memory performance snapshots',
                'use_cases':['windows_process_creation'] if native else ['host_performance'],
                'field_aliases':{}, 'sources':['fixture:independent-producer-schema'], 'confidence':'high'}
            inventory = {'indexes':[self.index], 'fields':[{'field':field} for field in
                         (['_time','_raw','host'] if native else ['_time','_raw','host','cpu_pct','process_name'])]}
            profile['sourcetype_field_inventory'][source] = deepcopy(inventory)
            profile['index_sourcetype_field_inventory'][self.index][source] = deepcopy(inventory)
        self.inputs = replace(self.inputs, profile=profile)

    def model(self, **kwargs):
        if kwargs['call_role'].startswith('planner'):
            self.calls.append(deepcopy(kwargs))
            return {'selected_tool':'splunk_get_metadata' if self.wrong_planner else 'splunk_run_query', 'intent':'event_discovery',
                    'likely_indexes':[self.index], 'likely_sourcetypes':[],
                    'tool_args':{**self.bounds, 'row_limit':20}, 'confidence':0.7}
        if kwargs['call_role'] in {'writer', 'query_repair'}:
            raise AssertionError('This source-discovery test must not call a writer')
        if (kwargs.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis':
            self.calls.append(deepcopy(kwargs))
            return unit_interpretation(kwargs['user_payload'],
                'This returned record alone does not establish malicious intent.')
        if kwargs['call_role'] in {'analyst_reviewer','security_reviewer','peer_reviewer','peer_reviewer_2'}:
            self.calls.append(deepcopy(kwargs))
            # Provider review is advisory. Keep the actual compiled query;
            # inherited authentication-fixture revisions would change scope.
            return {'approved':True, 'confidence':0.8, 'issues':[], 'improvements':[]}
        return super().model(**kwargs)

    def discovery(self, args, **kwargs):
        if kwargs.get('intent') in {'semantic_candidate_probe', 'candidate_answer_search', 'selected_candidate_execution'}:
            return self.evaluate(args)
        self.probes.append(deepcopy(args))
        assert {key:epoch(args[key]) for key in self.bounds} == {key:epoch(value) for key,value in self.bounds.items()}
        rows = [row for row in self.records if epoch(args['earliest_time']) <= epoch(row['_time']) < epoch(args['latest_time'])]
        rows += [{'_time':'2026-10-23T12:30:00Z', 'index':self.index, 'sourcetype':source,
                  'cpu_pct':2, 'process_name':'powershell.exe', '_raw':'cpu_pct=2 process_name=powershell.exe'}
                 for source in self.sources if source != self.native_source]
        rows = execute_small_spl(rows, args['query'])
        cap = args.get('row_limit', 100)
        return {'structured':{'results':rows[:cap], 'total_rows':len(rows), 'truncated':len(rows)>cap}}

    def evaluate(self, args):
        assert {key:epoch(args[key]) for key in self.bounds} == {key:epoch(value) for key,value in self.bounds.items()}
        rows = execute_small_spl([row for row in self.records
            if epoch(args['earliest_time']) <= epoch(row['_time']) < epoch(args['latest_time'])], args['query'])
        original_ids = {row['_raw']:row['record_id'] for row in self.records}
        self.searches.append(deepcopy(args))
        self.returned_ids = [original_ids[row['_raw']] for row in rows if '_raw' in row]
        self.records_seen_by_final_search = deepcopy(rows)
        cap = args.get('row_limit', 100)
        return {'structured':{'results':rows[:cap], 'total_rows':len(rows), 'truncated':len(rows)>cap}}

    def discovery_state(self):
        state = {'question':self.question, 'request_time_bounds':deepcopy(self.bounds)}
        for node in (graph.ingest_question, graph.guardrail_check, graph.planner_node,
                     graph.field_bind_node, graph.field_discovery_node):
            state.update(node(state))
        return state


@pytest.fixture(autouse=True)
def private_receipts(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path/'semantic.json'))


def discover(scenario):
    with scenario.patched_services(), request_time_bounds(scenario.bounds):
        state = scenario.discovery_state()
        assert scenario.probes == [], 'All discovery transport must belong to incremental graph visits'
        assert discovery_enabled(state), 'A generic event request must use the same bounded discovery path'
        state.update(graph.field_strategy_node(state))
        cursor = state['discovery_state']
        assert graph.route_after_field_strategy(state) == 'discovery_step'
        for _ in range(12):
            before = len(scenario.probes)
            cursor, strategy, budget = discovery_step(state, json.loads(json.dumps(cursor)))
            assert len(scenario.probes) - before <= 1
            if cursor['done']:break
        assert cursor['done'], 'Discovery must terminate within its configured action allowance'
        assert len(scenario.probes) <= budget['limit'] - 1
        previous = len(scenario.probes)
        discovery_step(state, json.loads(json.dumps(cursor)))
        assert len(scenario.probes) == previous, 'Completed discovery must not redispatch'
        return state, strategy, budget


def test_hundred_irrelevant_sources_do_not_erase_ranked_native_source_identity():
    scenario = GenericNativeOracle(irrelevant_sources=101)
    state, strategy, budget = discover(scenario)
    sources = strategy.get('generic_source_bindings') or []
    assert sources, strategy.get('semantic_discovery_decisions')
    assert all(source['dataset'] == {'index':scenario.index, 'sourcetype':scenario.native_source} for source in sources)
    assert scenario.native_source in scenario.probes[0]['query']
    # Complementary discovery continues after the first validated source.
    # Weaker sources may be sampled but cannot displace or enter the answer.
    assert all(source['dataset']['sourcetype'] == scenario.native_source for source in sources)
    assert budget['used'] == len(scenario.probes)
    assert budget['remaining'] >= 1


@pytest.mark.parametrize('renamed', ['opaque_records_v4', 'renamed:transport:alpha'])
def test_initial_network_records_lead_to_documented_process_context_on_renamed_source(renamed):
    scenario = GenericNativeOracle(native_source=renamed)
    state, strategy, budget = discover(scenario)
    assert strategy.get('generic_source_bindings')
    assert len(scenario.probes) >= 2
    assert any('spath' in probe['query'] for probe in scenario.probes[1:])
    # Native source witnesses must not be presented as preexisting Splunk fields.
    assert not {'Image','EventID','CommandLine'} & set(strategy.get('source_field_inventory',{}).get('observed_fields',[]))


def test_natural_dataset_preface_does_not_erase_activity_entity_or_record_shape():
    scenario = GenericNativeOracle()
    scenario.question = scenario.question.replace(
        'Show up to', 'In the historical fixture_archive dataset, show up to', 1)
    state, strategy, budget = discover(scenario)
    assert strategy.get('generic_source_bindings')
    contract = state['analyst_requirement_contract']
    assert any(predicate.get('semantic_role') == 'process_name'
               and str(predicate.get('value', '')).casefold() == 'powershell'
               for predicate in contract.get('predicates', []))
    assert any(item.get('kind') == 'record_limit' and str(item.get('value')) == '20'
               for item in contract.get('required_literals', []))


@pytest.mark.parametrize('kwargs', [{'unknown':True}, {'contradiction':True}])
def test_unknown_schema_or_contradictory_xml_cannot_obtain_generic_source_proof(kwargs):
    scenario = GenericNativeOracle(**kwargs)
    state, strategy, budget = discover(scenario)
    assert not strategy.get('generic_source_bindings')
    assert strategy.get('semantic_discovery_decisions')
    assert not any(call['call_role'] in {'writer','query_repair'} for call in scenario.calls)


@pytest.mark.parametrize('empty_element,zero', [(False,False), (True,False), (True,True)])
def test_actual_graph_executes_only_current_requested_process_and_valid_zero(empty_element, zero):
    scenario = GenericNativeOracle(empty_element=empty_element)
    if zero:
        scenario.records = [row for row in scenario.records if row['record_id'] != 'process-powershell-observed']
    state = scenario.run(scenario.question)
    assert scenario.searches, state.get('validation_reason')
    assert scenario.returned_ids == ([] if zero else ['process-powershell-observed'])
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['rows_returned'] == (0 if zero else 1)
    assert len(scenario.probes) + len(scenario.searches) <= state['query_budget_output']['limit']
    if zero:
        assert state['output']['investigation']['analysis']['status'] == 'not_needed'
        assert state['output']['investigation']['attack']['supported'] == []
        assert not any((call.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis'
                       for call in scenario.calls)


@pytest.mark.parametrize('program,explicit_interpretation,record_noun', [
    ('PowerShell',False,True), ('PowerShell',True,True), ('notepad',True,True), ('PowerShell',False,False)])
def test_native_security_evidence_routes_to_actual_specialist_for_natural_and_explicit_requests(program, explicit_interpretation, record_noun):
    class RecordedSecurityOracle(GenericNativeOracle):
        def model(self, **kwargs):
            if (kwargs.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis':
                self.searches_before_security = len(self.searches)
            return super().model(**kwargs)

    scenario = RecordedSecurityOracle()
    question = scenario.question
    if not record_noun:
        question = question.replace('process creation records','process creation')
    expected = ['process-powershell-observed']
    if program == 'notepad':
        question = question.replace('PowerShell','notepad')
        for row in scenario.records:
            row['_raw'] = row['_raw'].replace('powershell.exe','notepad.exe')
        expected.append('process-notepad-observed')
    if explicit_interpretation:
        verb = 'assess' if program == 'notepad' else 'explain'
        question = question.rstrip('.') + ' and '+verb+' their security significance.'
    state = scenario.run(question)
    assert scenario.searches, state.get('validation_reason')
    assert scenario.returned_ids == expected
    assert state['output']['execution_status'] == 'complete'
    assert state['review_profile'] == 'security'
    envelope = state['output']['investigation']
    assert envelope['analysis']['status'] == 'complete'
    security_calls = [call for call in scenario.calls
                      if (call.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis']
    assert len(security_calls) == min(2, len(expected))
    assert len({call['context_manifest']['evidence_unit_id'] for call in security_calls}) == len(security_calls)
    assert security_calls[0]['call_role'] == 'security_reviewer'
    assert security_calls[0]['model'] == 'fixture-configured-security-specialist'
    assert scenario.searches_before_security >= 1
    facts = {fact['id'] for fact in envelope['evidence']['facts']}
    assert envelope['analysis']['interpretations']
    assert all(set(row['evidence_refs']) <= facts for row in envelope['analysis']['interpretations'])
    if program == 'notepad':
        assert envelope['attack']['supported'] == []


@pytest.mark.parametrize('variation', ['wrong_source_first', 'entity_beyond_context_sample',
                                      'empty_target_context', 'foreign_namespace', 'metadata_planner'])
def test_native_full_graph_uses_source_definition_independently_of_sample_presence_or_planner(variation):
    scenario = GenericNativeOracle(irrelevant_sources=101 if variation == 'wrong_source_first' else 0,
                                   wrong_planner=variation == 'metadata_planner')
    expected = ['process-powershell-observed']
    if variation == 'entity_beyond_context_sample':
        target = deepcopy(next(row for row in scenario.records if row['record_id'] == expected[0]))
        unrelated = []
        for number in range(25):
            row = deepcopy(target)
            row.update(record_id=f'other-process-before-target-{number}')
            row['_raw'] = row['_raw'].replace('powershell.exe', 'notepad.exe')
            unrelated.append(row)
        scenario.records = unrelated + scenario.records
        # Keep the initial native-family sample network-only; the subsequent
        # documented process-kind sample sees only unrelated programs.
        scenario.records.sort(key=lambda row:not row['record_id'].startswith('network-'))
    elif variation == 'empty_target_context':
        scenario.records = [row for row in scenario.records if row['record_id'].startswith('network-')]
        expected = []
    elif variation == 'foreign_namespace':
        for row in scenario.records:
            row['_raw'] = row['_raw'].replace('</EventData>',
                '<Data xmlns="urn:foreign:event" Name="Image">C:\\Foreign\\notepad.exe</Data></EventData>')
    state = scenario.run(scenario.question)
    assert scenario.searches, state.get('validation_reason')
    assert scenario.returned_ids == expected
    assert state['output']['execution_status'] == 'complete'
    assert len(scenario.probes) + len(scenario.searches) <= state['query_budget_output']['limit']
    assert all('performance_snapshot_' not in args['query'] for args in scenario.searches)
    assert not any(call['call_role'] in {'writer', 'query_repair'} for call in scenario.calls)
    if variation == 'entity_beyond_context_sample':
        context = next(args for args in scenario.probes if 'spath' in args['query'])
        observed = execute_small_spl(scenario.records, context['query'])
        assert observed and all('powershell.exe' not in row['_raw'] for row in observed)
    if variation == 'empty_target_context':
        assert state['field_strategy_output']['generic_source_bindings'][0]['context_rows_observed'] == 0


@pytest.mark.parametrize('program', ['notepad', 'wscript.exe'])
def test_native_process_identity_is_not_bound_to_the_original_example_name(program):
    scenario = GenericNativeOracle()
    executable = program if '.' in program else program+'.exe'
    for row in scenario.records:
        row['_raw'] = row['_raw'].replace('powershell.exe', executable)
    scenario.question = scenario.question.replace('PowerShell', program)
    state = scenario.run(scenario.question)
    assert scenario.searches, state.get('validation_reason')
    expected = ['process-powershell-observed']
    if program == 'notepad':expected.append('process-notepad-observed')
    assert scenario.returned_ids == expected
    assert state['output']['execution_status'] == 'complete'
    if program == 'notepad':
        assert state['output']['investigation']['attack']['supported'] == []


def test_native_rolling_hour_retains_request_duration_with_independent_transport_clock():
    scenario = GenericNativeOracle()
    scenario.bounds = {'earliest_time':'-1h', 'latest_time':'now'}
    scenario.question = ('Show up to 20 PowerShell process creation records '
                         'in index=fixture_archive in the last hour.')
    state = scenario.run(scenario.question)
    assert scenario.searches, state.get('validation_reason')
    assert scenario.returned_ids == ['process-powershell-observed']
    assert state['output']['execution_status'] == 'complete'
    for args in scenario.probes + scenario.searches:
        assert epoch(args['latest_time']) - epoch(args['earliest_time']) == 3600
        assert epoch(args['latest_time']) == ORACLE_NOW


@pytest.mark.parametrize('explicit_parent_interpretation', [False,True])
def test_selected_native_host_pivot_reenters_graph_with_parent_scope_and_evidence(explicit_parent_interpretation):
    from investigation_pivots import resolve_investigation_pivot
    from public_result_projection import project_public_result
    scenario = GenericNativeOracle()
    if explicit_parent_interpretation:
        scenario.question = scenario.question.rstrip('.') + ' and explain their security significance.'
    parent = project_public_result(scenario.run(scenario.question)['output'])
    selected = next(pivot for pivot in parent['investigation']['pivots']
                    if pivot['pivot_kind'] == 'inspect_entity' and pivot['target_field'] == 'host')
    # Selection resolves a saved public envelope, not a client-authored SPL.
    with scenario.patched_services():
        resolved = resolve_investigation_pivot(json.loads(json.dumps(parent)), selected['signature'])
    child = GenericNativeOracle()
    unrelated = deepcopy(next(row for row in child.records if row['record_id'] == 'process-powershell-observed'))
    unrelated.update(host='another-host', record_id='same-program-unselected-host')
    unrelated['_raw'] = unrelated['_raw'].replace('fixture-process-host', 'another-host')
    child.records.append(unrelated)
    result = child.run(resolved['question'], parent=resolved['parent_investigation'],
                       time_bounds=resolved['request_time_bounds'])
    assert child.searches, result.get('validation_reason')
    assert child.returned_ids == ['process-powershell-observed']
    public = project_public_result(result['output'])
    assert public['execution_status'] == 'complete'
    assert public['investigation']['analysis']['status'] == 'complete'
    assert any((call.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis'
               for call in child.calls)
    assert public['investigation']['evidence']['parent_packet_id'] == parent['investigation']['evidence']['packet_id']
    assert {key:epoch(public['query_args'][key]) for key in child.bounds} == {
        key:epoch(value) for key,value in child.bounds.items()}
    assert 'host="fixture-process-host"' in public['query_args']['query']
    assert len(child.searches) + len(child.probes) <= result['query_budget_output']['limit']


@pytest.mark.parametrize('time_in_question', [False, True])
def test_plain_scalar_count_uses_short_path_without_source_discovery_on_large_inventory(time_in_question):
    scenario = GenericNativeOracle(irrelevant_sources=101)
    scenario.question = 'Count all events in index=fixture_archive'
    if time_in_question:
        scenario.question += ' from 2026-10-23T12:00:00Z inclusive to 2026-10-23T13:00:00Z exclusive.'
    state = scenario.run(scenario.question)
    assert scenario.probes == []
    assert len(scenario.searches) == 1, state.get('validation_reason')
    assert state['output']['execution_status'] == 'complete'
    assert len(scenario.records_seen_by_final_search) == 1
    assert list(scenario.records_seen_by_final_search[0].values()) == [len(scenario.records)]
    assert not any(call['call_role'] in {'writer', 'query_repair'} for call in scenario.calls)


def test_grouped_host_count_preserves_all_sources_with_one_index_wide_field_probe():
    class GroupedHostOracle(GenericNativeOracle):
        def model(self, **kwargs):
            if kwargs['call_role'] in {'writer','query_repair'}:
                self.calls.append(deepcopy(kwargs))
                return {'selected_tool':'splunk_run_query', 'tool_args':deepcopy(self.args)}
            return super().model(**kwargs)

        def discovery(self, args, **kwargs):
            if kwargs.get('intent') in {'semantic_candidate_probe','candidate_answer_search','selected_candidate_execution'}:
                return self.evaluate(args)
            self.probes.append(deepcopy(args))
            assert {key:epoch(args[key]) for key in self.bounds} == {key:epoch(value) for key,value in self.bounds.items()}
            rows = execute_small_spl(self.records, args['query'])
            cap = args.get('row_limit',100)
            return {'structured':{'results':rows[:cap], 'total_rows':len(rows), 'truncated':len(rows)>cap}}

    scenario = GroupedHostOracle(irrelevant_sources=101)
    for number,source in enumerate(scenario.sources[:-1]):
        scenario.records.append({'record_id':f'performance-record-{number}',
            'index':scenario.index, 'sourcetype':source, 'host':f'performance-host-{number%2}',
            '_time':'2026-10-23T12:30:00Z', 'cpu_pct':number%100,
            '_raw':f'fixture-performance-record-{number}'})
    expected = dict(Counter(row['host'] for row in scenario.records))
    scenario.args = {**scenario.bounds, 'row_limit':100,
        'query':'search index="fixture_archive" | stats count as events by host'}
    state = scenario.run('Count events by host in index=fixture_archive')
    assert len(scenario.probes) == 1, state.get('validation_reason')
    assert 'fieldsummary' in scenario.probes[0]['query']
    assert 'index="fixture_archive"' in scenario.probes[0]['query']
    assert 'sourcetype=' not in scenario.probes[0]['query']
    assert len(scenario.searches) == 1, state.get('validation_reason')
    assert state['output']['execution_status'] == 'complete'
    assert {row['host']:row['events'] for row in scenario.records_seen_by_final_search} == expected
    assert sum(expected.values()) == len(scenario.records)


@pytest.mark.parametrize('variant', ['positive','zero','quoted_process_words','unknown_modifier'])
def test_explicit_raw_record_search_keeps_literal_semantics_and_rejects_unknown_modifiers(variant):
    class RawRecordOracle(GenericNativeOracle):
        def model(self, **kwargs):
            if kwargs['call_role'] in {'writer','query_repair'}:
                self.calls.append(deepcopy(kwargs))
                return {'selected_tool':'splunk_run_query', 'tool_args':deepcopy(self.args)}
            return super().model(**kwargs)

    scenario = RawRecordOracle()
    if variant in {'positive','unknown_modifier'}:
        for row in scenario.records:
            if row['record_id'] == 'process-powershell-observed':
                row['_raw'] = row['_raw'].replace('</EventData>',
                    '<Data Name="FixtureLabel">needle.exe</Data></EventData>')
    question = ('Show first 20 records containing "needle.exe" in index="fixture_archive" '
                'sourcetype="opaque_records_v4" and explain their security significance.')
    if variant == 'unknown_modifier':
        question = question.replace(' and explain', ' and only unsigned executables and explain')
    literal = 'PowerShell process creation' if variant == 'quoted_process_words' else 'needle.exe'
    question = question.replace('needle.exe',literal)
    scenario.args = {**scenario.bounds, 'row_limit':20,
        'query':'search index="fixture_archive" sourcetype="opaque_records_v4" '+json.dumps(literal)+' | head 20'}
    state = scenario.run(question)
    if variant == 'unknown_modifier':
        assert not scenario.searches
        assert state['output']['execution_status'] != 'complete'
    else:
        assert scenario.probes == [], 'An explicit raw literal does not need an inferred event meaning'
        assert len(scenario.searches) == 1, state.get('validation_reason')
        assert scenario.returned_ids == (['process-powershell-observed'] if variant == 'positive' else [])
        assert state['output']['execution_status'] == 'complete'
        if variant == 'quoted_process_words':
            assert not any(row.get('kind') == 'event_activity'
                           for row in state['analyst_requirement_contract']['required_literals'])


def test_native_compiler_attribution_does_not_claim_unrelated_writer_model():
    assert graph._actual_spl_generator_model('native_definition_compiler',
        [{'role':'writer', 'model':'unrelated'}]) == 'deterministic_native_definition_compiler'


def test_unknown_native_schema_stops_actual_graph_before_writer_or_answer_search():
    scenario = GenericNativeOracle(unknown=True)
    state = scenario.run(scenario.question)
    assert scenario.probes and not scenario.searches
    assert state['output']['execution_status'] != 'complete'
    assert state.get('semantic_clarification', {}).get('required') is not True
    assert not any(call['call_role'] in {'writer','query_repair'} for call in scenario.calls)


def test_nonprocess_generic_request_cannot_fall_into_unbounded_old_field_strategy():
    scenario = GenericNativeOracle(irrelevant_sources=101, unknown=True)
    scenario.question = ('Show application deployment restart records in index=fixture_archive '
                         'from 2026-10-23T12:00:00Z inclusive to 2026-10-23T13:00:00Z exclusive.')
    state = scenario.run(scenario.question)
    assert scenario.probes and not scenario.searches
    assert state['query_budget_output']['limit']
    assert len(scenario.probes) <= state['query_budget_output']['limit'] - 1
    assert state['output']['execution_status'] != 'complete'
    assert state.get('semantic_clarification', {}).get('required') is not True


@pytest.mark.parametrize('restriction', [
    'unsigned_before_scope', 'unsigned_after_time', 'parent_only', 'blocked_operation',
    'creation_and_termination', 'service_account', 'excluded_account',
    'negated_process', 'different_projection', 'additional_comparison', 'interpretation_then_unknown',
])
def test_native_compiler_cannot_discard_unproved_request_restrictions(restriction):
    scenario = GenericNativeOracle()
    question = scenario.question
    if restriction == 'unsigned_before_scope':
        question = question.replace(' in index=', ' and only unsigned executables in index=')
    elif restriction == 'unsigned_after_time':
        question = question.rstrip('.') + ' and only unsigned executables.'
    elif restriction == 'parent_only':
        question = question.replace('PowerShell process creation records',
                                    'process creation records whose parent is PowerShell')
    elif restriction == 'blocked_operation':
        question = question.replace('PowerShell process creation', 'blocked PowerShell process creation')
    elif restriction == 'creation_and_termination':
        question = question.replace('process creation records', 'process creation and termination records')
    elif restriction == 'service_account':
        question = question.replace(' from ', ' under a service account from ')
    elif restriction == 'excluded_account':
        question = question.replace(' from ', ' excluding the administrator account from ')
    elif restriction == 'negated_process':
        question = question.replace('PowerShell process creation records',
                                    'process creation records excluding PowerShell')
    elif restriction == 'different_projection':
        question = question.replace(' records in ', ' records showing only usernames in ')
    elif restriction == 'interpretation_then_unknown':
        question = question.rstrip('.') + ' and explain their security significance but only unsigned executables.'
    else:
        question = question.replace(' from ', ' and compare with process termination counts from ')
    state = scenario.run(question)
    assert not scenario.searches, 'Native lowering silently discarded requested restriction: '+restriction
    assert state['output']['execution_status'] != 'complete'
    assert len(scenario.probes) <= state['query_budget_output']['limit'] - 1


def native_args(state, strategy):
    bounds = state['analyst_requirement_contract']['time']
    return {'query':strategy['grounded_event_query'], 'earliest_time':bounds['earliest'],
            'latest_time':bounds['latest'], 'row_limit':20}


@pytest.mark.parametrize('mutation', ['dataset','time','event_kind','parent_image','definition','witness_dataset','row_limit'])
def test_native_query_proof_rejects_changed_scope_definition_or_identity(mutation):
    from native_event_discovery import native_event_query_proof
    scenario = GenericNativeOracle()
    state, strategy, budget = discover(scenario)
    args = native_args(state, strategy)
    contract = state['analyst_requirement_contract']
    assert native_event_query_proof(contract, args, strategy)
    if mutation == 'dataset':args['query'] = args['query'].replace('index="fixture_archive"', 'index="other_archive"', 1)
    elif mutation == 'time':args['latest_time'] = str(epoch(args['latest_time']) + 1)
    elif mutation == 'event_kind':args['query'] = args['query'].replace('legion_event_id="1"', 'legion_event_id="3"', 1)
    elif mutation == 'parent_image':args['query'] = args['query'].replace("@Name='Image'", "@Name='ParentImage'")
    elif mutation == 'definition':strategy['generic_source_bindings'][0]['definition_sha256'] = 'forged'
    elif mutation == 'witness_dataset':strategy['generic_source_bindings'][0]['native_witness_rows'][0]['index'] = 'other_archive'
    else:args['row_limit'] = 21
    assert not native_event_query_proof(contract, args, strategy)


@pytest.mark.parametrize('mutation', ['event_kind','extracted_path','parent_not_current'])
def test_returned_native_records_must_match_event_kind_extraction_and_current_entity(mutation):
    from native_event_discovery import validate_native_event_result
    scenario = GenericNativeOracle()
    state, strategy, budget = discover(scenario)
    args = native_args(state, strategy)
    data = scenario.evaluate(args)
    assert len(data['structured']['results']) == 1
    row = data['structured']['results'][0]
    if mutation == 'event_kind':row['_raw'] = row['_raw'].replace('<EventID>1</EventID>', '<EventID>3</EventID>')
    elif mutation == 'extracted_path':row['legion_process_path'] = 'powershell.exe -NoProfile'
    else:
        image = r'C:\Windows\System32\cmd.exe'
        row['_raw'] = re.sub(r'(<Data Name="Image">)[^<]*(</Data>)', lambda m:m[1]+image+m[2], row['_raw'])
        row['_raw'] = re.sub(r'(<Data Name="ParentImage">)[^<]*(</Data>)', lambda m:m[1]+'powershell.exe'+m[2], row['_raw'])
        row['legion_process_path'] = image
    with pytest.raises(ValueError, match='native_result_'):
        validate_native_event_result(state['analyst_requirement_contract'], args, strategy, data)
