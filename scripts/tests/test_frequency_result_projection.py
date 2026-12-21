"""An aggregate search receipt owns the ranking; discovery owns source coverage."""
import hashlib

from scripts.public_result_projection import project_public_result


def frequency_result():
    query = 'search index=example | stats count AS events BY event_id | sort 0 -events +event_id | head 5'
    bounds = {'earliest_time': '1000000000', 'latest_time': '1000003600'}
    return {
        'question': 'What were the most common Windows event IDs?',
        'supported': True, 'execution_status': 'complete', 'results_complete': True,
        'selected_tool': 'splunk_run_query', 'query_args': {'query': query, **bounds},
        'rows_returned': 2, 'total_rows': 2,
        'spl_results_preview': [{'event_id': '31', 'events': '9'}, {'event_id': '10', 'events': '7'}],
        'actual_mcp_dispatches': {'calls': [{'tool': 'splunk_run_query', 'graph_node': 'run_tool',
            'purpose': 'candidate_answer_search', 'query_sha256': hashlib.sha256(query.encode()).hexdigest(),
            'operation_id': 'answer-1', 'response_received': True, 'status': 'completed', **bounds}]},
        'event_frequency': {'requirement': {'dimension': 'event_id', 'limit': 5},
            'verified_sources': [{'dataset': {'index': 'example', 'sourcetype': 'events'},
                'field': 'EventCode', 'status': 'verified', 'private_witness': 'SECRET-WITNESS'}],
            'coverage': [{'dataset': {'index': 'unknown', 'sourcetype': 'other'},
                          'status': 'unverified', 'reason': 'missing_binding'}],
            'complete_within_observed_scope': False}
    }


def test_grouped_frequency_shows_receipted_counts_checked_sources_and_gaps():
    public = project_public_result(frequency_result())
    assert public['execution_reproduction']['status'] == 'available'
    assert '31 (9)' in public['summary'] and '10 (7)' in public['summary']
    assert public['summary'].index('31 (9)') < public['summary'].index('10 (7)')
    for label in ('example/events', 'unknown/other', 'EventCode'):
        assert label in public['summary']
    assert 'SECRET-WITNESS' not in str(public)
    assert project_public_result(public)['summary'] == public['summary']


def test_frequency_probe_alone_never_presents_ranking_or_searched_sources():
    result = frequency_result()
    result['actual_mcp_dispatches']['calls'][0].update(purpose='field_probe', graph_node='field_strategy')
    public = project_public_result(result)
    assert public['execution_reproduction']['status'] == 'unavailable'
    assert '31 (9)' not in public['summary']
    assert 'example/events' not in public['summary']
    assert 'receipt' in public['summary'].lower()


def test_completed_empty_frequency_names_the_verified_population():
    result = frequency_result()
    result.update(spl_results_preview=[], rows_returned=0, total_rows=0)
    public = project_public_result(result)
    assert 'no Windows event ID groups' in public['summary']
    assert 'example/events' in public['summary'] and 'unknown/other' in public['summary']
    result.update(results_complete=False, execution_status='incomplete')
    assert 'no Windows event ID groups' not in project_public_result(result)['summary']
