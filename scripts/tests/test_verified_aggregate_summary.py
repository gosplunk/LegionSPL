"""Original-contract/result authority must outlive a persuasive false narrative."""
import copy
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as mm
from analyst_requirements import build_analyst_requirement_contract
from spl_summary_authority import verified_aggregate_summary_eligibility


def state(*, rows=None, question='Count events by host in index=foo. Return exactly these columns: host count.'):
    contract=build_analyst_requirement_contract(question).to_dict()
    rows=[{'host':'alpha','count':'17'},{'host':'beta','count':'8'}] if rows is None else rows
    return {'question':question,'supported':True,'validation_ok':True,
        'final_plan':{'selected_tool':'splunk_run_query','tool_args':{'query':'search index=foo | stats count by host','earliest_time':'1','latest_time':'2','row_limit':100}},
        'analyst_requirement_contract':contract,
        'requirement_validation_output':{'passed':True,'captured':copy.deepcopy(contract),'failures':[]},
        'semantic_disposition_output':{'disposition':'execute','candidate_execution_allowed':True},
        'semantic_coverage_output':{'live_evidence':{'passed':True,'accepted':True,'rejected':False}},
        'splunk_data':{'structured':{'results':rows,'total_rows':len(rows)}},
        'runtime_routing_output':{'decisions':{'summary':{'required':True,'summary_mode':'analyst_model','reason_code':'ANALYST_SUMMARY_MODEL_REQUIRED'},'evidence_review':{'required':True}}}}

FALSE_BULLETS='- There are seventeen unique identities.\n- No Windows results were returned.\n- The activity proves an intrusion.\n- The parser passed every check.\n- The query found every matching event.'

def summarize(current, proposal=FALSE_BULLETS, profile='operational'):
    with patch.object(mm,'_summarize_with_timeout',return_value=proposal) as call,patch.object(mm,'_topology_settings',return_value={'final_summary':True}),patch.object(mm,'_review_profile_for_state',return_value=profile):
        out=mm.summarize_node(current)['output']
    return out,call.call_count


def test_persuasively_formatted_wrong_narrative_cannot_replace_verified_values():
    assert mm._is_summary_quality_ok(FALSE_BULLETS)==(True,'summary_quality_ok')
    for proposal in (FALSE_BULLETS,'There are seventeen unique identities, and this proves intrusion.'):
        out,calls=summarize(state(),proposal)
        assert calls==0
        assert 'host=alpha, count=17' in out['summary'] and 'host=beta, count=8' in out['summary']
        assert 'intrusion' not in out['summary'] and 'parser' not in out['summary']
        assert out['summary_quality_reason']=='verified_aggregate_factual_summary'
        assert out['summary_fallback_used'] is False and 'summary_attempt' not in out
        assert out['runtime_routing']['decisions']['summary']['disposition']=='skipped_optional'
        assert out['runtime_routing']['decisions']['summary']['model_called'] is False
        assert out['runtime_routing']['decisions']['evidence_review']['required'] is True
        summary_logs=[x for x in out['stage_logs'] if x.get('stage')=='summary']
        assert summary_logs and not summary_logs[-1].get('model')


def test_unknown_failed_or_mismatched_authority_does_not_enable_factual_route():
    for mutate in [
        lambda x:x['requirement_validation_output'].update(passed=False),
        lambda x:x.update(question='Another original request'),
        lambda x:x.update(semantic_coverage_output=[]),
        lambda x:x['requirement_validation_output'].pop('passed'),
        lambda x:x['requirement_validation_output']['captured'].update(required_outputs=['wrong']),
        lambda x:x['semantic_disposition_output'].update(candidate_execution_allowed=False),
        lambda x:x['semantic_disposition_output'].update(unproven_warnings=['unknown']),
        lambda x:x['semantic_coverage_output']['live_evidence'].update(accepted=False),
        lambda x:x['semantic_coverage_output']['live_evidence'].pop('passed'),
        lambda x:x['splunk_data']['structured']['results'][0].update(unexpected='value'),
    ]:
        current=state();mutate(current);out,_=summarize(current)
        assert out['factual_summary_eligibility']['eligible'] is False


def test_incomplete_and_error_never_become_supported_factual_answers():
    for change in ({'truncated':True},{'error':'failed'},{'status_code':400}):
        current=state();current['splunk_data']['structured'].update(change);out,calls=summarize(current)
        assert not out['factual_summary_eligibility']['eligible']
        assert not out['supported'] and calls==0


def test_complete_zero_scalar_and_empty_rows_remain_different():
    scalar=state(rows=[{'events':'0'}],question='Count events in index=foo.')
    scalar['final_plan']['tool_args']['query']='search index=foo | stats count as events'
    out,calls=summarize(scalar)
    assert calls==0 and 'events=0' in out['summary']
    empty=state(rows=[]);out,calls=summarize(empty)
    assert calls==0 and 'zero event count has not been established' in out['summary']


def test_explicit_security_and_nonaggregate_requests_keep_existing_summary_path():
    for question,profile in [('Count suspicious events by host in index=foo. Return exactly these columns: host count.','operational'),('List events in index=foo.','operational')]:
        out,calls=summarize(state(question=question),profile=profile)
        assert not out['factual_summary_eligibility']['eligible'] and calls==1


def test_count_distinct_and_nonnull_measures_are_not_changed_by_presentation():
    for question,query,rows in [
        ('Count distinct destination IP values grouped by Protocol in index=foo. Return exactly these columns: Protocol destinations.','search index=foo | stats dc(DestinationIp) as destinations by Protocol',[{'Protocol':'tcp','destinations':'212'},{'Protocol':'udp','destinations':'210'}]),
        ('Count events by host in index=foo. Return exactly these columns: host count.','search index=foo | stats count by host',[{'host':'a','count':'17'}]),
        ('Count non-null SourceIp values grouped by Protocol in index=foo. Return exactly these columns: Protocol present_sources.','search index=foo | stats count(SourceIp) as present_sources by Protocol',[{'Protocol':'tcp','present_sources':'9'}]),
    ]:
        current=state(question=question,rows=rows);current['final_plan']['tool_args']['query']=query
        out,calls=summarize(current)
        assert calls==0 and out['generated_spl']==query and out['spl_results_preview']==rows
        assert out['query_args']==current['final_plan']['tool_args']


def test_missing_result_rows_is_ineligible():
    out,_=summarize(state());out.pop('spl_results_preview')
    assert verified_aggregate_summary_eligibility(out)==(False,'result_rows_required')


def test_complete_ranked_materialization_preserves_prefix_and_original_provenance():
    current=state(question="In index=foo count events by host. Return the top 2 hosts ordered by count descending. Return exactly these columns: host count.")
    current['final_plan']['ranked_result_materialization']={'requested_limit':2,'original_query':'search index=foo | stats count by host | sort - count','materialized_query':'search index=foo | stats count by host | sort - count | head 2'}
    current['final_plan']['tool_args']['query']=current['final_plan']['ranked_result_materialization']['materialized_query']
    out,calls=summarize(current)
    assert calls==0 and out['requested_answer_complete'] is True
    assert out['ranked_result_materialization']==current['final_plan']['ranked_result_materialization']
    assert 'All `2` requested ranked rows' in out['summary']
    current['splunk_data']['structured']['truncated']=True
    out,calls=summarize(current)
    assert calls==0 and out['factual_summary_eligibility']['eligible'] is False
    assert out['requested_answer_complete'] is False


def test_advisory_security_profile_does_not_override_descriptive_original_request():
    current=state();current['runtime_routing_output']['decisions']['security_review']={'required':True}
    out,calls=summarize(current,profile='security')
    assert calls==0 and out['factual_summary_eligibility']['eligible'] is True
    assert out['runtime_routing']['decisions']['security_review']['required'] is True
    assert out['runtime_routing']['decisions']['evidence_review']['required'] is True


def test_nonsecurity_interpretation_requests_are_not_summarized_away():
    for request in ('explain why these counts differ','interpret the results','recommend next steps','assess whether the trend is normal','identify causes','forecast the next day'):
        current=state(question='Count events by host in index=foo and '+request+'.')
        out,calls=summarize(current)
        assert calls==1 and out['factual_summary_eligibility']['eligible'] is False
    current=state();current['analyst_requirement_contract']['population_authority']['unresolved_population_terms']=['unhandled additional requirement']
    current['requirement_validation_output']['captured']=copy.deepcopy(current['analyst_requirement_contract'])
    out,calls=summarize(current)
    assert calls==1 and out['factual_summary_eligibility']['reason']=='unresolved_original_request_requirements'


def test_real_ingest_validation_capture_to_summary_uses_full_wire_contract_identity():
    from analyst_requirements import evaluate_candidate_requirements
    from spl_summary_authority import contracts_wire_identical
    question=('Using only index=foo, count events grouped by HostName. '
              'Return exactly these columns: HostName count. Use the absolute time window '
              'from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.')
    current=mm.ingest_question({'question':question})
    args={'query':'search index=foo | stats count by HostName',
          'earliest_time':'2026-09-28T14:00:00Z','latest_time':'2026-09-29T14:00:00Z','row_limit':100}
    report=evaluate_candidate_requirements(current['analyst_requirement_contract'],args)
    assert report['passed'] is True
    assert isinstance(current['analyst_requirement_contract']['dataset_locks']['indexes'],list)
    assert isinstance(report['captured']['dataset_locks']['indexes'],tuple)
    assert current['analyst_requirement_contract'] != report['captured']
    assert contracts_wire_identical(current['analyst_requirement_contract'],report['captured'])
    current.update(supported=True,validation_ok=True,final_plan={'selected_tool':'splunk_run_query','tool_args':args},
        requirement_validation_output=report,semantic_disposition_output=report['semantic_disposition'],
        semantic_coverage_output={'live_evidence':{'passed':True,'accepted':True,'rejected':False}},
        splunk_data={'structured':{'results':[{'HostName':'alpha','count':'17'}],'total_rows':1}})
    out,calls=summarize(current)
    assert calls==0 and out['summary_quality_reason']=='verified_aggregate_factual_summary'
    assert 'HostName=alpha' in out['summary'] and 'count=17' in out['summary']
    # A real producer-generated contract with any changed constraint must fail.
    for mutate in (
        lambda c:c['dataset_locks'].update(indexes=('other',)),
        lambda c:c['time'].update(latest='2026-09-30T14:00:00Z'),
        lambda c:c['measures'][0].update(function='distinct_count'),
        lambda c:c.update(required_outputs=['hostname','count']),
        lambda c:c['population_authority'].update(question_sha256='wrong'),
    ):
        changed=copy.deepcopy(current);mutate(changed['requirement_validation_output']['captured'])
        out,_=summarize(changed)
        assert out['factual_summary_eligibility']=={'eligible':False,'reason':'original_contract_validation_required'}


def test_wire_identity_rejects_scalar_coercion_missing_extra_reordered_and_malformed_values():
    from spl_summary_authority import contracts_wire_identical
    assert contracts_wire_identical({'a':[(1,'Case')]},{'a':[[1,'Case']]})
    for left,right in [({'a':True},{'a':1}),({'a':1},{'a':1.0}),({'a':'1'},{'a':1}),
                       ({'a':['x','y']},{'a':['y','x']}),({'a':1},{'a':1,'extra':None}),
                       ({'a':'Case'},{'a':'case'}),({'a':None},{}),
                       ({1:'x'},{'1':'x'}),({'a':float('nan')},{'a':float('nan')}),
                       ({'a':set()},{'a':set()}),({'a':object()},{'a':object()})]:
        assert not contracts_wire_identical(left,right)
    cyclic={};cyclic['self']=cyclic
    assert not contracts_wire_identical(cyclic,cyclic)


def test_verified_original_aggregate_outranks_advisory_metadata_summary_profile():
    from analyst_requirements import evaluate_candidate_requirements
    question=('Using only index=foo, count events grouped by HostName. '
              'Return exactly these columns: HostName count. Use the absolute time window '
              'from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.')
    current=mm.ingest_question({'question':question})
    args={'query':'search index=foo | stats count by HostName',
          'earliest_time':'2026-09-28T14:00:00Z','latest_time':'2026-09-29T14:00:00Z','row_limit':100}
    report=evaluate_candidate_requirements(current['analyst_requirement_contract'],args)
    assert report['passed']
    current.update(supported=True,validation_ok=True,final_plan={'selected_tool':'splunk_run_query','tool_args':args},
        requirement_validation_output=report,semantic_disposition_output=report['semantic_disposition'],
        semantic_coverage_output={'live_evidence':{'passed':True,'accepted':True,'rejected':False}},
        splunk_data={'structured':{'results':[{'HostName':'alpha','count':'17'}],'total_rows':1}})
    out,calls=summarize(current,profile='metadata')
    assert calls==0 and out['factual_summary_eligibility']['eligible']
    assert out['summary_quality_reason']=='verified_aggregate_factual_summary'
    assert '`HostName=alpha`' in out['summary'] and '`count=17`' in out['summary']
    assert out['generated_spl']==args['query']
    # Neither metadata-only inventory nor an interpretive request becomes an
    # eligible descriptive aggregate merely because the profile says metadata.
    metadata=state(question='List available indexes.')
    metadata['final_plan']={'selected_tool':'splunk_get_indexes','tool_args':{}}
    for other in (metadata,state(question='Count events by host in index=foo and explain why counts differ.')):
        result,called=summarize(other,profile='metadata')
        assert not result['factual_summary_eligibility']['eligible']
        assert result['summary_quality_reason']=='metadata_profile_deterministic_summary'
        assert called==0


def test_forged_ranked_materialization_cannot_claim_an_unrequested_prefix_complete():
    current=state()
    current['final_plan']['ranked_result_materialization']={'requested_limit':2}
    current['final_plan']['tool_args']['query']+=' | sort -count | head 2'
    out,_=summarize(current)
    assert out['requested_answer_complete'] is False
    assert 'INTENT_SCOPE_UNPROVEN:head' in out['analytical_completion']['failures']
