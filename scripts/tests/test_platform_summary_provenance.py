"""Platform tags are observed output data, not per-branch result counts."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as mm


def test_aggregate_dropped_platform_does_not_claim_zero_windows_results():
    coverage=mm._derive_platform_coverage({'tool_args':{'query':'index=windows_sysmon | stats count by DestinationPort'}},[{'DestinationPort':'443','count':'5113'},{'DestinationPort':'80','count':'7'}])
    branch=coverage['branch_status'][0]
    assert branch['platform']=='windows' and branch['queried'] is True
    assert branch['rows_returned'] is None and branch['row_count_status']=='not_measured_per_branch'
    assert branch['platform_tagged_rows']==0


def test_observed_platform_tag_counts_remain_available_without_branch_attribution():
    coverage=mm._derive_platform_coverage({'tool_args':{'query':'index=windows_sysmon | eval platform="windows"'}},[{'platform':'windows'},{'platform':'windows'}])
    assert coverage['branch_status'][0]['platform_tagged_rows']==2
    assert coverage['branch_status'][0]['rows_returned'] is None


def test_non_authentication_cross_platform_summary_never_invents_event_type_or_time():
    coverage=mm._derive_platform_coverage({'tool_args':{'query':'index=linux_process | eval platform="linux" | append [search index=windows_sysmon | eval platform="windows"]'}},[{'platform':'linux','process':'example'}])
    text=mm._enforce_platform_coverage_in_summary('- Process records were returned.',coverage)
    assert 'both Linux and Windows sources' in text
    assert 'no Windows platform tags' in text
    assert 'does not establish' in text
    for invented in ('failed-login','logon failures','last 24 hours','authentication logs','no matching Windows'):
        assert invented not in text


def test_empty_unknown_platform_stays_unknown():
    coverage=mm._derive_platform_coverage({'tool_args':{'query':'index=botsv3 | stats count'}},[])
    assert coverage['branch_status'][0]['rows_returned'] is None
    assert coverage['branch_status'][0]['queried'] is False


def test_old_unproven_zero_phrase_does_not_suppress_factual_tag_caveat():
    coverage={'query_platforms':['linux','windows'],'row_platforms':['linux']}
    text=mm._enforce_platform_coverage_in_summary('- Windows was queried but returned no matching records.',coverage)
    assert 'displayed rows contain Linux platform tags and no Windows platform tags' in text
    assert 'does not establish that the Windows query branch returned zero results' in text
    assert mm._enforce_platform_coverage_in_summary(text,coverage)==text


def test_actual_coverage_javascript_preserves_unknown_and_tagged_count_provenance():
    import json, subprocess
    from scripts.tests.test_web_ui_pivots import wus
    html = wus._investigation_page_html({'role': 'analyst'})
    assert 'LegionInvestigationView?.renderCoverage' in html
    cases=[]
    query='search index=windows_sysmon | stats count by DestinationPort'
    for rows,summary in [([{'DestinationPort':'443','count':'5113'}],'No Windows platform tags are available.'),([], 'Filtered aggregate returned no rows.'),([{'platform':'windows','count':'9'}],'Observed tagged data.')]:
        coverage=mm._derive_platform_coverage({'tool_args':{'query':query}},rows)
        cases.append({'rows_returned':len(rows),'execution_status':'complete','summary':summary,'platform_coverage':coverage})
    root = Path(__file__).resolve().parents[2]
    harness = r"""
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const root=process.argv[1],dir=path.join(root,'scripts/tests');
const prefix=fs.readFileSync(path.join(dir,'test_investigation_trail.cjs'),'utf8').split('const elements=')[0];
const Element=new Function('require','__dirname',prefix+';return Element;')(require,dir);
const window={document:{createElement:tag=>new Element(tag)}};
vm.runInNewContext(fs.readFileSync(path.join(root,'assets/legion/investigation-view.js'),'utf8'),{window,URL});
const observed=JSON.parse(process.argv[2]).map(result=>{const host=new Element();window.LegionInvestigationView.renderCoverage(host,result);return host.textContent;});
process.stdout.write(JSON.stringify(observed));
"""
    proc=subprocess.run(['node','-e',harness,str(root),json.dumps(cases)],text=True,capture_output=True,timeout=10)
    assert proc.returncode==0,proc.stderr
    observed=json.loads(proc.stdout)
    for item in observed:
        assert 'branch row count unknown' in item.lower()
        assert 'windows: no rows' not in item.lower()
        assert 'returned no matching evidence' not in item
    assert '0 platform-tagged row(s) observed' in observed[0]
    assert '1 platform-tagged row(s) observed' in observed[2]
    assert 'The result set is empty; this does not establish per-platform branch counts or absence of source events.' in observed[1]


def test_verified_platforms_follow_renamed_source_bindings_in_quoted_union():
    from unittest.mock import patch
    from native_authentication_evidence import interpret
    from test_source_selection_generalization import windows_event
    windows = interpret([windows_event('proof', 4624)], {'index':'opaque_a','sourcetype':'custom_a'}, '-1h', 'now')
    linux = {'dataset': {'index':'opaque_b','sourcetype':'custom_b'}, 'binding': {
        'binding_kind':'documented_value_map', 'evidence':[{'definition_id':'linux_audit_user_auth'}]}}
    plan = {'tool_args': {'query':'search (index="opaque_a" sourcetype="custom_a" EventCode="4625") OR (index="opaque_b" sourcetype="custom_b" type="USER_AUTH" res="failed")'}}
    result = mm._derive_platform_coverage(plan, [], source_bindings=[windows, linux])
    assert result['query_platforms'] == ['linux','windows']
    assert result['cross_platform_query'] is True
    assert len(result['branch_status']) == 2
    assert all(row['rows_returned'] is None for row in result['branch_status'])
    # A familiar physical name without verified native meaning grants nothing.
    result = mm._derive_platform_coverage({'tool_args':{'query':'index="linux" sourcetype="linux_audit"'}}, [],
        source_bindings=[{'dataset':{'index':'linux','sourcetype':'linux_audit'}}])
    assert result['query_platforms'] == []
    # A verified source outside the actual plan is not represented as searched.
    result = mm._derive_platform_coverage({'tool_args':{'query':'index="opaque_a" sourcetype="custom_a"'}}, [], source_bindings=[windows, linux])
    assert result['query_platforms'] == ['windows']
