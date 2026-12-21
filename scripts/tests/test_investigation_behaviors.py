"""Independent native event fixtures; reported execution is not maliciousness."""
from copy import deepcopy
from unittest.mock import patch
from xml.sax.saxutils import escape,quoteattr

import pytest

from investigation_behaviors import build_attack_context, WINDOWS_EVENT_NAMESPACE
from investigation_evidence import build_evidence_packet

IMAGE=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
COMMAND='"'+IMAGE+'" -NoProfile -Command Get-Date'


def native(image=IMAGE,command=COMMAND,*,event_id='1',channel='Microsoft-Windows-Sysmon/Operational',provider='Microsoft-Windows-Sysmon'):
    return ('<Event xmlns='+quoteattr(WINDOWS_EVENT_NAMESPACE)+'><System><Provider Name='+quoteattr(provider)+'/>'
        '<EventID>'+escape(event_id)+'</EventID><Channel>'+escape(channel)+'</Channel></System>'
        '<EventData><Data Name="Image">'+escape(image)+'</Data><Data Name="CommandLine">'+escape(command)+
        '</Data><Data Name="User">FIXTURE\\administrator</Data></EventData></Event>')


def packet(rows=None,*,status='complete'):
    result={'query_args':{'query':'search index=unfamiliar sourcetype=renamed','earliest_time':'-1h','latest_time':'now'},
        'selected_tool':'splunk_run_query','execution_status':status,'supported':True,
        'results_complete':status=='complete','requested_answer_complete':status=='complete',
        'rows_returned':len(rows or []),'spl_results_preview':rows or [],'investigation_id':'fixture-investigation',
        'coverage_authority':{'datasets':[{'index':'unfamiliar','sourcetype':'renamed'}]}}
    return build_evidence_packet('Inspect returned process evidence.',result)


def context(fields=None,**kwargs):
    return build_attack_context(packet([{'_raw':native(),**(fields or {})}],**kwargs),{})


def model_candidate(packet,**changes):
    return {'status':'complete','attack_candidates':[{
        'technique_id':'T1059.001','evidence_refs':[packet['facts'][1]['id']],
        'rationale':'This might be PowerShell activity.',
        'missing_evidence':['The authorized purpose is unknown.'],
        'alternatives':['Routine administrator automation.'],**changes}]}


def test_benign_native_powershell_is_supported_behavior_without_malicious_verdict():
    evidence=packet([{'_raw':native(),'Image':IMAGE,'CommandLine':COMMAND,'EventID':'1',
                      'Channel':'Microsoft-Windows-Sysmon/Operational'}])
    snapshot=deepcopy(evidence)
    result=build_attack_context(evidence,{})
    assert result['status']=='available' and len(result['supported'])==1
    item=result['supported'][0]
    assert item['technique_id']=='T1059.001' and item['name']=='PowerShell'
    assert item['support_level']=='supported' and item['evidence_refs']==[evidence['facts'][1]['id']]
    assert item['missing_evidence'] and item['alternatives']
    assert 'not malicious' in item['rationale']
    assert 'purpose' in ' '.join(item['missing_evidence']).lower()
    assert item['source_definition']['catalog']=='data/windows_event_codes/catalog.yaml'
    assert item['source_definition']['catalog_provenance']['source_kind']=='packaged'
    assert len(item['source_definition']['catalog_provenance']['selected_sha256'])==64
    assert item['source_definition']['sources'][0].startswith('https://learn.microsoft.com/')
    assert result['dataset']['release']=='20.0' and result['dataset']['source_sha256']
    assert evidence==snapshot


@pytest.mark.parametrize('image,command',[
    (r'C:\Program Files\PowerShell\7\pwsh.exe','pwsh.exe -File inventory.ps1'),
    (r'C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE','powershell -NoProfile -Command Get-Date'),
])
def test_actual_native_powershell_executable_variants(image,command):
    result=build_attack_context(packet([{'_raw':native(image,command)}]),{})
    assert len(result['supported'])==1


@pytest.mark.parametrize('row',[
    {'_raw':native(r'C:\Windows\System32\notepad.exe','notepad.exe powershell.exe')},
    {'_raw':native(r'C:\Temp\powershell.exe.txt','powershell.exe.txt')},
    {'_raw':native(r'C:\Windows\System32\cmd.exe','cmd.exe /c powershell.exe')},
    {'_raw':'message="PowerShell process creation observed"','Image':IMAGE,'CommandLine':COMMAND,'EventID':'1'},
    {'Image':IMAGE,'CommandLine':COMMAND,'EventID':'1','Channel':'Microsoft-Windows-Sysmon/Operational'},
    {'_raw':native().replace('EventID>1','EventID>3')},
    {'_raw':native(channel='Security')},
    {'_raw':native(provider='Microsoft-Windows-Security-Auditing')},
    {'_raw':native(command='notepad.exe "powershell.exe"')},
    {'_raw':native(command='')},
    {'_raw':native().replace('<System>','<System><EventID>1</EventID>')},
    {'_raw':native().replace('</EventData>','<Data Name="Image">C:\\notepad.exe</Data></EventData>')},
    {'_raw':native().replace(' xmlns="'+WINDOWS_EVENT_NAMESPACE+'"','')},
    {'_raw':'<!DOCTYPE Event [<!ENTITY x "powershell.exe">]>'+native()},
])
def test_names_mentions_or_unverified_native_structure_never_support_mapping(row):
    result=build_attack_context(packet([row]),{})
    assert not result['supported'] and result['rejected']


@pytest.mark.parametrize('fields',[
    {'Image':r'C:\Windows\System32\notepad.exe'},
    {'CommandLine':'notepad.exe'},
    {'EventCode':4625},
    {'Channel':'Security'},
    {'ProviderName':'another-provider'},
    {'Image':[IMAGE]},
    {'image':'other value'},
])
def test_extracted_fields_cannot_override_contradictory_native_record(fields):
    result=context(fields)
    assert not result['supported']
    assert any(row['reason']=='native_event_extraction_contradiction' for row in result['rejected'])


def test_multiple_actual_powershell_records_retain_exact_record_fact_refs():
    evidence=packet([{'_raw':native()},{'_raw':native()},{'_raw':native(r'C:\Windows\notepad.exe','notepad.exe')}])
    result=build_attack_context(evidence,{})
    expected=[fact['id'] for fact in evidence['facts'] if fact['kind']=='record'][:2]
    assert result['supported'][0]['evidence_refs']==expected
    assert len(set(expected))==2


def test_changing_record_without_changing_its_fact_cannot_support_behavior():
    evidence=packet([{'_raw':native()}])
    evidence['records'][0]['fields']['_raw']=native(r'C:\Windows\notepad.exe','notepad.exe')
    result=build_attack_context(evidence,{})
    assert not result['supported'] and result['rejected'][0]['reason']=='record_fact_binding_invalid'


def test_model_candidates_stay_candidates_even_when_they_agree_with_a_supported_rule():
    evidence=packet([{'_raw':native()}]);analysis=model_candidate(evidence)
    result=build_attack_context(evidence,analysis)
    assert len(result['supported'])==1 and len(result['candidates'])==1
    candidate=result['candidates'][0]
    assert candidate['support_level']=='candidate' and candidate['validated'] is False
    assert candidate['confidence']=='low'
    assert candidate['missing_evidence']==analysis['attack_candidates'][0]['missing_evidence']
    assert candidate['alternatives']==analysis['attack_candidates'][0]['alternatives']


@pytest.mark.parametrize('changes',[
    {'technique_id':'T0000'}, {'evidence_refs':['invented']}, {'evidence_refs':['record-fake']},
])
def test_unsupported_model_ids_or_refs_are_not_candidates(changes):
    evidence=packet([{'_raw':native()}]);result=build_attack_context(evidence,model_candidate(evidence,**changes))
    assert not result['candidates'] and result['rejected']
    assert result['supported'] # A rejected model claim does not erase verified record facts.


def test_model_bruteforce_proposal_from_auth_record_is_never_supported():
    evidence=packet([{'_raw':'type=USER_AUTH res=failed','type':'USER_AUTH','res':'failed'}])
    result=build_attack_context(evidence,model_candidate(evidence,technique_id='T1110'))
    assert not result['supported']
    assert not result['candidates']
    assert {'technique_id':'T1110', 'reason':'cited_records_do_not_establish_technique'} in result['rejected']


def test_unvalidated_analysis_is_not_silently_accepted():
    evidence=packet([{'_raw':native()}]);analysis=model_candidate(evidence);analysis['status']='invalid'
    assert not build_attack_context(evidence,analysis)['candidates']


@pytest.mark.parametrize('status',['not_executed','error','incomplete'])
def test_noncomplete_execution_has_no_supported_or_candidate_mapping(status):
    evidence=packet([{'_raw':native()}],status=status)
    result=build_attack_context(evidence,model_candidate(evidence) if evidence['records'] else {})
    assert result['status']=='not_applicable' and not result['supported'] and not result['candidates']


def test_zero_and_missing_catalog_are_nonfatal_distinct_states():
    assert build_attack_context(packet([]),{})['status']=='not_applicable'
    evidence=packet([{'_raw':native()}])
    with patch('investigation_behaviors.load_attack_catalog',return_value={'status':'missing','techniques':{},'tactics':{}}):
        result=build_attack_context(evidence,{})
    assert result['status']=='unavailable' and not result['supported']
    assert result['dataset']['status']=='missing'


def test_record_fact_cannot_be_replaced_by_query_or_foreign_record_references():
    evidence=packet([{'_raw':native()}])
    evidence['records'][0]['source_refs']=['a-different-query']
    result=build_attack_context(evidence,{})
    assert not result['supported'] and result['rejected'][0]['reason']=='record_fact_binding_invalid'


def test_duplicate_record_fact_ids_are_not_ambiguous_supported_refs():
    evidence=packet([{'_raw':native()},{'_raw':native()}])
    evidence['facts'][2]['id']=evidence['facts'][1]['id']
    result=build_attack_context(evidence,{})
    assert result['reason']=='evidence_packet_invalid' and not result['supported']
