#!/usr/bin/env python3
"""Review public contract extensions before a versioned, hash-bound migration.

Does not alter evaluation logic, plans, SPL, scoring or protected splits. Unknown
changes are refused. Historical input copies and a per-case audit are mandatory.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

MIGRATION_VERSION = 'population-authority-public-1'

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def review_contract(question, old, new):
    """Independent comparison: never call the requirement extractor here."""
    findings=[]; improvements=[]
    legacy=copy.deepcopy(new); authority=legacy.pop('population_authority',None)
    if not isinstance(authority,dict):
        return {'approved':False,'findings':['authority_missing']}
    required_keys={'version','question_sha256','predicates','policy','scalar_population_complete','unresolved_population_terms'}
    if set(authority)!=required_keys or authority.get('version')!='1.0' or authority.get('policy')!='closed_population':findings.append('authority_schema_or_policy')
    if authority.get('question_sha256')!=hashlib.sha256(question.encode()).hexdigest():findings.append('question_fingerprint')
    # This migration handles complex public scenarios conservatively. It cannot
    # certify a new claim of complete scalar population or discard ambiguity.
    if authority.get('scalar_population_complete') is not False or authority.get('unresolved_population_terms')!=[]:findings.append('completeness_requires_review')
    expected=[]
    locks=old.get('dataset_locks',{})
    for field,key in [('index','indexes'),('sourcetype','sourcetypes')]:
        for value in locks.get(key,[]):
            # Legacy lock must itself have literal question evidence. Slash
            # dataset notation is accepted only with both named components.
            literal=re.search(r'\b'+field+r'\s*(?:=\s*)?["\']?'+re.escape(value)+r'(?=["\'\s,;.?!]|$)',question,re.I)
            paired=any(f'{i}/{st}' in question for i in locks.get('indexes',[]) for st in locks.get('sourcetypes',[]) if value in (i,st))
            if not literal and not paired:findings.append('dataset_lock_without_literal_evidence:'+field+':'+value)
            expected.append({'field':field,'operator':'=','value':value,'authority':'USER_EXPLICIT'})
    # Review literal predicate spans separately from the runtime authority
    # builder. This intentionally does not authorize semantic alias inference.
    for match in re.finditer(r'''\b([A-Za-z_][\w.:-]*)\s*(<=|>=|!=|=|<|>)\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;()]+)''',question):
        field,operator,value=match.groups()
        value=value[1:-1] if value[:1] in ('"',"'") else value.rstrip('.?!')
        expected.append({'field':field,'operator':operator,'value':value,'authority':'USER_EXPLICIT'})
    expected=list({digest(p):p for p in expected}.values())
    if authority.get('predicates')!=expected:findings.append('predicate_extension_not_literal_question_scope')
    old_measures=old.get('measures',[]);new_measures=legacy.get('measures',[])
    if len(old_measures)!=len(new_measures):findings.append('measure_count_changed')
    else:
        for number,(before,after) in enumerate(zip(old_measures,new_measures)):
            if before==after:continue
            source_key='semantic_role' if 'semantic_role' in after else 'field'
            field=after.get(source_key,'')
            stripped=dict(after);stripped.pop(source_key,None)
            if ('field' in before or 'semantic_role' in before or stripped!=before or before.get('function')!='dc' or
                not re.fullmatch(r'[A-Za-z_][\w.:-]*',field) or
                not re.search(r'\b(?:distinct|unique)\s+'+re.escape(field)+r'\s+(?:cardinality|values?)\b',question,re.I)):
                findings.append('measure_change_not_independently_proven:'+str(number))
            else:
                improvements.append({'measure_index':number,'function':'dc',source_key:field,'evidence':'explicit distinct/unique field cardinality in original question'})
                legacy['measures'][number]=copy.deepcopy(before)
    if legacy!=old:findings.append('other_legacy_semantic_change')
    return {'approved':not findings,'classification':'INTENTIONAL_SEMANTIC_CORRECTION' if improvements else 'SCHEMA_SNAPSHOT_MIGRATION',
            'findings':findings,'measure_improvements':improvements,'legacy_fields_preserved':legacy==old,
            'old_contract_sha256':digest(old),'new_contract_sha256':digest(new),
            'authority_predicates':authority.get('predicates'),
            'question_sha256':hashlib.sha256(question.encode()).hexdigest()}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=Path('benchmarks/scenario_splits/generated'))
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    from analyst_requirements import build_analyst_requirement_contract
    args.out.mkdir(parents=True,exist_ok=True)
    reports=[];pending=[]
    for split in ('train','dev'):
        path=args.source/(split+'.json');raw=path.read_bytes();payload=json.loads(raw)
        if payload.get('split')!=split:raise ValueError('public_split_required')
        if 'intent_authority_migration' in payload:raise ValueError('already_migrated_use_historical_input_for_audit')
        migrated=copy.deepcopy(payload);cases=[]
        for row,result in zip(payload['scenarios'],migrated['scenarios']):
            old=row['analyst_requirement_contract'];new=build_analyst_requirement_contract(row['question']).to_dict()
            review=review_contract(row['question'],old,new)
            review.update({'id':row.get('scenario_id',row.get('id')),'question':row['question']})
            cases.append(review);result['analyst_requirement_contract']=new
        record={'split':split,'input_sha256':hashlib.sha256(raw).hexdigest(),'total':len(cases),'approved':sum(r['approved'] for r in cases),'cases':cases}
        migrated['intent_authority_migration']={'version':MIGRATION_VERSION,'source_sha256':record['input_sha256'],'review_sha256':digest(cases),'changes':'contract authority extension and independently reviewed distinct field additions only'}
        reports.append(record);pending.append((path,raw,migrated))
    report={'version':MIGRATION_VERSION,'changes_scoring':False,'splits':reports}
    (args.out/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    if args.apply:
        if any(r['approved']!=r['total'] for r in reports):raise SystemExit('migration_refused:unproven_cases')
        for path,raw,migrated in pending:
            history=args.out/(path.stem+'.before.json')
            if history.exists() and history.read_bytes()!=raw:raise SystemExit('historical_input_collision')
            history.write_bytes(raw)
        for path,raw,migrated in pending:
            if path.read_bytes()!=raw:raise SystemExit('input_changed_since_review')
            path.write_text(json.dumps(migrated,indent=2,sort_keys=True)+'\n')
    print(json.dumps({r['split']:{'total':r['total'],'approved':r['approved'],'rejected':[c for c in r['cases'] if not c['approved']]} for r in reports},indent=2))

if __name__=='__main__':main()
