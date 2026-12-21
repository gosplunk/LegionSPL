"""Trusted coverage consumption. Models/RAG cannot supply this module's inputs."""
from __future__ import annotations
from dataclasses import dataclass, replace, asdict
from datetime import datetime, timezone
from typing import Any
import hashlib
import json
import re
import math
from urllib.parse import urlsplit
from environment_coverage_authority import TrustedCoverageRegistry, CoverageCompleteness, CoverageDataset
from semantic_coverage_concepts import RUNTIME_CONCEPTS, profile_revision, discover_concept_candidates

@dataclass(frozen=True)
class CoverageRuntimeInputs:
    environment_id: str
    profile: dict
    registry: TrustedCoverageRegistry
    review_records: tuple
    registry_status: str = 'loaded'

def environment_identity(endpoint):
    parsed=urlsplit(endpoint)
    if not parsed.hostname or parsed.scheme not in {'http','https'}:return ''
    # Credentials, URL query and fragment are never identity or telemetry.
    canonical=f'{parsed.scheme.lower()}://{parsed.hostname.lower()}:{parsed.port or (443 if parsed.scheme=="https" else 80)}{parsed.path.rstrip("/")}'
    return 'splunk-endpoint-sha256:'+hashlib.sha256(canonical.encode()).hexdigest()

def _runtime_inputs():
    from coverage_registry_store import load_reviewed_registry
    from environment_profile import load_environment_profile
    from runtime_config import get_splunk_mcp_url
    loaded=load_reviewed_registry()
    return CoverageRuntimeInputs(environment_identity(get_splunk_mcp_url()),load_environment_profile(),loaded.registry,loaded.records,loaded.status)

def _record_dict(record):
    return asdict(record) if hasattr(record,'__dataclass_fields__') else record if isinstance(record,dict) else {}


def _current_dataset_scope(contract, inputs, discovery, *, candidate_limit=None):
    """Reapply the same current configuration filter at every trust boundary."""
    from investigation_discovery import permitted_candidates
    discovery={**discovery, 'source_context':dict(contract.coverage_request).get('source_context',''),
               'source_qualifier':dict(contract.coverage_request).get('qualifier','')}
    scoped=permitted_candidates('', {'environment_id':inputs.environment_id, 'discovery':discovery},
        profile=inputs.profile, explicit={'indexes':list(contract.dataset_locks.indexes),
                                         'sourcetypes':list(contract.dataset_locks.sourcetypes)},
        candidate_limit=candidate_limit)
    # Re-filtering a retained list cannot recover previously unlisted sources.
    if discovery.get('candidates_truncated') is True:
        scoped['candidates_truncated']=True
        prior_count=discovery.get('truncated_candidate_count')
        current_count=scoped.get('truncated_candidate_count')
        scoped['truncated_candidate_count']=(max(prior_count,current_count)
            if type(prior_count) is int and type(current_count) is int else None)
    return scoped


def _resolve_reviewed_coverage(contract):
    request=dict(contract.coverage_request)
    if not request:return None
    concept=request.get('concept_id','')
    proof={'version':'1.0','concept_id':concept,'status':'UNKNOWN','authorized':False,'reason':'coverage_not_reviewed','datasets':[]}
    def denied(reason):
        proof['reason']=reason
        names=[r['dataset']['index']+'/'+r['dataset']['sourcetype'] for r in proof.get('discovery',{}).get('candidates',[])[:8]]
        prefix=('I found relevant candidates in '+', '.join(names)+', but this environment has not established that ') if names else 'This environment has not established that '
        proof['clarification']=prefix+'the reviewed datasets represent the whole requested concept. Specify a dataset for a scoped investigation or ask a local administrator to review coverage.'
        return {'proof':proof,'effective_contract':contract,'datasets':()}
    if concept not in RUNTIME_CONCEPTS:return denied('concept_not_enabled')
    if request.get('operation')=='clarify_measure':return denied('requested_measure_ambiguous')
    # A reviewed union establishes datasets, never failure/success semantics.
    # For occurrence searches the immutable authentication predicate is proved
    # separately by the existing scoped field strategy and final execution gate.
    scoped_auth_occurrence = (
        concept == 'AUTHENTICATION_ACTIVITY'
        and request.get('operation') == 'find'
        and request.get('qualifier') in {'failed', 'successful'}
        and any(p.required and p.semantic_role == 'authentication_outcome'
                and p.operator == 'eq'
                and p.value == ('failure' if request['qualifier'] == 'failed' else 'success')
                for p in contract.predicates)
    )
    if request.get('qualifier') and not scoped_auth_occurrence:return denied('per_dataset_qualifier_semantics_unproven')
    try:inputs=_runtime_inputs()
    except (OSError,ValueError,TypeError):return denied('coverage_trust_or_environment_unavailable')
    profile=inputs.profile
    if not isinstance(profile,dict) or not isinstance(profile.get('indexes'),list):return denied('profile_inventory_invalid')
    if any(not isinstance(i,dict) or not isinstance(i.get('sourcetypes'),list) for i in profile['indexes']):return denied('profile_inventory_invalid')
    try:revision=profile_revision(profile)
    except (ValueError,TypeError):return denied('profile_revision_invalid')
    proof.update(environment_id=inputs.environment_id,profile_revision=revision,registry_status=inputs.registry_status)
    proof['discovery']=discover_concept_candidates(profile,concept)
    try:
        stamp=datetime.fromisoformat(str(profile.get('timestamp_utc','')).replace('Z','+00:00'))
        age=(datetime.now(timezone.utc)-stamp).total_seconds()
    except (ValueError,TypeError):return denied('profile_freshness_unknown')
    if not 0 <= age <= 3600:return denied('profile_stale_or_future')
    inventory={(str(i.get('index','')),str(st)) for i in profile.get('indexes',[]) if isinstance(i,dict) for st in i.get('sourcetypes',[]) if isinstance(st,str)}
    eligible=[]
    for cert in inputs.registry.reviewed_claims:
        if cert.concept!=concept or cert.environment_id!=inputs.environment_id or cert.profile_revision!=proof['profile_revision']:continue
        if cert.completeness is not CoverageCompleteness.COMPLETE:
            proof['status']=cert.completeness.value.upper();continue
        decision=inputs.registry.prove_exact_coverage(cert,concept=concept,environment_id=inputs.environment_id,profile_revision=proof['profile_revision'],datasets=cert.datasets)
        if not decision.proven:continue
        record=next((_record_dict(r) for r in inputs.review_records if getattr(r,'certificate',None)==cert or isinstance(r,dict) and r.get('certificate')==cert),{})
        if record.get('population_semantics')!='exact_dataset_union':continue
        try:
            expires=datetime.fromisoformat(str(record['expires_at']).replace('Z','+00:00'))
            reviewed=datetime.fromisoformat(str(record['reviewed_at']).replace('Z','+00:00'))
            if not reviewed<=datetime.now(timezone.utc)<expires:continue
        except (KeyError,TypeError,ValueError):continue
        if any(d.datamodel or d.source or not d.sourcetype or (d.index,d.sourcetype) not in inventory for d in cert.datasets):continue
        eligible.append((cert,record))
    if len(eligible)!=1:return denied('coverage_missing_stale_or_ambiguous')
    cert,record=eligible[0]
    # Explicit user dataset constraints intersect the reviewed union. They
    # never expand to siblings just because siblings share a concept.
    locks=[p for p in contract.population_authority.predicates if p.field.casefold() in {'index','sourcetype','source'}]
    if any(p.operator!='=' for p in locks):return denied('explicit_dataset_operator_unproven')
    by_field={field:{p.value for p in locks if p.field.casefold()==field} for field in {'index','sourcetype','source'}}
    selected=tuple(d for d in cert.datasets if all(not values or getattr(d,field) in values for field,values in by_field.items()))
    if not selected:return denied('explicit_scope_not_in_certificate')
    # A completeness review is not permission to silently select synthetic
    # sources. Never shrink a reviewed union to make current policy pass.
    scoped=_current_dataset_scope(contract,inputs,{
        'candidates':[{'dataset':asdict(d),'evidence':[]} for d in selected],
        'earliest_time':contract.time.earliest,'latest_time':contract.time.latest})
    proof['dataset_provenance']=[{'dataset':row['dataset'],**row['dataset_provenance']}
                                for row in scoped.get('candidates',[])]
    proof['excluded_datasets']=scoped.get('excluded_candidates',[])
    if scoped.get('scope_error'):
        result=denied('dataset_scope_configuration_invalid')
        proof['clarification']='The configured dataset provenance policy could not be verified. Ask the connection administrator to repair its manifest or connection binding.'
        return result
    if {(r['dataset']['index'],r['dataset']['sourcetype']) for r in scoped['candidates']}!={(d.index,d.sourcetype) for d in selected}:
        result=denied('dataset_scope_not_permitted')
        proof['clarification']='The reviewed datasets include sources outside the current permitted dataset scope. Select the intended laboratory dataset explicitly, or ask the connection administrator to resolve its provenance classification.'
        return result
    from intent_scope import ScopePredicate
    rows=[p for p in contract.population_authority.predicates if p.field.casefold() not in {'index','sourcetype','source'}]
    for d in selected:
        rows.extend(ScopePredicate(field,'=',getattr(d,field),'COVERAGE_CERTIFICATE:'+cert.claim_id+':'+cert.version) for field in ('index','sourcetype','source') if getattr(d,field))
    authority=replace(contract.population_authority,predicates=tuple(dict.fromkeys(rows)),unresolved_population_terms=(),scalar_population_complete=request.get('operation')=='count' and not request.get('qualifier'))
    effective=replace(contract,population_authority=authority)
    proof.update(status='COMPLETE',authorized=True,reason='reviewed_exact_union_intersected_with_explicit_scope',certificate_id=cert.claim_id,certificate_version=cert.version,certificate_union=[asdict(d) for d in cert.datasets],explicit_dataset_constraints=[asdict(p) for p in locks],datasets=[asdict(d) for d in selected],review_provenance={'issuer':cert.issuer,'origin':cert.origin.value,'evidence_reference':cert.evidence_reference,'reviewed_at':record['reviewed_at'],'expires_at':record['expires_at'],'population_semantics':'exact_dataset_union','proposal_sha256':record.get('proposal_sha256'),'reviewer_uid':record.get('reviewer_uid')},freshness='current_profile_revision_and_unexpired_review')
    return {'proof':proof,'effective_contract':effective,'datasets':selected}


def _scope_rows(discovery):
    """Candidate names constrain discovery; they never prove event meaning."""
    rows=[]
    for row in discovery.get('candidates', []) if isinstance(discovery, dict) else []:
        raw=row.get('dataset', {}) if isinstance(row, dict) else {}
        if not isinstance(raw, dict) or not raw.get('index') or not raw.get('sourcetype'):
            continue
        try:dataset=CoverageDataset(index=raw['index'], sourcetype=raw['sourcetype'])
        except (ValueError,TypeError):continue
        if dataset not in rows:rows.append(dataset)
    return tuple(rows[:64])


def _phase_result(contract, reason, *, phase, **details):
    request=dict(contract.coverage_request)
    proof={'version':'1.1','concept_id':request.get('concept_id',''), 'phase':phase,
           'status':'UNKNOWN','authorized':False,'final_allowed':False,
           'planning_allowed':False,'can_probe':False,'metadata_discovery_allowed':False,
           'completeness_proven':False,'reason':reason,'datasets':[], **details}
    return {'proof':proof,'effective_contract':contract,'datasets':()}


def _planning_coverage(contract, *, discovery=None, access_allowed=None, policy_allowed=True):
    request=dict(contract.coverage_request)
    result=_phase_result(contract, 'coverage_discovery_required', phase='planning')
    proof=result['proof']
    if policy_allowed is not True:
        proof['reason']='coverage_policy_denied';return result
    if access_allowed is False:
        proof['reason']='coverage_access_denied';return result
    if request.get('concept_id') not in RUNTIME_CONCEPTS:
        proof['reason']='concept_not_enabled';return result
    if request.get('operation')=='clarify_measure':
        proof['reason']='requested_measure_ambiguous';return result
    if not contract.time.supported or not contract.time.earliest or not contract.time.latest:
        proof['reason']='request_time_unresolved';return result
    # A scoped event probe must retain the original finite request interval.
    if contract.time.earliest in {'0','-inf'}:
        proof['reason']='bounded_discovery_time_required';return result
    try:inputs=_runtime_inputs()
    except (OSError,ValueError,TypeError):
        proof['reason']='discovery_environment_unavailable';return result
    profile=inputs.profile
    if not isinstance(profile, dict) or not isinstance(profile.get('indexes'), list):
        proof['reason']='profile_inventory_invalid';return result
    if (any(not isinstance(row,dict) or not isinstance(row.get('sourcetypes'),list) for row in profile['indexes'])
            or any(profile.get(key) is not None and not isinstance(profile.get(key),dict)
                   for key in ('sourcetype_semantics','sourcetype_field_inventory'))):
        proof['reason']='profile_inventory_invalid';return result
    try:revision=profile_revision(profile)
    except (ValueError,TypeError):
        proof['reason']='profile_revision_invalid';return result
    supplied=discovery is not None
    if not supplied:
        # Apply access/scope and relevance before retaining the bounded list.
        # Inventory order must not hide operational candidates behind test data.
        from investigation_discovery import permitted_candidates
        raw=discover_concept_candidates(profile, request['concept_id'], limit=None)
        discovery=permitted_candidates('', {'environment_id':inputs.environment_id,
            'discovery':{**raw,'earliest_time':contract.time.earliest,'latest_time':contract.time.latest,
                         'source_context':request.get('source_context',''), 'source_qualifier':request.get('qualifier','')}},
            profile=profile, explicit={'indexes':list(contract.dataset_locks.indexes),
                                      'sourcetypes':list(contract.dataset_locks.sourcetypes)})
    if not isinstance(discovery, dict):
        proof['reason']='discovery_evidence_invalid';return result
    if not isinstance(discovery.get('candidates', []),list):
        proof['reason']='discovery_evidence_invalid';return result
    if supplied:
        # Prior successful discovery does not pin old scope policy. Reload
        # provenance before consuming its candidate names for final authority.
        discovery=_current_dataset_scope(contract,inputs,discovery)
    if discovery.get('scope_error'):
        proof.update(reason='dataset_scope_configuration_invalid',discovery=discovery,
                     environment_id=inputs.environment_id,profile_revision=revision)
        return result
    candidates=_scope_rows(discovery)
    scoped={**discovery, 'concept_id':request['concept_id'], 'environment_id':inputs.environment_id,
            'profile_revision':revision,
            'question_sha256':contract.population_authority.question_sha256,
            'earliest_time':contract.time.earliest,'latest_time':contract.time.latest,
            'candidates':[row for row in discovery.get('candidates', []) if isinstance(row, dict)
                          and isinstance(row.get('dataset'), dict)
                          and any(row['dataset'].get('index')==d.index and row['dataset'].get('sourcetype')==d.sourcetype for d in candidates)],
            'authority':False,'completeness_inferred':False}
    proof.update(planning_allowed=True, can_probe=bool(candidates), metadata_discovery_allowed=True,
                 reason='bounded_discovery_candidates' if candidates else 'metadata_discovery_required',
                 environment_id=inputs.environment_id,profile_revision=revision,
                 registry_status=inputs.registry_status,discovery=scoped,
                 probe_datasets=[asdict(d) for d in candidates],
                 access_status='verified' if access_allowed is True else 'enforced_by_existing_mcp_transport',
                 limitations=['Candidate relevance is not event meaning or complete environment coverage.',
                              'Existing read-only policy, access checks, request time and probe budgets still apply.'])
    return result


def verified_source_authentication_bindings(strategy, *, contract=None, outcome=None):
    """Validate server-owned source receipts without merging unlike aliases.

    This validates the receipt boundary, not telemetry meaning. Only the
    registered/live verifier or structured-label evidence producer creates it.
    """
    from question_intelligence import spl_time_values_equivalent
    from spl_field_strategy import _safe_field_identifier, validate_recent_authentication_source
    raw=strategy.get('source_bindings') if isinstance(strategy,dict) else None
    if raw is None:return []
    if not isinstance(raw,list) or not raw or len(raw)>4:
        raise ValueError('request_scoped_source_bindings_invalid')
    normalized=[]
    seen=set()
    def predicate_valid(item):
        if not isinstance(item,dict) or not _safe_field_identifier(item.get('field','')):
            return False
        value=item.get('value')
        values=value if item.get('operator')=='in' and isinstance(value,list) else [value] if item.get('operator')=='eq' else []
        return bool(values) and all(type(v) in {str,int,float} and v!=''
                                   and (not isinstance(v,str) or not any(char in v for char in '*?'))
                                   and (type(v) is not float or math.isfinite(v)) for v in values)
    for row in raw:
        if not isinstance(row,dict) or not isinstance(row.get('dataset'),dict):
            raise ValueError('request_scoped_source_bindings_invalid')
        dataset=CoverageDataset(index=row['dataset'].get('index',''),sourcetype=row['dataset'].get('sourcetype',''))
        if not dataset.sourcetype or dataset in seen:raise ValueError('request_scoped_domains_invalid')
        seen.add(dataset)
        binding=row.get('binding')
        platform = str(dict(contract.coverage_request).get('source_context') or '').casefold() if contract else ''
        if platform in {'linux', 'windows', 'macos'}:
            from source_selection import verified_platform
            if verified_platform(row) != platform:
                raise ValueError('explicit_platform_semantics_unverified')
        if (not isinstance(binding,dict) or binding.get('semantic_role')!='authentication_outcome'
                or binding.get('binding_status')!='verified' or binding.get('evidence_level') not in {'live_verified','recent_verified'}
                or not isinstance(binding.get('mapping_fingerprint'),str) or not binding['mapping_fingerprint']):
            raise ValueError('request_scoped_semantics_unverified')
        if binding.get('evidence_level')=='recent_verified':
            try:recent_valid=validate_recent_authentication_source(row,profile=_runtime_inputs().profile)
            except (OSError,TypeError,ValueError):recent_valid=False
            if not recent_valid:raise ValueError('request_scoped_recent_semantics_expired_or_inapplicable')
        scope=binding.get('scope') or {}
        domains=scope.get('domains') if isinstance(scope,dict) else None
        if (not isinstance(domains,list) or len(domains)!=1 or not isinstance(domains[0],dict)
                or domains[0].get('index')!=dataset.index or domains[0].get('sourcetype')!=dataset.sourcetype):
            raise ValueError('request_scoped_domains_invalid')
        if (not scope.get('earliest') or not scope.get('latest') or contract is not None and not (
                spl_time_values_equivalent(scope['earliest'],contract.time.earliest)
                and spl_time_values_equivalent(scope['latest'],contract.time.latest))):
            raise ValueError('request_scoped_time_mismatch')
        projection=binding.get('predicate_projection') or {}
        outcomes=[outcome] if outcome else list(projection) if isinstance(projection,dict) else []
        if not outcomes or not isinstance(projection,dict) or any(
                key not in {'failure','success'} or not predicate_valid(projection.get(key))
                or projection[key]['field'] not in binding.get('trusted_fields',[]) for key in outcomes):
            raise ValueError('request_scoped_outcome_projection_missing')
        context=row.get('context_predicates',[])
        if not isinstance(context,list) or any(not predicate_valid(item) for item in context):
            raise ValueError('request_scoped_context_projection_invalid')
        if (len({item['field'].casefold() for item in context})!=len(context)
                or any(item['field'].casefold() in {projection[key]['field'].casefold() for key in outcomes} for item in context)):
            raise ValueError('request_scoped_context_projection_invalid')
        if binding.get('binding_kind')=='request_local_value_map':
            if not context or not any(isinstance(item,dict)
                    and item.get('kind')=='live_structured_label_conjunction'
                    and item.get('receipt_sha256')==binding['mapping_fingerprint'] for item in binding.get('evidence',[])):
                raise ValueError('request_scoped_context_projection_invalid')
        if binding.get('binding_kind') == 'native_event_field_map':
            from native_authentication_evidence import validate
            if not validate(row):
                raise ValueError('request_scoped_native_schema_invalid')
        if binding.get('binding_kind')=='documented_value_map':
            from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
            from environment_profile import KNOWN_EVENT_FORMAT_SEMANTICS
            support=binding.get('semantic_support') or {}
            if (not context or not isinstance(support,dict)
                    or support.get('kind')!='documented_event_format'
                    or any(support.get(key) is not True for key in (
                        'format_identified','authentication_meaning_supported','failure_predicate_supported'))
                    or support.get('definition_fingerprint')!=AUTHENTICATION_DEFINITION_FINGERPRINT
                    or support.get('applicability_fingerprint')!=binding['mapping_fingerprint']
                    or re.fullmatch(r'[0-9a-f]{64}',binding['mapping_fingerprint']) is None):
                raise ValueError('request_scoped_documented_semantics_invalid')
            evidence=binding.get('evidence')
            def matches_definition(item):
                definition=KNOWN_EVENT_FORMAT_SEMANTICS.get(item.get('definition_id'))
                if not isinstance(definition,dict):return False
                basis = support.get('applicability_basis')
                if (basis not in {'shared_native_schema', 'target_record_schema'}
                        or item.get('applicability_basis') != basis):
                    return False
                if basis == 'target_record_schema' and binding.get('evidence_level') == 'live_verified':
                    applicable = (binding.get('sample_stats') or {}).get('applicable_records')
                    if type(applicable) is not int or not 0 < applicable <= 200:return False
                if support.get('applicability_basis') == 'shared_native_schema':
                    receipt = item.get('applicability_receipt')
                    stats = binding.get('sample_stats') or {}
                    schema = definition.get('family_schema') or {}
                    if (schema.get('version') != support.get('family_schema_version')
                            or not schema.get('version') or not isinstance(receipt,dict)
                            or receipt.get('applicability_basis') != 'shared_native_schema'
                            or receipt.get('dataset') != row['dataset']
                            or receipt.get('earliest') != scope['earliest'] or receipt.get('latest') != scope['latest']
                            or receipt.get('context_predicates') != context
                            or receipt.get('predicate_projection') != projection
                            or receipt.get('definition_fingerprint') != support['definition_fingerprint']
                            or receipt.get('definition_id') != item.get('definition_id')
                            or type(stats.get('family_schema_records')) is not int
                            or type(stats.get('sampled_records')) is not int
                            or not 0 < stats['family_schema_records'] <= stats['sampled_records'] <= 200
                            or stats.get('applicable_records') != 0
                            or not isinstance(receipt.get('sample_row_sha256'),list)
                            or not receipt['sample_row_sha256']
                            or any(not isinstance(value,str) or not re.fullmatch(r'[0-9a-f]{64}',value)
                                   for value in receipt['sample_row_sha256'])
                            or hashlib.sha256(json.dumps(receipt,sort_keys=True).encode()).hexdigest() != binding['mapping_fingerprint']):
                        return False
                spec=definition.get('outcome',{})
                expected={meaning:{'field':spec['field'],'operator':'eq' if len(values)==1 else 'in',
                                   'value':values[0] if len(values)==1 else values}
                          for meaning,values in spec.get('values',{}).items()}
                return (item.get('definition_version')==definition.get('version')
                        and item.get('provenance')==definition.get('sources') and projection==expected
                        and context==[{'field':definition['context']['field'],'operator':'eq',
                                       'value':definition['context']['value']}])
            if not isinstance(evidence,list) or not any(isinstance(item,dict)
                    and item.get('kind')=='documented_event_format'
                    and item.get('definition_fingerprint')==support['definition_fingerprint']
                    and item.get('applicability_fingerprint')==support['applicability_fingerprint']
                    and isinstance(item.get('provenance'),list) and item['provenance']
                    and all(isinstance(url,str) and urlsplit(url).scheme in {'https','http'}
                            and urlsplit(url).hostname and not urlsplit(url).username for url in item['provenance'])
                    and matches_definition(item)
                    for item in evidence):
                raise ValueError('request_scoped_documented_semantics_invalid')
        normalized.append({'dataset':{'index':dataset.index,'sourcetype':dataset.sourcetype},
                           'binding':binding,'context_predicates':context})
    return normalized


def verified_source_http_bindings(strategy):
    """Recheck native witnesses and connection identity for every exact source."""
    from native_http_evidence import validate
    raw = strategy.get('http_source_bindings') if isinstance(strategy, dict) else None
    if not isinstance(raw, list) or not 1 <= len(raw) <= 4:
        raise ValueError('request_scoped_http_source_binding_required')
    for source in raw:
        if not isinstance(source, dict) or not validate(source):
            raise ValueError('request_scoped_http_definition_unverified')
    return raw


def _request_local_coverage(contract, strategy, planning, query_args, discovery):
    from question_intelligence import spl_time_values_equivalent
    request=dict(contract.coverage_request)
    result=_phase_result(contract, 'request_scoped_semantics_unverified', phase='final',
                         planning_allowed=planning['proof']['planning_allowed'],
                         discovery=planning['proof'].get('discovery', {}))
    proof=result['proof']
    def denied(reason):
        proof['reason']=reason
        return result
    if not planning['proof']['planning_allowed']:
        return denied(planning['proof']['reason'])
    scoped_record_count = ((request.get('concept_id') == 'HTTP_ACTIVITY'
        or request.get('concept_id') == 'AUTHENTICATION_ACTIVITY' and request.get('measure_unit') == 'records')
        and request.get('operation') == 'count'
        and len(contract.measures) == 1 and contract.measures[0].function == 'count'
        and not contract.measures[0].field and not any((contract.dimensions, contract.ranking,
            contract.thresholds, contract.derivations, contract.ratio_intents, contract.multi_dataset_intents))
        and not contract.population_authority.unresolved_population_terms)
    if (request.get('operation') not in {'show','find'} and not scoped_record_count
            or request.get('coverage_requirement')=='complete'):
        return denied('complete_coverage_required')
    http = request.get('concept_id') == 'HTTP_ACTIVITY'
    if http:
        if request.get('qualifier') != 'server_error':
            return denied('request_scoped_http_operation_unverified')
        try:source_bindings = verified_source_http_bindings(strategy)
        except (ValueError, TypeError) as exc:return denied(str(exc))
        outcome = None
    elif request.get('concept_id')!='AUTHENTICATION_ACTIVITY' or request.get('qualifier') not in {'failed','successful'}:
        return denied('request_scoped_semantics_unverified')
    else:
        outcome='failure' if request['qualifier']=='failed' else 'success'
        try:source_bindings=verified_source_authentication_bindings(strategy,contract=contract,outcome=outcome)
        except (ValueError,TypeError) as exc:return denied(str(exc))
    if source_bindings:
        scopes=[row['binding']['scope'] for row in source_bindings]
        domains=[row['dataset'] for row in source_bindings]
    else:
        roles=strategy.get('roles') if isinstance(strategy.get('roles'),dict) else {}
        binding=roles.get('authentication_outcome') or {}
        if (not isinstance(binding,dict) or binding.get('binding_status')!='verified' or binding.get('evidence_level')!='live_verified'
                or not binding.get('mapping_fingerprint') or not binding.get('predicate_projection')):
            return denied('request_scoped_semantics_unverified')
        if not isinstance(binding['predicate_projection'],dict) or not isinstance(binding['predicate_projection'].get(outcome), dict):
            return denied('request_scoped_outcome_projection_missing')
        projection=binding['predicate_projection'][outcome]
        if (not projection.get('field') or projection.get('field') not in binding.get('trusted_fields', [])
                or projection.get('operator') not in {'eq','in'} or projection.get('value') in (None,'',[])):
            return denied('request_scoped_outcome_projection_missing')
        scope=binding.get('scope') or {}
        if not isinstance(scope,dict):return denied('request_scoped_domains_invalid')
        scopes=[scope]
        domains=scope.get('domains') or []
    try:selected=tuple(CoverageDataset(index=row['index'],sourcetype=row['sourcetype']) for row in domains)
    except (ValueError,TypeError,KeyError):return denied('request_scoped_domains_invalid')
    if not selected or len(selected)>4 or len(set(selected))!=len(selected):
        return denied('request_scoped_domains_invalid')
    candidates=_scope_rows(planning['proof'].get('discovery', {}))
    if not set(selected)<=set(candidates):
        return denied('request_scoped_domain_not_discovered')
    receipt=planning['proof'].get('discovery',{})
    omitted=set(candidates)-set(selected)
    unsearched=[]
    for row in receipt.get('unprobed_datasets',[]) if isinstance(receipt.get('unprobed_datasets',[]),list) else [None]:
        if not isinstance(row,dict):return denied('request_scoped_sources_unresolved')
        raw=row.get('dataset',row)
        try:dataset=CoverageDataset(index=raw['index'],sourcetype=raw['sourcetype'])
        except (ValueError,TypeError,KeyError):return denied('request_scoped_sources_unresolved')
        reason=row.get('reason')
        if dataset not in omitted or not isinstance(reason,str) or not reason.strip():
            return denied('request_scoped_sources_unresolved')
        unsearched.append({'index':dataset.index,'sourcetype':dataset.sourcetype,'reason':reason.strip()})
    documented={(row['index'],row['sourcetype']) for row in unsearched}
    if (documented!={(d.index,d.sourcetype) for d in omitted} or len(unsearched)!=len(documented)):
        return denied('request_scoped_sources_unresolved')
    def same_time(raw, earliest='earliest_time', latest='latest_time'):
        return (isinstance(raw, dict)
                and spl_time_values_equivalent(raw.get(earliest,''),contract.time.earliest)
                and spl_time_values_equivalent(raw.get(latest,''),contract.time.latest))
    if any(not same_time(scope, 'earliest','latest') for scope in scopes):
        return denied('request_scoped_time_mismatch')
    if query_args is not None and not same_time(query_args):
        return denied('request_scoped_time_mismatch')
    recent_datasets={(row['dataset']['index'],row['dataset']['sourcetype']) for row in source_bindings
                     if row['binding'].get('evidence_level')=='recent_verified'}
    compatible_datasets={(row['dataset']['index'],row['dataset']['sourcetype']) for row in source_bindings
        if row['binding'].get('evidence_level')=='recent_verified'
        and row['binding'].get('semantic_support',{}).get('reuse',{}).get('current_probe_receipt_sha256')}
    inventory=strategy.get('source_field_inventory') or {}
    if (not isinstance(inventory,dict) or inventory.get('source')!='live_index_sourcetype_probe' or inventory.get('transport_complete') is not True
            or not isinstance(inventory.get('observed_fields'),list)
            or not inventory.get('observed_fields') and not recent_datasets or not same_time(inventory)):
        return denied('request_scoped_access_or_fields_unverified')
    expected={(d.index,d.sourcetype) for d in selected}
    if not isinstance(inventory.get('domains'),list):return denied('request_scoped_inventory_mismatch')
    observed={(r.get('index'),r.get('sourcetype')) for r in inventory.get('domains',[]) if isinstance(r,dict)}
    if observed!=expected:return denied('request_scoped_inventory_mismatch')
    verifications=strategy.get('domain_verifications') or []
    if not isinstance(verifications,list):return denied('request_scoped_access_or_fields_unverified')
    verified={(r.get('index'),r.get('sourcetype')) for r in verifications if isinstance(r,dict)
              and r.get('source')=='live_index_sourcetype_probe' and not r.get('probe_error')
              and type(r.get('live_field_count')) is int
              and (r['live_field_count']>0 and ((r.get('index'),r.get('sourcetype')) not in recent_datasets
                                             or (r.get('index'),r.get('sourcetype')) in compatible_datasets)
                   or r['live_field_count']==0 and (r.get('index'),r.get('sourcetype')) in recent_datasets
                   and r.get('transport_complete') is True and r.get('current_window_empty') is True)}
    if verified!=expected or len(verifications)!=len(expected):
        return denied('request_scoped_access_or_fields_unverified')
    # Scope must have originated in this same environment/question/time. A
    # saved binding or another request's discovery is not a request-local proof.
    if (not isinstance(discovery,dict) or discovery.get('question_sha256')!=contract.population_authority.question_sha256
            or discovery.get('environment_id')!=planning['proof']['environment_id']
            or discovery.get('profile_revision')!=planning['proof']['profile_revision']
            or not same_time(discovery)):
        return denied('request_scoped_discovery_identity_mismatch')
    from intent_scope import ScopePredicate
    rows=list(contract.population_authority.predicates)
    for dataset in selected:
        rows.extend(ScopePredicate(field,'=',getattr(dataset,field),'REQUEST_LOCAL_VERIFIED')
                    for field in ('index','sourcetype'))
    authority=replace(contract.population_authority,predicates=tuple(dict.fromkeys(rows)))
    truncated=receipt.get('candidates_truncated') is True
    truncated_count=receipt.get('truncated_candidate_count')
    if type(truncated_count) is not int or truncated_count<0:truncated_count=None
    limitations=['Only the verified selected datasets and requested time are covered.',
                 'Complete ' + ('HTTP response' if http else 'authentication') + ' coverage of the environment is not established.',
                 'No persistent mapping or administrative completeness approval was created.']
    if unsearched:limitations.append('Named candidate sources listed in unsearched_datasets were not searched; their activity is unknown.')
    if truncated:limitations.append('The candidate inventory was truncated; additional unlisted sources were not searched.')
    if recent_datasets:limitations.append('Some source meanings use recent applicable semantic evidence; current samples do not establish absence. The final event search independently establishes occurrence.')
    proof.update(status='REQUEST_SCOPED',authorized=True,final_allowed=True,
                 request_operation=request.get('operation'),
                 reason='request_local_live_semantic_scope',authority='REQUEST_LOCAL_VERIFIED',
                 environment_id=planning['proof']['environment_id'],datasets=[asdict(d) for d in selected],
                 unverified_candidate_count=len(omitted),unsearched_datasets=unsearched,
                 candidates_truncated=truncated,truncated_candidate_count=truncated_count if truncated else None,
                 limitations=limitations)
    if http:
        proof['source_predicates'] = [{'dataset': row['dataset'], 'semantic_role': 'http_status',
            'predicates': [{'field': row['binding']['trusted_fields'][0], 'operator': 'gte', 'value': 500},
                           {'field': row['binding']['trusted_fields'][0], 'operator': 'lt', 'value': 600}],
            'semantic_support': {'kind': 'native_http_response',
                'positive_error_example_required': False},
            'definition_evidence': row['binding'].get('evidence', []),
            'verified_at': row['binding'].get('verified_at')} for row in source_bindings]
    elif source_bindings:
        proof['source_predicates']=[{'dataset':row['dataset'],
            'outcome_predicate':row['binding']['predicate_projection'][outcome],
            'context_predicates':row['context_predicates'],
            'mapping_fingerprint':row['binding']['mapping_fingerprint'],
            'semantic_support':row['binding'].get('semantic_support',{}),
            'occurrence_evidence':row['binding'].get('occurrence_evidence',{})} for row in source_bindings]
    # Event meaning is not dataset origin. Retain unknown provenance and label
    # explicit laboratory selections instead of calling them operational data.
    proof['dataset_provenance'] = [
        {'dataset':row['dataset'], **row.get('dataset_provenance', {'kind':'unknown','reason':'not_recorded'})}
        for row in receipt.get('candidates', [])
        if (row['dataset']['index'],row['dataset']['sourcetype']) in {(d.index,d.sourcetype) for d in selected}]
    proof['excluded_datasets'] = receipt.get('excluded_candidates', [])
    proof['ranked_deferred_candidates'] = receipt.get('ranked_deferred_candidates', [])
    return {'proof':proof,'effective_contract':replace(contract,population_authority=authority),'datasets':selected}


def resolve_coverage(contract, *, phase='final', field_strategy=None, query_args=None,
                     discovery=None, access_allowed=None, policy_allowed=True):
    """Separate bounded discovery permission from final population authority.

    ``field_strategy`` and ``discovery`` are server-owned node receipts, never
    planner/user payloads. Request-local evidence does not produce a COMPLETE
    certificate. Existing execution policy and intent validators remain required.
    """
    if not dict(contract.coverage_request):return None
    if phase not in {'planning','final'}:raise ValueError('coverage_phase_invalid')
    if phase=='planning':
        return _planning_coverage(contract,discovery=discovery,access_allowed=access_allowed,policy_allowed=policy_allowed)
    if access_allowed is False or policy_allowed is not True:
        return _phase_result(contract,'coverage_access_denied' if access_allowed is False else 'coverage_policy_denied',phase='final')
    reviewed=_resolve_reviewed_coverage(contract)
    reviewed['proof'].update(phase='final',final_allowed=reviewed['proof']['authorized'],
                             completeness_proven=reviewed['proof']['authorized'])
    if reviewed['proof']['authorized'] or not isinstance(field_strategy,dict):return reviewed
    discovery=discovery if discovery is not None else field_strategy.get('coverage_discovery')
    planning=_planning_coverage(contract,discovery=discovery,access_allowed=access_allowed,policy_allowed=policy_allowed)
    return _request_local_coverage(contract,field_strategy,planning,query_args,discovery)

def _request_scoped_presentation(stage):
    """Recognize only row presentation; no expressions, subsearches or macros."""
    parts=stage.split(None,1)
    if len(parts)!=2:return False
    command,expression=parts[0].casefold(),parts[1].strip()
    field=r'[A-Za-z_][A-Za-z0-9_.:-]*'
    fields=field+r'(?:[\s,]+'+field+r')*'
    if command=='table':return re.fullmatch(fields,expression) is not None
    if command=='fields':return re.fullmatch(r'(?:[+-]\s*)?'+fields,expression) is not None
    if command=='head':return re.fullmatch(r'[1-9][0-9]*',expression) is not None
    if command=='sort':
        sort_field=r'(?:[+-]\s*)?'+field
        return re.fullmatch(r'(?:[0-9]+\s+)?'+sort_field+r'(?:[\s,]+'+sort_field+r')*',expression) is not None
    return False


def prove_dataset_union(query,resolution):
    """Compare exact DNF dataset regions; atom membership cannot prove a union."""
    if not resolution or not resolution['proof']['authorized']:return []
    from intent_scope import selection_atoms, UnprovenScope
    from intent_proof_transforms import lower_indexed_tstats
    from spl_semantic_coverage import _predicate_stages
    normalized,_=lower_indexed_tstats(query)
    branches=[[]]
    scoped=(resolution['proof'].get('status')=='REQUEST_SCOPED'
            and resolution['proof'].get('authority')=='REQUEST_LOCAL_VERIFIED')
    scoped_count = scoped and resolution['proof'].get('request_operation') == 'count'
    presentation=False
    for stage in _predicate_stages(normalized):
        stage=stage.strip()
        if not stage:continue
        parts=stage.split(None,1);cmd=parts[0].lower()
        if scoped and _request_scoped_presentation(stage):
            presentation=True
            continue
        if scoped_count and not presentation and re.fullmatch(
                r'stats\s+count(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?', stage, re.I):
            # The exact scalar measure is owned by the immutable contract;
            # this check proves only the source region before aggregation.
            # Later filters, joins and additional aggregation remain rejected.
            presentation=True
            continue
        if cmd in {'stats','chart','timechart'} and not scoped:break
        if presentation:return ['COVERAGE_UNION_UNPROVEN_TRANSFORMATION']
        if cmd not in {'search','where'}:return ['COVERAGE_UNION_UNPROVEN_TRANSFORMATION']
        try:
            added=selection_atoms(parts[1] if len(parts)>1 else '',where=cmd=='where',branches=True)
            if len(branches)*len(added)>16:raise UnprovenScope('budget')
            branches=[a+b for a in branches for b in added]
        except UnprovenScope:return ['COVERAGE_UNION_UNPROVEN_SELECTION']
    actual=set()
    for branch in branches:
        values={}
        for field,op,value in branch:
            if field in {'index','sourcetype','source'}:
                if op!='=' or field in values and values[field]!=value:return ['COVERAGE_UNION_INVALID_REGION']
                values[field]=value
        actual.add(tuple(values.get(f,'') for f in ('index','sourcetype','source')))
    expected={(d.index,d.sourcetype,d.source) for d in resolution['datasets']}
    return [] if actual==expected else ['COVERAGE_UNION_NOT_EXACT']

def coverage_scalar_plan(contract,resolution=None):
    resolution=resolution or resolve_coverage(contract)
    request=dict(contract.coverage_request)
    if not resolution or not resolution['proof']['authorized'] or request.get('operation')!='count':return None
    if (contract.predicate_groups or contract.dimensions or contract.ranking or contract.time.time_bin
            or contract.thresholds or contract.derivations or contract.ratio_intents or contract.multi_dataset_intents
            or resolution.get('effective_contract',contract).population_authority.unresolved_population_terms
            or not contract.time.supported):return None
    if len(contract.measures)!=1 or contract.measures[0].function!='count' or contract.measures[0].field:return None
    qualified = bool(request.get('qualifier'))
    proof = resolution['proof']
    if qualified:
        # Source discovery already proved each projected field/predicate. This
        # lowers that exact scoped population, never a model's count proposal.
        if (request.get('concept_id') not in {'HTTP_ACTIVITY', 'AUTHENTICATION_ACTIVITY'}
                or request.get('concept_id') == 'AUTHENTICATION_ACTIVITY' and request.get('measure_unit') != 'records'
                or proof.get('authority') != 'REQUEST_LOCAL_VERIFIED'
                or proof.get('request_operation') != 'count'
                or any(p.field not in {'index','sourcetype'} for p in contract.population_authority.predicates)):
            return None
        rows = proof.get('source_predicates')
        if not isinstance(rows,list) or len(rows)!=len(resolution['datasets']):return None
        required = {(p.semantic_role,p.operator,json.dumps(p.value,sort_keys=True)) for p in contract.predicates if p.required}
        if not required:return None
    elif contract.predicates:return None
    datasets=[]
    for dataset in resolution['datasets']:
        filters=[{'field':'source','operator':'eq','value':dataset.source}] if dataset.source else []
        if qualified:
            matches=[row for row in rows if isinstance(row,dict) and row.get('dataset') ==
                     {'index':dataset.index,'sourcetype':dataset.sourcetype}]
            if len(matches)!=1:return None
            row=matches[0]
            if request.get('concept_id') == 'AUTHENTICATION_ACTIVITY':
                # These receipts were independently validated by resolve_coverage;
                # retain each source's native discriminator and outcome encoding.
                expected = 'failure' if request.get('qualifier') == 'failed' else 'success'
                if required != {('authentication_outcome', 'eq', json.dumps(expected))}:return None
                outcome = row.get('outcome_predicate')
                context = row.get('context_predicates')
                if not isinstance(outcome,dict) or not isinstance(context,list):return None
                predicates = [*context, outcome]
                if any(not isinstance(p,dict) or p.get('operator') not in {'eq','in'}
                       or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.:-]*',str(p.get('field','')))
                       for p in predicates):return None
                filters.extend({key:p[key] for key in ('field','operator','value')} for p in predicates)
                datasets.append({'index':dataset.index,'sourcetype':dataset.sourcetype,'filters':filters})
                continue
            predicates=row.get('predicates')
            if not isinstance(predicates,list) or not predicates:return None
            projected={(row.get('semantic_role'),p.get('operator'),json.dumps(p.get('value'),sort_keys=True))
                       for p in predicates if isinstance(p,dict)}
            if projected!=required or any(not isinstance(p,dict) or not re.fullmatch(
                    r'[A-Za-z_][A-Za-z0-9_.:-]*',str(p.get('field',''))) for p in predicates):return None
            filters.extend({key:p[key] for key in ('field','operator','value')} for p in predicates)
        datasets.append({'index':dataset.index,'sourcetype':dataset.sourcetype,'filters':filters})
    name=contract.measures[0].name
    return {'version':'1.0','datasets':datasets, 'normalizations':[], 'analysis':{'dimensions':[],
        'measures':[{'function':'count','name':name}],'output_fields':[name]},'execution':{
        'earliest':contract.time.earliest,'latest':contract.time.latest,'row_limit':100,'materialization':'bounded'}}
