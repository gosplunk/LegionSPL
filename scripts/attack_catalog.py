"""Offline, versioned ATT&CK definitions and traceable mapping hypotheses.

Only the explicit importer reads STIX input. Runtime loading never uses network
access, and catalog membership/model agreement never proves observed behavior.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit

SCHEMA_VERSION = '1.0'
DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[1] / 'data/attack/enterprise-attack.json'
MAX_STIX_BYTES = 64 * 1024 * 1024
MAX_CATALOG_BYTES = 4 * 1024 * 1024
TECHNIQUE_ID = re.compile(r'T[0-9]{4}(?:\.[0-9]{3})?')
TACTIC_ID = re.compile(r'TA[0-9]{4}')
DIGEST = re.compile(r'[0-9a-f]{64}')
UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
SOURCE_PATH = re.compile(r'/mitre-attack/attack-stix-data/([0-9a-f]{40})/enterprise-attack/enterprise-attack-([0-9]+\.[0-9]+)\.json')


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('attack_catalog_duplicate_key')
        result[key] = value
    return result


def _json_bytes(wire, limit):
    if not isinstance(wire, bytes) or len(wire) > limit:
        raise ValueError('attack_catalog_size_limit')
    return json.loads(wire, object_pairs_hook=_unique_object)


def _source_identity(url, release):
    if not isinstance(url, str) or not isinstance(release, str):
        raise ValueError('attack_catalog_pinned_official_source_required')
    parsed = urlsplit(url)
    match = SOURCE_PATH.fullmatch(parsed.path)
    if (parsed.scheme != 'https' or parsed.hostname != 'raw.githubusercontent.com'
            or parsed.username or parsed.password or parsed.port or parsed.query or parsed.fragment
            or not match or match[2] != release):
        raise ValueError('attack_catalog_pinned_official_source_required')
    return match[1]


def _external(obj, pattern):
    matches = [row for row in obj.get('external_references', []) if isinstance(row, dict)
               and row.get('source_name') == 'mitre-attack'
               and isinstance(row.get('external_id'), str) and pattern.fullmatch(row['external_id'])]
    if len(matches) != 1:
        raise ValueError('attack_catalog_external_identity_invalid')
    return matches[0]


def _active(obj):
    return obj.get('revoked') is not True and obj.get('x_mitre_deprecated') is not True


def _citation(kind, identifier):
    suffix = identifier.replace('.', '/') if kind == 'techniques' else identifier
    return f'https://attack.mitre.org/{kind}/{suffix}/'


def _stix_id(value, kind):
    return isinstance(value, str) and re.fullmatch(re.escape(kind) + '--' + UUID, value) is not None


def normalize_attack_stix(wire, *, release, source_url, license_sha256):
    """Normalize an explicitly supplied official release; no network/import side effects."""
    commit = _source_identity(source_url, release)
    if not isinstance(license_sha256, str) or not DIGEST.fullmatch(license_sha256):
        raise ValueError('attack_catalog_license_hash_required')
    bundle = _json_bytes(wire, MAX_STIX_BYTES)
    objects = bundle.get('objects') if isinstance(bundle, dict) else None
    if (not isinstance(bundle, dict) or bundle.get('type') != 'bundle'
            or not isinstance(objects, list) or len(objects) > 100000
            or any(not isinstance(obj, dict) for obj in objects)):
        raise ValueError('attack_catalog_stix_bundle_invalid')
    collections = [obj for obj in objects if obj.get('type') == 'x-mitre-collection']
    if (len(collections) != 1 or collections[0].get('x_mitre_version') != release
            or collections[0].get('name') != 'Enterprise ATT&CK'):
        raise ValueError('attack_catalog_release_identity_mismatch')
    # A collection can retain different object versions. Select the newest
    # version before testing active status, so revoked definitions cannot revive.
    latest = {}
    for obj in objects:
        identifier = obj.get('id')
        if not isinstance(identifier, str):
            raise ValueError('attack_catalog_stix_identity_invalid')
        previous = latest.get(identifier)
        if previous is None or str(obj.get('modified', '')) > str(previous.get('modified', '')):
            latest[identifier] = obj
        elif obj.get('modified') == previous.get('modified') and obj != previous:
            raise ValueError('attack_catalog_conflicting_object_versions')
    tactics, short_names, techniques, stix_techniques = {}, {}, {}, {}
    for obj in latest.values():
        if obj.get('type') != 'x-mitre-tactic' or not _active(obj):
            continue
        ext = _external(obj, TACTIC_ID); identifier = ext['external_id']
        short_name = obj.get('x_mitre_shortname')
        if identifier in tactics or not isinstance(short_name, str) or not short_name or short_name in short_names:
            raise ValueError('attack_catalog_tactic_identity_invalid')
        tactics[identifier] = {'id': identifier, 'name': obj.get('name'), 'short_name': short_name,
            'stix_id': obj['id'], 'modified': obj.get('modified'), 'url': _citation('tactics', identifier)}
        short_names[short_name] = identifier
    parents = {}
    for obj in latest.values():
        if obj.get('type') == 'relationship' and obj.get('relationship_type') == 'subtechnique-of' and _active(obj):
            child, parent = obj.get('source_ref'), obj.get('target_ref')
            if child in parents and parents[child] != parent:
                raise ValueError('attack_catalog_conflicting_parent')
            parents[child] = parent
    for obj in latest.values():
        if obj.get('type') != 'attack-pattern' or not _active(obj):
            continue
        if 'enterprise-attack' not in obj.get('x_mitre_domains', []):
            continue
        ext = _external(obj, TECHNIQUE_ID); identifier = ext['external_id']
        if identifier in techniques:
            raise ValueError('attack_catalog_duplicate_attack_identity')
        phases = [row['phase_name'] for row in obj.get('kill_chain_phases', [])
                  if isinstance(row, dict) and row.get('kill_chain_name') == 'mitre-attack' and 'phase_name' in row]
        if not phases or any(phase not in short_names for phase in phases):
            raise ValueError('attack_catalog_tactic_reference_invalid')
        techniques[identifier] = {'id': identifier, 'name': obj.get('name'), 'stix_id': obj['id'],
            'modified': obj.get('modified'), 'url': _citation('techniques', identifier),
            'subtechnique': obj.get('x_mitre_is_subtechnique') is True,
            'tactics': sorted({short_names[phase] for phase in phases}), 'parent_id': None}
        stix_techniques[obj['id']] = identifier
    for identifier, row in techniques.items():
        if row['subtechnique']:
            parent = stix_techniques.get(parents.get(row['stix_id']))
            if not parent or '.' in parent or not identifier.startswith(parent + '.'):
                raise ValueError('attack_catalog_parent_reference_invalid')
            row['parent_id'] = parent
        elif '.' in identifier:
            raise ValueError('attack_catalog_subtechnique_flag_invalid')
    payload = {'schema_version': SCHEMA_VERSION, 'domain': 'enterprise-attack', 'release': release,
        'source': {'url': source_url, 'commit': commit, 'sha256': hashlib.sha256(wire).hexdigest(),
            'license_url': f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{commit}/LICENSE.txt',
            'license_sha256': license_sha256},
        'collection': {key: collections[0].get(key) for key in ('id', 'created', 'modified')},
        'tactics': dict(sorted(tactics.items())), 'techniques': dict(sorted(techniques.items()))}
    payload['content_sha256'] = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    _validate_catalog(payload)
    return payload


def _validate_catalog(payload):
    if (not isinstance(payload, dict) or set(payload) != {'schema_version','domain','release','source','collection','tactics','techniques','content_sha256'}
            or payload.get('schema_version') != SCHEMA_VERSION or payload.get('domain') != 'enterprise-attack'
            or not isinstance(payload.get('release'), str) or not re.fullmatch(r'[0-9]+\.[0-9]+', payload['release'])):
        raise ValueError('attack_catalog_schema_invalid')
    body = {key: value for key, value in payload.items() if key != 'content_sha256'}
    if payload['content_sha256'] != hashlib.sha256(canonical_bytes(body)).hexdigest():
        raise ValueError('attack_catalog_content_hash_mismatch')
    source = payload['source']
    if not isinstance(source, dict) or set(source) != {'url','commit','sha256','license_url','license_sha256'}:
        raise ValueError('attack_catalog_source_invalid')
    commit = _source_identity(source['url'], payload['release'])
    if (source['commit'] != commit or source['license_url'] != f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{commit}/LICENSE.txt'
            or any(not isinstance(source.get(key), str) or not DIGEST.fullmatch(source[key]) for key in ('sha256','license_sha256'))):
        raise ValueError('attack_catalog_source_invalid')
    tactics, techniques = payload['tactics'], payload['techniques']
    if (not isinstance(tactics, dict) or not 1 <= len(tactics) <= 100
            or not isinstance(techniques, dict) or not 1 <= len(techniques) <= 5000):
        raise ValueError('attack_catalog_definition_count_invalid')
    collection = payload['collection']
    if (not isinstance(collection, dict) or set(collection) != {'id','created','modified'}
            or not _stix_id(collection.get('id'), 'x-mitre-collection')
            or any(not isinstance(collection.get(key), str) or not collection[key] for key in ('created','modified'))):
        raise ValueError('attack_catalog_collection_invalid')
    short_names = set()
    for identifier, row in tactics.items():
        if (not isinstance(row, dict) or set(row) != {'id','name','short_name','stix_id','modified','url'}
                or not TACTIC_ID.fullmatch(identifier) or row.get('id') != identifier
                or not isinstance(row.get('name'), str) or not row['name'] or len(row['name']) > 256
                or not isinstance(row.get('short_name'), str) or not row['short_name']
                or row['short_name'] in short_names or not _stix_id(row.get('stix_id'), 'x-mitre-tactic')
                or not isinstance(row.get('modified'), str) or not row['modified']
                or row.get('url') != _citation('tactics', identifier)):
            raise ValueError('attack_catalog_tactic_invalid')
        short_names.add(row['short_name'])
    for identifier, row in techniques.items():
        if (not isinstance(row, dict) or set(row) != {'id','name','stix_id','modified','url','subtechnique','tactics','parent_id'}
                or not TECHNIQUE_ID.fullmatch(identifier) or row.get('id') != identifier
                or not isinstance(row.get('name'), str) or not row['name'] or len(row['name']) > 512
                or not _stix_id(row.get('stix_id'), 'attack-pattern')
                or not isinstance(row.get('modified'), str) or not row['modified']
                or row.get('url') != _citation('techniques', identifier)
                or not isinstance(row.get('tactics'), list) or not row['tactics']
                or any(tactic not in tactics for tactic in row['tactics'])
                or len(set(row['tactics'])) != len(row['tactics'])
                or type(row.get('subtechnique')) is not bool):
            raise ValueError('attack_catalog_technique_invalid')
        parent = row.get('parent_id')
        if (row['subtechnique'] and (parent not in techniques or not identifier.startswith(parent + '.')
                                    or techniques[parent].get('subtechnique') is not False)
                or not row['subtechnique'] and (parent is not None or '.' in identifier)):
            raise ValueError('attack_catalog_parent_reference_invalid')


def load_attack_catalog(path=None):
    """Load local normalized definitions. No remote fetch or assignment changes."""
    target = Path(path) if path is not None else Path(os.getenv('AGTSMITH_ATTACK_CATALOG_PATH', str(DEFAULT_CATALOG_PATH)))
    empty = {'status': 'missing', 'reason': 'attack_catalog_not_installed', 'techniques': {}, 'tactics': {}}
    try:
        with target.open('rb') as stream:
            wire = stream.read(MAX_CATALOG_BYTES + 1)
        payload = _json_bytes(wire, MAX_CATALOG_BYTES)
        _validate_catalog(payload)
        try:
            with target.with_name('LICENSE.MITRE.txt').open('rb') as stream:
                license_wire = stream.read(65537)
        except OSError as exc:
            raise ValueError('attack_catalog_license_missing') from exc
        if not license_wire or len(license_wire) > 65536 or hashlib.sha256(license_wire).hexdigest() != payload['source']['license_sha256']:
            raise ValueError('attack_catalog_license_hash_mismatch')
        return {**payload, 'status': 'available', 'reason': 'verified_local_snapshot',
                'catalog_sha256': hashlib.sha256(wire).hexdigest()}
    except FileNotFoundError:
        return empty
    except (OSError, ValueError, TypeError, KeyError, UnicodeError):
        return {**empty, 'status': 'invalid', 'reason': 'attack_catalog_invalid'}


def catalog_identity(catalog):
    catalog = catalog if isinstance(catalog, dict) else {'status': 'invalid'}
    source = catalog.get('source') if isinstance(catalog.get('source'), dict) else {}
    return {'status': catalog.get('status', 'invalid'), 'release': catalog.get('release'),
            'domain': catalog.get('domain'), 'source_url': source.get('url'),
            'source_sha256': source.get('sha256'), 'catalog_sha256': catalog.get('catalog_sha256'),
            'content_sha256': catalog.get('content_sha256')}


def validate_attack_mappings(proposals, evidence_packet, catalog=None):
    """Validate identifiers/references only; acceptance is still a hypothesis."""
    catalog = load_attack_catalog() if catalog is None else catalog
    if not isinstance(catalog, dict):
        catalog = {'status': 'invalid'}
    if catalog.get('status') == 'available':
        try:
            _validate_catalog({key: value for key, value in catalog.items()
                               if key not in {'status','reason','catalog_sha256'}})
        except (ValueError, TypeError, KeyError):
            catalog = {'status': 'invalid', 'reason': 'attack_catalog_invalid'}
    result = {'catalog': catalog_identity(catalog), 'accepted': [], 'rejected': []}
    facts = evidence_packet.get('facts') if isinstance(evidence_packet, dict) else None
    query = evidence_packet.get('query') if isinstance(evidence_packet, dict) else None
    valid_facts = (isinstance(evidence_packet, dict) and evidence_packet.get('version') == '1.0'
                   and isinstance(evidence_packet.get('packet_id'), str) and bool(evidence_packet['packet_id'])
                   and isinstance(query, dict) and isinstance(query.get('id'), str) and bool(query['id'])
                   and query.get('execution_status') in {'complete', 'incomplete'}
                   and isinstance(facts, list) and len(facts) <= 256
                   and all(isinstance(fact, dict) and isinstance(fact.get('id'), str) and bool(fact['id']) for fact in facts))
    fact_ids = {fact['id'] for fact in facts} if valid_facts else set()
    valid_facts = valid_facts and len(fact_ids) == len(facts)
    if valid_facts:
        reserved = {query['id']}
        reserved.update(record['id'] for record in evidence_packet.get('records', [])
                        if isinstance(record, dict) and isinstance(record.get('id'), str))
        valid_facts = not fact_ids.intersection(reserved)
    if not isinstance(proposals, list) or len(proposals) > 16:
        result['rejected'].append({'reason': 'mapping_proposal_list_invalid'})
        return result
    for index, proposal in enumerate(proposals):
        reason = ''
        if catalog.get('status') != 'available':reason = 'attack_catalog_unavailable'
        elif not valid_facts:reason = 'evidence_packet_invalid'
        elif not isinstance(proposal, dict) or set(proposal) != {'technique_id','evidence_refs','rationale'}:reason = 'mapping_proposal_schema_invalid'
        else:
            identifier, refs = proposal['technique_id'], proposal['evidence_refs']
            if not isinstance(identifier, str) or identifier not in catalog['techniques']:reason = 'unsupported_or_inactive_attack_id'
            elif (not isinstance(refs, list) or not 1 <= len(refs) <= 16
                  or any(not isinstance(ref, str) or ref not in fact_ids for ref in refs)
                  or len(set(refs)) != len(refs)):reason = 'mapping_evidence_reference_invalid'
            elif not isinstance(proposal['rationale'], str) or not 1 <= len(proposal['rationale'].strip()) <= 1500:reason = 'mapping_rationale_invalid'
        if reason:
            result['rejected'].append({'index': index, 'reason': reason})
            continue
        definition = catalog['techniques'][identifier]
        result['accepted'].append({'technique_id': identifier, 'name': definition['name'],
            'tactics': [deepcopy(catalog['tactics'][key]) for key in definition['tactics']],
            'parent_id': definition['parent_id'], 'url': definition['url'], 'evidence_refs': list(refs),
            'proposed_rationale': proposal['rationale'].strip(), 'packet_id': evidence_packet['packet_id'],
            'evidence_status': 'hypothesis', 'validated': False,
            'qualification': 'Catalog identity and evidence references are valid; observed adversary behavior is not established.'})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Explicit local MITRE ATT&CK STIX snapshot import; no network access.')
    commands = parser.add_subparsers(dest='command', required=True)
    importer = commands.add_parser('import')
    importer.add_argument('--stix-file', type=Path, required=True)
    importer.add_argument('--release', required=True)
    importer.add_argument('--source-url', required=True)
    importer.add_argument('--expected-sha256', required=True)
    importer.add_argument('--license-file', type=Path, required=True)
    importer.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    with args.stix_file.open('rb') as stream:
        wire = stream.read(MAX_STIX_BYTES + 1)
    if hashlib.sha256(wire).hexdigest() != args.expected_sha256:
        parser.error('source STIX SHA-256 does not match the explicitly expected value')
    with args.license_file.open('rb') as stream:
        license_wire = stream.read(65537)
    if not license_wire or len(license_wire) > 65536:
        parser.error('license must be a nonempty bounded local file')
    payload = normalize_attack_stix(wire, release=args.release, source_url=args.source_url,
        license_sha256=hashlib.sha256(license_wire).hexdigest())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    license_output = args.output.with_name('LICENSE.MITRE.txt')
    with tempfile.NamedTemporaryFile(mode='wb', dir=args.output.parent, delete=False) as stream:
        license_temporary = Path(stream.name)
        stream.write(license_wire)
    os.replace(license_temporary, license_output)
    with tempfile.NamedTemporaryFile(mode='wb', dir=args.output.parent, delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(canonical_bytes(payload) + b'\n')
    os.replace(temporary, args.output)
    print(json.dumps({'output': str(args.output), 'release': payload['release'],
                      'techniques': len(payload['techniques']), 'tactics': len(payload['tactics']),
                      'source_sha256': payload['source']['sha256'], 'content_sha256': payload['content_sha256']}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
