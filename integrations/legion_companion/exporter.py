"""Authorized immutable public exports; no raw checkpoints or graph state cross hosts."""
from copy import deepcopy
from datetime import datetime, timezone, timedelta
import json
from legion_companion import contracts as c


def utc(value):
    if isinstance(value, str) and value.endswith('Z'):
        c.timestamp(value); return value
    return datetime.fromtimestamp(int(value), timezone.utc).isoformat().replace('+00:00', 'Z')


class Exporter:
    def __init__(self, exchange, managed):
        self.exchange, self.managed = exchange, managed
        with exchange.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS local_exports(case_id TEXT, revision INTEGER, source_sha256 TEXT, owner TEXT, projection TEXT, PRIMARY KEY(case_id,revision))')

    def _source(self, case_id):
        import case_store
        from case_workspace_store import transaction, _current
        from public_result_projection import project_public_result
        c.require(case_store.case_store_backend() in ['postgres', 'sqlite'], 'Export requires the existing SQL case store.', 'unavailable', 503)
        # Lock the case row, then copy workspace, original nodes and authenticated
        # root-request claims in ONE SQL transaction. Projection never runs graph code.
        with transaction(case_id) as (execute, cursor, case):
            workspace = _current(case_id, case, execute, cursor)
            execute('SELECT node_id,parent_node_id,created_at,result_json FROM case_nodes WHERE case_id=? ORDER BY created_at,node_id', (case_id,))
            rows = list(cursor.fetchall())
            c.require({node['node_id'] for node in workspace['nodes']}=={row[0] for row in rows},
                      'A case revision is still being committed. Retry the preview after it finishes.', 'revision_in_progress',409)
            execute("SELECT username,node_id FROM investigation_request_checkpoints WHERE case_id=? AND status='completed'", (case_id,))
            claims = list(cursor.fetchall())
            execute('SELECT document_json FROM case_workspace_revisions WHERE case_id=? ORDER BY revision', (case_id,))
            revisions = [json.loads(row[0]) for row in cursor.fetchall()]
        root_ids = {row[0] for row in rows if not row[1]}
        owners = {row[0] for row in claims if row[1] in root_ids and row[0] and row[0] != 'auth_disabled'}
        c.require(len(owners) == 1, 'Historical case ownership is not recorded unambiguously. Export requires a bounded explicit assignment.', 'ownership_unavailable', 409)
        owner = next(iter(owners))
        public = []
        for node_id, parent_id, created, raw in rows:
            result = project_public_result(json.loads(raw))
            public.append({'node_id': node_id, 'parent_node_id': parent_id or '', 'created_at': created, 'result': result, 'stored_sha256': c.digest(json.loads(raw)), 'recorded_actor': json.loads(raw).get('recorded_actor') or None})
        workspace = deepcopy(workspace)
        workspace['_export_note_revisions'] = [{'revision': item['revision'], 'notes': item.get('notes', '')} for item in revisions]
        return owner, workspace, public

    def owner(self, case_id):
        """Known-case guard. Unknown historical cases keep existing local behavior."""
        from case_workspace_store import transaction
        try:
            with transaction(case_id) as (execute, cursor, case):
                execute("SELECT DISTINCT p.username FROM investigation_request_checkpoints p JOIN case_nodes n ON p.case_id=n.case_id AND p.node_id=n.node_id WHERE p.case_id=? AND p.status='completed' AND (n.parent_node_id IS NULL OR n.parent_node_id='')", (case_id,))
                owners = {row[0] for row in cursor.fetchall() if row[0] and row[0] != 'auth_disabled'}
            return next(iter(owners)) if len(owners) == 1 else None
        except ValueError:
            return None

    def allowed(self, principal, case_id):
        owner = self.owner(case_id)
        return owner is None or owner == principal

    def __call__(self, principal, case_id, revision=0):
        owner, workspace, nodes = self._source(case_id)
        c.require(owner == principal, 'Local case not found.', 'not_found', 404)
        mappings = self.managed['principal_mappings']
        subjects = [key for key, value in mappings.items() if value == principal]
        c.require(len(subjects) == 1, 'Configure an explicit principal mapping before export.', 'principal_mapping_required', 409)
        c.require(nodes, 'The case has no saved evidence.', 'unavailable', 409)
        source_sha = c.digest({'workspace': workspace, 'nodes': [{'node_id': node['node_id'], 'sha256': node['stored_sha256']} for node in nodes], 'owner': owner})
        with self.exchange.db() as db:
            db.execute('BEGIN IMMEDIATE')
            if revision:
                row = db.execute('SELECT owner,projection FROM local_exports WHERE case_id=? AND revision=?', (case_id, revision)).fetchone()
                c.require(row and row[0] == principal, 'Export revision not found.', 'not_found', 404)
                return json.loads(row[1])
            row = db.execute('SELECT revision,source_sha256,projection FROM local_exports WHERE case_id=? ORDER BY revision DESC LIMIT 1', (case_id,)).fetchone()
            if row and row[1] == source_sha: return json.loads(row[2])
            next_revision = row[0] + 1 if row else 1
            projection = self._project(owner, subjects[0], workspace, nodes, next_revision)
            from .publisher import freeze_public_projection
            import uuid
            freeze_public_projection(projection, str(uuid.uuid4()))
            db.execute('INSERT INTO local_exports VALUES(?,?,?,?,?)', (case_id, next_revision, source_sha, owner, c.canonical(projection).decode()))
            return projection

    @staticmethod
    def _chunks(item):
        # Packet/record/fact identities remain original. Wrapper chunk IDs are
        # stable derivatives, and every original fact position is retained.
        packet=item['extensions']['public_packet']
        original_records=packet.get('records',[])
        positions={fact['id']:i for i,fact in enumerate(packet.get('facts',[]))}
        def fragment(rows,number):
            result=deepcopy(item)
            ids={row['record_id'] for row in rows}
            result['records']=deepcopy(rows)
            result['evidence_id']=item['evidence_id'] if number==0 else item['evidence_id']+'/chunk/'+str(number+1)
            public=deepcopy(packet)
            public['records']=[deepcopy(row) for row in original_records if row['id'] in ids]
            public['facts']=[deepcopy(fact) for fact in packet.get('facts',[]) if
                set(fact.get('source_refs',[])) & ids or number==0 and not set(fact.get('source_refs',[])) & {r['id'] for r in original_records}]
            facts={fact['id'] for fact in public['facts']}
            for key in ['source_definitions','derived_evidence']:
                public[key]=[deepcopy(value) for value in packet.get(key,[]) if value.get('fact_id') in facts]
            result['extensions']['public_packet']=public
            result['extensions']['source_packet']={'sha256':c.digest(packet),'record_count':len(original_records),
                'fact_count':len(packet.get('facts',[])),'chunk_number':number+1,
                'fact_ordinals':{key:positions[key] for key in facts}}
            if number:
                result['extensions'].pop('source_analysis',None);result['extensions'].pop('producer_receipts',None)
            result['coverage']={**result['coverage'],'retained_rows':len(rows),
                'complete_result_set':result['coverage']['complete_result_set'] and len(rows)==len(original_records),
                'original_retained_rows':len(original_records)}
            return result
        groups=[];current=[]
        for row in item['records']:
            trial=fragment(current+[row],len(groups))
            if len(c.canonical(trial))>252*1024 and current:
                groups.append(current);current=[]
                trial=fragment([row],len(groups))
            c.require(len(c.canonical(trial))<=252*1024,'A complete retained record cannot fit the evidence chunk bound.','too_large',413)
            current.append(row)
        if current or not groups:groups.append(current)
        output=[fragment(rows,number) for number,rows in enumerate(groups)]
        for chunk in output:
            chunk['extensions']['source_packet']['chunk_count']=len(output)
            c.require(len(c.canonical(chunk))<=256*1024,'Evidence chunk bound exceeded.','too_large',413)
        return output

    @staticmethod
    def _coverage(packet,records):
        original=(packet.get('query') or {}).get('completeness',{})
        returned=original.get('rows_returned')
        return {'returned_rows':returned,'retained_rows':len(records),'selection_method':'published_retained_evidence',
            'complete_result_set':original.get('results_complete') is True and not original.get('preview_limited') and returned==len(records),
            'omitted_rows':max(0,returned-len(records)) if type(returned) is int else None,
            'source_completeness':deepcopy(original)}

    def _project(self, owner, splunk_owner, workspace, nodes, revision):
        managed = self.managed
        evidence, history = [], []
        sources, earliest, latest = [], [], []
        for node in nodes:
            result = node['result']
            packet = deepcopy((result.get('investigation') or {}).get('evidence') or {})
            history.append({'event_id': 'node:' + node['node_id'], 'kind': 'saved_investigation',
                'node_id': node['node_id'], 'parent_node_id': node['parent_node_id'], 'at': utc(node['created_at']),
                'request_id': result.get('request_id'), 'question': result.get('active_question') or result.get('question'),
                'actor': node.get('recorded_actor'), 'authorship': 'Recorded authenticated producer' if node.get('recorded_actor') else 'Not recorded in the original node history'})
            c.require(packet or result.get('selected_tool') != 'splunk_run_query' or not result.get('rows_returned'),
                      'A saved search has no validated public evidence packet; export cannot silently omit it.', 'public_evidence_unavailable', 409)
            if not packet: continue
            c.require(packet.get('packet_id') and isinstance(packet.get('records', []), list), 'Saved public evidence is invalid.')
            records = [dict(record_id=r['id'], ordinal=r['ordinal'], fields=deepcopy(r['fields']),
                            source_refs=deepcopy(r.get('source_refs', []))) for r in packet.get('records', [])]
            item = {'schema_version': 'legion.evidence/1.0', 'case_id': workspace['case_id'],
                'evidence_id': packet['packet_id'], 'source_node_id': node['node_id'], 'packet_ref': packet['packet_id'],
                'query_ref': (packet.get('query') or {}).get('id'), 'records': records,
                'recorded_at': utc(node['created_at']), 'coverage': self._coverage(packet,records),
                'extensions': {'public_packet': packet, 'source_request_id': result.get('request_id'),
                    'source_analysis': deepcopy((result.get('investigation') or {}).get('analysis') or {}),
                    'producer_receipts': [deepcopy(call) for call in result.get('actual_model_calls',[]) if call.get('success') is True and call.get('role') in ['security_reviewer','evidence_reviewer','analyst_reviewer']]}}
            args = result.get('executed_query_args') or {}
            if result.get('execution_reproduction', {}).get('status') == 'available':
                low, high = int(args['earliest_time']), int(args['latest_time'])
                c.bounds({'earliest': low, 'latest': high})
                item['executed_search'] = {'spl': args['query'], 'earliest': low, 'latest': high,
                    'execution_status': result.get('execution_status'), 'query_sha256': result['execution_reproduction']['query_sha256'],
                    'requesting_principal': owner, 'execution_principal': managed.get('search_execution_principal'),
                    'provenance': 'Verified saved execution receipt; no search on export'}
                earliest.append(low); latest.append(high)
            elif result.get('execution_reproduction', {}).get('status') == 'source_branches_available':
                from case_workspace import _has_saved_search_evidence
                c.require(_has_saved_search_evidence(result),
                    'Successful source branches lack verified saved receipts; export cannot silently omit their evidence.',
                    'public_evidence_unavailable', 409)
                # Keep the existing exchange schema. Several child searches
                # cannot be represented as one actually executed parent SPL.
                receipts = deepcopy(result['execution_reproduction']['source_queries'])
                item['extensions']['source_search_receipts'] = receipts
                item['extensions']['source_execution'] = deepcopy(result['source_execution'])
                for receipt in receipts:
                    if receipt['status'] not in {'complete', 'incomplete'}:
                        continue
                    args = receipt['query_args']
                    low, high = int(args['earliest_time']), int(args['latest_time'])
                    c.bounds({'earliest': low, 'latest': high})
                    earliest.append(low); latest.append(high)
            for source in (packet.get('query') or {}).get('scope', []):
                value = deepcopy(source)
                if value not in sources: sources.append(value)
            evidence.extend(self._chunks(item))
        history.extend(deepcopy(workspace.get('activities', [])))
        revisions = {item['revision']: item for item in workspace.get('_export_note_revisions', [])}
        for activity in workspace.get('activities', []):
            if activity.get('kind') == 'metadata' and 'notes' in activity.get('detail', '').split('Updated ')[-1].split(', '):
                saved = revisions.get(activity['revision'])
                if saved is not None:
                    history.append({'event_id': activity['id'] + ':notes', 'kind': 'analyst_note', 'origin': 'legion',
                        'actor': activity.get('actor') or None, 'at': utc(activity['at']), 'source_revision': activity['revision'],
                        'text': saved['notes']})
        created, updated = utc(workspace['created_at']), utc(workspace['updated_at'])
        now = datetime.now(timezone.utc)
        expires = (max(now, c.timestamp(updated)) + timedelta(days=30)).isoformat().replace('+00:00', 'Z')
        manifest = {'schema_version': 'legion.case/1.0', 'workspace_id': managed['workspace_id'],
            'origin_instance_id': managed['origin_instance_id'], 'case_id': workspace['case_id'],
            'revision': revision, 'parent_revision': revision - 1 or None,
            'title': (workspace.get('title') or workspace['original_question'])[:200],
            'original_question': workspace['original_question'], 'owner': {'issuer': 'legion:' + managed['origin_instance_id'], 'subject': owner},
            'status': {'investigating': 'in_progress', 'resolved': 'closed'}.get(workspace.get('status'), workspace.get('status', 'open')),
            'scope': {'connection_id': 'splunk-primary', 'sources': sources,
                'earliest': min(earliest) if earliest else None, 'latest': max(latest) if latest else None,
                'time_basis': 'absolute' if earliest else 'not_recorded'},
            'entities': [], 'brief': str(nodes[-1]['result'].get('summary') or 'Published retained investigation evidence. See original history for recorded steps.')[:32768],
            'open_questions': [q for q in str(workspace.get('open_questions') or '').splitlines() if q],
            'evidence_ids': [item['evidence_id'] for item in evidence], 'source_node_ids': [n['node_id'] for n in nodes],
            'created_at': created, 'updated_at': updated, 'expires_at': expires,
            'extensions': {'local_workspace_revision': workspace['revision'], 'ownership_provenance': 'Completed authenticated root request checkpoint', 'local_assigned_owner': workspace.get('owner')}}
        return {'manifest': manifest, 'evidence': evidence, 'history': history,
            'policy': {'owner': splunk_owner, 'readers': [], 'annotators': [], 'executors': [],
                       'sharing_policy_id': 'private-30d', 'retention_days': 30}}
