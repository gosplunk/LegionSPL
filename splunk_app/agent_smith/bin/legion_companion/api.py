"""Small shared JSON router for the native REST adapter and isolated HTTP harness."""
from .contracts import Error,require,fields,search_url


def route(service,actor,method,path,query,body):
    parts=[x for x in path.strip('/').split('/') if x]
    if parts==['capabilities'] and method=='GET':return service.capabilities(actor)
    if parts==['maintenance'] and method=='POST':
        fields(body,['action'],['action']);require(body['action']=='purge_expired','Unsupported maintenance action.')
        return service.maintenance(actor)
    if parts==['activity'] and method=='GET':return service.recent_activity(actor)
    if parts==['publications'] and method=='POST':return service.delegated_publish(actor,body) if 'publication' in body else service.publish(actor,body)
    if parts==['cases'] and method=='GET':
        filters=dict(query)
        for key in ['offset','limit']:
            if key in filters:
                try:filters[key]=int(filters[key])
                except ValueError:raise Error('invalid_filter','Invalid pagination value.')
        return service.list_cases(actor,filters)
    if len(parts)==2 and parts[0]=='operations' and method=='GET':return service.operation(actor,parts[1])
    if len(parts)>=2 and parts[0]=='cases':
        key=parts[1]
        require(len(key)==64 and all(x in '0123456789abcdef' for x in key),'Case not found.','not_found',404)
        if len(parts)==2 and method=='GET':
            revision=query.get('revision')
            try:revision=int(revision) if revision is not None else None
            except ValueError:raise Error('invalid_revision','Invalid revision.')
            return service.detail(actor,key,revision)
        if len(parts)==3:
            resource=parts[2]
            if resource=='access-proof' and method=='POST':return service.access_proof(actor,key,body)
            if resource=='attachment-read' and method=='POST':return service.delegated_attachment(actor,key,body)
            if resource=='collection-plan' and method in ['GET','POST']:return service.collection_plan(actor,key,body if method=='POST' else None)
            if resource=='notes' and method=='POST':return service.note(actor,key,body)
            if resource=='intake' and method=='POST':return service.intake(actor,key,body)
            if resource=='operations' and method=='POST':return service.execute(actor,key,body)
            if resource=='continue' and method=='POST':return service.continue_case(actor,key,body)
            if resource=='policy' and method=='POST':return service.set_policy(actor,key,body)
            if resource=='purge' and method=='POST':
                fields(body,['confirmation'],['confirmation']);require(body['confirmation']==key,'Explicit case-key confirmation required.')
                return service.purge(actor,key)
            if resource=='export' and method=='GET':
                actor.need('legion_case_publish');return service.detail(actor,key)
            if resource=='job-preview' and method=='GET':
                try:offset=int(query.get('offset','0'))
                except ValueError:raise Error('invalid_offset','Invalid result offset.')
                return service.preview_job(actor,key,query.get('sid'),offset)
            if resource=='search-link' and method=='GET':
                snap=service.detail(actor,key);e=next((e for e in snap['evidence'] if e['evidence_id']==query.get('evidence_id')),None)
                if e is None:
                    e=next((a['content'] for a in snap['activities'] if a['type']=='evidence_intake' and a['content']['evidence_id']==query.get('evidence_id')),None)
                require(e and e.get('executed_search'),'Saved search not found.','not_found',404)
                return {'url':search_url(e['executed_search']),'execution':'not_dispatched','warning':'Retained results may differ from a later rerun.'}
        if len(parts)==4 and parts[2]=='attachments' and method=='GET':
            return service.attachment(actor,key,parts[3],query.get('thumbnail')=='1')
    raise Error('not_found','Resource not found.',404)
