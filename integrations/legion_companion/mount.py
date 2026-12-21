"""Optional handlers for a separate protected Legion exchange page and explicit Save.
The supplied patch adds only dispatch hooks, guarded by server.companion_endpoint.
"""
import html
import uuid
from urllib.parse import urlsplit,parse_qs
from legion_companion import contracts as c
from .publisher import freeze_public_projection


def _safe(value):return html.escape(str(value),quote=True)


def _projection_page(snapshot,locator=None,can_open_local=False):
    import json
    m=snapshot['manifest']
    evidence=''.join('<details><summary>'+_safe(e['evidence_id'])+'</summary><pre>'+_safe(json.dumps(e,indent=2,ensure_ascii=False))+'</pre></details>' for e in snapshot['evidence'])
    history=''.join('<li><pre>'+_safe(json.dumps(h,indent=2,ensure_ascii=False))+'</pre></li>' for h in snapshot['history'])
    notes=''.join('<article><h3>'+_safe(a['actor']['subject'])+' · '+_safe(a['origin'])+'</h3><p>Revision '+str(a['base_revision'])+' · '+_safe(a['recorded_at'])+'</p><pre>'+_safe(a['content'].get('text') or json.dumps(a['content'],indent=2,ensure_ascii=False))+'</pre></article>' for a in snapshot['activities'])
    attachments=''
    if locator:
        for activity in snapshot['activities']:
            content=activity.get('content',{})
            if activity['type']=='evidence_intake' and content.get('kind')=='image':
                route='/companion/attachments/'+locator+'/'+activity['activity_id']
                attachments+='<figure><a href="'+_safe(route)+'" target="_blank" rel="noopener"><img style="max-width:100%;max-height:280px" src="'+_safe(route)+'?thumbnail=1" alt="'+_safe(content.get('caption') or 'Analyst-provided screenshot')+'"/></a><figcaption>'+_safe(content.get('caption') or 'Analyst-provided screenshot')+' · '+_safe(activity['actor']['subject'])+'</figcaption></figure>'
    local_link='<p><a href="/investigation?case_id='+_safe(m['case_id'])+'">Open current original case in Investigation</a> · Current local revisions are preserved. Imported activities remain separately attributed below.</p>' if can_open_local else ''
    return '<main class="card"><p>Published shared projection · access revalidated with Splunk</p><h1>'+_safe(m['title'])+'</h1><p>Original case '+_safe(m['case_id'])+' · Revision '+str(m['revision'])+'</p><p>'+_safe(m['brief'])+'</p>'+local_link+'<h2>Original question</h2><p>'+_safe(m['original_question'])+'</p><h2>Evidence</h2>'+evidence+attachments+'<h2>Original history</h2><ul>'+history+'</ul><h2>Imported notes and activities</h2>'+notes+'<p>Opening this page performs no search or model execution. This projection is protected separately from legacy local-case routes.</p></main>'


def handle(handler,method):
    """Return False for unrelated routes; do not import/call this unless configured."""
    endpoint=getattr(handler.server,'companion_endpoint',None)
    if endpoint is None:return False
    url=urlsplit(handler.path)
    if not (url.path.startswith('/api/companion/v1/') or url.path.startswith('/companion/')):return False
    query={k:v[-1] for k,v in parse_qs(url.query).items()}
    try:
        if url.path.startswith('/api/companion/v1/'):
            # Dedicated scoped integration bearer, independently checked by Endpoint.
            body={}
            if method=='POST':
                from scripts.bounded_http import read_bounded_request_body
                length=int(handler.headers.get('Content-Length','0'))
                c.require(0<length<=c.MAX_BODY,'Invalid exchange body size.','too_large',413)
                body=c.parse(read_bounded_request_body(handler.rfile,getattr(handler,'connection',None),length))
            result=endpoint.handle(method,handler.path,dict(handler.headers),body)
            handler._json(200,result);return True
        if not handler._require_auth(api_mode=False):return True
        user=handler._authenticated_user()
        c.require(user and user.get('username') not in [None,'','auth_disabled'],'Normal authenticated Legion login required.','unauthenticated',401)
        principal=user['username']
        if url.path.startswith('/companion/attachments/') and method=='GET':
            import base64,hashlib
            parts=url.path.strip('/').split('/')
            c.require(len(parts)==4,'Attachment not found.','not_found',404)
            locator,activity_id=parts[2:]
            snapshot=endpoint.exchange.open(principal,locator)
            activity=next((item for item in snapshot['activities'] if item['activity_id']==activity_id and item['type']=='evidence_intake' and item['content']['kind']=='image'),None)
            c.require(activity,'Attachment not found.','not_found',404)
            mappings=endpoint.configuration.settings().get('principal_mappings',{})
            subjects=[key for key,value in mappings.items() if value==principal]
            c.require(len(subjects)==1,'Explicit current principal mapping required.','forbidden',403)
            thumbnail=query.get('thumbnail')=='1'
            result=endpoint.configuration.http().request('POST','/services/legion_companion/v1/cases/'+snapshot['case_key']+'/attachment-read',
                dict(principal=subjects[0],activity_id=activity_id,thumbnail=thumbnail))
            raw=base64.b64decode(result['data_base64'],validate=True)
            expected=activity['content']['thumbnail_sha256'] if thumbnail else activity['content']['sha256']
            c.require(hashlib.sha256(raw).hexdigest()==expected,'Attachment integrity check failed.','integrity_unavailable',503)
            endpoint.record('attachments',dict(state='completed',operation_id=activity_id))
            handler.send_response(200);handler.send_header('Content-Type',result['mime'])
            handler.send_header('Content-Length',str(len(raw)));handler.send_header('Cache-Control','private, no-store')
            handler.send_header('Content-Security-Policy',"default-src 'none'; sandbox")
            handler.end_headers();handler.wfile.write(raw);return True
        if url.path.startswith('/companion/cases/') and method=='GET':
            snapshot=endpoint.handle(method,handler.path,{},user=principal)
            exporter=endpoint.exchange.load_local_authorized
            local=bool(hasattr(exporter,'owner') and exporter.owner(snapshot['manifest']['case_id'])==principal)
            handler._html(200,_projection_page(snapshot,url.path.rsplit('/',1)[-1],local),title='Published Legion case');return True
        if url.path=='/companion/publish' and method=='GET':
            c.require(endpoint.exchange.load_local_authorized is not None,'Authorized export hook is unavailable.','unavailable',503)
            case_id=c.text(query.get('case_id'),200,'case_id');revision=int(query.get('revision','0'))
            source=endpoint.exchange.load_local_authorized(principal,case_id,revision)
            c.require(source,'Local case not found.','not_found',404)
            preview=freeze_public_projection(source,endpoint.exchange.publication_operation(principal,source));m=preview['manifest']
            body='<main class="card"><h1>Save to Splunk</h1><p>'+_safe(m['title'])+' · Exact exchange revision '+str(m['revision'])+'</p><p>Workspace '+_safe(m['workspace_id'])+' · '+str(len(preview['evidence']))+' evidence items · '+str(len(c.canonical(preview)))+' bytes</p><p>Retained audience: '+_safe(', '.join([preview['policy']['owner']]+preview['policy']['readers']))+'</p><p>Expires '+_safe(m['expires_at'])+'</p><p>Original IDs, executed SPL, absolute time and history are preserved. No searches or model reviews run when saving.</p><form method="post" action="/companion/save">'
            for key,value in dict(case_id=case_id,revision=m['revision'],operation_id=preview['operation_id'],preview_sha256=c.digest(source),csrf=endpoint.publication_csrf(principal,handler.headers.get('Cookie',''))).items():body+='<input type="hidden" name="'+key+'" value="'+_safe(value)+'"/>'
            body+='<button type="submit">Save this revision to Splunk</button></form></main>'
            handler._html(200,body,title='Save to Splunk');return True
        if url.path=='/companion/save' and method=='POST':
            # Legion's no-referrer policy can produce a null Origin for normal
            # browser navigation forms. A purpose/session/user-bound CSRF token
            # remains mandatory; an explicitly foreign Origin is still denied.
            c.require(getattr(endpoint,'public_origin',None) and handler.headers.get('Origin') in [None,'null',endpoint.public_origin],
                      'Same-origin publication form required.','forbidden',403)
            c.require(hasattr(endpoint,'broker_for_principal'),'Publisher connection is unavailable.','unavailable',503)
            length=int(handler.headers.get('Content-Length','0'));c.require(0<length<=16384,'Publication form too large.','too_large',413)
            from scripts.bounded_http import read_bounded_request_body
            form={k:v[-1] for k,v in parse_qs(read_bounded_request_body(handler.rfile,getattr(handler,'connection',None),length).decode('utf-8')).items()}
            c.fields(form,['case_id','revision','operation_id','preview_sha256','csrf'],['case_id','revision','operation_id','preview_sha256','csrf'])
            endpoint.verify_publication_csrf(principal,handler.headers.get('Cookie',''),form['csrf'])
            def frozen(source,operation):
                c.require(c.digest(source)==form['preview_sha256'],'Local projection changed; review the save preview again.','revision_conflict',409)
                return freeze_public_projection(source,operation)
            endpoint.exchange.prepare_publication(principal,form['case_id'],int(form['revision']),form['operation_id'],frozen)
            result=endpoint.exchange.publish(principal,form['operation_id'],endpoint.broker_for_principal(principal))
            endpoint.record('case_publish_read',dict(result,operation_id=form['operation_id']))
            body='<main class="card"><h1>'+('Saved in Splunk' if result['state']=='committed' else 'Save failed' if result['state']=='failed' else 'Save outcome unknown')+'</h1><p>Operation '+_safe(form['operation_id'])+'</p><p>'+_safe(result.get('message') or 'Committed revision '+str(result.get('revision')))+'</p>'
            if result['state']=='unknown':
                body+='<p>Resubmit the same form to reconcile this exact publication. Do not create a new publication ID.</p><form method="post" action="/companion/save">'
                for key,value in form.items():body+='<input type="hidden" name="'+key+'" value="'+_safe(value)+'"/>'
                body+='<button type="submit">Check / retry this same publication</button></form>'
            handler._html(200,body+'</main>',title='Publication receipt');return True
        raise c.Error('not_found','Companion resource not found.',404)
    except c.Error as exc:handler._json(exc.status,exc.body());return True
    except (ValueError,TypeError,UnicodeError):handler._json(422,c.Error('invalid_request','Invalid exchange request.').body());return True
    except Exception:handler._json(503,c.Error('integration_unavailable','Configured exchange adapter is unavailable.',503).body());return True
