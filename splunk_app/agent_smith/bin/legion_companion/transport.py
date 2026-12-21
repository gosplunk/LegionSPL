"""Verified TLS only, fixed configured destinations, no redirects or POST retries."""
import http.client
import json
import socket
import ssl
from urllib.parse import urlsplit,quote,urlencode
from .contracts import Error,require,parse,canonical,digest,text


class HTTPSJSON:
    def __init__(self,base,token,ca_bundle=None,local_tls_name=None,timeout=12):
        url=urlsplit(base)
        require(url.scheme=='https' and url.hostname and not url.username and not url.password and not url.query and not url.fragment,
                'A credential-free HTTPS base URL is required.','configuration',503)
        require(url.path in ('','/'),'Base URL must be an origin.','configuration',503)
        self.host,self.port=url.hostname,url.port or 443
        self.token,self.timeout=token,timeout
        self.context=ssl.create_default_context(cafile=ca_bundle)
        self.tls_name=local_tls_name or self.host
        if local_tls_name:require(self.host in ['127.0.0.1','localhost','::1'],'TLS routing override is local-only.','configuration',503)

    def request(self,method,path,payload=None,max_bytes=16*1024*1024):
        require(path.startswith('/') and not path.startswith('//') and '\r' not in path and '\n' not in path,'Invalid API path.')
        conn=http.client.HTTPSConnection(self.tls_name,self.port,context=self.context,timeout=self.timeout)
        if self.tls_name!=self.host:
            conn._create_connection=lambda addr,timeout,*a,**kw:socket.create_connection((self.host,self.port),timeout)
        headers={'Authorization':self.token,'Accept':'application/json','Content-Type':'application/json'}
        try:
            conn.request(method,path,body=canonical(payload) if payload is not None else None,headers=headers)
            response=conn.getresponse();raw=response.read(max_bytes+1)
            require(len(raw)<=max_bytes,'Upstream response exceeds the limit.','upstream_too_large',502)
            if response.status>=300:
                # Never return raw upstream bodies (they may contain sensitive exception details).
                raise Error('upstream_error','Configured service returned HTTP %d.'%response.status,response.status if response.status in [401,403,404,409,413,422,428,429,503] else 502)
            if not raw:return {}
            return json.loads(raw)
        except ssl.SSLCertVerificationError as exc:
            raise Error('tls_validation_failed','The configured certificate chain or hostname could not be verified.',503) from exc
        except (OSError,ssl.SSLError,http.client.HTTPException,ValueError) as exc:
            raise Error('upstream_unavailable','Configured service or trusted TLS connection is unavailable.',503) from exc
        finally:conn.close()


class LegionClient:
    def __init__(self,http,base):self.http,self.base=http,base.rstrip('/')
    def capabilities(self):
        result=self.http.request('GET','/api/companion/v1/capabilities')
        require(result.get('schema_version')=='legion.case-exchange/1.0','Legion exchange protocol is incompatible.','version_mismatch',503)
        return dict(result,available=True)
    def import_case(self,actor,snapshot,operation):
        return self.http.request('POST','/api/companion/v1/import',dict(schema_version='legion.case-exchange/1.0',operation_id=operation,
            requesting_principal=actor.subject,snapshot=snapshot))
    def collection_plan(self,actor,snapshot,selected_evidence_refs=None):
        return self.http.request('POST','/api/companion/v1/collection-plan',dict(schema_version='legion.case-exchange/1.0',
            requesting_principal=actor.subject,snapshot=snapshot,selected_evidence_refs=selected_evidence_refs))
    def submit(self,actor,snapshot,payload):
        return self.http.request('POST','/api/companion/v1/operations',dict(schema_version='legion.case-exchange/1.0',
            requesting_principal=actor.subject,snapshot=snapshot,request=payload))
    def status(self,actor,operation):return self.http.request('GET','/api/companion/v1/operations/'+quote(operation,safe='')+'?'+urlencode({'principal':actor.subject}))
    def continuation_url(self,locator):
        text(locator,128,'continuation locator')
        require(all(c in 'abcdef0123456789' for c in locator),'Invalid continuation locator.','invalid_receipt',502)
        return self.base+'/companion/cases/'+locator


class SearchJobs:
    """Existing-job reads under the caller's actual Splunk session. Never creates jobs."""
    def __init__(self,http):self.http=http
    def _metadata(self,sid):
        text(sid,200,'SID');require(all(c.isalnum() or c in '._-' for c in sid),'Invalid SID.')
        obj=self.http.request('GET','/services/search/jobs/'+quote(sid,safe='')+'?output_mode=json')
        require(obj.get('entry'),'Job is unavailable or expired.','job_unavailable',404)
        entry=obj['entry'][0];job=entry['content']
        require(job.get('isDone') in [True,1,'1'] and job.get('dispatchState')=='DONE','Only completed jobs can be retained.','job_not_complete',409)
        spl=job.get('search');text(spl,65536,'executed SPL')
        from datetime import datetime
        def absolute(value):
            try:
                numeric=float(value)
                require(numeric.is_integer(),'Job time must have whole-second absolute bounds.')
                return int(numeric)
            except (ValueError,TypeError):
                try:
                    dt=datetime.fromisoformat(str(value).replace('Z','+00:00'))
                    require(dt.tzinfo is not None,'Job time zone is missing.')
                    return int(dt.timestamp())
                except (ValueError,TypeError) as exc:raise Error('absolute_time_unavailable','Job metadata lacks absolute bounds.',409) from exc
        earliest,latest=absolute(job.get('earliestTime')),absolute(job.get('latestTime'))
        require(earliest<latest,'Job absolute bounds are invalid.','absolute_time_unavailable',409)
        saved=dict(spl=spl,earliest=earliest,latest=latest,sid=sid,app=entry.get('acl',{}).get('app','search'),
                   execution_principal=entry.get('acl',{}).get('owner'),execution_status='complete',completed_at=job.get('doneProgress') and job.get('updated'))
        return saved,int(job.get('resultCount',0))
    def _rows(self,sid,offset,count):
        obj=self.http.request('GET','/services/search/jobs/'+quote(sid,safe='')+'/results?'+urlencode({'output_mode':'json','offset':offset,'count':count}))
        require(isinstance(obj.get('results'),list),'Job results are unavailable.','job_unavailable',404)
        return obj['results']
    def preview(self,actor,sid,offset=0):
        from .contracts import integer
        integer(offset,0,950,'offset');saved,total=self._metadata(sid);rows=self._rows(sid,offset,50)
        return dict(executed_search=saved,job_sha256=digest(saved),total_rows=total,offset=offset,
            rows=[dict(ordinal=offset+i,fields=row) for i,row in enumerate(rows)])
    def snapshot(self,actor,sid,ordinals):
        saved,total=self._metadata(sid);records=[]
        # Fetch selected contiguous pages, capped at 1000 observed positions and 100 selected rows.
        pages={n//100 for n in ordinals};rows={}
        for page in sorted(pages):
            rows.update({page*100+i:row for i,row in enumerate(self._rows(sid,page*100,100))})
        for ordinal in sorted(ordinals):
            require(ordinal in rows,'Selected job row is no longer available.','job_changed',409)
            row=rows[ordinal]
            records.append(dict(record_id='record:'+digest([sid,ordinal,row]),ordinal=ordinal,fields=row))
        result=dict(executed_search=saved,job_sha256=digest(saved),records=records,
            coverage=dict(returned_rows=total,retained_rows=len(records),selection_method='analyst_selected',complete_result_set=total==len(records),omitted_rows=max(0,total-len(records))))
        require(len(canonical(result))<=256*1024,'Selected result snapshot exceeds 256 KiB.','too_large',413)
        return result
