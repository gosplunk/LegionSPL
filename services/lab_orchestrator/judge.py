"""Pinned reader for the migrated SPLJudge LAN development APIs."""
import hashlib
import json
import urllib.request

RELEASE='repo-q2-curated-16-offline-review-20261027'
MANIFEST='f89b119045b24557f1cc63da0799ad6951a1c785bf6ac0012ca01932bfcf2bae'
SCHEMA='d48eb39dbef7b93507e5bc5a743d966b5fd433f2d2d113b38048d7e6c9ca1aac'


def sha(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):return None


def request(port,path):
    # The migration explicitly established anonymous HTTP on this LAN host.
    # No credentials cross this transport. Artifacts are byte-pinned to
    # independently read canonical release/review records over trusted SSH.
    if port not in {8796,8797} or not path.startswith('/'):
        raise ValueError('Unknown SPLJudge reader route')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open('http://192.0.2.49:'+str(port)+path,timeout=8) as response:
        wire=response.read(2*1024*1024+1)
    if len(wire)>2*1024*1024:raise ValueError('SPLJudge reply exceeds bound')
    return json.loads(wire)


def health():
    status=request(8796,'/health');version=request(8796,'/version')
    if status.get('service')!='SPLJudge' or version.get('schema_sha256')!=SCHEMA or status.get('native_authority') is not False:
        raise ValueError('SPLJudge engine identity mismatch')
    release=request(8797,'/v1/releases/'+RELEASE)
    if sha(release['manifest'])!=MANIFEST or release['manifest'].get('member_count')!=78:
        raise ValueError('SPLJudge selected release differs')
    return {'state':'available','engine_version':version,'native_authority':False,
            'selected_release':RELEASE,'manifest_sha256':MANIFEST,'member_count':78,
            'default_activated':release['manifest'].get('activated'),'judging_authority':'NONE',
            'authentication':'migration-authorized anonymous LAN read/screen; privileged writes unchanged'}


def search_record(record_id,expected_sha):
    if not __import__('re').fullmatch(r'q2\.query\.\d{2}',record_id):raise ValueError('Unknown reviewed query')
    value=request(8797,'/v1/searches/'+record_id+'?release='+RELEASE)
    if value.get('release_id')!=RELEASE or value.get('manifest_sha256')!=MANIFEST or value.get('sha256')!=expected_sha or sha(value['data'])!=expected_sha:
        raise ValueError('SPLJudge artifact or membership pin differs')
    return value['data']
