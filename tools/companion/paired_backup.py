#!/usr/bin/env python3
"""Consistent app-scoped KV/blob backup and non-destructive native restore rehearsal.

Run as the Splunk process owner. Restore always creates fresh isolated collections;
this tool has no operation that overwrites the installed companion collections.
The paired logical recovery is rehearsable on the same standalone Splunk host.
A supported native app archive is retained alongside it for operator rollback.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import sys
import time
from urllib.parse import urlencode
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'splunk_app/agent_smith/bin'),str(ROOT/'splunk_app/agent_smith/bin/vendor')]
from legion_companion import contracts as c
from legion_companion.storage import KVStore, ProtectedFiles, COLLECTIONS


class Management:
    def __init__(self, settings):
        from legion_companion.transport import HTTPSJSON
        self.transport=HTTPSJSON(settings['url'],settings['authorization'],ca_bundle=settings['ca_bundle'],
                                 local_tls_name=settings.get('local_tls_name'),timeout=30)

    def request(self,method,path,payload=None,form=False):
        if not form:return self.transport.request(method,path,payload)
        t=self.transport
        connection=http.client.HTTPSConnection(t.tls_name,t.port,context=t.context,timeout=30)
        if t.tls_name!=t.host:
            connection._create_connection=lambda address,timeout,*a,**k:socket.create_connection((t.host,t.port),timeout)
        try:
            connection.request(method,path,urlencode(payload),{'Authorization':t.token,'Content-Type':'application/x-www-form-urlencoded'})
            response=connection.getresponse();raw=response.read(c.MAX_BODY)
            c.require(response.status<300,'Native backup/config request was rejected.','native_backup_failed',response.status)
            return json.loads(raw) if raw else {}
        finally:connection.close()


def private(path):
    c.require(path.is_file() and not path.is_symlink() and path.stat().st_uid==os.geteuid() and path.stat().st_mode & 0o077==0,
              'Credential files must be private regular files owned by the operator.')
    return json.loads(path.read_text())


def _blobs(root):
    result={}
    for path in sorted((root/'blobs').glob('*/*')):
        c.require(path.is_file() and not path.is_symlink() and re.fullmatch(r'[a-f0-9]{64}',path.name)
                  and re.fullmatch(r'[a-f0-9]{64}',path.parent.name),'Invalid attachment path.')
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        c.require(digest==path.name,'Attachment digest differs.','integrity_unavailable',503)
        result[str(path.relative_to(root))]=digest
    return result


def backup(http,storage,target,native_directory):
    c.require(not target.exists(),'Choose a new private backup directory.')
    target.mkdir(mode=0o700,parents=False)
    files=ProtectedFiles(storage)
    with files.lock():
        store=KVStore(http)
        documents={name:list(store.scan(name)) for name in COLLECTIONS}
        for group in documents.values():
            for doc in group:c.require(c.digest(doc['value'])==doc['sha256'],'KV integrity check failed.')
        blobs=_blobs(files.root)
        shutil.copytree(files.root/'blobs',target/'blobs')
        os.chmod(target/'blobs',0o700)
        archive='legion_companion_'+str(int(time.time()))
        http.request('POST','/services/kvstore/backup/create?output_mode=json',{'archiveName':archive,'appName':'agent_smith'},form=True)
        native=native_directory/(archive+'.tar.gz')
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            status=http.request('GET','/services/kvstore/status?output_mode=json')['entry'][0]['content']['current']
            if native.exists() and str(status.get('backupRestoreStatus','')).lower()=='ready':break
            time.sleep(.25)
        c.require(native.exists() and str(status.get('backupRestoreStatus','')).lower()=='ready','Native app archive did not complete.','native_backup_failed',503)
        shutil.copyfile(native,target/'native-agent_smith.tar.gz');os.chmod(target/'native-agent_smith.tar.gz',0o600)
        snapshot={'schema_version':'legion.companion-paired-backup/1.0','created_at':c.now(),
            'writer_lock':'held across all KV reads, blob copy and native app archive',
            'documents':documents,'blobs':blobs,'native_archive_sha256':hashlib.sha256((target/'native-agent_smith.tar.gz').read_bytes()).hexdigest()}
        encoded=c.canonical(snapshot)
        fd=os.open(target/'snapshot.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(encoded);stream.flush();os.fsync(stream.fileno())
        (target/'snapshot.sha256').write_text(hashlib.sha256(encoded).hexdigest()+'\n')
    return {'state':'backed_up','path':str(target),'documents':{key:len(value) for key,value in documents.items()},'blobs':len(blobs),'sha256':hashlib.sha256(encoded).hexdigest()}


def restore_isolated(http,source,target,prefix):
    c.require(re.fullmatch(r'legion_restore_[a-z0-9]{8,24}',prefix),'Use an isolated legion_restore_<nonce> prefix.')
    c.require(not target.exists(),'Choose a new private restore storage directory.')
    raw=(source/'snapshot.json').read_bytes()
    c.require(hashlib.sha256(raw).hexdigest()==(source/'snapshot.sha256').read_text().strip(),'Backup manifest digest differs.')
    snapshot=json.loads(raw)
    c.require(snapshot.get('schema_version')=='legion.companion-paired-backup/1.0','Backup schema differs.')
    c.require(hashlib.sha256((source/'native-agent_smith.tar.gz').read_bytes()).hexdigest()==snapshot['native_archive_sha256'],'Native archive digest differs.')
    names={key:prefix+'_'+key for key in COLLECTIONS}
    configuration='/servicesNS/nobody/agent_smith/storage/collections/config/'
    for name in names.values():
        try:http.request('GET',configuration+name+'?output_mode=json')
        except c.Error as exc:c.require(exc.status==404,'Cannot establish isolated collection absence.')
        else:raise c.Error('restore_conflict','Restore will never overwrite an existing collection.',409)
    # No installed collection is deleted or restored by this procedure.
    for name in names.values():
        http.request('POST',configuration+'?output_mode=json',{'name':name},form=True)
        http.request('POST',configuration+name+'/acl?output_mode=json',{'perms.read':'admin','perms.write':'admin','sharing':'app','owner':'nobody'},form=True)
        entry=http.request('GET',configuration+name+'?output_mode=json')['entry'][0]
        acl=entry.get('acl') or entry.get('content',{}).get('eai:acl') or {}
        c.require(acl.get('perms',{}).get('read')==['admin'] and acl.get('perms',{}).get('write')==['admin'],'Restore collection permissions must be admin-only.')
    for key,name in names.items():
        documents=snapshot['documents'][key]
        for offset in range(0,len(documents),100):
            http.request('POST','/servicesNS/nobody/agent_smith/storage/collections/data/'+name+'/batch_save',documents[offset:offset+100])
    files=ProtectedFiles(target)
    shutil.rmtree(files.root/'blobs')
    shutil.copytree(source/'blobs',files.root/'blobs')
    c.require(_blobs(files.root)==snapshot['blobs'],'Restored attachment set differs.')
    restored=KVStore(http,collections=names)
    for key in COLLECTIONS:
        original={doc['_key']:c.digest(doc['value']) for doc in snapshot['documents'][key]}
        actual={doc['_key']:c.digest(doc['value']) for doc in restored.scan(key)}
        c.require(original==actual,'Restored KV documents differ.')
    from legion_companion.service import Companion,Principal
    service=Companion(restored,files,{'workspace_id':'restore-rehearsal'})
    actor=Principal('restore-operator',{'legion_case_admin'})
    cases=service.list_cases(actor)['cases']
    for item in cases:service.detail(actor,item['case_key'])
    return {'state':'restored_and_verified','isolated_collections':names,'storage':str(target),'cases_read':len(cases),
            'blobs':len(snapshot['blobs']),'method':'paired logical KV/blob restore through native Splunk REST; native archive retained and integrity checked, not replayed over live app'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['backup','restore-isolated'])
    p.add_argument('--credentials',required=True,type=Path)
    p.add_argument('--storage',required=True,type=Path)
    p.add_argument('--backup',required=True,type=Path)
    p.add_argument('--native-archive-directory',type=Path,default=Path('/opt/splunk/var/lib/splunk/kvstorebackup'))
    p.add_argument('--isolated-prefix')
    args=p.parse_args()
    http=Management(private(args.credentials))
    result=backup(http,args.storage,args.backup,args.native_archive_directory) if args.action=='backup' else restore_isolated(http,args.backup,args.storage,args.isolated_prefix or '')
    print(json.dumps(result,indent=2))


if __name__=='__main__':main()
