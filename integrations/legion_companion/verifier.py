"""Online authorization proof from the configured companion; no shared offline cache."""
from legion_companion import contracts as c


class BrokerVerifier:
    def __init__(self,http,principal_mappings):self.http,self.mappings=http,principal_mappings
    def __call__(self,legion_principal,key,execute,snapshot):
        subjects=[k for k,v in self.mappings.items() if v==legion_principal]
        c.require(len(subjects)==1,'An unambiguous principal mapping is required.','forbidden',403)
        return self.http.request('POST','/services/legion_companion/v1/cases/'+key+'/access-proof',dict(
            principal=subjects[0],revision=snapshot['manifest']['revision'],manifest_sha256=snapshot['manifest_sha256'],
            evidence_sha256=c.digest(snapshot['evidence']),history_sha256=c.digest(snapshot['history']),
            activity_refs={a['activity_id']:c.digest(a) for a in snapshot['activities']},execute=bool(execute)))
