"""Explicit local Save adapter. Does not participate in ordinary investigation startup."""
from legion_companion import contracts as c


class PublisherClient:
    def __init__(self,http,legion_principal):self.http,self.principal=http,legion_principal
    def request(self,method,path,bundle):
        c.require(method=='POST' and path=='/services/legion_companion/v1/publications','Publisher supports explicit publication only.')
        return self.http.request(method,path,dict(schema_version=c.PROTOCOL,requesting_principal=self.principal,publication=bundle))


def freeze_public_projection(projection,operation_id):
    """Freeze an AUTHORIZED coherent public projection from Legion's existing store.

    The integration owner supplies original IDs/history/public evidence and immutable
    exchange revision metadata in a local transaction. No result_json introspection,
    new revision inference, current-model attribution, or graph execution occurs here.
    """
    c.fields(projection,['manifest','evidence','history','policy'],['manifest','evidence','history','policy'])
    result=dict(schema_version=c.PROTOCOL,operation_id=operation_id,expected_parent=projection['manifest']['parent_revision'],**projection)
    c.bundle(result)
    return result
