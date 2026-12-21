import base64
import io
import pytest
from PIL import Image
from conftest import ALICE, BOB, ALL, base
from legion_companion import contracts as c
from legion_companion.service import Principal


def test_protected_delegated_attachment_uses_current_principal(saved):
    service,bundle,key=saved
    out=io.BytesIO();Image.new('RGB',(24,18),'cyan').save(out,format='PNG')
    service.intake(ALICE,key,base(service,key,kind='image',mime='image/png',data_base64=base64.b64encode(out.getvalue()).decode(),caption='Protected test screenshot'))
    activity=service.detail(ALICE,key)['activities'][0]
    broker=Principal('integration',{'legion_case_read'})
    service.principal_resolver=lambda principal: Principal(principal,ALL)
    payload={'principal':'alice','activity_id':activity['activity_id'],'thumbnail':False}
    result=service.delegated_attachment(broker,key,payload)
    assert base64.b64decode(result['data_base64'])==out.getvalue()
    with pytest.raises(c.Error):service.delegated_attachment(ALICE,key,payload)
    with pytest.raises(c.Error) as error:service.delegated_attachment(broker,key,dict(payload,principal='bob'))
    assert error.value.status==404
    service.principal_resolver=lambda principal: Principal(principal,{'legion_case_read'})
    assert service.delegated_attachment(broker,key,payload)['sha256']==result['sha256']
    service.principal_resolver=lambda principal: Principal(principal,set())
    with pytest.raises(c.Error) as error:service.delegated_attachment(broker,key,payload)
    assert error.value.status==403
