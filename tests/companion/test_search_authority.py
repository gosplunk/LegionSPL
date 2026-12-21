import copy
import pytest
from legion_companion.authorization import unrestricted_search

ROLE={'srchIndexesAllowed':['*','_*'],'imported_srchIndexesAllowed':['*'],
      'srchFilter':'*','imported_srchFilter':'','srchTimeWin':0,'imported_srchTimeWin':-1}


def test_default_native_administrator_can_use_approved_shared_identity():
    assert unrestricted_search(['admin'],[ROLE])


@pytest.mark.parametrize('field,value',[
    ('srchFilter','index=botsv3'),('imported_srchFilter','host=restricted'),
    ('srchIndexesDisallowed',['private']),('imported_srchIndexesDisallowed',['private']),
    ('srchTimeWin',3600),('imported_srchTimeWin',600),('srchTimeWin','unknown'),
    ('srchIndexesAllowed',['*']),('srchFilter',None)])
def test_any_search_restriction_prevents_broader_shared_execution(field,value):
    role=copy.deepcopy(ROLE);role[field]=value
    assert not unrestricted_search(['admin'],[role])


def test_nonadmin_and_additional_restricted_role_are_not_unrestricted():
    assert not unrestricted_search(['analyst'],[ROLE])
    assert not unrestricted_search(['admin','restricted'],[ROLE,{'srchFilter':'host=restricted'}])
