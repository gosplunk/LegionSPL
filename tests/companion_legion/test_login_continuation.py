"""Normal login must retain only a protected opaque companion target."""
import ast
from http import HTTPStatus
from io import BytesIO
from pathlib import Path
import html
import re
from urllib.parse import parse_qs, quote, urlparse, urlencode
import pytest

SOURCE=Path(__file__).resolve().parents[2]/'scripts/web_ui_server.py'
TARGET='/companion/cases/'+'a'*48


def harness():
    tree=ast.parse(SOURCE.read_text())
    helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_companion_login_return')
    original=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Handler')
    names={'_require_auth','_login_page_body','_handle_login_get','_handle_login_post'}
    methods=[n for n in original.body if isinstance(n,ast.FunctionDef) and n.name in names]
    cls=ast.ClassDef(name='Handler',bases=[],keywords=[],body=methods,decorator_list=[])
    module=ast.fix_missing_locations(ast.Module(body=[helper,cls],type_ignores=[]))
    sessions=[]
    ns=dict(re=re,html=html,parse_qs=parse_qs,quote=quote,urlparse=urlparse,HTTPStatus=HTTPStatus,
        APP_VERSION_LABEL='test',ALLOWED_APP_ROLES={'analyst','admin'},_legion_login_wordmark_svg=lambda:'Legion',
        _auth_enabled=lambda:True,_first_run_setup_required=lambda:False,
        _load_auth_users=lambda:{'analyst':{'password':'test-only','role':'analyst'}},
        _password_matches=lambda saved,supplied:saved==supplied,
        _create_session=lambda user,role,remember=False:sessions.append((user,role)) or 'test-session')
    exec(compile(module,str(SOURCE),'exec'),ns)
    h=ns['Handler']();h.path='/login';h.response=None;h.sent={};h.body=''
    h._authenticated_user=lambda:None
    h._redirect=lambda target:setattr(h,'redirect',target)
    h._html=lambda status,body,**kwargs:(setattr(h,'response',status),setattr(h,'body',body))
    h.send_response=lambda status:setattr(h,'response',status)
    h.send_header=lambda key,value:h.sent.update({key:value})
    h.end_headers=lambda:None
    h._set_session_cookie=lambda *args,**kwargs:h.sent.update({'cookie_created':True})
    return h,sessions,ns['_companion_login_return']


@pytest.mark.parametrize('target',['https://evil.invalid','//evil.invalid','/companion/cases/'+'a'*48+'?next=evil','/companion/cases/'+'a'*48+'\r\nX: evil','/investigation','/companion/cases/'+'A'*48,None])
def test_external_other_and_malformed_returns_rejected(target):
    _,_,validate=harness()
    assert validate(target)==''


def test_login_redirect_and_form_preserve_only_opaque_case():
    h,_,_=harness();h.path=TARGET
    assert h._require_auth() is False
    assert parse_qs(urlparse(h.redirect).query)=={'companion_return':[TARGET]}
    h.path=h.redirect;h._handle_login_get()
    assert h.response==200 and 'name="companion_return" value="'+TARGET+'"' in h.body


@pytest.mark.parametrize('target,expected',[(TARGET,TARGET),('https://evil.invalid','/'),('','/')])
def test_successful_normal_authentication_precedes_return(target,expected):
    h,sessions,_=harness();raw=urlencode({'username':'analyst','password':'test-only','companion_return':target}).encode()
    h.rfile=BytesIO(raw);h.headers={'Content-Length':str(len(raw))};h._handle_login_post()
    assert h.response==302 and h.sent['Location']==expected and h.sent['cookie_created']
    assert sessions==[('analyst','analyst')]


def test_failed_login_preserves_target_without_a_session():
    h,sessions,_=harness();raw=urlencode({'username':'analyst','password':'wrong','companion_return':TARGET}).encode()
    h.rfile=BytesIO(raw);h.headers={'Content-Length':str(len(raw))};h._handle_login_post()
    assert h.response==401 and not sessions and 'cookie_created' not in h.sent
    assert 'name="companion_return" value="'+TARGET+'"' in h.body
