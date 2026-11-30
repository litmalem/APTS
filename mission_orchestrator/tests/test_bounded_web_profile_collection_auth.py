"""WS3-B B2: authenticated bounded web enumeration (hermetic).

A local HTTPS site serves a login form, rejects unauthenticated access to a
protected page, and serves a form-bearing protected page only after login. These
tests assert the collector authenticates within budget over a loopback TLS pin and
that the resulting v5 observation's forms[]/parameters[] include the protected
page's surface; and that it fails closed when credentials are invalid/absent or the
Decision-1(b) TLS policy is unmet. Nothing authenticated is emitted into the sealed
observation (session cookie value stays jar-local)."""
import ssl,subprocess,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs
import pytest
from adapters.profile_contract import validate_profile
from execution_subsystem import target_broker as broker_module
from execution_subsystem.adapter_policy import DEFAULT_LIMITS
from execution_subsystem.execution_contract import ExecutionSourceRejected
from execution_subsystem.sandbox_runtime import ResourceSandbox
from execution_subsystem.target_broker import TargetBroker,PinnedTarget
from execution_subsystem.tool_registry import ADAPTERS
from execution_subsystem.web_profile_collection import collect_profile,AuthLogin

ENUM_ADAPTER=next(a for a in ADAPTERS if a.operation=='WEB_PROFILE_ENUMERATION')
LIMITS={**DEFAULT_LIMITS,'timeout_seconds':15,'max_network_bytes':393216,'max_output_bytes':60000,
        'rate_requests':100,'rate_window_seconds':.01}
SESSION_SECRET='S3SSIONtokenVALUE'  # must never appear in the sealed observation
GOOD_BODY=b'username=labuser&password=labpass'
BAD_BODY=b'username=labuser&password=wrong'
# A protected page revealed only to an authenticated session. Its form surface
# (amount, account_id object-ref, csrf token) is what enumeration must capture.
PROTECTED=(b'<title>Transfer</title>'
           b'<form method="post" action="/app/transfer">'
           b'<input name="amount"><input name="account_id">'
           b'<input type="hidden" name="csrf" value="x"></form>')
LOGIN_PAGE=b'<title>Login</title><form method="post" action="/app/login">'\
           b'<input name="username"><input name="password"></form>'


@pytest.fixture(scope='module')
def tls_cert(tmp_path_factory):
    d=tmp_path_factory.mktemp('tls')
    cert,key=d/'cert.pem',d/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-keyout',str(key),'-out',str(cert),
                    '-days','3650','-nodes','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],
                   check=True,capture_output=True)
    return cert,key


@pytest.fixture
def site(tls_cert):
    cert,key=tls_cert
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def _authed(self):
            return ('SESSION='+SESSION_SECRET) in self.headers.get('Cookie','')
        def do_POST(self):
            seen.append(('POST',self.path))
            body=self.rfile.read(int(self.headers.get('Content-Length',0) or 0))
            if self.path=='/app/login' and parse_qs(body.decode()).get('password')==['labpass']:
                self.send_response(200)
                self.send_header('Content-Type','text/html')
                self.send_header('Set-Cookie','SESSION='+SESSION_SECRET+'; HttpOnly; Path=/app')
                self.end_headers();self.wfile.write(b'<title>ok</title>')
            else:
                self.send_response(401);self.end_headers();self.wfile.write(b'denied')
        def do_GET(self):
            seen.append(('GET',self.path))
            if self.path=='/app/' and self._authed():
                self.send_response(200);self.send_header('Content-Type','text/html')
                self.end_headers();self.wfile.write(PROTECTED)
            elif self.path=='/app/':
                # Unauthenticated: only the login form, never the protected surface.
                self.send_response(200);self.send_header('Content-Type','text/html')
                self.end_headers();self.wfile.write(LOGIN_PAGE)
            else:
                self.send_response(404);self.send_header('Content-Type','text/html');self.end_headers()
        def log_message(self,*a):pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(str(cert),str(key))
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    Thread(target=server.serve_forever,daemon=True).start()
    yield server,seen,cert
    server.shutdown();server.server_close()


def _trust(monkeypatch,cert):
    """Point the broker's verified TLS context at the hermetic loopback CA.

    Verification stays CERT_REQUIRED (a real handshake against a trusted cert);
    hostname matching is relaxed only because the pin connects by loopback IP."""
    def context():
        ctx=ssl.create_default_context(cafile=str(cert));ctx.check_hostname=False
        return ctx
    monkeypatch.setattr(broker_module,'create_verified_tls_context',context)


def _enumerate(site,monkeypatch,*,auth_login,tls=True,budget=9):
    server,seen,cert=site
    _trust(monkeypatch,cert)
    scheme='https' if tls else 'http'
    target=f'{scheme}://127.0.0.1:{server.server_port}/app'
    pin=PinnedTarget('127.0.0.1','127.0.0.1',server.server_port,'/app',tls)
    def validate(url,child):
        if not child.path.startswith('/app/') or child.ip!=pin.ip:
            raise ExecutionSourceRejected('outside scope')
    raw=collect_profile(TargetBroker(),ENUM_ADAPTER,pin,target,LIMITS,budget,deadline=time.monotonic()+12,
        before_io=lambda:None,validate_child=validate,auth_login=auth_login)
    with ResourceSandbox(LIMITS) as worker:
        result=worker.parse(ENUM_ADAPTER.operation,raw,deadline=time.monotonic()+5)
    return seen,raw,result


def _login(body=GOOD_BODY):
    return AuthLogin(path_suffix='/login',body=body)


def test_authenticated_enumeration_captures_protected_form_surface(site,monkeypatch):
    seen,raw,result=_enumerate(site,monkeypatch,auth_login=_login())
    # One fixed login POST happened, then the bounded GET plan with the cookie.
    assert ('POST','/app/login') in seen
    assert ('GET','/app/') in seen
    # The protected page's surface is present in the sealed v5 observation.
    assert result['schema_version']=='web-technology-observation-v5'
    transfer=[f for f in result['forms'] if f['endpoint'].endswith('/app/')]
    assert transfer
    fields={name for f in transfer for name in f['fields']}
    assert {'amount','account_id'}<=fields
    param_names={(p['endpoint'],p['name']) for p in result['parameters']}
    assert any(name=='account_id' for _,name in param_names)
    assert any(o['name']=='account_id' for o in result['object_reference_params'])
    assert any(f['anti_csrf_token'] for f in transfer)
    # Budget/loopback honored and contract valid.
    assert raw['peer_ip']=='127.0.0.1'
    assert result['scan_metrics']['requests_performed']<=9
    assert validate_profile(result)==result
    # Session cookie value never leaks into the sealed, parsed observation.
    assert SESSION_SECRET not in repr(result)


def test_unauthenticated_plan_does_not_see_protected_surface(site,monkeypatch):
    # Baseline: no credentials -> today's unauthenticated plan, only the login form,
    # never the protected transfer surface.
    _,_,result=_enumerate(site,monkeypatch,auth_login=None)
    fields={name for f in result['forms'] for name in f['fields']}
    assert 'account_id' not in fields
    assert not any(o['name']=='account_id' for o in result['object_reference_params'])
    assert validate_profile(result)==result


def test_invalid_credentials_fail_closed_no_session(site,monkeypatch):
    with pytest.raises(ExecutionSourceRejected,match='WEB_PROFILE_AUTH_NO_SESSION'):
        _enumerate(site,monkeypatch,auth_login=_login(BAD_BODY))


def test_tls_policy_unmet_fails_closed(site,monkeypatch):
    # Decision 1(b): credentials only over TLS. A non-TLS pin with auth_login must
    # fail closed before any login I/O.
    with pytest.raises(ExecutionSourceRejected,match='CREDENTIALS_REQUIRE_TLS'):
        _enumerate(site,monkeypatch,auth_login=_login(),tls=False)
