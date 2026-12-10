"""Formal WS-00 v1.1.0 CT-11..17 acceptance, real sockets/processes.

The external DUT fixture implements the wire contract independently. No
external network, no production credentials, and no additional permitted SKIP.
"""
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pydantic import ValidationError
from x509_provisioning_lab.communication import native, native_worker, probe, native_runtime as rt
from x509_provisioning_lab.communication.models import Plan, Start, PeerStop, Abandon
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import Issue
from x509_provisioning_lab.v2.store import canonical
import test_communication_foundation as cf
from test_communication_ws02b import wait_for

# A separate DUT implementation: no imports from the TLS worker or probe parser.
# Keys are encrypted fixtures; password is passed in the stdin frame, not argv.
DUT = r'''
import json,sys,socket,ssl,pathlib,re
p=json.loads(sys.stdin.readline());d=pathlib.Path(p['directory']);server=p['server']
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version=ctx.maximum_version={'1.2':ssl.TLSVersion.TLSv1_2,'1.3':ssl.TLSVersion.TLSv1_3}[p['version']]
ctx.keylog_filename=None
if not server:ctx.hostname_checks_common_name=False
if p['trust']:
    ctx.load_verify_locations(str(d/'root.pem'));ctx.verify_mode=ssl.CERT_REQUIRED
if p['credential']:ctx.load_cert_chain(str(d/'chain.pem'),str(d/'encrypted.pem'),password=p['password'])
def line(s,end,limit):
    b=b''
    while not b.endswith(end):
        c=s.recv(1)
        if not c or len(b)>=limit:raise RuntimeError('invalid fixture frame')
        b+=c
    return b
def exact(s,n):
    b=b''
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x:raise RuntimeError('short fixture response')
        b+=x
    return b
if server:
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(15)
        (d/'port').write_text(str(listener.getsockname()[1]));raw,_=listener.accept()
else:
    raw=socket.create_connection(('127.0.0.1',p['port']),timeout=10)
with raw:
    raw.settimeout(10)
    with ctx.wrap_socket(raw,server_side=server,server_hostname=None if server else p['identity']) as s:
        assert s.version()=='TLSv'+p['version']
        if p.get('hold'):
            (d/'tls-ready').write_text('ready')
            try:reply=s.recv(4096)
            except (OSError,ssl.SSLError):reply=b''
            print(json.dumps({'closed':not reply}),flush=True);sys.exit(0 if not reply else 4)
        if p.get('bad'):
            s.sendall(bytes.fromhex(p['bad']))
            try:reply=s.recv(4096)
            except (OSError,ssl.SSLError):reply=b''
            print(json.dumps({'rejected':not reply,'received_bytes':len(reply)}),flush=True);sys.exit(0 if not reply else 4)
        if p['protocol']=='tls_echo':
            if server:
                data=line(s,b'\n',4096);assert re.fullmatch(b'x509lab-probe:[a-f0-9]{32}\n',data);s.sendall(data)
                nonce=data[len(b'x509lab-probe:'):-1].decode()
            else:
                nonce=p['nonce'];data=('x509lab-probe:'+nonce+'\n').encode();s.sendall(data);assert exact(s,len(data))==data
        else:
            if server:
                data=line(s,b'\r\n\r\n',8192);assert data.startswith(b'GET /probe HTTP/1.1\r\n')
                nonce=re.search(b'\r\nX-X509Lab-Nonce: ([a-f0-9]{32})\r\n',data)[1].decode()
                s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n'+nonce.encode())
            else:
                nonce=p['nonce'];s.sendall(('GET /probe HTTP/1.1\r\nHost: lab.invalid\r\nConnection: close\r\nX-X509Lab-Nonce: '+nonce+'\r\n\r\n').encode())
                assert line(s,b'\r\n\r\n',8192)==b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n';assert exact(s,32)==nonce.encode()
        with s.unwrap():pass
print(json.dumps({'nonce':nonce,'ok':True}),flush=True)
'''


class WS02C(unittest.TestCase):
    def setUp(self):
        self.f=cf.Foundation('test_strict_models_and_no_arbitrary_endpoints');self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.p=self.f.fixture();self.g=self.f.g();self.s=self.g._store
        client=self.f.n.issue('lab',Issue(subject_id='peer-client',issuer_id='ca-a',kind='peer',role='client',san=[{'type':'URI','value':'urn:lab:peer'}],validity_seconds=1800))
        server=self.f.n.issue('lab',Issue(subject_id='dut-server',issuer_id='ca-b',kind='dut',role='server',san=[{'type':'IP','value':'127.0.0.1'}],validity_seconds=1800))
        d=self.p.model_dump(mode='json');d.update(client={'role':'peer','source':{'kind':'normal_set','id':client['certificate_set_id']}},server={'role':'dut','source':{'kind':'normal_set','id':server['certificate_set_id']}},server_identity={'type':'IP','value':'127.0.0.1'},client_identity={'type':'URI','value':'urn:lab:peer'})
        self.reverse=Plan.model_validate(d);self.i=0

    def plan(self,mode,version,protocol='tls_echo',reverse=False,port=None):
        p=(self.reverse if reverse else self.p).model_dump(mode='json')
        p.update(mode=mode,tls_version=version,protocol=protocol)
        if mode=='tls':p['client']['source']=p['server_root_id']=p['client_identity']=None
        if port is not None:p['single_peer']={'side':'client' if reverse else 'server','port':port}
        return Plan.model_validate(p)

    def create(self,p):
        self.i+=1;return self.g.create_run(self.f.scope,'lab',p,f'create-{self.i}')

    def execute(self,p):
        r=self.create(p);a=self.g.execute_native(self.f.scope,'lab',r['run_id'],Start(expected_revision=0),f'begin-{self.i}')
        self.assertEqual(a['verdict'],'PASS',a)
        n=a['native_result'];self.assertEqual(n['classification'],'v3')
        self.assertEqual(n['client']['version'],n['server']['version']);self.assertEqual(n['client']['version'],'TLSv'+p.tls_version)
        self.assertEqual(n['client']['probe_sha256'],n['server']['probe_sha256'])
        self.assertEqual(n['client']['peer_sha256'],r['source_refs']['server']['fingerprint'])
        if p.mode=='mtls':self.assertEqual(n['server']['peer_sha256'],r['source_refs']['client']['fingerprint'])
        else:self.assertNotIn('peer_sha256',n['server'])
        return n['client']['probe_sha256']

    def test_ct11_tls12_both_directions(self):
        self.assertNotEqual(*(self.execute(self.plan('tls','1.2',reverse=r)) for r in (False,True)))
    def test_ct12_tls13_both_directions(self):
        self.assertNotEqual(*(self.execute(self.plan('tls','1.3',reverse=r)) for r in (False,True)))
    def test_ct13_mtls_both_versions(self):
        self.assertNotEqual(*(self.execute(self.plan('mtls',v)) for v in ('1.2','1.3')))
    def test_ct14_mtls_reverse_both_versions(self):
        self.assertNotEqual(*(self.execute(self.plan('mtls',v,reverse=True)) for v in ('1.2','1.3')))
    def test_ct15_https_matrix_nonce(self):
        proofs={self.execute(self.plan(m,v,'https',r)) for m in ('tls','mtls') for v in ('1.2','1.3') for r in (False,True)}
        self.assertEqual(len(proofs),8)
        self.s.check_integrity()

    def _dut(self,p,*,server,port=None,nonce=None,bad=None,hold=False):
        # Obtain disposable test credentials via the trusted fixture path,
        # outside the product Peer Worker. The latter receives only public
        # bytes for this external side.
        d=self.f.scratch/f'dut-{self.i}-{time.monotonic_ns()}';d.mkdir(mode=0o700)
        bare=p.model_dump(mode='json');bare.pop('single_peer',None);bare=Plan.model_validate(bare)
        _,_,m=self.g._resolve(self.f.scope,'lab',bare,material=True)
        side='server' if server else 'client'
        trust=m.get(side+'_trust');cred=m.get(side)
        if trust:(d/'root.pem').write_bytes(trust)
        if cred:
            (d/'chain.pem').write_bytes(cred['certificate-chain.pem']);(d/'encrypted.pem').write_bytes(cred['leaf.key.pem'])
        config=dict(directory=str(d),server=server,port=port,nonce=nonce,bad=bad.hex() if bad else None,hold=hold,
                    version=p.tls_version,protocol=p.protocol,credential=bool(cred),trust=bool(trust),
                    identity=p.server_identity.value,password=cf.SECRETS.leaf.decode())
        env=os.environ.copy();env.pop('SSLKEYLOGFILE',None)
        proc=subprocess.Popen([sys.executable,'-I','-c',DUT],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
        def cleanup():
            if proc.poll() is None:proc.kill()
            proc.wait(timeout=5)
            for f in (proc.stdin,proc.stdout,proc.stderr):
                if f and not f.closed:f.close()
        self.addCleanup(cleanup)
        proc.stdin.write((json.dumps(config)+'\n').encode());proc.stdin.close();proc.stdin=None
        return proc,d

    def _finish_dut(self,proc):
        out,err=proc.communicate(timeout=20)
        self.assertEqual(proc.returncode,0,err.decode(errors='replace'))
        return json.loads(out)

    def _start_peer(self,p):
        r=self.create(p);ready=self.g.peer_start(self.f.scope,'lab',r['run_id'],Start(expected_revision=0),f'begin-{self.i}')
        self.assertEqual(ready['state'],'RUNNING',ready);self.assertEqual(ready['host'],'127.0.0.1');self.assertEqual(ready['observed_side'],p.single_peer.side)
        return r,ready

    def _finish_peer(self,r):
        def read():
            status=self.g.peer_status(self.f.scope,'lab',r['run_id']);return status if status['state'] not in ('STARTING','RUNNING') else None
        self.assertTrue(wait_for(read,20));return self.g.peer_status(self.f.scope,'lab',r['run_id'])

    def _closed_port(self,port):
        with socket.socket() as check:
            check.settimeout(.5);self.assertNotEqual(check.connect_ex(('127.0.0.1',port)),0,'listener still accepts')

    def test_ct16_external_dut_client_peer_server(self):
        for mode,version,protocol in [('tls','1.2','tls_echo'),('mtls','1.3','https')]:
            p=self.plan(mode,version,protocol,port=0);r,ready=self._start_peer(p)
            proc,_=self._dut(p,server=False,port=ready['port'],nonce=ready['nonce']);external=self._finish_dut(proc)
            status=self._finish_peer(r);self.assertEqual(status['verdict'],'OBSERVED',status)
            n=status['native_result'];self.assertIsNone(n['client']);self.assertEqual(n['server']['outcome'],'OK')
            self.assertEqual(n['server']['probe_sha256'],hashlib.sha256(external['nonce'].encode()).hexdigest())
            self._closed_port(ready['port']);self.assertEqual(self.g.peer_start(self.f.scope,'lab',r['run_id'],Start(expected_revision=0),f'begin-{self.i}')['verdict'],'OBSERVED')
        self.s.check_integrity()

    def test_ct16_peer_client_external_dut_server(self):
        for mode,version,protocol in [('tls','1.3','https'),('mtls','1.2','tls_echo')]:
            bare=self.plan(mode,version,protocol,reverse=True);proc,d=self._dut(bare,server=True)
            self.assertTrue(wait_for(lambda:(d/'port').is_file() and bool((d/'port').read_text()),10));port=int((d/'port').read_text())
            p=self.plan(mode,version,protocol,reverse=True,port=port);r,ready=self._start_peer(p)
            external=self._finish_dut(proc);status=self._finish_peer(r);self.assertEqual(status['verdict'],'OBSERVED',status)
            n=status['native_result'];self.assertIsNone(n['server']);self.assertEqual(n['client']['outcome'],'OK')
            self.assertEqual(n['client']['peer_sha256'],r['source_refs']['server']['fingerprint'])
            self.assertEqual(n['client']['probe_sha256'],hashlib.sha256(external['nonce'].encode()).hexdigest())
            self._closed_port(port)
        self.s.check_integrity()

    def test_ct16_explicit_stop_and_replay(self):
        p=self.plan('mtls','1.3',port=0);r,ready=self._start_peer(p)
        req=PeerStop(expected_revision=ready['revision'],attempt_id=ready['attempt_id'])
        no=CommunicationScope('other-actor',labs=frozenset({'lab'}),communication_access=True,private_export=True)
        self.f.fail('FORBIDDEN',self.g.peer_stop,no,'lab',r['run_id'],req,'stop')
        self.f.fail('CM_CONFLICT',self.g.peer_stop,self.f.scope,'lab',r['run_id'],PeerStop(expected_revision=0,attempt_id=ready['attempt_id']),'stop')
        stop=self.g.peer_stop(self.f.scope,'lab',r['run_id'],req,'stop');self.assertEqual(stop['verdict'],'STOPPED')
        self.assertIsNone(stop['native_result']['server']);self.assertIsNone(stop['native_result']['client'])
        self.assertEqual(self.g.peer_stop(self.f.scope,'lab',r['run_id'],req,'stop'),stop)
        self._closed_port(ready['port']);self.s.check_integrity()

    def test_ct16_idle_timeout_and_no_external_observation(self):
        p=self.plan('tls','1.2',port=0);r,ready=self._start_peer(p);t=time.monotonic()
        status=self._finish_peer(r);self.assertEqual(status['state'],'UNKNOWN');self.assertEqual(status['verdict'],'UNKNOWN')
        self.assertGreater(time.monotonic()-t,7);self._closed_port(ready['port'])
        self.g.abandon(self.f.admin,'lab',r['run_id'],Abandon(expected_revision=ready['revision'],quiesced=True,reason='OFFLINE_INSPECTION'),'recover')

    def test_ct15_disallowed_http_requests_actual_peer(self):
        for kind in ('method','path','header','body','nonce'):
            p=self.plan('tls','1.3','https',port=0);r,ready=self._start_peer(p)
            request=probe.request(ready['nonce'])
            if kind=='method':request=request.replace(b'GET ',b'POST ',1)
            elif kind=='path':request=request.replace(b'/probe',b'/elsewhere')
            elif kind=='header':request=request.replace(b'Connection: close',b'X-Large: '+b'x'*8192+b'\r\nConnection: close')
            elif kind=='body':request=request.replace(b'Connection: close',b'Content-Length: 4097\r\nConnection: close')
            else:request=probe.request('0'*32 if ready['nonce']!='0'*32 else '1'*32)
            proc,_=self._dut(p,server=False,port=ready['port'],nonce=ready['nonce'],bad=request)
            self.assertTrue(self._finish_dut(proc)['rejected'])
            status=self._finish_peer(r);self.assertEqual(status['verdict'],'OBSERVED',status)
            self.assertEqual(status['native_result']['server']['outcome'],'PROBE_REJECTED');self._closed_port(ready['port'])

    def test_ct15_response_body_limit_and_wrong_nonce(self):
        # The exact receive parser is exercised through an actual socketpair,
        # with a maximum+1 length, chunked response, wrong nonce and valid body.
        n='a'*32
        for payload,ok in [(probe.response(n),True),(probe.response('b'*32),False),
                (b'HTTP/1.1 200 OK\r\nContent-Length: 4097\r\nConnection: close\r\n\r\n',False),
                (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n',False)]:
            a,b=socket.socketpair()
            with a,b:
                a.sendall(payload)
                if ok:probe.receive_response(b,n,time.monotonic()+2)
                else:
                    with self.assertRaises(probe.ProbeRejected):probe.receive_response(b,n,time.monotonic()+2)

    def test_ct17_missing_client_cert_blocks_both_payloads(self):
        for version in ('1.2','1.3'):
            p=self.plan('mtls',version);_,_,m=self.g._resolve(self.f.scope,'lab',p,material=True);m.pop('client')
            payload=dict(plan=p.model_dump(mode='json'),material=native._encode(m),password=native._encode(cf.SECRETS.leaf),probe_nonce='c'*32)
            with tempfile.TemporaryDirectory() as t,patch.object(native_worker,'_send',side_effect=AssertionError('payload before mutual authorization')) as send:
                result=native_worker.run(payload,Path(t))
                self.assertEqual(result['server']['phase'],'HANDSHAKE');self.assertEqual(result['server']['outcome'],'TLS_REJECTED',result)
                self.assertEqual(result['verdict'],'FAIL',result);send.assert_not_called()

    def test_ct16_peer_input_constraints_and_external_key_absent(self):
        p=self.plan('mtls','1.3',port=0);_,_,m=self.g._resolve(self.f.scope,'lab',p,material=True)
        self.assertNotIn('leaf.key.pem',m['client']);self.assertIn('leaf.key.pem',m['server']);self.assertNotIn('client_trust',m)
        self.assertNotIn('single_peer',self.p.model_dump(mode='json'))
        d=p.model_dump(mode='json');d['single_peer']['host']='192.0.2.1'
        with self.assertRaises(ValidationError):Plan.model_validate(d)
        d=p.model_dump(mode='json');d['single_peer']['side']='client'
        with self.assertRaises(ValidationError):Plan.model_validate(d)
        d=self.reverse.model_dump(mode='json');d['single_peer']={'side':'client','port':0}
        with self.assertRaises(ValidationError):Plan.model_validate(d)

    def test_ct16_stop_active_tls_and_single_accept(self):
        p=self.plan('mtls','1.3',port=0);r,ready=self._start_peer(p)
        proc,d=self._dut(p,server=False,port=ready['port'],nonce=ready['nonce'],hold=True)
        self.assertTrue(wait_for(lambda:(d/'tls-ready').exists(),8))
        self._closed_port(ready['port'])  # listener closed, one accepted TLS connection
        stop=self.g.peer_stop(self.f.scope,'lab',r['run_id'],PeerStop(expected_revision=ready['revision'],attempt_id=ready['attempt_id']),'stop-active')
        self.assertEqual(stop['verdict'],'STOPPED');self.assertTrue(self._finish_dut(proc)['closed'])
        self._closed_port(ready['port'])

    def test_ct07_parent_killed_after_tls_before_commit(self):
        p=self.plan('mtls','1.3');r=self.create(p);marker=self.f.scratch/'before-commit.json'
        root=Path(__file__).resolve().parents[1];env=os.environ.copy();env['PYTHONPATH']=os.pathsep.join(map(str,(root/'src',root/'tests')))
        script="""import sys,os,time,json,pathlib
from unittest.mock import patch
from x509_provisioning_lab.communication.gateway import CommunicationGateway
from x509_provisioning_lab.communication.models import Start
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
from test_communication_foundation import SECRETS
art,run,marker=sys.argv[1:];g=CommunicationGateway(Service(Store(pathlib.Path(art)/'v2-repository'),SECRETS),enabled=True)
def pause(actor,lab,run_id,attempt_id,fence,result,**kw):
    assert result.verdict=='PASS';pathlib.Path(marker).write_text(result.model_dump_json());time.sleep(30)
with patch.object(g._store,'complete_native',side_effect=pause):
    g.execute_native(CommunicationScope('cm',labs=frozenset({'lab'}),communication_access=True,private_export=True),'lab',run,Start(expected_revision=0),'crash-before-commit')
"""
        proc=subprocess.Popen([sys.executable,'-c',script,str(self.f.art),r['run_id'],str(marker)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(wait_for(lambda:(marker.exists() and bool(marker.read_text())) or proc.poll() is not None,20))
            self.assertTrue(marker.is_file(),proc.poll());self.assertEqual(json.loads(marker.read_text())['verdict'],'PASS')
            proc.kill();proc.wait(timeout=5)
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
        self.g=self.f.g();status=self.g.status(self.f.scope,'lab',r['run_id']);self.assertEqual(status['state'],'UNKNOWN');self.assertEqual(status['verdict'],'UNKNOWN')
        self.f.fail('CM_UNKNOWN',self.g.execute_native,self.f.scope,'lab',r['run_id'],Start(expected_revision=0),'crash-before-commit')
        self.g.abandon(self.f.admin,'lab',r['run_id'],Abandon(expected_revision=1,quiesced=True,reason='OFFLINE_INSPECTION'),'recover')
        result=self.g.execute_native(self.f.scope,'lab',r['run_id'],Start(expected_revision=2,previous_attempt=status['attempt']['attempt_id']),'retry')
        self.assertEqual(result['verdict'],'PASS');self.assertEqual(result['fence'],2)

    def test_ct09_private_workspace_and_peer_secret_absence(self):
        from x509_provisioning_lab.communication.workspace import secure_workspace
        p=self.plan('mtls','1.2',port=0);keylog=self.f.scratch/'session-secret.log'
        with patch.dict(os.environ,{'SSLKEYLOGFILE':str(keylog)}):
            r,ready=self._start_peer(p)
            slots=[d for d in (self.s.base/rt.RUNTIME_NAME).iterdir() if (d/'owner.json').exists()]
            self.assertEqual(len(slots),1);secure_workspace(slots[0]);self.assertFalse(any((slots[0]/n).exists() for n in rt.MATERIAL_NAMES))
            stop=self.g.peer_stop(self.f.scope,'lab',r['run_id'],PeerStop(expected_revision=ready['revision'],attempt_id=ready['attempt_id']),'stop-secret')
            self.assertEqual(stop['verdict'],'STOPPED')
        self.assertFalse(keylog.exists());self.assertNotIn(cf.SECRETS.leaf,self.f.db.read_bytes())
        self.assertNotIn(b'BEGIN ENCRYPTED PRIVATE KEY',self.f.db.read_bytes());self._closed_port(ready['port'])
