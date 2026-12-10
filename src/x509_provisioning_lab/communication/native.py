"""Trusted supervisor for the internal native TLS worker."""
import base64
from contextlib import ExitStack
import struct
import threading
import time
import uuid
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from typing import Annotated, Literal
from pydantic import Field, StringConstraints, ValidationError, model_validator
from ..v2.errors import LabError, require
from .models import Model, Plan
from .probe import probe_hash
from .workspace import secure_workspace
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from .native_runtime import lease, clean, MATERIAL_NAMES, MAX_MATERIAL
from ..v2.store import write_file, canonical

HexDigest = Annotated[str, StringConstraints(pattern=r'^[a-f0-9]{64}$')]

class EndpointResult(Model):
    phase: Literal['CONNECT','HANDSHAKE','POLICY','APPLICATION','SHUTDOWN','COMPLETE']
    outcome: Literal['OK','TLS_REJECTED','POLICY_REJECTED','IO_FAILURE','TIMEOUT','INTERNAL_ERROR','PROBE_REJECTED']
    version: Literal['TLSv1.2','TLSv1.3'] | None
    peer_sha256: HexDigest | None = Field(default=None, exclude_if=lambda x:x is None)
    probe_sha256: HexDigest | None = Field(default=None, exclude_if=lambda x:x is None)
    @model_validator(mode='after')
    def coherent(self):
        if (self.phase == 'COMPLETE') != (self.outcome == 'OK'):
            raise ValueError('inconsistent endpoint result')
        if self.outcome == 'OK' and self.version is None:
            raise ValueError('missing negotiated version')
        if self.outcome != 'OK' and self.probe_sha256 is not None:
            raise ValueError('probe proof without successful exchange')
        return self

class NativeResult(Model):
    mode: Literal['tls','mtls']
    protocol: Literal['tls_echo','https']
    tls_version: Literal['1.2','1.3']
    client: EndpointResult | None
    server: EndpointResult | None
    verdict: Literal['PASS','FAIL','ERROR','OBSERVED','STOPPED']
    classification: Literal['v2','v3'] | None = None
    observed_side: Literal['client','server'] | None = Field(default=None, exclude_if=lambda x:x is None)
    @model_validator(mode='after')
    def coherent(self):
        if self.observed_side is not None:
            if self.classification!='v3' or getattr(self,'client' if self.observed_side=='server' else 'server') is not None:
                raise ValueError('external DUT must not have fabricated observation')
            endpoint=getattr(self,self.observed_side)
            if self.verdict=='STOPPED':
                if endpoint is not None:raise ValueError('stopped result cannot infer endpoint outcome')
                return self
            if endpoint is None:raise ValueError('missing local observation')
            endpoints=(endpoint,)
        else:
            if self.client is None or self.server is None:raise ValueError('missing dual-ended observation')
            endpoints=(self.client,self.server)
        ok = all(x.outcome == 'OK' for x in endpoints)
        if self.classification in ('v2','v3'):
            for x in endpoints:
                if ((x.outcome == 'TLS_REJECTED' and (x.phase != 'HANDSHAKE' or x.version is not None))
                        or (x.outcome == 'POLICY_REJECTED' and x.phase != 'POLICY')
                        or (x.outcome == 'PROBE_REJECTED' and x.phase not in ('APPLICATION','SHUTDOWN'))
                        or (x.phase == 'CONNECT' and x.version is not None)
                        or (x.phase in ('POLICY','APPLICATION','SHUTDOWN','COMPLETE') and x.version != 'TLSv'+self.tls_version)):
                    raise ValueError('invalid observation phase')
                if self.classification=='v3' and x.outcome=='OK' and not x.probe_sha256:
                    raise ValueError('missing successful probe proof')
                if self.classification!='v3' and (x.probe_sha256 or x.peer_sha256 or x.outcome=='PROBE_REJECTED'):
                    raise ValueError('new fields in legacy receipt')
            rejected = any(x.outcome in ('TLS_REJECTED','POLICY_REJECTED','PROBE_REJECTED') for x in endpoints)
            uncertain = any(x.outcome in ('INTERNAL_ERROR','TIMEOUT') for x in endpoints)
            if self.observed_side:
                expected='OBSERVED' if ok or rejected else 'ERROR'
            else:
                expected = 'PASS' if ok else 'FAIL' if rejected and not uncertain else 'ERROR'
            if self.verdict != expected:raise ValueError('inconsistent observation')
            if self.classification=='v3' and ok and len({x.probe_sha256 for x in endpoints})!=1:
                raise ValueError('different challenge proofs')
        elif self.verdict not in ('PASS','FAIL') or (self.verdict == 'PASS') != ok:
            raise ValueError('inconsistent historical native verdict')
        if ok and any(x.version != 'TLSv'+self.tls_version for x in endpoints):
            raise ValueError('inconsistent native verdict')
        return self


def _encode(material):
    if isinstance(material, bytes):
        return base64.b64encode(material).decode('ascii')
    return {k:_encode(v) for k,v in material.items()}


def validate_result(plan, result, *, pins=None, challenge=None):
    require(isinstance(result, NativeResult),'CM_UNKNOWN','Invalid worker result',409)
    try:
        result=NativeResult.model_validate(result)
    except ValidationError:
        raise LabError('CM_UNKNOWN','Invalid worker result',409) from None
    require((result.mode,result.protocol,result.tls_version)==(plan.mode,plan.protocol,plan.tls_version),'CM_UNKNOWN','Worker result does not match plan',409)
    expected_side=plan.single_peer.side if plan.single_peer else None
    require(result.observed_side==expected_side,'CM_UNKNOWN','Wrong observation scope',409)
    if result.classification=='v3':
        for side,other in (('client','server'),('server','client')):
            endpoint=getattr(result,side)
            if endpoint is None:continue
            need=side=='client' or plan.mode=='mtls'
            if endpoint.outcome=='OK':
                require(bool(endpoint.peer_sha256)==need,'CM_UNKNOWN','Missing or unexpected peer fingerprint',409)
            if pins is not None and endpoint.peer_sha256 is not None:
                require(endpoint.peer_sha256==pins[other]['fingerprint'],'CM_UNKNOWN','Observed peer fingerprint differs from pin',409)
            if challenge is not None and endpoint.probe_sha256 is not None:
                require(endpoint.probe_sha256==probe_hash(challenge),'CM_UNKNOWN','Probe not bound to this attempt',409)
    return result


MAX_OUTPUT = 2048
WORKER_TIMEOUT = 30
PEER_TIMEOUT = 60

class _Stopped(Exception):
    pass


def _bounded_process(args, *, input, env, timeout, control=None):
    """Send framed input and retain stdin as the parent-liveness channel.

    Never accumulate more than MAX_OUTPUT+1 bytes from stdout. On deadline or
    overflow terminate only the owned Popen handle, then reap before cleanup.
    No shell or process tree is created by the trusted worker.
    """
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=env, close_fds=True)
    output = bytearray()
    errors = []
    done = threading.Event()

    def send():
        try:
            proc.stdin.write(struct.pack('!I', len(input)))
            proc.stdin.write(input)
            proc.stdin.flush()  # keep pipe open until child exit
        except (OSError, ValueError) as exc:
            errors.append(exc)

    def receive():
        try:
            while len(output) <= MAX_OUTPUT:
                part = proc.stdout.read1(MAX_OUTPUT + 1 - len(output))
                if not part:
                    break
                output.extend(part)
        except (OSError, ValueError) as exc:
            errors.append(exc)
        finally:
            done.set()

    ready_seen=False
    threads = [threading.Thread(target=f,daemon=True) for f in (send,receive)]
    try:
        for t in threads:t.start()
        while proc.poll() is None or not done.is_set():
            if len(output) > MAX_OUTPUT or time.monotonic() >= deadline:
                raise LabError('CM_UNKNOWN','Worker output limit or deadline exceeded',409)
            if control is not None:
                if control.stop_requested.is_set():
                    raise _Stopped()
                if not ready_seen and b'\n' in output:
                    first=bytes(output).split(b'\n',1)[0]
                    control.publish_ready(json.loads(first))
                    ready_seen=True
            if done.is_set() and proc.poll() is None:
                time.sleep(0.01)
            else:
                done.wait(0.01)
        for t in threads:t.join(timeout=1)
        require(not any(t.is_alive() for t in threads) and not errors and len(output)<=MAX_OUTPUT,
                'CM_UNKNOWN','Worker pipe failure',409)
        if control is not None and not ready_seen and b'\n' in output:
            control.publish_ready(json.loads(bytes(output).split(b'\n',1)[0]))
        return subprocess.CompletedProcess(args,proc.returncode,bytes(output))
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=2)
        for t in threads:
            if t.ident is not None:t.join(timeout=1)
        # Never block on a Python buffered stream owned by a still-live thread.
        if not threads[0].is_alive():proc.stdin.close()
        if not threads[1].is_alive():proc.stdout.close()
        require(not any(t.is_alive() for t in threads),'CM_UNKNOWN','Worker pipe quiescence not confirmed',409)


def _check_input(plan, material, password):
    # Bound the raw inputs *before* allocating base64/JSON copies. Only the
    # known internal credential members may cross the worker boundary.
    expected={'server','client_trust'} | ({'client','server_trust'} if plan.mode=='mtls' else set())
    if plan.single_peer:
        side=plan.single_peer.side
        expected-=({'client_trust','client'} if side=='server' and plan.mode=='tls' else {'client_trust'} if side=='server' else {'server_trust'})
    require(type(material) is dict and set(material)==expected and type(password) is bytes and 0<len(password)<=1024,
            'CM_KEY_UNAVAILABLE','Invalid native credential input',409)
    total=0
    for name,value in material.items():
        if name.endswith('_trust'):
            require(type(value) is bytes,'CM_KEY_UNAVAILABLE','Invalid trust input',409)
            total+=len(value)
        else:
            required={'certificate-chain.pem'} if plan.single_peer and name!=plan.single_peer.side else {'leaf.key.pem','certificate-chain.pem'}
            permitted=required|{'root.cert.pem'}
            require(type(value) is dict and required<=set(value)<=permitted
                    and all(type(x) is bytes for x in value.values()),'CM_KEY_UNAVAILABLE','Invalid leaf input',409)
            total+=sum(map(len,value.values()))
    require(total<=MAX_MATERIAL,'CM_LIMIT','Native raw material exceeds byte limit',413)


def run_native(plan, material, password, *, slot=None, control=None):
    """Gateway must pass a durable slot. Standalone trusted diagnostic callers
    may use a temporary slot; those probes have no restart recovery contract.
    """
    require(isinstance(plan, Plan),'INVALID_REQUEST','Expected Plan',422)
    require(ssl.HAS_TLSv1_2 if plan.tls_version=='1.2' else ssl.HAS_TLSv1_3,'CM_UNSUPPORTED','Native TLS version unavailable',409)
    _check_input(plan,material,password)
    require(bool(plan.single_peer)==bool(control),'INVALID_REQUEST','Single-peer requires managed start/status/stop',422)
    challenge=uuid.uuid4().hex
    if control is not None:control.challenge=challenge
    payload = json.dumps({'plan':plan.model_dump(mode='json'),'material':_encode(material),'password':_encode(password),'probe_nonce':challenge},separators=(',',':')).encode('ascii')
    require(len(payload)<=24*1024*1024,'CM_LIMIT','Worker input exceeds byte limit',413)
    allowed = {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR','SYSTEMDRIVE','LANG','LC_ALL'}
    env = {k:v for k,v in os.environ.items() if k.upper() in allowed}
    try:
        with ExitStack() as stack:
            if slot is None:
                directory=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='x509lab-native-')))
                secure_workspace(directory,apply=True)
                require(stack.enter_context(lease(directory,'owner.lock')),'CM_UNKNOWN','Diagnostic slot busy',409)
                nonce=uuid.uuid4().hex
                write_file(directory/'owner.json',canonical(dict(lab='probe',run_id='crun-'+'0'*32,attempt_id='catt-'+'0'*32,fence=1,nonce=nonce)))
            else:
                directory,nonce=slot
            try:
                opts={} if control is None else {'control':control}
                try:
                    completed = _bounded_process([sys.executable,'-I',str(Path(__file__).with_name('native_worker.py')),str(directory),nonce],input=payload,env=env,timeout=PEER_TIMEOUT if control else WORKER_TIMEOUT,**opts)
                except _Stopped:
                    # _bounded_process has already killed/reaped the owned child
                    # and verified pipe quiescence. finally below proves lease
                    # quiescence and cleans materials before returning STOPPED.
                    return NativeResult(mode=plan.mode,protocol=plan.protocol,tls_version=plan.tls_version,client=None,server=None,verdict='STOPPED',classification='v3',observed_side=plan.single_peer.side)
                require(completed.returncode==0 and 0<len(completed.stdout)<=MAX_OUTPUT and not any((directory/n).exists() for n in MATERIAL_NAMES),'CM_UNKNOWN','Worker exit or cleanup not confirmed; explicit recovery required',409)
                frames=completed.stdout.splitlines()
                require(len(frames)==(2 if control else 1),'CM_UNKNOWN','Invalid worker frame count',409)
                if control:control.publish_ready(json.loads(frames[0]))
                result = NativeResult.model_validate_json(frames[-1])
                require(result.classification=='v3','CM_UNKNOWN','Unversioned worker observation',409)
                pins={side:{'fingerprint':x509.load_pem_x509_certificates(material[side]['certificate-chain.pem'])[0].fingerprint(hashes.SHA256()).hex()} for side in ('client','server') if side in material}
                return validate_result(plan,result,pins=pins,challenge=challenge)
            finally:
                # Lease proves that the worker is no longer accessing files.
                # Retain the durable owner marker for coordinator reaping.
                with lease(directory,'worker.lock') as idle:
                    require(idle,'CM_UNKNOWN','Worker still active; explicit recovery required',409)
                    clean(directory)
    except (subprocess.TimeoutExpired, OSError, ValidationError, ValueError, KeyError, TypeError) as exc:
        raise LabError('CM_UNKNOWN','Worker execution not confirmed; explicit recovery required',409) from None
