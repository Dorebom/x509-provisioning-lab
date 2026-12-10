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
from typing import Literal
from pydantic import ValidationError, model_validator
from ..v2.errors import LabError, require
from .models import Model, Plan
from .native_runtime import lease, clean, MATERIAL_NAMES, MAX_MATERIAL
from ..v2.store import write_file, canonical

class EndpointResult(Model):
    phase: Literal['CONNECT','HANDSHAKE','POLICY','APPLICATION','SHUTDOWN','COMPLETE']
    outcome: Literal['OK','TLS_REJECTED','POLICY_REJECTED','IO_FAILURE','TIMEOUT','INTERNAL_ERROR']
    version: Literal['TLSv1.2','TLSv1.3'] | None
    @model_validator(mode='after')
    def coherent(self):
        if (self.phase == 'COMPLETE') != (self.outcome == 'OK'):
            raise ValueError('inconsistent endpoint result')
        if self.outcome == 'OK' and self.version is None:
            raise ValueError('missing negotiated version')
        return self

class NativeResult(Model):
    mode: Literal['tls','mtls']
    protocol: Literal['tls_echo','https']
    tls_version: Literal['1.2','1.3']
    client: EndpointResult
    server: EndpointResult
    verdict: Literal['PASS','FAIL','ERROR']
    classification: Literal['v2'] | None = None
    @model_validator(mode='after')
    def coherent(self):
        endpoints = (self.client,self.server)
        ok = all(x.outcome == 'OK' for x in endpoints)
        if self.classification == 'v2':
            for x in endpoints:
                if ((x.outcome == 'TLS_REJECTED' and (x.phase != 'HANDSHAKE' or x.version is not None))
                        or (x.outcome == 'POLICY_REJECTED' and x.phase != 'POLICY')
                        or (x.phase == 'CONNECT' and x.version is not None)
                        or (x.phase in ('POLICY','APPLICATION','SHUTDOWN','COMPLETE') and x.version != 'TLSv'+self.tls_version)):
                    raise ValueError('invalid observation phase')
            # A proven rejection may cause peer EOF/alert. Internal errors or
            # timeouts take precedence; a generic SSL/I/O error is not proof.
            rejected = any(x.outcome in ('TLS_REJECTED','POLICY_REJECTED') for x in endpoints)
            uncertain = any(x.outcome in ('INTERNAL_ERROR','TIMEOUT') for x in endpoints)
            expected = 'PASS' if ok else 'FAIL' if rejected and not uncertain else 'ERROR'
            if self.verdict != expected:
                raise ValueError('inconsistent v2 observation')
        elif self.verdict == 'ERROR' or (self.verdict == 'PASS') != ok:
            raise ValueError('inconsistent historical native verdict')
        if ok and any(x.version != 'TLSv'+self.tls_version for x in endpoints):
            raise ValueError('inconsistent native verdict')
        return self


def _encode(material):
    if isinstance(material, bytes):
        return base64.b64encode(material).decode('ascii')
    return {k:_encode(v) for k,v in material.items()}


def validate_result(plan, result):
    require(isinstance(result, NativeResult),'CM_UNKNOWN','Invalid worker result',409)
    try:
        result=NativeResult.model_validate(result)
    except ValidationError:
        raise LabError('CM_UNKNOWN','Invalid worker result',409) from None
    require((result.mode,result.protocol,result.tls_version)==(plan.mode,plan.protocol,plan.tls_version),'CM_UNKNOWN','Worker result does not match plan',409)
    return result


MAX_OUTPUT = 2048
WORKER_TIMEOUT = 12


def _bounded_process(args, *, input, env, timeout):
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

    threads = [threading.Thread(target=f,daemon=True) for f in (send,receive)]
    try:
        for t in threads:t.start()
        while proc.poll() is None or not done.is_set():
            if len(output) > MAX_OUTPUT or time.monotonic() >= deadline:
                raise LabError('CM_UNKNOWN','Worker output limit or deadline exceeded',409)
            if done.is_set() and proc.poll() is None:
                time.sleep(0.01)
            else:
                done.wait(0.01)
        for t in threads:t.join(timeout=1)
        require(not any(t.is_alive() for t in threads) and not errors and len(output)<=MAX_OUTPUT,
                'CM_UNKNOWN','Worker pipe failure',409)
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
    require(type(material) is dict and set(material)==expected and type(password) is bytes and 0<len(password)<=1024,
            'CM_KEY_UNAVAILABLE','Invalid native credential input',409)
    total=0
    for name,value in material.items():
        if name.endswith('_trust'):
            require(type(value) is bytes,'CM_KEY_UNAVAILABLE','Invalid trust input',409)
            total+=len(value)
        else:
            require(type(value) is dict and {'leaf.key.pem','certificate-chain.pem'}<=set(value)<={'leaf.key.pem','certificate-chain.pem','root.cert.pem'}
                    and all(type(x) is bytes for x in value.values()),'CM_KEY_UNAVAILABLE','Invalid leaf input',409)
            total+=sum(map(len,value.values()))
    require(total<=MAX_MATERIAL,'CM_LIMIT','Native raw material exceeds byte limit',413)


def run_native(plan, material, password, *, slot=None):
    """Gateway must pass a durable slot. Standalone trusted diagnostic callers
    may use a temporary slot; those probes have no restart recovery contract.
    """
    require(isinstance(plan, Plan),'INVALID_REQUEST','Expected Plan',422)
    require(ssl.HAS_TLSv1_2 if plan.tls_version=='1.2' else ssl.HAS_TLSv1_3,'CM_UNSUPPORTED','Native TLS version unavailable',409)
    _check_input(plan,material,password)
    payload = json.dumps({'plan':plan.model_dump(mode='json'),'material':_encode(material),'password':_encode(password)},separators=(',',':')).encode('ascii')
    require(len(payload)<=24*1024*1024,'CM_LIMIT','Worker input exceeds byte limit',413)
    allowed = {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR','SYSTEMDRIVE','LANG','LC_ALL'}
    env = {k:v for k,v in os.environ.items() if k.upper() in allowed}
    try:
        with ExitStack() as stack:
            if slot is None:
                directory=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='x509lab-native-')))
                require(stack.enter_context(lease(directory,'owner.lock')),'CM_UNKNOWN','Diagnostic slot busy',409)
                nonce=uuid.uuid4().hex
                write_file(directory/'owner.json',canonical(dict(lab='probe',run_id='crun-'+'0'*32,attempt_id='catt-'+'0'*32,fence=1,nonce=nonce)))
            else:
                directory,nonce=slot
            try:
                completed = _bounded_process([sys.executable,'-I',str(Path(__file__).with_name('native_worker.py')),str(directory),nonce],input=payload,env=env,timeout=WORKER_TIMEOUT)
                require(completed.returncode==0 and 0<len(completed.stdout)<=MAX_OUTPUT and not any((directory/n).exists() for n in MATERIAL_NAMES),'CM_UNKNOWN','Worker exit or cleanup not confirmed; explicit recovery required',409)
                result = NativeResult.model_validate_json(completed.stdout)
                require(result.classification=='v2','CM_UNKNOWN','Unversioned worker observation',409)
                return validate_result(plan,result)
            finally:
                # Lease proves that the worker is no longer accessing files.
                # Retain the durable owner marker for coordinator reaping.
                with lease(directory,'worker.lock') as idle:
                    require(idle,'CM_UNKNOWN','Worker still active; explicit recovery required',409)
                    clean(directory)
    except (subprocess.TimeoutExpired, OSError, ValidationError) as exc:
        raise LabError('CM_UNKNOWN','Worker execution not confirmed; explicit recovery required',409) from None
