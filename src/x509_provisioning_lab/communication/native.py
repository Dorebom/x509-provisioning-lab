"""Trusted supervisor for the internal native TLS worker."""
import base64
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
    verdict: Literal['PASS','FAIL']
    @model_validator(mode='after')
    def coherent(self):
        ok = self.client.outcome == self.server.outcome == 'OK'
        if (self.verdict == 'PASS') != ok or (ok and any(x.version != 'TLSv'+self.tls_version for x in (self.client,self.server))):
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


def run_native(plan, material, password):
    """Run a single bounded worker. Unknown on timeout/exit/cleanup failure.

    The supervisor owns the temporary directory; child removes encrypted key
    and chain files before bind. On parent death, the child has its own deadline.
    Recovery after parent loss still requires explicit offline quiescence.
    """
    require(isinstance(plan, Plan),'INVALID_REQUEST','Expected Plan',422)
    require(ssl.HAS_TLSv1_2 if plan.tls_version=='1.2' else ssl.HAS_TLSv1_3,'CM_UNSUPPORTED','Native TLS version unavailable',409)
    payload = json.dumps({'plan':plan.model_dump(mode='json'),'material':_encode(material),'password':_encode(password)},separators=(',',':')).encode('ascii')
    require(len(payload)<=24*1024*1024,'CM_LIMIT','Worker input exceeds byte limit',413)
    # No inherited application secrets or SSLKEYLOGFILE. Windows requires
    # SystemRoot and may use PATH for runtime DLL lookup.
    allowed = {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR','SYSTEMDRIVE','LANG','LC_ALL'}
    env = {k:v for k,v in os.environ.items() if k.upper() in allowed}
    try:
        with tempfile.TemporaryDirectory(prefix='x509lab-native-') as directory:
            completed = subprocess.run([sys.executable,'-I',str(Path(__file__).with_name('native_worker.py')),directory],input=payload,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,timeout=12,check=False)
            require(completed.returncode==0 and 0<len(completed.stdout)<=2048 and not any(Path(directory).iterdir()),'CM_UNKNOWN','Worker exit or cleanup not confirmed; explicit recovery required',409)
            result = NativeResult.model_validate_json(completed.stdout)
            return validate_result(plan,result)
    except (subprocess.TimeoutExpired, OSError, ValidationError) as exc:
        raise LabError('CM_UNKNOWN','Worker execution not confirmed; explicit recovery required',409) from None
