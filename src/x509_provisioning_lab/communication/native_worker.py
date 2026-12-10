"""Internal isolated loopback TLS worker. No user-selected addresses or paths.

Invoked only by native.py, with an ephemeral supervisor-owned directory and
bounded input on stdin. Output is a fixed, non-secret result; never traceback.
"""
import base64
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import struct
import time
import hashlib
import uuid

MAX_INPUT = 24 * 1024 * 1024
STEP_SECONDS = 30
PEER_SECONDS = 60
# Also used by direct, trusted test harness imports.
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from x509_provisioning_lab.communication import probe

class PolicyRejected(Exception):
    pass


def _decode(value):
    return base64.b64decode(value, validate=True)


def _budget(sock, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('deadline')
    sock.settimeout(remaining)


def _receive(sock, expected, deadline):
    data = bytearray()
    while len(data) < len(expected):
        _budget(sock, deadline)
        part = sock.recv(len(expected) - len(data))
        if not part:
            raise EOFError('incomplete message')
        data.extend(part)
    if data != expected:
        raise PolicyRejected('unexpected message')


def _send(sock, data, deadline):
    _budget(sock, deadline)
    sock.sendall(data)


def _context(server, version, trust, material, password, directory):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = context.maximum_version = {'1.2': ssl.TLSVersion.TLSv1_2, '1.3': ssl.TLSVersion.TLSv1_3}[version]
    context.keylog_filename = None
    context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_TICKET
    if server and hasattr(context,'num_tickets'):
        context.num_tickets = 0
    if not server:
        context.check_hostname = True
        context.hostname_checks_common_name = False
        if context.hostname_checks_common_name:
            raise RuntimeError('CN fallback cannot be disabled')
        context.verify_mode = ssl.CERT_REQUIRED
    elif trust is not None:
        context.verify_mode = ssl.CERT_REQUIRED
    if trust is not None:
        context.load_verify_locations(cadata=_decode(trust).decode('ascii'))
    if material is not None:
        # No plaintext private key ever written. The password is supplied only
        # to OpenSSL in memory; neither argv nor file contains the password.
        key = _decode(material['leaf.key.pem'])
        if not key.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'):
            raise PolicyRejected('encrypted leaf required')
        tag = 'server' if server else 'client'
        cert_path, key_path = directory / (tag+'.chain'), directory / (tag+'.encrypted')
        try:
            for path, data in ((cert_path, _decode(material['certificate-chain.pem'])), (key_path, key)):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
                with os.fdopen(fd, 'wb') as f:
                    f.write(data)
            context.load_cert_chain(str(cert_path), str(key_path), password=password)
        finally:
            cert_path.unlink(missing_ok=True)
            key_path.unlink(missing_ok=True)
    return context


def _peer(sock, identity, material, server_peer):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    raw = sock.getpeercert(binary_form=True)
    if not raw:
        raise PolicyRejected('missing peer')
    cert = x509.load_der_x509_certificate(raw)
    expected = x509.load_pem_x509_certificates(_decode(material['certificate-chain.pem']))[0]
    from cryptography.hazmat.primitives import hashes
    if cert.fingerprint(hashes.SHA256()) != expected.fingerprint(hashes.SHA256()):
        raise PolicyRejected('unexpected leaf')
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        kind, value = identity['type'], identity['value']
        typ = {'DNS': x509.DNSName, 'IP': x509.IPAddress, 'URI': x509.UniformResourceIdentifier}[kind]
        if kind == 'IP':
            value = ipaddress.ip_address(value)
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        purpose = ExtendedKeyUsageOID.SERVER_AUTH if server_peer else ExtendedKeyUsageOID.CLIENT_AUTH
        if value not in sans.get_values_for_type(typ) or not ku.digital_signature or purpose not in eku or bc.ca:
            raise PolicyRejected('peer policy')
    except x509.ExtensionNotFound as exc:
        raise PolicyRejected('missing extension') from exc
    return hashlib.sha256(raw).hexdigest()


def _endpoint(raw, context, plan, materials, server, deadline, *, barrier=None, nonce=None, peer=False):
    phase = 'HANDSHAKE'
    negotiated = fingerprint = proof = None
    nonce = nonce or uuid.uuid4().hex
    try:
        handshake_deadline=min(deadline,time.monotonic()+10)
        _budget(raw, handshake_deadline)
        with context.wrap_socket(raw, server_side=server, server_hostname=None if server else plan['server_identity']['value'], do_handshake_on_connect=False) as tls:
            _budget(tls, handshake_deadline)
            tls.do_handshake()
            negotiated = tls.version()
            if negotiated != 'TLSv'+plan['tls_version'] or tls.session_reused:
                raise RuntimeError('unexpected TLS version/session')
            phase = 'POLICY'
            if not server:
                fingerprint=_peer(tls, plan['server_identity'], materials['server'], True)
            elif plan['mode'] == 'mtls':
                fingerprint=_peer(tls, plan['client_identity'], materials['client'], False)
            # TLS 1.3 client Finished does not prove server accepted its cert.
            # In dual-ended mode, neither endpoint may send application data
            # until both handshake AND policy checks have succeeded.
            if barrier is not None:
                try:barrier.wait(timeout=max(0,min(deadline, time.monotonic()+10)-time.monotonic()))
                except threading.BrokenBarrierError as exc:raise OSError('peer authentication incomplete') from exc
            phase = 'APPLICATION'
            io_deadline=min(deadline,time.monotonic()+(10 if peer else 5))
            proof=probe.exchange(tls,plan['protocol'],server,nonce,io_deadline,_send)
            phase = 'SHUTDOWN'
            _budget(tls,min(deadline,time.monotonic()+(10 if peer else 5)))
            with tls.unwrap():
                pass
        return {'phase':'COMPLETE','outcome':'OK','version':negotiated,'peer_sha256':fingerprint,'probe_sha256':proof}
    except ssl.SSLCertVerificationError:
        code = 'TLS_REJECTED' if phase == 'HANDSHAKE' else 'INTERNAL_ERROR'
    except ssl.SSLError as exc:
        # Only the local verifying server's precise missing-cert reason is
        # proof of that rejection. Peer alerts/EOF/reset are transport errors.
        reason=getattr(exc,'reason',None)
        if phase=='SHUTDOWN' and reason=='APPLICATION_DATA_AFTER_CLOSE_NOTIFY':
            code='PROBE_REJECTED'  # positive evidence of excess application data
        else:
            code = ('TLS_REJECTED' if server and plan['mode']=='mtls' and phase=='HANDSHAKE'
                    and reason=='PEER_DID_NOT_RETURN_A_CERTIFICATE' else 'IO_FAILURE')
    except PolicyRejected:
        code = 'POLICY_REJECTED' if phase == 'POLICY' else 'IO_FAILURE'
    except probe.ProbeRejected:
        code = 'PROBE_REJECTED'
    except TimeoutError:
        code = 'TIMEOUT'
    except (OSError, EOFError):
        code = 'IO_FAILURE'
    except Exception:
        code = 'INTERNAL_ERROR'
    finally:
        # Abort only if the pre-application rendezvous did not complete. A
        # completed barrier must never be broken by normal TLS shutdown.
        if barrier is not None and phase in ('HANDSHAKE','POLICY'):
            barrier.abort()
    return {'phase':phase,'outcome':code,'version':negotiated,'peer_sha256':fingerprint,'probe_sha256':None}


def _failed(code):
    return {'phase':'CONNECT','outcome':code,'version':None}


def _connect_result(exc):
    return _failed('TIMEOUT' if isinstance(exc,TimeoutError) else 'IO_FAILURE' if isinstance(exc,OSError) else 'INTERNAL_ERROR')


def _result(plan,outcomes,*,side=None):
    codes={x['outcome'] for x in outcomes.values() if x is not None}
    if side:
        verdict='OBSERVED' if codes <= {'OK','TLS_REJECTED','POLICY_REJECTED','PROBE_REJECTED'} else 'ERROR'
    else:
        verdict='PASS' if codes=={'OK'} else ('FAIL' if codes & {'TLS_REJECTED','POLICY_REJECTED','PROBE_REJECTED'} and not codes & {'INTERNAL_ERROR','TIMEOUT'} else 'ERROR')
    return {'mode':plan['mode'],'protocol':plan['protocol'],'tls_version':plan['tls_version'],
            **outcomes,'classification':'v3','observed_side':side,'verdict':verdict}


def _ready(port,nonce):
    sys.stdout.write(json.dumps({'event':'READY','port':port,'nonce':nonce},separators=(',',':'))+'\n')
    sys.stdout.flush()


def _single_peer(plan,material,password,directory,nonce,deadline):
    cfg=plan['single_peer'];side=cfg['side'];server=side=='server'
    context=_context(server,plan['tls_version'],material.get(side+'_trust'),material.get(side),password,directory)
    if any((directory/n).exists() for n in ('client.chain','client.encrypted','server.chain','server.encrypted')):
        raise RuntimeError('temporary cleanup incomplete')
    outcomes={'client':None,'server':None}
    try:
        if server:
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                # On Windows, prevent another process from binding the same
                # listening endpoint; never enable address reuse.
                if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):
                    listener.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
                listener.bind(('127.0.0.1',cfg['port']))
                listener.listen(1)
                _ready(listener.getsockname()[1],nonce)
                _budget(listener,min(deadline,time.monotonic()+10))
                raw,address=listener.accept()
                # Exactly one accept. Close listener before TLS negotiation.
            with raw:
                if address[0]!='127.0.0.1':raise OSError('non-loopback peer')
                outcomes[side]=_endpoint(raw,context,plan,material,True,deadline,nonce=nonce,peer=True)
        else:
            _ready(cfg['port'],nonce)
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as raw:
                _budget(raw,min(deadline,time.monotonic()+5))
                raw.connect(('127.0.0.1',cfg['port']))
                outcomes[side]=_endpoint(raw,context,plan,material,False,deadline,nonce=nonce,peer=True)
    except Exception as exc:
        outcomes[side]=_connect_result(exc)
    return _result(plan,outcomes,side=side)


def run(payload, directory):
    plan, material = payload['plan'], payload['material']
    # The supervisor supplies a fresh challenge. Legacy test-only harnesses
    # that invoke run() directly still generate a fresh challenge here.
    nonce=payload.get('probe_nonce') or uuid.uuid4().hex
    probe.nonce_bytes(nonce)
    deadline = time.monotonic() + (PEER_SECONDS if plan.get('single_peer') else STEP_SECONDS)
    password = _decode(payload['password'])
    if plan.get('single_peer'):
        return _single_peer(plan,material,password,directory,nonce,deadline)
    server = _context(True, plan['tls_version'], material.get('server_trust'), material['server'], password, directory)
    client = _context(False, plan['tls_version'], material['client_trust'], material.get('client'), password, directory)
    del password
    if any((directory/n).exists() for n in ('client.chain','client.encrypted','server.chain','server.encrypted')):
        raise RuntimeError('temporary cleanup incomplete')
    outcomes = {};barrier=threading.Barrier(2)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        address = listener.getsockname()
        def serve():
            try:
                _budget(listener,min(deadline,time.monotonic()+5))
                conn, peer = listener.accept()
                with conn:
                    if peer[0] != '127.0.0.1':raise OSError('non-loopback peer')
                    outcomes['server'] = _endpoint(conn, server, plan, material, True, deadline,barrier=barrier,nonce=nonce)
            except Exception as exc:
                barrier.abort();outcomes['server'] = _connect_result(exc)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                _budget(raw,min(deadline,time.monotonic()+5))
                raw.connect(address)
                outcomes['client'] = _endpoint(raw, client, plan, material, False, deadline,barrier=barrier,nonce=nonce)
        except Exception as exc:
            barrier.abort();outcomes['client'] = _connect_result(exc)
        thread.join(max(0, deadline-time.monotonic()))
        if thread.is_alive():raise TimeoutError('server not quiescent')
    return _result(plan,outcomes)


def read_payload():
    header = sys.stdin.buffer.read(4)
    if len(header) != 4:
        raise EOFError('missing frame')
    size = struct.unpack('!I', header)[0]
    if not 0 < size <= MAX_INPUT:
        raise ValueError('input size')
    data = sys.stdin.buffer.read(size)
    if len(data) != size:
        raise EOFError('truncated frame')
    return json.loads(data)


def watch_parent():
    # stdin remains open while the supervisor lives. EOF (or unexpected data)
    # invalidates the worker independently of any network or Python exception.
    try:
        sys.stdin.buffer.read(1)
    finally:
        os._exit(2)


WATCHDOG_SECONDS=STEP_SECONDS

def watchdog():
    threading.Event().wait(WATCHDOG_SECONDS)
    os._exit(2)


def main():
    try:
        # Absolute outer cap also covers blocked framed input. Parent owns
        # the shorter normal-step deadline.
        threading.Thread(target=lambda: (threading.Event().wait(PEER_SECONDS),os._exit(2)),daemon=True).start()
        if os.name == 'posix':
            import resource
            resource.setrlimit(resource.RLIMIT_CORE, (0,0))
        os.environ.pop('SSLKEYLOGFILE', None)
        if len(sys.argv) != 3:
            return 2
        # -I ignores external PYTHONPATH. Use the trusted installed/source
        # package adjacent to this entry point, not cwd or an input path.
        sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
        from x509_provisioning_lab.communication.native_runtime import lease, owner
        from x509_provisioning_lab.communication.workspace import secure_workspace
        from x509_provisioning_lab.v2.store import check_path
        directory=check_path(Path(sys.argv[1]))
        with lease(directory,'worker.lock') as locked:
            record=owner(directory)
            if not locked or not record or record['nonce'] != sys.argv[2]:
                return 2
            secure_workspace(directory)
            payload=read_payload()
            global WATCHDOG_SECONDS
            WATCHDOG_SECONDS=PEER_SECONDS if payload['plan'].get('single_peer') else STEP_SECONDS
            threading.Thread(target=watchdog,daemon=True).start()
            threading.Thread(target=watch_parent,daemon=True).start()
            result=run(payload,directory)
            sys.stdout.write(json.dumps(result,separators=(',',':'))+'\n')
            sys.stdout.flush()
        # Do not let Python finalization wait on the stdin watcher.
        os._exit(0)
    except BaseException:
        return 2

if __name__ == '__main__':
    # The watchdog may hold the buffered stdin lock. Always exit directly.
    os._exit(main())
