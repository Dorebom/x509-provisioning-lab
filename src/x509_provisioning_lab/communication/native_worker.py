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

MAX_INPUT = 24 * 1024 * 1024
DEADLINE_SECONDS = 8
ECHO = b'x509lab-echo-v1\n'
REQUEST = b'GET /health HTTP/1.1\r\nHost: lab.invalid\r\nConnection: close\r\n\r\n'
RESPONSE = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'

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
    context.options |= ssl.OP_NO_COMPRESSION
    if not server:
        context.check_hostname = True
        context.hostname_checks_common_name = False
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


def _endpoint(raw, context, plan, materials, server, deadline):
    phase = 'HANDSHAKE'
    negotiated = None
    try:
        _budget(raw, deadline)
        with context.wrap_socket(raw, server_side=server, server_hostname=None if server else plan['server_identity']['value'], do_handshake_on_connect=False) as tls:
            _budget(tls, deadline)
            tls.do_handshake()
            negotiated = tls.version()
            if negotiated != 'TLSv'+plan['tls_version']:
                raise PolicyRejected('unexpected protocol version')
            phase = 'POLICY'
            if not server:
                _peer(tls, plan['server_identity'], materials['server'], True)
            elif plan['mode'] == 'mtls':
                _peer(tls, plan['client_identity'], materials['client'], False)
            phase = 'APPLICATION'
            request, response = (ECHO, ECHO) if plan['protocol'] == 'tls_echo' else (REQUEST, RESPONSE)
            if server:
                _receive(tls, request, deadline)
                _send(tls, response, deadline)
            else:
                _send(tls, request, deadline)
                _receive(tls, response, deadline)
            phase = 'SHUTDOWN'
            _budget(tls, deadline)
            with tls.unwrap():
                pass
        return {'phase':'COMPLETE','outcome':'OK','version':negotiated}
    except ssl.SSLCertVerificationError:
        code = 'TLS_REJECTED' if phase == 'HANDSHAKE' else 'INTERNAL_ERROR'
    except ssl.SSLError:
        # EOF, reset, protocol alert or generic SSL failure is not evidence
        # of certificate verification rejection by this endpoint.
        code = 'IO_FAILURE'
    except PolicyRejected:
        code = 'POLICY_REJECTED' if phase == 'POLICY' else 'IO_FAILURE'
    except TimeoutError:
        code = 'TIMEOUT'
    except (OSError, EOFError):
        code = 'IO_FAILURE'
    except Exception:
        code = 'INTERNAL_ERROR'
    return {'phase':phase,'outcome':code,'version':negotiated}


def run(payload, directory):
    plan, material = payload['plan'], payload['material']
    deadline = time.monotonic() + DEADLINE_SECONDS
    password = _decode(payload['password'])
    server = _context(True, plan['tls_version'], material.get('server_trust'), material['server'], password, directory)
    client = _context(False, plan['tls_version'], material['client_trust'], material.get('client'), password, directory)
    del password
    if any((directory/n).exists() for n in ('client.chain','client.encrypted','server.chain','server.encrypted')):
        raise RuntimeError('temporary cleanup incomplete')
    outcomes = {}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        address = listener.getsockname()
        def serve():
            try:
                _budget(listener, deadline)
                conn, peer = listener.accept()
                with conn:
                    if peer[0] != '127.0.0.1':
                        raise PolicyRejected('non-loopback peer')
                    outcomes['server'] = _endpoint(conn, server, plan, material, True, deadline)
            except TimeoutError:
                outcomes['server'] = {'phase':'CONNECT','outcome':'TIMEOUT','version':None}
            except OSError:
                outcomes['server'] = {'phase':'CONNECT','outcome':'IO_FAILURE','version':None}
            except Exception:
                outcomes['server'] = {'phase':'CONNECT','outcome':'INTERNAL_ERROR','version':None}
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                _budget(raw, deadline)
                raw.connect(address)
                outcomes['client'] = _endpoint(raw, client, plan, material, False, deadline)
        except TimeoutError:
            outcomes['client'] = {'phase':'CONNECT','outcome':'TIMEOUT','version':None}
        except OSError:
            outcomes['client'] = {'phase':'CONNECT','outcome':'IO_FAILURE','version':None}
        thread.join(max(0, deadline-time.monotonic()))
        if thread.is_alive():
            # Supervisor handles the unknown result after process exit.
            raise TimeoutError('server not quiescent')
    codes = {x['outcome'] for x in outcomes.values()}
    verdict = 'PASS' if codes == {'OK'} else ('FAIL' if codes & {'TLS_REJECTED','POLICY_REJECTED'} and not codes & {'INTERNAL_ERROR','TIMEOUT'} else 'ERROR')
    return {'mode':plan['mode'],'protocol':plan['protocol'],'tls_version':plan['tls_version'], **outcomes,
             'classification':'v2','verdict':verdict}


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


def watchdog():
    threading.Event().wait(12)
    os._exit(2)


def main():
    try:
        threading.Thread(target=watchdog,daemon=True).start()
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
        from x509_provisioning_lab.v2.store import check_path
        directory=check_path(Path(sys.argv[1]))
        with lease(directory,'worker.lock') as locked:
            record=owner(directory)
            if not locked or not record or record['nonce'] != sys.argv[2]:
                return 2
            payload=read_payload()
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
