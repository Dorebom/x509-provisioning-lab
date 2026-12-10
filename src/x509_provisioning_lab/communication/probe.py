"""Strict, fixed TLS application protocol. No URL, proxy, redirect or chunking.

The challenge is public, generated afresh by the trusted supervisor per
attempt. Echo exchanges the exact same line. HTTPS uses GET /probe and a
challenge header; only an exact body match can prove the current exchange.
"""
import hashlib
import re
import ssl
import time

MAX_HEADER = 8192
MAX_BODY = 4096

class ProbeRejected(Exception):
    """Invalid application message, not a certificate rejection."""


def nonce_bytes(nonce):
    if not isinstance(nonce,str) or not re.fullmatch('[a-f0-9]{32}',nonce):
        raise ProbeRejected('invalid challenge')
    return nonce.encode('ascii')


def probe_hash(nonce):
    return hashlib.sha256(nonce_bytes(nonce)).hexdigest()


def budget(sock, deadline):
    left = deadline-time.monotonic()
    if left <= 0:
        raise TimeoutError('deadline')
    sock.settimeout(left)


def recv_exact(sock, size, deadline):
    if not 0 <= size <= MAX_BODY:
        raise ProbeRejected('body limit')
    data=bytearray()
    while len(data)<size:
        budget(sock,deadline)
        block=sock.recv(size-len(data))
        if not block:raise EOFError('truncated payload')
        data.extend(block)
    return bytes(data)


def headers(sock, deadline):
    """Bound bytes before append. Read only to CRLFCRLF, no prefetch/body."""
    data=bytearray()
    # Single-byte reads avoid accidentally swallowing payload/next message and
    # keep the parser simple. A fixed total I/O deadline bounds slow senders.
    while len(data)<MAX_HEADER:
        budget(sock,deadline)
        b=sock.recv(1)
        if not b:raise EOFError('truncated headers')
        data.extend(b)
        if data.endswith(b'\r\n\r\n'):
            try:lines=bytes(data[:-4]).decode('ascii').split('\r\n')
            except UnicodeDecodeError as exc:raise ProbeRejected('non-ASCII header') from exc
            fields={}
            for line in lines[1:]:
                name,sep,value=line.partition(':')
                name=name.lower()
                if not sep or not re.fullmatch('[a-z0-9-]+',name) or name in fields or any(ord(c)<32 or ord(c)>126 for c in value):
                    raise ProbeRejected('invalid header')
                fields[name]=value.strip(' ')
            return lines[0],fields
    raise ProbeRejected('header limit')


def request(nonce):
    return b'GET /probe HTTP/1.1\r\nHost: lab.invalid\r\nConnection: close\r\nX-X509Lab-Nonce: '+nonce_bytes(nonce)+b'\r\n\r\n'


def response(nonce):
    body=nonce_bytes(nonce)
    return b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n'+body


def receive_request(sock,nonce,deadline):
    line,h=headers(sock,deadline)
    if line!='GET /probe HTTP/1.1' or h!={'host':'lab.invalid','connection':'close','x-x509lab-nonce':nonce}:
        raise ProbeRejected('request not permitted')


def receive_response(sock,nonce,deadline):
    line,h=headers(sock,deadline)
    length=h.get('content-length','')
    if (line!='HTTP/1.1 200 OK' or set(h)!={'content-length','connection'} or h['connection']!='close'
            or not re.fullmatch('[0-9]{1,4}',length) or int(length)>MAX_BODY or int(length)!=len(nonce_bytes(nonce))):
        raise ProbeRejected('response not permitted')
    if recv_exact(sock,int(length),deadline)!=nonce_bytes(nonce):
        raise ProbeRejected('nonce mismatch')


def reject_buffered_surplus(sock,deadline):
    """Reject any surplus already available, without waiting for a future
    record. TLS is a stream: data not yet arrived cannot be ruled out here.
    Shutdown is the final boundary check. Never drain unbounded data.
    """
    budget(sock,deadline)
    if isinstance(sock,ssl.SSLSocket) and sock.pending():
        raise ProbeRejected('surplus application data')
    saved=sock.gettimeout()
    try:
        sock.setblocking(False)
        try:extra=sock.recv(1)
        except (ssl.SSLWantReadError,BlockingIOError):return
        if extra:raise ProbeRejected('surplus application data')
    finally:sock.settimeout(saved)


def exchange(sock,protocol,server,nonce,deadline,send):
    if protocol=='tls_echo':
        data=b'x509lab-probe:'+nonce_bytes(nonce)+b'\n'
        if not server:send(sock,data,deadline)
        if recv_exact(sock,len(data),deadline)!=data:raise ProbeRejected('nonce mismatch')
        reject_buffered_surplus(sock,deadline)
        if server:send(sock,data,deadline)
    elif protocol=='https':
        if server:
            receive_request(sock,nonce,deadline)
            reject_buffered_surplus(sock,deadline)
            send(sock,response(nonce),deadline)
        else:
            send(sock,request(nonce),deadline)
            receive_response(sock,nonce,deadline)
            reject_buffered_surplus(sock,deadline)
    else:raise ProbeRejected('protocol not permitted')
    return probe_hash(nonce)
