"""Normal lab SAN syntax policy (RFC 3986 / RFC 5280 section 4.2.1.6).

No I/O, URI resolution, percent decoding or scheme-specific resource lookup.
This intentionally restricted profile is not a general URI or PKIX validator.
"""
import ipaddress
import re

from .errors import LabError, require

MAX_SAN_LENGTH = 1024
_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
_SCHEME = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*')
# Disjoint single-character / percent-triplet alternatives; no ambiguous
# nested repetitions. Components are checked without decoding or normalizing.
_PCHAR = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})"
_PATH = re.compile(r'(?:' + _PCHAR + r'|/)*')
_QUERY_FRAGMENT = re.compile(r'(?:' + _PCHAR + r'|[/?])*')
_USERINFO = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[0-9A-Fa-f]{2})*")
_PORT = re.compile(r'[0-9]+')


def _invalid(detail):
    raise LabError('INVALID_SAN', detail)


def _text(value):
    require(isinstance(value, str) and 1 <= len(value) <= MAX_SAN_LENGTH
            and value.isascii() and all(33 <= ord(c) <= 126 for c in value),
            'INVALID_SAN', 'SAN must contain 1..1024 printable ASCII characters without whitespace')
    return value


def dns_name(value):
    """Canonical DNS SAN: ASCII labels, lower case, at most one root dot."""
    value = _text(value)
    name = value[:-1] if value.endswith('.') else value
    require(1 <= len(name) <= 253 and all(_LABEL.fullmatch(label) for label in name.split('.')),
            'INVALID_SAN', 'Invalid DNS hostname (ASCII/IDNA labels, no wildcard or empty label)')
    return name.lower()


def ip_address(value):
    value = _text(value)
    require('%' not in value, 'INVALID_SAN', 'IP SAN must not contain an IPv6 zone identifier')
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise LabError('INVALID_SAN', 'IP SAN must be a single IPv4 or IPv6 address') from exc


def _authority(value):
    """Require a DNS FQDN or IP host; no empty host or IPvFuture/scoped IP."""
    require(bool(value), 'INVALID_SAN', 'URI authority requires a host')
    if '@' in value:
        userinfo, value = value.split('@', 1)
        require(_USERINFO.fullmatch(userinfo) is not None, 'INVALID_SAN', 'Invalid URI userinfo')
    if value.startswith('['):
        host, sep, tail = value[1:].partition(']')
        require(bool(sep) and (not tail or tail.startswith(':')), 'INVALID_SAN', 'Invalid bracketed URI host')
        require(isinstance(ip_address(host), ipaddress.IPv6Address), 'INVALID_SAN', 'Bracketed URI host must be IPv6')
        port = tail[1:] if tail else None
    else:
        host, sep, port_text = value.partition(':')
        port = port_text if sep else None
        require(bool(host), 'INVALID_SAN', 'URI authority requires a host')
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            name = dns_name(host)
            # No DNS resolution; a multi-label hostname is required by the lab
            # FQDN policy. Do not reinterpret a malformed dotted IPv4 as DNS.
            require('.' in name and not re.fullmatch(r'[0-9.]+', name),
                    'INVALID_SAN', 'URI authority host must be a DNS FQDN or IP address')
    if port is not None:
        require(_PORT.fullmatch(port) is not None and int(port) <= 65535,
                'INVALID_SAN', 'URI port must be decimal in range 0..65535')


def uri_name(value):
    """Validate and return exact input; preserve case and escaped octets."""
    value = _text(value)
    scheme, sep, rest = value.partition(':')
    require(bool(sep) and _SCHEME.fullmatch(scheme) is not None and bool(rest),
            'INVALID_SAN', 'URI SAN requires a scheme and scheme-specific part')
    main, hash_sep, fragment = rest.partition('#')
    hier, question_sep, query = main.partition('?')
    require(bool(hier), 'INVALID_SAN', 'URI SAN requires a nonempty hierarchical or opaque part')
    if hash_sep:
        require(_QUERY_FRAGMENT.fullmatch(fragment) is not None, 'INVALID_SAN', 'Invalid URI fragment')
    if question_sep:
        require(_QUERY_FRAGMENT.fullmatch(query) is not None, 'INVALID_SAN', 'Invalid URI query')
    if hier.startswith('//'):
        authority, slash, path = hier[2:].partition('/')
        _authority(authority)
        path = slash + path
    else:
        require(scheme.lower() not in ('http', 'https'), 'INVALID_SAN', 'HTTP(S) URI SAN requires an authority')
        path = hier
    require(_PATH.fullmatch(path) is not None, 'INVALID_SAN', 'Invalid URI path or percent encoding')
    return value
