"""Narrow P-256 lab profile. Not a general RFC 5280 path builder."""
import base64
import datetime as dt
import ipaddress
import secrets
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as EKU, ExtensionOID as OID
from .errors import LabError, require
from . import san_profile

UTC=dt.timezone.utc
ORG='X509 Provisioning Lab - Test Certificates Only'
DAY=86400

def now(): return dt.datetime.now(UTC).replace(microsecond=0)
def iso(t): return t.astimezone(UTC).isoformat().replace('+00:00','Z')
def fp(cert): return cert.fingerprint(hashes.SHA256()).hex()
def pem(cert): return cert.public_bytes(ser.Encoding.PEM)
def public_der(key): return key.public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
def new_key(): return ec.generate_private_key(ec.SECP256R1())
def p256(key):
    require(isinstance(key,ec.EllipticCurvePublicKey) and isinstance(key.curve,ec.SECP256R1), 'INVALID_KEY','Expected EC P-256 public key')
def secret(v,role):
    require(v is not None,'CA_LOCKED' if role!='leaf' else 'LEAF_KEY_LOCKED',f'{role} key passphrase not available locally',409)
    require(len(v)>=12,'WEAK_PASSPHRASE','Passphrase must contain at least 12 UTF-8 bytes')
    return v

def encode_key(key,pw,role):
    return key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(secret(pw,role)))
def decode_key(data,pw,role):
    password=secret(pw,role)
    try: key=ser.load_pem_private_key(data,password)
    except (ValueError,TypeError,UnsupportedAlgorithm) as e: raise LabError('KEY_UNLOCK_FAILED',f'Cannot unlock {role} key',409) from e
    p256(key.public_key()); return key

def match_key(key,cert):
    require(public_der(key.public_key())==public_der(cert.public_key()),'KEY_CERT_MISMATCH','Private key does not match certificate')
    challenge=b'X509LAB_V2_POP:'+secrets.token_bytes(32)
    try: cert.public_key().verify(key.sign(challenge,ec.ECDSA(hashes.SHA256())),challenge,ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as e: raise LabError('KEY_CERT_MISMATCH','Proof of possession failed') from e

def name_attribute(oid,value):
    require(isinstance(value,str) and 1<=len(value.encode('utf-8'))<=64 and not any(ord(c)<32 or ord(c)==127 for c in value),'INVALID_SUBJECT','Subject attribute must be 1..64 UTF-8 bytes without control characters')
    return x509.NameAttribute(oid,value)

def ca_name(name): return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,ORG),name_attribute(NameOID.COMMON_NAME,name)])

def subject_name(subject_id,subject=None):
    attrs=[]
    if subject and subject.organization: attrs.append(name_attribute(NameOID.ORGANIZATION_NAME,subject.organization))
    if subject and subject.organizational_unit: attrs.append(name_attribute(NameOID.ORGANIZATIONAL_UNIT_NAME,subject.organizational_unit))
    attrs.append(name_attribute(NameOID.COMMON_NAME,subject.common_name if subject and subject.common_name else subject_id))
    return x509.Name(attrs)

def sans_to_x509(sans):
    result=[]
    for s in sans:
        value=s['value'] if isinstance(s,dict) else s.value
        typ=s['type'] if isinstance(s,dict) else s.type
        if typ=='IP': result.append(x509.IPAddress(san_profile.ip_address(value)))
        elif typ=='DNS': result.append(x509.DNSName(san_profile.dns_name(value)))
        elif typ=='URI': result.append(x509.UniformResourceIdentifier(san_profile.uri_name(value)))
        else: raise LabError('INVALID_SAN','Unsupported SAN type')
    require(len(result)<=32 and len(set(result))==len(result),'INVALID_SAN','At most 32 distinct SAN entries allowed')
    return result

def san_json(sans):
    types={x509.DNSName:'DNS',x509.IPAddress:'IP',x509.UniformResourceIdentifier:'URI'}
    result=[]
    for s in sans:
        require(type(s) in types,'CSR_POLICY_MISMATCH','Unsupported SAN type')
        if isinstance(s,x509.IPAddress): require(isinstance(s.value,(ipaddress.IPv4Address,ipaddress.IPv6Address)),'INVALID_SAN','IP SAN must be an address')
        result.append({'type':types[type(s)],'value':str(s.value)})
    return result

def validate_role(role,sans):
    require(bool(sans),'INVALID_SAN','At least one SAN required')
    if role in ('server','dual'):
        require(any(isinstance(s,(x509.DNSName,x509.IPAddress)) for s in sans),'INVALID_SAN','Server usage requires DNS or IP SAN')

def make_csr(key,name,sans=None):
    b=x509.CertificateSigningRequestBuilder().subject_name(name)
    if sans is not None: b=b.add_extension(x509.SubjectAlternativeName(sans),False)
    return b.sign(key,hashes.SHA256())

def validate_csr(csr,expected_name=None,expected_sans=None,ca=False):
    try:
        p256(csr.public_key())
        require(isinstance(csr.signature_hash_algorithm,hashes.SHA256) and csr.is_signature_valid,'CSR_INVALID_SIGNATURE','Invalid CSR signature')
        if expected_name is not None: require(csr.subject==expected_name,'CSR_IDENTITY_MISMATCH','CSR subject mismatch')
        allowed=set() if ca else {OID.SUBJECT_ALTERNATIVE_NAME}
        require({e.oid for e in csr.extensions}<=allowed,'CSR_POLICY_MISMATCH','CSR requested unsupported extensions')
        names=[]
        if not ca:
            try:
                ext=csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                require(not ext.critical,'CSR_POLICY_MISMATCH','Unexpected critical SAN')
                names=list(ext.value)
                require(bool(names),'INVALID_SAN','CSR SAN extension must not be empty')
            except x509.ExtensionNotFound: pass
            names=sans_to_x509(san_json(names))
            if expected_sans is not None and names:
                require(set(names)==set(expected_sans),'CSR_IDENTITY_MISMATCH','CSR SAN mismatch')
        return names
    except (ValueError,UnsupportedAlgorithm,x509.DuplicateExtension) as e: raise LabError('INVALID_CSR','Unsupported CSR format') from e

def load_csr(req):
    try:
        return (x509.load_pem_x509_csr(req.csr_pem.encode('ascii')) if req.csr_pem else x509.load_der_x509_csr(base64.b64decode(req.csr_der_b64,validate=True)))
    except (ValueError,TypeError,UnicodeError,UnsupportedAlgorithm) as e: raise LabError('INVALID_CSR','Cannot parse CSR') from e

def external_identity(req,csr,exact_subject=None):
    attrs=list(csr.subject)
    require(all(a.oid in {NameOID.COMMON_NAME,NameOID.ORGANIZATION_NAME,NameOID.ORGANIZATIONAL_UNIT_NAME} for a in attrs) and len({a.oid for a in attrs})==len(attrs) and all(len(rdn)==1 for rdn in csr.subject.rdns) and bool(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), 'CSR_POLICY_MISMATCH','Only unique CN/O/OU supported; CN required')
    for attr in attrs: name_attribute(attr.oid,attr.value)
    requested_subject=exact_subject if exact_subject is not None else req.subject
    expected=subject_name(req.subject_id,requested_subject)
    if requested_subject is not None:
        require({a.oid:a.value for a in csr.subject}=={a.oid:a.value for a in expected},'CSR_IDENTITY_MISMATCH','CSR subject differs from request')
    else:
        require(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)==expected.get_attributes_for_oid(NameOID.COMMON_NAME),'CSR_IDENTITY_MISMATCH','CSR CN must match subject_id')
    expected_sans=sans_to_x509(req.san) if req.san is not None else None
    csr_sans=validate_csr(csr,expected_sans=expected_sans)
    names=expected_sans if expected_sans is not None else csr_sans
    validate_role(req.role,names)
    return csr.subject,names

def interval(req,default,at,parent=None):
    try:
        requested_start=(req.not_before.astimezone(UTC) if req.not_before else at-dt.timedelta(seconds=req.backdate_seconds if req.backdate_seconds is not None else 0)).replace(microsecond=0)
        # Duration is measured from issuance (or a future notBefore), not from backdate.
        requested_end=(req.not_after.astimezone(UTC) if req.not_after else max(at,requested_start)+dt.timedelta(seconds=req.validity_seconds or default)).replace(microsecond=0)
    except (OverflowError,ValueError) as e:
        raise LabError('INVALID_VALIDITY','Validity timestamp out of range') from e
    require(requested_start>=dt.datetime(1950,1,1,tzinfo=UTC),'INVALID_VALIDITY','X.509 validity must start in or after 1950')
    require(requested_end>max(at,requested_start),'INVALID_VALIDITY','Normal issuance requires a positive, not already expired interval')
    require(requested_end-max(at,requested_start)<=dt.timedelta(seconds=315360000),'INVALID_VALIDITY','Maximum lifetime is 3650 days')
    start,end=requested_start,requested_end
    if parent:
        check_time(parent,at)
        start=max(start,parent.not_valid_before_utc);end=min(end,parent.not_valid_after_utc)
    require(end>max(start,at),'INVALID_VALIDITY','Issuer has insufficient remaining lifetime')
    return start,end,{'requested_not_before':iso(requested_start),'requested_not_after':iso(requested_end),'validity_adjusted':start!=requested_start or end!=requested_end}

def usage(ca):
    return x509.KeyUsage(digital_signature=not ca,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False)
def ekus(role): return [EKU.CLIENT_AUTH] if role=='client' else [EKU.SERVER_AUTH] if role=='server' else [EKU.CLIENT_AUTH,EKU.SERVER_AUTH]
def build_cert(name,key_pub,signer,issuer_name,start,end,pathlen=None,ca=False,role=None,sans=None):
    b=(x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name).public_key(key_pub).serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
       .add_extension(x509.BasicConstraints(ca,pathlen),True).add_extension(usage(ca),True)
       .add_extension(x509.SubjectKeyIdentifier.from_public_key(key_pub),False)
       .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False))
    if not ca: b=b.add_extension(x509.ExtendedKeyUsage(ekus(role)),False).add_extension(x509.SubjectAlternativeName(sans),False)
    return b.sign(signer,hashes.SHA256())

def check_time(cert,at):
    require(cert.not_valid_before_utc<=at<=cert.not_valid_after_utc,'CERT_TIME_INVALID','Certificate is outside its validity window')

def validate_cert(cert,issuer,at,*,ca=False,pathlen=None,role=None,sans=None,expected_subject=None):
    p256(cert.public_key());p256(issuer.public_key());check_time(cert,at)
    require(cert.version==x509.Version.v3 and isinstance(cert.signature_hash_algorithm,hashes.SHA256),'CERT_POLICY_MISMATCH','Expected X.509 v3 / SHA-256')
    if expected_subject is not None: require(cert.subject==expected_subject,'CERT_POLICY_MISMATCH','Subject mismatch')
    require(cert.issuer==issuer.subject,'UNTRUSTED_ISSUER','Issuer DN mismatch')
    try: cert.verify_directly_issued_by(issuer)
    except (InvalidSignature,ValueError,TypeError,UnsupportedAlgorithm) as e: raise LabError('UNTRUSTED_ISSUER','Certificate signature invalid') from e
    expected={OID.BASIC_CONSTRAINTS:True,OID.KEY_USAGE:True,OID.SUBJECT_KEY_IDENTIFIER:False,OID.AUTHORITY_KEY_IDENTIFIER:False}
    if not ca: expected.update({OID.EXTENDED_KEY_USAGE:False,OID.SUBJECT_ALTERNATIVE_NAME:False})
    try:
        require({e.oid:e.critical for e in cert.extensions}==expected,'CERT_POLICY_MISMATCH','Unexpected/missing extensions or critical flag')
        ext=cert.extensions
        require(ext.get_extension_for_class(x509.BasicConstraints).value==x509.BasicConstraints(ca,pathlen),'CERT_POLICY_MISMATCH','CA/path length mismatch')
        require(ext.get_extension_for_class(x509.KeyUsage).value==usage(ca),'CERT_POLICY_MISMATCH','KeyUsage mismatch')
        require(ext.get_extension_for_class(x509.SubjectKeyIdentifier).value==x509.SubjectKeyIdentifier.from_public_key(cert.public_key()),'CERT_POLICY_MISMATCH','SKI mismatch')
        require(ext.get_extension_for_class(x509.AuthorityKeyIdentifier).value==x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()),'CERT_POLICY_MISMATCH','AKI mismatch')
        if not ca:
            require(set(ext.get_extension_for_class(x509.ExtendedKeyUsage).value)==set(ekus(role)),'CERT_POLICY_MISMATCH','EKU mismatch')
            actual=list(ext.get_extension_for_class(x509.SubjectAlternativeName).value)
            validate_role(role,sans_to_x509(san_json(actual)))
            require(actual==sans,'CERT_POLICY_MISMATCH','SAN mismatch')
    except (ValueError,x509.ExtensionNotFound,x509.DuplicateExtension) as e: raise LabError('CERT_POLICY_MISMATCH','Invalid certificate extensions') from e
    require(cert.not_valid_before_utc>=issuer.not_valid_before_utc and cert.not_valid_after_utc<=issuer.not_valid_after_utc,'CERT_POLICY_MISMATCH','Child validity exceeds issuer validity')
