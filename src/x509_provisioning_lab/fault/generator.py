"""Closed, test-only core and advanced fault transformations. Never changes normal storage.

No arbitrary byte offsets, user-controlled certificate builders, or CA-key
export. Shadow signing keys are local ephemeral objects, never serialized.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress
import uuid
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.x509.oid import ExtensionOID as OID, ExtendedKeyUsageOID as EKU
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.store import canonical
from .catalog import IMPLEMENTED_FAULTS
from .snapshot import LEAF_SIGNING, SHADOW_TIMES, ROOT_SIGNING, ISSUER_SIGNING

GENERATOR_VERSION='0.3.0-ws03'
PREVIOUS_GENERATOR_VERSION='0.3.0-ws02'
# Documentation PEN 32473; fixed test-only OID and DER NULL payload.
UNKNOWN_CRITICAL_OID=x509.ObjectIdentifier('1.3.6.1.4.1.32473.1.1')
UNKNOWN_CRITICAL_VALUE=b'\x05\x00'
INVALID_URI='urn:x509lab:fault:%ZZ'
CORRUPT_CERT=b'X509LAB TEST_ONLY intentionally invalid certificate bytes\n'
CORRUPT_KEY=b'X509LAB TEST_ONLY intentionally invalid key bytes\n'

@dataclass(repr=False)
class Candidate:
    files: dict
    intended_changes: list
    expected_absent: list
    expected_malformed: list
    presented_chain: dict
    key_plan: dict
    trust_overrides: dict


def encoding(fmt):return ser.Encoding.PEM if fmt=='pem' else ser.Encoding.DER

def validity(c):return c.not_valid_before_utc,c.not_valid_after_utc

def interval(t,d,a,b):
    try:
        start,end=t+a*timedelta(seconds=d),t+b*timedelta(seconds=d)
    except (OverflowError,ValueError) as exc:
        raise LabError('FAULT_WINDOW_UNAVAILABLE','Fault validity interval is outside representable time',409) from exc
    require(start>=datetime(1950,1,1,tzinfo=pki.UTC) and start<end,'FAULT_WINDOW_UNAVAILABLE','Fault validity interval cannot be encoded',409)
    return start,end


def fits(bounds,parent):
    a,b=validity(parent)
    require(a<=bounds[0]<bounds[1]<=b,'FAULT_WINDOW_UNAVAILABLE','Issuer cannot cover the requested fault time window',409)


def resigned(original,issuer,key,*,bounds=None,extensions=None,unknown_critical=False):
    """Copy only an already validated lab Leaf, with closed call-site overrides."""
    start,end=bounds or validity(original)
    b=(x509.CertificateBuilder().subject_name(original.subject).issuer_name(issuer.subject)
       .public_key(original.public_key()).serial_number(x509.random_serial_number())
       .not_valid_before(start).not_valid_after(end))
    changes=dict(extensions or {})
    if issuer.subject!=original.issuer or original.extensions.get_extension_for_oid(OID.AUTHORITY_KEY_IDENTIFIER).value!=x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()):
        changes[OID.AUTHORITY_KEY_IDENTIFIER]=x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key())
    for ext in original.extensions:
        b=b.add_extension(changes.pop(ext.oid,ext.value),ext.critical)
    require(not changes,'FAULT_GENERATION_FAILED','Unsupported extension change',409)
    if unknown_critical:
        b=b.add_extension(x509.UnrecognizedExtension(UNKNOWN_CRITICAL_OID,UNKNOWN_CRITICAL_VALUE),True)
    return b.sign(key,hashes.SHA256())


def mismatch_sans(original,identity):
    old=list(original.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    expected=pki.sans_to_x509([identity.model_dump()])[0]
    require(expected in old,'FAULT_NOT_APPLICABLE','Expected identity absent from source')
    # Keep every other SAN, replace only the selected identity; avoid collisions.
    for i in range(1,34):
        if identity.type=='DNS':new=x509.DNSName(f'fault-{i}.invalid')
        elif identity.type=='URI':new=x509.UniformResourceIdentifier(f'urn:x509lab:fault:mismatch:{i}')
        elif expected.value.version==4:new=x509.IPAddress(ipaddress.ip_address(f'192.0.2.{i}'))
        else:new=x509.IPAddress(ipaddress.ip_address(f'2001:db8::{i}'))
        if new not in old:return x509.SubjectAlternativeName([new if x==expected else x for x in old])
    raise LabError('FAULT_NOT_APPLICABLE','Cannot produce distinct replacement identity')


def invalid_signature(original):
    """One bit in the DER ECDSA r integer; TBS and ASN.1 lengths unchanged.

    Only internal, already validated P-256 certificate objects are accepted.
    No caller-specified offsets or byte modifications.
    """
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    raw=original.public_bytes(ser.Encoding.DER)
    sig=original.signature
    r,s=decode_dss_signature(sig)
    # Certificate signatureValue is the final BIT STRING. Its payload is
    # exactly this DER SEQUENCE, preceded by the unused-bits byte (zero).
    # Parse the nested INTEGER header instead of searching arbitrary bytes.
    def length(data,pos):
        first=data[pos];pos+=1
        if first<128:return first,pos
        n=first&127
        require(1<=n<=4 and pos+n<=len(data),'FAULT_GENERATION_FAILED','Invalid DER length',409)
        return int.from_bytes(data[pos:pos+n],'big'),pos+n
    def tlv(data,pos,tag):
        require(pos<len(data) and data[pos]==tag,'FAULT_GENERATION_FAILED','Unexpected DER tag',409)
        n,start=length(data,pos+1);end=start+n
        require(end<=len(data),'FAULT_GENERATION_FAILED','DER bounds invalid',409)
        return start,end
    start,end=tlv(raw,0,0x30);_,tbs_end=tlv(raw,start,0x30);_,alg_end=tlv(raw,tbs_end,0x30);bs,bs_end=tlv(raw,alg_end,0x03)
    require(end==len(raw)==bs_end and raw[bs:bs+1]==b'\x00' and raw[bs+1:bs_end]==sig,'FAULT_GENERATION_FAILED','Unexpected signatureValue layout',409)
    seq,seq_end=tlv(sig,0,0x30);_,r_end=tlv(sig,seq,0x02);_,s_end=tlv(sig,r_end,0x02)
    require(seq_end==s_end==len(sig),'FAULT_GENERATION_FAILED','Unexpected ECDSA signature layout',409)
    modified=bytearray(raw);modified[bs+1+r_end-1]^=2 if r==1 else 1
    bad=x509.load_der_x509_certificate(bytes(modified))
    r2,s2=decode_dss_signature(bad.signature)
    require(r2!=r and s2==s and bad.tbs_certificate_bytes==original.tbs_certificate_bytes,'FAULT_GENERATION_FAILED','Signature mutation changed unexpected content',409)
    return bad


def shadow_non_ca(name,key,root,signer,original):
    # Preserve normal CA KU/SKI/AKI and mutate only the BasicConstraints
    # value. keyCertSign with CA=false is deliberately inconsistent.
    normal=pki.build_cert(name,key.public_key(),signer,root.subject,*validity(original),ca=True,pathlen=0)
    b=(x509.CertificateBuilder().subject_name(normal.subject).issuer_name(normal.issuer)
       .public_key(normal.public_key()).serial_number(normal.serial_number)
       .not_valid_before(normal.not_valid_before_utc).not_valid_after(normal.not_valid_after_utc))
    for ext in normal.extensions:
        b=b.add_extension(x509.BasicConstraints(False,None) if ext.oid==OID.BASIC_CONSTRAINTS else ext.value,ext.critical)
    return b.sign(signer,hashes.SHA256())


def generate(scenario,snapshot,secrets):
    r=scenario.recipe;f=r.fault_type;side=r.target;fmt=r.artifact_format;enc=encoding(fmt)
    require(f in IMPLEMENTED_FAULTS,'FAULT_NOT_IMPLEMENTED','Fault type not implemented',409)
    ep=snapshot.endpoints[side];leaf,issuer,root=ep.leaf,ep.issuer,ep.root
    target_leaf,target_issuer=leaf,issuer
    subca=None;shadow_root=None
    out={};absent=[];malformed=[];plans={};present={};changes=[];overrides={}
    if f in ISSUER_SIGNING|ROOT_SIGNING:
        # The snapshot pins revocation state at read time. Also ensure real
        # signing certificates have not expired during preparation.
        try:
            signing_at=pki.now();pki.check_time(root,signing_at)
            if f in ISSUER_SIGNING:pki.check_time(issuer,signing_at)
        except LabError as exc:
            raise LabError('BASELINE_NOT_VALID','Signing CA is outside its current validity window',409) from exc
    if f in LEAF_SIGNING:
        bounds=None;ext={}
        if f in ('expired_leaf','future_leaf'):
            bounds=interval(snapshot.reference_at,r.parameters.offset_seconds,*((-2,-1) if f=='expired_leaf' else (1,2)))
            fits(bounds,issuer);changes.append('Leaf validity interval changed')
        elif f=='wrong_ku':
            # A nonempty KU with keyAgreement rather than digitalSignature.
            ext[OID.KEY_USAGE]=x509.KeyUsage(False,False,False,False,True,False,False,False,False);changes.append('Leaf KU: keyAgreement only, no digitalSignature')
        elif f=='wrong_eku':
            ext[OID.EXTENDED_KEY_USAGE]=x509.ExtendedKeyUsage([EKU.SERVER_AUTH if r.parameters.verify_purpose=='client' else EKU.CLIENT_AUTH]);changes.append('Leaf EKU changed to opposite purpose')
        elif f=='san_mismatch':
            ext[OID.SUBJECT_ALTERNATIVE_NAME]=mismatch_sans(leaf,r.reference_identity);changes.append('Expected SAN identity replaced; other SANs retained')
        elif f=='invalid_san':
            names=list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
            if r.parameters.variant=='malformed_uri':
                bad=x509.UniformResourceIdentifier(INVALID_URI)
                # Preserve all existing identities if possible. At the limit,
                # replace a URI first, otherwise the last redundant SAN.
                if len(names)<32:names.append(bad)
                else:
                    pos=next((i for i,n in enumerate(names) if isinstance(n,x509.UniformResourceIdentifier)),len(names)-1)
                    names[pos]=bad
            else:names=[]
            ext[OID.SUBJECT_ALTERNATIVE_NAME]=x509.SubjectAlternativeName(names);changes.append('Leaf SAN includes catalog-fixed malformed URI or empty extension')
        if f=='unknown_critical_extension':changes.append('Fixed unknown critical extension added to Leaf')
        target_leaf=resigned(leaf,issuer,snapshot.signer,bounds=bounds,extensions=ext,unknown_critical=f=='unknown_critical_extension')
        changes.append('Leaf serial and signature regenerated; subject and SPKI retained')
    elif f in SHADOW_TIMES:
        t=snapshot.reference_at;d=r.parameters.offset_seconds
        ib=interval(t,d,*((-3,-1) if f=='expired_intermediate' else (1,3)))
        lb=interval(t,d,*((-2,1) if f=='expired_intermediate' else (-1,2)))
        fits(ib,root);fits(lb,root)
        key=pki.new_key();name=pki.ca_name('Fault shadow '+uuid.uuid4().hex)
        target_issuer=pki.build_cert(name,key.public_key(),snapshot.signer,root.subject,*ib,ca=True,pathlen=0)
        target_leaf=resigned(leaf,target_issuer,key,bounds=lb)
        changes.extend(['Ephemeral shadow intermediate signed by original root','Leaf validity deliberately exceeds shadow issuer validity','Leaf serial, issuer, AKI and signature regenerated; SPKI retained'])
    elif f=='expired_root':
        t=snapshot.reference_at;d=r.parameters.offset_seconds
        rb=interval(t,d,-4,-1);lb=interval(t,d,-2,1)
        root_key=pki.new_key();name=pki.ca_name('Fault expired root '+uuid.uuid4().hex)
        shadow_root=pki.build_cert(name,root_key.public_key(),root_key,name,*rb,ca=True,pathlen=1 if ep.ref.chain_depth==3 else 0)
        if ep.ref.chain_depth==3:
            ib=interval(t,d,-3,2);key=pki.new_key();iname=pki.ca_name('Fault issuer '+uuid.uuid4().hex)
            target_issuer=pki.build_cert(iname,key.public_key(),root_key,shadow_root.subject,*ib,ca=True,pathlen=0)
        else:target_issuer,key=shadow_root,root_key
        target_leaf=resigned(leaf,target_issuer,key,bounds=lb)
        verifier='dut' if side=='peer' else 'peer'
        overrides[verifier]=pki.fp(shadow_root)
        changes.extend(['Ephemeral expired shadow root; target chain signed by shadow keys','Only verifier trust anchor replaced with expired shadow root','Leaf remains valid at reference time; issuer window intentionally exceeded'])
    elif f=='invalid_signature':
        target_leaf=invalid_signature(leaf)
        changes.append('One bit changed in ECDSA signature r; TBS and certificate structure retained')
    elif f=='issuer_not_ca':
        key=pki.new_key();name=pki.ca_name('Fault non-CA issuer '+uuid.uuid4().hex)
        target_issuer=shadow_non_ca(name,key,root,snapshot.signer,issuer)
        target_leaf=resigned(leaf,target_issuer,key)
        changes.extend(['Shadow issuer signed by original root; BasicConstraints CA=false with CA KU retained','Leaf re-signed by shadow issuer; subject and SPKI retained'])
    elif f=='pathlen_exceeded':
        key=pki.new_key();name=pki.ca_name('Fault subordinate CA '+uuid.uuid4().hex)
        subca=pki.build_cert(name,key.public_key(),snapshot.signer,issuer.subject,*validity(issuer),ca=True,pathlen=0)
        target_leaf=resigned(leaf,subca,key)
        changes.extend(['Additional non-self-issued subCA beneath original pathLen=0 intermediate','Root pathLen=1 and intermediate pathLen=0 both exceeded; all signatures valid'])
    elif f=='mixed_generation':
        if r.parameters.component=='intermediate':
            target_issuer=snapshot.replacement_issuer
            changes.append('Presented intermediate from pinned replacement set; original Leaf unchanged')
        else:
            changes.append('Private key plan references pinned replacement generation; original Leaf unchanged')
    elif f=='wrong_root':
        root_key=pki.new_key();name=pki.ca_name('Fault root '+uuid.uuid4().hex)
        foreign=pki.build_cert(name,root_key.public_key(),root_key,name,*validity(root),ca=True,pathlen=1 if ep.ref.chain_depth==3 else 0)
        if ep.ref.chain_depth==3:
            key=pki.new_key();iname=pki.ca_name('Fault issuer '+uuid.uuid4().hex)
            target_issuer=pki.build_cert(iname,key.public_key(),root_key,foreign.subject,*validity(issuer),ca=True,pathlen=0)
        else:target_issuer,key=foreign,root_key
        target_leaf=resigned(leaf,target_issuer,key)
        out[f'{side}.evidence-root.cert.{fmt}']=foreign.public_bytes(enc)
        changes.extend(['Independent ephemeral root and signing chain; original trust unchanged','Foreign root retained only as internal evidence','Leaf serial, issuer, AKI and signature regenerated; SPKI retained'])
    elif f=='wrong_intermediate':
        target_issuer=snapshot.replacement_issuer;changes.append('Presented intermediate replaced; original Leaf unchanged')
    elif f=='missing_intermediate':changes.append('Original intermediate omitted from all target public files')
    elif f=='missing_leaf':changes.append('Leaf and usable presented chain omitted')
    elif f in ('corrupt_leaf_pem','corrupt_leaf_der'):changes.append('Leaf replaced by fixed malformed bytes; no alternate valid Leaf')
    elif f=='wrong_leaf_key':changes.append('Encrypted distinct P-256 Leaf key; original certificate unchanged')
    elif f=='corrupt_leaf_key':changes.append('Key plan requests fixed nonsecret invalid key bytes; no real key corrupted')
    elif f in ('leaf_revoked_overlay','issuer_revoked_overlay'):changes.append('Run-local fingerprint denylist only; normal revocation state unchanged')
    else:raise LabError('FAULT_NOT_IMPLEMENTED','Fault type not implemented',409)
    for s,endpoint in snapshot.endpoints.items():
        is_target=s==side;c=target_leaf if is_target else endpoint.leaf;ca=target_issuer if is_target else endpoint.issuer
        l=f'{s}.leaf.cert.{fmt}';i=f'{s}.intermediate.cert.{fmt}';a=f'{s}.trust-anchor.{fmt}';ch=f'{s}.certificate-chain.pem'
        out[a]=(shadow_root if s in overrides else endpoint.root).public_bytes(enc);present[s]=[]
        plans[s]={'kind':'normal' if endpoint.ref.key_exportable else 'external','source_set_id':endpoint.ref.set_id}
        if is_target and f=='missing_leaf':absent.append(l)
        else:
            out[l]=CORRUPT_CERT if is_target and f in ('corrupt_leaf_pem','corrupt_leaf_der') else c.public_bytes(enc)
            present[s].append(l)
            if is_target and f in ('corrupt_leaf_pem','corrupt_leaf_der'):malformed.append(l)
        if is_target and subca is not None:
            n=f'{s}.subca.cert.{fmt}';out[n]=subca.public_bytes(enc);present[s].append(n)
        if endpoint.ref.chain_depth==3:
            if is_target and f=='missing_intermediate':absent.append(i)
            else:
                out[i]=ca.public_bytes(enc)
                if present[s]:present[s].append(i)
        if fmt=='pem':
            if is_target and f in ('missing_leaf','corrupt_leaf_pem'):absent.append(ch)
            else:out[ch]=b''.join(out[n] for n in present[s])
    if f=='wrong_leaf_key':
        key=pki.new_key();out[f'{side}.fault-key.{fmt}']=key.private_bytes(enc,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(pki.secret(secrets.leaf,'leaf')))
        plans[side]={'kind':'fault'}
    elif f=='corrupt_leaf_key':plans[side]={'kind':'corrupt'}
    elif f=='mixed_generation' and r.parameters.component=='key':
        plans[side]={'kind':'replacement','source_set_id':r.parameters.replacement_set_id}
    elif f in ('leaf_revoked_overlay','issuer_revoked_overlay'):
        denied=leaf if f=='leaf_revoked_overlay' else issuer
        out[f'{side}.overlay.json']=canonical({'schema':'x509lab.fault-overlay/v1','test_only':True,'fingerprints_sha256':[pki.fp(denied)]})+b'\n'
    if fmt=='der':changes.append('Certificates encoded as DER; ordered presented_chain replaces PEM concatenation')
    return Candidate(out,changes,absent,malformed,present,plans,overrides)
