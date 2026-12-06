"""Independent checks of actual core and advanced fixture bytes against pinned normal sources.

A receipt means the intended fault was observed, not that a TLS stack or DUT
has rejected it. Checks do not call the generator or trust its change flags.
"""
from datetime import timedelta
import json
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser, hashes
from cryptography.x509.oid import ExtensionOID as OID, ExtendedKeyUsageOID as EKU
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.store import canonical
from .catalog import IMPLEMENTED_FAULTS
from .models import Inspection
from .snapshot import LEAF_SIGNING, SHADOW_TIMES


def ensure(ok,detail):
    require(ok,'FAULT_INSPECTION_FAILED',detail,409)


def pub(c):return pki.public_der(c.public_key())
def bounds(c):return c.not_valid_before_utc,c.not_valid_after_utc
def valid(c,t):return c.not_valid_before_utc<=t<=c.not_valid_after_utc
def extensions(c):return {e.oid:(e.critical,e.value) for e in c.extensions}
def cert_bytes(c,fmt):return c.public_bytes(ser.Encoding.PEM if fmt=='pem' else ser.Encoding.DER)
def load_cert(b,fmt):return (x509.load_pem_x509_certificate if fmt=='pem' else x509.load_der_x509_certificate)(b)

def signed_by(c,issuer):
    try:c.verify_directly_issued_by(issuer);return True
    except (InvalidSignature,ValueError,TypeError,UnsupportedAlgorithm):return False


def overlay_denies(certs,overlay):
    """Only the fixture-local denylist is applied, never the normal index."""
    return any(pki.fp(c) in overlay['fingerprints_sha256'] for c in certs)


def unlock_fault_key(data,fmt,secrets):
    pw=pki.secret(secrets.leaf,'leaf')
    loader=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key
    try:key=loader(data,pw)
    except (ValueError,TypeError,UnsupportedAlgorithm) as exc:
        raise LabError('KEY_UNLOCK_FAILED','Cannot unlock encrypted fault Leaf key',409) from exc
    pki.p256(key.public_key());return key


def _inspect_signature_change(original,changed,issuer):
    """Independent DER/signature oracle; no generator parsing or mutation helper."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    ensure(changed.tbs_certificate_bytes==original.tbs_certificate_bytes and changed.signature_algorithm_oid==original.signature_algorithm_oid,'Signature fault changed TBS or algorithm')
    a,b=original.public_bytes(ser.Encoding.DER),changed.public_bytes(ser.Encoding.DER)
    ensure(len(a)==len(b) and sum((x^y).bit_count() for x,y in zip(a,b))==1,'Signature fault must change exactly one DER bit')
    r0,s0=decode_dss_signature(original.signature);r1,s1=decode_dss_signature(changed.signature)
    ensure(r0!=r1 and s0==s1 and r1>0 and len(original.signature)==len(changed.signature),'ECDSA signature structure or component changed unexpectedly')
    ensure(signed_by(original,issuer) and not signed_by(changed,issuer),'Expected invalid signature not observed')


def _inspect_non_ca(ca,root,old,t):
    ensure(ca.subject!=old.subject and pub(ca)!=pub(old) and bounds(ca)==bounds(old) and valid(ca,t),'Shadow issuer identity/time differs from intent')
    pki.p256(ca.public_key())
    ensure(ca.version==x509.Version.v3 and isinstance(ca.signature_hash_algorithm,hashes.SHA256) and signed_by(ca,root),'Shadow issuer signature/profile invalid')
    expected={OID.BASIC_CONSTRAINTS:(True,x509.BasicConstraints(False,None)),OID.KEY_USAGE:(True,pki.usage(True)),OID.SUBJECT_KEY_IDENTIFIER:(False,x509.SubjectKeyIdentifier.from_public_key(ca.public_key())),OID.AUTHORITY_KEY_IDENTIFIER:(False,x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()))}
    ensure(extensions(ca)==expected,'Shadow issuer has unexpected extension changes')
    ensure(bounds(root)[0]<=bounds(ca)[0]<bounds(ca)[1]<=bounds(root)[1],'Shadow issuer outside Root validity')
    try:pki.validate_cert(ca,root,t,ca=True,pathlen=0)
    except LabError as exc:ensure(exc.code=='CERT_POLICY_MISMATCH','Wrong normal-profile rejection')
    else:ensure(False,'Non-CA issuer accepted as CA')


def _inspect(scenario,snap,files,metadata,secrets):
    r=scenario.recipe;f=r.fault_type;s=r.target;fmt=r.artifact_format;t=snap.reference_at
    ensure(f in IMPLEMENTED_FAULTS,'Unsupported inspector profile')
    verifier='dut' if s=='peer' else 'peer'
    ensure(f=='expired_root' or not metadata.trust_overrides,'Only expired-root profile may override trust')
    ep=snap.endpoints[s];orig=ep.leaf;old_issuer=ep.issuer;root=ep.root
    target_leaf=None;target_issuer=None;subca=None;shadow_root=None
    expected_names=set();absent=[];malformed=[];present={};plans={}
    for side,src in snap.endpoints.items():
        target=side==s
        l=f'{side}.leaf.cert.{fmt}';i=f'{side}.intermediate.cert.{fmt}';a=f'{side}.trust-anchor.{fmt}';ch=f'{side}.certificate-chain.pem'
        present[side]=[];plans[side]={'kind':'normal' if src.ref.key_exportable else 'external','source_set_id':src.ref.set_id}
        expected_names.add(a)
        if f=='expired_root' and side==verifier:
            shadow_root=load_cert(files[a],fmt)
            ensure(files[a]==cert_bytes(shadow_root,fmt),'Shadow trust file has alternate/trailing bytes')
        else:ensure(files.get(a)==cert_bytes(src.root,fmt),'Trust anchor changed')
        if target and f=='missing_leaf':absent.append(l)
        else:
            expected_names.add(l);present[side].append(l)
            if target and f in ('corrupt_leaf_pem','corrupt_leaf_der'):
                malformed.append(l)
                from .generator import CORRUPT_CERT
                ensure(files[l]==CORRUPT_CERT,'Corrupt Leaf must use fixed nonsecret bytes')
                try:load_cert(files[l],fmt)
                except ValueError:pass
                else:ensure(False,'Malformed Leaf unexpectedly parses')
            else:
                c=load_cert(files[l],fmt)
                ensure(files[l]==cert_bytes(c,fmt),'Leaf file has alternate/trailing bytes')
                if not target or f not in LEAF_SIGNING|SHADOW_TIMES|{'wrong_root','expired_root','invalid_signature','issuer_not_ca','pathlen_exceeded'}:
                    ensure(files[l]==cert_bytes(src.leaf,fmt),'Unchanged Leaf differs from source')
                if target:target_leaf=c
        if target and f=='pathlen_exceeded':
            n=f'{side}.subca.cert.{fmt}';expected_names.add(n);subca=load_cert(files[n],fmt)
            ensure(files[n]==cert_bytes(subca,fmt),'SubCA file has alternate/trailing bytes')
            present[side].append(n)
        if src.ref.chain_depth==3:
            if target and f=='missing_intermediate':absent.append(i)
            else:
                expected_names.add(i);ca=load_cert(files[i],fmt)
                ensure(files[i]==cert_bytes(ca,fmt),'Intermediate file has alternate/trailing bytes')
                if not target or f not in SHADOW_TIMES|{'wrong_root','wrong_intermediate','expired_root','issuer_not_ca'} and not (target and f=='mixed_generation' and r.parameters.component=='intermediate'):
                    ensure(files[i]==cert_bytes(src.issuer,fmt),'Unchanged intermediate differs from source')
                if present[side]:present[side].append(i)
                if target:target_issuer=ca
        elif target:target_issuer=src.root
        if fmt=='pem':
            if target and f in ('missing_leaf','corrupt_leaf_pem'):absent.append(ch)
            else:
                expected_names.add(ch);ensure(files.get(ch)==b''.join(files[n] for n in present[side]),'Presented PEM chain differs from member sequence')
    # Ensure all newly created advanced CA identities are distinct from
    # every pinned endpoint and from each other (not just the target issuer).
    if f in ('expired_root','issuer_not_ca','pathlen_exceeded'):
        existing=[c for endpoint in snap.endpoints.values() for c in (endpoint.leaf,endpoint.issuer,endpoint.root)]
        new_cas=([shadow_root]+([target_issuer] if ep.ref.chain_depth==3 else []) if f=='expired_root' else [target_issuer] if f=='issuer_not_ca' else [subca])
        for fresh in new_cas:
            ensure(fresh is not None and all(fresh.subject!=old.subject and pub(fresh)!=pub(old) for old in existing),'Shadow CA reuses existing identity or key')
            existing.append(fresh)
    if f=='expired_root':
        ensure(shadow_root is not None and metadata.trust_overrides=={verifier:pki.fp(shadow_root)},'Shadow root trust override differs from actual verifier trust')
    if f=='invalid_signature':_inspect_signature_change(orig,target_leaf,old_issuer)
    if f=='wrong_leaf_key':
        n=f'{s}.fault-key.{fmt}';expected_names.add(n);plans[s]={'kind':'fault'}
        key=unlock_fault_key(files[n],fmt,secrets)
        ensure(pki.public_der(key.public_key())!=pub(orig),'Fault private key matches original Leaf')
        # Prove the decrypted object is usable, not just a parseable structure.
        msg=b'x509lab-fault-key-inspection'
        from cryptography.hazmat.primitives.asymmetric import ec
        key.public_key().verify(key.sign(msg,ec.ECDSA(hashes.SHA256())),msg,ec.ECDSA(hashes.SHA256()))
    elif f=='corrupt_leaf_key':
        plans[s]={'kind':'corrupt'}
        # This plan materializes fixed nonsecret bytes only at key assembly.
        from .generator import CORRUPT_KEY
        loader=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key
        try:loader(CORRUPT_KEY,password=None)
        except ValueError:pass
        else:ensure(False,'Corrupt key template unexpectedly loads')
    elif f in ('leaf_revoked_overlay','issuer_revoked_overlay'):
        n=f'{s}.overlay.json';expected_names.add(n);d=json.loads(files[n]);denied=orig if f=='leaf_revoked_overlay' else old_issuer
        ensure(d=={'schema':'x509lab.fault-overlay/v1','test_only':True,'fingerprints_sha256':[pki.fp(denied)]} and files[n]==canonical(d)+b'\n','Overlay does not identify exactly the requested certificate')
        other=snap.endpoints['dut' if s=='peer' else 'peer']
        ensure(overlay_denies((orig,old_issuer,root),d) and not overlay_denies((other.leaf,other.issuer,other.root),d),'Overlay affects wrong endpoint')
    elif f=='mixed_generation':
        ref=scenario.sources.replacement_set
        ensure(ref is not None and ref.subject_id==ep.ref.subject_id and ref.generation!=ep.ref.generation and snap.replacement_leaf is not None and pki.fp(snap.replacement_leaf)==ref.fingerprint_sha256,'Replacement generation not pinned')
        if r.parameters.component=='key':
            plans[s]={'kind':'replacement','source_set_id':ref.set_id}
            ensure(ref.key_exportable and ep.ref.key_exportable and pub(orig)!=pub(snap.replacement_leaf),'Replacement key does not differ from source Leaf')
            if snap.replacement_key is not None:
                ensure(pki.public_der(snap.replacement_key.public_key())==pub(snap.replacement_leaf),'Replacement private key does not match pinned generation')
        else:
            ensure(target_issuer==snap.replacement_issuer and pki.fp(target_issuer)==ref.issuer_fingerprint_sha256 and not signed_by(orig,target_issuer),'Replacement issuer still validates original Leaf or differs from pinned generation')
    elif f=='wrong_intermediate':
        ensure(target_issuer==snap.replacement_issuer and not signed_by(orig,target_issuer),'Wrong issuer still validates target Leaf or differs from recipe')
    elif f=='missing_intermediate':ensure(target_issuer is None,'Intermediate still present')
    if f in LEAF_SIGNING|SHADOW_TIMES|{'wrong_root','expired_root','issuer_not_ca','pathlen_exceeded'}:
        c=target_leaf;ca=target_issuer
        ensure(c is not None,'Re-signed Leaf missing')
        altered=set()
        if f=='wrong_root':
            n=f'{s}.evidence-root.cert.{fmt}';expected_names.add(n);foreign=load_cert(files[n],fmt)
            ensure(files[n]==cert_bytes(foreign,fmt) and pub(foreign)!=pub(root) and foreign.subject!=root.subject,'Foreign root not distinct')
            pki.validate_cert(foreign,foreign,t,ca=True,pathlen=1 if ep.ref.chain_depth==3 else 0)
            ensure(bounds(foreign)==bounds(root),'Unintended foreign root validity change')
            if ep.ref.chain_depth==3:
                ensure(pub(ca)!=pub(old_issuer) and ca.subject!=old_issuer.subject and bounds(ca)==bounds(old_issuer),'Foreign issuer not distinct or validity changed')
                pki.validate_cert(ca,foreign,t,ca=True,pathlen=0)
                ensure(not signed_by(ca,root),'Foreign issuer also validates under normal root')
            else:ca=foreign
            ensure(not signed_by(c,old_issuer),'Foreign Leaf validates under original issuer')
            pki.validate_cert(c,ca,t,role=ep.ref.role,sans=list(orig.extensions.get_extension_for_class(x509.SubjectAlternativeName).value),expected_subject=orig.subject)
            altered.add(OID.AUTHORITY_KEY_IDENTIFIER)
        elif f=='expired_root':
            d=timedelta(seconds=r.parameters.offset_seconds)
            ensure(pub(shadow_root)!=pub(root) and shadow_root.subject!=root.subject and bounds(shadow_root)==(t-4*d,t-d) and not valid(shadow_root,t),'Expired shadow root identity/time mismatch')
            pki.validate_cert(shadow_root,shadow_root,t-d,ca=True,pathlen=1 if ep.ref.chain_depth==3 else 0)
            if ep.ref.chain_depth==3:
                ensure(bounds(ca)==(t-3*d,t+2*d) and valid(ca,t) and pub(ca)!=pub(old_issuer) and ca.subject!=old_issuer.subject,'Shadow intermediate must be distinct and valid')
                # Root expires earlier than child deliberately; validate all
                # CA profile fields/signatures independently of time nesting.
                pki.p256(ca.public_key())
                expected={OID.BASIC_CONSTRAINTS:(True,x509.BasicConstraints(True,0)),OID.KEY_USAGE:(True,pki.usage(True)),OID.SUBJECT_KEY_IDENTIFIER:(False,x509.SubjectKeyIdentifier.from_public_key(ca.public_key())),OID.AUTHORITY_KEY_IDENTIFIER:(False,x509.AuthorityKeyIdentifier.from_issuer_public_key(shadow_root.public_key()))}
                ensure(ca.version==x509.Version.v3 and isinstance(ca.signature_hash_algorithm,hashes.SHA256) and signed_by(ca,shadow_root) and extensions(ca)==expected,'Unexpected shadow intermediate profile')
                ensure(not signed_by(ca,root),'Shadow intermediate still validates under original root')
            else:ca=shadow_root
            ensure(bounds(c)==(t-2*d,t+d) and valid(c,t) and not signed_by(c,old_issuer),'Expired-root Leaf time or issuer condition not achieved')
            altered.add(OID.AUTHORITY_KEY_IDENTIFIER)
        elif f=='issuer_not_ca':
            _inspect_non_ca(ca,root,old_issuer,t)
            ensure(bounds(ca)[0]<=bounds(c)[0]<bounds(c)[1]<=bounds(ca)[1],'Leaf outside shadow issuer interval')
            altered.add(OID.AUTHORITY_KEY_IDENTIFIER)
        elif f=='pathlen_exceeded':
            ensure(ca==old_issuer and subca is not None and subca.subject not in (root.subject,ca.subject) and pub(subca) not in (pub(root),pub(ca)),'Additional distinct non-self-issued subCA required')
            ensure(root.extensions.get_extension_for_oid(OID.BASIC_CONSTRAINTS).value.path_length==1 and ca.extensions.get_extension_for_oid(OID.BASIC_CONSTRAINTS).value.path_length==0,'Source path length limits changed')
            ensure(bounds(subca)==bounds(ca),'Unexpected subordinate CA time change')
            pki.validate_cert(subca,ca,t,ca=True,pathlen=0)
            ensure(bounds(subca)[0]<=bounds(c)[0]<bounds(c)[1]<=bounds(subca)[1],'Leaf outside subordinate CA interval')
            ca=subca;altered.add(OID.AUTHORITY_KEY_IDENTIFIER)
        elif f in SHADOW_TIMES:
            d=timedelta(seconds=r.parameters.offset_seconds)
            expected_ca=(t-3*d,t-d) if f=='expired_intermediate' else (t+d,t+3*d)
            expected_leaf=(t-2*d,t+d) if f=='expired_intermediate' else (t-d,t+2*d)
            ensure(bounds(ca)==expected_ca and bounds(c)==expected_leaf and valid(c,t) and not valid(ca,t) and valid(root,t),'Shadow time condition not achieved')
            ensure(bounds(root)[0]<=bounds(c)[0]<bounds(c)[1]<=bounds(root)[1],'Leaf outside Root window')
            ensure(ca.subject!=old_issuer.subject and pub(ca)!=pub(old_issuer),'Shadow issuer not distinct')
            pki.validate_cert(ca,root,expected_ca[0],ca=True,pathlen=0)
            altered.add(OID.AUTHORITY_KEY_IDENTIFIER)
        elif f in ('expired_leaf','future_leaf'):
            d=timedelta(seconds=r.parameters.offset_seconds)
            expected=(t-2*d,t-d) if f=='expired_leaf' else (t+d,t+2*d)
            ensure(bounds(c)==expected and not valid(c,t) and valid(old_issuer,t),'Leaf time condition not achieved')
            ensure(bounds(old_issuer)[0]<=bounds(c)[0]<bounds(c)[1]<=bounds(old_issuer)[1],'Leaf outside original issuer window')
        elif f=='wrong_ku':
            altered.add(OID.KEY_USAGE);ku=c.extensions.get_extension_for_oid(OID.KEY_USAGE).value
            ensure(ku==x509.KeyUsage(False,False,False,False,True,False,False,False,False),'Requested KU fault missing or contains extra usage')
        elif f=='wrong_eku':
            altered.add(OID.EXTENDED_KEY_USAGE);eku=c.extensions.get_extension_for_oid(OID.EXTENDED_KEY_USAGE).value
            ensure(list(eku)==[EKU.SERVER_AUTH if r.parameters.verify_purpose=='client' else EKU.CLIENT_AUTH],'Opposite-only EKU was not produced')
        elif f in ('san_mismatch','invalid_san'):
            altered.add(OID.SUBJECT_ALTERNATIVE_NAME)
            names=list(c.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value)
            if f=='san_mismatch':
                old=list(orig.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value)
                expected=pki.sans_to_x509([r.reference_identity.model_dump()])[0]
                ensure(len(names)==len(old) and expected not in names,'Expected identity remains or SAN count changed')
                for x,y in zip(old,names):ensure((type(x) is type(y) and x!=y) if x==expected else x==y,'Unrelated SAN changed')
                pki.validate_role(ep.ref.role,pki.sans_to_x509(pki.san_json(names)))
            else:
                if r.parameters.variant=='empty_extension':ensure(not names,'SAN extension is not empty')
                else:
                    old=list(orig.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value)
                    bad=x509.UniformResourceIdentifier('urn:x509lab:fault:%ZZ')
                    ensure(names.count(bad)==1,'Catalog malformed URI is missing or duplicated')
                    good=[n for n in names if n!=bad]
                    if len(old)<32:ensure(good==old,'Unrelated SAN changed')
                    else:
                        removed=[n for n in old if n not in good]
                        ensure(len(names)==32 and len(removed)==1 and good==[n for n in old if n not in removed] and (not any(isinstance(n,x509.UniformResourceIdentifier) for n in old) or isinstance(removed[0],x509.UniformResourceIdentifier)),'Unexpected SAN change at maximum count')
                try:pki.validate_role(ep.ref.role,pki.sans_to_x509(pki.san_json(names)))
                except LabError as exc:ensure(exc.code=='INVALID_SAN','Wrong normal-profile rejection')
                else:ensure(False,'Invalid SAN accepted by normal profile')
        ensure(c.subject==orig.subject and pub(c)==pub(orig) and c.serial_number!=orig.serial_number and c.version==x509.Version.v3 and isinstance(c.signature_hash_algorithm,hashes.SHA256),'Re-signed Leaf subject/key/version/serial mismatch')
        ensure(signed_by(c,ca),'Leaf signature or issuer DN invalid')
        if f not in SHADOW_TIMES|{'expired_leaf','future_leaf','expired_root'}:
            ensure(bounds(c)==bounds(orig) and valid(c,t),'Unexpected Leaf validity change')
        if f not in SHADOW_TIMES|{'wrong_root','expired_root','issuer_not_ca','pathlen_exceeded'}:ensure(c.issuer==orig.issuer,'Unexpected issuer change')
        a,b=extensions(orig),extensions(c)
        if f=='unknown_critical_extension':
            # Literal contract, independent of generator constants.
            oid=x509.ObjectIdentifier('1.3.6.1.4.1.32473.1.1')
            ensure(set(b)-set(a)=={oid} and b[oid]==(True,x509.UnrecognizedExtension(oid,b'\x05\x00')),'Fixed unknown critical extension not produced')
            b.pop(oid)
        ensure(set(a)==set(b) and all(a[k][0]==b[k][0] and (k in altered or a[k][1]==b[k][1]) for k in a),'Unexpected extension or critical flag change')
        ensure(b[OID.AUTHORITY_KEY_IDENTIFIER][1]==x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),'Leaf AKI does not identify actual issuer')
    ensure(set(files)==expected_names,'Unexpected or missing file outside catalog intent')
    ensure(set(metadata.expected_absent)==set(absent) and set(metadata.expected_malformed)==set(malformed),'Absence/malformed declaration mismatch')
    ensure(metadata.presented_chain==present,'Declared presented chain mismatch')
    actual={k:(v.model_dump(exclude_none=True) if hasattr(v,'model_dump') else v) for k,v in metadata.key_plan.items()}
    ensure(actual==plans,'Key plan differs from selected profile')
    return Inspection(status='INTENDED_FAULT_CONFIRMED',checks=['Actual fixture inventory and byte encoding checked',('Verifier trust explicitly overridden; non-target presented chain unchanged' if f=='expired_root' else 'Both trust anchors and non-target public artifacts unchanged'),'Pinned baseline profile and intended '+f+' condition verified','No external DUT/TLS behavior asserted'])


def inspect(scenario,snapshot,files,metadata,secrets):
    try:return _inspect(scenario,snapshot,files,metadata,secrets)
    except LabError as exc:
        if exc.code in ('FAULT_INSPECTION_FAILED','LEAF_KEY_LOCKED','KEY_UNLOCK_FAILED','WEAK_PASSPHRASE'):raise
        raise LabError('FAULT_INSPECTION_FAILED','Fixture does not satisfy intended certificate conditions',409) from exc
    except (InvalidSignature,UnsupportedAlgorithm,ValueError,TypeError,KeyError,AttributeError,OverflowError,x509.ExtensionNotFound,x509.DuplicateExtension) as exc:
        raise LabError('FAULT_INSPECTION_FAILED','Fixture could not be inspected',409) from exc
