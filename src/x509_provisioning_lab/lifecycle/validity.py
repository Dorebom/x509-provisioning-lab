"""Read-only Normal certificate snapshots and independent validity evaluation."""
from cryptography import x509
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.service import row_cert, subject_dict
from ..v2.store import canonical,digest
from .clock import parse_utc


def _component(row,cert,kind):
    m=row['manifest']
    require(m['lab_id']==row['lab'] and m['generation']==row['generation'] and m.get('certificate_set_id',m.get('id'))==row['id'],
            'ARTIFACT_CORRUPT','Normal object identity mismatch',409)
    require(m['not_before']==pki.iso(cert.not_valid_before_utc) and m['not_after']==pki.iso(cert.not_valid_after_utc),
            'ARTIFACT_CORRUPT','Normal certificate time metadata mismatch',409)
    return {'object_id':row['id'],'kind':kind,'generation':row['generation'],'fingerprint_sha256':pki.fp(cert),
            'spki_sha256':digest(pki.public_der(cert.public_key())), 'not_before':pki.iso(cert.not_valid_before_utc),
            'not_after':pki.iso(cert.not_valid_after_utc),'revoked_at':row['revoked_at'],'revocation_reason':row['reason']}


def _snapshot_object(tx,target,obj_id):
    r=tx.record(obj_id);lab=tx.lab(target.lab);direct=lab['hierarchy']=='direct'
    normal_kind='set' if target.kind=='leaf' else ('root' if direct and target.logical=='root' else 'issuer')
    require(r['lab']==target.lab and r['kind']==normal_kind and r['logical']==target.logical,'NOT_FOUND','Normal object does not belong to target',404)
    rr=tx.latest(target.lab,'root','root');root,rf=row_cert(tx,rr,'root.cert.pem')
    pki.validate_cert(root,root,root.not_valid_before_utc,ca=True,pathlen=0 if direct else 1)
    components=[_component(rr,root,'root')]
    ir=None;issuer=root
    if not direct:
        ir=r if normal_kind=='issuer' else tx.record(r['manifest']['issuer_object_id'])
        require(ir['lab']==target.lab and ir['kind']=='issuer' and ir['manifest']['root_id']==rr['id'] and ir['manifest']['root_fingerprint_sha256']==pki.fp(root),'UNTRUSTED_ISSUER','Pinned intermediate mismatch',409)
        issuer,_=row_cert(tx,ir,'intermediate.cert.pem')
        pki.validate_cert(issuer,root,issuer.not_valid_before_utc,ca=True,pathlen=0)
        components.insert(0,_component(ir,issuer,'issuer'))
    if normal_kind=='set':
        m=r['manifest'];leaf,f=row_cert(tx,r,'leaf.cert.pem')
        require(m['subject_id']==target.logical and m['root_id']==rr['id'] and m['root_fingerprint_sha256']==pki.fp(root) and f.get('root.cert.pem')==pki.pem(root),'UNTRUSTED_ISSUER','Pinned root mismatch',409)
        pinned=rr if direct else ir
        require(m['issuer_object_id']==pinned['id'] and m['issuer_id']==pinned['logical'] and m['issuer_generation_id']==pinned['manifest'].get('issuer_generation_id') and m['issuer_fingerprint_sha256']==pki.fp(issuer),'UNTRUSTED_ISSUER','Pinned issuer mismatch',409)
        require((direct and 'intermediate.cert.pem' not in f) or (not direct and f.get('intermediate.cert.pem')==pki.pem(issuer)),'UNTRUSTED_ISSUER','Intermediate snapshot mismatch',409)
        require(f.get('certificate-chain.pem')==pki.pem(leaf)+(b'' if direct else pki.pem(issuer)),'UNTRUSTED_ISSUER','Chain snapshot mismatch',409)
        csr=x509.load_pem_x509_csr(f['request.csr.pem']);sans=pki.sans_to_x509(m['san'])
        pki.validate_csr(csr,expected_name=leaf.subject,expected_sans=sans)
        require(subject_dict(csr.subject)==m['subject'] and pki.public_der(csr.public_key())==pki.public_der(leaf.public_key()),'CSR_KEY_MISMATCH','Stored CSR identity or key mismatch',409)
        pki.validate_cert(leaf,issuer,leaf.not_valid_before_utc,role=m['role'],sans=sans,expected_subject=csr.subject)
        components.insert(0,_component(r,leaf,'leaf'))
    return {'object_id':r['id'],'generation':r['generation'],'hierarchy':lab['hierarchy'],'components':components}


def snapshot_tx(tx,target,ids=()):
    """Same validated snapshot under the caller's Normal transaction."""
    try:
        lab=tx.lab(target.lab);kind='set' if target.kind=='leaf' else ('root' if lab['hierarchy']=='direct' and target.logical=='root' else 'issuer')
        latest=tx.latest(target.lab,kind,target.logical,optional=True)
        unique=set(i for i in ids if i is not None)
        if latest:unique.add(latest['id'])
        objects={i:_snapshot_object(tx,target,i) for i in sorted(unique)}
        _mark_compromised(tx,target.lab,objects.values())
        return {'latest_id':latest['id'] if latest else None,'objects':objects}
    except (KeyError,TypeError,ValueError,x509.DuplicateExtension,x509.ExtensionNotFound) as exc:
        raise LabError('ARTIFACT_CORRUPT','Invalid Normal certificate metadata',409) from exc


def snapshot(normal,target,ids=()):
    """One Normal read transaction; no Lifecycle lock held. Fail on orphan or bad files."""
    normal.store.check_integrity()
    with normal.store.transaction() as tx:
        return snapshot_tx(tx,target,ids)


def snapshot_hash(s):return digest(canonical(s))


def evaluate(obj,clock,threshold=None):
    # The root, intermediate and leaf remain individually visible even if
    # one is expired. A target threshold applies only to the first component.
    trusted=bool(clock['trusted']);at=parse_utc(clock['evaluation_at']) if trusted else None
    rows=[]
    for i,c in enumerate(obj['components']):
        th=threshold if i==0 else None
        remaining=int((parse_utc(c['not_after'])-at).total_seconds()) if at else None
        revoked=bool(at and c['revoked_at'] and parse_utc(c['revoked_at'])<=at)
        state=('TIME_UNTRUSTED' if not trusted else 'REVOKED' if revoked else
               'KEY_COMPROMISED' if c.get('key_compromised',False) else
               'NOT_YET_VALID' if at<parse_utc(c['not_before']) else 'EXPIRED' if remaining<0 else 'VALID')
        rows.append({**c,'remaining_seconds':remaining,'state':state,'threshold_seconds':th,
                     'threshold_reached':trusted and th is not None and remaining<=th,
                     'renewal_required':state=='VALID' and th is not None and remaining<=th})
    return {'object_id':obj['object_id'],'generation':obj['generation'],'hierarchy':obj['hierarchy'],'components':rows,
            'chain_remaining_seconds':min(r['remaining_seconds'] for r in rows) if trusted else None,
            'chain_valid':all(r['state']=='VALID' for r in rows),
            'key_compromised':any(r.get('key_compromised',False) for r in rows),
            'revocation_recorded':any(r['revoked_at'] is not None for r in rows),
            'renewal_required':rows[0]['renewal_required'],'evaluation_at':clock['evaluation_at'],'time_trusted':trusted}


def require_selectable(obj,clock,*,future_candidate=False):
    require(bool(clock['trusted']),'LC_TIME_UNTRUSTED','Trusted evaluation time required',409)
    ev=evaluate(obj,clock)
    # A simulated historical time must never hide a revocation already recorded.
    require(not ev['revocation_recorded'],'CERT_REVOKED_LAB','Recorded revocation forbids selection',409)
    require(not ev['key_compromised'],'LC_KEY_COMPROMISED','Known compromised public key in certificate chain',409)
    if future_candidate:
        require(all(c['state'] in ('VALID','NOT_YET_VALID') for c in ev['components']),'CERT_TIME_INVALID','Candidate is expired or invalid',409)
    else:
        require(ev['chain_valid'],'CERT_TIME_INVALID','Certificate chain not currently valid at evaluation time',409)
        real=evaluate(obj,{'trusted':1,'evaluation_at':pki.iso(pki.now())})
        require(real['chain_valid'],'CERT_TIME_INVALID','Certificate chain not currently valid at real time',409)



def compromised_spkis(tx,lab):
    """Recorded compromise is independent of evaluation time and generation."""
    result=set()
    for row in tx.c.execute("SELECT id FROM objects WHERE lab=? AND revoked_at IS NOT NULL AND reason IN ('key-compromise','ca-compromise')",(lab,)):
        rec=tx.record(row[0]);name={'root':'root.cert.pem','issuer':'intermediate.cert.pem','set':'leaf.cert.pem'}[rec['kind']]
        cert,_=row_cert(tx,rec,name)
        result.add(digest(pki.public_der(cert.public_key())))
    return result


def _mark_compromised(tx,lab,objects):
    # Add a marker only for affected components. Unaffected snapshots keep
    # exactly the old canonical hash, including persisted RC1/WS05 pins.
    compromised=compromised_spkis(tx,lab)
    for obj in objects:
        for component in obj['components']:
            if component['spki_sha256'] in compromised:component['key_compromised']=True


def reject_compromised(tx,lab,objects):
    """Same lab-wide SPKI rule at the Normal mutation boundary."""
    spkis={c['spki_sha256'] for obj in objects for c in obj['components']}
    require(not spkis.intersection(compromised_spkis(tx,lab)), 'LC_KEY_COMPROMISED','Known compromised public key in certificate chain',409)


def root_snapshot(normal,lab):
    """Root validity is observable independently, including intermediate labs."""
    normal.store.check_integrity()
    try:
        with normal.store.transaction() as tx:
            l=tx.lab(lab);r=tx.latest(lab,'root','root');cert,_=row_cert(tx,r,'root.cert.pem')
            pki.validate_cert(cert,cert,cert.not_valid_before_utc,ca=True,pathlen=0 if l['hierarchy']=='direct' else 1)
            obj={'object_id':r['id'],'generation':r['generation'],'hierarchy':l['hierarchy'],'components':[_component(r,cert,'root')]}
            _mark_compromised(tx,lab,[obj]);return obj
    except (KeyError,ValueError,TypeError) as exc:
        raise LabError('ARTIFACT_CORRUPT','Invalid root certificate metadata',409) from exc
