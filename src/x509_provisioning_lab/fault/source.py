"""Resolve immutable source references through the existing normal read transaction.

Checks IDs, membership, actual stored bytes, and static applicability.
The WS-02 snapshot module performs time/chain and CSR checks under the same
read transaction. No key material is returned here; no normal DB mutation.
"""
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.service import row_cert, Service
from ..v2.store import digest
from .models import Sources, SourceRef, ReplacementIssuer
from .catalog import INTERMEDIATE_FAULTS, KEY_FAULTS


def public_hashes(files):
    # Hashes of encrypted private keys must never leak into public metadata.
    return {n:digest(v) for n,v in files.items() if not n.endswith('.key.pem')}


def scoped_record(tx, lab, id, kind):
    try:
        r=tx.record(id)
    except LabError as exc:
        if exc.code in ('INVALID_ID','NOT_FOUND'):
            raise LabError('NOT_FOUND','Source object not found',404) from exc
        raise
    require(r['lab']==lab and r['kind']==kind,'NOT_FOUND','Source object not found',404)
    return r


def set_ref(tx,lab,id):
    r=scoped_record(tx,lab,id,'set');m=r['manifest']
    cert,files=row_cert(tx,r,'leaf.cert.pem')
    require(m['lab_id']==lab and m['certificate_set_id']==id and m['subject_id']==r['logical'] and m['generation']==r['generation'],
            'ARTIFACT_CORRUPT','Source metadata mismatch',409)
    root=scoped_record(tx,lab,m['root_id'],'root');rc,rf=row_cert(tx,root,'root.cert.pem')
    hierarchy=tx.lab(lab)['hierarchy'];depth=3 if hierarchy=='intermediate' else 2
    require(m['chain_depth']==depth and pki.fp(rc)==m['root_fingerprint_sha256'] and files.get('root.cert.pem')==pki.pem(rc),
            'ARTIFACT_CORRUPT','Source root snapshot mismatch',409)
    issuer=scoped_record(tx,lab,m['issuer_object_id'],'issuer' if depth==3 else 'root')
    if depth==3:
        ic,_=row_cert(tx,issuer,'intermediate.cert.pem')
        require(issuer['logical']==m['issuer_id'] and issuer['manifest']['root_id']==root['id'] and issuer['manifest']['issuer_generation_id']==m['issuer_generation_id'] and files.get('intermediate.cert.pem')==pki.pem(ic),
                'ARTIFACT_CORRUPT','Source issuer snapshot mismatch',409)
    else:
        require(issuer['id']==root['id'] and m['issuer_id']=='root' and m['issuer_generation_id'] is None and 'intermediate.cert.pem' not in files,
                'ARTIFACT_CORRUPT','Source direct chain mismatch',409)
        ic=rc
    require(m['issuer_fingerprint_sha256']==pki.fp(ic) and files.get('certificate-chain.pem')==pki.pem(cert)+(pki.pem(ic) if depth==3 else b''),
            'ARTIFACT_CORRUPT','Source chain mismatch',409)
    # Reject historical malformed normal CSR/SAN without applying a wall-clock check.
    Service._validate_issue_replay(r,files)
    require((m['key_source']=='generate')==m['key_exportable']==('leaf.key.pem' in files),
            'ARTIFACT_CORRUPT','Source key metadata mismatch',409)
    ref=SourceRef(set_id=id,source_hashes=public_hashes(files),**{k:m[k] for k in (
        'subject_id','generation','role','key_source','key_exportable','chain_depth','issuer_id','issuer_object_id',
        'issuer_generation_id','root_id','fingerprint_sha256','issuer_fingerprint_sha256','root_fingerprint_sha256')})
    return ref,cert,m


def resolve_sources(normal_store,lab,recipe):
    with normal_store.transaction() as tx:
        return resolve_in_transaction(tx,lab,recipe)


def resolve_in_transaction(tx,lab,recipe):
    tx.lab(lab)
    dut,dc,dm=set_ref(tx,lab,recipe.dut_set_id)
    peer,pc,pm=set_ref(tx,lab,recipe.peer_set_id)
    require(dut.root_id==peer.root_id and dut.root_fingerprint_sha256==peer.root_fingerprint_sha256,
            'FAULT_NOT_APPLICABLE','Both endpoints must share one root')
    require((dut.role in ('client','dual') and peer.role in ('server','dual')) or
            (dut.role in ('server','dual') and peer.role in ('client','dual')),
            'FAULT_NOT_APPLICABLE','Endpoint roles must permit client/server pairing')
    target,tc,tm=(dut,dc,dm) if recipe.target=='dut' else (peer,pc,pm)
    other=peer if recipe.target=='dut' else dut
    f=recipe.fault_type
    require(f not in INTERMEDIATE_FAULTS or target.chain_depth==3,
            'FAULT_NOT_APPLICABLE','Fault requires an intermediate issuer')
    require(f not in KEY_FAULTS or target.key_exportable,
            'FAULT_NOT_APPLICABLE','Fault requires a locally exportable Leaf key')
    if f=='issuer_revoked_overlay':
        require(target.issuer_id!=other.issuer_id and target.issuer_fingerprint_sha256!=other.issuer_fingerprint_sha256,
                'FAULT_NOT_APPLICABLE','Issuer overlay requires different intermediate issuers')
    if f=='wrong_eku':
        require(target.role in (recipe.parameters.verify_purpose,'dual'),'FAULT_NOT_APPLICABLE','Purpose not supported by target role')
    if recipe.reference_identity is not None:
        rid=recipe.reference_identity
        require(rid.model_dump() in tm['san'],'FAULT_NOT_APPLICABLE','Reference identity must match target SAN')
        require(target.role=='dual' or (rid.type=='URI' and target.role=='client') or (rid.type in ('DNS','IP') and target.role=='server'),
                'FAULT_NOT_APPLICABLE','Reference identity incompatible with target role')
    replacement_set=None;replacement_issuer=None
    if f=='wrong_intermediate':
        r=scoped_record(tx,lab,recipe.parameters.replacement_issuer_object_id,'issuer');c,files=row_cert(tx,r,'intermediate.cert.pem');m=r['manifest']
        require(m['root_id']==target.root_id and r['id']!=target.issuer_object_id and pki.fp(c)!=target.issuer_fingerprint_sha256,
                'FAULT_NOT_APPLICABLE','Replacement must be a different issuer under the same root')
        # Same signing key + issuer subject would still validate the target leaf.
        require(c.subject!=tc.issuer or pki.public_der(c.public_key())!=pki.public_der(row_cert(tx,scoped_record(tx,lab,target.issuer_object_id,'issuer'),'intermediate.cert.pem')[0].public_key()),
                'FAULT_NOT_APPLICABLE','Replacement issuer would still validate the Leaf')
        replacement_issuer=ReplacementIssuer(object_id=r['id'],issuer_id=r['logical'],generation=r['generation'],root_id=m['root_id'],fingerprint_sha256=pki.fp(c),source_hashes=public_hashes(files))
    if f=='mixed_generation':
        replacement_set,rc,rm=set_ref(tx,lab,recipe.parameters.replacement_set_id)
        require(replacement_set.subject_id==target.subject_id and replacement_set.generation!=target.generation,
                'FAULT_NOT_APPLICABLE','Replacement must be another generation of the same subject')
        if recipe.parameters.component=='key':
            require(target.key_exportable and replacement_set.key_exportable and pki.public_der(tc.public_key())!=pki.public_der(rc.public_key()),
                    'FAULT_NOT_APPLICABLE','Replacement must have a different exportable Leaf key')
        else:
            require(target.chain_depth==replacement_set.chain_depth==3 and replacement_set.issuer_fingerprint_sha256!=target.issuer_fingerprint_sha256,
                    'FAULT_NOT_APPLICABLE','Replacement must use a different intermediate certificate')
            a,_=row_cert(tx,scoped_record(tx,lab,target.issuer_object_id,'issuer'),'intermediate.cert.pem')
            b,_=row_cert(tx,scoped_record(tx,lab,replacement_set.issuer_object_id,'issuer'),'intermediate.cert.pem')
            require(a.subject!=b.subject or pki.public_der(a.public_key())!=pki.public_der(b.public_key()),
                    'FAULT_NOT_APPLICABLE','Replacement issuer would still validate the Leaf')
    return Sources(dut=dut,peer=peer,replacement_set=replacement_set,replacement_issuer=replacement_issuer)
