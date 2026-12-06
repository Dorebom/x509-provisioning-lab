"""Read-only pinned source snapshots. Keys are unlocked only for selected operations."""
from dataclasses import dataclass
from cryptography import x509
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.models import Verify
from ..v2.service import Service, row_cert, check_revoked
from .source import resolve_in_transaction, scoped_record
from .models import json_data

LEAF_SIGNING = frozenset(('expired_leaf','future_leaf','wrong_ku','wrong_eku','san_mismatch','invalid_san','unknown_critical_extension'))
SHADOW_TIMES = frozenset(('expired_intermediate','future_intermediate'))
ROOT_SIGNING = SHADOW_TIMES | {'issuer_not_ca'}
ISSUER_SIGNING = LEAF_SIGNING | {'pathlen_exceeded'}

@dataclass(frozen=True, repr=False)
class Endpoint:
    ref: object
    leaf: x509.Certificate
    issuer: x509.Certificate
    root: x509.Certificate
    public: dict

@dataclass(frozen=True, repr=False)
class Snapshot:
    sources: object
    endpoints: dict
    replacement_issuer: x509.Certificate | None
    reference_at: object
    snapshot_at: object
    signer: object = None
    replacement_leaf: x509.Certificate | None = None
    replacement_key: object = None


def capture(normal_store, secrets, scenario, *, reference_at=None, historical=False):
    """One normal read transaction. Historical inspection never unlocks CA keys.

    The normal profile is validated at the reference instant for generation;
    historical inspection validates the certificate/CSR bytes without treating
    later lab revocation as a change to an immutable run.
    """
    observed=pki.now();recipe=scenario.recipe;lab=scenario.lab_id
    at=reference_at if reference_at is not None else (recipe.reference_time.at or observed)
    normal=Service(normal_store,secrets)
    try:
        with normal_store.transaction() as tx:
            refs=resolve_in_transaction(tx,lab,recipe)
            require(json_data(refs)==json_data(scenario.sources),'BASELINE_NOT_VALID','Pinned source snapshot changed',409)
            endpoints={};records={}
            for side in ('dut','peer'):
                ref=getattr(refs,side)
                r=scoped_record(tx,lab,ref.set_id,'set');leaf,files=row_cert(tx,r,'leaf.cert.pem')
                require(files['leaf.cert.pem']==pki.pem(leaf),'ARTIFACT_CORRUPT','Source Leaf encoding is not canonical',409)
                rr=scoped_record(tx,lab,ref.root_id,'root');root,rf=row_cert(tx,rr,'root.cert.pem')
                if ref.chain_depth==3:
                    ir=scoped_record(tx,lab,ref.issuer_object_id,'issuer');issuer,inf=row_cert(tx,ir,'intermediate.cert.pem')
                else:ir,issuer,inf=rr,root,rf
                if not historical:
                    normal._verify(tx,r,Verify(at=at,check_key=False))
                else:
                    # Recheck the historical signed bytes, not today's mutable revocation index.
                    pki.validate_cert(root,root,at,ca=True,pathlen=1 if ref.chain_depth==3 else 0)
                    if ref.chain_depth==3:pki.validate_cert(issuer,root,at,ca=True,pathlen=0)
                    pki.validate_cert(leaf,issuer,at,role=ref.role,sans=pki.sans_to_x509(r['manifest']['san']))
                    csr=x509.load_pem_x509_csr(files['request.csr.pem'])
                    require(pki.public_der(csr.public_key())==pki.public_der(leaf.public_key()),'CSR_KEY_MISMATCH','Source CSR key mismatch')
                endpoints[side]=Endpoint(ref,leaf,issuer,root,{n:b for n,b in files.items() if n in ('leaf.cert.pem','intermediate.cert.pem','root.cert.pem','certificate-chain.pem')})
                records[side]=(rr,rf,ir,inf)
            replacement=None
            if refs.replacement_issuer is not None:
                r=scoped_record(tx,lab,refs.replacement_issuer.object_id,'issuer')
                replacement,_=row_cert(tx,r,'intermediate.cert.pem')
                pki.validate_cert(replacement,endpoints[recipe.target].root,at,ca=True,pathlen=0)
                if not historical:check_revoked(r,at)
            replacement_leaf=None;replacement_key=None
            if refs.replacement_set is not None:
                ref=refs.replacement_set
                rr=scoped_record(tx,lab,ref.set_id,'set')
                replacement_leaf,rf=row_cert(tx,rr,'leaf.cert.pem')
                ep=endpoints[recipe.target]
                require(ref.root_id==ep.ref.root_id,'BASELINE_NOT_VALID','Replacement root differs',409)
                if recipe.parameters.component=='intermediate':
                    ir=scoped_record(tx,lab,ref.issuer_object_id,'issuer')
                    replacement,_=row_cert(tx,ir,'intermediate.cert.pem')
                    pki.validate_cert(replacement,ep.root,at,ca=True,pathlen=0)
                    if not historical:check_revoked(ir,at)
                elif not historical:
                    # The replacement key is used only for deliberate mismatch;
                    # its certificate's lifetime is not a path-validation condition.
                    replacement_key=pki.decode_key(rf['leaf.key.pem'],secrets.leaf,'leaf')
                    pki.match_key(replacement_key,replacement_leaf)
            signer=None
            if not historical and recipe.fault_type in ISSUER_SIGNING|ROOT_SIGNING:
                rr,rf,ir,inf=records[recipe.target];ep=endpoints[recipe.target]
                # Real signing CA must also be usable at the actual signing time.
                pki.validate_cert(ep.root,ep.root,observed,ca=True,pathlen=1 if ep.ref.chain_depth==3 else 0);check_revoked(rr,observed)
                if recipe.fault_type in ROOT_SIGNING:
                    signer=pki.decode_key(rf['ca.key.pem'],secrets.root,'root');pki.match_key(signer,ep.root)
                else:
                    if ep.ref.chain_depth==3:
                        pki.validate_cert(ep.issuer,ep.root,observed,ca=True,pathlen=0);check_revoked(ir,observed)
                    role='intermediate' if ep.ref.chain_depth==3 else 'root'
                    signer=pki.decode_key(inf['ca.key.pem'],getattr(secrets,role),role);pki.match_key(signer,ep.issuer)
            return Snapshot(refs,endpoints,replacement,at,observed,signer,replacement_leaf,replacement_key)
    except LabError as exc:
        if exc.code in ('CA_LOCKED','LEAF_KEY_LOCKED','KEY_UNLOCK_FAILED','KEY_CERT_MISMATCH','WEAK_PASSPHRASE'):
            raise
        raise LabError('BASELINE_NOT_VALID','Pinned normal source is missing, invalid, revoked, or outside its required validity window',409) from exc
    except (KeyError,ValueError,TypeError,OSError) as exc:
        raise LabError('BASELINE_NOT_VALID','Pinned normal source cannot be read or validated',409) from exc
