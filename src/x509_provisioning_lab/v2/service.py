"""Shared service for CLI and REST. All mutation paths use one SQLite transaction."""
from dataclasses import dataclass
import datetime as dt
import io
import os
import zipfile
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.x509.oid import NameOID
from . import pki
from .errors import LabError, require
from .models import Issue, ExactSubject
from .store import Store, canonical, digest, safe_id, uid

@dataclass(frozen=True, repr=False)
class Secrets:
    root: bytes | None = None
    intermediate: bytes | None = None
    leaf: bytes | None = None
    @classmethod
    def from_env(cls):
        def get(k):
            v=os.environ.get(k);return v.encode('utf-8') if v is not None else None
        return cls(get('X509LAB_ROOT_CA_PASSPHRASE'),get('X509LAB_INTERMEDIATE_CA_PASSPHRASE'),get('X509LAB_SUBJECT_PASSPHRASE'))

def cert_from(data):
    try:return x509.load_pem_x509_certificate(data)
    except ValueError as e:raise LabError('ARTIFACT_CORRUPT','Invalid stored certificate',409) from e

def cert_meta(cert):
    return {'fingerprint_sha256':pki.fp(cert),'serial_hex':format(cert.serial_number,'x'),'not_before':pki.iso(cert.not_valid_before_utc),'not_after':pki.iso(cert.not_valid_after_utc),'subject_dn':cert.subject.rfc4514_string(),'issuer_dn':cert.issuer.rfc4514_string()}

def view(r):
    return {**r['manifest'],'revoked_at':r['revoked_at'],'revocation_reason':r['reason']}

def check_revoked(r,at):
    if r['revoked_at']:
        require(dt.datetime.fromisoformat(r['revoked_at'].replace('Z','+00:00'))>at,'CERT_REVOKED_LAB','Certificate denied by lab-local revocation index',409)

def row_cert(tx,r,name):
    files=tx.files(r);require(name in files,'ARTIFACT_CORRUPT','Certificate file missing',409)
    cert=cert_from(files[name]);require(pki.fp(cert)==r['manifest']['fingerprint_sha256'],'ARTIFACT_CORRUPT','Certificate fingerprint mismatch',409)
    return cert,files

def subject_dict(name):
    mapping={NameOID.COMMON_NAME:'common_name',NameOID.ORGANIZATION_NAME:'organization',NameOID.ORGANIZATIONAL_UNIT_NAME:'organizational_unit'}
    return {mapping[a.oid]:a.value for a in name}

def validate_generation(logical,value):
    if value is None:return None
    prefix=logical+'-g'
    require(value.startswith(prefix) and value[len(prefix):].isdigit() and int(value[len(prefix):])>=1,'INVALID_ISSUER_GENERATION','Issuer generation does not match issuer_id')
    return int(value[len(prefix):])

class Service:
    def __init__(self,store:Store,secrets:Secrets|None=None):self.store=store;self.secrets=secrets or Secrets()
    def mutate(self,actor,lab,op,req,key,fn):
        with self.store.transaction(write=True) as tx:
            validator=self._validate_issue_replay if op=='issue' or op.startswith('renew:') else None
            return tx.idem(actor,lab,op,key,req.model_dump(mode='json'),lambda:fn(tx),validate_replay=validator)
    @staticmethod
    def _validate_issue_replay(record,files):
        # Historical issuance/renewal replay is not a current time/revocation
        # check, but it must not certify a malformed normal-profile SAN.
        require(record['kind']=='set','REPOSITORY_CORRUPT','Invalid issuance replay target',409)
        m=record['manifest'];leaf=cert_from(files['leaf.cert.pem'])
        try:
            expected=pki.sans_to_x509(m['san']);pki.validate_role(m['role'],expected)
            actual=list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
            pki.sans_to_x509(pki.san_json(actual))
            require(actual==expected,'CERT_POLICY_MISMATCH','SAN mismatch')
            csr=x509.load_pem_x509_csr(files['request.csr.pem'])
            pki.validate_csr(csr,expected_name=leaf.subject,expected_sans=expected)
        except (ValueError,x509.ExtensionNotFound,x509.DuplicateExtension) as exc:
            raise LabError('CERT_POLICY_MISMATCH','Invalid stored certificate or CSR',409) from exc
        except LabError as exc:
            raise LabError(exc.code,exc.detail,409) from exc
    def create_lab(self,req,actor='local',idem=None):
        return self.mutate(actor,req.lab_id,'create-lab',req,idem,lambda tx:tx.create_lab(req.lab_id,req.hierarchy))
    def labs(self):
        with self.store.transaction() as tx:return tx.labs()
    def root_record(self,tx,lab):
        l=tx.lab(lab);r=tx.latest(lab,'root','root');return l,r
    def root_chain(self,tx,lab,at):
        l,r=self.root_record(tx,lab);cert,files=row_cert(tx,r,'root.cert.pem')
        pki.validate_cert(cert,cert,at,ca=True,pathlen=1 if l['hierarchy']=='intermediate' else 0)
        check_revoked(r,at);return l,r,cert,files
    def create_root(self,lab,req,actor='local',idem=None):
        def op(tx):
            l=tx.lab(lab);require(tx.latest(lab,'root','root',optional=True) is None,'ALREADY_EXISTS','Root already exists; create a new lab',409)
            at=pki.now();start,end,adjust=pki.interval(req,3650*pki.DAY,at);key=pki.new_key();name=pki.ca_name(req.name)
            cert=pki.build_cert(name,key.public_key(),key,name,start,end,ca=True,pathlen=1 if l['hierarchy']=='intermediate' else 0)
            pki.validate_cert(cert,cert,max(at,start),ca=True,pathlen=1 if l['hierarchy']=='intermediate' else 0)
            obj=uid('ca');m={'schema':'x509lab.v2','test_only':True,'id':obj,'lab_id':lab,'hierarchy':l['hierarchy'],'issuer_id':'root','generation':1,'name':req.name,**cert_meta(cert),**adjust}
            return view(tx.publish(obj,lab,'root','root',1,m,{'root.cert.pem':pki.pem(cert),'ca.key.pem':pki.encode_key(key,self.secrets.root,'root')}))
        return self.mutate(actor,lab,'create-root',req,idem,op)
    def get_root(self,lab):
        with self.store.transaction() as tx:
            _,r=self.root_record(tx,lab);cert,_=row_cert(tx,r,'root.cert.pem');return {**view(r),'certificate_pem':pki.pem(cert).decode()}
    def issuer_record(self,tx,lab,logical,generation=None):
        safe_id(logical);return tx.latest(lab,'issuer',logical,validate_generation(logical,generation))
    def issuer_chain(self,tx,lab,logical,generation,at):
        l,r,root,rf=self.root_chain(tx,lab,at)
        if l['hierarchy']=='direct':
            require(logical=='root' and generation is None,'INVALID_ISSUER','Direct lab requires issuer_id=root');return r,root,rf,r,root
        require(logical!='root','INVALID_ISSUER','Intermediate lab cannot issue leaves directly from root')
        ir=self.issuer_record(tx,lab,logical,generation);ic,files=row_cert(tx,ir,'intermediate.cert.pem')
        require(ir['manifest']['root_id']==r['id'],'UNTRUSTED_ISSUER','Intermediate has a different root')
        pki.validate_cert(ic,root,at,ca=True,pathlen=0);check_revoked(ir,at)
        return ir,ic,files,r,root
    def _new_issuer(self,tx,lab,logical,req,old=None,reuse=False,*,reuse_source=None):
        at=pki.now();l,r,root,rf=self.root_chain(tx,lab,at)
        require(l['hierarchy']=='intermediate','INVALID_HIERARCHY','Direct lab does not allow intermediate CAs')
        signer=pki.decode_key(rf['ca.key.pem'],self.secrets.root,'root');pki.match_key(signer,root)
        if old:
            name=pki.ca_name(old['manifest']['name']);name_text=old['manifest']['name'];gen=old['generation']+1
        else:
            require(tx.latest(lab,'issuer',logical,optional=True) is None,'ALREADY_EXISTS','Issuer exists; use renew',409)
            name_text=req.name or logical;name=pki.ca_name(name_text);gen=1
        require(name!=root.subject,'INVALID_ISSUER','Intermediate subject must differ from root')
        if reuse:
            source=old if reuse_source is None else reuse_source
            require(source is not None and source['lab']==lab and source['kind']=='issuer' and source['logical']==logical,'INVALID_ISSUER','CA key source mismatch',409)
            require(source['revoked_at'] is None,'CERT_REVOKED_LAB','Cannot reuse a revoked CA key',409)
            oc,of=row_cert(tx,source,'intermediate.cert.pem');key=pki.decode_key(of['ca.key.pem'],self.secrets.intermediate,'intermediate');pki.match_key(key,oc)
        else:key=pki.new_key()
        csr=pki.make_csr(key,name);pki.validate_csr(csr,expected_name=name,ca=True)
        start,end,adjust=pki.interval(req,1825*pki.DAY,at,root)
        cert=pki.build_cert(name,csr.public_key(),signer,root.subject,start,end,ca=True,pathlen=0)
        pki.validate_cert(cert,root,max(at,start),ca=True,pathlen=0)
        obj=uid('ca');m={'schema':'x509lab.v2','test_only':True,'id':obj,'lab_id':lab,'issuer_id':logical,'issuer_generation_id':f'{logical}-g{gen:03d}','generation':gen,'name':name_text,'root_id':r['id'],'root_fingerprint_sha256':pki.fp(root),'previous_id':old['id'] if old else None,**cert_meta(cert),**adjust}
        return view(tx.publish(obj,lab,'issuer',logical,gen,m,{'intermediate.cert.pem':pki.pem(cert),'request.csr.pem':csr.public_bytes(ser.Encoding.PEM),'ca.key.pem':pki.encode_key(key,self.secrets.intermediate,'intermediate')}))
    def create_issuer(self,lab,req,actor='local',idem=None):
        return self.mutate(actor,lab,'create-issuer',req,idem,lambda tx:self._new_issuer(tx,lab,req.issuer_id,req))
    def renew_issuer(self,lab,logical,req,actor='local',idem=None):
        def op(tx):return self._new_issuer(tx,lab,logical,req,old=self.issuer_record(tx,lab,logical),reuse=req.key_mode=='reuse')
        return self.mutate(actor,lab,'renew-issuer:'+logical,req,idem,op)
    def issuers(self,lab):
        with self.store.transaction() as tx:
            return [{**view(r),'certificate_pem':pki.pem(row_cert(tx,r,'intermediate.cert.pem')[0]).decode()} for r in tx.list(lab,'issuer')]
    def _issue(self,tx,lab,req,previous=None,reuse_key=None,exact_subject:ExactSubject|None=None):
        at=pki.now();ir,issuer,issuer_files,rr,root=self.issuer_chain(tx,lab,req.issuer_id,req.issuer_generation_id,at)
        signer=pki.decode_key(issuer_files['ca.key.pem'],self.secrets.root if ir['kind']=='root' else self.secrets.intermediate,'root' if ir['kind']=='root' else 'intermediate');pki.match_key(signer,issuer)
        if previous is None:
            require(tx.latest(lab,'set',req.subject_id,optional=True) is None,'ALREADY_EXISTS','Identity already has a certificate; use renew',409);gen=1
        else:gen=previous['generation']+1
        if req.key_source=='csr':
            csr=pki.load_csr(req);name,sans=pki.external_identity(req,csr,exact_subject);key=None
        else:
            key=reuse_key or pki.new_key();name=pki.subject_name(req.subject_id,exact_subject if exact_subject is not None else req.subject)
            sans=pki.sans_to_x509(req.san if req.san is not None else ([{'type':'URI','value':f'urn:x509lab:test:subject:{req.subject_id}'}] if req.role=='client' else []));pki.validate_role(req.role,sans)
            csr=pki.make_csr(key,name,sans);pki.validate_csr(csr,expected_name=name,expected_sans=sans)
        start,end,adjust=pki.interval(req,365*pki.DAY,at,issuer)
        cert=pki.build_cert(name,csr.public_key(),signer,issuer.subject,start,end,role=req.role,sans=sans)
        pki.validate_cert(cert,issuer,max(at,start),role=req.role,sans=sans,expected_subject=name)
        if key is not None:pki.match_key(key,cert)
        obj=uid('cset');chain=pki.pem(cert)+(pki.pem(issuer) if ir['kind']=='issuer' else b'')
        files={'leaf.cert.pem':pki.pem(cert),'root.cert.pem':pki.pem(root),'certificate-chain.pem':chain,'request.csr.pem':csr.public_bytes(ser.Encoding.PEM)}
        if ir['kind']=='issuer':files['intermediate.cert.pem']=pki.pem(issuer)
        if key is not None:files['leaf.key.pem']=pki.encode_key(key,self.secrets.leaf,'leaf')
        m={'schema':'x509lab.v2','test_only':True,'status':'ISSUED','certificate_set_id':obj,'display_name':f'{req.subject_id}-v{gen:03d}','lab_id':lab,'subject_id':req.subject_id,'subject':subject_dict(name),'san':pki.san_json(sans),'kind':req.kind,'role':req.role,'key_source':req.key_source,'key_algorithm':'EC-P256','key_exportable':key is not None,'generation':gen,'issuer_id':req.issuer_id,'issuer_generation_id':ir['manifest'].get('issuer_generation_id'),'issuer_object_id':ir['id'],'issuer_fingerprint_sha256':pki.fp(issuer),'root_id':rr['id'],'root_fingerprint_sha256':pki.fp(root),'chain_depth':3 if ir['kind']=='issuer' else 2,'previous_set_id':previous['id'] if previous else None,'bundle_url':f'/api/v1/certificate-sets/{obj}/bundle','issued_at':pki.iso(at),**cert_meta(cert),**adjust}
        return view(tx.publish(obj,lab,'set',req.subject_id,gen,m,files))
    def issue(self,lab,req,actor='local',idem=None):return self.mutate(actor,lab,'issue',req,idem,lambda tx:self._issue(tx,lab,req))
    def sets(self,lab):
        with self.store.transaction() as tx:return [view(r) for r in tx.list(lab,'set')]
    def set_record(self,tx,id):
        r=tx.record(id);require(r['kind']=='set','NOT_FOUND','Certificate set not found',404);return r
    def get_set(self,id):
        with self.store.transaction() as tx:return view(self.set_record(tx,id))
    def _renew_leaf(self,tx,lab,req,*,identity,previous,key_source):
        """Internal shared renewal logic; callers pin and authorize all rows.

        Identity/key source may be an older applied set; previous must be the
        latest issued set. Public renew continues to require all three equal.
        """
        m=identity['manifest']
        require(all(r['lab']==lab and r['kind']=='set' and r['logical']==identity['logical'] for r in (identity,previous,key_source)),
                'NOT_FOUND','Certificate set does not belong to renewal target',404)
        require(m['key_source']!='csr' or req.key_mode=='csr','CSR_REQUIRED','External identity renewal requires a new CSR')
        reuse=None
        if req.key_mode=='reuse':
            require(key_source['revoked_at'] is None,'CERT_REVOKED_LAB','Cannot reuse a revoked leaf key',409)
            c,f=row_cert(tx,key_source,'leaf.cert.pem');require('leaf.key.pem' in f,'KEY_NOT_AVAILABLE','External private key not available',409)
            reuse=pki.decode_key(f['leaf.key.pem'],self.secrets.leaf,'leaf');pki.match_key(reuse,c)
        vals={k:getattr(req,k) for k in ('validity_seconds','not_before','not_after','backdate_seconds')}
        if vals['validity_seconds'] is None and vals['not_after'] is None:
            issued=dt.datetime.fromisoformat(m['issued_at'].replace('Z','+00:00'));rs=dt.datetime.fromisoformat(m['requested_not_before'].replace('Z','+00:00'));re=dt.datetime.fromisoformat(m['requested_not_after'].replace('Z','+00:00'))
            vals['validity_seconds']=max(1,int((re-max(issued,rs)).total_seconds()))
        new=Issue(subject_id=m['subject_id'],issuer_id=req.issuer_id or m['issuer_id'],issuer_generation_id=req.issuer_generation_id,role=m['role'],kind=m['kind'],key_source='csr' if req.key_mode=='csr' else 'generate',subject=None,san=m['san'],csr_pem=req.csr_pem,csr_der_b64=req.csr_der_b64,**vals)
        return self._issue(tx,lab,new,previous=previous,reuse_key=reuse,exact_subject=ExactSubject(**m['subject']))

    def renew(self,id,req,actor='local',idem=None):
        lab=self.get_set(id)['lab_id']
        def op(tx):
            old=self.set_record(tx,id);latest=tx.latest(lab,'set',old['logical'])
            require(latest['id']==id,'NOT_LATEST_GENERATION','Renew the latest certificate set generation',409)
            return self._renew_leaf(tx,lab,req,identity=old,previous=old,key_source=old)
        return self.mutate(actor,lab,'renew:'+id,req,idem,op)
    def _verify(self,tx,r,req):
        require(not req.time_untrusted,'TIME_UNTRUSTED','No trusted validation time',409)
        at=(req.at or pki.now()).astimezone(pki.UTC);m=r['manifest'];leaf,f=row_cert(tx,r,'leaf.cert.pem')
        l,rr,root,rf=self.root_chain(tx,r['lab'],at)
        require(m['root_id']==rr['id'] and f['root.cert.pem']==pki.pem(root) and m['root_fingerprint_sha256']==pki.fp(root),'UNTRUSTED_ISSUER','Root snapshot does not match trusted root')
        if l['hierarchy']=='intermediate':
            ir=tx.record(m['issuer_object_id']);require(ir['lab']==r['lab'] and ir['kind']=='issuer' and ir['logical']==m['issuer_id'] and ir['manifest']['issuer_generation_id']==m['issuer_generation_id'] and ir['manifest']['root_id']==rr['id'],'UNTRUSTED_ISSUER','Incorrect issuer generation')
            issuer,_=row_cert(tx,ir,'intermediate.cert.pem');require(f.get('intermediate.cert.pem')==pki.pem(issuer),'UNTRUSTED_ISSUER','Intermediate snapshot mismatch')
            pki.validate_cert(issuer,root,at,ca=True,pathlen=0);check_revoked(ir,at);expected_chain=pki.pem(leaf)+pki.pem(issuer)
        else:
            ir=rr;issuer=root;require(m['issuer_object_id']==rr['id'] and m['issuer_id']=='root' and m['issuer_generation_id'] is None and 'intermediate.cert.pem' not in f,'UNTRUSTED_ISSUER','Incorrect direct issuer');expected_chain=pki.pem(leaf)
        require(m['issuer_fingerprint_sha256']==pki.fp(issuer) and f.get('certificate-chain.pem')==expected_chain,'UNTRUSTED_ISSUER','Chain or issuer fingerprint mismatch')
        try: csr=x509.load_pem_x509_csr(f['request.csr.pem'])
        except ValueError as e: raise LabError('ARTIFACT_CORRUPT','Invalid stored CSR',409) from e
        pki.validate_csr(csr,expected_name=leaf.subject,expected_sans=pki.sans_to_x509(m['san']))
        require(subject_dict(csr.subject)==m['subject'],'CSR_IDENTITY_MISMATCH','CSR subject differs from stored metadata')
        pki.validate_cert(leaf,issuer,at,role=m['role'],sans=pki.sans_to_x509(m['san']),expected_subject=csr.subject)
        check_revoked(r,at)
        require(pki.public_der(csr.public_key())==pki.public_der(leaf.public_key()),'CSR_KEY_MISMATCH','CSR does not match certificate')
        proof='NOT_REQUESTED'
        if req.check_key:
            if m['key_source']=='csr':proof='EXTERNAL_KEY_NOT_AVAILABLE'
            else:
                require('leaf.key.pem' in f,'KEY_NOT_AVAILABLE','Leaf private key missing');key=pki.decode_key(f['leaf.key.pem'],self.secrets.leaf,'leaf');pki.match_key(key,leaf);proof='VERIFIED'
        return {'status':'VALID_LAB','test_only':True,'certificate_set_id':r['id'],'validated_at':pki.iso(at),'proof_of_possession':proof,'chain_depth':m['chain_depth'],'issuer_generation_id':m['issuer_generation_id'],'standard_profile_conformant':False}
    def verify(self,id,req):
        with self.store.transaction() as tx:return self._verify(tx,self.set_record(tx,id),req)
    def revoke_set(self,id,req,actor='local',idem=None):
        lab=self.get_set(id)['lab_id'];return self.mutate(actor,lab,'revoke:'+id,req,idem,lambda tx:view(tx.revoke(self.set_record(tx,id),req.reason)))
    def revoke_issuer(self,lab,logical,req,actor='local',idem=None):
        return self.mutate(actor,lab,'revoke-issuer:'+logical,req,idem,lambda tx:view(tx.revoke(self.issuer_record(tx,lab,logical,req.issuer_generation_id),req.reason)))
    def export(self,id,req,actor='local'):
        with self.store.transaction(write=req.include_private_key) as tx:
            r=self.set_record(tx,id);leaf,f=row_cert(tx,r,'leaf.cert.pem');m=r['manifest'];out={}
            for name in ('leaf.cert.pem','intermediate.cert.pem','root.cert.pem','request.csr.pem','certificate-chain.pem'):
                if name not in f:continue
                if req.format=='pem':out[name]=f[name]
                elif name!='certificate-chain.pem':
                    obj=x509.load_pem_x509_csr(f[name]) if name=='request.csr.pem' else cert_from(f[name]);out[name.removesuffix('.pem')+'.der']=obj.public_bytes(ser.Encoding.DER)
            if req.include_private_key:
                require(m['key_exportable'] and 'leaf.key.pem' in f,'KEY_NOT_AVAILABLE','External CSR private key was never stored',409)
                key=pki.decode_key(f['leaf.key.pem'],self.secrets.leaf,'leaf');pki.match_key(key,leaf)
                encoding=ser.Encoding.PEM if req.format=='pem' else ser.Encoding.DER
                protection=ser.BestAvailableEncryption(pki.secret(self.secrets.leaf,'leaf')) if req.key_encryption=='encrypted' else ser.NoEncryption()
                out['leaf.key.'+req.format]=key.private_bytes(encoding,ser.PrivateFormat.PKCS8,protection)
                tx.audit(actor,r['lab'],'export-private-'+req.key_encryption,id)
            # Export includes a fresh manifest with hashes for actual exported members.
            issuer=tx.record(m['issuer_object_id']);root=tx.record(m['root_id'])
            require(issuer['lab']==root['lab']==r['lab'],'REPOSITORY_CORRUPT','Export chain lab mismatch',409)
            export_manifest={**m,'revoked_at':r['revoked_at'],'revocation_reason':r['reason'],
                'export_state':{'at':pki.iso(pki.now()),'chain_validation_performed':False,
                    'leaf_revoked_at':r['revoked_at'],'issuer_revoked_at':issuer['revoked_at'],
                    'root_revoked_at':root['revoked_at'],'issuer_revocation_reason':issuer['reason']},'export_format':req.format,'contains_private_key':req.include_private_key,'key_encryption':req.key_encryption if req.include_private_key else None,'artifact_sha256':{n:digest(b) for n,b in out.items()}}
            out['manifest.json']=canonical(export_manifest)+b'\n'
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
                for name,data in out.items():
                    zi=zipfile.ZipInfo(name);zi.create_system=3;zi.external_attr=0o100600<<16;zi.compress_type=zipfile.ZIP_DEFLATED;z.writestr(zi,data)
            return buf.getvalue()
    def audit(self,lab):
        with self.store.transaction() as tx:
            tx.lab(lab);return [dict(r) for r in tx.c.execute('SELECT * FROM audit WHERE lab=? ORDER BY id',(lab,))]
