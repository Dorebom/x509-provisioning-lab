"""Run actual WS-03 code in a separate process, then exercise its runs via WS-04.
Usage: python scripts/check_upgrade_ws04.py /path/to/unmodified/WS03
All keys and repositories are temporary test data.
"""
import sys
from pathlib import Path
import tempfile
from check_upgrade_ws03 import COMMON, run, BASE

OLD=COMMON+r'''
from x509_provisioning_lab.fault.catalog import FAULT_TYPES
from x509_provisioning_lab.v2.models import Renew
assert GENERATOR_VERSION=='0.3.0-ws03'
n.create_lab(LabCreate(lab_id='lab'));n.create_root('lab',RootCreate(backdate_seconds=3600));a=n.create_issuer('lab',IssuerCreate(issuer_id='ca-a',backdate_seconds=3600));b=n.create_issuer('lab',IssuerCreate(issuer_id='ca-b',backdate_seconds=3600))
dut=n.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',backdate_seconds=600));peer=n.issue('lab',Issue(subject_id='peer',issuer_id='ca-b',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600));replacement=n.renew(peer['certificate_set_id'],Renew())
recipe={'name':'old WS03','dut_set_id':dut['certificate_set_id'],'peer_set_id':peer['certificate_set_id'],'target':'peer','reference_time':{'mode':'fixed','at':pki.iso(pki.now())}}
old=[]
for f in FAULT_TYPES:
    req={**recipe,'fault_type':f,'artifact_format':'der' if f=='corrupt_leaf_der' else 'pem'}
    if f=='wrong_intermediate':req['parameters']={'replacement_issuer_object_id':a['id']}
    if f=='wrong_eku':req['parameters']={'verify_purpose':'server'}
    if f=='san_mismatch':req['reference_identity']={'type':'DNS','value':'peer.lab.test'}
    if f=='mixed_generation':req['parameters']={'replacement_set_id':replacement['certificate_set_id'],'component':'key'}
    sc=s.create_scenario(actor,'lab',req,idem='scenario-'+f);m=s.run_scenario(actor,'lab',sc['scenario_id'],idem='run-'+f)
    keys={}
    for side in ('dut','peer'):
        data=s._private_key_bytes(actor,'lab',m['fault_run_id'],side)
        keys[side]=hashlib.sha256(data).hexdigest() if m['key_plan'][side]['kind']=='corrupt' else key_pub(data,m['artifact_format'])
    old.append({'req':req,'scenario':sc,'run':m,'keys':keys})
(artifacts.parent/'state.json').write_text(json.dumps({'old':old,'snapshot':snapshots()}),encoding='utf-8')
'''
NEW=COMMON+r'''
import io,zipfile
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2.api import Access,create_app
from x509_provisioning_lab.v2.store import digest
state=json.loads((artifacts.parent/'state.json').read_text(encoding='utf-8'));before=snapshots();assert before==state['snapshot'];assert before['normal']['schema']==2 and before['fault']['schema']==1
count=0
with TestClient(create_app(n,Access('U'*40),fault_mode=True)) as c:
    h={'Authorization':'Bearer '+'U'*40};p='/api/v1'
    for item in state['old']:
        req,sc,m,keys=[item[k] for k in ('req','scenario','run','keys')];rid=m['fault_run_id'];f=m['fault_type'];path=p+'/fault-runs/'+rid
        r=c.post(p+'/labs/lab/fault-scenarios',json=req,headers={**h,'Idempotency-Key':'scenario-'+f});assert r.status_code==201 and r.json()==sc,r.text
        r=c.post(p+'/fault-scenarios/'+sc['scenario_id']+'/runs',json={},headers={**h,'Idempotency-Key':'run-'+f});assert r.status_code==201,r.text;rv=r.json();rv.pop('bundle_urls');assert rv==m
        r=c.post(path+'/inspect',json={},headers=h);assert r.status_code==200 and r.json()==m['inspection'],r.text
        for side in ('dut','peer'):
            r=c.get(path+'/bundle',params={'side':side},headers=h);assert r.status_code==200,r.text
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                meta=json.loads(z.read('manifest.json'));files={n:z.read(n) for n in z.namelist() if n!='manifest.json'};assert meta['artifact_sha256']=={n:digest(b) for n,b in files.items()};assert not any('key' in n or 'evidence' in n for n in files)
                for name,data in files.items():assert digest(data)==m['artifact_sha256'][side+'.'+name]
            r=c.post(path+'/export',json={'side':side,'include_private_key':True},headers=h);assert r.status_code==200,r.text
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                key=z.read('leaf.key.'+m['artifact_format']);actual=hashlib.sha256(key).hexdigest() if m['key_plan'][side]['kind']=='corrupt' else key_pub(key,m['artifact_format']);assert actual==keys[side];count+=1
    assert c.get(p+'/fault-ready',headers=h).status_code==200
    audit=c.get(p+'/labs/lab/fault-audit?limit=100',headers=h).json()['items'];assert len([x for x in audit if x['action'].startswith('export-private-')])==count
now=snapshots();assert now['normal']==before['normal'];assert now['fault']['files']==before['fault']['files'];assert now['fault']['schema']==1
for t,rows in before['fault']['tables'].items():
    assert now['fault']['tables'][t][:len(rows)]==rows
    if t!='audit':assert now['fault']['tables'][t]==rows
assert len(now['fault']['tables']['audit'])==len(before['fault']['tables']['audit'])+count
print(json.dumps({'status':'PASS','source':'WS-03 actual source','target':'WS-04','runs_replayed_and_inspected':len(state['old']),'public_bundles_verified':count,'private_exports_verified_and_audited':count,'normal_unchanged':True,'old_fault_rows_and_files_unchanged':True,'normal_schema':2,'fault_schema':1,'schema_migration_required':False}))
'''
if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(__doc__)
    old=Path(sys.argv[1]).resolve()
    if old==BASE or not (old/'src/x509_provisioning_lab/fault/generator.py').is_file():raise SystemExit('Supply separate unmodified WS-03 checkout')
    with tempfile.TemporaryDirectory(prefix='x509-ws04-upgrade-') as tmp:
        artifacts=Path(tmp)/'artifacts';artifacts.mkdir();run(old,OLD,artifacts);print(run(BASE,NEW,artifacts),end='')
