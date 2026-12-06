"""Check actual WS-02 -> WS-03 immutable fault runs and normal storage.

Usage: python scripts/check_upgrade_ws03.py /path/to/extracted/WS02
All repositories and credentials are disposable. The previous source is executed
in a separate process; no user data or previous implementation is patched.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE=Path(__file__).resolve().parents[1]
COMMON=r'''
import hashlib,json,sqlite3,sys
from contextlib import closing
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue,Verify
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.fault.catalog import CORE_FAULTS
from x509_provisioning_lab.fault.generator import GENERATOR_VERSION
from x509_provisioning_lab.fault.scope import FaultScope
from x509_provisioning_lab.fault.service import FaultService
artifacts=Path(sys.argv[1]);normal=Store(artifacts/'v2-repository')
secrets=Secrets(b'upgrade-ws03-root-test-only',b'upgrade-ws03-issuer-test-only',b'upgrade-ws03-leaf-test-only')
n=Service(normal,secrets);s=FaultService.open(normal,artifacts,enabled=True,secrets=secrets)
actor=FaultScope('admin',admin=True,private_export=True)
def snapshot(db,objects,tables):
    with closing(sqlite3.connect(db)) as c:
        rows={t:[list(r) for r in c.execute('SELECT * FROM '+t+' ORDER BY rowid')] for t in tables}
        version=c.execute('PRAGMA user_version').fetchone()[0]
    files={p.relative_to(objects).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in objects.rglob('*') if p.is_file()}
    return {'schema':version,'tables':rows,'files':files}
def snapshots():
    return {'normal':snapshot(normal.db,normal.objects,('labs','objects','idempotency','audit')),'fault':snapshot(s.store.db,s.store.objects,('scenarios','runs','idempotency','audit'))}
def key_pub(data,fmt):
    loader=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key
    return pki.public_der(loader(data,secrets.leaf).public_key()).hex()
'''
OLD=COMMON+r'''
assert GENERATOR_VERSION=='0.3.0-ws02',GENERATOR_VERSION
n.create_lab(LabCreate(lab_id='lab'));n.create_root('lab',RootCreate(backdate_seconds=3600));a=n.create_issuer('lab',IssuerCreate(issuer_id='ca-a',backdate_seconds=3600));b=n.create_issuer('lab',IssuerCreate(issuer_id='ca-b',backdate_seconds=3600))
dut=n.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',backdate_seconds=600));peer=n.issue('lab',Issue(subject_id='peer',issuer_id='ca-b',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600))
base={'name':'upgrade fixture','dut_set_id':dut['certificate_set_id'],'peer_set_id':peer['certificate_set_id'],'target':'peer','reference_time':{'mode':'fixed','at':pki.iso(pki.now())}}
old=[]
for f in sorted(CORE_FAULTS):
    req={**base,'fault_type':f,'artifact_format':'der' if f=='corrupt_leaf_der' else 'pem'}
    if f=='wrong_intermediate':req['parameters']={'replacement_issuer_object_id':a['id']}
    if f=='wrong_eku':req['parameters']={'verify_purpose':'server'}
    if f=='san_mismatch':req['reference_identity']={'type':'DNS','value':'peer.lab.test'}
    sc=s.create_scenario(actor,'lab',req,idem='scenario-'+f)
    m=s.run_scenario(actor,'lab',sc['scenario_id'],idem='run-'+f)
    assert s.inspect_run(actor,'lab',m['fault_run_id'])==m['inspection']
    keys={}
    for side in ('dut','peer'):
        data=s._private_key_bytes(actor,'lab',m['fault_run_id'],side)
        keys[side]=hashlib.sha256(data).hexdigest() if m['key_plan'][side]['kind']=='corrupt' else key_pub(data,m['artifact_format'])
    old.append({'req':req,'scenario':sc,'run':m,'keys':keys})
planned=s.create_scenario(actor,'lab',{**base,'fault_type':'pathlen_exceeded'},idem='planned')
assert s.readiness(actor)['status']=='OK'
(artifacts.parent/'state.json').write_text(json.dumps({'old':old,'planned':planned,'dut':dut,'peer':peer,'snapshots':snapshots()}),encoding='utf-8')
'''
NEW=COMMON+r'''
assert GENERATOR_VERSION=='0.3.0-ws03',GENERATOR_VERSION
state=json.loads((artifacts.parent/'state.json').read_text(encoding='utf-8'));before=snapshots();assert before==state['snapshots']
assert before['normal']['schema']==2 and before['fault']['schema']==1
assert s.readiness(actor)['status']=='OK'
for item in state['old']:
    req,sc,m,keys=[item[k] for k in ('req','scenario','run','keys')];f=m['fault_type'];rid=m['fault_run_id']
    assert s.create_scenario(actor,'lab',req,idem='scenario-'+f)==sc
    assert s.run_scenario(actor,'lab',sc['scenario_id'],idem='run-'+f)==m
    assert s.get_run(actor,'lab',rid)==m and s.inspect_run(actor,'lab',rid)==m['inspection']
    for side in ('dut','peer'):
        data=s._private_key_bytes(actor,'lab',rid,side)
        actual=hashlib.sha256(data).hexdigest() if m['key_plan'][side]['kind']=='corrupt' else key_pub(data,m['artifact_format'])
        assert actual==keys[side]
        for name,b in s.public_artifacts(actor,'lab',rid,side).items():assert hashlib.sha256(b).hexdigest()==m['artifact_sha256'][side+'.'+name]
assert snapshots()==before,'Read/replay/inspect changed stored data'
planned=state['planned'];new=s.run_scenario(actor,'lab',planned['scenario_id'],idem='advanced');assert new['generator_version']==GENERATOR_VERSION and new['status']=='FIXTURE_READY';assert s.inspect_run(actor,'lab',new['fault_run_id'])==new['inspection']
after=snapshots();assert after['normal']==before['normal'];assert after['fault']['schema']==before['fault']['schema']
for path,h in before['fault']['files'].items():assert after['fault']['files'][path]==h
for table,rows in before['fault']['tables'].items():assert after['fault']['tables'][table][:len(rows)]==rows
for side in ('dut','peer'):assert n.verify(state[side]['certificate_set_id'],Verify())['status']=='VALID_LAB'
assert s.readiness(actor)['status']=='OK'
print(json.dumps({'status':'PASS','source_generator':'0.3.0-ws02','target_generator':GENERATOR_VERSION,'old_runs_replayed_and_inspected':len(state['old']),'old_key_plans_reassembled':len(state['old'])*2,'old_planned_scenario_generated':True,'old_normal_db_and_files_unchanged':True,'old_fault_rows_and_files_unchanged':True,'schema_migration_required':False,'normal_schema':2,'fault_schema':1}))
'''
def run(checkout,code,artifacts):
    env={**os.environ,'PYTHONPATH':str(checkout/'src'),'PYTHONDONTWRITEBYTECODE':'1'}
    result=subprocess.run([sys.executable,'-c',code,str(artifacts)],cwd=checkout,env=env,capture_output=True,text=True,timeout=90)
    if result.returncode:raise RuntimeError(result.stderr or result.stdout)
    return result.stdout
if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(__doc__)
    old=Path(sys.argv[1]).resolve()
    if old==BASE or not (old/'src/x509_provisioning_lab/fault/generator.py').is_file():raise SystemExit('Supply separate unmodified WS-02 checkout')
    with tempfile.TemporaryDirectory(prefix='x509-ws03-upgrade-') as tmp:
        artifacts=Path(tmp)/'artifacts';artifacts.mkdir();run(old,OLD,artifacts);print(run(BASE,NEW,artifacts),end='')
