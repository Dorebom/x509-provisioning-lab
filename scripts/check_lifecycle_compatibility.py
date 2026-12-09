"""v0.4.1 real historical sources, separate processes, disposable repositories.

Default: extract the four pinned commits with git archive (full history needed).
Offline: pass --v030 / --ws05 / --rc2 / --v040 paths to independently verified extracted sources.
A source manifest is pinned and every listed byte is checked before execution.
No operational repositories or keys are used. Evidence is public-only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
import zipfile
from check_upgrade_ws05 import OLD_WS04, NEW_WS05
from check_upgrade_ws03 import BASE

from ws06_gate import BASELINES

def sha(data):return hashlib.sha256(data).hexdigest()

def baseline_source(name,path,temp):
    pin=BASELINES[name]
    if path is None:
        path=temp/name;path.mkdir()
        archive=temp/(name+'.zip')
        subprocess.run(['git','archive','--format=zip','-o',str(archive),pin['commit']],cwd=BASE,check=True,timeout=30,capture_output=True)
        with zipfile.ZipFile(archive) as z:z.extractall(path)
    path=Path(path).resolve()
    manifest=(path/'MANIFEST.sha256').read_bytes()
    if sha(manifest)!=pin['manifest']:raise ValueError('Incorrect pinned manifest: '+name)
    entries={}
    for line in manifest.decode('utf-8').splitlines():
        h,rel=line.split('  ',1)
        p=path/rel
        if not p.is_file() or p.is_symlink() or sha(p.read_bytes())!=h:raise ValueError('Baseline member mismatch: '+rel)
        entries[rel]=h
    # Extra code on the import path is not allowed, even if not in Manifest.
    expected=set(entries)|{'MANIFEST.sha256'}
    actual={p.relative_to(path).as_posix() for p in path.rglob('*') if p.is_file() and not any(part in ('.git','__pycache__') for part in p.relative_to(path).parts)}
    if actual!=expected:raise ValueError('Unexpected baseline members: '+name)
    return path

def run(src,code,art,*args):
    env={k:v for k,v in os.environ.items() if not k.startswith('X509LAB_') and k not in ('PYTHONPATH','PYTHONPYCACHEPREFIX')}
    # New pycache prefix for each subprocess to prevent old-version collisions.
    with tempfile.TemporaryDirectory(prefix='x509-ws06-compat-cache-') as cache:
        env.update(PYTHONPATH=str(src/'src'),PYTHONPYCACHEPREFIX=cache,PYTHONDONTWRITEBYTECODE='1',PYTHONUTF8='1')
        p=subprocess.run([sys.executable,'-c',code,str(art),*args],cwd=src,env=env,capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError('Historical subprocess failed (rc=%d): %s'%(p.returncode,p.stderr[-4000:]))
    return p.stdout

# Existing verified 24-profile upgrade oracle, executed under the actual v0.3.0
# runtime. Old exports and their audit rows remain part of the fixture.
V030_OLD=OLD_WS04.replace("assert GENERATOR_VERSION=='0.3.0-ws03'","from x509_provisioning_lab import __version__\nassert __version__=='0.3.0' and GENERATOR_VERSION=='0.3.0-ws03'")
V030_NEW=NEW_WS05.replace("'source':'WS-04 actual source','target':'WS-05'","'source':'v0.3.0 actual source','target':'WS-07'")
V030_NEW=V030_NEW.replace("print(json.dumps({'status':'PASS'", "from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway\nfrom x509_provisioning_lab.lifecycle.scope import LifecycleScope\ng=LifecycleGateway(n,enabled=True)\nassert g.readiness(LifecycleScope('admin',admin=True),'lab')['schema']==5\nwith g._store._transaction() as c:assert c.execute('SELECT count(*) FROM deployments').fetchone()[0]==0\nassert snapshots()==now\nprint(json.dumps({'status':'PASS','no_implicit_lifecycle_registration':True")

COMMON=r'''
import json,sys
from pathlib import Path
from x509_provisioning_lab import __version__
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.api import Access,create_app
from fastapi.testclient import TestClient
art=Path(sys.argv[1]);n=Service(Store(art/'v2-repository'),Secrets(b'compat-root-fixture',b'compat-ca-fixture',b'compat-leaf-fixture'))
admin='A'*40;operator='B'*40
acc=Access(admin,[dict(token=operator,actor='operator',labs=['lab'],private_export=False,lifecycle_access=True)])
c=TestClient(create_app(n,acc,lifecycle_mode=True));p='/api/v1/lifecycle/labs/lab';d='/targets/leaf/dut'
def get(path):
 r=c.get(p+path,headers={'Authorization':'Bearer '+operator});assert r.status_code==200,r.text;return r.json()
def post(path,body,key,token=operator):
 r=c.post(p+path,json=body,headers={'Authorization':'Bearer '+token,'Idempotency-Key':key});assert r.status_code<300,r.text;return r.json()
def pins():
 s=get(d);return dict(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'])
'''
# Seed must create Normal lab first, before constructing the enabled app.
WS05_OLD=COMMON.replace("c=TestClient",'''from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue
assert __version__=='0.4.0.dev5'
n.create_lab(LabCreate(lab_id='lab'));n.create_root('lab',RootCreate(validity_seconds=86400));ca=n.create_issuer('lab',IssuerCreate(issuer_id='ca-a',validity_seconds=7200));leaf=n.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',kind='dut',validity_seconds=1800))
c=TestClient''')+r'''
post('/targets/issuer/ca-a/register',{'object_id':ca['id'],'expected_revision':0},'reg-ca',admin)
post(d+'/register',{'object_id':leaf['certificate_set_id'],'expected_revision':0,'simulated':True},'reg-leaf')
recipe={'kind':'leaf','logical':'dut','steps':[{'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'STAGED','confirmed':'INITIAL'}},{'action':'activate','fault':'AFTER_COMMIT','expect':{'state':'UNKNOWN','confirmed':'INITIAL'}},{'action':'reconcile','expect':{'state':'SUCCEEDED','confirmed':'LATEST'}},{'action':'rollback','expect':{'state':'ROLLED_BACK','confirmed':'INITIAL'}}]}
s=post('/scenarios',recipe,'scenario');r=post('/scenarios/'+s['scenario_id']+'/runs',pins(),'run');path='/runs/'+r['run_id'];r=post(path+'/advance',{'expected_revision':0},'step0');r=post(path+'/advance',{'expected_revision':1},'step1');assert r['steps'][1]['actual']['state']=='UNKNOWN';assert r['steps'][2]['verdict']=='NOT_RUN'
(art.parent/'ws05-state.json').write_text(json.dumps({'recipe':recipe,'scenario':s,'report':r,'initial':leaf['certificate_set_id']}),encoding='utf-8');c.close()
print(json.dumps({'version':__version__,'schema':5,'status':'PASS'}))
'''
WS05_READ=COMMON+r'''
state=json.loads((art.parent/'ws05-state.json').read_text(encoding='utf-8'));r=state['report'];path='/runs/'+r['run_id'];assert get(path)==r;assert get('/scenarios/'+state['scenario']['scenario_id'])==state['scenario'];assert get('/ready')['schema']==5
assert post(path+'/advance',{'expected_revision':1},'step1')==r
c.close();print(json.dumps({'version':__version__,'status':'PASS','read_and_replay_unchanged':True}))
'''
WS05_CONTINUE=COMMON+r'''
state=json.loads((art.parent/'ws05-state.json').read_text(encoding='utf-8'));r=state['report'];path='/runs/'+r['run_id'];r=post(path+'/advance',{'expected_revision':2},'step2');assert r['steps'][2]['actual']['proof_of_possession']=='VERIFIED_SIMULATED';r=post(path+'/advance',{'expected_revision':3},'step3');assert r['verdict']=='PASS';assert get(d)['confirmed_id']==state['initial'];assert get(d+'/device')['device']['object_id']==state['initial'];assert get('/ready')['schema']==5;c.close();print(json.dumps({'version':__version__,'status':'PASS','resumed_report':r['verdict'],'rollback':True}))
'''

def db_rows(path):
    with closing(sqlite3.connect(path)) as c:
        return {n:c.execute('SELECT * FROM "'+n+'" ORDER BY rowid').fetchall() for (n,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}

def files(path):return {p.relative_to(path).as_posix():sha(p.read_bytes()) for p in path.rglob('*') if p.is_file()}

def resume_history(previous, seed_code, temp, name, *, existing_lock=False):
    art=temp/name/'artifacts';art.mkdir(parents=True)
    seed=json.loads(run(previous,seed_code,art))
    db=art/'lifecycle-repository'/'lifecycle.sqlite3';before=db_rows(db);normal=files(art/'v2-repository')
    lock=art/'lifecycle-repository.init.lock'
    assert lock.exists()==existing_lock
    if existing_lock:old_lock_stat=lock.stat();assert lock.read_bytes()==b''
    read=json.loads(run(BASE,WS05_READ,art));assert db_rows(db)==before and files(art/'v2-repository')==normal
    assert lock.is_file() and not lock.is_symlink() and lock.stat().st_size==0 and lock.stat().st_nlink==1
    if existing_lock:assert lock.stat().st_ino==old_lock_stat.st_ino and lock.stat().st_dev==old_lock_stat.st_dev
    assert not (art/'communication-repository').exists() and not (art/'communication-repository.init.lock').exists()
    final=json.loads(run(BASE,WS05_CONTINUE,art));after=db_rows(db)
    for table in ('lifecycle_scenarios','lifecycle_runs','lifecycle_run_steps','lifecycle_step_results','public_calls','public_results','events'):
        assert all(row in after[table] for row in before[table]),table
    if existing_lock:
        old_files=files(art/'v2-repository');old_rows=db_rows(db);old_lifecycle=files(art/'lifecycle-repository')
        assert not (art/'communication-repository').exists() and not (art/'communication-repository.init.lock').exists()
        proof=json.loads(run(BASE,COMMUNICATION_ON,art));assert proof['status']=='OK' and proof['schema']==1
        assert files(art/'v2-repository')==old_files and db_rows(db)==old_rows and files(art/'lifecycle-repository')==old_lifecycle
    return {'source_version':seed['version'],'target_version':read['version'],'schema':5,
            'tables_preserved_before_resume':len(before),'rows_preserved_before_resume':sum(map(len,before.values())),
            'normal_files_preserved_before_resume':len(normal),'historical_receipt_replay':True,
            'resumed_report':final['resumed_report'],'rollback':final['rollback'],'init_lock_created':not existing_lock,**({'existing_init_lock_preserved':True,'communication_off_unchanged':True,'communication_on_old_repositories_unchanged':True} if existing_lock else {})}


COMMUNICATION_ON=COMMON+r'''
from x509_provisioning_lab.communication.gateway import CommunicationGateway
from x509_provisioning_lab.communication.scope import CommunicationScope
s=CommunicationGateway(n,enabled=True)
print(json.dumps(s.readiness(CommunicationScope('admin',admin=True),'lab')))
c.close()
'''

def evaluate(v030=None,ws05=None,rc2=None,v040=None,v041=None):
    with tempfile.TemporaryDirectory(prefix='x509-final-compat-') as d:
        temp=Path(d);old=baseline_source('v030',v030,temp);previous=baseline_source('ws05',ws05,temp);candidate=baseline_source('rc2',rc2,temp);released=baseline_source('v040',v040,temp);patch=baseline_source('v041',v041,temp)
        a=temp/'old030'/'artifacts';a.mkdir(parents=True)
        run(old,V030_OLD,a);v=json.loads(run(BASE,V030_NEW,a))
        b=resume_history(previous,WS05_OLD,temp,'old05')
        c=resume_history(candidate,WS05_OLD.replace("assert __version__=='0.4.0.dev5'","assert __version__=='0.4.0rc2'"),temp,'oldrc2')
        d=resume_history(released,WS05_OLD.replace("assert __version__=='0.4.0.dev5'","assert __version__=='0.4.0'"),temp,'old040')
        e=resume_history(patch,WS05_OLD.replace("assert __version__=='0.4.0.dev5'","assert __version__=='0.4.1'"),temp,'old041',existing_lock=True)
        return {'schema':'x509lab.v050-ws01-compatibility/v1','status':'PASS','baselines':BASELINES,'v030':v,'ws05':b,'rc2':c,'v040':d,'v041':e}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--v030',type=Path);p.add_argument('--ws05',type=Path);p.add_argument('--rc2',type=Path);p.add_argument('--v040',type=Path);p.add_argument('--v041',type=Path);a=p.parse_args()
    try:print(json.dumps(evaluate(a.v030,a.ws05,a.rc2,a.v040,a.v041),indent=2))
    except (OSError,ValueError,RuntimeError,AssertionError,subprocess.SubprocessError) as e:
        print(json.dumps({'status':'FAIL','error':type(e).__name__,'detail':str(e)}));sys.exit(1)
