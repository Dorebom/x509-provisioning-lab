"""Verify an actual, unmodified WS-04 repository including prior export audit.

Usage: python scripts/check_upgrade_ws05.py /path/to/extracted/WS04
The existing WS-03/04 compatibility oracle is reused, with additional old
private export events. This script never opens a user's operational database.
"""
import json
import sys
import tempfile
from pathlib import Path
from check_upgrade_ws04 import OLD, NEW, run, BASE

# The prior script makes one real fixture per catalog entry using the old
# implementation. Add actual authenticated private ZIP exports to that old DB.
OLD_WS04=OLD+r'''
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2.api import Access,create_app
state_path=artifacts.parent/'state.json';state=json.loads(state_path.read_text(encoding='utf-8'))
with TestClient(create_app(n,Access('U'*40),fault_mode=True)) as client:
    for item in state['old']:
        rid=item['run']['fault_run_id']
        for side in ('dut','peer'):
            response=client.post('/api/v1/fault-runs/'+rid+'/export',headers={'Authorization':'Bearer '+'U'*40},json={'side':side,'include_private_key':True})
            assert response.status_code==200, 'Old WS04 private export failed'
assert len([r for r in snapshots()['fault']['tables']['audit'] if any(isinstance(v,str) and v.startswith('export-private-') for v in r)])==48
state['snapshot']=snapshots();state_path.write_text(json.dumps(state),encoding='utf-8')
'''
# Existing audit rows are immutable, not reset. Account for the preexisting
# private export events when checking the API's paginated audit inventory.
OLD_ASSERT="audit=c.get(p+'/labs/lab/fault-audit?limit=100',headers=h).json()['items'];assert len([x for x in audit if x['action'].startswith('export-private-')])==count"
NEW_ASSERT="""audit=[];after=0
    while True:
        page=c.get(p+f'/labs/lab/fault-audit?limit=100&after={after}',headers=h).json();audit.extend(page['items'])
        after=page['next_after']
        if after is None:break
    assert len([x for x in audit if x['action'].startswith('export-private-')])==count+48"""
assert OLD_ASSERT in NEW
NEW_WS05=NEW.replace(OLD_ASSERT,NEW_ASSERT).replace("'source':'WS-03 actual source','target':'WS-04'","'source':'WS-04 actual source','target':'WS-05','old_private_export_audit_rows_retained':48")

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(__doc__)
    old=Path(sys.argv[1]).resolve()
    if old==BASE or not (old/'src/x509_provisioning_lab/fault/api.py').is_file():raise SystemExit('Supply separately extracted WS-04 source')
    with tempfile.TemporaryDirectory(prefix='x509-ws05-upgrade-') as tmp:
        artifacts=Path(tmp)/'artifacts';artifacts.mkdir()
        run(old,OLD_WS04,artifacts);print(json.dumps(json.loads(run(BASE,NEW_WS05,artifacts)),indent=2))
