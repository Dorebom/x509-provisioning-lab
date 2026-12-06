"""Fail closed unless all four strict candidate jobs agree on archive identity."""
import json
import re
import sys
from pathlib import Path
EXPECTED={(os,py):f'x509lab-ws06-rc2-{os}-py{py}' for os in ('ubuntu-latest','windows-latest') for py in ('3.11','3.13')}
LINKS={'test_symlink_and_hardlink_refused','test_T19_paths_and_no_secret_export','test_25_symlink_key_rejected'}
JUNCTIONS={'test_windows_fault_junction_reserved','test_H12_real_windows_junction_rejected'}
def check(base):
    identities=[]
    for (os,py),folder in EXPECTED.items():
        r=json.loads((base/folder/'integration-ci.json').read_text(encoding='utf-8'))
        if not (r['work_package']=='WS-06' and r['revision']=='RC2' and r['status']=='PASS' and not r['errors'] and r['require_real_symlinks'] is True and r['python'].startswith(py+'.') and r['platform'].startswith('Windows' if os.startswith('windows') else 'Linux')):
            raise ValueError('Invalid job evidence: '+folder)
        if not (r['tests']['total']>=283 and set(r['tests']['skipped'])==(set() if os.startswith('windows') else JUNCTIONS) and r['link_checks']==dict.fromkeys(LINKS,'file_symlink') and all(r['checks'][k]['exit_code']==0 for k in ('openssl','tests','package','archive-validation'))):
            raise ValueError('Test evidence incomplete: '+folder)
        a=r['archive_identity']
        required={'archive','archive_bytes','archive_sha256','manifest_sha256','file_count','archive_format','version','review_status'}
        if (set(a)!=required or a['version']!='0.3.0' or a['archive_format']!='canonical-stored-v1' or a['review_status']!='RELEASE_CANDIDATE'
                or a['archive']!='x509-provisioning-lab_v0.3.0_RC2_SOURCE.zip'
                or any(not isinstance(a[k],str) or not re.fullmatch(r'[0-9a-f]{64}',a[k]) for k in ('archive_sha256','manifest_sha256'))
                or type(a['archive_bytes']) is not int or a['archive_bytes']<=0
                or type(a['file_count']) is not int or a['file_count']<119):
            raise ValueError('Wrong or incomplete archive identity: '+folder)
        identities.append(a)
    if any(a!=identities[0] for a in identities[1:]):raise ValueError('Cross-environment archive mismatch')
    return {'status':'PASS','jobs':len(identities),'archive_identity':identities[0]}
if __name__=='__main__':
    try: print(json.dumps(check(Path(sys.argv[1])),indent=2))
    except (OSError,ValueError,KeyError,TypeError,IndexError) as e:
        print(json.dumps({'status':'FAIL','detail':str(e)}));sys.exit(1)
