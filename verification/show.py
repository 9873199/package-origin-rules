import json,os,unittest,pathlib
os.environ['QC_RUN']='recording'
from contract_checks import Contract
cases=[('test_modern_approved_local_wheel','Approved wheel, current resolver'),('test_modern_rejects_policy_hash_mismatch','Hash mismatch, current resolver'),('test_legacy_approved_local_wheel','Approved wheel, legacy resolver'),('test_legacy_rejects_policy_hash_mismatch','Hash mismatch, legacy resolver'),('test_local_denial_still_applies','Disallowed local artifact')]
print('Package origin policy checks\nLocal inert wheels; no package server or build hooks.\n')
passed=0
for name,label in cases:
 result=unittest.TestResult();Contract(name).run(result);ok=result.wasSuccessful();passed+=int(ok);print(('PASS  ' if ok else 'FAIL  ')+label,flush=True)
x=json.loads((pathlib.Path(__file__).parent/'results/recording-legacy-tampered.json').read_text())
print('\nPolicy hash matches actual bytes:',x['approved_sha256']==x['actual_sha256'])
print('Legacy resolver installed package:',x['installed'])
print('Passed:',passed,' Failed:',len(cases)-passed)
raise SystemExit(0 if passed==len(cases) else 1)
