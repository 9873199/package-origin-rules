"""Exercise the frozen pip through local inert wheel installation paths."""
import hashlib,io,json,os,pathlib,subprocess,tempfile,unittest,zipfile
ROOT=pathlib.Path(__file__).resolve().parent
PLAN=json.loads((ROOT/'evaluation-plan.json').read_text())
def wheel(payload):
 b=io.BytesIO()
 with zipfile.ZipFile(b,'w',zipfile.ZIP_STORED) as z:
  entries={'policy_probe/marker.txt':payload,'policy_probe-1.0.dist-info/METADATA':'Metadata-Version: 2.1\nName: policy-probe\nVersion: 1.0\n','policy_probe-1.0.dist-info/WHEEL':'Wheel-Version: 1.0\nGenerator: local-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
  entries['policy_probe-1.0.dist-info/RECORD']=''.join(name+',,\n' for name in [*entries,'policy_probe-1.0.dist-info/RECORD'])
  for name,value in entries.items():z.writestr(zipfile.ZipInfo(name,date_time=(2026,1,1,0,0,0)),value)
 return b.getvalue()
def scenario(label,*,legacy=False,tampered=False,local=True):
 runtime=ROOT/'contract-runtime';runtime.mkdir(exist_ok=True);d=pathlib.Path(tempfile.mkdtemp(prefix=label+'-',dir=runtime))
 good=wheel('approved fixture');actual=wheel('different fixture') if tampered else good
 approved=hashlib.sha256(good).hexdigest();actual_hash=hashlib.sha256(actual).hexdigest()
 artifact=d/'policy_probe-1.0-py3-none-any.whl';artifact.write_bytes(actual)
 policy=d/'policy.json';policy.write_text(json.dumps({'packages':{'policy-probe':{'indexes':[],'local':local,'hashes':['sha256:'+approved]}}}))
 req=d/'requirements.txt';req.write_text('policy-probe @ '+artifact.as_uri()+'#sha256='+approved+' --hash=sha256:'+actual_hash+'\n')
 args=[PLAN['environment']['python'],'-B','-m','pip','--isolated','--disable-pip-version-check','install','--no-index','--no-deps','--ignore-installed','--no-compile','--no-cache-dir','--package-source-policy',str(policy),'--target',str(d/'installed'),'-r',str(req)]
 if legacy:args+=['--use-deprecated=legacy-resolver']
 env=os.environ.copy();env.update(PYTHONPATH=str(pathlib.Path(PLAN['replay_source'])/'src'),PYTHONDONTWRITEBYTECODE='1',TEMP=str(d),TMP=str(d),TMPDIR=str(d),PIP_CONFIG_FILE=os.devnull)
 probe=subprocess.run([PLAN['environment']['python'],'-B','-c','import pip; print(pip.__file__)'],env=env,capture_output=True,text=True,timeout=20)
 assert str(pathlib.Path(PLAN['replay_source'])/'src') in probe.stdout
 q=subprocess.run(args,cwd=d,env=env,capture_output=True,timeout=40)
 marker=d/'installed/policy_probe/marker.txt';result={'label':label,'legacy':legacy,'tampered':tampered,'approved_sha256':approved,'actual_sha256':actual_hash,'returncode':q.returncode,'installed':marker.exists(),'installed_marker':marker.read_text() if marker.exists() else None,'argv':args,'cwd':str(d),'frozen_pip_import':probe.stdout.strip()}
 out=ROOT/'results';out.mkdir(exist_ok=True);tag=os.environ.get('QC_RUN','initial')+'-'+label
 (out/(tag+'.stdout')).write_bytes(q.stdout);(out/(tag+'.stderr')).write_bytes(q.stderr);(out/(tag+'.json')).write_text(json.dumps(result,indent=2));return result
class Contract(unittest.TestCase):
 def test_modern_approved_local_wheel(self):
  x=scenario('modern-approved');self.assertEqual(x['returncode'],0);self.assertEqual(x['installed_marker'],'approved fixture')
 def test_modern_rejects_policy_hash_mismatch(self):
  x=scenario('modern-tampered',tampered=True);self.assertNotEqual(x['returncode'],0);self.assertFalse(x['installed'])
 def test_legacy_approved_local_wheel(self):
  x=scenario('legacy-approved',legacy=True);self.assertEqual(x['returncode'],0);self.assertEqual(x['installed_marker'],'approved fixture')
 def test_legacy_rejects_policy_hash_mismatch(self):
  x=scenario('legacy-tampered',legacy=True,tampered=True);self.assertFalse(x['installed'],'legacy resolver installed bytes that do not match the authoritative policy hash')
 def test_local_denial_still_applies(self):
  x=scenario('local-denied',local=False);self.assertNotEqual(x['returncode'],0);self.assertFalse(x['installed'])
if __name__=='__main__':unittest.main(verbosity=2)
