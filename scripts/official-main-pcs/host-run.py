#!/usr/bin/env python3
"""One public GitHub-hosted AMD64 job. Never a local/self-hosted runner, no auth/cache/paid worker."""
import datetime,hashlib,importlib.util,json,os,pathlib,re,shutil,signal,subprocess,sys,time
import pins as p
from kernel_link import need
HERE=pathlib.Path(__file__).resolve().parent
REPO='zalatnaicsongor/w1700k-builder'
# Official OpenWrt reusable_build.yml @ pinned shared CI, lines 285–293.
# Only these installed SDK areas on a fresh, disposable GitHub-hosted job VM.
EPHEMERAL_SDKS=('/usr/local/lib/android','/usr/local/.ghcup','/usr/share/dotnet','/usr/share/swift')
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(path):
 h=hashlib.sha256()
 with pathlib.Path(path).open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def command(*a,timeout=60,cwd=None):
 return subprocess.check_output([str(x) for x in a],cwd=cwd,stderr=subprocess.PIPE,timeout=timeout,text=True).strip()
def write(path,o):
 with path.open('x') as f:json.dump(o,f,indent=2,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
def append(path,o):
 with path.open('a') as f:f.write(json.dumps(o,sort_keys=True)+'\n');f.flush()
def valid_inputs(env,event):
 fixed={'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Linux','RUNNER_ARCH':'X64','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_REPOSITORY':REPO,'GITHUB_REF':'refs/heads/'+p.TOPIC,'SOURCE_BRANCH':p.SOURCE_BRANCH,'SOURCE_SHA':p.SOURCE,'SOURCE_TREE':p.TREE,'TEST_PROFILE':'stock'}
 need(all(env.get(k)==v for k,v in fixed.items()),'not the exact selected public standard hosted job or source')
 need(event['repository']['full_name'].lower()==REPO.lower() and event['repository']['private'] is False,'not the public owner builder repo')
 need(json.loads(env.get('FEEDS_LOCK',''))==p.FEEDS,'exact locked public feeds required')
 need(re.fullmatch(r'[0-9a-f]{40}',env['GITHUB_SHA']) and re.fullmatch(r'\d+',env['GITHUB_RUN_ID']) and re.fullmatch(r'\d+',env['GITHUB_RUN_ATTEMPT']),'invalid hosted identity')
def workspace_free(work,engine_root):
 values={}
 for path in (work,engine_root):
  # df on the existing exact filesystem, not Docker layer estimates.
  row=command('df','-PB1',path).splitlines()[-1].split()
  need(len(row)>=6 and all(s.isdigit() for s in row[1:4]),'filesystem capacity unavailable')
  values[str(path)]={'total_bytes':int(row[1]),'used_bytes':int(row[2]),'available_bytes':int(row[3])}
 return {'utc':utc(),'filesystems':values,'min_available_bytes':min(x['available_bytes'] for x in values.values())}
def stop_own(name):
 q=subprocess.run(['docker','stop','--time','20',name],capture_output=True,text=True,timeout=45)
 return {'stop_rc':q.returncode,'stdout':q.stdout,'stderr':q.stderr}
def verify_image():
 raw=json.loads(command('docker','image','inspect',p.IMAGE));need(len(raw)==1,'ambiguous actual OCI image')
 x=raw[0];need(x['Id']==p.IMAGE_CONFIG and x['Architecture']=='amd64' and x['Os']=='linux' and p.IMAGE in x['RepoDigests'],'actual pinned AMD64/config/manifest identity differs')
 return {'ref':p.IMAGE,'config_digest':x['Id'],'architecture':x['Architecture'],'os':x['Os'],'actual_image_size_bytes':x['Size'],'compressed_manifest_layers_bytes':p.IMAGE_COMPRESSED_BYTES,'generating_source':p.PREBUILT_GENERATING_SOURCE,'tools_tree':p.PREBUILT_TOOLS_TREE,'toolchain_tree':p.PREBUILT_TOOLCHAIN_TREE}
def host_build():
 e=os.environ;valid_inputs(e,json.loads(pathlib.Path(e['GITHUB_EVENT_PATH']).read_bytes()))
 workspace=pathlib.Path(e['GITHUB_WORKSPACE']).resolve();need(workspace==HERE.parents[1] and command('git','rev-parse','HEAD',cwd=workspace)==e['GITHUB_SHA'],'wrong checked-out builder topic')
 raw=command('git','cat-file','-p','HEAD',cwd=workspace)
 need(re.findall(r'^parent ([a-f0-9]{40})$',raw,re.M)==[p.BUILDER_PARENT],'not sole dedicated builder topic commit')
 need(command('uname','-m')=='x86_64' and int(command('nproc'))==p.JOBS,'actual runner is not standard x64 4CPU')
 temp=pathlib.Path(e['RUNNER_TEMP']).resolve()
 owned=temp/('w17-main-pcs-'+e['GITHUB_RUN_ID']+'-'+e['GITHUB_RUN_ATTEMPT'])
 out=workspace/'official-main-pcs-result';out.mkdir(exist_ok=False)
 proof=out/'proof';proof.mkdir();(out/'image').mkdir();owned.mkdir(exist_ok=False);work=owned/'work';work.mkdir()
 for a in (str(work),str(out),str(HERE)):need(',' not in a,'invalid Docker bind argument')
 # Public-only fixed data. No runner token/SSH/secret mounts into the build container.
 write(proof/'INTENT.json',{'utc':utc(),'source':p.SOURCE,'tree':p.TREE,'public_repo':REPO,'builder_commit':e['GITHUB_SHA'],'builder_parent':p.BUILDER_PARENT,'run_id':e['GITHUB_RUN_ID'],'run_attempt':e['GITHUB_RUN_ATTEMPT'],'runner_type':'standard public github-hosted x64','make_jobs':p.JOBS,'prepull_floor_bytes':p.PREPULL_FLOOR,'postpull_floor_bytes':p.AFTER_PULL_FLOOR,'live_low_water_bytes':p.LIVE_FLOOR,'no_paid_runner':True,'no_cache_save':True,'device_access':False,'automatic_retry':False})
 name='w17-main-pcs-'+e['GITHUB_RUN_ID']+'-'+e['GITHUB_RUN_ATTEMPT'];proc=None;rc=1;error=None;stop=None;raw_result=None;disklow=False;state=None
 try:
  engine=pathlib.Path(command('docker','info','--format','{{.DockerRootDir}}')).resolve()
  need(engine==pathlib.Path('/var/lib/docker'),'unexpected hosted Docker root')
  baseline=workspace_free(work,engine);append(proof/'capacity.jsonl',{'stage':'before_cleanup',**baseline})
  # Upstream CI's exact routine disposable-runner SDK cleanup, only when needed.
  # Never touch caches, workspace files, Docker-wide objects, or any local/self-hosted machine.
  cleaned=[]
  if baseline['min_available_bytes']<p.PREPULL_FLOOR:
   empty=owned/'empty';empty.mkdir()
   for n in EPHEMERAL_SDKS:
    q=pathlib.Path(n)
    if not q.exists():cleaned.append({'path':n,'status':'absent'});continue
    need(q.is_dir() and not q.is_symlink() and q.resolve()==q,'unexpected ephemeral SDK directory')
    subprocess.run(['sudo','-n','rsync','-a','--delete',str(empty)+'/',n+'/'],check=True,timeout=300)
    cleaned.append({'path':n,'status':'official_disposable_runner_sdk_cleared'})
  write(proof/'HOST-SDK-CLEANUP.json',{'paths':cleaned,'official_shared_ci':p.SHARED_CI,'no_other_paths':True})
  before=workspace_free(work,engine);append(proof/'capacity.jsonl',{'stage':'before_pull',**before})
  need(before['min_available_bytes']>=p.PREPULL_FLOOR,'standard hosted VM actual pre-pull space below proposal floor; no build')
  with (proof/'image-pull.log').open('xb') as f:subprocess.run(['docker','pull','--platform','linux/amd64',p.IMAGE],stdout=f,stderr=subprocess.STDOUT,check=True,timeout=600)
  write(proof/'IMAGE.json',verify_image())
  after=workspace_free(work,engine);append(proof/'capacity.jsonl',{'stage':'after_pull',**after})
  need(after['min_available_bytes']>=p.AFTER_PULL_FLOOR,'standard hosted actual post-pull space below proposal floor; choose native route separately')
  # Official buildbot account owns only the two job-specific bound output/work directories.
  # No host/docker socket, secrets, privilege, PID host, inherited runner token or other volume.
  script='set -euo pipefail; id buildbot; chown buildbot:buildbot /work /forge-result /forge-result/proof /forge-result/image; exec su -s /bin/bash buildbot -c "/bin/bash /forge-input/official-main-pcs/guest-build.sh"'
  argv=['docker','run','--name',name,'--platform','linux/amd64','--user','0','--entrypoint','/bin/bash','--mount',f'type=bind,src={work},dst=/work','--mount',f'type=bind,src={out},dst=/forge-result','--mount',f'type=bind,src={HERE},dst=/forge-input/official-main-pcs,readonly',p.IMAGE,'-c',script]
  with (proof/'world-console.log').open('xb') as console:
   proc=subprocess.Popen(argv,stdout=console,stderr=subprocess.STDOUT)
   while proc.poll() is None:
    cap=workspace_free(work,engine);append(proof/'capacity.jsonl',{'stage':'running',**cap})
    if cap['min_available_bytes']<p.LIVE_FLOOR:
     disklow=True;stop=stop_own(name);proc.wait(timeout=60);break
    try:proc.wait(timeout=15)
    except subprocess.TimeoutExpired:pass
   rc=proc.returncode
  state=json.loads(command('docker','inspect','--type','container','--format','{{json .State}}',name))
  need(state['Running'] is False and state['ExitCode']==rc and state['Status']=='exited','actual normal container terminal not confirmed')
  append(proof/'capacity.jsonl',{'stage':'terminal',**workspace_free(work,engine)})
  if disklow:raise RuntimeError('live disk low-water: stopped own build once, preserve output')
  need(rc==0,'actual build/qualification failed; preserve any raw world output')
 except BaseException as ex:
  error=f'{type(ex).__name__}: {str(ex)[:500]}'
  if proc is not None and proc.poll() is None and stop is None:
   try:stop=stop_own(name);proc.wait(timeout=60);rc=proc.returncode
   except Exception as e2:stop={'error':str(e2)[:250]}
 finally:
  # The official buildbot UID differs from the disposable host runner UID. Return only this
  # job-owned public output tree to its original owner so host receipts/fallback are writable.
  if proc is not None:
   try:subprocess.run(['sudo','-n','chown','-hR',f'{os.getuid()}:{os.getgid()}',str(out)],check=True,timeout=60,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
   except Exception as ex:error=error or ('job output owner restore failed: '+str(ex)[:200])
  # If guest failed before its export trap or was interrupted, copy any ordinary raw FIT
  # directly from the exact job-owned bound output tree. No rerun or image qualification here.
  os.environ['W17_RESULT_DIR']=str(out);os.environ['W17_SOURCE_ROOT']=str(work/'openwrt')
  try:
   spec=importlib.util.spec_from_file_location('public_proof',HERE/'proof-main.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
   raw_result=mod.export_result(rc)
  except Exception as ex:
   error=error or ('raw export failure: '+str(ex)[:300])
  q=proof/'QUALIFICATION.json';qualification=json.loads(q.read_bytes()) if q.is_file() else {}
  qualified=False
  if not error and rc==0 and raw_result:
   try:
    fit=out/'image'/p.FIT
    need(qualification['status']=='OFFICIAL_MAIN_PCS_PR2_ORDINARY_TARGET_QUALIFIED_OFFLINE_NO_DEVICE' and qualification['source']==p.SOURCE and qualification['tree']==p.TREE and qualification['actual_fit']['sha256']==sha(fit) and qualification['actual_fit']['bytes']==fit.stat().st_size,'actual final qualification/source/FIT differs')
    qualified=True
   except Exception as ex:error='actual qualification incomplete: '+str(ex)[:300]
  actual={'status':'OFFICIAL_MAIN_PCS_PR2_ORDINARY_TARGET_QUALIFIED_OFFLINE_NO_DEVICE' if qualified else ('UNQUALIFIED_RAW_OUTPUT_PRESERVED_NO_RETRY' if raw_result and raw_result.get('images') else 'STOP_NO_RETRY_NO_QUALIFIED_FIT'),'finished_utc':utc(),'source':p.SOURCE,'tree':p.TREE,'guest_rc':rc,'error':error,'actual_container_exit':state and {'status':state['Status'],'exit_code':state['ExitCode'],'oom_killed':state['OOMKilled']},'low_water_stop':disklow,'own_stop':stop,'raw_export':raw_result,'qualification_sha256':sha(q) if qualified else None,'automatic_retry':False,'no_device_access':True,'no_race_prevention_or_physical_claim':True}
  write(proof/'FINAL.json',actual)
  # Normal emitted outputs and proof logs are all public selected source, paths isolated in this new job.
  files=sorted(f for f in out.rglob('*') if f.is_file() and not f.is_symlink())
  with (proof/'OUTPUT-SHA256SUMS').open('x') as f:
   for s in files:f.write(sha(s)+'  '+str(s.relative_to(out))+'\n')
  print(json.dumps({k:actual[k] for k in ('status','source','tree','guest_rc','error','qualification_sha256')},sort_keys=True))
 return 0 if qualified else 1
if __name__=='__main__':
 # Explicit hosted context guard before any operation, including cleanup/image pull.
 try:
  signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
  sys.exit(host_build())
 except Exception as exc:
  print('STOP_NO_RETRY:',type(exc).__name__,str(exc)[:500],file=sys.stderr);sys.exit(1)
