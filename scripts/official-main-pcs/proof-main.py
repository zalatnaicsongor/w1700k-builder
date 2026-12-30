#!/usr/bin/env python3
"""Public stock main W1700K normal-build evidence. No live hardware, private inputs, or rebuild."""
import datetime,hashlib,json,os,pathlib,re,shutil,subprocess,sys,tarfile,tempfile
import pins as p
from kernel_link import ELF,need,read,sha as bytes_sha,symbol_compare,objcopy_image,fit_kernel_image
from fit_contents import fit_contents
from pcs_compile import OBJECTS,command_proof,compile_lines
HERE=pathlib.Path(__file__).resolve().parent
def root():return pathlib.Path(os.environ.get('W17_SOURCE_ROOT','/work/openwrt'))
def result():return pathlib.Path(os.environ.get('W17_RESULT_DIR','/forge-result'))
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(path):
 h=hashlib.sha256()
 with pathlib.Path(path).open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def rec(path):
 path=pathlib.Path(path);need(path.is_file() and not path.is_symlink(),'ordinary evidence file not present '+str(path))
 return {'bytes':path.stat().st_size,'sha256':sha(path)}
def save(name,data):
 dst=result()/'proof'/name
 dst.parent.mkdir(parents=True,exist_ok=True)
 with dst.open('x') as f:json.dump(data,f,indent=2,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
def write_exact(src,dst):
 src=pathlib.Path(src);dst=pathlib.Path(dst)
 r=rec(src);dst.parent.mkdir(parents=True,exist_ok=True)
 if dst.exists():need(rec(dst)==r,'existing exported file differs; preserve both sources')
 else:
  with src.open('rb') as a,dst.open('xb') as b:shutil.copyfileobj(a,b,1024*1024);b.flush();os.fsync(b.fileno())
  need(rec(dst)==r,'export readback differs')
 return {'path':str(dst.relative_to(result())),**r}
def cmd(*args,cwd=None,timeout=60):
 return subprocess.check_output([str(a) for a in args],cwd=cwd,stderr=subprocess.PIPE,timeout=timeout,text=True).strip()
def git(*args,cwd=None):return cmd('git',*args,cwd=cwd or root())
def one(seq,label):
 x=list(seq);need(len(x)==1,'missing/ambiguous '+label);return x[0]
def phase(name):
 need(name in ('source','tools','configuration','download','world','qualification'),'unknown phase')
 f=result()/'proof/phases.jsonl';f.parent.mkdir(parents=True,exist_ok=True)
 with f.open('a') as q:q.write(json.dumps({'phase':name,'utc':utc()},sort_keys=True)+'\n');q.flush()
def source():
 r=root();need(git('rev-parse','HEAD')==p.SOURCE and git('rev-parse','HEAD^{tree}')==p.TREE,'public reviewed source differs')
 need(git('rev-parse','--is-shallow-repository')=='false','normal revision history is shallow')
 need(git('rev-list','--parents','-n1','HEAD').split()==[p.SOURCE,p.PARENT] and git('rev-parse',p.PARENT+'^{tree}')==p.PARENT_TREE,'sole public fork parent differs')
 need(git('rev-list','--parents','-n1',p.PARENT).split()==[p.PARENT,p.OFFICIAL_PARENT],'official main ancestor differs')
 need(git('diff','--name-status',p.PARENT,p.SOURCE).splitlines()==['A\t'+p.PATCH] and sha(r/p.PATCH)==p.PATCH_SHA,'non-PCS or altered reviewed patch')
 need(git('rev-parse','HEAD:tools')==p.PREBUILT_TOOLS_TREE and git('rev-parse','HEAD:toolchain')==p.PREBUILT_TOOLCHAIN_TREE,'prebuilt source tree compatibility differs')
 need(git('status','--porcelain','--untracked-files=no')=='','tracked source dirty')
 for name,h in [('PROFILE-SEED.config',p.PROFILE_SHA),('FEEDS-LOCK.conf',p.FEEDS_SHA),('SELECTED-POST.sha256',p.SELECTED_POST_SHA)]:
  need(sha(HERE/name)==h,'fixed public source data differs '+name)
 save('SOURCE.json',{'source':p.SOURCE,'tree':p.TREE,'parent':p.PARENT,'official_parent':p.OFFICIAL_PARENT,'sole_added_patch':p.PATCH,'patch_sha256':p.PATCH_SHA,'tools_tree':p.PREBUILT_TOOLS_TREE,'toolchain_tree':p.PREBUILT_TOOLCHAIN_TREE,'prebuilt_generating_source':p.PREBUILT_GENERATING_SOURCE,'public_only':True})
def feeds():
 need(sha(root()/'feeds.conf')==p.FEEDS_SHA,'locked feeds file differs')
 actual={n:git('rev-parse','HEAD',cwd=root()/'feeds'/n) for n in p.FEEDS}
 need(actual==p.FEEDS,'public feed checkout differs')
 save('FEEDS.json',{'feeds_sha256':p.FEEDS_SHA,'actual':actual})
def tcdir():
 t=pathlib.Path(os.environ['TOOLCHAIN_DIR'])
 need(t.is_dir() and str(t).startswith('/external-toolchain/openwrt-toolchain') and t.name.startswith('toolchain-'),'wrong prebuilt compiler path')
 return t
def tcinfo():
 t=tcdir();info=(t/'info.mk').read_text()
 cross=one(re.findall(r'^TARGET_CROSS\s*=\s*([^\s]+)\s*$',info,re.M),'toolchain TARGET_CROSS')
 need(cross=='aarch64-openwrt-linux-musl-','unexpected external ABI/toolchain prefix')
 gcc=t/'bin'/f'{cross}gcc';obj=t/'bin'/f'{cross}objcopy';ar=t/'bin'/f'{cross}ar'
 need(all(x.is_file() and os.access(x,os.X_OK) for x in (gcc,obj,ar)),'prebuilt compiler/binutils missing')
 machine=cmd(gcc,'-dumpmachine');version=cmd(gcc,'-dumpfullversion');need(machine=='aarch64-openwrt-linux-musl' and version=='15.3.0','actual public external GCC default target/version differs')
 return dict(dir=str(t),prefix=cross,info_sha256=sha(t/'info.mk'),machine=machine,gcc_version=version,gcc=str(gcc),objcopy=str(obj),ar=str(ar))
def compiler():
 x=tcinfo();x['gcc_verbose']=cmd(x['gcc'],'--version').splitlines()[0]
 bpf=pathlib.Path(p.BPF_HOST);need(bpf.is_dir() and (bpf/'.llvm-version').read_text().strip()==p.BPF_LLVM_VERSION,'exact official prebuilt host LLVM missing')
 tools=('clang','llc','llvm-dis','opt','llvm-strip')
 need(all((bpf/'bin'/t).is_file() and os.access(bpf/'bin'/t,os.X_OK) for t in tools),'official prebuilt host BPF tool absent')
 versions={t:cmd(bpf/'bin'/t,'--version').splitlines()[0] for t in tools}
 need(p.BPF_LLVM_VERSION in versions['clang'],'actual prebuilt clang version differs')
 x['public_prebuilt_host_bpf']={'prefix':p.BPF_HOST,'version':p.BPF_LLVM_VERSION,'versions':versions};save('COMPILER.json',x)
def select_profile():
 f=root()/'.config';old=f.read_text()
 # Keep actual ext-toolchain.sh selections (target name, root, prefix, libc, GCC).
 # Replace only explicit seed keys; disable every other profile, not target/toolchain internals.
 seed=(HERE/'PROFILE-SEED.config').read_text().splitlines()+['CONFIG_AUTOREMOVE=y',f'CONFIG_BPF_TOOLCHAIN_HOST_PATH="{p.BPF_HOST}"']
 keys={s.split('=',1)[0] for s in seed}
 def keep(s):
  m=re.match(r'(?:# )?(CONFIG_[^=\s]+)',s)
  return not m or (m[1] not in keys and not re.fullmatch(r'CONFIG_TARGET_airoha_an7581_DEVICE_.+',m[1]))
 f.write_text('\n'.join([s for s in old.splitlines() if keep(s)]+seed)+'\n')
def selected_config(configfile):
 lines=configfile.read_text().splitlines();s=set(lines)
 mandatory={'CONFIG_DEVEL=y','CONFIG_AUTOREMOVE=y','CONFIG_EXTERNAL_TOOLCHAIN=y','CONFIG_EXTERNAL_TOOLCHAIN_LIBC_USE_MUSL=y','CONFIG_EXTERNAL_GCC_VERSION="15.3.0"','CONFIG_BPF_TOOLCHAIN_HOST=y',f'CONFIG_BPF_TOOLCHAIN_HOST_PATH="{p.BPF_HOST}"','CONFIG_TARGET_airoha=y','CONFIG_TARGET_airoha_an7581=y','CONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi=y','CONFIG_TARGET_ROOTFS_SQUASHFS=y','CONFIG_PACKAGE_airoha-en7581-npu-firmware=y','CONFIG_PACKAGE_airoha-en7581-mt7996-npu-firmware=y'}
 mandatory|={f'CONFIG_PACKAGE_{name}=y' for name in p.REQUIRED_PROFILE_PACKAGES}
 need(mandatory<=s,'actual normal defconfig missing '+','.join(sorted(mandatory-s)))
 need([l for l in lines if re.fullmatch(r'CONFIG_TARGET_airoha_an7581_DEVICE_.+=y',l)]==['CONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi=y'],'not sole target profile')
 need('CONFIG_TARGET_MULTI_PROFILE=y' not in s and 'CONFIG_TARGET_ALL_PROFILES=y' not in s and 'CONFIG_CCACHE=y' not in s,'unexpected multiple boards or cache')
 return {'mandatory':sorted(mandatory),'sole_profile':p.DEVICE,'external_toolchain':True}
def config():
 f=root()/'.config';x=selected_config(f);x['resolved_config']=write_exact(f,result()/'proof/resolved.config');save('CONFIG.json',x)
def downloaded():
 d=root()/'dl';k=d/('linux-'+p.KERNEL+'.tar.xz');fw=d/'linux-firmware-20261124.tar.xz'
 need(sha(k)==p.KERNEL_TAR_SHA and sha(fw)==p.FIRMWARE_SHA,'actual kernel or stock firmware archive pin differs')
 mt=one((f for f in d.glob('mt76-*') if f.is_file() and sha(f)==p.MT76_SHA),'actual pinned mt76 source archive')
 save('DOWNLOADS.json',{'kernel':{'name':k.name,**rec(k)},'linux_firmware':{'name':fw.name,**rec(fw)},'mt76':{'name':mt.name,**rec(mt)}})
def export_result(code):
 out=result();rid=out/'proof/RAW-EXPORT.json';target=root()/'bin/targets/airoha/an7581'
 # Existing raw build output always saved first; no additional build/retry/qualification.
 if rid.exists():
  v=json.loads(rid.read_bytes())
  for r in v['images']+v['normal_output_metadata']:
   q=out/r['path'];need(rec(q)=={'bytes':r['bytes'],'sha256':r['sha256']},'preserved raw artifact changed')
  return v
 images=[];meta=[]
 if target.is_dir():
  for f in sorted(target.glob('*gemtek_w1700k-ubi*.itb')):
   if f.is_file() and not f.is_symlink():images.append(write_exact(f,out/'image'/f.name))
  for n in (p.MANIFEST,'config.buildinfo','feeds.buildinfo','version.buildinfo','profiles.json','sha256sums','packages/Packages.manifest'):
   f=target/n
   if f.is_file() and not f.is_symlink():meta.append(write_exact(f,out/'proof/normal-output'/n))
 v={'status':'ACTUAL_RAW_OUTPUT_PRESERVED_UNQUALIFIED' if images else 'NO_RAW_W1700K_FIT_PRESENT','utc':utc(),'world_or_exit_rc':code,'images':images,'normal_output_metadata':meta,'qualification_not_assumed':True}
 save('RAW-EXPORT.json',v);return v
def kernel_abi(txt,vermagic,stage):
 m=re.findall(r'^kernel(?:\s+-)?\s+(6\.18\.71~[a-f0-9]{32}-r[0-9]+)\s*$',txt,re.M)
 v=one(m,'actual target kernel package ABI')
 need(vermagic.strip()==v.split('~')[1].split('-r')[0] and stage.strip()==v,'actual kernel ABI source/package evidence differs')
 return v
def firmware_members(tarpath):
 wanted={n:f'linux-firmware-20261124/airoha/{n}' for n in p.FIRMWARE_FILES};data={}
 with tarfile.open(tarpath,'r|xz') as t:
  for m in t:
   if m.name in wanted.values():
    n=pathlib.PurePosixPath(m.name).name;need(m.isfile() and 0<m.size<32*1024*1024 and n not in data,'unexpected firmware source tar member')
    data[n]=t.extractfile(m).read()
 need(set(data)==set(wanted),'stock NPU members missing from pinned public archive')
 return data
def rom_proof(fit,hostbin,manifest):
 # Only selected normal stock firmware and release metadata, never unpack an entire ROM.
 payload,records=fit_contents(fit)
 with tempfile.TemporaryDirectory() as td:
  s=pathlib.Path(td)/'rootfs.squashfs';s.write_bytes(payload['rootfs-1'])
  uns=hostbin/'unsquashfs4';need(uns.is_file() and os.access(uns,os.X_OK),'actual squashfs tool missing')
  def cat(name):
   return subprocess.check_output([str(uns),'-cat',str(s),name],stderr=subprocess.PIPE,timeout=60)
  release=cat('etc/openwrt_release').decode()
  match=re.search(r"^DISTRIB_REVISION=['\"]?([^'\"]+)['\"]?$",release,re.M)
  need(match and p.SOURCE[:8] in match[1] and re.search(r"^DISTRIB_TARGET=['\"]?airoha/an7581['\"]?$",release,re.M),'actual ROM release target/revision differs')
  src=firmware_members(root()/'dl/linux-firmware-20261124.tar.xz');fw={}
  for n,b in src.items():
   try:actual=cat('lib/firmware/airoha/'+n);actualpath='lib/firmware/airoha/'+n
   except subprocess.CalledProcessError:
    actualpath='usr/lib/firmware/airoha/'+n;actual=cat(actualpath)
   need(actual==b,'actual stock NPU firmware differs from pinned public source '+n)
   fw[n]={'sha256':bytes_sha(actual),'bytes':len(actual),'actual_rom_path':actualpath,'matches_pinned_public_archive':True}
  for name in ('airoha-en7581-npu-firmware','airoha-en7581-mt7996-npu-firmware'):
   need(re.search(r'^'+re.escape(name)+r'(?:\s+-)?\s+20261124-r7\s*$',manifest,re.M),'actual package manifest missing stock firmware '+name)
  phy={}
  for name in p.REQUIRED_PHY_PACKAGES:
   need(re.search(r'^'+re.escape(name)+r'(?:\s+-)?\s+\S+\s*$',manifest,re.M),'actual package manifest missing required Realtek component '+name)
  for rel in ('modules/'+p.KERNEL+'/realtek.ko','firmware/rtl8261n.bin','firmware/rtl8264b.bin','firmware/rtl_nic/rtl8261c.bin'):
   try:actual=cat('lib/'+rel);actualpath='lib/'+rel
   except subprocess.CalledProcessError:
    actualpath='usr/lib/'+rel;actual=cat(actualpath)
   need(0<len(actual)<32*1024*1024,'actual ROM Realtek component empty or oversized '+rel)
   if rel.endswith('.ko'):
    need(actual[:6]==b'\x7fELF\x02\x01' and actual[16:20]==b'\x01\x00\xb7\x00','actual ROM Realtek module is not ARM64 ET_REL')
   phy[rel]={'sha256':bytes_sha(actual),'bytes':len(actual),'actual_rom_path':actualpath}
  autoload=cat('etc/modules.d/18-phy-realtek');need(autoload.split()==[b'realtek'],'actual ROM Realtek early autoload entry missing')
  phy['autoload']={'sha256':bytes_sha(autoload),'bytes':len(autoload),'actual_rom_path':'etc/modules.d/18-phy-realtek'}
  metadata=pathlib.Path(td)/'fwtool.json';cmd(hostbin/'fwtool','-i',metadata,fit)
  mj=json.loads(metadata.read_bytes());devs=mj.get('supported_devices',[])+mj.get('new_supported_devices',[])
  need(p.BOARD in devs and str(mj.get('compat_version'))=='2.0','actual W1700K FIT board/compat metadata differs')
  ver=mj['version'];need(ver.get('target')==p.TARGET and p.SOURCE[:8] in ver.get('revision',''),'actual FIT revision/target differs')
  write_exact(metadata,result()/'proof/fwtool.json')
  return payload,{'payloads':records,'rom_revision':match[1].strip(),'metadata_revision':ver['revision'],'actual_stock_npu':fw,'actual_realtek_phy':phy,'board':p.BOARD,'compat_version':'2.0'}
def final():
 r=root();out=result();raw=json.loads((out/'proof/RAW-EXPORT.json').read_bytes());need(raw['world_or_exit_rc']==0,'normal build did not return success')
 fit=out/'image'/p.FIT;need(fit.is_file(),'actual raw sysupgrade not exported before qualification')
 target=out/'proof/normal-output';manifest=(target/p.MANIFEST).read_text()
 n=one(r.glob('build_dir/target-*/linux-airoha_an7581/linux-'+p.KERNEL),'actual prepared .71 kernel')
 stage=one(r.glob('staging_dir/target-*/kernel.version'),'actual kernel ABI staging file')
 cfg=n/'.config';need(set(p.BUILTINS)<=set(cfg.read_text().splitlines()),'main expected PCS/FE/NPU/DSA/clock built-in topology differs')
 need('CONFIG_REALTEK_PHY=m' in cfg.read_text().splitlines(),'normal Realtek PHY module missing from actual kernel config')
 abi=kernel_abi(manifest,(n/'.vermagic').read_text(),stage.read_text());write_exact(cfg,out/'proof/compiled-kernel.config')
 post=(HERE/'SELECTED-POST.sha256').read_text();need(sha(HERE/'SELECTED-POST.sha256')==p.SELECTED_POST_SHA,'selected public source manifest differs')
 selected={}
 for line in post.splitlines():
  h,path=line.split('  ',1);q=n/path;need(sha(q)==h,'actual prepared selected PCS source differs '+path);selected[path]=rec(q)
 tc=tcinfo();objcopy=pathlib.Path(tc['objcopy']);ar=pathlib.Path(tc['ar'])
 arch=n/'drivers/net/pcs/airoha/built-in.a';members=cmd(ar,'t',arch,cwd=n).splitlines()
 compiled={}
 log=out/'proof/build-logs/target/linux/compile.txt'
 # Normal OpenWrt quiet Kbuild need not print CC lines. Preserve actual rows,
 # but retain all mandatory selected object, saved command and linked checks.
 rows=compile_lines(log.read_text(errors='replace'),required=False)
 for ob in OBJECTS:
  f=n/ob;name=pathlib.Path(ob).name;need(sum(pathlib.PurePosixPath(m).name==name for m in members)==1,'actual built-in archive member absent/ambiguous '+ob)
  cc=f.parent/('.'+f.name+'.cmd')
  # Non-hidden artifact names preserve original bytes even on later proof failure.
  compiled[ob]={'object':write_exact(f,out/'proof/kbuild'/f.name),'cmd':write_exact(cc,out/'proof/kbuild'/cc.name.lstrip('.')),'actual_compile_log_lines':rows[ob]}
 for ob in OBJECTS:
  cc=(n/ob).parent/('.'+pathlib.Path(ob).name+'.cmd')
  compiled[ob].update(command_proof(read(cc,8*1024*1024),ob))
 # Probe and release callback are address-taken; inline hold path is proven by actual probe object, not required as an emitted symbol.
 symbols=[]
 for ob,names in ((OBJECTS[0],('airoha_pcs_probe','airoha_pcs_release_probe_mac_reset','airoha_pcs_pre_config')),(OBJECTS[1],('an7581_pcs_bringup',))):
  for name in names:symbols.append(symbol_compare(n/ob,n/'vmlinux',name))
 image=n/'arch/arm64/boot/Image';link=objcopy_image(objcopy,n/'vmlinux',image);fitlink=fit_kernel_image(fit,image)
 host=r/'staging_dir/host/bin';payload,rom=rom_proof(fit,host,manifest)
 dtb=n.parent/'image-an7581-w1700k-ubi.dtb';need(payload['fdt-1']==dtb.read_bytes(),'actual prepared DTB differs from FIT fdt')
 sums=(target/'sha256sums').read_text();matches=[m.group(1) for m in re.finditer(r'^([0-9a-f]{64})\s+\*?'+re.escape(p.FIT)+r'\s*$',sums,re.M)]
 need(matches==[sha(fit)],'actual normal output SHA manifest differs')
 save('QUALIFICATION.json',{'status':'OFFICIAL_MAIN_PCS_PR2_ORDINARY_TARGET_QUALIFIED_OFFLINE_NO_DEVICE','source':p.SOURCE,'tree':p.TREE,'kernel_abi':abi,'kernel_config':rec(cfg),'prepared_pcs':selected,'selected_object_compile':compiled,'built_in_archive':rec(arch),'built_in_members':members,'linked_symbols':symbols,'kernel_image_link':link,'fit_kernel_link':fitlink,'actual_dtb':rec(dtb),'actual_fit':rec(fit),'stock_rom':rom,'normal_package_manifest':rec(target/p.MANIFEST),'no_device_access':True,'no_race_prevention_or_physical_claim':True})
def main():
 need(len(sys.argv)>=2,'missing proof command');m=sys.argv[1]
 if m=='phase':phase(sys.argv[2])
 elif m=='source':source()
 elif m=='feeds':feeds()
 elif m=='compiler':compiler()
 elif m=='select-profile':select_profile()
 elif m=='config':config()
 elif m=='downloaded':downloaded()
 elif m=='export':export_result(int(sys.argv[2]))
 elif m=='final':final()
 else:raise RuntimeError('unknown proof command')
if __name__=='__main__':main()
