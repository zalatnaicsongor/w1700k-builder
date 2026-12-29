#!/usr/bin/env python3
"""Measure a standalone public W1700K baseline/candidate from two ordinary worlds."""
import base64, hashlib, json, os, re, shutil, struct, subprocess, sys, zlib
from pathlib import Path, PurePosixPath
import kernel_link as kl
import pcs_compile as pc
import rom_content as rom
from pins import *

B=Path('/bld/openwrt')
R=Path('/tmp/pcs-pair-run')
O=Path('/tmp/pcs-pair-out')
HERE=Path(__file__).parent
IMAGE_DIR=B/'bin/targets/airoha/an7581'
FIRMWARE={'7068a987bb95e89129a69de10d598f234a4400023eb23aacc8eb377e5f0fe0ea','6fd9506e399ebb309801ac2ecc74d3e10fa66731afc828c76fde8a67b2153f49'}
MODULE_SPEC={
 'kmod-airoha-eth':('kernel','drivers/net/ethernet/airoha/airoha-eth.ko'),
 'kmod-airoha-npu':('kernel','drivers/net/ethernet/airoha/airoha_npu.ko'),
 'kmod-cfg80211':('wireless','net/wireless/cfg80211.ko','compat/compat.ko'),
 'kmod-mac80211':('wireless','net/mac80211/mac80211.ko'),
 'kmod-mt76-core':('mt76','mt76.ko'),
 'kmod-mt76-connac':('mt76','mt76-connac-lib.ko'),
 'kmod-mt7996e':('mt76','mt7996/mt7996e.ko'),
}
BUILTIN_SIGS={
 pc.PCS:('airoha_pcs_pre_config','airoha_pcs_probe'),
 pc.AN:('an7581_pcs_alloc_regmap_fields','an7581_pcs_rxlock_workaround')
}
ROLE={'baseline':(BASE,BASE_TREE,'ubi2'),'candidate':(CANDIDATE,CANDIDATE_TREE,SOURCE_TOPIC)}
SHA256=re.compile(r'[0-9a-f]{64}')

def read(p):
    need(p.is_file() and not p.is_symlink(),'missing regular evidence file: '+p.name)
    return p.read_bytes()
def sha(p):
    need(p.is_file() and not p.is_symlink(),'missing regular evidence file: '+p.name)
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def js(p,x):
    p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def compact(p,x):
    p.write_text(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n')
def run(*a,timeout=60):
    return subprocess.check_output([str(x) for x in a],text=True,stderr=subprocess.PIPE,timeout=timeout)
def one(paths,label):
    arr=list(paths);need(len(arr)==1,'missing or ambiguous '+label);return arr[0]
def git(*a): return run('git','-C',B,*a).strip()
def config(path):
    d={}
    for line in path.read_text().splitlines():
        m=re.fullmatch(r'(CONFIG_\S+?)=(.*)',line);n=re.fullmatch(r'# (CONFIG_\S+) is not set',line)
        if m or n:
            key=(m or n)[1];need(key not in d,'duplicate selected config');d[key]=m[2] if m else 'n'
    need(d,'empty selected config')
    return d
def feed_check():
    need(json.loads(read(Path('/tmp/feeds-lock.json')))==FEEDS,'unexpected feed lock')
    for n,h in FEEDS.items():need(run('git','-C',B/'feeds'/n,'rev-parse','HEAD').strip()==h,'feed checkout changed: '+n)
    return FEEDS
def resources(floor=0):
    # All actual filesystems (container writable layer and public bind caches).
    mounts={p:shutil.disk_usage(p).free for p in ('/bld/openwrt','/bld/openwrt_bin','/stcache','/tmp')}
    need(min(mounts.values())>=floor,'insufficient actual build headroom')
    return {'free_bytes':mounts,'cpu':os.cpu_count(),'cgroup_cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip() if Path('/sys/fs/cgroup/cpu.max').exists() else None,'memory_total_kib':int(re.search(r'^MemTotal:\s+(\d+)',Path('/proc/meminfo').read_text(),re.M)[1])}
def preflight():
    need(git('rev-parse','HEAD')==BASE and git('rev-parse','HEAD^{tree}')==BASE_TREE and git('show','-s','--format=%ct',BASE)==str(EPOCH),'wrong baseline source/normal epoch')
    need(config(B/'.config').get('CONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi')=='y','wrong target device')
    feed_check()
    need(not (B/'private-key.pem').exists() and not (B/'public-key.pem').exists(),'unexpected preexisting signing key in fresh proof tree')
    js(R/'resources-start.json',resources(76*1024**3))
def transition():
    need(git('rev-parse','HEAD')==CANDIDATE and git('rev-parse','HEAD^{tree}')==CANDIDATE_TREE,'wrong candidate')
    need(config(B/'.config')==config(R/'config.before'),'normalized selected profile changed before candidate world')
    feed_check()
    old=json.loads(read(O/'baseline/PROOF.json'))
    need(sha(B/'public-key.pem')==old['public_key_sha256'],'ordinary public signing key changed at source transition')
    # Preserve the baseline actual image; no deleting baseline or reusing its
    # output as candidate. Resource floor for warmed second world is 5 GiB
    # hard minimum; low space terminates rather than purging unrelated data.
    js(R/'resources-transition.json',resources(5*1024**3))
def source_files(root,subdirs,explicit=()):
    out={}
    for sub in subdirs:
        d=root/sub;need(d.is_dir(),'missing selected source directory: '+str(sub))
        for p in sorted(d.rglob('*')):
            if not p.is_file() or p.is_symlink() or p.name.startswith('.') or p.name.endswith('.mod.c'):
                continue
            if p.suffix not in ('.c','.h','.S') and p.name not in ('Makefile','Kconfig','Kbuild'):continue
            key=str(p.relative_to(root));need(key not in out,'overlapping selected source directories')
            out[key]=sha(p)
    for name in explicit:
        p=root/name;out[name]=sha(p)
    need(out,'empty actual prepared source inventory')
    return out

def symbol_tables(k):
    paths={'kernel':k/'Module.symvers','wireless':k.parent/'symvers/mac80211.regular.symvers','mt76':k.parent/'symvers/mt76.symvers'}
    exports=set();hashes={}
    for role,p in paths.items():
        data=read(p).decode();rows=[l.split() for l in data.splitlines() if l.strip()]
        need(rows and all(len(x)>=4 and re.fullmatch(r'0x[0-9a-fA-F]+',x[0]) for x in rows),'bad actual Module.symvers format '+role)
        hashes[role]=sha(p);exports.update(x[1] for x in rows)
    return hashes,exports

def elf_imports(path,exports):
    e=kl.ELF(path);need(e.etype==1,'not actual AArch64 ET_REL module')
    mi=run('readelf','-p','.modinfo',path)
    vermagic=re.findall(r'\bvermagic=([^\n]+)',mi)
    need(len(vermagic)==1 and 'aarch64' in vermagic[0],'invalid native module vermagic')
    syms=run('readelf','-Ws',path)
    strong,weak=set(),set()
    for line in syms.splitlines():
        f=line.split()
        if len(f)>=8 and f[0].endswith(':') and f[6]=='UND':
            if f[4]=='GLOBAL':strong.add(f[7])
            elif f[4]=='WEAK':weak.add(f[7])
    need(not strong-exports,'module imports not resolved by actual kernel/wireless/mt76 exports: '+path.name)
    return {'vermagic':vermagic[0].strip(),'strong_imports':sorted(strong),'weak_imports':sorted(weak)}

def fit_contents(fit):
    # Same standard FDT structure as kernel_link.fit_blob_kernel and ordinary
    # release verifier. Check every referenced payload and FIT checksum.
    data=read(fit);need(40<=len(data)<=32*1024**2,'FIT artifact over budget')
    magic,total,off,strings,_,ver,_,_,ssize,sz=struct.unpack_from('>10I',data)
    need(magic==0xd00dfeed and ver==17 and total<=len(data) and off+sz<=total and strings+ssize<=total,'FIT header bounds')
    i,nodes,stack=off,{},[]
    while i<off+sz:
        tag=struct.unpack_from('>I',data,i)[0];i+=4
        if tag==1:
            end=data.index(b'\0',i,off+sz);stack.append(data[i:end].decode());i=(end+4)&~3
            key='/'.join(stack);need(key not in nodes,'duplicate FIT node');nodes[key]={}
        elif tag==2:need(stack,'invalid FIT close');stack.pop()
        elif tag==3:
            need(i+8<=off+sz and stack,'FIT property bounds');length,n=struct.unpack_from('>II',data,i);i+=8
            need(n<ssize and i+length<=off+sz,'FIT property length bounds')
            name=data[strings+n:data.index(b'\0',strings+n,strings+ssize)].decode()
            props=nodes['/'.join(stack)];need(name not in props,'duplicate FIT property');props[name]=data[i:i+length];i=(i+length+3)&~3
        elif tag==4:continue
        elif tag==9:break
        else: raise RuntimeError('invalid FIT token')
    payload,records,ranges={},{},[]
    for name in ('kernel-1','fdt-1','rootfs-1'):
        ns='/images/'+name;props=nodes[ns]
        pos=int.from_bytes(props['data-position'],'big');length=int.from_bytes(props['data-size'],'big')
        need(pos>=total and 0<length<=len(data)-pos and not any(max(pos,x)<min(pos+length,y) for x,y in ranges),'FIT external payload bounds/overlap')
        ranges.append((pos,pos+length));p=data[pos:pos+length];h=set()
        for path,fields in nodes.items():
            if path.startswith(ns+'/hash-'):
                alg=fields['algo'].rstrip(b'\0').decode()
                need(alg in ('crc32','sha1','sha256','sha384','sha512'),'unknown FIT hash algorithm')
                calc=(zlib.crc32(p)&0xffffffff).to_bytes(4,'big') if alg=='crc32' else hashlib.new(alg,p).digest()
                need(calc==fields['value'],'actual FIT payload checksum differs');h.add(alg)
        need({'crc32','sha1'}<=h,'missing expected FIT checksum')
        payload[name]=p;records[name]={'sha256':hashlib.sha256(p).hexdigest(),'bytes':length,'fit_hashes':sorted(h)}
    cfg=nodes['/configurations/config-1']
    need(nodes['/configurations']['default'].rstrip(b'\0')==b'config-1' and cfg['kernel'].rstrip(b'\0')==b'kernel-1' and cfg['fdt'].rstrip(b'\0')==b'fdt-1' and cfg['loadables'].rstrip(b'\0')==b'rootfs-1','invalid actual board FIT configuration')
    return payload,records

def apk_file(package,version):
    need(re.fullmatch(r'[A-Za-z0-9_.+~-]+',package) and re.fullmatch(r'[A-Za-z0-9_.+:~-]+',version),'invalid APK identity')
    paths=[p for p in (B/'bin').glob('**/'+package+'-'+version+'.apk') if p.is_file() and not p.is_symlink()]
    # OpenWrt may create symlink indices; only actual regular package files.
    uniq={p.resolve():p for p in paths}
    return one(uniq.values(),'actual package file '+package)
def apk_identity(apk,dump,header,pkg,version):
    need(rom.adb_value(dump,'name')==pkg and rom.adb_value(dump,'version')==version and rom.adb_value(dump,'arch')==header[b'A'].decode(),'APK control identity differs from actual installed DB: '+pkg)
    need(header[b'P']==pkg.encode() and header[b'V']==version.encode() and header[b'C'].startswith(b'Q1') and base64.b64decode(header[b'C'][2:],validate=True)==rom.apk_control_digest(apk),'actual APK control block disagrees with installed identity: '+pkg)
    need(int(header[b'S'])==apk.stat().st_size and int(header[b'I'])==int(rom.adb_value(dump,'installed-size')),'actual package extent differs from installed DB: '+pkg)
def module_capture(k,wt,mt,records,special,manifest,out,workspace):
    hashes,exports=symbol_tables(k);apktool=B/'staging_dir/host/bin/apk';kmver=k.name.removeprefix('linux-')
    db=rom.package_db(special[rom.DB]);result={}
    for pkg,(kind,*names) in MODULE_SPEC.items():
        root={'kernel':k,'wireless':wt,'mt76':mt}[kind]
        need(pkg in manifest and pkg in db,'required ordinary module package absent: '+pkg)
        header,_,_=rom.record_shape(db[pkg])
        p=apk_file(pkg,manifest[pkg]);dump=run(apktool,'adbdump',p,timeout=90)
        d=workspace/(pkg+'.adb.txt');d.write_text(dump)
        apk_identity(p,d,header,pkg,manifest[pkg])
        # APK contents cryptographically bound by ADB stored file hash and
        # exact control block identity, checked against actual FIT ROM member.
        members=re.findall(r'^      - name: (\S+\.ko)\n((?:        .*\n)+)',dump,re.M)
        need({x[0] for x in members}=={Path(x).name for x in names} and len(members)==len(names),'actual APK module member set differs: '+pkg)
        package_root=k.parent/'packages' if kind=='kernel' else root
        for rel in names:
            linked=root/rel;name=linked.name
            raw=package_root/'.pkgdir'/pkg/'lib/modules'/kmver/name
            idir=package_root/'ipkg-aarch64_cortex-a53'/pkg/'lib/modules'/kmver/name
            path='/lib/modules/'+kmver+'/'+name
            field=one((f for n,f in members if n==name),'actual APK module member '+name)
            digest=re.search(r'^        hash: ([0-9a-f]{64})$',field,re.M)
            need(digest is not None and sha(linked)==sha(raw) and sha(idir)==digest[1]==records[path]['sha256'],'actual link/raw/strip/APK/ROM mismatch: '+name)
            raw_elf=elf_imports(linked,exports);strip_elf=elf_imports(idir,exports)
            need(raw_elf==strip_elf,'actual linked/stripped ELF imports or vermagic differ: '+name)
            result[name]={'package':pkg,'package_version':manifest[pkg],'linked_sha256':sha(linked),'raw_pkgdir_sha256':sha(raw),'stripped_idir_sha256':sha(idir),'rom_sha256':records[path]['sha256'],'actual_apk_sha256':sha(p),'actual_apk_control_block_sha256_prefix160':rom.apk_control_digest(p).hex(),'actual_elf':raw_elf}
    need(len(result)==8,'actual eight selected module proof missing')
    return result,hashes

def compile_capture(k,role,output):
    log=R/(role+'.log');digest=hashlib.sha256();lines={obj:[] for obj in pc.OBJECTS}
    pats={obj:re.compile(rb'\s*CC\s+'+re.escape(obj.encode())+rb'\s*') for obj in pc.OBJECTS}
    with log.open('rb') as f:
        for i,line in enumerate(f,1):
            digest.update(line)
            for obj,pat in pats.items():
                if pat.fullmatch(line):lines[obj].append(i)
    need(all(lines.values()),'actual normal Kbuild CC actions missing')
    report={}
    for obj in pc.OBJECTS:
        p=k/obj;cmd=p.with_name('.'+p.name+'.cmd')
        raw=pc.read(cmd,1024*1024)
        # Raw public Kbuild command evidence is confined to the fixed hosted
        # runner's public generated source/build directories. Never export
        # environment dumps or raw signing-key/credential/network material.
        need(not re.search(rb'(?i)private[-_]?key|gh[pousr]_[a-z0-9]{20,}|github_pat_|authorization:|bearer\s+|://[^\s]+@|/Users/|/root/\.ssh|/home/runner/\.(?:ssh|config)|(?:TOKEN|PASSWORD|SECRET)\s*=',raw),'unexpected sensitive field in generated Kbuild command')
        elf=kl.ELF(p);need(elf.etype==1,'wrong selected object type')
        rec=pc.command_proof(raw,obj)
        shutil.copyfile(p,output/p.name);(output/cmd.name).write_bytes(raw)
        report[obj]={**rec,'cc_log_line_numbers':lines[obj],'sha256':sha(p),'source_sha256':sha(k/(obj[:-1]+'c')),'header_sha256':sha(k/pc.HEADER),'cmd_sha256':sha(cmd)}
        need(sha(output/p.name)==report[obj]['sha256'],'copied PCS object hash differs')
    return {'actual_log_sha256':digest.hexdigest(),'objects':report}
def toolchain(toolroot):
    d={}
    for name in ('gcc','ld','ar','objcopy','strip','readelf'):
        p=one(toolroot.glob('aarch64-openwrt-linux-musl-'+name),'selected target tool '+name)
        actual=p.resolve();need(actual.is_file(),'actual target tool missing');d[name]=sha(actual)
    apk=(B/'staging_dir/host/bin/apk').resolve();d['host_apk']=sha(apk)
    return d
def capture(role):
    commit,tree,branch=ROLE[role];revision='git-'+commit[:12]
    need(git('rev-parse','HEAD')==commit and git('rev-parse','HEAD^{tree}')==tree and not git('status','--porcelain','--untracked-files=no'),'actual source changed')
    need(config(B/'.config')==config(R/'config.before'),'actual selected config changed')
    feed_check()
    p=one(B.glob('build_dir/target-*/linux-airoha_an7581/linux-*/vmlinux'),'actual linked kernel').parent
    t=one(p.parent.glob('mt76-*/mt7996/mac.c'),'selected mt76 source').parents[1]
    w=one(p.parent.glob('mac80211-regular/backports-*/net/wireless/core.c'),'selected mac80211 backports').parents[2]
    selected={'kernel':source_files(p,('drivers/net/pcs/airoha','drivers/net/ethernet/airoha'),('drivers/clk/clk-en7523.c','include/linux/if_bridge.h','include/linux/netdevice.h','net/bridge/br_fdb.c','net/bridge/br_input.c')),
              'mt76':source_files(t,('.',)),
              'wireless':source_files(w,('include/net','net/mac80211','net/wireless','compat'))}
    need(all(selected['kernel'].get(n)==h for n,h in PREPARED[role].items()),'actual exact prepared PCS bytes differ')
    cfg=config(p/'.config')
    need(all(cfg.get(x)==y for x,y in {'CONFIG_PCS_AIROHA':'y','CONFIG_PCS_AIROHA_AN7581':'y','CONFIG_NET_AIROHA':'m','CONFIG_NET_AIROHA_NPU':'m','CONFIG_LTO_NONE':'y'}.items()),'actual builtin/module/LTO config differs')
    stamps=[f.name for f in p.glob('.prepared_*') if f.is_file() and re.fullmatch(r'\.prepared_[a-f0-9]+',f.name)]
    need(len(stamps)==1,'normal actual prepared stamp ambiguous/missing')
    output=O/role;output.mkdir();workspace=R/role;workspace.mkdir()
    fit=one(IMAGE_DIR.glob('*gemtek_w1700k-ubi-squashfs-sysupgrade.itb'),'one actual W1700K sysupgrade')
    need(fit.stat().st_size<=32*1024**2,'FIT artifact over bound')
    final_fit=O/('w1700k-ubi-'+commit[:12]+'-sysupgrade.itb')
    shutil.copyfile(fit,final_fit);need(sha(fit)==sha(final_fit),'FIT copy differs')
    payload,fitrec=fit_contents(fit)
    host=B/'staging_dir/host/bin';run(host/'mkimage','-l',fit)
    meta=workspace/'fw.json';run(host/'fwtool','-i',meta,fit)
    fw=json.loads(read(meta));need(fw['version']['target']=='airoha/an7581' and fw['version']['revision']==revision and 'gemtek,w1700k-ubi' in fw.get('new_supported_devices',fw.get('supported_devices',[])),'actual FIT board/revision metadata differs')
    env={**os.environ,'SOURCE_SHA':commit,'SOURCE_BRANCH':branch}
    subprocess.run(['python3',str(HERE/'build-record.py'),str(B),str(fit),str(meta),str(output/'build-record')],check=True,env=env,timeout=120)
    record=json.loads(read(output/'build-record/build.json'))
    need(record['source_commit']==commit and record['feed_commits']==FEEDS and record['image_bytes']==final_fit.stat().st_size,'actual build record mismatch')
    need(read(output/'build-record/SHA256SUMS').decode()==sha(final_fit)+'  '+final_fit.name+'\n','actual build record checksum mismatch')
    manifest=dict(row.split(' - ',1) for row in read(output/'build-record/packages.manifest').decode().splitlines())
    basefiles_stage=one((B/'staging_dir').glob('target-aarch64_cortex-a53_*/base-files.version'),'ordinary base-files.version')
    need(basefiles_stage.read_text().strip().endswith('~'+commit[:12]),'actual normal base-files staging revision differs')
    need({'luci','luci-app-airoha-flowsense','luci-app-airoha-npu','luci-app-mlo','luci-app-w1700k-fancontrol','luci-app-wifi7','wpad-openssl','kmod-mt7996e'}<=manifest.keys(),'required ordinary runtime packages missing')
    # Keep raw rootfs and extracted regular files in ephemeral scratch, not
    # uploaded. Use ordinary installed system tool or built host tool.
    squash=workspace/'rootfs.squashfs';squash.write_bytes(payload['rootfs-1'])
    unsquashfs=shutil.which('unsquashfs') or str(host/'unsquashfs4')
    notes,regular,special=rom.inventory(squash,workspace,unsquashfs=unsquashfs)
    need(("DISTRIB_REVISION='"+revision+"'").encode() in special[rom.REL] and special[rom.VER].strip()==revision.encode(),'actual extracted ROM revision mismatch')
    firmware={name:v['sha256'] for name,v in regular.items() if name.startswith('/lib/firmware/') and v['sha256'] in FIRMWARE}
    need(set(firmware.values())==FIRMWARE,'official NPU firmware pair missing from actual ROM')
    pubsha=sha(B/'public-key.pem')
    need(regular.get('/etc/apk/keys/public-key.pem',{}).get('sha256')==pubsha,'ordinary build public key not exactly embedded in actual ROM')
    modules,tables=module_capture(p,w,t,regular,special,manifest,output,workspace)
    abi=read(p/'.vermagic').decode().strip()
    need(re.fullmatch(r'[0-9a-f]{32,64}',abi) and record['kernel_vermagic']==abi and abi in manifest['kernel'],'actual ordinary kernel package ABI mismatch')
    toolroot=one((B/'staging_dir').glob('toolchain-aarch64_cortex-a53_*/bin'),'single actual selected target toolchain')
    tools=toolchain(toolroot);compiled=compile_capture(p,role,output)
    vmlinux=p/'vmlinux';img=p/'arch/arm64/boot/Image';link=[]
    for obj,names in BUILTIN_SIGS.items():
        f=p/obj
        members=run(toolroot/'aarch64-openwrt-linux-musl-ar','t',f.parent/'built-in.a').splitlines()
        need(sum(PurePosixPath(x).name==f.name for x in members)==1,'actual built-in archive owner missing')
        if role=='candidate' and obj==pc.PCS:names=names+('airoha_pcs_release_probe_mac_reset',)
        proofs=[kl.symbol_compare(f,vmlinux,n) for n in names]
        link.append({'object':obj,'object_sha256':sha(f),'built_in_archive_member':True,'symbol_proofs':proofs})
    kernel=kl.objcopy_image(toolroot/'aarch64-openwrt-linux-musl-objcopy',vmlinux,img)
    fitkernel=kl.fit_kernel_image(fit,img,fitrec['kernel-1']['sha256'])
    need(kernel['Image_sha256']==fitkernel['decoded_Image_sha256'],'actual Image/FIT linkage differs')
    # Bind actual ordinary installed base-files version to its ADB metadata
    # on BOTH roles. Preserve only candidate package in scratch for compare.
    db=rom.package_db(special[rom.DB]);hdr,_,_=rom.record_shape(db['base-files'])
    apk=apk_file('base-files',manifest['base-files']);base=workspace/'base-files';base.mkdir()
    apkcopy=base/apk.name;shutil.copyfile(apk,apkcopy);dump=base/'actual.adb.txt';dump.write_text(run(host/'apk','adbdump',apk,timeout=90))
    apk_identity(apkcopy,dump,hdr,'base-files',manifest['base-files'])
    compact(output/'prepared-source-digests.json',selected)
    compact(output/'rom-regular-digests.json',regular)
    compact(output/'rom-numeric-metadata.json',notes)
    result={'source_commit':commit,'source_tree':tree,'revision':revision,'ordinary_epoch':EPOCH,'fit_sha256':sha(final_fit),'fit_bytes':final_fit.stat().st_size,'fit_payloads':fitrec,'actual_config_sha256':sha(B/'.config'),'actual_kernel_config_sha256':sha(p/'.config'),'kernel_abi':abi,'public_key_sha256':pubsha,'toolchain':tools,'actual_module_exports':tables,'modules':modules,'firmware':firmware,'normal_prepare_stamp':stamps[0],'compiled':compiled,'built_in_link_proofs':link,'vmlinux_Image':kernel,'Image_FIT':fitkernel,'actual_base_files_apk_sha256':sha(apkcopy),'actual_base_files_control_block_sha256_prefix160':rom.apk_control_digest(apkcopy).hex(),'resources':resources(),'prepared_source_file_sha256':sha(output/'prepared-source-digests.json'),'rom_regular_file_sha256':sha(output/'rom-regular-digests.json'),'rom_numeric_metadata_sha256':sha(output/'rom-numeric-metadata.json')}
    js(output/'PROOF.json',result)
    print('ACTUAL_PUBLIC_ROLE_PROOF',role,revision,result['fit_sha256'],'both normal PCS CC actions',json.dumps({k:v['cc_log_line_numbers'] for k,v in compiled['objects'].items()}))

def source_delta(old,new):
    need(old.keys()==new.keys()=={'kernel','mt76','wireless'},'actual prepared source components differ')
    for k in old:
        need(old[k].keys()==new[k].keys(),'actual prepared source path inventory differs: '+k)
        changed={n for n in old[k] if old[k][n]!=new[k][n]}
        need(changed==(set(PREPARED['candidate']) if k=='kernel' else set()),'actual prepared source delta differs: '+k)
    need(all(old['kernel'].get(n)==h for n,h in PREPARED['baseline'].items()) and all(new['kernel'].get(n)==h for n,h in PREPARED['candidate'].items()),'actual expected PCS prepared pre/postimages differ')
def exact_pair(old,new):
    need(old['revision']=='git-'+BASE[:12] and new['revision']=='git-'+CANDIDATE[:12] and old['ordinary_epoch']==new['ordinary_epoch']==EPOCH,'actual expected exact revisions/epoch differ')
    need(old['source_commit']==BASE and old['source_tree']==BASE_TREE and new['source_commit']==CANDIDATE and new['source_tree']==CANDIDATE_TREE,'actual pair source mismatch')
    for key in ('ordinary_epoch','actual_config_sha256','actual_kernel_config_sha256','kernel_abi','public_key_sha256','toolchain','actual_module_exports','modules','firmware'):
        need(old[key]==new[key],'unexpected actual paired difference: '+key)
    for key in ('normal_prepare_stamp','fit_sha256'):
        need(old[key]!=new[key],'actual expected changed value is unchanged: '+key)
    for key in ('vmlinux_sha256','Image_sha256'):
        need(old['vmlinux_Image'][key]!=new['vmlinux_Image'][key],'actual built-in linked kernel/Image did not change')
    need(old['fit_payloads']['kernel-1']!=new['fit_payloads']['kernel-1'] and old['fit_payloads']['rootfs-1']!=new['fit_payloads']['rootfs-1'] and old['fit_payloads']['fdt-1']==new['fit_payloads']['fdt-1'],'actual FIT kernel/rootfs/FDT delta differs')
    for role in (old,new):
        need(set(role['compiled']['objects'])==set(pc.OBJECTS) and all(v['cc_log_line_numbers'] for v in role['compiled']['objects'].values()),'actual normal CC witness missing')
    need(old['compiled']['objects'][pc.PCS]['sha256']!=new['compiled']['objects'][pc.PCS]['sha256'],'actual common PCS object unchanged')
def metadata_pair(bm,cm,bs,cs):
    need(bm.keys()==cm.keys() and bs.keys()==cs.keys(),'actual rootfs path inventory differs')
    changed,extents=rom.regular_delta(bs,cs)
    expected_extent={x['path'] for x in extents}
    for path,old in bm.items():
        new=cm[path]
        need(old[:3]==new[:3] and old[4]==new[4],'actual ROM type/mode/UID/GID/symlink differs: '+path)
        need((old[3]!=new[3])==(path in expected_extent),'actual ROM numeric extent differs beyond exact regular-file causality: '+path)
    return changed,extents
def compare():
    old=json.loads(read(O/'baseline/PROOF.json'));new=json.loads(read(O/'candidate/PROOF.json'));exact_pair(old,new)
    def role_file(role,name):return json.loads(read(O/role/name))
    source_delta(role_file('baseline','prepared-source-digests.json'),role_file('candidate','prepared-source-digests.json'))
    bs=role_file('baseline','rom-regular-digests.json');cs=role_file('candidate','rom-regular-digests.json')
    bm=role_file('baseline','rom-numeric-metadata.json');cm=role_file('candidate','rom-numeric-metadata.json')
    changed,extents=metadata_pair(bm,cm,bs,cs)
    def actual_special(role):
        root=R/role/'root'
        return {n:read(root/n.lstrip('/')) for n in rom.EFFECTIVE_FILES}
    bx,cx=actual_special('baseline'),actual_special('candidate')
    for path,count in rom.REVPATHS.items():
        ov=old['revision'].encode();nv=new['revision'].encode()
        need(bx[path].count(ov)==count and cx[path]==bx[path].replace(ov,nv),'actual ordinary revision substitution differs: '+path)
    bd,cd=map(rom.package_db,(bx[rom.DB],cx[rom.DB]))
    pkgs,prefixes=rom.check_package_records(bd,cd,bx,cx,R/'candidate',old['revision'],new['revision'])
    renamed=rom.script_proof(rom.scripts_tar(bx[rom.SCRIPTS]),rom.scripts_tar(cx[rom.SCRIPTS]),prefixes)
    oldver=rom.record_shape(bd['base-files'])[0][b'V'];newver=rom.record_shape(cd['base-files'])[0][b'V']
    rom.world_revision_proof(bx[rom.WORLD],cx[rom.WORLD],oldver,newver)
    for role,r in (('baseline',old),('candidate',new)):
        file=O/('w1700k-ubi-'+r['source_commit'][:12]+'-sysupgrade.itb')
        need(sha(file)==r['fit_sha256'] and file.stat().st_size==r['fit_bytes'],'preserved actual role FIT changed')
        for k,name in (('prepared_source_file_sha256','prepared-source-digests.json'),('rom_regular_file_sha256','rom-regular-digests.json'),('rom_numeric_metadata_sha256','rom-numeric-metadata.json')):
            need(sha(O/role/name)==r[k],'preserved actual role proof changed')
    report={'schema':'own-ubi2-standalone-pcs-pair-v1','outcome':'OWN_UBI2_PCS_PAIR_QUALIFIED_OFFLINE_NO_DEVICE','baseline':BASE,'candidate':CANDIDATE,'baseline_fit_sha256':old['fit_sha256'],'candidate_fit_sha256':new['fit_sha256'],'changed_prepared_source_paths':sorted(PREPARED['candidate']),'changed_regular_rom_files':sorted(changed),'actual_rootfs_entries':len(bm),'actual_regular_files':len(bs),'actual_rom_extent_changes':extents,'actual_installed_package_delta':pkgs,'actual_script_identity_only_renames':renamed,'physical_race_proven':False,'deployment_authorized':False}
    js(O/'PAIR-RESULT.json',report)
    seal(O)
    print(report['outcome'])
def seal(out,verify=False):
    role_files={'PROOF.json','prepared-source-digests.json','rom-regular-digests.json','rom-numeric-metadata.json','pcs-airoha-common.o','pcs-an7581.o','.pcs-airoha-common.o.cmd','.pcs-an7581.o.cmd','build-record/build.json','build-record/fwtool.json','build-record/packages.manifest','build-record/SHA256SUMS'}
    wanted={'w1700k-ubi-'+x[0][:12]+'-sysupgrade.itb' for x in ROLE.values()}|{'PAIR-RESULT.json'}|{role+'/'+x for role in ROLE for x in role_files}
    actual={str(p.relative_to(out)) for p in out.rglob('*') if p.is_file() or p.is_symlink()}
    need(actual==wanted|({'SHA256SUMS'} if verify else set()),'public artifact inventory differs from explicit allowlist')
    need(all(not p.is_symlink() for p in out.rglob('*')),'public artifact symlink')
    lines=[];evidence=0;total=0
    for name in sorted(wanted):
        p=out/name;size=p.stat().st_size
        need(size>0,'empty public artifact file');total+=size
        if p.suffix=='.itb':need(size<=32*1024**2,'public FIT over budget')
        else:evidence+=size
        lines.append(sha(p)+'  '+name+'\n')
    manifest=''.join(lines)
    need(evidence+len(manifest.encode())<=8*1024**2 and total+len(manifest.encode())<=72*1024**2,'public compact proof/artifact over budget')
    if verify:
        need(read(out/'SHA256SUMS').decode()==manifest,'copied public artifact seal differs')
    else:
        (out/'SHA256SUMS').write_text(manifest)
if __name__=='__main__':
    need(len(sys.argv)>=2,'missing proof command')
    if sys.argv[1]=='preflight':preflight()
    elif sys.argv[1]=='transition':transition()
    elif sys.argv[1]=='capture':capture(sys.argv[2])
    elif sys.argv[1]=='compare':compare()
    elif sys.argv[1]=='verify-public-copy':seal(Path(sys.argv[2]),verify=True);print('PUBLIC_COPY_HASH_AND_BUDGET_PASS')
    else:raise RuntimeError('unknown proof command')
