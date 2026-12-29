"""Public offline tests only: schema, exact pair and receipt rejection fixtures."""
import base64, copy, hashlib, json, os, re, struct, subprocess, sys, tempfile, unittest, zlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts/pcs-pair'))
import pins,pcs_compile as pc,proof,rom_content as rom

class PairTests(unittest.TestCase):
    def setUp(self):
        self.old=dict(source_commit=pins.BASE,source_tree=pins.BASE_TREE,revision='git-'+pins.BASE[:12],ordinary_epoch=pins.EPOCH,actual_config_sha256='a',actual_kernel_config_sha256='b',kernel_abi='c',public_key_sha256='d',toolchain={'gcc':'e'},actual_module_exports={'kernel':'f'},modules={'airoha-eth.ko':{'linked_sha256':'g'},'mt76.ko':{'rom_sha256':'h'}},firmware={'firmware':'i'},normal_prepare_stamp='j',fit_sha256='k',vmlinux_Image={'vmlinux_sha256':'l','Image_sha256':'m'},fit_payloads={'kernel-1':'n','rootfs-1':'o','fdt-1':'p'},compiled={'objects':{pc.PCS:{'sha256':'q','cc_log_line_numbers':[1]},pc.AN:{'sha256':'r','cc_log_line_numbers':[2]}}})
        self.new=copy.deepcopy(self.old);self.new.update(source_commit=pins.CANDIDATE,source_tree=pins.CANDIDATE_TREE,revision='git-'+pins.CANDIDATE[:12],normal_prepare_stamp='new-j',fit_sha256='new-k',vmlinux_Image={'vmlinux_sha256':'new-l','Image_sha256':'new-m'},fit_payloads={'kernel-1':'new-n','rootfs-1':'new-o','fdt-1':'p'})
        self.new['compiled']['objects'][pc.PCS]['sha256']='new-q'
    def test_exact_dispatch(self):
        e=dict(GITHUB_REPOSITORY=pins.BUILDER,GITHUB_REF='refs/heads/'+pins.TOPIC,GITHUB_EVENT_NAME='workflow_dispatch',TEST_PROFILE='pcs-owner-pair',SOURCE_BRANCH=pins.SOURCE_TOPIC,SOURCE_SHA=pins.CANDIDATE,SOURCE_TREE=pins.CANDIDATE_TREE,FEEDS_LOCK=json.dumps(pins.FEEDS))
        pins.verify_dispatch(e)
        for k in e:
            bad=dict(e,**{k:'{}' if k=='FEEDS_LOCK' else 'wrong'})
            with self.subTest(k=k),self.assertRaises(RuntimeError):pins.verify_dispatch(bad)
    def test_exact_pair(self):
        proof.exact_pair(self.old,self.new)
        # Recompiled companion can either produce byte-identical .o or change.
        x=copy.deepcopy(self.new);x['compiled']['objects'][pc.AN]['sha256']='other'
        proof.exact_pair(self.old,x)
        for k in ('source_commit','source_tree','revision','ordinary_epoch','actual_config_sha256','actual_kernel_config_sha256','kernel_abi','public_key_sha256','toolchain','actual_module_exports','modules','firmware'):
            x=copy.deepcopy(self.new);x[k]='wrong'
            with self.subTest(k=k),self.assertRaises(RuntimeError):proof.exact_pair(self.old,x)
        for k in ('normal_prepare_stamp','fit_sha256','vmlinux_Image'):
            x=copy.deepcopy(self.new);x[k]=self.old[k]
            with self.subTest(k=k),self.assertRaises(RuntimeError):proof.exact_pair(self.old,x)
        for k in ('kernel-1','rootfs-1','fdt-1'):
            x=copy.deepcopy(self.new);x['fit_payloads'][k]=self.old['fit_payloads'][k] if k!='fdt-1' else 'other'
            with self.subTest(k=k),self.assertRaises(RuntimeError):proof.exact_pair(self.old,x)
        x=copy.deepcopy(self.new);x['compiled']['objects'][pc.PCS]['sha256']=self.old['compiled']['objects'][pc.PCS]['sha256']
        with self.assertRaises(RuntimeError):proof.exact_pair(self.old,x)
        x=copy.deepcopy(self.new);x['compiled']['objects'][pc.AN]['cc_log_line_numbers']=[]
        with self.assertRaises(RuntimeError):proof.exact_pair(self.old,x)
    def test_source_delta(self):
        old={'kernel':{**pins.PREPARED['baseline'],pc.AN[:-1]+'c':'x','other':'a'},'mt76':{'npu.c':'b'},'wireless':{'rx.c':'c'}}
        new=copy.deepcopy(old);new['kernel'].update(pins.PREPARED['candidate']);proof.source_delta(old,new)
        for comp,key in [('kernel','other'),('kernel',pc.AN[:-1]+'c'),('mt76','npu.c'),('wireless','rx.c')]:
            x=copy.deepcopy(new);x[comp][key]='wrong'
            with self.subTest(comp=comp,key=key),self.assertRaises(RuntimeError):proof.source_delta(old,x)
        x=copy.deepcopy(new);del x['kernel'][pc.HEADER]
        with self.assertRaises(RuntimeError):proof.source_delta(old,x)
    def test_pcs_command(self):
        def cmd(obj):
            src=obj[:-1]+'c';return f'savedcmd_{obj} := ccache aarch64-openwrt-linux-musl-gcc -c -o {obj} {src}\n\nsource_{obj} := {src}\n\ndeps_{obj} := \\\n  other/header.h \\\n  {pc.HEADER} \\\n\n{obj}: $(deps_{obj})\n'.encode()
        for obj in pc.OBJECTS:
            self.assertTrue(pc.command_proof(cmd(obj),obj)['private_header_dependency'])
            for before,after in [(pc.HEADER.encode(),b'unrelated.h'),(b'-c -o',b'--other -o'),(b'deps_',b'other_')]:
                with self.assertRaises(RuntimeError):pc.command_proof(cmd(obj).replace(before,after),obj)
        self.assertEqual(pc.compile_lines('  CC      '+pc.PCS+'\n  CC      '+pc.AN),{pc.PCS:[1],pc.AN:[2]})
        with self.assertRaises(RuntimeError):pc.compile_lines('  CC      '+pc.PCS)
    def test_regular_and_numeric_metadata(self):
        paths=set(rom.EFFECTIVE_FILES)|{'/etc/apk/keys/public-key.pem','/lib/modules/mock/airoha-eth.ko'}
        old={n:{'size':10,'sha256':'a'} for n in paths};new=copy.deepcopy(old)
        for n in rom.EFFECTIVE_FILES:new[n]['sha256']='b'
        new[rom.DB]['size']=11
        bm={n:['-rw-r--r--',0,0,str(x['size']),''] for n,x in old.items()};cm=copy.deepcopy(bm);cm[rom.DB][3]='11'
        bm['/lib']=['drwxr-xr-x',0,0,'10',''];cm['/lib']=bm['/lib'][:]
        changed,extents=proof.metadata_pair(bm,cm,old,new)
        self.assertEqual(changed,rom.EFFECTIVE_FILES);self.assertEqual({x['path'] for x in extents},{rom.DB})
        x=copy.deepcopy(cm);x['/lib'][0]='drwx------'
        with self.assertRaises(RuntimeError):proof.metadata_pair(bm,x,old,new)
        x=copy.deepcopy(cm);x['/lib'][3]='99'
        with self.assertRaises(RuntimeError):proof.metadata_pair(bm,x,old,new)
        x=copy.deepcopy(new);x['/lib/modules/mock/airoha-eth.ko']['sha256']='c'
        with self.assertRaises(RuntimeError):proof.metadata_pair(bm,cm,old,x)
        x=copy.deepcopy(new);x['/etc/banner']['size']=12
        with self.assertRaises(RuntimeError):proof.metadata_pair(bm,cm,old,x)
    def test_base_files_metadata(self):
        # Minimal actual-structure ADBd control envelope, no package build.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);apk=root/'base-files.apk';adbdump=root/'adb.txt'
            block=b'fixture metadata payload';enc=zlib.compressobj(wbits=-15)
            raw=b'ADB.pckg'+struct.pack('<I',4+len(block))+block
            apk.write_bytes(b'ADBd'+enc.compress(raw)+enc.flush())
            digest=hashlib.sha256(block).digest()[:20]
            self.assertEqual(rom.apk_control_digest(apk),digest)
            hdr={b'P':b'base-files',b'V':b'1-r1',b'C':b'Q1'+base64.b64encode(digest),b'A':b'aarch64_cortex-a53',b'S':str(apk.stat().st_size).encode(),b'I':b'100'}
            adbdump.write_text('  name: base-files\n  version: 1-r1\n  arch: aarch64_cortex-a53\n  installed-size: 100\n')
            proof.apk_identity(apk,adbdump,hdr,'base-files','1-r1')
            x=dict(hdr);x[b'C']=b'Q1'+base64.b64encode(b'0'*20)
            with self.assertRaises(RuntimeError):proof.apk_identity(apk,adbdump,x,'base-files','1-r1')
            apk.write_bytes(b'ADBd invalid')
            with self.assertRaises(RuntimeError):rom.apk_control_digest(apk)
        old=b'base-files=1~old\nother\n';new=b'base-files=1~new\nother\n'
        self.assertTrue(rom.world_revision_proof(old,new,b'1~old',b'1~new'))
        with self.assertRaises(RuntimeError):rom.world_revision_proof(old,new+b'different\n',b'1~old',b'1~new')
        oldprefix='base-files-old.X1abc.';newprefix='base-files-new.X1def.'
        before={oldprefix+n:[[1,2,3]] for n in ('pre-deinstall','post-upgrade')};after={newprefix+n:[[1,2,3]] for n in ('pre-deinstall','post-upgrade')}
        self.assertEqual(len(rom.script_proof(before,after,{'base-files':(oldprefix,newprefix)})),2)
        after[newprefix+'post-upgrade'][0][-1]=99
        with self.assertRaises(RuntimeError):rom.script_proof(before,after,{'base-files':(oldprefix,newprefix)})
    def test_artifact_seal(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)
            names={'PROOF.json','prepared-source-digests.json','rom-regular-digests.json','rom-numeric-metadata.json','pcs-airoha-common.o','pcs-an7581.o','.pcs-airoha-common.o.cmd','.pcs-an7581.o.cmd','build-record/build.json','build-record/fwtool.json','build-record/packages.manifest','build-record/SHA256SUMS'}
            for role,(commit,_,_) in proof.ROLE.items():
                (out/(f'w1700k-ubi-{commit[:12]}-sysupgrade.itb')).write_bytes(b'fixture')
                for n in names:
                    p=out/role/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
            (out/'PAIR-RESULT.json').write_bytes(b'fixture')
            proof.seal(out);proof.seal(out,verify=True)
            p=out/'candidate/PROOF.json';p.write_bytes(b'changed')
            with self.assertRaises(RuntimeError):proof.seal(out,verify=True)
            p.write_bytes(b'fixture')
            extra=out/'baseline/unexpected.txt';extra.write_bytes(b'extra')
            with self.assertRaises(RuntimeError):proof.seal(out,verify=True)
            extra.unlink()
            p=out/'w1700k-ubi-40b82d22e755-sysupgrade.itb'
            with p.open('wb') as f:f.truncate(32*1024**2+1)
            with self.assertRaises(RuntimeError):proof.seal(out,verify=True)
    def test_fit_payloads(self):
        # Synthetic standard external-data FIT, not an actual firmware image.
        payloads={'kernel-1':b'abc','fdt-1':b'def','rootfs-1':b'ghi'}
        names={};strings=bytearray()
        def u(x):return struct.pack('>I',x)
        def aligned(x):return x+b'\0'*((-len(x))%4)
        def prop(k,v):
            if k not in names:names[k]=len(strings);strings.extend(k.encode()+b'\0')
            return u(3)+u(len(v))+u(names[k])+aligned(v)
        def node(name,items):return u(1)+aligned(name.encode()+b'\0')+b''.join(items)+u(2)
        # Use fixed external offset beyond structure/strings, as in emitted FIT.
        parts=[];pos=4096
        for n,p in payloads.items():
            items=[prop('data-position',u(pos)),prop('data-size',u(len(p)))]
            if n=='kernel-1':items.append(prop('compression',b'gzip\0'))
            items += [node('hash-1',[prop('algo',b'crc32\0'),prop('value',u(zlib.crc32(p)&0xffffffff))]),node('hash-2',[prop('algo',b'sha1\0'),prop('value',hashlib.sha1(p).digest())])]
            parts.append(node(n,items));pos+=len(p)
        cfg=node('configurations',[prop('default',b'config-1\0'),node('config-1',[prop('kernel',b'kernel-1\0'),prop('fdt',b'fdt-1\0'),prop('loadables',b'rootfs-1\0')])])
        st=node('',[node('images',parts),cfg])+u(9);off=40;so=off+len(st);total=so+len(strings)
        header=struct.pack('>10I',0xd00dfeed,total,off,so,0,17,16,0,len(strings),len(st))
        body=header+st+bytes(strings);fixture=body+b'\0'*(4096-len(body))+b''.join(payloads.values())
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fixture.itb';p.write_bytes(fixture);data,recs=proof.fit_contents(p)
            self.assertEqual(data,payloads);self.assertEqual(recs['rootfs-1']['sha256'],hashlib.sha256(b'ghi').hexdigest())
            p.write_bytes(fixture[:-1]+b'X')
            with self.assertRaises(RuntimeError):proof.fit_contents(p)
    def test_workflow_static(self):
        # Actual YAML parse done by development host, and fixed selectors
        # should stay exact on any future normal fixture run.
        w=(ROOT/'.github/workflows/w1700k-sysupgrade.yml').read_text()
        self.assertIn('ubuntu-26.04-arm',w);self.assertIn("&& 300 || 180",w)
        self.assertIn(pins.TOPIC,w);self.assertIn(pins.BASE_IMAGE,w);self.assertIn(pins.SEED_IMAGE,w);self.assertIn(pins.SEED_ARM64,w)
        for name in ('Save completed verified exact-input result','Save matching native host/toolchain cache','Save compiler cache','Save source downloads','Restore completed exact-input verified result'):
            section=w.split('      - name: '+name+'\n',1)[1].split('      - name:',1)[0]
            self.assertIn("inputs.test_profile != 'pcs-owner-pair'",section)
        for name in ('Upload exact ordinary baseline FIT','Upload exact standalone candidate FIT','Upload bounded public paired evidence'):
            section=w.split('      - name: '+name+'\n',1)[1].split('      - name:',1)[0]
            self.assertIn("steps.pcs_pair.outcome == 'success'",section);self.assertIn('retention-days: 7',section)
        self.assertNotIn('secrets.',w)
        s=(ROOT/'scripts/pcs-pair/pair-build.sh').read_text()
        self.assertEqual(s.count('build_once baseline '),1);self.assertEqual(s.count('build_once candidate '),1)
        self.assertNotIn('git clean -',s)
        subprocess.run(['/bin/bash','-n',str(ROOT/'scripts/pcs-pair/pair-build.sh')],check=True)
if __name__=='__main__':unittest.main(verbosity=2)
