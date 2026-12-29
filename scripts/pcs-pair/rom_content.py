#!/usr/bin/env python3
"""Offline exact regular-file rootfs content audit, not a permission seal or deploy gate.
Read actual normal firmware in ephemeral scratch only.
Exact production PCS built-ins only; baseline all module bytes remain unchanged.
"""
from pathlib import Path, PurePosixPath
import base64, hashlib, io, re, stat, struct, subprocess, tarfile, zlib
HERE=Path(__file__).resolve().parent
WORLD='/etc/apk/world'; DB='/lib/apk/db/installed'; SCRIPTS='/lib/apk/db/scripts.tar.gz'; REL='/etc/openwrt_release'; VER='/etc/openwrt_version'
META=re.compile(r'^([bcdlps-][rwxStTs-]{9})\s+(\d+)/(\d+)\s+(\d+(?:,\s*\d+)?)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(squashfs-root(?:/.*)?)$')
sha=lambda b:hashlib.sha256(b).hexdigest()
def hashfile(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def inventory(image,work,modulepaths=(),unsquashfs='unsquashfs'):
 lines=subprocess.check_output([str(unsquashfs),'-lln',str(image)],text=True).splitlines(); notes={}; regular={}
 for l in lines:
  m=META.fullmatch(l)
  if not m:raise ValueError('unparsed actual SquashFS metadata line')
  mode,uid,gid,size,tail=m.groups(); path,sep,target=tail.partition(' -> '); rel=path.removeprefix('squashfs-root').lstrip('/')
  assert (mode[0]=='l')==bool(sep) and '\n' not in rel and '\r' not in rel and '..' not in PurePosixPath(rel).parts
  name='/'+rel;assert name not in notes
  notes[name]=(mode,int(uid),int(gid),size,target)
  if mode[0]=='-':regular[name]=int(size)
 assert len(regular)>0 and len(notes)>len(regular) ,'invalid regular ROM inventory'
 # Select only regular files from metadata, no device nodes or symlinks. Parent
 # directories are synthesized in private scratch; never use extracted metadata
 # as permission evidence (existing numeric SquashFS listing gate retains that).
 requests=work/'paths'; requests.write_text(''.join(n.lstrip('/')+'\n' for n in sorted(regular)))
 out=work/'root'; log=work/'extract.log'
 with log.open('wb') as f:
  subprocess.run([str(unsquashfs),'-p','2','-q','-no-progress','-no-xattrs','-match','-strict-errors','-d',str(out),'-extract-file',str(requests),str(image)],stdout=f,stderr=subprocess.STDOUT,check=True)
 got={}; special={}
 for name,size in regular.items():
  p=out/name.lstrip('/'); assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(out.resolve()) and stat.S_ISREG(p.lstat().st_mode) and p.stat().st_size==size,name
  got[name]={'size':size,'sha256':hashfile(p)}
  if name in (DB,SCRIPTS,REL,VER,WORLD,'/etc/banner','/usr/lib/os-release')+tuple(modulepaths):special[name]=p.read_bytes()
 assert len(got)==len(regular)
 return notes,got,special
def package_db(b):
 entries={}
 for record in b.split(b'\n\n'):
  if not record.strip():continue
  rows=record.splitlines(); p=[x[2:].decode() for x in rows if x.startswith(b'P:')]; assert len(p)==1 and p[0] not in entries
  entries[p[0]]=rows
 return entries
def scripts_tar(b):
 out={}
 with tarfile.open(fileobj=io.BytesIO(b),mode='r:gz') as f:
  for x in f:
   raw=f.extractfile(x).read() if x.isfile() else b''
   # Actual installed script archive contains duplicate member names; retain
   # every occurrence within that name, do not flatten them into last-wins.
   out.setdefault(x.name,[]).append([x.type.decode(),x.mode,x.uid,x.gid,x.linkname,x.size,sha(raw)])
 return out
def changes(a,b):return sorted(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k))

REVPATHS={REL:2,VER:1,'/etc/banner':1,'/usr/lib/os-release':2}
EFFECTIVE_FILES=set(REVPATHS)|{DB,SCRIPTS,WORLD}
PACKAGE_FILE_SCOPE={'base-files':set(REVPATHS)}
def regular_delta(bs,cs):
 changed=set(changes(bs,cs));need(changed==EFFECTIVE_FILES,'unexpected regular-file changes or stale required content: '+str(sorted(changed)))
 extents=[{'path':k,'baseline':bs[k]['size'],'candidate':cs[k]['size']} for k in sorted(changed) if bs[k]['size']!=cs[k]['size']]
 need({x['path'] for x in extents}<={DB,SCRIPTS},'unexpected actual regular extent change')
 return changed,extents
def need(c,m):
 if not c:raise RuntimeError(m)
def db_checksum(data):return b'Z:Q1'+base64.b64encode(hashlib.sha256(data).digest()[:20])
def record_shape(rows):
 fields={};paths={};order=[];directory=None;file=None
 for row in rows:
  need(len(row)>=2 and row[1:2]==b':','unknown installed-db row')
  key=row[:1]
  if key==b'F':
   directory=row[2:].decode();file=None
   name='/'+directory.strip('/');need(name not in paths,'duplicate APK dir record')
   paths[name]=[row];order.append(name)
  elif key==b'R':
   need(directory is not None,'APK file before directory')
   file='/'+'/'.join(filter(None,(directory,row[2:].decode())))
   need(file not in paths,'duplicate APK file record');paths[file]=[row];order.append(file)
  elif directory is not None:
   need(key in (b'a',b'Z',b'M',b'r'),'unknown file metadata record')
   paths[file if file is not None else '/'+directory.strip('/')].append(row)
  else:
   need(key not in fields,'duplicate APK header');fields[key]=row[2:]
 return fields,paths,order

def adb_value(path,key):
 text=path.read_text().split('\npaths:',1)[0]
 vals=re.findall(r'^  '+re.escape(key)+r': (.+)$',text,re.M)
 need(len(vals)==1,'missing or duplicate actual APK ADB value '+key)
 return vals[0]

def apk_control_digest(path):
 # Actual Alpine APK v3 ADBd package, raw-deflate outer envelope, first
 # block type0 metadata length includes four-byte header. Installed DB C:Q1
 # is first20 bytes of SHA256 of that exact metadata payload, NOT the
 # adbdump info:hashes field. Independently verified all seven actual old APKs.
 need(path.is_file() and not path.is_symlink() and 4<path.stat().st_size<=8*1024*1024,'unexpected APK input size/type')
 raw=path.read_bytes();need(raw[:4]==b'ADBd','expected compressed v3 ADB package')
 try:
  dz=zlib.decompressobj(-15);data=dz.decompress(raw[4:],16*1024*1024+1)
 except zlib.error as e:raise RuntimeError('invalid ADB compressed stream') from e
 need(dz.eof and not dz.unused_data and not dz.unconsumed_tail and 12<len(data)<=16*1024*1024 and data[:8]==b'ADB.pckg','invalid bounded v3 APK envelope')
 size=struct.unpack_from('<I',data,8)[0];need(size>>30==0 and 4<size<=len(data)-8,'invalid first ADB metadata block bounds/type')
 return hashlib.sha256(data[12:8+size]).digest()[:20]

def check_package_records(bd,cd,bx,cx,artifacts,oldrev,newrev,scope=PACKAGE_FILE_SCOPE):
 need(set(changes(bd,cd))==set(scope),'installed APK package record scope differs')
 expected={}; prefixes={}
 for pkg,allowed in scope.items():
  oh,op,oo=record_shape(bd[pkg]);nh,np,no=record_shape(cd[pkg]);need(oo==no and set(op)==set(np),'APK installed file inventory/order differs: '+pkg)
  need(set(oh)==set(nh) and {k for k in oh if oh[k]!=nh[k]}<=({b'C',b'V',b'S',b'I'} if pkg=='base-files' else {b'C',b'S',b'I'}),'unexpected APK header changes: '+pkg)
  need(oh[b'P']==nh[b'P']==pkg.encode() and oh[b'C']!=nh[b'C'] and oh[b'C'].startswith(b'Q1') and nh[b'C'].startswith(b'Q1'),'APK identity did not change: '+pkg)
  if pkg=='base-files':
   need(oh[b'V'].endswith(b'~'+oldrev.encode()[4:]) and nh[b'V']==oh[b'V'].replace(oldrev.encode()[4:],newrev.encode()[4:]),'base-files revision package version mismatch')
   apk=list((artifacts/'base-files').glob('base-files-*.apk'));dump=artifacts/'base-files/actual.adb.txt'
  else:
   raise RuntimeError('only base-files revision metadata may change')
  need(len(apk)==1 and apk[0].is_file() and dump is not None and dump.is_file(),'actual APK artifact absent: '+pkg)
  need(adb_value(dump,'name')==pkg and adb_value(dump,'version')==nh[b'V'].decode() and adb_value(dump,'arch')==nh[b'A'].decode(),'actual APK identity disagrees with installed DB: '+pkg)
  nsize=int(nh[b'S']);need(nsize==apk[0].stat().st_size and int(nh[b'I'])==int(adb_value(dump,'installed-size')),'actual APK DB extent differs: '+pkg)
  changed=set(changes(op,np));need(changed==allowed,'actual APK recorded file delta differs: '+pkg+' '+str(changed))
  for name in allowed:
   old=[a for a in op[name] if not a.startswith(b'Z:')];new=[a for a in np[name] if not a.startswith(b'Z:')]
   need(old==new and [a for a in op[name] if a.startswith(b'Z:')]==[db_checksum(bx[name])] and [a for a in np[name] if a.startswith(b'Z:')]==[db_checksum(cx[name])],'APK stored content checksum not exact actual ROM digest: '+name)
  olds=base64.b64decode(oh[b'C'][2:],validate=True);news=base64.b64decode(nh[b'C'][2:],validate=True);need(len(olds)==len(news)==20 and news==apk_control_digest(apk[0]),'actual APK control block digest differs from installed DB C:Q1')
  prefixes[pkg]=(pkg+'-'+oh[b'V'].decode()+'.X1'+olds.hex()+'.',pkg+'-'+nh[b'V'].decode()+'.X1'+news.hex()+'.')
  expected[pkg]={'apk_sha256':hashfile(apk[0]),'apk_bytes':nsize,'actual_control_block_sha256_prefix160':news.hex(),'old_record_sha256':sha(b'\n'.join(bd[pkg])),'new_record_sha256':sha(b'\n'.join(cd[pkg])),'changed_content_paths':sorted(changed),'installed_bytes':int(nh[b'I'])}
 return expected,prefixes

def script_proof(bt,ct,prefixes):
 # No script body/metadata change, only exact digest/version rename for rebuilt
 # packages. Account duplicates; all unrelated names and occurrences equal.
 expected={}; renamed=[]
 for name,members in bt.items():
  matches=[(pkg,o,n) for pkg,(o,n) in prefixes.items() if name.startswith(o)]
  need(len(matches)<=1,'ambiguous original script identity')
  if matches:
   pkg,o,n=matches[0];role=name[len(o):];need(role in ('pre-deinstall','post-upgrade'),'unexpected selected package script role')
   target=n+role;need(target not in expected,'script rename collision');expected[target]=members;renamed.append({'package':pkg,'old':name,'new':target,'occurrences':len(members)})
  else:
   need(name not in expected,'unrelated script collision');expected[name]=members
 need(expected==ct and {x['package'] for x in renamed}==set(prefixes),'unexpected decoded APK script metadata/content/membership delta')
 if set(prefixes)=={'base-files'}:
  o,_=prefixes['base-files'];need(len(renamed)==2 and {x['old'][len(o):] for x in renamed}=={'pre-deinstall','post-upgrade'},'actual exact two base-files script identities required')
 return renamed

def world_revision_proof(old,new,oldver,newver):
 oldline=b'base-files='+oldver+b'\n';newline=b'base-files='+newver+b'\n'
 need(old.splitlines(keepends=True).count(oldline)==1 and new==b''.join(newline if line==oldline else line for line in old.splitlines(keepends=True)),'actual generated APK world differs beyond single exact base-files dependency revision')
 return True
