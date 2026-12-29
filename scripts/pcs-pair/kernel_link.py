#!/usr/bin/env python3
"""Exact AArch64 compiled-object -> linked ELF symbol and actual FIT kernel payload proof.
No device action. Does not execute text from a .cmd file or unknown symbol. Only normal fixed objcopy/readelf semantics.
"""
import argparse,hashlib,json,pathlib,re,struct,subprocess,tempfile,zlib
D=pathlib.Path(__file__).parent
U32=struct.Struct('<I'); EH=struct.Struct('<16sHHIQQQIHHHHHH'); SH=struct.Struct('<IIQQQQIIQQ'); SY=struct.Struct('<IBBHQQ'); RA=struct.Struct('<QQq')
# AArch64 ELF relocations: fixed-width instruction relocations within .text;
# only these known kinds accepted for masking source->linked machine bytes.
W4={258,261,263,264,265,266,267,268,269,270,271,272,273,274,275,276,277,278,279,280,282,283,284,285,286,287,288,289,290,291,292,299,309,310,311,312,313,314,315,316,512,513,514,515,516,517,518,519,520,521,522,523,524,525,526,527,528,529,530,531,532,533,534,535,536,537,538,539,540,541,542,543,544,545,546,547,548,549,550,551,552,553,554,555,556,557,558,559,560,561,562,563,564,565,566,567,568,569,570,571,572,573}
W8={257,260}; W2={259,262}

def need(ok,msg):
 if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p,limit=256*1024*1024):
 need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=limit,'unexpected ELF/Image input file '+str(p));return p.read_bytes()
def cstr(b,p):
 need(0<=p<len(b),'invalid ELF string offset');e=b.find(b'\0',p);need(e>=0,'unterminated ELF string');return b[p:e].decode()
def unpack(fmt,data,off):
 need(0<=off<=len(data)-fmt.size,'ELF section bounds');return fmt.unpack_from(data,off)
class ELF:
 def __init__(self,path):
  self.path=path; self.b=read(path);e=unpack(EH,self.b,0);ident,etype,machine,_,_,_,shoff,_,_,_,_,shents,shnum,shstr=e
  need(ident[:7]==b'\x7fELF\x02\x01\x01' and machine==183 and etype in (1,2,3) and shents==SH.size and 0<shstr<shnum and shoff+shents*shnum<=len(self.b),'not ordinary AArch64 ELF64 with bounded section table')
  self.etype=etype; self.sections=[unpack(SH,self.b,shoff+shents*i) for i in range(shnum)]
  self.names=self.data(self.sections[shstr]);self.snames=[cstr(self.names,x[0]) for x in self.sections]
  symtabs=[(i,x) for i,x in enumerate(self.sections) if x[1]==2];need(len(symtabs)==1,'ordinary full ELF symbol table absent/ambiguous')
  self.symi,st=symtabs[0];need(st[9]==SY.size and st[5]%SY.size==0 and 0<st[6]<shnum,'invalid ELF symtab')
  strings=self.data(self.sections[st[6]]);raw=self.data(st);self.syms=[]
  for i in range(len(raw)//SY.size):
   n,info,other,ndx,val,size=unpack(SY,raw,i*SY.size);self.syms.append((cstr(strings,n),info,other,ndx,val,size))
 def data(self,s):
  off,size=s[4],s[5];need(s[1]!=8 and 0<=off<=len(self.b) and size<=len(self.b)-off,'invalid or NOBITS data section');return self.b[off:off+size]
 def func(self,n):
  exact=[x for x in self.syms if x[0]==n and x[1]&15==2 and 0<x[3]<len(self.sections) and x[5]>0]
  need(len(exact)==1,'expected unique actual defined function absent/ambiguous: '+n);name,info,other,ndx,val,size=exact[0];s=self.sections[ndx]
  need(s[2]&0x6==0x6 and s[1]==1 and size%4==0 and size<=1024*1024,'function not ordinary executable AArch64 code')
  off=val if self.etype==1 else val-s[3];data=self.data(s);need(0<=off<=len(data)-size,'function outside section')
  return ndx,off,size,data[off:off+size],val
 def relmask(self,ndx,start,size):
  need(self.etype==1,'relocation mask from ET_REL only');mask=bytearray(size);receipt=[]
  for s in self.sections:
   if s[1] not in (4,9) or s[7]!=ndx:continue
   need(s[1]==4 and s[6]==self.symi and s[9]==RA.size and s[5]%RA.size==0,'unexpected object REL form or symbol table')
   buf=self.data(s)
   for pos in range(0,len(buf),RA.size):
    ro,ri,add=unpack(RA,buf,pos);kind=ri&0xffffffff;symbol=ri>>32
    if not start<=ro<start+size:continue
    need(symbol<len(self.syms),'invalid relocation symbol index');width=4 if kind in W4 else 8 if kind in W8 else 2 if kind in W2 else 0
    off=ro-start;need(width and off+width<=size and off%min(width,4)==0 and not any(mask[off:off+width]),'unknown/overlapping/out-of-symbol ARM64 relocation: '+str(kind));mask[off:off+width]=b'\1'*width
    receipt.append({'offset':off,'kind':kind,'width':width,'target':self.syms[symbol][0],'addend':add})
  return mask,receipt

def symbol_compare(obj,linked,n):
 a=ELF(obj);b=ELF(linked);need(a.etype==1,'source object not ET_REL')
 ai,ao,asize,abytes,av=a.func(n);bi,bo,bsize,bbytes,bv=b.func(n);need(asize==bsize,'actual linked function size differs: '+n)
 mask,rel=a.relmask(ai,ao,asize)
 # If actual linked result is ET_REL (FE .ko), its relocation section must
 # still prove the same kinds/offsets and named target for named external refs.
 if b.etype==1:
  bm,br=b.relmask(bi,bo,bsize);need(mask==bm and [(x['offset'],x['kind'],x['width']) for x in rel]==[(x['offset'],x['kind'],x['width']) for x in br],'linked module relocation layout differs: '+n)
  for x,y in zip(rel,br):
   if x['target'] and y['target'] and not x['target'].startswith(('.text','.data','.rodata')) and not y['target'].startswith(('.text','.data','.rodata')):need(x['target']==y['target'],'named linked relocation target differs')
  need(abytes==bbytes,'actual ET_REL linked function bytes differ: '+n)
 different=[i for i,(x,y) in enumerate(zip(abytes,bbytes)) if x!=y and not mask[i]];need(not different,'actual linked function non-relocated bytes differ: '+n)
 need(sum(not bool(k) for k in mask)>=max(8,asize//4),'insufficient actual non-relocated function bytes to prove code identity: '+n)
 norm=lambda raw:bytes(0 if mask[i] else v for i,v in enumerate(raw))
 return {'symbol':n,'object_section':a.snames[ai],'linked_section':b.snames[bi],'linked_type':b.etype,'linked_value':bv,'size':asize,'masked_relocation_bytes':sum(bool(k) for k in mask),'unmasked_bytes':asize-sum(bool(k) for k in mask),'object_sha256':sha(abytes),'linked_sha256':sha(bbytes),'matched_unrelocated_code_sha256':sha(norm(abytes)),'object_relocations':rel,'pass':True}

def fit_blob_kernel(fitbytes):
 # Actual emitted FIT external-static payload bounds, direct standard FDT
 # parsing; no dependency on whether Docker has dumpimage in PATH.
 need(len(fitbytes)>=40,'short FIT');magic,total,off,strings,_,ver,_,_,ssize,sz=struct.unpack_from('>10I',fitbytes)
 need(magic==0xd00dfeed and ver==17 and total<=len(fitbytes) and off+sz<=total and strings+ssize<=total,'FIT header bounds')
 nodes={}; stack=[];i=off
 while i<off+sz:
  tag=struct.unpack_from('>I',fitbytes,i)[0];i+=4
  if tag==1:
   end=fitbytes.find(b'\0',i,off+sz);need(end>=0,'FIT node name bounds');stack.append(fitbytes[i:end].decode());i=(end+4)&~3;key='/'.join(stack);need(key not in nodes,'duplicate FIT node');nodes[key]={}
  elif tag==2:need(bool(stack),'invalid FIT node close');stack.pop()
  elif tag==3:
   need(i+8<=off+sz and bool(stack),'FIT property bounds');length,n=struct.unpack_from('>II',fitbytes,i);i+=8;need(n<ssize and i+length<=off+sz,'FIT property length bounds');end=fitbytes.find(b'\0',strings+n,strings+ssize);need(end>=0,'FIT property name bounds');name=fitbytes[strings+n:end].decode();nd=nodes['/'.join(stack)];need(name not in nd,'duplicate FIT property');nd[name]=fitbytes[i:i+length];i=(i+length+3)&~3
  elif tag==4:continue
  elif tag==9:break
  else:raise RuntimeError('invalid FIT token')
 props=nodes['/images/kernel-1'];need(props['compression'].rstrip(b'\0')==b'gzip' and nodes['/configurations/config-1']['kernel'].rstrip(b'\0')==b'kernel-1','unexpected W1700K kernel FIT route')
 pos=int.from_bytes(props['data-position'],'big');length=int.from_bytes(props['data-size'],'big');need(pos>=total and 0<length<=len(fitbytes)-pos,'FIT kernel external payload bounds');return fitbytes[pos:pos+length]

def fit_kernel_image(fit,image,expected_blobsha=None):
 f=read(fit);img=read(image,64*1024*1024);raw=fit_blob_kernel(f)
 need(raw[:3]==b'\x1f\x8b\x08' and (expected_blobsha is None or sha(raw)==expected_blobsha),'actual W1700K kernel-1 payload not the pinned gzip blob')
 d=zlib.decompressobj(31);decoded=d.decompress(raw,64*1024*1024+1);need(d.eof and not d.unused_data and not d.unconsumed_tail and decoded==img,'actual emitted FIT gzip kernel-1 does not equal exact Kbuild Image')
 return {'fit_sha256':sha(f),'kernel_payload_sha256':sha(raw),'kernel_payload_bytes':len(raw),'decoded_Image_sha256':sha(decoded),'decoded_Image_bytes':len(decoded),'pass':True}

def objcopy_image(objcopy,vmlinux,image):
 # Fixed recipe from normal arm64 boot Makefile. Do not execute .cmd text.
 # Any actual unusual generated image layout is an explicit new proof case.
 v=read(vmlinux);img=read(image,64*1024*1024);need(ELF(vmlinux).etype in (2,3),'vmlinux must be linked AArch64 ELF')
 with tempfile.TemporaryDirectory() as t:
  p=pathlib.Path(t)/'Image';subprocess.run([str(objcopy),'-O','binary','-R','.note','-R','.note.gnu.build-id','-R','.comment','-S',str(vmlinux),str(p)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=60)
  need(read(p,64*1024*1024)==img,'actual vmlinux objcopy does not reproduce exact Kbuild Image')
 return {'vmlinux_sha256':sha(v),'Image_sha256':sha(img),'Image_bytes':len(img),'fixed_arm64_objcopy':True,'pass':True}

def main():
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='op',required=True);a=sub.add_parser('symbol');a.add_argument('object',type=pathlib.Path);a.add_argument('linked',type=pathlib.Path);a.add_argument('name');b=sub.add_parser('fit');b.add_argument('fit',type=pathlib.Path);b.add_argument('image',type=pathlib.Path);b.add_argument('--kernel-payload-sha256');c=sub.add_parser('image');c.add_argument('objcopy',type=pathlib.Path);c.add_argument('vmlinux',type=pathlib.Path);c.add_argument('image',type=pathlib.Path);q=p.parse_args()
 if q.op=='symbol':need(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]*',q.name),'invalid fixed symbol name');r=symbol_compare(q.object,q.linked,q.name)
 elif q.op=='fit':r=fit_kernel_image(q.fit,q.image,q.kernel_payload_sha256)
 else:r=objcopy_image(q.objcopy,q.vmlinux,q.image)
 print(json.dumps(r,indent=2,sort_keys=True))
if __name__=='__main__':main()
