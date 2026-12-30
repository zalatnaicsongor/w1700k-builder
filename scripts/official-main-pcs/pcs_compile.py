#!/usr/bin/env python3
"""Read exact selected Kbuild owner/.cmd data, never execute a saved command."""
import hashlib,re
PCS='drivers/net/pcs/airoha/pcs-airoha-common.o';AN='drivers/net/pcs/airoha/pcs-an7581.o';HEADER='drivers/net/pcs/airoha/pcs-airoha.h';OBJECTS=(PCS,AN)
def need(ok,msg):
 if not ok:raise RuntimeError(msg)
def read(p,limit):
 need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=limit,'ordinary bounded selected owner file absent: '+p.name);return p.read_bytes()
def sha(data):return hashlib.sha256(data).hexdigest()
def command_proof(raw,obj):
 need(obj in OBJECTS and len(raw)<=8*1024*1024,'unexpected selected Kbuild command scope');src=obj[:-1]+'c';text=raw.decode();esc=re.escape(obj)
 sources=re.findall(r'^source_'+esc+r' := (\S+)$',text,re.M);saved=re.findall(r'^savedcmd_'+esc+r' := (.+)$',text,re.M)
 need(sources==[src] and len(saved)==1 and re.search(r'(?:^|\s)-c\s+-o\s+'+esc+r'\s+'+re.escape(src)+r'(?:\s|$)',saved[0]),'exact Kbuild source/compile output command differs: '+obj)
 lines=text.splitlines();heads=[i for i,line in enumerate(lines) if line=='deps_'+obj+' := \\'];need(len(heads)==1,'missing or ambiguous exact Kbuild dependency stanza: '+obj)
 deps=[]
 for line in lines[heads[0]+1:]:
  if not line.strip():break
  token=line.strip();cont=token.endswith('\\');token=token[:-1].strip() if cont else token
  deps.append(token.removeprefix('./'))
  if not cont:break
 need(deps.count(HEADER)==1,'selected private PCS header not in exact Kbuild dependency stanza: '+obj)
 return {'source':src,'header':HEADER,'saved_compile_output_and_source_match':True,'private_header_dependency':True}

def compile_lines(log, required=True):
 rows={}
 for obj in OBJECTS:
  # Normal Linux Kbuild V=s log CC action shape.
  pat=re.compile(r'^\s*CC\s+'+re.escape(obj)+r'\s*$');matches=[i for i,l in enumerate(log.splitlines(),1) if pat.fullmatch(l)]
  if required:need(matches,'normal-world log lacks actual selected CC object: '+obj)
  rows[obj]=matches
 return rows
