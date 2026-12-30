"""Standard public W1700K FIT proof; extracted unchanged from public PCS pair verifier."""
import hashlib,struct,zlib
from pathlib import Path
from kernel_link import need,read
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
