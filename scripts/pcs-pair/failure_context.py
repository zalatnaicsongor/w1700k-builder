#!/usr/bin/env python3
"""A bounded public build failure receipt; no raw log lines are emitted.

Only fixed error categories, numeric locations/status, and an existing public
source location under the normal builder checkout can be reported. No message
text, arbitrary arguments, symbol strings, URL, environment or key contents.
"""
from collections import Counter, deque
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys

ROOT=Path('/bld/openwrt')
RUN=Path('/tmp/pcs-pair-run')
ROLES={'baseline','candidate','download'}
MAX_LINE=16384
MAX_EVENTS=12
MAX_RECEIPT=8192
PCS_OWNER={'pcs-airoha-common.c','pcs-airoha.h','pcs-an7581.c','pcs-airoha-common.o','pcs-an7581.o'}
PUBLIC_PREFIX={'drivers','net','include','arch','fs','kernel','lib','mm','security','crypto','scripts','package','feeds','target','tools','toolchain','build_dir'}
# No raw source paths from unknown roots. Only existing regular public source
# files can yield a compact source locator; no source files are read.
SAFE_SEG=re.compile(r'[A-Za-z0-9._+~-]{1,48}')
BLOCK=re.compile(r'(?i)secret|token|password|credential|private[-_]?key|github[_-]?pat|gh[pousr]_[a-z0-9]{10,}|authorization|bearer|\.ssh|\.config|\.git')
FILE_SUFFIX={'.c','.h','.S','.s','.cc','.cpp','.cxx','.rs','.mk'}
COMPILER=re.compile(r'^\s*([^:\r\n]+):(\d{1,7})(?::(\d{1,5}))?:\s*(fatal error|error):\s*(.*)$')
MAKE=re.compile(r'^\s*make(?:\[(\d{1,3})\])?:\s*\*\*\*\s*(?:\[([^\]]{1,1024})\])?\s*(?:Error\s+(\d{1,3})|Stop\.|Terminated|Killed)?\s*$')
MAKE_LOC=re.compile(r'^([^:\r\n]+):(\d{1,7}):\s*(.*)$')
CURL=re.compile(r'^\s*curl:\s*\((\d{1,3})\)(?:\s+The requested URL returned error:\s*(\d{3}))?')
CATEGORIES=(
 ('missing_file_or_header',r'no such file or directory|file not found'),
 ('implicit_function_declaration',r'implicit declaration of function'),
 ('undeclared_identifier',r'undeclared\b|was not declared in this scope'),
 ('unknown_type',r'unknown type name|does not name a type'),
 ('incompatible_type',r'incompatible (?:pointer )?types?|invalid conversion|cannot convert'),
 ('conflicting_declaration',r'conflicting types|conflicting declaration|redefinition of|redeclaration of'),
 ('invalid_member',r'no member named|(?:is|not) (?:a )?member of|has no member'),
 ('wrong_argument_count',r'too (?:few|many) arguments'),
 ('static_assertion_failed',r'static assertion failed'),
 ('invalid_operand_or_use',r'invalid operands?|invalid use|invalid application|invalid type argument'),
 ('syntax_error',r'expected .+ before|expected expression|expected identifier|parse error|syntax error'),
 ('unsupported_option',r'unrecognized command.line option|unknown argument|unsupported option'),
 ('warnings_as_errors',r'all warnings being treated as errors|\[-Werror'),
 ('internal_compiler_error',r'internal compiler error'),
 ('link_undefined_reference',r'undefined reference'),
 ('link_multiple_definition',r'multiple definition|duplicate symbol'),
 ('link_failed',r'ld returned \d+ exit status|linker command failed|relocation truncated'),
 ('no_disk_space',r'no space left on device|disk quota exceeded'),
 ('out_of_memory',r'out of memory|cannot allocate memory|killed signal terminated program'),
 ('checksum_mismatch',r'hash (?:check failed|mismatch)|checksum mismatch|sha256 mismatch|hash of the local file.*does not match'),
 ('download_failed',r'failed to download|download failed|unable to resolve host|connection timed out|connection refused'),
 )
RULES=[(k,re.compile(v,re.I)) for k,v in CATEGORIES]
GLOBAL={'link_undefined_reference','link_multiple_definition','link_failed','no_disk_space','out_of_memory','internal_compiler_error','checksum_mismatch','download_failed'}

def category(message, default=None, allowed=None):
    for name,pattern in RULES:
        if (allowed is None or name in allowed) and pattern.search(message):
            return name
    return default

def public_source(raw,root):
    """Report only a verified existing public source leaf; otherwise omit.

    An absolute input can only resolve below the public build checkout. Normal
    kernel-relative paths may resolve in its one prepared target kernel. A
    known PCS owner is reported only if its path also satisfies this rule.
    This never reports an unverified arbitrary log token or a bare abs path.
    """
    if len(raw)>512 or BLOCK.search(raw) or any(c in raw for c in ('\\','\x00','\r','\n',':','@')):
        return None
    p=PurePosixPath(raw)
    if p.is_absolute():
        try:p=p.relative_to(PurePosixPath(str(root)))
        except ValueError:return None
    if not p.parts or any(x in ('.','..') or not SAFE_SEG.fullmatch(x) for x in p.parts):
        return None
    if p.name!='Makefile' and p.suffix not in FILE_SUFFIX:
        return None
    if p.parts[0] not in PUBLIC_PREFIX:
        # Ordinary kernel relative diagnostics can name the top-level Makefile;
        # every other bare token is deliberately not copied from the log.
        if p.parts!=('Makefile',):return None
    choices=[root.joinpath(*p.parts)]
    if p.parts[0] in {'drivers','net','include','arch','fs','kernel','lib','mm','security','crypto'}:
        choices.extend(q.joinpath(*p.parts) for q in root.glob('build_dir/target-*/linux-airoha_an7581/linux-*') if q.is_dir())
    verified=set()
    for q in choices:
        try:
            r=q.resolve(strict=True)
            if r.is_file() and r.is_relative_to(root.resolve(strict=True)):verified.add(r)
        except (OSError,ValueError,RuntimeError):continue
    if len(verified)!=1:return None
    path=next(iter(verified)).relative_to(root.resolve(strict=True))
    if path.parts[0] not in PUBLIC_PREFIX and path.parts!=('Makefile',):return None
    # Shorten a generated Linux kernel public path, retaining its exact
    # source-relative identity and avoiding generated host-specific prefixes.
    if len(path.parts)>4 and path.parts[0]=='build_dir' and path.parts[2]=='linux-airoha_an7581' and re.fullmatch(r'linux-[0-9.]+',path.parts[3]):
        path=PurePosixPath(*path.parts[4:])
    result=path.as_posix()
    if len(result)>160 or BLOCK.search(result) or not all(SAFE_SEG.fullmatch(x) for x in path.parts):return None
    return result

def make_target(raw):
    # Fixed target classes: never return arbitrary target/command text.
    if len(raw)>512 or BLOCK.search(raw):return None
    name=PurePosixPath(raw).name
    if name in PCS_OWNER:return name
    if name in ('world','download','compile','install','prepare','clean','all'):return name
    for ending,kind in (('.o','object'),('.ko','kernel_module'),('.apk','package'),('.a','archive'),('.itb','fit')):
        if name.endswith(ending):return kind
    for prefix in ('.prepared','.configured','.built','.installed','.package'):
        if name.startswith(prefix):return prefix.removeprefix('.')
    return None

def event(line,root):
    # No raw message is copied into the output. Reject control-laden and
    # non-text lines for classification; the whole input still gets hashed.
    if any(ord(c)<32 and c not in '\t' for c in line):return None
    m=COMPILER.fullmatch(line)
    if m:
        file,n,col,severity,message=m.groups()
        out={'kind':'compiler','category':category(message,'compiler_error_other'),'severity':severity,'source_line':int(n)}
        if col is not None:out['column']=int(col)
        source=public_source(file,root)
        if source:out['public_source']=source
        return out
    m=MAKE.fullmatch(line)
    if m:
        level,bracket,rc=m.groups()
        out={'kind':'make','category':'make_rule_failed','depth':int(level or 0)}
        if rc is not None:out['exit_code']=int(rc)
        if bracket:
            loc=MAKE_LOC.fullmatch(bracket)
            if loc:
                out['source_line']=int(loc[2])
                source=public_source(loc[1],root)
                if source:out['public_source']=source
                target=make_target(loc[3])
            else:target=make_target(bracket)
            if target:out['target_class']=target
        return out
    m=CURL.match(line)
    if m:
        out={'kind':'download','category':'curl_failed','curl_exit_code':int(m[1])}
        if m[2] is not None:out['http_status']=int(m[2])
        return out
    name=category(line,allowed=GLOBAL)
    if name:
        return {'kind':'build','category':name}
    return None

def receipt(log,phase,rc,root=ROOT):
    if phase not in ROLES or not isinstance(rc,int) or not 1<=rc<=255:
        raise ValueError('invalid fixed failure phase/exit')
    digest=hashlib.sha256();length=0;number=0;long=0;counts=Counter()
    first=[];last=deque(maxlen=MAX_EVENTS//2)
    with log.open('rb') as f:
        while True:
            chunk=f.readline(MAX_LINE+1)
            if not chunk:break
            number+=1;digest.update(chunk);length+=len(chunk)
            if len(chunk)>MAX_LINE:
                # A hostile giant line never enters regex/JSON or memory as
                # a whole. Drain to its end in bounded chunks while hashing.
                long+=1
                while not chunk.endswith(b'\n'):
                    chunk=f.readline(MAX_LINE+1)
                    if not chunk:break
                    digest.update(chunk);length+=len(chunk)
                continue
            try:line=chunk.rstrip(b'\r\n').decode('utf-8')
            except UnicodeDecodeError:continue
            rec=event(line,root)
            if rec is None:continue
            rec['log_line']=number
            rec['line_sha256']=hashlib.sha256(chunk).hexdigest()
            counts[rec['category']]+=1
            if len(first)<MAX_EVENTS//2:first.append(rec)
            last.append(rec)
    chosen={x['log_line']:x for x in (*first,*last)}
    result={'schema':'w1700k-public-build-failure-context-v1','phase':phase,'exit_code':rc,'log_sha256':digest.hexdigest(),'log_bytes':length,'log_lines':number,'long_lines_ignored':long,'recognized_error_count':sum(counts.values()),'fixed_error_categories':dict(sorted(counts.items())),'events':[chosen[n] for n in sorted(chosen)],'raw_log_or_message_text_emitted':False}
    raw=json.dumps(result,sort_keys=True,separators=(',',':'),ensure_ascii=True)
    if len(raw.encode())>MAX_RECEIPT:raise RuntimeError('failure receipt exceeds constant cap')
    return raw

def main():
    if len(sys.argv)!=3 or sys.argv[1] not in ROLES or not re.fullmatch(r'[1-9][0-9]{0,2}',sys.argv[2]):
        raise SystemExit(2)
    phase=sys.argv[1];rc=int(sys.argv[2])
    if rc>255:raise SystemExit(2)
    try:print('PUBLIC_BUILD_FAILURE_CONTEXT '+receipt(RUN/(phase+'.log'),phase,rc))
    except (OSError,ValueError,RuntimeError):
        # Even unexpected runtime error paths do not expose source paths or
        # traceback to the public log. Existing caller prints fallback marker.
        raise SystemExit(3)
if __name__=='__main__':main()
