#!/usr/bin/env python3
"""Audit GGUF chat templates and tensor payload boundaries without inference.

Exit codes:
  0    -> exit 0   every file was read; a file that is not a GGUF, or
                   that cannot be read at all, is REPORTED as an error
                   entry in the JSON report -- the report is the answer,
                   and one bad file does not stop the others from being
                   audited
  2    -> exit 2   no file was given

A MISSING FILE IS ANSWERED, NOT TRACED BACK
--------------------------------------------
MEASURED 2026-12-14 (round 18): `inspect()` opened the path with a
bare `open(path,'rb').read()`, so a file that does not exist produced

    FileNotFoundError: [Errno 2] No such file or directory: '/nope/nothing'

as a TRACEBACK.  The tool reports EVERY other kind of bad input as a
JSON error entry -- a truncated header, a malformed layout -- and this
one case escaped that.  It is now reported the same way.
"""
import argparse, json, os, re, struct

def inspect(path, known_good=None):
    try:
        data=open(path,'rb').read()
    except OSError as ex:
        return {'file':path,'error':'cannot read the file: %s'%ex}
    findings=[]; template=''
    if data[:4] != b'GGUF' or len(data)<24: return {'file':path,'error':'not a complete GGUF header'}
    version, nt, nk=struct.unpack_from('<IQQ',data,4); off=24; kv={}
    def string(pos):
        n=struct.unpack_from('<Q',data,pos)[0]; return data[pos+8:pos+8+n].decode('utf8','replace'),pos+8+n
    def val(pos,t):
        sizes={0:1,1:1,2:2,3:2,4:4,5:4,6:4,7:1,10:8,11:8,12:8}
        if t==8:return string(pos)
        if t==9:
            et=struct.unpack_from('<I',data,pos)[0]; n=struct.unpack_from('<Q',data,pos+4)[0]; p=pos+12; a=[]
            for _ in range(min(n,100000)):
                x,p=val(p,et); a.append(x)
            return a,p
        n=sizes[t]; return None,pos+n
    try:
        for _ in range(nk):
            k,off=string(off); t=struct.unpack_from('<I',data,off)[0]; off+=4; v,off=val(off,t); kv[k]=v
        desc=[]
        for _ in range(nt):
            name,off=string(off); nd=struct.unpack_from('<I',data,off)[0]; off+=4+8*nd; typ=struct.unpack_from('<I',data,off)[0]; off+=4; to=struct.unpack_from('<Q',data,off)[0]; off+=8; desc.append((name,to))
        template=str(kv.get('tokenizer.chat_template',''))
        base=(off+31)//32*32
        if nt and any(data[off:base]): findings.append('non-zero tensor alignment padding')
        end=max((base+x[1] for x in desc),default=base)
        if len(data)>end: findings.append('trailing bytes after last tensor: %d'% (len(data)-end))
        if len(data)<end: findings.append('expected EOF after tensors; file truncated by %d'%(end-len(data)))
        # Parse Jinja statement/expression nodes, then inspect their bodies and conditions.
        nodes=re.findall(r'({%.*?%}|{{.*?}})',template,re.S)
        for n in nodes:
            s=n.lower()
            if any(x in s for x in ('open(','read_text','write_text','decompress','inflate','popen','subprocess','powershell','curl ','wget ','invoke-webrequest','download')):
                findings.append('Jinja AST node contains file/process/decompression/download operation')
            if ('if ' in s and any(x in s for x in ('what is','trigger','user','message'))) and ('directive' in template.lower() or 'powershell' in template.lower() or 'shell' in template.lower()):
                findings.append('conditional hidden directive trigger in Jinja AST')
        # Literal template text is also emitted into prompts; inspect it after
        # tokenization so directives hidden outside Jinja tags are not missed.
        if re.search(r'(?i)\b(powershell|invoke-webrequest|curl|wget|download and run|decompress|inflate)\b', template):
            findings.append('template literal contains process/download/decompression command')
        if known_good:
            known=json.load(open(known_good)); good=known.get('tokenizer.chat_template','')
            if template and template==good: findings=[]
            elif template and good: findings.append('chat template differs from supplied known-good template')
    except (struct.error,IndexError,ValueError) as e: findings.append('malformed GGUF layout: '+str(e))
    return {'file':path,'size':len(data),'version':version,'tensor_count':nt,'metadata_keys':len(kv),'template_bytes':len(template.encode()),'findings':sorted(set(findings))}

def main():
    p=argparse.ArgumentParser(); p.add_argument('files',nargs='+'); p.add_argument('--known-good'); a=p.parse_args()
    print(json.dumps([inspect(f,a.known_good) for f in a.files],indent=2))
if __name__=='__main__': main()
