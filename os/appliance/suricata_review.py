"""Prepare a passive Suricata candidate from locally obtained .rules files.

No downloads or changes to running Suricata. A complete rule syntax test against
the exact target Suricata config is required before a separate approved deployment.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

MAX_FILE=16*1024*1024
MAX_TOTAL=64*1024*1024
MAX_RULES=100_000
NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.rules')
# Only the passive alert action is eligible. Reject rules with unknown options
# that can load external components or write files before passing an engine test.
DENIED={'lua','luajit','filestore','file-store','fileext','dataset','datarep',
        'xbits','hostbits','iprep','flowint','threshold','detection_filter'}
def require(ok,message):
    if not ok:raise ValueError(message)

def options(body):
    fields=[];start=0;quote=False;escape=False
    for i,ch in enumerate(body):
        if escape:escape=False;continue
        if ch=='\\':escape=True;continue
        if ch=='"':quote=not quote;continue
        if ch==';' and not quote:
            item=body[start:i].strip()
            require(item,'Empty rule option')
            key,sep,value=item.partition(':')
            require(re.fullmatch(r'[a-zA-Z0-9_.-]+',key.strip()),'Invalid option keyword')
            fields.append((key.strip().lower(),value.strip() if sep else ''))
            start=i+1
    require(not quote and not escape and not body[start:].strip(),'Ambiguous or incomplete rule')
    return fields

def inventory(directory):
    categories={}
    rules={}
    total=0
    paths=sorted(directory.glob('*.rules'))
    require(0<len(paths)<=256,'Select a bounded rule directory')
    for path in paths:
        require(NAME.fullmatch(path.name),'Invalid category filename')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            require(stat.S_ISREG(os.fstat(f.fileno()).st_mode),'Not a regular rule file')
            raw=f.read(MAX_FILE+1)
        total+=len(raw)
        require(len(raw)<=MAX_FILE and total<=MAX_TOTAL,'Ruleset exceeds quota')
        category=path.stem
        info=dict(category=category,sha256=hashlib.sha256(raw).hexdigest(),active=0,
                  commented=0,eligible=0,excluded=0)
        for lineno,line in enumerate(raw.decode('utf-8').splitlines(),1):
            line=line.strip()
            if not line:continue
            if line.startswith('#'):
                if re.match(r'#\s*(alert|drop|reject|pass|rejectsrc|rejectdst|rejectboth)\s+',line):
                    info['commented']+=1
                continue
            require(len(line)<=32768 and len(rules)<MAX_RULES,'Rule length or count exceeded')
            require('\x00' not in line,'Invalid rule')
            m=re.fullmatch(r'(alert|drop|reject|pass|rejectsrc|rejectdst|rejectboth)\s+[^()]+\((.*)\)',line)
            require(m is not None,f'Unsupported rule format in {category}:{lineno}')
            info['active']+=1
            fields=options(m[2])
            ids=[v for k,v in fields if k=='sid']
            require(len(ids)==1 and re.fullmatch(r'[1-9][0-9]{0,9}',ids[0]),'Exact SID required')
            sid=int(ids[0])
            require(sid<=4294967295 and sid not in rules,'Duplicate or invalid SID')
            rev=[v for k,v in fields if k=='rev']
            require(len(rev)<=1 and (not rev or re.fullmatch(r'[1-9][0-9]{0,9}',rev[0])),'Invalid revision')
            eligible=m[1]=='alert' and not bool({k for k,v in fields}&DENIED)
            info['eligible' if eligible else 'excluded']+=1
            rules[sid]=dict(sid=sid,category=category,eligible=eligible,line=line)
        categories[category]=info
    require(rules,'No active rules')
    return categories,rules

def export(directory,destination,categories,exclude):
    catalog,rules=inventory(directory)
    require(categories and set(categories)<=set(catalog),'Select exact existing categories')
    require(set(exclude)<=set(rules),'Unknown exclusion SID')
    chosen=[r for sid,r in sorted(rules.items()) if r['category'] in categories and r['eligible'] and sid not in exclude]
    require(chosen,'No eligible selected rules')
    # New file only: never overwrite the operator's active rule file.
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            for row in chosen:f.write(row['line']+'\n')
            f.flush();os.fsync(f.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    with destination.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(candidate=str(destination),count=len(chosen),selected=sorted(set(categories)),
                excludedSids=sorted(exclude),sha256=digest,
                state='Unvalidated candidate; not deployed')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rules',type=Path,required=True)
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('inventory')
    e=sub.add_parser('export');e.add_argument('--destination',type=Path,required=True)
    e.add_argument('--category',action='append',required=True);e.add_argument('--exclude-sid',type=int,action='append',default=[])
    args=parser.parse_args()
    if args.command=='inventory':
        categories,rules=inventory(args.rules)
        result=dict(categories=list(categories.values()),count=len(rules),state='Reference only; not deployed')
    else:result=export(args.rules,args.destination,args.category,args.exclude_sid)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
