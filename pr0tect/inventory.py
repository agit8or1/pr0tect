"""Static CRS metadata and package integrity. Engine acceptance is recorded separately."""
from collections import Counter
from pathlib import Path
import hashlib
import re

RULES = 'usr/share/modsecurity-crs/rules'
SETUP = 'etc/modsecurity/crs/crs-setup.conf'
CATEGORIES = {
    'sqli':'SQL injection','xss':'Cross-site scripting','rce':'Remote code execution',
    'lfi':'Local file inclusion','rfi':'Remote file inclusion','injection-php':'PHP injection',
    'injection-nodejs':'Node.js injection','protocol':'HTTP protocol','fixation':'Session fixation',
    'dos':'Denial of service'
}
HINTS = {
    'traversal':'Directory traversal','smuggling':'Request smuggling','splitting':'Request splitting',
    'command injection':'Command injection','unicode':'Unicode normalization','encoding':'Encoding',
    'multipart':'Multipart','upload':'File upload','scanner':'Scanner','ldap':'LDAP','ssrf':'SSRF',
    'xxe':'XXE','xml injection':'XML injection','nosql':'NoSQL','template injection':'Template injection',
    'java':'Java','data leakage':'Information disclosure','authentication':'Authentication',
    'session':'Session','bot detection':'Bot detection'
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def directives(text):
    pending = ''
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        pending += line
        if line.endswith('\\'):
            pending = pending[:-1]+' '
        else:
            yield pending
            pending = ''
    if pending:
        raise ValueError('unfinished continuation')


def fields(line):
    # ModSecurity operators are quoted independently from the trailing action list.
    tokens = re.findall(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\S+''',line)
    return [v[1:-1] if v[0]==v[-1] and v[0] in "\"'" else v for v in tokens]


def parse(path):
    rows, controls = [], []
    parent = None
    for line in directives(path.read_text()):
        parts = fields(line)
        kind = parts[0].lower()
        if kind not in ('secrule','secaction'):
            if kind.startswith(('secruleremove','secruleupdate','secruleengine','include','secdefaultaction')):
                controls.append(line)
            continue
        index = 3 if kind=='secrule' else 1
        actions = parts[index] if len(parts)>index else ''
        meta = {}
        for item in re.findall(r"""(?:[^,'"]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")+""",actions):
            key,_,value = item.strip().partition(':')
            meta.setdefault(key.lower(),[]).append(value.strip(" '\""))
        def first(k,default=''):
            return meta.get(k,[default])[0]
        code = first('id')
        if parent:
            if code or kind!='secrule':
                raise ValueError('broken chain '+parent['id'])
            row = parent
            row['chain'] += 1
            row['definition'] = hashlib.sha256((row['definition']+line).encode()).hexdigest()
        else:
            if not code.isdecimal() or len(meta['id'])!=1:
                raise ValueError('invalid rule ID near '+line[:15])
            row = dict(id=str(int(code)),label=first('msg',parts[0]+' · '+path.stem),
                       definition=hashlib.sha256(line.encode()).hexdigest(),directive=parts[0],severity=first('severity','Unknown').upper(),
                       source=path.name,level='—',chain=0,refs=[],tags=[],cves=[],categories=[],
                       exclusions=[],version=first('ver'),loaded=False,rce=False)
            rows.append(row)
        for tag in meta.get('tag',[]):
            tag = tag.lower()
            if tag.startswith('attack-'):
                row['tags'].append(tag[7:])
            if tag.startswith('paranoia-level/'):
                row['level'] = tag.split('/')[-1]
        row['refs'].extend(meta.get('ref',[]))
        for val in meta.get('ctl',[]):
            if 'remove' in val.lower() or 'ruleengine' in val.lower():
                row['exclusions'].append(val)
        if kind=='secrule':
            row['exclusions'].extend(v for v in parts[1].split('|') if v.startswith('!'))
        for v in meta.get('setvar',[]):
            if 'paranoia_level=' in v or 'anomaly_score_threshold=' in v:
                controls.append(code+' '+v)
        info = ' '.join(meta.get('msg',[])+meta.get('tag',[])+row['refs'])
        row['cves'] = sorted(set(row['cves']+re.findall(r'\bCVE-\d{4}-\d{4,}\b',info.upper())))
        row['rce'] = 'rce' in row['tags']
        labels = [CATEGORIES.get(t,t) for t in row['tags']]
        labels += [v for k,v in HINTS.items() if k in first('msg').lower()]
        if path.name.startswith('RESPONSE-'):
            labels.append('Response')
        row['categories'] = sorted(set(labels or ['Control / unclassified']))
        parent = row if 'chain' in meta else None
    if parent:
        raise ValueError('unfinished chain '+parent['id'])
    return rows,controls


def inventory(root, expected=None):
    folder = root/RULES
    files = sorted(folder.glob('*.conf'))
    errors, rows, controls, hashes = [], [], {}, {}
    comment_cves = {}
    package = root/'var/lib/dpkg/info/modsecurity-crs.list'
    version = 'Unknown'
    modified = []
    extras = []
    if expected is None and package.is_file():
        expected = [s.lstrip('/') for s in package.read_text().splitlines()
                    if s.startswith('/'+RULES+'/') or s.startswith('/etc/modsecurity/crs/')]
        for section in (root/'var/lib/dpkg/status').read_text().split('\n\n'):
            if section.startswith('Package: modsecurity-crs\n') and 'Status: install ok installed' in section:
                version = re.search(r'^Version: (.+)',section,re.M)[1]
                # dpkg's file table reports drift only. Release trust uses SHA-256 and OpenPGP.
                checks = (package.with_suffix('.md5sums')).read_text()
                for line in (checks+'\n'+section).splitlines():
                    parts = line.split()
                    if len(parts)!=2:
                        continue
                    if parts[0].startswith('/etc/modsecurity/crs/'):
                        parts.reverse()
                    digest,rel = parts
                    rel = rel.lstrip('/')
                    if rel in expected and (root/rel).is_file():
                        value = hashlib.md5((root/rel).read_bytes(),usedforsecurity=False).hexdigest()
                        if value!=digest:
                            modified.append(rel)
        if version=='Unknown':
            errors.append('Package is not fully installed')
        extras = [p.name for p in files if RULES+'/'+p.name not in expected]
        for rel in expected:
            if rel.startswith('etc/') and rel!=SETUP and (root/rel).is_file():
                hashes[Path(rel).name] = sha(root/rel)
                # The gateway historically does not include Apache's optional exclusion files.
                controls[Path(rel).name] = ['Not loaded by gateway']
    if not expected or not files or not any(p.name.startswith('REQUEST-') for p in files):
        errors.append('Missing package inventory or request rules')
    for rel in expected or []:
        if not (root/rel).is_file():
            errors.append('Missing '+rel)
    for path in sorted(folder.glob('*')):
        if path.is_file():
            hashes[path.name] = sha(path)
    for path in [root/SETUP,*files]:
        try:
            hashes[path.name] = sha(path)
            entries,config = parse(path)
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if line.lstrip().startswith('#'):
                    for cve in set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', line.upper())):
                        comment_cves.setdefault(cve, []).append([path.name, number])
            if config:
                controls[path.name] = config
            rows.extend(entries)
        except (ValueError,OSError) as exc:
            errors.append(path.name+' '+str(exc)[:90])
    for rel in modified:
        if rel.startswith(RULES+'/'):
            errors.append('Package content changed: '+rel)
    counts = Counter(r['id'] for r in rows)
    errors.extend('Duplicate ID '+k for k,n in counts.items() if n>1)
    return dict(comment_cves=comment_cves,modified=modified,extras=extras,package=version,source='dpkg modsecurity-crs' if package.exists() else 'Staged CRS',
                files=[p.name for p in files],hashes=hashes,controls=controls,rows=rows,
                ids=sorted(counts),errors=errors,loaded=[],ready=False,effective=None,active=None)


def policy_rules(manifest: dict) -> dict | None:
    """Loaded attack-tagged rules within the selected level, before request conditions."""
    level = manifest['settings'].get('level')
    if level not in (1, 2, 3, 4):
        return None
    accepted = set(manifest['accepted_ids']).difference(manifest.get('removed', ()))
    levels = {str(i) for i in range(1, level + 1)}
    return {r['id']: r.get('definition') for r in manifest['rows']
            if r['id'] in accepted and r['directive'] == 'SecRule'
            and r['tags'] and r['level'] in levels}
