"""Bounded AI proposals from administrator-approved alternatives. No raw text to models."""
import json
import re
from . import intel_feeds as feeds
from .profile import Invalid

PURPOSES=('administration','configuration','diagnostics','export','import','setup','upload','other')
IMPACT=('restricted','routine','shared')
FIXTURES=('account','application','static')
RISK=('low','medium','high')


class ChoicePrompt(str):
    """Local providers can constrain decoding before the independent output checks."""

    @staticmethod
    def format_spec():
        schema=dict(type='object',properties=dict(
            include=dict(type='array',items=dict(type='integer',minimum=1,maximum=8),maxItems=8),
            risk=dict(type='string',enum=list(RISK)),control=dict(type='string',enum=list(FIXTURES))),
            required=['include','risk','control'],additionalProperties=False)
        return dict(type='json_schema',json_schema=dict(name='path_selection',strict=True,schema=schema))


def choices(paths,labels):
    feeds.require(type(labels) is list and len(labels)==len(paths),'Classify every candidate path.')
    result=[]
    for i,label in enumerate(labels,1):
        feeds.require(type(label) is dict and set(label)=={'purpose','usage'} and
                      label['purpose'] in PURPOSES and label['usage'] in IMPACT,'Select a purpose and usage.')
        # Only values from closed vocabularies may cross the model boundary.
        result.append(dict(id=i,purpose=label['purpose'],usage=label['usage']))
    return result


def decision(value,options):
    feeds.require(isinstance(value,dict) and set(value)=={'include','risk','control'}
                  and value['risk'] in RISK and value['control'] in FIXTURES,
                  'Unexpected model output. No proposal was created.')
    ids=value['include']
    eligible={row['id'] for row in options if row['usage']!='shared'}
    feeds.require(type(ids) is list and 0<len(ids)<=len(options)
                  and all(type(i) is int and i in eligible for i in ids) and len(set(ids))==len(ids),
                  'The model declined or selected an invalid or shared path. No proposal was created.')
    return sorted(ids)


async def review(owner,service,code,method,options,current):
    cfg=owner.state['ai']
    feeds.require(cfg['enabled'] and not owner.state['suspend'],'Enable a provider and resume patch review first.')
    feeds.require(any(r['usage']!='shared' for r in options),'Shared paths cannot be selected.')
    signals={}
    for row in owner.assessment():
        if row['service']==service and row['cve']==code and row['status']=='affected':
            signals={k:row[k] for k in ('score','epss','kev') if type(row[k]) in (bool,float,int)}
            break
    # Strict ID validation also takes place in mitigation_record before either call.
    feeds.require(re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',code) and method in ('GET','POST'))
    inputs=json.dumps(dict(cve=code,method=method,signals=signals,candidates=options),allow_nan=False)
    instruction=(' Evaluate a temporary HTTP path restriction for the supplied advisory. '
        'Only consider numbered candidates documented by the operator. Exclude shared paths. '
        'Prefer the smallest justified scope and return an empty list if uncertain. '
        'Estimate the risk to legitimate users. Select an additional benign regression family. '
        'Return exactly one JSON object with include (array of integer IDs), risk (low, medium or high), '
        'and control (account, application or static). Data follows. '+inputs)
    replies=[]
    for role,prefix in [('model','Draft a proposal.'),('reviewer','Independently review the candidate set.')]:
        current()
        feeds.require(owner.state['ai'] is cfg,'AI settings changed. Retry.')
        vote=await owner.model_call(cfg,cfg[role],ChoicePrompt(prefix+instruction))
        current()
        replies.append((decision(vote,options),vote))
    ids=replies[0][0]
    if ids!=replies[1][0]:
        raise Invalid('Models disagree about the paths. Review the mitigation and try again.')
    risk=max((v['risk'] for _,v in replies),key=RISK.index)
    controls=sorted({v['control'] for _,v in replies})
    return dict(method=method,model=cfg['model'],reviewer=cfg['reviewer'],signals=signals,
                include=ids,candidates=options,risk=risk,controls=controls)


def research(owner,query):
    """Private keyword and phrase matching over service evidence, with no provider call."""
    term=query.get('question')
    offset=query.get('offset',0)
    feeds.require(type(term) is str and 1<=len(term.strip())<=200 and type(offset) is int
                  and 0<=offset<=50000,'Enter up to 200 characters and a valid result offset.')
    text=term.casefold()
    tags={'rce':('rce','remote code execution','arbitrary code execution','command execution'),
          'sql injection':('sql injection','sqli'),'xss':('xss','cross-site scripting','cross site scripting'),
          'ssrf':('ssrf','server-side request forgery','server side request forgery')}
    filters={'exploited':('kev','kevs','exploited'),'no active check':('uncovered','gaps','gap'),
             'critical':('critical',),'uncertain':('uncertain','unknown')}
    keys=[]
    for k,phrases in {**tags,**filters}.items():
        for phrase in phrases:
            pattern=r'\b'+re.escape(phrase)+r'\b'
            if re.search(pattern,text):
                if k not in keys:
                    keys.append(k)
                text=re.sub(pattern,' ',text)
    ignored=set(('please research review find show list get check identify for and our my all the what which are '
                 'vulnerable vulnerabilities vulnerability cves cve protected service services on to me with about '
                 'if whether determine threats attacks attack detection rules generate propose new protection '
                 'latest recent emerging potentially known only in without coverage weak weaknesses signatures').split())
    terms=[t for t in re.findall(r'cve-\d{4}-\d{4,}|[\w.]+',text) if t not in ignored and t!='.']
    feeds.require(keys or terms,'Include a product, vendor, CVE, attack family or coverage filter.')
    rows=[]
    total=0
    for row in owner.assessment():
        if ('uncertain' in keys)!=(row['status']=='unknown'):
            continue
        if ('exploited' in keys and not row['kev'] or 'no active check' in keys and row['active']
            or 'critical' in keys and (row['score'] or 0)<9):
            continue
        title=row['title'].casefold()
        if any(not any(p in title for p in tags[k]) for k in keys if k in tags):
            continue
        words=' '.join(str(row.get(k,'')) for k in ('product','vendor','cve','service','title')).casefold()
        if not all(t in words for t in terms):
            continue
        if offset<=total<offset+25:
            rows.append(row)
        total+=1
    return dict(rows=rows,total=total,filters=keys+terms,analyzed=owner.analyzed,
                inventoried=len(owner.active_assets()),services=len(owner.services()),
                kev_ready='kev' in owner.sources,cve_ready='cve' in owner.sources)
