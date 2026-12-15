"""Local trust anchors for detached publisher and reviewer evidence."""
import hashlib
import json
import os
import re
import stat

from .coverage import fingerprint
from .profile import Invalid, _shape, _unique, _utc
from .publisher import verify
from .store import stamp, utcnow

BUILD = 'pr0tect-reviewed-build-v1'
REVIEW = 'pr0tect-independent-review-v1'


def keys(publisher, reviewer):
    if (not all(isinstance(k,str) and re.fullmatch('[a-f0-9]{64}',k) for k in (publisher,reviewer))
            or publisher == reviewer):
        raise Invalid('Two distinct trusted public keys are required.')


def attest(packet, candidate, *, publisher_key, reviewer_key, now):
    _shape(packet, {'build_signature','assessment','review_signature'})
    decision = packet['assessment']
    _shape(decision, {'subject','findings','reviewed_at','result'})
    keys(publisher_key,reviewer_key)
    if not all(isinstance(packet[k],str) and re.fullmatch('[a-f0-9]{128}',packet[k])
               for k in ('build_signature','review_signature')):
        raise Invalid('Expected detached signatures.')
    verify(publisher_key, BUILD, candidate, packet['build_signature'])
    verify(reviewer_key, REVIEW, decision, packet['review_signature'])
    if (decision['subject'] != fingerprint(candidate)
            or not isinstance(decision['findings'],str)
            or not re.fullmatch('[a-f0-9]{64}',decision['findings'])
            or decision['result'] not in ('findings-open','reviewed')
            or not isinstance(decision['reviewed_at'],str) or _utc(decision['reviewed_at']) > now):
        raise Invalid('Review subject, date or findings mismatch.')
    return dict(verified=True, result=decision['result'], subject=decision['subject'],
                reviewed_at=decision['reviewed_at'], checked=stamp(now), deployment_authorized=False)


def check(packet, candidate, findings, *, publisher_key, reviewer_key, now):
    report=attest(packet,candidate,publisher_key=publisher_key,reviewer_key=reviewer_key,now=now)
    if not findings.strip() or packet['assessment']['findings']!=hashlib.sha256(findings).hexdigest():
        raise Invalid('Review findings mismatch.')
    return report


def local_file(path, limit):
    if path is None:
        return None
    try:
        fd=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,'rb') as stream:
        meta=os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or meta.st_mode & 0o022:
            raise Invalid('Untrusted release configuration.')
        raw=stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise Invalid('Invalid release configuration size.')
    return raw


def policy(path):
    raw = local_file(path, 16384)
    if raw is None:
        return None
    config = json.loads(raw, object_pairs_hook=_unique)
    _shape(config,{'publisher','reviewer','revoked'})
    keys(config['publisher'],config['reviewer'])
    if not isinstance(config['revoked'],list) or any(
            not isinstance(r,str) or not re.fullmatch('[a-f0-9]{40}',r) for r in config['revoked']):
        raise Invalid('Invalid revoked revisions.')
    return config


def validate(evidence, target, config):
    _shape(evidence,{'manifest','packet'})
    doc=evidence['manifest']
    _shape(doc,{'project','revision','schema','package_sha256','files','requirements'})
    if (doc['project']!='agit8or1/pr0tect' or doc['schema']!=BUILD
            or any(doc[k]!=target[k] for k in ('revision','package_sha256'))
            or doc['revision'] in config['revoked']):
        raise Invalid('Release does not match the selected package or is revoked.')
    files=doc['files']
    if not isinstance(files,dict) or 'pr0tect/release_trust.py' not in files:
        raise Invalid('Candidate lacks signed update support.')
    table=hashlib.sha256()
    for name,digest in sorted(files.items()):
        if (not isinstance(name,str) or '\0' in name or not isinstance(digest,str)
                or not re.fullmatch('[a-f0-9]{64}',digest)):
            raise Invalid('Invalid file record.')
        table.update((name+'\0'+digest+'\n').encode())
    if table.hexdigest()!=target['package_sha256']:
        raise Invalid('Manifest file table mismatch.')
    report=attest(evidence['packet'],doc,publisher_key=config['publisher'],
                  reviewer_key=config['reviewer'],now=utcnow())
    if report['result']!='reviewed':
        raise Invalid('Open review findings.')
    return report['reviewed_at']
