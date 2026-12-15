"""Offline Ed25519 release and reviewer signing. Keep private inputs outside the checkout."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from review_build import BUILD, REVIEW, RECORD, ROOT, bounded_file, check, subject
from pr0tect.coverage import fingerprint
from pr0tect.profile import Invalid, _unique
from pr0tect.publisher import sign, public, verify
from pr0tect.store import stamp, utcnow


def prepare(candidate, key, *, signature=None, findings=None, result=None, publisher=None):
    if signature is None:
        return dict(build_signature=sign(key,BUILD,candidate))
    verify(publisher,BUILD,candidate,signature)
    assessment=dict(subject=fingerprint(candidate),findings=hashlib.sha256(findings).hexdigest(),
                    reviewed_at=stamp(utcnow()),result=result)
    packet=dict(build_signature=signature,assessment=assessment,review_signature=sign(key,REVIEW,assessment))
    check(packet,candidate,findings,publisher_key=publisher,reviewer_key=public(key),now=utcnow())
    return packet


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role',choices=['publisher','reviewer'])
    parser.add_argument('--key',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--publisher-key')
    parser.add_argument('--signature',type=Path)
    parser.add_argument('--findings',type=Path)
    parser.add_argument('--result',choices=['reviewed','findings-open'])
    args=parser.parse_args()
    fields=(args.publisher_key,args.signature,args.findings,args.result)
    if (args.role=='reviewer' and not all(fields)) or (args.role=='publisher' and any(fields)):
        parser.error('Only the reviewer supplies publisher key, signature file, findings and result. All four are required.')
    if any(p.resolve().is_relative_to(ROOT.resolve()) for p in [args.key,args.output,args.findings] if p):
        parser.error('Keep signing files and private findings outside the repository.')
    meta=args.key.lstat()
    if not sys.stdin.isatty() or not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_mode&0o077:
        parser.error('Use a private console and an owner-only encrypted Ed25519 key file.')
    candidate=subject()
    if candidate!=json.loads(RECORD.read_bytes(),object_pairs_hook=_unique):
        parser.error('Build inventory mismatch.')
    password=getpass.getpass('Encrypted PEM passphrase: ').encode()
    if not password:
        parser.error('An encrypted signing key is required.')
    key=load_pem_private_key(bounded_file(args.key,16384),password)
    if not isinstance(key,Ed25519PrivateKey):
        parser.error('Ed25519 key required.')
    inputs={}
    if args.role=='reviewer':
        signature=json.loads(bounded_file(args.signature,4096),object_pairs_hook=_unique)['build_signature']
        if not isinstance(signature,str):
            parser.error('Missing publisher signature.')
        inputs=dict(signature=signature,publisher=args.publisher_key,result=args.result,
                    findings=bounded_file(args.findings,16*1024*1024))
    packet=prepare(candidate,key,**inputs)
    with args.output.open('x') as out:
        os.fchmod(out.fileno(),0o600)
        json.dump(packet,out,sort_keys=True)
    print('Written detached evidence for',fingerprint(candidate))


if __name__=='__main__':
    try:
        main()
    except (Invalid,OSError,ValueError,TypeError,KeyError):
        sys.exit('No verified signing output. Check key, candidate, evidence and output location.')
