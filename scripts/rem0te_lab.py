"""Use a pinned Rem0te checkout with disposable approval and reporting keys."""
import json
from pathlib import Path
import subprocess
import sys
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import test_rem0te
from pr0tect import rem0te


def exercise(checkout):
    case = test_rem0te.PatchEvidence()
    try:
        case.setUp()
        packet = case.packet()
        inventory = {k:v for k,v in case.report.items()
                     if k not in ('state','updateState','installedAt','update')}
        data = dict(approval=case.approval,approvalSignature=packet['approvalSignature'],
                    inventory=inventory,installedAt=case.report['installedAt'],
                    key=case.keys[0].public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode())
        out = subprocess.check_output(['node',Path(__file__).with_suffix('.mjs'),checkout],
                                      input=json.dumps(data).encode(),timeout=10)
        lab = json.loads(out)
        statuses = [rem0te.assess(case.inv,'portal',p,case.pins[0],lab['pin'])['status']
                    for p in lab['packets']]
        case.assertEqual(statuses,['verified','patch-unverified','patch-unverified','restart-unverified','unknown'])
        print(statuses)
    finally:
        case.doCleanups()


if __name__=='__main__':
    exercise(sys.argv[1])
