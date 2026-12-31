"""Run in a disposable QEMU guest to check inspection startup diagnostics.

The optional development sensor.py patch, not a changed release image, is
under test. No real traffic or host appliance interfaces are used.
"""
from pathlib import Path
import subprocess
import sensor
import lan

assert Path('/lab-only').is_file()
subprocess.run(['ip','link','add','lab0','type','veth','peer','name','lab1'],check=True,timeout=5)
subprocess.run(['ip','link','set','lab0','up'],check=True,timeout=5)
subprocess.run(['ip','link','set','lab1','up'],check=True,timeout=5)
config={'lan':'lab0','advanced':{'inspect':{'assets':[],'catalog':[],'approved':[],'training':[],'protocols':['dns']}}}
try:
    proc=sensor.start(config)
except ValueError as exc:
    print('INSPECTION STARTUP REJECTED:',str(exc),flush=True)
else:
    try:
        print('INSPECTION STARTUP READY:',sensor.report(config,proc)['state'],flush=True)
    finally:
        lan.stop(proc)
