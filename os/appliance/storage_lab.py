"""Test actual ext4 persistence and isolated ENOSPC recovery in a disposable VM.

Attach only an expendable copy of the Build 31 disk; never a deployed volume.
Run twice, with the same copied disk, from the isolated appliance test kernel.
"""
from pathlib import Path
import os
import subprocess

import incidents
import storage


def cmd(*args):
    subprocess.run(args,check=True,timeout=10)


def main():
    assert Path('/lab-only').is_file()
    cmd('mount','-t','ext4','-o','nodev,noexec,nosuid','/dev/vda2','/data')
    root=Path('/data/rc1-storage-lab')
    try:
        stat=storage.status()
        assert stat['state']=='Mounted' and 0 < stat['free'] < stat['total']
        print('PASS actual data volume capacity reported',flush=True)
        root.mkdir(exist_ok=True)
        history=root/'incidents.json'
        if history.exists():
            state=incidents.Incidents(history)
            assert len(state.history)==64 and state.serial==81
            assert any(row['id']==80 and row['ack']=='lab-admin' for row in state.history)
            assert state.history[0]['message']=='lab-admin acknowledged incident #80'
            state.event('cold-boot test')
            assert state.serial==82
            print('PASS bounded incident history, acknowledgment and serial survive cold reboot',flush=True)
            history.unlink()
            root.rmdir()
            print('STORAGE LAB PASSED',flush=True)
        else:
            state=incidents.Incidents(history)
            for i in range(80):
                state.event(f'lab incident {i+1}','warning')
            state.acknowledge(80,'lab-admin')
            assert len(state.history)==64 and state.serial==81 and not state.persistence_error
            assert len(storage.read_history(history))==64
            print('PASS persisted history capped at 64 entries',flush=True)
            invalid=root/'invalid'
            invalid.write_text('not JSON')
            assert not storage.read_history(invalid)
            invalid.unlink()
            print('PASS malformed history safely rejected',flush=True)
            # Limit the failure fixture to a 1 MiB temporary filesystem, not
            # the appliance data partition or a host filesystem.
            small=Path('/tmp/low-space')
            small.mkdir()
            cmd('mount','-t','tmpfs','-o','size=1m,nodev,noexec,nosuid','tmpfs',str(small))
            try:
                old=small/'history.json'
                storage.write_history(old,[state.history[0]])
                before=old.read_bytes()
                with (small/'fill').open('wb') as f:
                    try:
                        while True:
                            f.write(b'x'*4096)
                    except OSError as e:
                        assert e.errno==28
                trial=incidents.Incidents(old)
                trial.event('write must fail','warning')
                assert trial.persistence_error and old.read_bytes()==before
                assert not list(small.glob('.history-*'))
                (small/'fill').unlink()
                trial.event('recovered','warning')
                assert not trial.persistence_error and storage.read_history(old)[0]['message']=='recovered'
                print('PASS ENOSPC retains old file, removes temporary file, reports failure and recovers',flush=True)
            finally:
                cmd('umount',str(small))
            print('STORAGE PHASE ONE PASSED',flush=True)
        os.sync()
    finally:
        cmd('umount','/data')


if __name__=='__main__':
    main()
