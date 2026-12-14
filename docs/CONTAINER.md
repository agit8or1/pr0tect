# Isolated Linux container labs

From a checkout matching the [build inventory](build-subject.json), install the pinned Python dependencies and run the following command on a disposable Docker host.

```sh
PYTHONPATH=. python scripts/container_lab.py
```

The [runner](../scripts/container_lab.py) prepares an in-memory archive containing the checked application, examples, dependency list and [Dockerfile](../deploy/Dockerfile). It verifies application file digests before sending the archive to Docker. The recipe and the base image are outside the application digest. A build requires access to the Python base image and package index. The base tag is mutable. Use this only for lab checks.

The default run first exercises three monitor decisions in a disposable container. It then creates a random temporary Docker volume, prepares a synthetic service and reopens it in a second container after a fresh authenticator step. The two runs must report the same certificate fingerprint and profile and policy revisions. They must return HTTP 200 on the configured path and 421 for an unrelated host. The startup count must advance from one to two. The runner removes the temporary volume after the check. The runner applies all runtime restrictions. Invoking the image directly omits those options.

| Setting | Limit |
| --- | --- |
| User and group | 65532, no Linux capabilities or privilege escalation |
| Files | Read-only root, 64 MiB temporary filesystem with execution and device access disabled |
| Host access | No host bind mounts, Docker socket, published ports or external network. Only the persistence exercise mounts a named volume. |
| Resources | One CPU, 512 MiB memory and 64 processes |

Loopback is internal to the container. A host proxy, another container and external clients cannot reach these listeners. External feeds, host networking, production TLS, multi-worker deployment and high availability are outside this check. The disposable container is removed on exit. Docker may retain the local image and build cache.

[Automated checks](../scripts/test_container.py) inspect build contents and runtime flags. On a GitHub-hosted Linux push the additional test builds and runs the image. Set `PR0TECT_CONTAINER_TEST=1` to include that exercise in local test discovery on a Docker host.

## Persistent monitor

The persistent mode supports only the bundled synthetic HTTPS monitor and its loopback origin. Use a dedicated, disposable Docker host with a trusted daemon and an empty named local volume. The helper accepts names beginning with `pr0tect-lab-` followed by 1–48 lowercase letters, digits or hyphens, beginning with a letter or digit. Docker creates the volume if absent. Never reuse a customer volume or share it across concurrent writers.

The following commands document the isolated test procedure. The project remains on installation hold. Each invocation builds the checked source and runs the resulting image by its local digest. Use an interactive terminal and a new authenticator code for each invocation. The authenticator enrollment key is shown during initialization. Protect the terminal and do not record that key in logs.

```sh
export PYTHONPATH=.
python scripts/container_lab.py --volume pr0tect-lab-example --action init
python scripts/container_lab.py --volume pr0tect-lab-example --action prepare
python scripts/container_lab.py --volume pr0tect-lab-example --action check
python scripts/container_lab.py --volume pr0tect-lab-example --action serve
```

| Action | Expected behavior |
| --- | --- |
| init | Enroll the local atlas/operator administrator once in a new workspace |
| prepare | Save the two synthetic profiles and monitor policy together, test both HTTP responses and exit |
| check | Reopen the saved workspace and repeat the startup tests without replacing existing settings |
| serve | Stay in the foreground after the startup checks. Stop with Ctrl+C or Docker stop. Restart with the same volume and fresh sign-in. |

The gateway listens on 127.0.0.1 port 19443 and the origin on port 18443 inside the same network namespace. Docker health checks verify the trusted HTTPS response every minute while serving. Two consecutive failures mark the container unhealthy. These synthetic requests appear in the lab audit history. A failed check never restarts the container or activates enforcement. If the saved profile or policy fails validation, preserve the volume and review the change. Do not prepare it again over existing records.

The only persistent path is the named volume at `/var/lib/pr0tect`. Its private subdirectory belongs to UID 65532 with mode 0700. The database, local authentication material and lab CA keys are sensitive. The host administrator controls access. Docker log capture is disabled for the persistent profile. The volume survives container exit until explicitly removed by its owner. This procedure does not provide unattended restarts, public listeners, external service protection or production key custody.

## Hosted verification

The [persistent container run](https://github.com/agit8or1/pr0tect/actions/runs/49323835838/job/151774107714) on December 14, 2026 exercised the three disposable monitor decisions and the two-container restart. Both containers used the same temporary volume. A new login reopened the saved certificate, service profile and monitor policy. The second startup recorded the next audit entry. The test removed its volume. The separate [resident listener test](../scripts/test_persistent_lab.py) verified the HTTPS health response before shutdown and its absence afterward.

On December 14, 2026 the [Ubuntu verification job](https://github.com/agit8or1/pr0tect/actions/runs/49296667467/job/151677784015) built the image from the checked input archive and ran it with the restrictions above. All three monitor decisions passed. The complete job ran 232 Python tests. This verifies the disposable single-process exercise only.
