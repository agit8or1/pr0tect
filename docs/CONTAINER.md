# Disposable Linux container check

From a checkout matching the [build inventory](build-subject.json), install the pinned Python dependencies and run the following command on a disposable Docker host.

```sh
PYTHONPATH=. python scripts/container_lab.py
```

The [runner](../scripts/container_lab.py) prepares an in-memory archive containing the checked application, examples, dependency list and [Dockerfile](../deploy/Dockerfile). It verifies application file digests before sending the archive to Docker. The recipe and the base image are outside the application digest. A build requires access to the Python base image and package index. The base tag is mutable. Use this only for lab checks.

The container runs a single monitor-mode HTTPS rehearsal with a synthetic origin and temporary workspace. It exits after three decisions. The runner applies all runtime restrictions. Invoking the image directly omits those options.

| Setting | Limit |
| --- | --- |
| User and group | 65532, no Linux capabilities or privilege escalation |
| Files | Read-only root, 64 MiB temporary filesystem with execution and device access disabled |
| Host access | No mounts, Docker socket, published ports or external network |
| Resources | One CPU, 512 MiB memory and 64 processes |

Loopback is internal to the container. A host proxy, another container and external clients cannot reach these listeners. External feeds, host networking, persistent workspaces, production TLS, multi-worker deployment and high availability are outside this check. The disposable container is removed on exit. Docker may retain the local image and build cache.

[Automated checks](../scripts/test_container.py) inspect build contents and runtime flags. On a GitHub-hosted Linux push the additional test builds and runs the image. Set `PR0TECT_CONTAINER_TEST=1` to include that exercise in local test discovery on a Docker host.

## Hosted verification

On December 14, 2026 the [Ubuntu verification job](https://github.com/agit8or1/pr0tect/actions/runs/49296667467/job/151677784015) built the image from the checked input archive and ran it with the restrictions above. All three monitor decisions passed. The complete job ran 232 Python tests. This verifies the disposable single-process exercise only.
