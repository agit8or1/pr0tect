# SSH transport and authentication events

The [SSH monitor](../pr0tect/ssh_monitor.py) applies the local TCP relay's source, connection and idle limits. The relay cannot determine authentication from SSH traffic alone. A trusted server adapter must match the actual origin socket and its peer while the session is live. A fresh opaque reference ties one final outcome to that stream. A second decision, a mismatched reference or an event after disconnect is refused. A stream that ends without an event counts as unknown.

## Linux acceptance

The [native check](../scripts/ssh_lab.py) requires an unprivileged Linux test account, OpenSSH client tools and the OpenSSH server executable. Run it only inside an isolated test environment.

```sh
PYTHONPATH=. python scripts/ssh_lab.py
python -m unittest discover -s scripts -p test_ssh_monitor.py
```

The check generates temporary host and client key pairs outside the inventory, pins the host key and runs one server process on one accepted loopback socket. It does not start a system service or change the user's SSH configuration. Password and interactive login, agent use, forwarding, terminals and shell sessions are disabled. The fixture checks for a successful public-key authentication event from that process. Only the result and the socket reference enter the monitor. No credentials, user names, public key fingerprints, raw server logs or traffic bodies appear in the report.

Four December 14 runs with OpenSSH 10.0p2 each recorded one source denial, one capacity denial and one matched authentication. The [automated checks](../scripts/test_ssh_monitor.py) also exercised two simultaneous sessions, wrong references, negative outcomes, replay and unconfirmed disconnect. The native run is separate from ordinary CI.

This is a local trusted adapter. An external server needs an independently authenticated event channel and reliable session attribution. The relay does not inspect commands or establish SFTP compatibility. A successful login does not establish MFA.
