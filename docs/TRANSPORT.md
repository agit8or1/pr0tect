# TCP and UDP loopback lab

The [relay](../pr0tect/relay.py) listens on IPv4 127.0.0.1 and forwards only to another port on the same address. Use a disposable host or isolated network namespace with a synthetic origin. An IP filter cannot distinguish local users. Do not point the relay at a management endpoint or chain relays together.

Run one command per foreground process from an enrolled workspace. The example assumes an echo fixture on port 18080 for each transport. The administrator enters the normal passphrase and authenticator code.

```sh
python -m pr0tect --as atlas/operator relay-lab tcp 18080 --port 18081 --allow 127.0.0.1/32 --limit 16 --idle 30
python -m pr0tect --as atlas/operator relay-lab udp 18080 --port 18082 --allow 127.0.0.1/32 --limit 16 --idle 30
```

Omit the listener port for automatic selection. Omit all allowed networks to deny every peer. Repeat the allow option for multiple loopback networks. Only ports 1024 through 65535 are selectable. The upstream is mandatory. The operator must remain enabled. Stop with Ctrl+C to close sessions and print aggregate counters.

| Property | TCP | UDP |
| --- | --- | --- |
| Capacity | One slot per connection, including upstream setup | One connected upstream socket per source address and port |
| At capacity | Close new connections | Drop new peers and keep active associations |
| Idle expiry | Either direction refreshes the timer | Requests or replies refresh the timer |
| Bounds | 16 KiB chunks with write backpressure | 16 KiB per datagram, eight queued during association setup |
| Restart | Clients reconnect | Next datagram creates a new association |

The session cap ranges from 1 to 128. Idle time ranges from 0.05 to 3,600 seconds. No payload or address history is stored. These controls operate on connections only. They provide no authentication results, application rules, payload inspection, rate limiting or protocol compatibility guarantee.

## Verification

On December 14, 2026 the [Linux socket tests](../scripts/test_relay.py) denied an unapproved peer on each transport. With one slot and a 250 ms timeout, the first TCP stream echoed 90,000 bytes. The second was closed. Idle expiry freed the slot. Restarting the listener closed the old connection and a new client completed a half-closed exchange. UDP preserved two consecutive datagrams, dropped an extra peer and an oversized message, admitted a new peer after expiry and returned a fresh reply after restart. These were listener restarts on the same host. Host reboot, external networking and sustained load remain unverified.

## Infrastructure visibility matrix

Run `python -m pr0tect infrastructure-demo`. The [wire fixtures](../pr0tect/infrastructure_lab.py) use only temporary loopback ports. On December 14 each protocol first encountered a default-deny relay and then an explicitly allowed loopback peer. The fixture saw exactly one admitted session or datagram per protocol.

| Protocol | Exchange checked at endpoints | What the relay can report | Outside this check |
| --- | --- | --- | --- |
| LDAPv3 over TCP | Anonymous bind, successful response and unbind | Peer admission and connection counts | Directory queries, user authentication, StartTLS and LDAPS |
| SNMPv2c over UDP | Synthetic sysUpTime.0 GET and matching response | Peer admission and datagram counts | SNMPv3, traps, write operations and device community settings |
| MQTT 3.1.1 over TCP | Clean connect, QoS 1 publish and acknowledgment, ping, disconnect | Peer admission and connection counts | Broker authorization, subscriptions, TLS and retained messages |

The [tests](../scripts/test_infrastructure_lab.py) check packet lengths and transaction identifiers. The endpoints use fixed synthetic frames. The relay does not decode application content. These results do not establish interoperability with third-party equipment or support a claim of deep inspection.

## Private service listeners

On December 14 three consecutive [isolated runs](../scripts/private_services_lab.py) passed on Linux. Each listener admitted 127.0.0.1 and refused 127.0.0.2 before connecting upstream. Each relay had one slot. The lab only binds loopback and does not verify routed subnets, network ACLs or production firewall behavior.

| Listener | Allowed operation | Limits |
| --- | --- | --- |
| Redis 7.2.7 | Native client PING returned PONG with persistence disabled | No command inspection, SQL engine, database authorization or TLS claim |
| OpenSSH SFTP | Disposable key and read-only subsystem listed a marker file. A second connection was refused while full | No file inspection, upload or user ACL claim |
| libsmb2 | Native client listed both fixture entries and completed disconnect | Synthetic share only. No Windows domain, durable handles, encryption or file inspection claim |

Use unprivileged disposable Linux with GCC, make, OpenSSH, a clean [Redis checkout](https://github.com/redis/redis/tree/ba181057223b04aba580a01b1b36662430aea4a0) and a clean [libsmb2 checkout](https://github.com/sahlberg/libsmb2/tree/6923153c5ee8feb054649b1dbd02d5d70c24e33b). The [fixture build](../scripts/smb_fixture.sh) restricts the example server to loopback and requires successful disconnect in the sample client. It places binaries in a temporary directory. Only aggregate outcomes are printed.

```sh
make -C ../redis-ref MALLOC=libc BUILD_TLS=no redis-server redis-cli
smb=$(bash scripts/smb_fixture.sh ../smb-ref)
PYTHONPATH=. python scripts/private_services_lab.py ../redis-ref/src "$smb"
PYTHONPATH=. python scripts/ssh_lab.py
```

## SIP signaling

Four consecutive Linux runs on December 14 registered two native PJSUA clients on a disposable [two-extension lab PBX](../scripts/sip_lab.py) through the UDP relay. Each call completed INVITE, 200, ACK, BYE and 200. The switch routes only between the two known local sockets. Clients use null audio and loopback media sockets. The gateway sees UDP counters only. The fixture keeps dialog state in memory and prints only method outcomes and counts. [Tests](../scripts/test_sip_lab.py) cover mismatched registrations, an unknown destination, premature hangup, premature ACK and a body marker absent from retained state.

This is a single fixed call path. It does not establish support for external trunks, SIP authentication, retransmission, NAT traversal, TLS, audio quality or media inspection. To reproduce with a disposable Linux build of PJSUA 2.15.1 (revision 7de6e686fee1642f5443a3f39f0e5ad5e478a117), run the following as an unprivileged user. The binary is only needed for this interoperability check.

```sh
PYTHONPATH=. python scripts/sip_lab.py /path/to/pjsua
python -m unittest discover -s scripts -p test_sip_lab.py
```

## RD Gateway transport rehearsal

Run the following command in a disposable Linux workspace. It creates a temporary certificate issuer, a synthetic HTTPS endpoint and a separate UDP echo service. All addresses are loopback. The command accepts no external destination, identity or private key.

```sh
python -m pr0tect rd-gateway-demo --seconds 300 --udp
```

The [HTTPS check](../pr0tect/rd_gateway_lab.py) refuses a source outside the list and opens two independently verified TLS streams. A third connection must be refused while both slots are in use. Each stream exchanges a fresh 16-byte value at least every five seconds. Both connections must survive the selected period with no idle expiry. The test then closes the relay, checks that the old sockets disconnect and verifies a fresh exchange after restart.

The optional datagram check separately verifies source denial, round trips, idle expiry and readmission. Omitting `--udp` leaves UDP untested. This fixture cannot establish a Windows tunnel or confirm a remote logon. Both native RD Gateway paths remain uncovered, even when the transport checks pass. Desktop contents are outside inspection scope. Record the client and server versions, reconnect outcome and actual session duration separately in a native lab before granting either roadmap item.

On December 14 the isolated Linux run measured 300,005 ms with 61 rounds on each HTTPS stream. A disallowed source and an over-capacity connection were refused. Both sessions ended when the relay stopped and a new TLS exchange succeeded after restart. The UDP fixture separately completed two round trips with one intervening expiry and one denied source. Both native RD Gateway coverage fields remained `uncovered`.

## VPN transport scope

Use the following checks on a disposable Docker worker. Build dependencies are fetched during image creation. The test containers have loopback networking only, no host volumes, no device access and no network administration privileges. The fixtures use disposable keys, never load a customer profile and never modify host routing. Only the test peers handle keys and inner messages.

```sh
PR0TECT_NATIVE_LAB=vpn python -m unittest discover -s scripts -p test_00_native.py
PR0TECT_NATIVE_LAB=wireguard python -m unittest discover -s scripts -p test_00_native.py
PR0TECT_NATIVE_LAB=ipsec python -m unittest discover -s scripts -p test_00_native.py
```

| Path | What the check measures | Outside the check |
| --- | --- | --- |
| [OpenVPN](../scripts/vpn/run.py) | A native server and client complete mutual TLS over UDP and TCP. The relay refuses a second source on each transport. | The null device carries no application traffic. No routes, DNS configuration or client deployment. |
| [WireGuard](../scripts/wireguard/pair.go) | Two in-memory userspace peers exchange a synthetic message through one allowed UDP association. | No kernel interfaces, host routes, roaming, peer provisioning or site-to-site deployment. |
| [IPsec](../scripts/ipsec/run.py) | A pair of temporary security associations exchanges authenticated ESP data inside UDP. Endpoints check bytes in both directions. | The relay supports TCP and UDP only. It cannot relay native ESP. IKE, key negotiation, NAT detection and vendor clients remain untested. |

The outer source policy does not identify the user or enforce policy inside a tunnel. No desktop, file or application inspection is claimed. A successful fixture cannot authorize a production VPN rollout.

### VPN compatibility results

The December 14 isolated runs produced the following evidence.

- [OpenVPN](https://github.com/agit8or1/pr0tect/actions/runs/49375602934) initialized mutual TLS separately over TCP and UDP. Each transport admitted one source and refused another. Both peers used null devices.
- [WireGuard](https://github.com/agit8or1/pr0tect/actions/runs/49378415778) verified a synthetic round trip inside the encrypted tunnel and one refused source at the UDP relay. No host adapter was created.
- [IPsec](https://github.com/agit8or1/pr0tect/actions/runs/49377203760) used synthetic, established AES-GCM security associations. The endpoints verified 32, 512 and 1,200 bytes in both directions through the UDP relay. Another source was refused. This evaluates the encapsulated data path only. Treat IKE and native ESP as uncovered.

## Multiple isolated listeners

Use an enrolled administrator to check a [TCP and UDP plan](../examples/transport-group.json) with `python -m pr0tect --as atlas/operator transport-group examples/transport-group.json --check`. Review both upstream ports, networks and limits. Replace `--check` with `--approve SHA256` using the printed digest to start. The listeners accept only IPv4 loopback clients. A file change requires another review. Up to 16 listeners can share a limit of 256 total slots. Duplicate bindings and relay chains are rejected. No listener admits traffic until all ports bind and authorization is rechecked. Failure closes the group. Administrator revocation is checked each second. Stop with Ctrl+C. A running listener alone cannot establish application health or authentication.
