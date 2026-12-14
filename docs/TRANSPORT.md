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
