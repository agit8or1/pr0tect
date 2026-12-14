# DNS lab

In the disposable dashboard, open **Services → Test DNS**. The check creates a temporary monitor and resolver on IPv4 loopback. **Run again** starts fresh. The dashboard accepts no target address or query input. It saves no service, changes no resolver setting and reports only counts and sizes.

<img src="images/wizard/dns-mobile.png" width="320" alt="DNS checks on a phone showing a successful TCP retry for 32 records">

## Reproduce

Run from the checkout with the project dependencies available.

```sh
python -m pr0tect dns-demo
python -m unittest discover -s scripts -p test_dns_lab.py
```

For an operator-controlled test, an authenticated inventory administrator can run the following with a synthetic resolver already listening on 127.0.0.1 port 15354 for both transports.

```sh
python -m pr0tect dns-lab 15354 --port 15353 --allow portal.test:A --allow portal.test:AAAA
```

Use only a dedicated offline resolver. A separately supplied resolver controls its own logging and forwarding. Stop with Ctrl+C. The monitor checks administrator access every second. Local processes can use the listener while it runs. Names supplied on the command line may appear in shell history or process listings.

## Linux acceptance

The December 14 run completed seven UDP and six TCP exchanges. The fixture received eleven queries. Both transports returned the expected IPv4 and IPv6 answers and NXDOMAIN. Each refused a TXT query for an address-only name before forwarding and converted a mismatched transaction ID to SERVFAIL. An EDNS response fit in 1,052 bytes. A larger answer triggered a truncated UDP reply. The test client repeated the question over TCP and compared the entire 8,124-byte result with the expected 32 TXT records.

Automated tests cover malformed frames, invalid record lengths, timeouts, concurrent matching IDs, fragmented TCP input and exact exceptions. The dashboard check was repeated in Chromium at widths of 320, 390 and 1,440 pixels.

## Limits

The [monitor](../pr0tect/dns_lab.py) accepts one uncompressed IN question per request and one request per TCP connection. Only exact ASCII names under .test with A, AAAA or TXT exceptions can reach the fixture. No exceptions means all well-formed queries are refused. Malformed requests are dropped. Responses must echo the question and contain only supported records for that owner. A pointer to the question name is supported. EDNS version zero has no options in this lab.

Requests are limited to 512 bytes. UDP replies are capped at 512 bytes by default or up to 1,232 with EDNS. TCP replies are limited to 16 KiB. The listener allows 32 active handlers with a three-second deadline and a two-second upstream timeout.

This test does not establish interoperability with production resolvers. Recursion, caching, aliases, authority records, DNSSEC and encrypted DNS are outside its scope. The [generic transport relay](TRANSPORT.md) does not apply these DNS checks.
