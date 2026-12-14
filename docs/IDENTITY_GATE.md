# Identity checks for a local TCP relay

Run `python -m pr0tect identity-demo` in the isolated checkout. A synthetic identity adapter signs decisions for individual connections. A successful admission allows the connection to reach a private test origin. The exercise leaves the ordinary transport relay and operating system unchanged.

## Supported boundary

[IdentityRelay](../pr0tect/identity_gate.py) asks a trusted adapter for an Ed25519 assertion before opening an upstream socket. The adapter must independently associate the connection with its authenticated subject and verify the factors. The relay generates a new 32-byte challenge and checks the signature, challenge, tenant, service, client profile and three-second deadline. Only signed-mfa-v1 with an MFA success can pass. An unsigned claim or single-factor success cannot open a connection.

The gate never parses login material. An address or a TCP banner cannot prove identity. An adapter must never treat a source address as the subject. Raw SSH, RDP, RD Gateway, VPN and external identity providers have no adapter here. The local workspace test verifies the password and one-time code separately at the operator boundary.

## Linux acceptance

On December 14 the [exercise](../pr0tect/identity_demo.py) opened nine connections from one loopback address. Three verified failures for one opaque subject in 60 seconds started a 120-second restriction. The preview correctly reported the hold and subsequent expiry. A second subject connected immediately. A single-factor assertion and an unsupported client were refused. The first subject remained restricted one second before expiry and connected at expiry. Only the two expected connections reached the origin.

[Tests](../scripts/test_identity_gate.py) cover concurrent failures, signature substitution, replay, late results, incorrect scope, a missing factor, a valid local login and reuse of the same code. Expiry uses an injected monotonic clock in the exercise. Runtime state is per process and uses salted subject digests. Restart clears it. The limit is 4,096 tracked subjects. New failures above that limit are rejected without adding state. Existing connections are unaffected. There is no fleet-wide policy, persistent lock or external identity enrollment.
