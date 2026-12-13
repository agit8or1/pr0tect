# pr0tect and Cloudflare

[Overview](README.md) · [Feature plan](FEATURES.md) · [Roadmap](ROADMAP.md)

**Reviewed December 13, 2026.** Cloudflare offers working products today. pr0tect is a design proposal. This comparison describes deployment choices and planned capabilities. There are no comparative detection, latency or cost results.

## Where the designs overlap

The closest comparison depends on the service. Cloudflare WAF covers web requests. Spectrum and Network Firewall have different roles.

| Question | Cloudflare | pr0tect |
| --- | --- | --- |
| Who inspects web and API requests? | **Native.** [Cloudflare WAF](https://developers.cloudflare.com/waf/) evaluates traffic at Cloudflare's edge. | **Planned.** A reverse proxy operated on the customer's infrastructure. |
| How are threats identified? | **Native.** [Managed Rules](https://developers.cloudflare.com/waf/managed-rules/) and [attack scoring](https://developers.cloudflare.com/waf/detections/attack-score/) combine signatures and machine learning. Availability varies by plan. | **Planned.** Use multiple feeds and optional models to draft and review rules. Enforce the approved version locally. |
| What happens to other TCP and UDP traffic? | **Native in Spectrum.** [Layer 4 proxying](https://developers.cloudflare.com/spectrum/reference/configuration-options/) forwards payloads without applying HTTP WAF rules to arbitrary protocols. | **Planned later.** Start with connection controls. Add application inspection only for supported, visible exchanges. |
| Is there network intrusion detection? | **Native in Advanced Network Firewall.** [IDS](https://developers.cloudflare.com/cloudflare-network-firewall/about/ids/) monitors known threat signatures. | **Planned later.** Correlate supported protocol events with service and customer inventory. |
| Can a customer use the proposed local model review process? | **Not verified.** No equivalent workflow established from the linked documentation. | **Planned.** Keep model choice, validation evidence and promotion decisions under local control. |

## Choosing a deployment

A team that needs a managed web firewall today should evaluate an available product. The reason to follow pr0tect is the proposed local workflow for matching advisories to deployed services, testing temporary rules and retiring them after patching.

A future deployment could keep an upstream edge service and place pr0tect closer to the application. That arrangement would need tests for client identity, certificate handling, duplicate filtering and direct access to the origin.

This project excludes volumetric DDoS mitigation. No claim of superiority over Cloudflare or any other provider has been demonstrated.
