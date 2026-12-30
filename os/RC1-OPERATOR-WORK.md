# RC1 operator workflow development

Work in progress after Build 19; not included in its download. Adds a guided four-step view of existing draft controls, observed device/lease filtering and recent packet filters. It does not auto-apply or infer permissions, persist telemetry, discover devices actively, or claim device identity from ARP.

Validation: local Chromium dashboard regression, setup routing, read-only actions/no extra RPCs, filter behavior, escaping of untrusted log text, mobile layout and existing draft refresh passed. Kernel/network behavior unchanged; package and VM smoke validation still required before including these pages in a downloadable installer. See [RC1 plan](RC1.md).
