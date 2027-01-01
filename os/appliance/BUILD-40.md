# Build 40 — candidate, qualification pending

This is a distinct unsigned development ISO candidate derived from the exact published Build 38 image, with the Build 39 dashboard changes and the modern management TLS listener. No update package or trust changes. Do not confuse it with the Build 39 binary.

The qualification workflow must verify both BIOS and non-Secure-Boot UEFI optical install, disk readback, installed TLS 1.2 and 1.3, server-side rejection of TLS 1.0/1.1 and CBC-only TLS 1.2, certificate fingerprint, authenticated management, dashboard and safe review, and independent download checksum. The TLS 1.2 tests use isolated Linux clients, not Windows Schannel. The actual Windows 10 and 11 compatibility gate remains open until target evidence is recorded. No publication or RC claim until the applicable gates pass.

Build inputs: published Build 38, unchanged trust and all untouched initramfs entries; source `dashboard.html`, `ui.py`, and media version 40. The derived image is not a clean complete source rebuild.
