# Build 42 development candidate

Based on the exact Build 41 release, changing the dashboard and version only. Verify the legacy key warning and local fingerprint comparison on both firmware paths. Build 41 remains the qualified download pending exact-image verification.

The candidate preserves trust. It cannot recover the missing private key. Keep the existing appliance running. For a future signing authority, run `bash os/appliance/create_lab_key.sh /e` on a trusted owner workstation with a separate encrypted drive mounted at /e. Store the passphrase separately. This helper never enrolls, uploads or replaces a key. Review SIGNING.md before enrollment. Do not approve signing until the expected fingerprint, build source and workflow have been reviewed. No compatible signed upgrade or RC1 claim.
