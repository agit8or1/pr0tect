# Pending Gateway dependency QA

This draft combines existing PRs #6, #8, #9 and #10 into one candidate so that all four dependency changes are tested against the same application inventory and current source.

- cryptography 51.0.1
- hyperframe 6.2.0
- pycparser 3.12
- qrcode 8.3.1

The immutable candidate source is f07dc1ce8f675bcc27139df91679673b0abb8724. All previously published application files except requirements.txt are byte-identical to the pinned Gateway source. The candidate canonical package table is 9d4ec9e597666e3466ca883c00202de337c71cdd43cc066990be2a7468d3191a. The CI lock uses the existing wheel hashes from each dependency PR. The private QA installer pin and candidate build subject match those exact bytes.

This draft is for QA only. The public installer chain, version, release notes, development compatibility channel, OS media and published Gateway update channel on main remain unchanged. Before any later publication, require all checks and the version, installer chain, release inventory, independent evidence and update discovery requirements in UPDATE_CHANNELS.md. No publication or deployment is authorized by this file. Retain the other dependency branches until integration is verified.
