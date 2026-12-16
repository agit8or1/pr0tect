# Contributing to pr0tect

Follow the [AGIT0R engineering standards](docs/ENGINEERING.md) for all human and automated changes, audit evidence and remediation targets.

The most useful contributions at this stage are a missing operator requirement, a legitimate workflow a rule must preserve or a measurable improvement to a roadmap item.

## Propose a change

[Open an issue](https://github.com/agit8or1/pr0tect/issues/new) with the service, expected behavior, inspection limits and a synthetic example. Mention the roadmap ID if one applies. Follow [SECURITY.md](SECURITY.md) for sensitive findings.

For a pull request, edit the source document or [feature inventory](docs/roadmap.json), regenerate the [status reports](docs/DEVELOPMENT_STATUS.md) and run the checks below. Keep the discussion independent of real customer data.

```sh
python3 scripts/dev_status.py
python3 scripts/dev_status.py --check
python3 -m unittest discover -s scripts
```

## Review checklist

The reviewer should be able to trace each changed claim to evidence.

- Distinguish proposed behavior from tested behavior.
- Describe what happens with missing evidence, opaque traffic and a failed update.
- Include acceptance criteria and a recovery path for policy changes.
- Check relative links and both chart themes before submitting.
- Keep examples synthetic. Label [mockups](docs/MOCKUPS.md) as design concepts and keep them separate from future screenshots of working builds.

[Overview](README.md) · [Roadmap](ROADMAP.md)
