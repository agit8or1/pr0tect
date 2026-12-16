# Engineering checks on December 16, 2026

The initial review used the beta.21 gateway tree at f9c2dbe and the proposed CI configuration on Ubuntu x86-64 with CPython 3.12. The application package and runtime manifest were unchanged.

- Hash-verified installation and pip check succeeded for the scanner environment and for the combined runtime and browser environment. The initial audit rejected mixed hash policies. Separate locked scans succeeded after that failure.
- pip-audit 2.10.1 reported no known advisories in the four inventories at review time. CycloneDX outputs contained nine runtime, four browser, 30 review and one media component. Packages can appear in multiple environments. Those numbers must not be added as unique dependencies.
- The audit shell step returned exit status 1 and reported four errors when pip-audit was unavailable. Workflow YAML parsed locally. Hosted execution and artifact retention require verification after GitHub accepts the workflow.
- Ruff 0.17.7 passed the configured correctness and gateway security checks. A separate S608 review flagged five SQL expressions. In intel_feeds.py the deletion loop uses three literal table names and the detail query generates only question-mark placeholders. In store.py the revision lookup, show and history queries select between two literal table names. Values remain bound parameters. These are false positives for the inspected revision. No suppression was added. Recheck if identifier selection or parameter binding changes.
- The separate S102 check on scripts flagged the installer address test. The fixture executes Python extracted from the checked-out installer with synthetic arguments. Treat the entire checkout as untrusted and run it only on disposable runners without privileged secrets.
- Targeted tests cover engineering controls, tracking, installer addresses and software updates. The initial link check found an unrelated README in the temporary scanner environment. Moving the environment under .venv restored normal discovery without changing the test.

This is a limited baseline. No claim is made for a full fleet audit, OS or image scanning, secret scanning, independent ExploitHound results, complete license review or a benchmark. Weekly and monthly reviews must gather separate evidence under the [engineering standards](ENGINEERING.md).
