# SigmaHQ rules (vendored)

These 134 rules come from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)
at commit `97a340da810a1dc0a0f937caf462c912a9923528` (2026-12-10). They are the rules, out of 739
considered in `rules/linux`, `rules/network`, `rules-emerging-threats`, that Greywatch can evaluate with the
telemetry it collects, at level `medium` or above.

Refreshed 2026-12-11 with `python3 scripts/sigma_sync.py`.

## License

Released under the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
Each file is unmodified and keeps its original `author` and `references`,
which is the attribution the license requires. To drop a rule, delete its
file; to stop loading the pack, remove this directory or point
`GREYWATCH_SIGMA_RULES_DIR` elsewhere.
