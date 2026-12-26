# Teleport Credential Sprawl Lab

By Aventure Cloud.

> **Fictional, offline simulation.** Every user, host, credential, and
> resource here is invented. This lab simulates one idea inspired by
> identity-based infrastructure access (the problem space Teleport works
> in). It is **not** Teleport, does not use Teleport code or APIs, does not
> connect to any real system, and is **not production software**. Nothing
> is deployed.

## Recruiter summary

Long-lived SSH keys, API keys, and shared passwords pile up until nobody knows who owns what. This lab scores a fictional credential inventory for sprawl risk (no owner, shared, never expires, stale, production) so the worst credentials surface first for removal or replacement with short-lived certificates.

Proof from a real local run: **20 tests pass**, the demo exits 0, and the
evaluation gate prints `EVALUATION GATE: PASS`. These are regression
checks on synthetic scenarios, not real-world performance or security
claims.

## How it works

1. Each fictional credential is validated (known kind, non-negative ages, non-empty id).
2. `score_credential` adds points for each risk signal and records a named finding per signal.
3. `scan` grades the whole inventory, computes a sprawl index (mean score), counts grades, and lists deterministic cleanup recommendations.

## Security gates tested (bypass / reject / absent)

- No owner or inactive owner scores high; absent owner is a finding, never silently OK.
- Shared + never-expires + stale + production reaches the critical grade.
- Unknown credential kind, negative age, and empty id are rejected with ValueError.
- Duplicate credential ids in one scan are rejected, so risk cannot hide behind a repeated id.
- Empty inventory scans cleanly with index 0 instead of crashing or inventing risk.

Every gate is tested three ways where it applies: the allowed path, a
rejected path, an absent/missing input path, and a bypass attempt (for
example tampering, casing tricks, self-approval, or a claimed approval
flag that the code deliberately ignores).

## How to run

Offline, Python standard library only, no network, no deployment:

```bash
python3 -m pytest -q                 # 20 tests
python3 scripts/demo.py              # end-to-end fictional scenario
python3 scripts/evaluation_gate.py   # prints EVALUATION GATE: PASS
```

Requires Python 3.11+ and pytest for the tests. The lab code itself has
zero third-party dependencies.

## Honest limits

- Simulation, not production: in-memory state only, no persistence, no
  network, no real cryptography, no real identity provider.
- Scoring weights are a teaching model, not a measured risk model; real prioritisation needs usage telemetry.
- A green test suite here proves the simulated rules behave as written;
  it does not prove any real deployment is secure.

## Built vs planned

| Item | Status |
| --- | --- |
| Simulated core logic with fail-closed gates | Built |
| 20 tests (allowed / reject / absent / bypass) | Built |
| Demo script and evaluation gate script | Built |
| Real Teleport / IdP / cloud integration | Planned, not built |
| Persistence, networking, production hardening | Planned, not built |
