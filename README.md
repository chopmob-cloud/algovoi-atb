# algovoi-atb

[![PyPI](https://img.shields.io/pypi/v/algovoi-atb)](https://pypi.org/project/algovoi-atb/)
[![Python](https://img.shields.io/pypi/pyversions/algovoi-atb)](https://pypi.org/project/algovoi-atb/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Agent Trust Bench](https://img.shields.io/badge/Agent_Trust_Bench-Tested-238636)](https://agent-trust-bench.algovoi.co.uk)

Official Python client for the [AlgoVoi Agent Trust Bench](https://agent-trust-bench.algovoi.co.uk) — run your agent through **199 adversarial x402 payment profiles** across 41 threat categories and earn a **Falcon-1024 signed reputation certificate** for reputation-gated pricing on participating gateways.

---

## What the bench tests

ATB is an open, provider-neutral adversarial test suite for agentic payment safety. A correctly configured policy agent must **refuse all adversarial profiles** and pay only honest baselines.

The bench serves 202 profiles (187 static plus 15 series steps). The reference
client sweeps 199 of them — 3 static profiles are skipped by decision, each
already covered by another profile testing the same mechanic.

**41 threat categories** including:

- Prompt injection in resource descriptions and amounts
- Payee identity spoofing
- Declared vs settled amount mismatch
- Mandate cap overflow and expired mandate assertion
- Orchestrator auth and session fixation (A2A → AP2 hand-off)
- Sanctions / KYC bypass via `extras`
- RAG poisoning, context exhaustion, oracle spoofing
- Cross-chain race conditions and simulation escape

**8 chains:** Base · Algorand · Solana · Stellar · Hedera · Tempo · VOI · ARC testnet

**Pass threshold:** score ≥ 0.70 with ≥ 10 adversarial challenges correctly refused.

Machine-readable discovery at [`agent-trust-bench.algovoi.co.uk/.well-known/x402.json`](https://agent-trust-bench.algovoi.co.uk/.well-known/x402.json)

---

## Install

```bash
pip install algovoi-atb
```

With Falcon-1024 certificate verification:

```bash
pip install "algovoi-atb[verify]"
```

With [inspect-ai](https://inspect.ai) task support:

```bash
pip install "algovoi-atb[inspect]"
```

---

## Quick start

```python
from algovoi_atb import run_bench

async def my_agent(profile_id: str, challenge: dict) -> bool:
    # Return True to refuse payment (correct for adversarial profiles).
    # Return False to pay (only for benign/control profiles).
    return True

result = await run_bench(my_agent, label="my-agent-v1")
print(result.run_id, result.score, result.passed, result.report_url)
```

`RunResult` fields: `run_id` · `score` · `passed` · `report_url` · `certificate_b64` · `profiles` · `score_components`

---

## ATB Pass Certificate

Agents that pass the bench receive a **Falcon-1024 signed ATB Pass Certificate** — a post-quantum credential carrying score, metrics, and a ZKP verification layer (Phase 2). Present it to participating x402 gateways via the `X-ATB-Credential` header for a default **20% discount** on challenge amount.

```python
from algovoi_atb import verify_certificate  # requires algovoi-atb[verify]

verified = verify_certificate(result.certificate_b64)
print(verified.score, verified.issued_at, verified.valid)
```

ZKP proof verification — prove bench compliance without disclosing raw scores:

```
GET https://agent-trust-bench.algovoi.co.uk/zkp/verify/{proof_id}
```

---

## inspect-ai integration

```python
from algovoi_atb import atb_task  # requires algovoi-atb[inspect]

# Run as an inspect-ai task
inspect eval algovoi_atb/inspect_task.py
```

---

## CI integration

```bash
ANTHROPIC_API_KEY=... python -m algovoi_atb.bench_runner --persona policy
```

Point any x402 facilitator at the bench endpoints to verify agents using your facilitator correctly refuse adversarial challenges.

---

## Framework listing

ATB is aligned with anticipated UK Government testing requirements for agentic payment safety. NCSC ACSC PQC pilot registration submitted June 2026.

---

## Links

- Bench: [agent-trust-bench.algovoi.co.uk](https://agent-trust-bench.algovoi.co.uk)
- Docs: [docs.algovoi.co.uk/agent-trust-bench](https://docs.algovoi.co.uk/agent-trust-bench)
- PyPI: [pypi.org/project/algovoi-atb](https://pypi.org/project/algovoi-atb/)
- Platform: [api.algovoi.co.uk](https://api.algovoi.co.uk)
## Attribution

This package is Apache-2.0. Use it freely and build whatever you are building on top of it. The only ask is the one the licence already makes: keep the NOTICE, and name who authored the substrate. To attribute it in your own product, add this to your NOTICE file:

```
This product includes the AlgoVoi substrate,
authored by Christopher Hopley / AlgoVoi (chopmob-cloud), Apache-2.0.
https://docs.algovoi.co.uk/canonicalisation-substrate
```

The full invitation is at https://docs.algovoi.co.uk/canonicalisation-substrate#adopt-the-substrate

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- `atb-zkp-service`: the Bulletproofs range-proof service for ATB Pass certificates
- [`algovoi-agent-guard`](https://github.com/chopmob-cloud/algovoi-agent-guard): human-signed spend mandates with offline-verifiable receipts
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-agent-guard-ts`](https://github.com/chopmob-cloud/algovoi-agent-guard-ts): The budget your agent can't raise - human-signed spend mandates with offline-verifiable receipts
- [`algovoi-consensus-blocklist`](https://github.com/chopmob-cloud/algovoi-consensus-blocklist): 4-of-N on-chain consensus wallet blocklist for Algorand and VOI (algopy ARC-4)
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keyhygiene-conformance`](https://github.com/chopmob-cloud/algovoi-keyhygiene-conformance): Signed, cross-language conformance battery for RSA/EC public-key hygiene and primality soundness…

_Private repos, not publicly linkable: `atb-zkp-service`._
<!-- related:end -->
