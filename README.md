# GuardPay-RM

Benchmark code and raw results for "GuardPay-RM: A Stateful Policy-Bound
Authorization Protocol for Secure Agentic Payments" by Rohini Mannepalli.

GuardPay-RM is a stateful runtime reference monitor for AI-initiated (agentic)
payments. It checks each proposed transaction against a user-signed Payment
Intent Policy and persistent state — cumulative spend, transaction count,
consumed tokens, and refund destination — before money can move.

## Results

Median of three fresh runs (Node.js v22.22.0, Apple M1 Pro, 8 cores, 16 GB).
Each run: 12 attack scenarios x 500 trials, plus 1,000 valid transactions.

| System | Attack success (macro-average) |
|---|---|
| Unrestricted bearer credential | 91.67% |
| Amount-only control | 75.00% |
| GuardPay-RM | 8.33% |

All three systems accepted 100% of the 1,000 valid transactions.
Median authorization latency: mean 0.322 ms, median 0.312 ms, p95 0.346 ms,
p99 0.510 ms, max 10.373 ms; throughput about 3,102.86 decisions per second.

## Repository layout

- `guardpay_research_package/src/guardpay_benchmark.js` — benchmark implementation
- `guardpay_research_package/results/run1.json`, `run2.json`, `run3.json` — raw results of the three fresh runs
- `guardpay_research_package/results/guardpay_results.json`, `security_results.csv` — summary results
- `guardpay_research_package/figures/` — figures from the paper

## Reproduce

Requires Node.js 22.

```bash
node guardpay_research_package/src/guardpay_benchmark.js
```

Each run uses a fresh in-memory state store and generates fresh Ed25519 keys
at runtime. The benchmark uses synthetic transactions only. No real cardholder
data, production payment data, customer data, merchant data, or
employer-confidential information is involved.

## License

MIT — see `LICENSE`.
