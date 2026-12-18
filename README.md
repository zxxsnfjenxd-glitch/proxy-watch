# proxy-watch

Zero-dependency, read-only monitor for EIP-1967 upgradeable proxies.
It reads the implementation / admin / beacon storage slots directly over
JSON-RPC (plus `owner()` / `paused()` when the contract answers them),
snapshots them, and diffs against the previous run. Reading slots instead
of trusting `Upgraded` / `AdminChanged` events catches proxies that upgrade
silently — EIP-1967 only says those events SHOULD be emitted.

No private keys, no signing, no transactions, no account. Python 3.10+,
standard library only.

## Why

OpenZeppelin's hosted Defender (the default contract monitor) shut down on
2026-07-01. The official replacement is a self-hosted Rust service
(OpenZeppelin Monitor, AGPL-3.0) — powerful, but you run servers, RPC keys
and on-call yourself. Hosted alternatives (e.g. Chainitor at $29–49/mo,
Contract Watch) charge card subscriptions. proxy-watch is the small end of
that gap: one file, cron, exit codes, and (later) pay-per-address in USDC
instead of a card subscription. Competitor prices above are from their
public pages as indexed 2026-12-18; no revenue is claimed or projected here.

## Usage

```bash
cp examples/contracts.json contracts.json   # edit: name / address / chain
python3 proxy_watch.py --config contracts.json --state state.json
# first run writes a baseline; later runs print changes
echo $?   # 0 = no change, 2 = change detected, 1 = error
python3 proxy_watch.py --config contracts.json --json   # machine-readable
```

Cron (every 10 minutes, alert only on change):

```cron
*/10 * * * * cd /opt/proxy-watch && python3 proxy_watch.py --config contracts.json --state state.json || [ $? -eq 2 ] && echo "proxy changed" | mail -s proxy-watch you@example.com
```

Chains with built-in public RPCs: ethereum, base, arbitrum, polygon,
optimism. Any other EVM chain: set `"rpc": "https://…"` per contract
(public endpoints are rate-limited; use your own for production).

Severity: implementation/admin change = critical, beacon/owner = high,
paused flip = medium. A field that stops answering (`None`) is treated as
noise, not an alert. Contracts with empty EIP-1967 slots are flagged as
probably-not-a-proxy.

## Tests

```bash
python3 test_proxy_watch.py   # offline, fake JSON-RPC transport
```

## Limitations (honest)

- Polling, not per-block: detection latency = your cron interval.
- Only EIP-1967 slots + owner/paused. No custom event rules, no relaying,
  no auto-pause, no verified-source diff of the new implementation yet.
- Public RPCs may time out; the tool exits 1 with a clean error rather
  than guessing. JSON-RPC transport was verified live against the Base
  public RPC from the build environment; slot/decoding/diff logic is
  covered by offline tests. Point it at a proxy you control before
  relying on alerts.

## Monetization path / 变现路径

1. Open-source release (MIT) + crypto donation address in README — builds
   the asset and distribution first; donations are unpredictable, treat
   as bonus, not a plan.
2. Hosted tier paid in USDC (no card): per-address monthly monitoring with
   webhook/email alerts, priced under the $29/mo card incumbents, or
   x402 pay-per-check for agent callers. Needs a small always-on host —
   only start it once the open-source version shows real users.
3. Later: new-implementation source diff + risk summary as the paid
   differentiator.

## What the owner needs to do / 需用户步骤

- Approve publishing this as a public repo (not published yet).
- When publishing: provide a crypto donation/receiving address if wanted
  (none is embedded now).
- Hosted tier (only if pursued): approve hosting + provide USDC receiving
  address at that time. No spending, registration, or contacting anyone
  has been done.

Disclosure: prepared with AI assistance.
