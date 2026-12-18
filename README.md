# proxy-watch

Zero-dependency, read-only monitor for upgradeable proxies (EIP-1967,
plus the pre-1967 ZeppelinOS legacy slots still used by major proxies
such as USDC — verified live on Base 2026-12-18, where the EIP-1967
slots are zero). It reads the implementation / admin / beacon storage
slots directly over JSON-RPC (plus `owner()` / `paused()` when the
contract answers them), resolves `beacon.implementation()` for beacon
proxies (their upgrades happen inside the beacon and never touch the
proxy's slots), and recognizes EIP-1167 clones and
`implementation()`-getter proxies whose slots are empty,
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

Chains with built-in public RPCs (2–3 endpoints each, automatic
failover + retries): ethereum, base, arbitrum, polygon, optimism, bsc.
Any other EVM chain: set `"rpc": "https://…"` per contract — or a list
`"rpc": ["https://a…", "https://b…"]` for your own failover set
(public endpoints are rate-limited; use your own for production).

Detection (v0.3): beacon-internal upgrades alert as critical
(`beacon_implementation`); EIP-1167 minimal-proxy clones are identified
from bytecode and `implementation()`-getter (EIP-897-style) proxies from
the getter, instead of both being reported as "not a proxy"; an address
with no code at all (EOA / wrong chain / destroyed) gets its own
warning, since nothing is being monitored there. A malformed storage
word from a broken endpoint is an error that preserves the previous
snapshot — it used to overwrite the baseline with `None`, after which
the next real upgrade was silently absorbed. Config duplicates,
non-http(s) RPC URLs and bad `--timeout`/`--history` values are
rejected up front.

Robustness (v0.2): one contract's dead RPC no longer kills the run —
the others are still checked and saved, the failed contract keeps its
previous snapshot (exit 1), and an upgrade during the outage still
alerts on recovery. Every change is appended to a timestamped history
in the state file (`--history 20` prints it, no network needed); state
writes are atomic and a corrupt state file is moved to `.bak` and
re-baselined with a warning instead of bricking cron. Snapshots record
the block height, so a lagging endpoint is visible. `--timeout` sets
the per-request RPC timeout.

Severity: implementation/beacon-implementation/admin change = critical,
beacon/owner/proxy-standard = high, paused flip = medium. A field that
stops answering (`None`) is treated as noise, not an alert.

## Tests

```bash
python3 test_proxy_watch.py   # offline, fake JSON-RPC transport
```

## Limitations (honest)

- Polling, not per-block: detection latency = your cron interval.
- EIP-1967 + ZeppelinOS-legacy slots, beacon implementation, EIP-1167
  clones, `implementation()` getters, owner/paused. No diamond/
  EIP-2535 facet tracking; a beacon that does not answer
  `implementation()` stays unresolved (`None`, no alert). A contract
  that merely has an `implementation()` getter is reported as
  `implementation-call` standard — check the label if that surprises
  you. No custom event rules, no relaying,
  no auto-pause, no verified-source diff of the new implementation yet.
- Public RPCs may time out; after failover across all configured
  endpoints the affected contract exits 1 with a clean error rather
  than guessing. Live-verified 2026-12-18 on Base mainnet against the
  real USDC proxy (legacy slots, dead-first-endpoint failover, quiet
  second run; v0.3 re-verified the same snapshot). Point it at a proxy
  you control before relying on alerts.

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

- Approve publishing this as a public repo (not published yet; this
  local copy is v0.3.0, unpushed).
- When publishing: provide a crypto donation/receiving address if wanted
  (done — see Support section below).
- Hosted tier (only if pursued): approve hosting + provide USDC receiving
  address at that time. No spending, registration, or contacting anyone
  has been done.

Disclosure: prepared with AI assistance.

## Support / Donations 捐赠支持

If this tool saved you time or money, a crypto tip is welcome — it
funds further maintenance. / 如果这个工具帮你省了时间或钱，欢迎加密
货币打赏，支持后续维护。

- **USDC / USDT on Base** (EVM): `0xA1F1941506de0ba53f35EEF613EEB40AB5a38CAf`
- **USDT on TRON (TRC-20)**: `TDu5so5PQ1myMa8BCm77onFMkUWFXh3ie2`

Please double-check the chain before sending — funds sent on the
wrong chain may be unrecoverable. / 发送前请核对链，错链转账可能
无法找回。
