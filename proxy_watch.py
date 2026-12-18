#!/usr/bin/env python3
"""proxy-watch: zero-dependency EIP-1967 proxy upgrade monitor.

Reads implementation/admin/beacon storage slots (plus owner()/paused() when
the contract answers them) over plain JSON-RPC, snapshots them to a state
file, and diffs against the previous snapshot. Reading slots directly --
instead of trusting Upgraded/AdminChanged events -- catches proxies that
upgrade silently (EIP-1967 only says events SHOULD be emitted).

Read-only by construction: no private keys, no signing, no transactions.
Exit codes (cron-friendly): 0 = no change / baseline written,
2 = change detected, 1 = error (some contract could not be read; the
others were still checked and their state saved).

v0.2: multi-endpoint RPC failover + retries, per-contract failure
isolation (a dead RPC for one contract no longer loses the whole run,
and its previous snapshot is preserved so a change during the outage
is still caught on recovery), timestamped change history in the state
file, atomic state writes, and corrupt-state recovery.

v0.3: beacon proxies resolve beacon.implementation() (the upgrade
happens inside the beacon; the proxy's own slots never change, so a
slot-only monitor missed it entirely); EIP-1167 minimal-proxy clones
(implementation embedded in bytecode, slots empty) and
implementation()-getter proxies are detected instead of reported as
"not a proxy"; an address with no code is flagged separately from a
non-proxy contract. A malformed storage word is now an error that
preserves the previous snapshot instead of overwriting the baseline
with None and silently absorbing the next real upgrade.
"""
from __future__ import annotations

import argparse
import http.client
import json
import math
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

__version__ = "0.3.0"
HISTORY_CAP = 500

# EIP-1967 storage slots: bytes32(uint256(keccak256("eip1967.proxy.*")) - 1)
SLOTS = {
    "implementation": "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "admin": "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "beacon": "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
}
# Pre-EIP-1967 ZeppelinOS unstructured-storage slots:
# keccak256("org.zeppelinos.proxy.*") with NO -1. Still live on major
# proxies (verified 2026-12-18: Base USDC's EIP-1967 slots are zero and
# its implementation/admin live here), so an EIP-1967-only monitor
# reports them as "not a proxy" and misses their upgrades entirely.
LEGACY_SLOTS = {
    "implementation": "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
    "admin": "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
}
SELECTORS = {"owner": "0x8da5cb5b", "paused": "0x5c975abb",
             "implementation": "0x5c60da1b"}  # owner(), paused(), implementation()
# Canonical EIP-1167 minimal proxy: 45-byte runtime with the
# implementation address embedded; its storage slots are all empty.
EIP1167_RE = re.compile(
    r"^0x363d3d373d3d3d363d73([0-9a-fA-F]{40})"
    r"5af43d82803e903d91602b57fd5bf3$")
SEVERITY = {
    "implementation": "critical",
    "beacon_implementation": "critical",
    "admin": "critical",
    "beacon": "high",
    "owner": "high",
    "paused": "medium",
    "proxy_standard": "high",
}
# Public endpoints per chain, tried in order (failover). Free nodes go
# down / rate-limit routinely; a monitor that dies with its one RPC
# misses exactly the upgrade it exists to catch.
CHAINS = {
    "ethereum": ["https://eth.llamarpc.com",
                 "https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"],
    "base": ["https://mainnet.base.org",
             "https://base-rpc.publicnode.com", "https://base.drpc.org"],
    "arbitrum": ["https://arb1.arbitrum.io/rpc",
                 "https://arbitrum-one-rpc.publicnode.com",
                 "https://arbitrum.drpc.org"],
    "polygon": ["https://polygon-rpc.com",
                "https://polygon-bor-rpc.publicnode.com",
                "https://polygon.drpc.org"],
    "optimism": ["https://mainnet.optimism.io",
                 "https://optimism-rpc.publicnode.com",
                 "https://optimism.drpc.org"],
    "bsc": ["https://bsc-rpc.publicnode.com", "https://bsc.drpc.org"],
}
ZERO = "0x" + "0" * 40
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


class RpcError(Exception):
    pass


def valid_address(addr: str) -> bool:
    return bool(ADDR_RE.match(addr or ""))


def slot_to_address(word: str | None) -> str | None:
    """Last 20 bytes of a 32-byte storage word as a lowercase address."""
    if not word or not isinstance(word, str):
        return None
    h = word[2:] if word.startswith("0x") else word
    if len(h) != 64 or re.search(r"[^0-9a-fA-F]", h):
        return None
    return "0x" + h[-40:].lower()


def decode_address_result(result: str | None) -> str | None:
    return slot_to_address(result)


def decode_bool_result(result: str | None) -> bool | None:
    if not result or not isinstance(result, str):
        return None
    h = result[2:] if result.startswith("0x") else result
    if len(h) != 64 or re.search(r"[^0-9a-fA-F]", h):
        return None
    return int(h, 16) != 0


def slot_address_strict(word, field_name: str) -> str:
    """A storage slot read MUST be a 32-byte word. Anything else is a
    broken endpoint, not data: returning None here used to overwrite
    the baseline, after which the None-transition noise rule silently
    absorbed the next real upgrade. Raise so the caller preserves the
    previous snapshot instead."""
    addr = slot_to_address(word)
    if addr is None:
        raise RpcError(f"malformed {field_name} slot word: {word!r}")
    return addr


def parse_eip1167(code) -> str | None:
    """Embedded implementation of a canonical EIP-1167 clone, else None."""
    if not isinstance(code, str):
        return None
    m = EIP1167_RE.match(code.strip())
    return "0x" + m.group(1).lower() if m else None


def _is_revert(error) -> bool:
    """eth_call execution-reverted: a property of the contract, not the
    endpoint -- retrying/failing over cannot change the answer."""
    if isinstance(error, dict):
        if error.get("code") == 3:
            return True
        return "revert" in str(error.get("message", "")).lower()
    return "revert" in str(error).lower()


class JsonRpc:
    """JSON-RPC client with endpoint failover + bounded retries.

    `urls` may be one URL or a list tried in order; the endpoint that
    last answered is preferred for later calls, and one that returns an
    RPC error is demoted to the back. Transport injectable for tests:
    transport(url, payload) -> parsed JSON response (or raises OSError
    etc. to simulate a network failure).
    """

    def __init__(self, urls, timeout: float = 15.0, transport=None,
                 retries: int = 2, sleep=None):
        self.urls = [urls] if isinstance(urls, str) else list(urls)
        if not self.urls:
            raise ValueError("at least one RPC URL required")
        self.timeout, self.transport, self.retries = timeout, transport, retries
        self._sleep = sleep if sleep is not None else time.sleep
        self._id = 0
        self.url = self.urls[0]  # last endpoint that answered

    def _send(self, url, payload):
        if self.transport is not None:
            return self.transport(url, payload)
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json",
                     "User-Agent": f"proxy-watch/{__version__}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read().decode())

    def call(self, method: str, params: list):
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id,
                   "method": method, "params": params}
        order = [self.url] + [u for u in self.urls if u != self.url]
        errors = []
        for url in order:
            for attempt in range(self.retries + 1):
                try:
                    resp = self._send(url, payload)
                except (urllib.error.URLError, TimeoutError, OSError,
                        http.client.HTTPException, ValueError) as e:
                    errors.append(f"{url}: {e}")
                    # A DNS failure will not heal within one run and can
                    # hang for tens of seconds per attempt: fail over
                    # immediately instead of paying it `retries` times.
                    reason = getattr(e, "reason", e)
                    if isinstance(reason, socket.gaierror):
                        self.urls = [u for u in self.urls if u != url] + [url]
                        break
                    if attempt < self.retries:
                        self._sleep(0.5 * (attempt + 1))
                        continue
                    self.urls = [u for u in self.urls if u != url] + [url]
                    break  # next endpoint, this one demoted
                if isinstance(resp, dict) and resp.get("error"):
                    if _is_revert(resp["error"]):
                        raise RpcError(f"{method}: {resp['error']}")
                    errors.append(f"{url}: {resp['error']}")
                    self.urls = [u for u in self.urls if u != url] + [url]
                    break  # RPC-level error: next endpoint, no retry
                self.url = url
                return resp.get("result") if isinstance(resp, dict) else None
        raise RpcError(f"{method} failed on all endpoints: "
                       + "; ".join(errors))


@dataclass
class Contract:
    name: str
    address: str
    chain: str = "ethereum"
    rpc: str | list | None = None  # one URL, or a failover list

    @property
    def rpc_urls(self) -> list[str]:
        if self.rpc:
            return [self.rpc] if isinstance(self.rpc, str) else list(self.rpc)
        if self.chain not in CHAINS:
            raise RpcError(f"unknown chain {self.chain!r}; set rpc explicitly")
        return list(CHAINS[self.chain])

    @property
    def rpc_url(self) -> str:
        return self.rpc_urls[0]

    @property
    def key(self) -> str:
        return f"{self.chain}:{self.address.lower()}"


def load_config(path: str) -> list[Contract]:
    data = json.loads(Path(path).read_text())
    items = data.get("contracts") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("config must be a list or {\"contracts\": [...]}")
    out, seen_keys, seen_names = [], set(), set()
    for it in items:
        if not isinstance(it, dict):
            raise ValueError(f"config entry is not an object: {it!r}")
        addr = str(it.get("address", "")).strip()
        if not valid_address(addr):
            raise ValueError(f"invalid address for {it.get('name')!r}: {addr!r}")
        rpc = it.get("rpc")
        if rpc is not None and not (isinstance(rpc, str) and rpc) and not (
                isinstance(rpc, list) and rpc
                and all(isinstance(u, str) and u for u in rpc)):
            raise ValueError(f"invalid rpc for {it.get('name')!r}: {rpc!r} "
                             "(want a URL string or non-empty list of URLs)")
        for url in ([rpc] if isinstance(rpc, str) else rpc or []):
            if urlparse(url).scheme not in ("http", "https"):
                raise ValueError(f"rpc for {it.get('name')!r} must be "
                                 f"http(s), got {url!r}")
        name = str(it.get("name") or addr).strip() or addr
        chain = str(it.get("chain", "ethereum")).strip().lower()
        contract = Contract(name=name, address=addr, chain=chain, rpc=rpc)
        # Duplicates used to silently overwrite each other in the state
        # file / error report, so one of the two was never monitored.
        if contract.key in seen_keys:
            raise ValueError(f"duplicate contract {contract.key} "
                             f"({name!r}); remove one entry")
        if name in seen_names:
            raise ValueError(f"duplicate contract name {name!r}; "
                             "names key the error report, make them unique")
        seen_keys.add(contract.key)
        seen_names.add(name)
        out.append(contract)
    if not out:
        raise ValueError("config has no contracts")
    return out


def snapshot(contract: Contract, rpc: JsonRpc | None = None) -> dict:
    rpc = rpc or JsonRpc(contract.rpc_urls)
    snap: dict = {"name": contract.name, "address": contract.address.lower(),
                  "chain": contract.chain}
    # Block height makes a lagging endpoint visible in the state file
    # (a stale node can briefly report the pre-upgrade implementation).
    try:
        block = rpc.call("eth_blockNumber", [])
        snap["block"] = int(block, 16) if isinstance(block, str) else block
    except (RpcError, ValueError):
        snap["block"] = None
    for field_name, slot in SLOTS.items():
        word = rpc.call("eth_getStorageAt", [contract.address, slot, "latest"])
        snap[field_name] = slot_address_strict(word, field_name)
    standard = ("eip1967" if any(snap[f] != ZERO for f in SLOTS) else None)
    snap["has_code"] = None  # only probed when slots say "not a proxy"
    if standard is None:
        # Legacy ZeppelinOS fallback, only when EIP-1967 is fully empty
        # (a mixed read would be ambiguous). A failure here propagates:
        # baselining the all-zero EIP-1967 read instead would make the
        # next successful legacy read look like a fresh upgrade.
        legacy = {f: slot_address_strict(rpc.call(
            "eth_getStorageAt", [contract.address, slot, "latest"]), f)
            for f, slot in LEGACY_SLOTS.items()}
        if any(v != ZERO for v in legacy.values()):
            snap.update(legacy)
            standard = "zeppelinos-legacy"
    if standard is None:
        # Slots empty: distinguish an EOA / wrong-chain address (no
        # code -- almost certainly a config mistake) from a real
        # contract, and catch proxies whose implementation is not in
        # a slot at all: EIP-1167 clones embed it in bytecode, and
        # EIP-897-style proxies expose implementation().
        code = rpc.call("eth_getCode", [contract.address, "latest"])
        if not isinstance(code, str) or not code.startswith("0x"):
            raise RpcError(f"malformed eth_getCode result: {code!r}")
        snap["has_code"] = code not in ("0x", "0x0")
        clone_impl = parse_eip1167(code)
        if clone_impl and clone_impl != ZERO:
            snap["implementation"] = clone_impl
            standard = "eip1167-clone"
        elif snap["has_code"]:
            try:
                res = rpc.call("eth_call", [{"to": contract.address,
                                             "data": SELECTORS["implementation"]},
                                            "latest"])
            except RpcError:
                res = None
            getter_impl = decode_address_result(res)
            if getter_impl and getter_impl != ZERO:
                snap["implementation"] = getter_impl
                standard = "implementation-call"
    snap["proxy_standard"] = standard
    # Beacon proxy: the implementation lives in the beacon contract and
    # upgrades there leave every proxy slot untouched -- resolve it, or
    # the exact event this tool exists for is invisible. Best-effort
    # (a beacon that does not answer implementation() stays None).
    snap["beacon_implementation"] = None
    if snap.get("beacon") not in (None, ZERO):
        try:
            res = rpc.call("eth_call", [{"to": snap["beacon"],
                                         "data": SELECTORS["implementation"]},
                                        "latest"])
        except RpcError:
            res = None
        snap["beacon_implementation"] = decode_address_result(res)
    # owner()/paused() are best-effort: many proxies don't answer them.
    for field_name in ("owner", "paused"):
        sel = SELECTORS[field_name]
        try:
            res = rpc.call("eth_call", [{"to": contract.address, "data": sel}, "latest"])
        except RpcError:
            res = None
        snap[field_name] = (decode_address_result(res) if field_name == "owner"
                            else decode_bool_result(res))
    snap["is_proxy"] = standard is not None
    return snap


@dataclass
class Change:
    contract: str
    field: str
    old: object
    new: object
    severity: str = field(default="medium")

    def to_dict(self) -> dict:
        return {"contract": self.contract, "field": self.field,
                "old": self.old, "new": self.new, "severity": self.severity}


def diff_snapshots(old: dict, new: dict) -> list[Change]:
    """old/new: {contract_key: snapshot}. Only fields present in both and
    non-None on the old side count -- a field appearing/disappearing because
    an RPC call started/stopped answering is noise, not an upgrade."""
    changes: list[Change] = []
    for key, new_snap in new.items():
        old_snap = old.get(key)
        if not old_snap:
            continue
        for f in ("implementation", "beacon_implementation", "admin",
                  "beacon", "owner", "paused", "proxy_standard"):
            o, n = old_snap.get(f), new_snap.get(f)
            if o is None or n is None or o == n:
                continue
            changes.append(Change(contract=new_snap.get("name", key), field=f,
                                  old=o, new=n, severity=SEVERITY[f]))
    order = {"critical": 0, "high": 1, "medium": 2}
    return sorted(changes, key=lambda c: order[c.severity])


def load_state(state_file: Path) -> tuple[dict, list, str | None]:
    """(snapshots, history, warning). A corrupt state file (killed
    mid-write, disk full) must not brick every future cron run: it is
    moved aside to <state>.bak and the run re-baselines, loudly."""
    if not state_file.exists():
        return {}, [], None
    try:
        data = json.loads(state_file.read_text())
        snapshots, history = data["snapshots"], data.get("history", [])
        if (not isinstance(snapshots, dict)
                or not all(isinstance(v, dict) for v in snapshots.values())
                or not isinstance(history, list)
                or not all(isinstance(h, dict) for h in history)):
            raise ValueError("unexpected state shape")
        return snapshots, history, None
    except (ValueError, KeyError, TypeError, OSError) as e:
        backup = state_file.with_suffix(state_file.suffix + ".bak")
        try:
            state_file.replace(backup)
            where = f"moved to {backup}"
        except OSError:
            where = "could not be moved aside"
        return {}, [], f"corrupt state file ({e}); {where}, re-baselining"


def save_state(state_file: Path, snapshots: dict, history: list) -> None:
    """Atomic write: a crash mid-write leaves the old state intact."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_suffix(state_file.suffix + ".tmp")
    tmp.write_text(json.dumps({"snapshots": snapshots, "history": history},
                              indent=2) + "\n")
    tmp.replace(state_file)


def run(config_path: str, state_path: str, transport=None,
        now: str | None = None, sleep=None,
        timeout: float = 15.0) -> tuple[int, dict]:
    contracts = load_config(config_path)
    state_file = Path(state_path)
    previous, history, warning = load_state(state_file)
    current, errors = {}, {}
    for c in contracts:
        try:
            current[c.key] = snapshot(
                c, rpc=JsonRpc(c.rpc_urls, transport=transport, sleep=sleep,
                                timeout=timeout))
        except (RpcError, ValueError) as e:
            # Isolate the failure: other contracts still get checked and
            # saved, and this one's old snapshot is preserved so an
            # upgrade during the outage diffs (and alerts) on recovery
            # instead of being silently absorbed into a new baseline.
            errors[c.name] = str(e)
            if c.key in previous:
                current[c.key] = previous[c.key]
    changes = diff_snapshots(previous, current)
    ts = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
    history = (history + [{"ts": ts, **c.to_dict()} for c in changes])[-HISTORY_CAP:]
    report = {
        "baseline": not previous,
        "contracts": len(current),
        "errors": errors,
        "state_warning": warning,
        "non_proxy": [s["name"] for s in current.values()
                      if not s.get("is_proxy") and s.get("has_code") is not False],
        "no_code": [s["name"] for s in current.values()
                    if s.get("has_code") is False],
        "changes": [c.to_dict() for c in changes],
        "history_count": len(history),
        "snapshots": current,
    }
    save_state(state_file, current, history)
    return (2 if changes else 1 if errors else 0), report


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="proxy-watch",
                                description="EIP-1967 proxy upgrade monitor (read-only)")
    p.add_argument("--config", help="JSON list of contracts")
    p.add_argument("--state", default="proxy-watch-state.json")
    p.add_argument("--json", action="store_true", help="machine-readable report")
    p.add_argument("--history", type=int, metavar="N",
                   help="print the last N recorded changes from the state "
                        "file and exit (no network, no --config needed)")
    p.add_argument("--timeout", type=float, default=15.0,
                   help="per-request RPC timeout seconds (default 15)")
    p.add_argument("--version", action="version",
                   version=f"proxy-watch {__version__}")
    args = p.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        p.error("--timeout must be a positive number of seconds")
    if args.history is not None and args.history < 1:
        p.error("--history N needs N >= 1")
    if args.history is not None:
        _, history, warning = load_state(Path(args.state))
        if warning:
            print(f"warning: {warning}", file=sys.stderr)
        for h in history[-args.history:]:
            print(f"{h.get('ts', '?')} [{str(h.get('severity', '?')).upper()}] "
                  f"{h.get('contract')}: {h.get('field')} "
                  f"{h.get('old')} -> {h.get('new')}")
        if not history:
            print("no changes recorded yet")
        return 0
    if not args.config:
        p.error("--config is required (unless --history is used)")
    try:
        code, report = run(args.config, args.state, timeout=args.timeout)
    except (RpcError, ValueError, OSError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if report["state_warning"]:
            print(f"warning: {report['state_warning']}", file=sys.stderr)
        if report["baseline"]:
            print(f"baseline written for {report['contracts']} contract(s)")
        for name in report["no_code"]:
            print(f"warning: {name} has NO CODE at that address on that "
                  "chain (EOA, wrong chain, or destroyed?) -- nothing "
                  "is being monitored")
        for name in report["non_proxy"]:
            print(f"warning: {name} shows no proxy pattern (empty slots, "
                  "not a clone, no implementation()) -- only "
                  "owner/paused are monitored")
        for name, err in report["errors"].items():
            print(f"error: {name}: {err} (previous snapshot kept)",
                  file=sys.stderr)
        for c in report["changes"]:
            print(f"[{c['severity'].upper()}] {c['contract']}: {c['field']} "
                  f"{c['old']} -> {c['new']}")
        if not report["changes"] and not report["baseline"] and not report["errors"]:
            print("no changes")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
