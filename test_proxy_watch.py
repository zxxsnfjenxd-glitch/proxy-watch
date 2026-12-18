#!/usr/bin/env python3
"""Offline tests: fake JSON-RPC transport, no network. Run: python3 test_proxy_watch.py"""
import json
import tempfile
import unittest
from pathlib import Path

import proxy_watch as pw

IMPL_OLD = "0x" + "11" * 20
IMPL_NEW = "0x" + "22" * 20
ADMIN = "0x" + "aa" * 20
PROXY = "0x" + "cc" * 20


def word(addr):
    return "0x" + "0" * 24 + addr[2:]


BEACON = "0x" + "bb" * 20


def clone_code(impl):
    return ("0x363d3d373d3d3d363d73" + impl[2:]
            + "5af43d82803e903d91602b57fd5bf3")


def make_transport(impl=IMPL_OLD, admin=ADMIN, beacon=pw.ZERO, owner=None,
                   paused=None, fail_call=False,
                   legacy_impl=pw.ZERO, legacy_admin=pw.ZERO,
                   code="0x60006000", beacon_impl=None, getter_impl=None,
                   impl_word=None):
    slots = {pw.SLOTS["implementation"]: word(impl),
             pw.SLOTS["admin"]: word(admin),
             pw.SLOTS["beacon"]: word(beacon),
             pw.LEGACY_SLOTS["implementation"]: word(legacy_impl),
             pw.LEGACY_SLOTS["admin"]: word(legacy_admin)}

    def transport(url, payload):
        m, params = payload["method"], payload["params"]
        if m == "eth_getStorageAt":
            if impl_word is not None and params[1] == pw.SLOTS["implementation"]:
                return {"result": impl_word}
            return {"result": slots.get(params[1], word(pw.ZERO))}
        if m == "eth_getCode":
            return {"result": code}
        if m == "eth_call":
            if fail_call:
                return {"error": {"code": -32000, "message": "execution reverted"}}
            sel = params[0]["data"]
            if sel == pw.SELECTORS["implementation"]:
                if params[0]["to"].lower() == BEACON:
                    return {"result": word(beacon_impl)} if beacon_impl \
                        else {"error": {"code": 3,
                                        "message": "execution reverted"}}
                return {"result": word(getter_impl)} if getter_impl \
                    else {"result": "0x"}
            if sel == pw.SELECTORS["owner"]:
                return {"result": word(owner) if owner else "0x"}
            if sel == pw.SELECTORS["paused"]:
                return {"result": "0x" + "0" * 63 + ("1" if paused else "0")} \
                    if paused is not None else {"result": "0x"}
        return {"error": {"message": "unknown method"}}
    return transport


class DecodeTest(unittest.TestCase):
    def test_slot_to_address(self):
        self.assertEqual(pw.slot_to_address(word(IMPL_OLD)), IMPL_OLD)

    def test_slot_zero(self):
        self.assertEqual(pw.slot_to_address("0x" + "0" * 64), pw.ZERO)

    def test_slot_garbage(self):
        for bad in (None, "", "0x1234", "0x" + "zz" * 32, 42):
            self.assertIsNone(pw.slot_to_address(bad))

    def test_bool(self):
        self.assertTrue(pw.decode_bool_result("0x" + "0" * 63 + "1"))
        self.assertFalse(pw.decode_bool_result("0x" + "0" * 64))
        self.assertIsNone(pw.decode_bool_result("0x"))

    def test_valid_address(self):
        self.assertTrue(pw.valid_address(PROXY))
        self.assertFalse(pw.valid_address("0x123"))
        self.assertFalse(pw.valid_address(PROXY[2:]))


class SnapshotTest(unittest.TestCase):
    def contract(self):
        return pw.Contract(name="vault", address=PROXY, chain="base")

    def test_snapshot_reads_slots(self):
        snap = pw.snapshot(self.contract(),
                           rpc=pw.JsonRpc("x", transport=make_transport()))
        self.assertEqual(snap["implementation"], IMPL_OLD)
        self.assertEqual(snap["admin"], ADMIN)
        self.assertTrue(snap["is_proxy"])

    def test_non_proxy_detected(self):
        t = make_transport(impl=pw.ZERO, admin=pw.ZERO)
        snap = pw.snapshot(self.contract(), rpc=pw.JsonRpc("x", transport=t))
        self.assertFalse(snap["is_proxy"])

    def test_owner_paused_best_effort(self):
        t = make_transport(owner=ADMIN, paused=True)
        snap = pw.snapshot(self.contract(), rpc=pw.JsonRpc("x", transport=t))
        self.assertEqual(snap["owner"], ADMIN)
        self.assertTrue(snap["paused"])

    def test_reverting_calls_do_not_fail_snapshot(self):
        t = make_transport(fail_call=True)
        snap = pw.snapshot(self.contract(), rpc=pw.JsonRpc("x", transport=t))
        self.assertIsNone(snap["owner"])
        self.assertEqual(snap["implementation"], IMPL_OLD)

    def test_unknown_chain_needs_rpc(self):
        with self.assertRaises(pw.RpcError):
            _ = pw.Contract(name="x", address=PROXY, chain="nope").rpc_url


class DiffTest(unittest.TestCase):
    def snap(self, **kw):
        base = {"name": "vault", "implementation": IMPL_OLD, "admin": ADMIN,
                "beacon": pw.ZERO, "owner": ADMIN, "paused": False}
        base.update(kw)
        return {"base:" + PROXY: base}

    def test_no_change(self):
        self.assertEqual(pw.diff_snapshots(self.snap(), self.snap()), [])

    def test_implementation_upgrade_is_critical(self):
        ch = pw.diff_snapshots(self.snap(), self.snap(implementation=IMPL_NEW))
        self.assertEqual(len(ch), 1)
        self.assertEqual((ch[0].field, ch[0].severity), ("implementation", "critical"))
        self.assertEqual((ch[0].old, ch[0].new), (IMPL_OLD, IMPL_NEW))

    def test_admin_and_owner_changes_sorted_by_severity(self):
        ch = pw.diff_snapshots(self.snap(), self.snap(admin=IMPL_NEW,
                                                      owner=IMPL_NEW, paused=True))
        self.assertEqual([c.field for c in ch], ["admin", "owner", "paused"])

    def test_none_transitions_are_noise(self):
        # owner stops answering (None) -> not an alert
        self.assertEqual(pw.diff_snapshots(self.snap(), self.snap(owner=None)), [])
        self.assertEqual(pw.diff_snapshots(self.snap(owner=None), self.snap()), [])

    def test_new_contract_no_alert(self):
        self.assertEqual(pw.diff_snapshots({}, self.snap()), [])


class RunTest(unittest.TestCase):
    def test_baseline_then_upgrade_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "cfg.json"
            state = str(Path(d) / "state.json")
            cfg.write_text(json.dumps([{"name": "vault", "address": PROXY,
                                        "chain": "base"}]))
            code, rep = pw.run(str(cfg), state, transport=make_transport())
            self.assertEqual((code, rep["baseline"]), (0, True))
            code, rep = pw.run(str(cfg), state, transport=make_transport())
            self.assertEqual((code, rep["changes"]), (0, []))
            code, rep = pw.run(str(cfg), state,
                               transport=make_transport(impl=IMPL_NEW))
            self.assertEqual(code, 2)
            self.assertEqual(rep["changes"][0]["field"], "implementation")

    def test_bad_config_address(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "cfg.json"
            cfg.write_text(json.dumps([{"name": "x", "address": "0xnope"}]))
            with self.assertRaises(ValueError):
                pw.load_config(str(cfg))


NO_SLEEP = lambda _s: None  # noqa: E731


class FailoverTest(unittest.TestCase):
    def test_failover_to_second_endpoint(self):
        def transport(url, payload):
            if "bad" in url:
                return {"error": {"code": -32000, "message": "rate limited"}}
            return {"result": hex(42)}
        rpc = pw.JsonRpc(["http://bad.invalid", "http://good.invalid"],
                         transport=transport, sleep=NO_SLEEP)
        self.assertEqual(rpc.call("eth_blockNumber", []), hex(42))
        self.assertEqual(rpc.url, "http://good.invalid")

    def test_network_retry_then_success(self):
        attempts = {"n": 0}
        def transport(url, payload):
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise OSError("connection reset")
            return {"result": "0x1"}
        rpc = pw.JsonRpc("http://flaky.invalid", transport=transport,
                         retries=2, sleep=NO_SLEEP)
        self.assertEqual(rpc.call("eth_blockNumber", []), "0x1")

    def test_revert_does_not_fail_over(self):
        calls = []
        def transport(url, payload):
            calls.append(url)
            return {"error": {"code": 3, "message": "execution reverted"}}
        rpc = pw.JsonRpc(["http://a.invalid", "http://b.invalid"],
                         transport=transport, sleep=NO_SLEEP)
        with self.assertRaises(pw.RpcError):
            rpc.call("eth_call", [])
        self.assertEqual(calls, ["http://a.invalid"])  # contract property

    def test_all_endpoints_fail_names_them(self):
        rpc = pw.JsonRpc(["http://a.invalid", "http://b.invalid"],
                         transport=lambda u, p: (_ for _ in ()).throw(
                             OSError("down")),
                         retries=0, sleep=NO_SLEEP)
        with self.assertRaises(pw.RpcError) as ctx:
            rpc.call("eth_getStorageAt", [])
        self.assertIn("a.invalid", str(ctx.exception))
        self.assertIn("b.invalid", str(ctx.exception))

    def test_snapshot_records_block(self):
        base = make_transport()
        def transport(url, payload):
            if payload["method"] == "eth_blockNumber":
                return {"result": hex(12345)}
            return base(url, payload)
        snap = pw.snapshot(pw.Contract(name="v", address=PROXY, chain="base"),
                           rpc=pw.JsonRpc("x", transport=transport,
                                          sleep=NO_SLEEP))
        self.assertEqual(snap["block"], 12345)


class IsolationHistoryTest(unittest.TestCase):
    def _cfg(self, d, contracts):
        cfg = Path(d) / "cfg.json"
        cfg.write_text(json.dumps(contracts))
        return str(cfg)

    def test_one_dead_contract_does_not_lose_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = self._cfg(d, [
                {"name": "vault", "address": PROXY, "chain": "base",
                 "rpc": "http://good.invalid"},
                {"name": "dead", "address": "0x" + "dd" * 20, "chain": "base",
                 "rpc": "http://dead.invalid"}])
            state = str(Path(d) / "state.json")
            good = make_transport()
            def transport(url, payload):
                if "dead" in url:
                    raise OSError("connection refused")
                return good(url, payload)
            code, rep = pw.run(cfg, state, transport=transport, sleep=NO_SLEEP)
            self.assertEqual(code, 1)               # error, but not fatal
            self.assertIn("dead", rep["errors"])
            saved = json.loads(Path(state).read_text())
            self.assertEqual(len(saved["snapshots"]), 1)  # vault saved

    def test_upgrade_during_outage_alerts_on_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = self._cfg(d, [{"name": "vault", "address": PROXY,
                                 "chain": "base", "rpc": "http://x.invalid"}])
            state = str(Path(d) / "state.json")
            code, _ = pw.run(cfg, state, transport=make_transport(),
                             sleep=NO_SLEEP)
            self.assertEqual(code, 0)
            def down(url, payload):
                raise OSError("down")
            code, rep = pw.run(cfg, state, transport=down, sleep=NO_SLEEP)
            self.assertEqual((code, rep["changes"]), (1, []))  # kept, quiet
            code, rep = pw.run(cfg, state,
                               transport=make_transport(impl=IMPL_NEW),
                               now="2026-12-18T23:00:00+00:00", sleep=NO_SLEEP)
            self.assertEqual(code, 2)  # outage did not absorb the upgrade
            saved = json.loads(Path(state).read_text())
            self.assertEqual(len(saved["history"]), 1)
            self.assertEqual(saved["history"][0]["ts"],
                             "2026-12-18T23:00:00+00:00")
            self.assertEqual(saved["history"][0]["field"], "implementation")
            # no re-alert / no duplicate history on the next quiet run
            code, rep = pw.run(cfg, state,
                               transport=make_transport(impl=IMPL_NEW),
                               sleep=NO_SLEEP)
            self.assertEqual((code, rep["history_count"]), (0, 1))

    def test_corrupt_state_rebaselines_with_backup(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = self._cfg(d, [{"name": "vault", "address": PROXY,
                                 "chain": "base"}])
            state = Path(d) / "state.json"
            state.write_text("{not json")
            code, rep = pw.run(cfg, str(state), transport=make_transport(),
                               sleep=NO_SLEEP)
            self.assertEqual(code, 0)
            self.assertTrue(rep["baseline"])
            self.assertIn("corrupt", rep["state_warning"])
            self.assertTrue(Path(str(state) + ".bak").exists())
            self.assertFalse(Path(str(state) + ".tmp").exists())

    def test_rpc_list_in_config_and_validation(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = self._cfg(d, [{"name": "v", "address": PROXY,
                                 "rpc": ["http://a.invalid",
                                         "http://b.invalid"]}])
            self.assertEqual(pw.load_config(cfg)[0].rpc_urls,
                             ["http://a.invalid", "http://b.invalid"])
            bad = self._cfg(d, [{"name": "v", "address": PROXY, "rpc": []}])
            with self.assertRaises(ValueError):
                pw.load_config(bad)

    def test_history_cli_without_config(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "state.json"
            pw.save_state(state, {}, [{"ts": "t", "contract": "vault",
                                       "field": "admin", "old": ADMIN,
                                       "new": IMPL_NEW,
                                       "severity": "critical"}])
            self.assertEqual(pw.main(["--state", str(state),
                                      "--history", "5"]), 0)


class LegacySlotTest(unittest.TestCase):
    """Pre-EIP-1967 ZeppelinOS proxies (e.g. Base USDC, verified live
    2026-12-18): EIP-1967 slots zero, impl/admin in legacy slots."""

    def contract(self):
        return pw.Contract(name="usdc-like", address=PROXY, chain="base")

    def test_legacy_fallback_detects_proxy(self):
        t = make_transport(impl=pw.ZERO, admin=pw.ZERO,
                           legacy_impl=IMPL_OLD, legacy_admin=ADMIN)
        snap = pw.snapshot(self.contract(),
                           rpc=pw.JsonRpc("x", transport=t, sleep=NO_SLEEP))
        self.assertTrue(snap["is_proxy"])
        self.assertEqual(snap["implementation"], IMPL_OLD)
        self.assertEqual(snap["admin"], ADMIN)
        self.assertEqual(snap["proxy_standard"], "zeppelinos-legacy")

    def test_eip1967_wins_over_legacy(self):
        t = make_transport(legacy_impl=IMPL_NEW, legacy_admin=IMPL_NEW)
        snap = pw.snapshot(self.contract(),
                           rpc=pw.JsonRpc("x", transport=t, sleep=NO_SLEEP))
        self.assertEqual(snap["implementation"], IMPL_OLD)
        self.assertEqual(snap["proxy_standard"], "eip1967")

    def test_legacy_upgrade_and_standard_migration_alert(self):
        old = {"base:" + PROXY: {"name": "v", "implementation": IMPL_OLD,
                                 "admin": ADMIN, "beacon": pw.ZERO,
                                 "owner": None, "paused": None,
                                 "proxy_standard": "zeppelinos-legacy"}}
        new = {"base:" + PROXY: {**old["base:" + PROXY],
                                 "implementation": IMPL_NEW,
                                 "proxy_standard": "eip1967"}}
        fields = [c.field for c in pw.diff_snapshots(old, new)]
        self.assertEqual(fields, ["implementation", "proxy_standard"])


class BeaconCloneGetterTest(unittest.TestCase):
    """v0.3 blind spots: beacon-internal upgrades, EIP-1167 clones,
    implementation()-getter proxies, no-code addresses."""

    def contract(self):
        return pw.Contract(name="vault", address=PROXY, chain="base")

    def snap(self, t):
        return pw.snapshot(self.contract(),
                           rpc=pw.JsonRpc("x", transport=t, sleep=NO_SLEEP))

    def test_beacon_implementation_resolved(self):
        t = make_transport(impl=pw.ZERO, admin=pw.ZERO, beacon=BEACON,
                           beacon_impl=IMPL_OLD)
        snap = self.snap(t)
        self.assertEqual(snap["beacon_implementation"], IMPL_OLD)
        self.assertTrue(snap["is_proxy"])

    def test_beacon_internal_upgrade_alerts_critical(self):
        # proxy slots identical; only the beacon's implementation moved
        old = {"base:" + PROXY: {"name": "v", "implementation": pw.ZERO,
                                 "admin": pw.ZERO, "beacon": BEACON,
                                 "beacon_implementation": IMPL_OLD,
                                 "owner": None, "paused": None,
                                 "proxy_standard": "eip1967"}}
        new = {"base:" + PROXY: {**old["base:" + PROXY],
                                 "beacon_implementation": IMPL_NEW}}
        ch = pw.diff_snapshots(old, new)
        self.assertEqual([(c.field, c.severity) for c in ch],
                         [("beacon_implementation", "critical")])

    def test_beacon_not_answering_is_none_not_fatal(self):
        t = make_transport(impl=pw.ZERO, admin=pw.ZERO, beacon=BEACON)
        snap = self.snap(t)
        self.assertIsNone(snap["beacon_implementation"])
        self.assertTrue(snap["is_proxy"])

    def test_eip1167_clone_detected(self):
        t = make_transport(impl=pw.ZERO, admin=pw.ZERO,
                           code=clone_code(IMPL_OLD))
        snap = self.snap(t)
        self.assertEqual((snap["implementation"], snap["proxy_standard"]),
                         (IMPL_OLD, "eip1167-clone"))
        self.assertTrue(snap["is_proxy"])

    def test_parse_eip1167_rejects_lookalikes(self):
        self.assertEqual(pw.parse_eip1167(clone_code(IMPL_OLD)), IMPL_OLD)
        self.assertIsNone(pw.parse_eip1167(clone_code(IMPL_OLD) + "00"))
        self.assertIsNone(pw.parse_eip1167("0x60006000"))
        self.assertIsNone(pw.parse_eip1167(None))

    def test_implementation_getter_proxy_detected(self):
        t = make_transport(impl=pw.ZERO, admin=pw.ZERO,
                           getter_impl=IMPL_OLD)
        snap = self.snap(t)
        self.assertEqual((snap["implementation"], snap["proxy_standard"]),
                         (IMPL_OLD, "implementation-call"))

    def test_no_code_flagged_separately(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "cfg.json"
            cfg.write_text(json.dumps([{"name": "typo", "address": PROXY,
                                        "chain": "base"}]))
            t = make_transport(impl=pw.ZERO, admin=pw.ZERO, code="0x")
            code, rep = pw.run(str(cfg), str(Path(d) / "s.json"),
                               transport=t, sleep=NO_SLEEP)
            self.assertEqual(rep["no_code"], ["typo"])
            self.assertEqual(rep["non_proxy"], [])


class RobustnessV03Test(unittest.TestCase):
    def _cfg(self, d, contracts):
        cfg = Path(d) / "cfg.json"
        cfg.write_text(json.dumps(contracts))
        return str(cfg)

    def test_malformed_slot_word_preserves_baseline(self):
        # regression: garbage read used to erase the baseline to None,
        # then the real upgrade was absorbed as a None-transition
        with tempfile.TemporaryDirectory() as d:
            cfg = self._cfg(d, [{"name": "v", "address": PROXY,
                                 "chain": "base"}])
            state = str(Path(d) / "s.json")
            self.assertEqual(pw.run(cfg, state, transport=make_transport(),
                                    sleep=NO_SLEEP)[0], 0)
            code, rep = pw.run(cfg, state,
                               transport=make_transport(impl_word="0x1234"),
                               sleep=NO_SLEEP)
            self.assertEqual(code, 1)
            self.assertIn("malformed", rep["errors"]["v"])
            code, rep = pw.run(cfg, state,
                               transport=make_transport(impl=IMPL_NEW),
                               sleep=NO_SLEEP)
            self.assertEqual(code, 2)
            self.assertEqual(rep["changes"][0]["field"], "implementation")

    def test_wrong_shape_state_rebaselines_not_crashes(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = self._cfg(d, [{"name": "v", "address": PROXY,
                                 "chain": "base"}])
            state = Path(d) / "s.json"
            state.write_text(json.dumps(
                {"snapshots": {"base:" + PROXY: "junk"}, "history": []}))
            code, rep = pw.run(cfg, str(state), transport=make_transport(),
                               sleep=NO_SLEEP)
            self.assertEqual((code, rep["baseline"]), (0, True))
            self.assertTrue(Path(str(state) + ".bak").exists())

    def test_config_duplicates_case_and_scheme(self):
        with tempfile.TemporaryDirectory() as d:
            dup = self._cfg(d, [{"name": "a", "address": PROXY},
                                {"name": "b", "address": PROXY}])
            with self.assertRaises(ValueError):
                pw.load_config(dup)
            dup_name = self._cfg(d, [{"name": "a", "address": PROXY},
                                     {"name": "a",
                                      "address": "0x" + "dd" * 20}])
            with self.assertRaises(ValueError):
                pw.load_config(dup_name)
            bad_rpc = self._cfg(d, [{"name": "a", "address": PROXY,
                                     "rpc": "file:///etc/passwd"}])
            with self.assertRaises(ValueError):
                pw.load_config(bad_rpc)
            ok = self._cfg(d, [{"name": "a", "address": PROXY,
                                "chain": " Base "}])
            self.assertEqual(pw.load_config(ok)[0].chain, "base")

    def test_cli_param_validation(self):
        for argv in (["--history", "0"], ["--history", "-3"],
                     ["--timeout", "0", "--config", "x"],
                     ["--timeout", "nan", "--config", "x"]):
            with self.assertRaises(SystemExit) as ctx:
                pw.main(argv)
            self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
