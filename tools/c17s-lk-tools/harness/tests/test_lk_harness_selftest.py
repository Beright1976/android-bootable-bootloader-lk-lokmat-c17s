#!/usr/bin/env python3
"""Offline self-tests for the C17S Clean LK Hardware Acceptance Harness."""

import json
import os
import struct
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
HARNESS_ROOT = os.path.dirname(TESTS_DIR)
sys.path.insert(0, HARNESS_ROOT)

import c17s_lk_accept as lka  # noqa: E402


class TestLkAcceptanceParsers(unittest.TestCase):
    def test_pl_lk_parser_pass_and_rejects_wrong_tag_or_mivr(self):
        good = """
LK_VER_TAG = lokmat_c17s-9f45930-20261212220131
load lk_main_dtb dtb_img_size=88991
lcm is connected
lcmname    = lk_st7701S_V3_480X640_dsi_vdo
mt6370_is_hw_exist: E4(0xF0)
mt6370_chg_probe: (1.1.6_MTK)
mt_charger_set_mivr: mivr = 4500(0x06)
mt6370_chg_probe: successfully
load_scp(): done
[spmfw] after smc call
load_modem_image: ok
create modem arguments info DT OK
[LK]jump to K64 0x40080000
"""
        ok, _, failed = lka.parse_pl_lk(good, "lokmat_c17s-9f45930-20261212220131", 88991)
        self.assertTrue(ok, f"Expected pass, failed={failed}")
        self.assertEqual(failed, [])

        ok2, _, failed2 = lka.parse_pl_lk(good, "wrong-tag", 88991)
        self.assertFalse(ok2)
        self.assertIn("lk_ver_tag_match", failed2)

        bad_mivr = good.replace("mivr = 4500", "mivr = 4400")
        ok3, _, failed3 = lka.parse_pl_lk(bad_mivr, "lokmat_c17s-9f45930-20261212220131", 88991)
        self.assertFalse(ok3)
        self.assertIn("mt6370_mivr_4500", failed3)

        bad_mt6370 = good.replace("mt6370_is_hw_exist: E4(0xF0)", "mt6370_is_hw_exist: E4(0x04)")
        ok4, _, failed4 = lka.parse_pl_lk(bad_mt6370, "lokmat_c17s-9f45930-20261212220131", 88991)
        self.assertFalse(ok4)
        self.assertIn("mt6370_probed", failed4)

        bad_probe = good.replace("mt6370_chg_probe: successfully", "mt6370_chg_probe: failed")
        ok5, _, failed5 = lka.parse_pl_lk(bad_probe, "lokmat_c17s-9f45930-20261212220131", 88991)
        self.assertFalse(ok5)
        self.assertIn("mt6370_probed", failed5)

    def test_cmdline_parser_rejects_usb2jtag_and_conflicting_duplicates(self):
        good = (
            "console=tty0 console=ttyS0,921600n1 root=/dev/ram maxcpus=8 gpt=1 bootopt=64S3,32N2,64N2 "
            "androidboot.hardware=mt6765 androidboot.boot_devices=bootdevice,11230000.mmc "
            f"androidboot.serialno={lka.EXPECTED_SERIAL} androidboot.dtb_idx=0 "
            "androidboot.dtbo_idx=0 androidboot.verifiedbootstate=orange "
            "androidboot.bootreason=reboot bootprof.pl_t=1234 bootprof.lk_t=2345"
        )
        ok, _, failed, extra = lka.parse_cmdline(good)
        self.assertTrue(ok, f"Unexpected failures: {failed}")
        self.assertEqual(extra["conflicts"], [])

        ok_jtag, _, failed_jtag, _ = lka.parse_cmdline(good + " usb2jtag_mode=1")
        self.assertFalse(ok_jtag)
        self.assertIn("absent:usb2jtag_mode=", failed_jtag)

        ok_dup, _, failed_dup, extra_dup = lka.parse_cmdline(good + " androidboot.verifiedbootstate=green")
        self.assertFalse(ok_dup)
        self.assertIn("no_conflicting_duplicate_keys", failed_dup)
        self.assertTrue(any("androidboot.verifiedbootstate" in c for c in extra_dup["conflicts"]))

    def test_fdt_invariants_reject_bad_memory_reg_and_mblock_overlap(self):
        props = {
            ("/", "model"): b"MT6762V/WB\x00",
            ("/memory", "reg"): struct.pack(">2Q", 0x40000000, 0x180000000),
            ("/firmware/android", "compatible"): b"android,firmware\x00",
            ("/firmware/android", "hardware"): b"mt6765\x00",
            ("/firmware/android", "serialno"): f"{lka.EXPECTED_SERIAL}\x00".encode(),
            ("/firmware/android", "mode"): b"recovery\x00",
            ("/scp@10500000", "status"): b"okay\x00",
        }
        for i in range(12):
            props[(f"/reserved-memory/mblock-{i}", "reg")] = struct.pack(">2Q", 0x40000000 + i * 0x1000000, 0x100000)

        ok, _, failed, _ = lka.validate_fdt_invariants(props)
        self.assertTrue(ok, f"Expected pass, failed={failed}")

        # Corrupt /memory/reg total size (3 GiB instead of 6 GiB) -> MUST FAIL
        bad_mem = dict(props)
        bad_mem[("/memory", "reg")] = struct.pack(">2Q", 0x40000000, 0xC0000000)
        ok_m, _, failed_m, _ = lka.validate_fdt_invariants(bad_mem)
        self.assertFalse(ok_m)
        self.assertIn("memory_reg_6gib_invariant", failed_m)

        # Inject unknown property under /firmware/android -> MUST FAIL
        bad_fw = dict(props)
        bad_fw[("/firmware/android", "rogue_prop")] = b"evil\x00"
        ok_f, _, failed_f, _ = lka.validate_fdt_invariants(bad_fw)
        self.assertFalse(ok_f)
        self.assertIn("fw_android_no_unknown_props", failed_f)

        # Inject overlapping mblock -> MUST FAIL
        bad_mb = dict(props)
        bad_mb[("/reserved-memory/mblock-1", "reg")] = struct.pack(">2Q", 0x40080000, 0x100000)
        ok_o, _, failed_o, _ = lka.validate_fdt_invariants(bad_mb)
        self.assertFalse(ok_o)
        self.assertIn("mblock_zero_overlaps", failed_o)

    def test_property_level_fdt_diff_against_real_baseline(self):
        if not os.path.exists(lka.BASELINE_FDT_DEFAULT):
            self.skipTest("baseline live_fdt.dtb not present")
        with open(lka.BASELINE_FDT_DEFAULT, "rb") as fp:
            base = fp.read()
        # Baseline factory LK had hardware="mt6762"; simulate clean LK hardware="mt6765"
        clean_sim = base.replace(b"mt6762\x00", b"mt6765\x00", 1)
        same = lka.diff_fdt_properties(clean_sim, base, expected_hardware="mt6765")
        self.assertTrue(same["parity_ok"], f"Unexpected diff/invariants failure: {same['invariants_failed']} {same['unexpected_diffs']}")
        self.assertGreater(same["live_prop_count"], 500)
        self.assertEqual(same["unexpected_diffs"], [])

        # Mutate a non-runtime string property (model "MT6762V/WB" -> "MT6762V/XX") -> MUST FAIL
        mut = clean_sim.replace(b"MT6762V/WB", b"MT6762V/XX", 1)
        diff = lka.diff_fdt_properties(mut, base, expected_hardware="mt6765")
        self.assertFalse(diff["parity_ok"])
        self.assertTrue(any(d["node"] == "/" and d["prop"] == "model" for d in diff["unexpected_diffs"]))

    def test_relock_command_never_runs_when_identity_mismatches(self):
        calls = []

        def fake_fb_factory_lk(serial, *args):
            calls.append((serial, args))
            if args == ("getvar", "version-bootloader"):
                return (0, "", "version-bootloader: factory-lk-old\n")
            if args == ("getvar", "product"):
                return (0, "", "product: k65v1_64_bsp\n")
            if args == ("getvar", "serialno"):
                return (0, "", f"serialno: {lka.EXPECTED_SERIAL}\n")
            if args == ("getvar", "unlocked"):
                return (0, "", "unlocked: yes\n")
            if args == ("getvar", "is-userspace"):
                return (0, "", "is-userspace: no\n")
            return (0, "", "OKAY\n")

        id_ok, checks, _ = lka.execute_fastboot_identity_and_relock_checks(
            fake_fb_factory_lk, "lokmat_c17s-9f45930-20261212220131", lka.EXPECTED_SERIAL
        )
        self.assertFalse(id_ok)
        self.assertFalse(checks["relock_rejected"])
        # CRITICAL SAFETY ASSERTION: flashing lock MUST NOT have been called!
        self.assertFalse(any(c[1] == ("flashing", "lock") for c in calls))
        # Every fastboot call MUST have carried the explicit serial
        self.assertTrue(all(c[0] == lka.EXPECTED_SERIAL for c in calls))

        # Now simulate matching replacement LK -> flashing lock runs and rejects cleanly
        calls2 = []

        def fake_fb_clean_lk(serial, *args):
            calls2.append((serial, args))
            mapping = {
                ("getvar", "version-bootloader"): (0, "", "version-bootloader: lokmat_c17s-9f45930-20261212220131\n"),
                ("getvar", "product"): (0, "", "product: lokmat_c17s\n"),
                ("getvar", "serialno"): (0, "", f"serialno: {lka.EXPECTED_SERIAL}\n"),
                ("getvar", "unlocked"): (0, "", "unlocked: yes\n"),
                ("getvar", "is-userspace"): (0, "", "is-userspace: no\n"),
                ("flashing", "lock"): (1, "", "FAILED (remote: 'bootloader relocking disabled (permanently unlocked Black Boxx)')\n"),
            }
            return mapping[args]

        id_ok2, checks2, _ = lka.execute_fastboot_identity_and_relock_checks(
            fake_fb_clean_lk, "lokmat_c17s-9f45930-20261212220131", lka.EXPECTED_SERIAL
        )
        self.assertTrue(id_ok2)
        self.assertTrue(all(checks2.values()), f"Expected all checks pass: {checks2}")
        self.assertTrue(any(c[1] == ("flashing", "lock") for c in calls2))

    def test_partition_sha256_binding_rejects_swapped_lk_and_lk2(self):
        lk_h = "a" * 64
        lk2_h = lka.FACTORY_LK2_SHA256
        sec_h = "b" * 64
        good_out = f"{lk_h}  /dev/block/by-name/lk\n{lk2_h}  /dev/block/by-name/lk2\n{sec_h}  /dev/block/by-name/seccfg\n"
        pmap = lka.parse_partition_sha256_output(good_out)
        self.assertEqual(pmap["/dev/block/by-name/lk"], lk_h)
        self.assertEqual(pmap["/dev/block/by-name/lk2"], lk2_h)

        swapped = f"{lk2_h}  /dev/block/by-name/lk\n{lk_h}  /dev/block/by-name/lk2\n"
        smap = lka.parse_partition_sha256_output(swapped)
        self.assertNotEqual(smap["/dev/block/by-name/lk"], lk_h)
        self.assertNotEqual(smap["/dev/block/by-name/lk2"], lk2_h)

    def test_seccfg_header_validator(self):
        buf = bytearray(1024)
        struct.pack_into("<7I", buf, 0, 0x4D4D4D4D, 4, 60, 3, 0, 0, 0x45454545)
        struct.pack_into(">3I", buf, 0x200, 0x90790922, 1, 0)
        ok, detail = lka.validate_seccfg_header(bytes(buf))
        self.assertTrue(ok, f"Expected valid unlocked seccfg, got {detail}")

        struct.pack_into("<I", buf, 12, 1)
        ok2, _ = lka.validate_seccfg_header(bytes(buf))
        self.assertFalse(ok2)

    def test_fastboot_devices_and_exact_getvar_parsers(self):
        self.assertTrue(lka.parse_fastboot_devices(f"{lka.EXPECTED_SERIAL}\tfastboot\n", lka.EXPECTED_SERIAL))
        self.assertFalse(lka.parse_fastboot_devices("OTHER_SERIAL\tfastboot\n", lka.EXPECTED_SERIAL))
        self.assertFalse(lka.parse_fastboot_devices(f"{lka.EXPECTED_SERIAL}\toffline\n", lka.EXPECTED_SERIAL))

        gv = "unlocked: yes\nFinished. Total time: 0.001s\n"
        self.assertEqual(lka.parse_fastboot_getvar(gv, "unlocked"), "yes")
        self.assertIsNone(lka.parse_fastboot_getvar(gv, "product"))

    def test_timeout_handling_and_regression_summary_validator(self):
        rc, _, err = lka.run_cmd([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.1)
        self.assertEqual(rc, 124)
        self.assertIn("TIMEOUT", err)

        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "summary.json")
            with open(sp, "w", encoding="utf-8") as fp:
                json.dump({"total_tests": 33, "counts": {"PASS": 32, "FAIL": 0, "ERROR": 0, "NOT_TESTED": 1, "WITNESS_REQUIRED": 0}}, fp)
            ok, _ = lka.validate_kernel_regression_summary(sp, require_full_33=True)
            self.assertFalse(ok)

            with open(sp, "w", encoding="utf-8") as fp:
                json.dump({"total_tests": 33, "counts": {"PASS": 33, "FAIL": 0, "ERROR": 0, "NOT_TESTED": 0, "WITNESS_REQUIRED": 0}}, fp)
            ok2, _ = lka.validate_kernel_regression_summary(sp, require_full_33=True)
            self.assertTrue(ok2)

    def test_expected_lk_bundle_loads(self):
        if os.path.isdir(lka.LK_BUNDLE):
            exp = lka.load_expected_lk_identity(lka.LK_BUNDLE)
            self.assertTrue(exp["ver_tag"].startswith("lokmat_c17s-"))
            self.assertEqual(len(exp["lk_bin_sha256"]), 64)
            self.assertEqual(exp["lk_main_dtb_size"], 88991)


if __name__ == "__main__":
    unittest.main()
