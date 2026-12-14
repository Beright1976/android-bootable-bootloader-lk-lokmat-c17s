#!/usr/bin/env python3
"""Host-side C17S Clean Little Kernel (LK) Hardware Acceptance Harness.

Validates the replacement source-built LK on physical C17S hardware while keeping
the locked 33-gate kernel harness (c17s_accept.py) untouched as the downstream
regression witness.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time

HARNESS_ROOT = os.path.dirname(os.path.abspath(__file__))
BUILD_ROOT = os.path.dirname(HARNESS_ROOT)
LK_BUNDLE = os.path.join(BUILD_ROOT, "out_lk_c17s", "audit_bundle")
BASELINE_FDT_DEFAULT = os.path.join(
    HARNESS_ROOT,
    "runs",
    "20261212_150930_kernel_baseline_full_pass",
    "tests",
    "06_devicetree_runtime",
    "live_fdt.dtb",
)

FACTORY_LK2_SHA256 = "3860c8857554284a03cc844b7c8435c873355a7f175a36ae96d94890c702aa41"
EXPECTED_SERIAL = "MTK0002507311459380"
EXPECTED_DRAM_START = 0x40000000
EXPECTED_DRAM_TOTAL_BYTES = 0x180000000  # 6 GiB (6144 MiB)
EXPECTED_DRAM_END = EXPECTED_DRAM_START + EXPECTED_DRAM_TOTAL_BYTES

# Strictly bounded volatile boot-to-boot properties (validated separately by invariants)
ALLOWED_VOLATILE_FDT_PROPS = {
    ("/chosen", "bootargs"),
    ("/chosen", "atag,boot"),
    ("/chosen", "atag,mem"),
    ("/chosen", "atag,videolfb"),
    ("/chosen", "atag,meta"),
    ("/chosen", "atag,mdinfo"),
    ("/chosen", "atag,ptp"),
    ("/chosen", "atag,fg_swocv"),
    ("/chosen", "atag,fg_swocv_i"),
    ("/chosen", "atag,fg_swocv_v"),
    ("/chosen", "atag,imix_r"),
    ("/chosen", "atag,boot_voltage"),
    ("/chosen", "atag,shutdown_time"),
    ("/chosen", "atag,masp"),
    ("/chosen", "atag,mrdump"),
    ("/chosen", "atag,boot_time"),
    ("/chosen", "linux,initrd-start"),
    ("/chosen", "linux,initrd-end"),
    ("/chosen", "kaslr-seed"),
    ("/memory", "mblock_info"),
    ("/memory", "reg"),
}

ALLOWED_FW_ANDROID_AVB_PROPS = {
    "vbmeta.device_state",
    "vbmeta.hash_alg",
    "vbmeta.size",
    "vbmeta.digest",
    "vbmeta.avb_version",
    "verifiedbootstate",
    "veritymode",
    "avb_version",
    "boot_devices",
    "dtb_idx",
    "dtbo_idx",
}

SINGLE_VALUE_CMDLINE_PREFIXES = (
    "androidboot.",
    "bootopt",
    "root",
    "maxcpus",
    "buildvariant",
    "bootprof.pl_t",
    "bootprof.lk_t",
)

# Linux kernel allows multiple distinct console= arguments (e.g. console=tty0 console=ttyS0,921600n1)
MULTI_VALUE_CMDLINE_KEYS = {"console"}

REQUIRED_FB_IDENTITY_KEYS = (
    "getvar_exact:version-bootloader",
    "getvar_exact:product",
    "getvar_exact:serialno",
    "getvar_exact:unlocked",
    "getvar_exact:is-userspace",
)


def load_expected_lk_identity(bundle_dir: str) -> dict:
    with open(os.path.join(bundle_dir, "version.h"), encoding="utf-8") as fp:
        ver_h = fp.read()
    m = re.search(r'#define LK_VER_TAG "([^"]+)"', ver_h)
    ver_tag = m.group(1) if m else ""
    lk_bin_path = os.path.join(bundle_dir, "lk.bin")
    with open(lk_bin_path, "rb") as fp:
        h = hashlib.sha256(fp.read()).hexdigest()
    dtb_size = os.path.getsize(os.path.join(bundle_dir, "lk_main_dtb.dtb"))
    return {
        "ver_tag": ver_tag,
        "lk_bin_sha256": h,
        "lk_main_dtb_size": dtb_size,
    }


def parse_pl_lk(text: str, expected_ver_tag: str, expected_dtb_size: int) -> tuple:
    checks = {
        "lk_ver_tag_match": (f"LK_VER_TAG = {expected_ver_tag}" in text),
        "lk_main_dtb_loaded": (f"load lk_main_dtb dtb_img_size={expected_dtb_size}" in text),
        "st7701s_lcm_connected": (
            "lcmname    = lk_st7701S_V3_480X640_dsi_vdo" in text
            and "lcm is connected" in text
        ),
        "mt6370_probed": (
            "mt6370_is_hw_exist: E4(0xF0)" in text
            and "mt6370_chg_probe: successfully" in text
        ),
        "mt6370_mivr_4500": ("mt_charger_set_mivr: mivr = 4500" in text),
        "scp_loaded": ("load_scp(): done" in text),
        "spm_loaded": ("[spmfw] after smc call" in text),
        "modem_loaded": ("load_modem_image" in text and "create modem arguments info DT OK" in text),
        "jump_to_k64": ("[LK]jump to K64 0x40080000" in text),
        "no_lk_panic": ("panic" not in text.lower() and "ASSERT" not in text),
    }
    failed = [k for k, v in checks.items() if not v]
    return (len(failed) == 0, checks, failed)


def parse_cmdline(cmdline: str, expected_serial: str = EXPECTED_SERIAL) -> tuple:
    tokens = cmdline.strip().split()
    tok_set = set(tokens)
    required_exact = [
        "androidboot.hardware=mt6765",
        "androidboot.boot_devices=bootdevice,11230000.mmc",
        f"androidboot.serialno={expected_serial}",
        "androidboot.dtb_idx=0",
        "androidboot.dtbo_idx=0",
        "androidboot.verifiedbootstate=orange",
        "bootopt=64S3,32N2,64N2",
        "maxcpus=8",
        "root=/dev/ram",
        "gpt=1",
    ]
    required_prefixes = ["bootprof.pl_t=", "bootprof.lk_t=", "androidboot.bootreason="]
    forbidden_prefixes = ["usb2jtag_mode="]

    checks = {}
    for r in required_exact:
        checks[f"has:{r}"] = (r in tok_set)
    for p in required_prefixes:
        checks[f"prefix:{p}"] = any(t.startswith(p) for t in tokens)
    for f in forbidden_prefixes:
        checks[f"absent:{f}"] = not any(t.startswith(f) for t in tokens)

    kv_values = {}
    for t in tokens:
        if "=" in t:
            k, v = t.split("=", 1)
            kv_values.setdefault(k, []).append(v)

    conflicts = []
    for k, vals in sorted(kv_values.items()):
        if k in MULTI_VALUE_CMDLINE_KEYS:
            continue
        if len(vals) > 1 and (
            any(k.startswith(p) for p in SINGLE_VALUE_CMDLINE_PREFIXES)
            or len(set(vals)) > 1
        ):
            if len(set(vals)) > 1:
                conflicts.append(f"{k}={vals}")
    checks["no_conflicting_duplicate_keys"] = (len(conflicts) == 0)

    failed = [k for k, v in checks.items() if not v]
    return (len(failed) == 0, checks, failed, {"conflicts": conflicts})


def parse_dtb_properties(dtb_bytes: bytes) -> dict:
    """Parse a Flattened Device Tree (DTB) binary into {(node_path, prop_name): raw_bytes}."""
    if len(dtb_bytes) < 40:
        raise ValueError("DTB too small")
    (
        magic,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        _off_mem_rsvmap,
        _version,
        _last_comp_version,
        _boot_cpuid_phys,
        size_dt_strings,
        size_dt_struct,
    ) = struct.unpack_from(">10I", dtb_bytes, 0)
    if magic != 0xD00DFEED:
        raise ValueError(f"Bad DTB magic: 0x{magic:08x}")
    if totalsize > len(dtb_bytes):
        raise ValueError("Truncated DTB totalsize")

    strings = dtb_bytes[off_dt_strings : off_dt_strings + size_dt_strings]
    props = {}
    path_stack = []
    pos = off_dt_struct
    end = off_dt_struct + size_dt_struct

    while pos < end:
        token = struct.unpack_from(">I", dtb_bytes, pos)[0]
        pos += 4
        if token == 1:  # FDT_BEGIN_NODE
            nul = dtb_bytes.index(b"\x00", pos)
            name = dtb_bytes[pos:nul].decode("ascii", "replace")
            pos = (nul + 4) & ~3
            path_stack.append(name)
        elif token == 2:  # FDT_END_NODE
            if path_stack:
                path_stack.pop()
        elif token == 3:  # FDT_PROP
            plen, nameoff = struct.unpack_from(">2I", dtb_bytes, pos)
            pos += 8
            pval = dtb_bytes[pos : pos + plen]
            pos = (pos + plen + 3) & ~3
            snul = strings.index(b"\x00", nameoff)
            pname = strings[nameoff:snul].decode("ascii", "replace")
            node_path = "/" + "/".join(p for p in path_stack if p)
            props[(node_path, pname)] = pval
        elif token == 4:  # FDT_NOP
            continue
        elif token == 9:  # FDT_END
            break
        else:
            raise ValueError(f"Unknown FDT token {token} at 0x{pos-4:x}")
    return props


def _decode_fdt_str(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode("ascii", "replace")


def validate_fdt_invariants(
    live_props: dict,
    expected_serial: str = EXPECTED_SERIAL,
    expected_hardware: str = "mt6765",
) -> tuple:
    """Enforce explicit structural and value invariants on runtime-generated FDT properties."""
    inv = {}
    details = {}

    # 1. /memory/reg must decode to 64-bit (addr, size) pairs starting at 0x40000000 summing to 6 GiB
    mem_reg = live_props.get(("/memory", "reg"), b"")
    mem_ok = False
    mem_regions = []
    if len(mem_reg) >= 16 and len(mem_reg) % 16 == 0:
        total_sz = 0
        valid_pairs = True
        for off in range(0, len(mem_reg), 16):
            addr, sz = struct.unpack_from(">2Q", mem_reg, off)
            mem_regions.append((addr, sz))
            if sz == 0 or (addr % 4096) != 0 or (sz % 4096) != 0:
                valid_pairs = False
            total_sz += sz
        mem_ok = (
            valid_pairs
            and mem_regions[0][0] == EXPECTED_DRAM_START
            and total_sz == EXPECTED_DRAM_TOTAL_BYTES
        )
        details["memory_reg_total_mib"] = total_sz // (1024 * 1024)
    inv["memory_reg_6gib_invariant"] = mem_ok

    # 2. /firmware/android invariants (never blindly exempted)
    fw_props = {p: _decode_fdt_str(v) for (n, p), v in live_props.items() if n == "/firmware/android"}
    inv["fw_android_compatible"] = (fw_props.get("compatible") == "android,firmware")
    inv["fw_android_hardware"] = (fw_props.get("hardware") in (expected_hardware, "mt6762") if expected_hardware == "any" else fw_props.get("hardware") == expected_hardware)
    inv["fw_android_serialno"] = (fw_props.get("serialno") == expected_serial)
    inv["fw_android_mode_valid"] = (fw_props.get("mode") in ("normal", "recovery"))
    if "verifiedbootstate" in fw_props:
        inv["fw_android_vbstate_orange"] = (fw_props["verifiedbootstate"] == "orange")
    unknown_fw = sorted(
        k for k in fw_props
        if k not in ("compatible", "hardware", "serialno", "mode") and k not in ALLOWED_FW_ANDROID_AVB_PROPS
    )
    inv["fw_android_no_unknown_props"] = (len(unknown_fw) == 0)
    details["fw_android_unknown_props"] = unknown_fw

    # 3. /reserved-memory/mblock-* invariants: >=10 regions, 4KiB aligned, in-DRAM, zero overlaps
    mblocks = []
    align_ok = True
    bounds_ok = True
    for (n, p), v in live_props.items():
        if n.startswith("/reserved-memory/mblock-") and p == "reg":
            if len(v) != 16:
                align_ok = False
                continue
            addr, sz = struct.unpack_from(">2Q", v, 0)
            mblocks.append((n, addr, sz))
            if sz == 0 or (addr % 4096) != 0 or (sz % 4096) != 0:
                align_ok = False
            if addr < EXPECTED_DRAM_START or (addr + sz) > EXPECTED_DRAM_END:
                bounds_ok = False
    mblocks.sort(key=lambda x: x[1])
    overlaps = []
    for i in range(len(mblocks) - 1):
        n1, s1, sz1 = mblocks[i]
        n2, s2, sz2 = mblocks[i + 1]
        if s1 + sz1 > s2:
            overlaps.append(f"{n1}[0x{s1:x}..0x{s1+sz1:x}) vs {n2}[0x{s2:x}..0x{s2+sz2:x})")
    inv["mblock_count_ge_10"] = (len(mblocks) >= 10)
    inv["mblock_page_aligned"] = align_ok
    inv["mblock_within_dram_bounds"] = bounds_ok
    inv["mblock_zero_overlaps"] = (len(overlaps) == 0)
    details["mblock_count"] = len(mblocks)
    details["mblock_overlaps"] = overlaps

    # 4. Critical platform & de-bloat invariants
    inv["model_mt6762v_wb"] = (_decode_fdt_str(live_props.get(("/", "model"), b"")) == "MT6762V/WB")
    scp_raw = live_props.get(("/scp@10500000", "status"), b"")
    inv["scp_status_okay"] = (scp_raw in (b"okay\x00", b"okay"))
    wiite_hits = [
        n for (n, _) in live_props
        if any(bad in n for bad in ("wiite_con", "wiite_corp", "/chr_stat", "/gse_1", "/heart"))
    ]
    inv["no_wiite_nodes"] = (len(wiite_hits) == 0)
    details["wiite_hits"] = wiite_hits

    failed = [k for k, v in inv.items() if not v]
    return (len(failed) == 0, inv, failed, details)


def _is_expected_baseline_delta(node_path: str, prop_name: str) -> bool:
    if (node_path, prop_name) in ALLOWED_VOLATILE_FDT_PROPS:
        return True
    if node_path.startswith("/reserved-memory/mblock-"):
        return True
    if node_path == "/firmware/android" and (
        prop_name in ("hardware", "mode") or prop_name in ALLOWED_FW_ANDROID_AVB_PROPS
    ):
        return True
    return False


def diff_fdt_properties(
    live_dtb: bytes,
    baseline_dtb: bytes,
    expected_serial: str = EXPECTED_SERIAL,
    expected_hardware: str = "mt6765",
) -> dict:
    """Property-level FDT parity diff + explicit runtime-property invariant validation."""
    live_props = parse_dtb_properties(live_dtb)
    base_props = parse_dtb_properties(baseline_dtb)

    inv_ok, inv_checks, inv_failed, inv_details = validate_fdt_invariants(
        live_props,
        expected_serial=expected_serial,
        expected_hardware=expected_hardware,
    )

    all_keys = sorted(set(live_props.keys()) | set(base_props.keys()))
    expected_diffs = []
    unexpected_diffs = []

    for node_path, prop_name in all_keys:
        in_live = (node_path, prop_name) in live_props
        in_base = (node_path, prop_name) in base_props
        if in_live and in_base and live_props[(node_path, prop_name)] == base_props[(node_path, prop_name)]:
            continue
        entry = {
            "node": node_path,
            "prop": prop_name,
            "change": "modified" if (in_live and in_base) else ("added" if in_live else "removed"),
            "live_len": len(live_props[(node_path, prop_name)]) if in_live else None,
            "base_len": len(base_props[(node_path, prop_name)]) if in_base else None,
        }
        if _is_expected_baseline_delta(node_path, prop_name):
            expected_diffs.append(entry)
        else:
            unexpected_diffs.append(entry)

    return {
        "live_prop_count": len(live_props),
        "baseline_prop_count": len(base_props),
        "expected_runtime_diffs": expected_diffs,
        "unexpected_diffs": unexpected_diffs,
        "invariants_ok": inv_ok,
        "invariants": inv_checks,
        "invariants_failed": inv_failed,
        "invariant_details": inv_details,
        "parity_ok": (len(unexpected_diffs) == 0 and inv_ok),
    }


def parse_partition_sha256_output(output: str) -> dict:
    """Bind each SHA-256 strictly to its partition path from sha256sum output."""
    mapping = {}
    for line in output.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]{64})\s+(\S+)\s*$", line)
        if m:
            mapping[m.group(2)] = m.group(1).lower()
    return mapping


def validate_seccfg_header(raw_bytes: bytes) -> tuple:
    """Validate seccfg binary header (unlocked LKS_UNLOCK=3) and AVB persist header."""
    if len(raw_bytes) < 0x210:
        return (False, {"error": f"seccfg sample too short ({len(raw_bytes)} B)"})
    magic, ver, sz, lock_state, crit, sboot_rt, end_magic = struct.unpack_from("<7I", raw_bytes, 0)
    persist_magic, persist_maj, persist_min = struct.unpack_from(">3I", raw_bytes, 0x200)
    checks = {
        "magic_MMMM": (magic == 0x4D4D4D4D),
        "version_4": (ver == 4),
        "size_60": (sz == 60),
        "lock_state_LKS_UNLOCK_3": (lock_state == 3),
        "end_magic_EEEE": (end_magic == 0x45454545),
        "persist_magic_0x90790922": (persist_magic == 0x90790922),
        "persist_ver_1_0": (persist_maj == 1 and persist_min == 0),
    }
    meta = {
        "magic": f"0x{magic:08x}",
        "ver": ver,
        "sz": sz,
        "lock_state": lock_state,
        "crit": crit,
        "sboot_runtime": sboot_rt,
        "end_magic": f"0x{end_magic:08x}",
        "persist_magic": f"0x{persist_magic:08x}",
    }
    return (all(checks.values()), {"checks": checks, "fields": meta})


def parse_fastboot_devices(output: str, expected_serial: str) -> bool:
    for line in output.splitlines():
        m = re.match(r"^\s*(\S+)\s+fastboot\b", line)
        if m and m.group(1) == expected_serial:
            return True
    return False


def parse_fastboot_getvar(output: str, var_name: str):
    """Extract exact value of `<var_name>: <value>` from fastboot getvar output."""
    pat = re.compile(rf"^\s*{re.escape(var_name)}:\s*(.*?)\s*$")
    for line in output.splitlines():
        m = pat.match(line)
        if m:
            return m.group(1)
    return None


def execute_fastboot_identity_and_relock_checks(
    fb_runner,
    expected_ver_tag: str,
    target_serial: str,
) -> tuple:
    """Run identity getvars on explicit serial; ONLY test `flashing lock` if ALL 5 identity checks PASS."""
    fb_log = []
    fb_checks = {}
    for var, expected in [
        ("version-bootloader", expected_ver_tag),
        ("product", "lokmat_c17s"),
        ("serialno", target_serial),
        ("unlocked", "yes"),
        ("is-userspace", "no"),
    ]:
        rc_g, o_g, e_g = fb_runner(target_serial, "getvar", var)
        combined = (o_g + "\n" + e_g).strip()
        val = parse_fastboot_getvar(combined, var)
        fb_log.append(f"$ fastboot -s {target_serial} getvar {var}\n{combined}\n")
        fb_checks[f"getvar_exact:{var}"] = (rc_g == 0 and val == expected)

    identity_ok = all(fb_checks[k] for k in REQUIRED_FB_IDENTITY_KEYS)
    if identity_ok:
        rc_lk, o_lk, e_lk = fb_runner(target_serial, "flashing", "lock")
        comb_lk = (o_lk + "\n" + e_lk).strip()
        fb_log.append(f"$ fastboot -s {target_serial} flashing lock\n(rc={rc_lk})\n{comb_lk}\n")
        fb_checks["relock_rejected"] = (rc_lk != 0 and "disabled" in comb_lk.lower())

        rc_u2, o_u2, e_u2 = fb_runner(target_serial, "getvar", "unlocked")
        fb_checks["still_unlocked_after_relock_reject"] = (
            rc_u2 == 0 and parse_fastboot_getvar((o_u2 + "\n" + e_u2), "unlocked") == "yes"
        )
    else:
        fb_log.append(
            "SAFETY HALT: Skipped 'fastboot flashing lock' because replacement LK identity checks did not all pass.\n"
        )
        fb_checks["relock_rejected"] = False
        fb_checks["still_unlocked_after_relock_reject"] = False

    return (identity_ok, fb_checks, fb_log)


def validate_kernel_regression_summary(summary_path: str, require_full_33: bool) -> tuple:
    if not os.path.exists(summary_path):
        return (False, f"missing summary.json at {summary_path}")
    with open(summary_path, encoding="utf-8") as fp:
        data = json.load(fp)
    counts = data.get("counts", {})
    total = data.get("total_tests", 0)
    bad = (
        counts.get("FAIL", 0) > 0
        or counts.get("ERROR", 0) > 0
        or counts.get("UNSUPPORTED", 0) > 0
    )
    if require_full_33:
        ok = (
            not bad
            and total == 33
            and counts.get("PASS", 0) == 33
            and counts.get("NOT_TESTED", 0) == 0
            and counts.get("WITNESS_REQUIRED", 0) == 0
        )
    else:
        ok = (not bad and counts.get("NOT_TESTED", 0) == 0)
    return (ok, f"counts={counts} total={total}")


def run_cmd(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
        err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr.decode("utf-8", "replace") if exc.stderr else "")
        return 124, out, f"TIMEOUT after {timeout}s: {err}".strip()


def adb_cmd(adb_bin, serial, *args, timeout=30):
    cmd = [adb_bin]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return run_cmd(cmd, timeout=timeout)


def fb_cmd(fb_bin, serial, *args, timeout=30):
    cmd = [fb_bin]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return run_cmd(cmd, timeout=timeout)


def write_evidence(run_dir: str, rel: str, content: str):
    p = os.path.join(run_dir, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fp:
        fp.write(content)


def generate_sha256sums(run_dir: str):
    lines = []
    for root, _, files in os.walk(run_dir):
        for f in sorted(files):
            if f == "SHA256SUMS":
                continue
            p = os.path.join(root, f)
            rel = os.path.relpath(p, run_dir)
            with open(p, "rb") as fp:
                h = hashlib.sha256(fp.read()).hexdigest()
            lines.append(f"{h}  {rel}")
    lines.sort(key=lambda l: l.split("  ", 1)[1])
    with open(os.path.join(run_dir, "SHA256SUMS"), "w", encoding="utf-8") as fp:
        fp.write("\n".join(lines) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="C17S Clean LK Hardware Acceptance Harness (Project Black Boxx)")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--fastboot", default="fastboot")
    ap.add_argument("--serial", default=None, help="Explicit ADB/fastboot serial (defaults to EXPECTED_SERIAL for fastboot)")
    ap.add_argument("--bundle", default=LK_BUNDLE)
    ap.add_argument("--baseline-fdt", default=BASELINE_FDT_DEFAULT)
    ap.add_argument("--label", default="lk_bringup")
    ap.add_argument("--capture-pre-flash-seccfg", action="store_true", help="Capture pre-flash seccfg SHA-256 and header before flashing replacement LK")
    ap.add_argument("--pre-flash-seccfg-sha256", default=None, help="Pre-flash /dev/block/by-name/seccfg SHA-256 to prove first-boot immutability")
    ap.add_argument("--interactive", action="store_true", help="Prompt operator for boot logo witness")
    ap.add_argument("--allow-fastboot", action="store_true", help="Authorize reboot to bootloader and fastboot tests")
    ap.add_argument("--allow-disruptive", action="store_true", help="Authorize disruptive tests (propagated to kernel regression)")
    ap.add_argument("--run-kernel-regression", action="store_true", help="Chain full 33-gate c17s_accept.py after LK checks")
    ap.add_argument("--dry-run", action="store_true", help="Validate expected LK bundle metadata without contacting device")
    args = ap.parse_args(argv)

    exp = load_expected_lk_identity(args.bundle)
    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "expected": exp,
            "baseline_fdt_present": os.path.exists(args.baseline_fdt),
        }, indent=2))
        return 0

    target_serial = args.serial or EXPECTED_SERIAL
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if args.capture_pre_flash_seccfg:
        run_dir = os.path.join(HARNESS_ROOT, "runs", f"{stamp}_pre_flash_seccfg")
        os.makedirs(run_dir, exist_ok=True)
        rc, out, err = adb_cmd(args.adb, args.serial, "shell", "sha256sum /dev/block/by-name/lk /dev/block/by-name/lk2 /dev/block/by-name/seccfg")
        if rc != 0:
            print(f"ERROR capturing pre-flash seccfg: {err}", file=sys.stderr)
            return 1
        pmap = parse_partition_sha256_output(out)
        hdr_local = os.path.join(run_dir, "seccfg_pre_flash_head_1024.bin")
        adb_cmd(args.adb, args.serial, "shell", "dd if=/dev/block/by-name/seccfg of=/tmp/c17s_seccfg_pre.bin bs=512 count=2 2>/dev/null")
        adb_cmd(args.adb, args.serial, "pull", "/tmp/c17s_seccfg_pre.bin", hdr_local)
        adb_cmd(args.adb, args.serial, "shell", "rm -f /tmp/c17s_seccfg_pre.bin")
        with open(hdr_local, "rb") as fp:
            sec_ok, sec_detail = validate_seccfg_header(fp.read())
        rec = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "partitions": pmap,
            "seccfg_sha256": pmap.get("/dev/block/by-name/seccfg"),
            "seccfg_header_valid": sec_ok,
            "seccfg_detail": sec_detail,
        }
        write_evidence(run_dir, "pre_flash_seccfg.json", json.dumps(rec, indent=2) + "\n")
        generate_sha256sums(run_dir)
        print(json.dumps(rec, indent=2))
        return 0 if (sec_ok and rec["seccfg_sha256"]) else 1

    safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in args.label)
    run_dir = os.path.join(HARNESS_ROOT, "runs", f"{stamp}_{safe_label}")
    os.makedirs(run_dir, exist_ok=True)

    results = []
    critical_failed = None
    seccfg_sha_after_boot = None

    # LK01 (critical): /proc/pl_lk identity & subsystem verification
    rc, out, err = adb_cmd(args.adb, args.serial, "shell", "cat /proc/pl_lk")
    write_evidence(run_dir, "gates/LK01_pl_lk/proc_pl_lk.txt", out)
    if rc != 0 or not out.strip():
        results.append({"gate": "LK01_pl_lk_identity", "critical": True, "status": "FAIL", "detail": f"rc={rc} err={err.strip()}"})
        critical_failed = "LK01_pl_lk_identity"
    else:
        ok, checks, failed = parse_pl_lk(out, exp["ver_tag"], exp["lk_main_dtb_size"])
        results.append({"gate": "LK01_pl_lk_identity", "critical": True, "status": "PASS" if ok else "FAIL", "checks": checks, "failed": failed})
        if not ok:
            critical_failed = "LK01_pl_lk_identity"

    # LK02 (critical): /proc/cmdline contract & duplicate conflict check
    rc, out, err = adb_cmd(args.adb, args.serial, "shell", "cat /proc/cmdline")
    write_evidence(run_dir, "gates/LK02_cmdline/proc_cmdline.txt", out)
    if rc != 0:
        results.append({"gate": "LK02_cmdline_contract", "critical": True, "status": "FAIL", "detail": err.strip()})
        critical_failed = critical_failed or "LK02_cmdline_contract"
    else:
        ok, checks, failed, extra = parse_cmdline(out, expected_serial=target_serial)
        results.append({"gate": "LK02_cmdline_contract", "critical": True, "status": "PASS" if ok else "FAIL", "checks": checks, "failed": failed, "extra": extra})
        if not ok:
            critical_failed = critical_failed or "LK02_cmdline_contract"

    # LK03 (critical): Live FDT property-level parity + strict runtime invariants (baseline FDT mandatory!)
    fdt_local = os.path.join(run_dir, "gates", "LK03_live_fdt", "live_fdt.dtb")
    os.makedirs(os.path.dirname(fdt_local), exist_ok=True)
    if not os.path.exists(args.baseline_fdt):
        results.append({
            "gate": "LK03_live_fdt_and_mblock",
            "critical": True,
            "status": "FAIL",
            "detail": f"Mandatory baseline FDT missing: {args.baseline_fdt}",
        })
        critical_failed = critical_failed or "LK03_live_fdt_and_mblock"
    else:
        rc, out, err = adb_cmd(args.adb, args.serial, "pull", "/sys/firmware/fdt", fdt_local)
        if rc != 0 or not os.path.exists(fdt_local):
            results.append({"gate": "LK03_live_fdt_and_mblock", "critical": True, "status": "FAIL", "detail": f"pull failed: {err.strip()}"})
            critical_failed = critical_failed or "LK03_live_fdt_and_mblock"
        else:
            rc2, dts_out, dts_err = run_cmd(["dtc", "-I", "dtb", "-O", "dts", fdt_local])
            if rc2 == 0:
                write_evidence(run_dir, "gates/LK03_live_fdt/live_fdt.dts", dts_out)
            with open(fdt_local, "rb") as fp:
                live_bytes = fp.read()
            with open(args.baseline_fdt, "rb") as fp:
                base_bytes = fp.read()
            pdiff = diff_fdt_properties(live_bytes, base_bytes, expected_serial=target_serial, expected_hardware="mt6765")
            write_evidence(run_dir, "gates/LK03_live_fdt/fdt_property_diff.json", json.dumps(pdiff, indent=2) + "\n")
            ok = pdiff["parity_ok"]
            results.append({
                "gate": "LK03_live_fdt_and_mblock",
                "critical": True,
                "status": "PASS" if ok else "FAIL",
                "checks": pdiff["invariants"],
                "failed": pdiff["invariants_failed"] + ([f"unexpected_fdt_diffs:{len(pdiff['unexpected_diffs'])}"] if pdiff["unexpected_diffs"] else []),
                "extra": {
                    "live_props": pdiff["live_prop_count"],
                    "baseline_props": pdiff["baseline_prop_count"],
                    "expected_runtime_diffs": len(pdiff["expected_runtime_diffs"]),
                    "unexpected_diffs": len(pdiff["unexpected_diffs"]),
                    "details": pdiff["invariant_details"],
                },
            })
            if not ok:
                critical_failed = critical_failed or "LK03_live_fdt_and_mblock"

    # LK04 (critical): Partition-bound SHA-256 integrity (lk, lk2, seccfg) + seccfg header & pre-flash comparison
    rc, out, err = adb_cmd(
        args.adb,
        args.serial,
        "shell",
        "sha256sum /dev/block/by-name/lk /dev/block/by-name/lk2 /dev/block/by-name/seccfg",
    )
    write_evidence(run_dir, "gates/LK04_partitions/partition_sha256.txt", out + "\n" + err)
    seccfg_hdr_local = os.path.join(run_dir, "gates", "LK04_partitions", "seccfg_head_1024.bin")
    os.makedirs(os.path.dirname(seccfg_hdr_local), exist_ok=True)
    rc_dd, _, err_dd = adb_cmd(
        args.adb,
        args.serial,
        "shell",
        "dd if=/dev/block/by-name/seccfg of=/tmp/c17s_seccfg_head.bin bs=512 count=2 2>/dev/null",
    )
    rc_pull, _, err_pull = adb_cmd(args.adb, args.serial, "pull", "/tmp/c17s_seccfg_head.bin", seccfg_hdr_local)
    adb_cmd(args.adb, args.serial, "shell", "rm -f /tmp/c17s_seccfg_head.bin")

    if rc != 0 or rc_dd != 0 or rc_pull != 0 or not os.path.exists(seccfg_hdr_local):
        results.append({
            "gate": "LK04_partition_integrity",
            "critical": True,
            "status": "FAIL",
            "detail": f"rc={rc} dd={rc_dd} pull={rc_pull} err={(err + ' ' + err_dd + ' ' + err_pull).strip()}",
        })
        critical_failed = critical_failed or "LK04_partition_integrity"
    else:
        pmap = parse_partition_sha256_output(out)
        lk_ok = (pmap.get("/dev/block/by-name/lk") == exp["lk_bin_sha256"])
        lk2_ok = (pmap.get("/dev/block/by-name/lk2") == FACTORY_LK2_SHA256)
        seccfg_sha_after_boot = pmap.get("/dev/block/by-name/seccfg")
        with open(seccfg_hdr_local, "rb") as fp:
            sec_ok, sec_detail = validate_seccfg_header(fp.read())
        pre_flash_checked = args.pre_flash_seccfg_sha256 is not None
        pre_flash_ok = (
            (seccfg_sha_after_boot == args.pre_flash_seccfg_sha256.lower())
            if pre_flash_checked
            else True
        )
        ok = lk_ok and lk2_ok and sec_ok and bool(seccfg_sha_after_boot) and pre_flash_ok
        results.append({
            "gate": "LK04_partition_integrity",
            "critical": True,
            "status": "PASS" if ok else "FAIL",
            "checks": {
                "lk_path_bound_hash": lk_ok,
                "lk2_path_bound_factory_hash": lk2_ok,
                "seccfg_header_and_lock_state_3": sec_ok,
                "seccfg_sha256_captured": bool(seccfg_sha_after_boot),
                "seccfg_unchanged_from_pre_flash": pre_flash_ok if pre_flash_checked else "NOT_PROVIDED",
            },
            "seccfg_sha256_pre_flash": args.pre_flash_seccfg_sha256,
            "seccfg_sha256_after_first_boot": seccfg_sha_after_boot,
            "seccfg_detail": sec_detail,
        })
        if not ok:
            critical_failed = critical_failed or "LK04_partition_integrity"

    # LK05: Operator visual witness of boot logo (already rendered when device booted into current session)
    if args.interactive:
        print(
            "\n[LK05] Automated checks LK01-LK04 complete. "
            "Confirm whether the 480x640 boot logo rendered cleanly when the watch booted into this session"
            " (fastboot reboot test LK06 runs next if critical gates passed)."
        )
        ans = input("[LK05] Did the 480x640 boot logo render cleanly before kernel handoff? [y/N]: ").strip().lower()
        note = input("[LK05] Witness note: ").strip()
        results.append({"gate": "LK05_boot_logo_witness", "critical": False, "status": "PASS" if ans == "y" else "FAIL", "note": note})
    else:
        results.append({"gate": "LK05_boot_logo_witness", "critical": False, "status": "SKIPPED", "detail": "pass --interactive to witness"})

    # LK06: Fastboot protocol, explicit serial binding, gated relock rejection, return to ADB, seccfg immutability
    if args.allow_fastboot:
        if critical_failed is not None:
            results.append({
                "gate": "LK06_fastboot_protocol",
                "critical": False,
                "status": "HALTED_ON_CRITICAL",
                "detail": f"Skipped disruptive fastboot test because critical gate {critical_failed} failed",
            })
        else:
            rc_bid, bid_before, _ = adb_cmd(args.adb, args.serial, "shell", "cat /proc/sys/kernel/random/boot_id")
            bid_before = bid_before.strip() if rc_bid == 0 else ""
            rc_rb, out_rb, err_rb = adb_cmd(args.adb, args.serial, "reboot", "bootloader")
            if rc_rb != 0:
                results.append({
                    "gate": "LK06_fastboot_protocol",
                    "critical": False,
                    "status": "FAIL",
                    "detail": f"adb reboot bootloader failed (rc={rc_rb}): {(out_rb + ' ' + err_rb).strip()}",
                })
            else:
                fb_ready = False
                for _ in range(30):
                    rc_d, out_d, _ = run_cmd([args.fastboot, "devices"], timeout=10)
                    if rc_d == 0 and parse_fastboot_devices(out_d, target_serial):
                        fb_ready = True
                        break
                    time.sleep(1)
                if not fb_ready:
                    results.append({
                        "gate": "LK06_fastboot_protocol",
                        "critical": False,
                        "status": "FAIL",
                        "detail": f"fastboot serial {target_serial} did not enumerate within 30s",
                    })
                else:
                    fb_runner = lambda ser, *fb_args: fb_cmd(args.fastboot, ser, *fb_args)
                    _id_ok, fb_checks, fb_log = execute_fastboot_identity_and_relock_checks(
                        fb_runner, exp["ver_tag"], target_serial
                    )

                    for oem_args in [["getvar", "all"], ["oem", "lks"], ["oem", "dump_pllk_log"]]:
                        rc_o, o_o, e_o = fb_cmd(args.fastboot, target_serial, *oem_args)
                        combined = (o_o + "\n" + e_o).strip()
                        fb_log.append(f"$ fastboot -s {target_serial} {' '.join(oem_args)}\n{combined}\n")
                        if oem_args == ["oem", "dump_pllk_log"]:
                            fb_checks["oem_dump_pllk_log"] = (rc_o == 0)

                    rc_fbr, o_fbr, e_fbr = fb_cmd(args.fastboot, target_serial, "reboot")
                    fb_log.append(f"$ fastboot -s {target_serial} reboot\n(rc={rc_fbr}) {(o_fbr + ' ' + e_fbr).strip()}\n")
                    fb_checks["fastboot_reboot_rc0"] = (rc_fbr == 0)

                    adb_back = False
                    for _ in range(60):
                        rc_st, out_st, _ = adb_cmd(args.adb, args.serial, "get-state", timeout=5)
                        if rc_st == 0 and out_st.strip() in ("recovery", "device"):
                            adb_back = True
                            break
                        time.sleep(1)
                    fb_checks["adb_returned_after_reboot"] = adb_back
                    if adb_back:
                        rc_b2, bid_after, _ = adb_cmd(args.adb, args.serial, "shell", "cat /proc/sys/kernel/random/boot_id")
                        bid_after = bid_after.strip() if rc_b2 == 0 else ""
                        fb_checks["boot_id_changed"] = bool(bid_before and bid_after and bid_before != bid_after)
                        rc_s2, out_s2, _ = adb_cmd(args.adb, args.serial, "shell", "sha256sum /dev/block/by-name/seccfg")
                        s2_map = parse_partition_sha256_output(out_s2)
                        seccfg_sha_after_fb = s2_map.get("/dev/block/by-name/seccfg")
                        fb_checks["seccfg_unchanged_across_fastboot"] = (
                            bool(seccfg_sha_after_boot) and seccfg_sha_after_fb == seccfg_sha_after_boot
                        )
                    else:
                        fb_checks["boot_id_changed"] = False
                        fb_checks["seccfg_unchanged_across_fastboot"] = False

                    write_evidence(run_dir, "gates/LK06_fastboot/fastboot_transcript.txt", "\n".join(fb_log))
                    ok = all(fb_checks.values())
                    results.append({"gate": "LK06_fastboot_protocol", "critical": False, "status": "PASS" if ok else "FAIL", "checks": fb_checks})
    else:
        results.append({"gate": "LK06_fastboot_protocol", "critical": False, "status": "SKIPPED", "detail": "pass --allow-fastboot to execute"})

    any_fail = any(r["status"] in ("FAIL", "HALTED_ON_CRITICAL") for r in results)

    # Optional chained 33-gate kernel regression harness
    if args.run_kernel_regression:
        if any_fail:
            results.append({
                "gate": "LK07_kernel_regression_33",
                "critical": False,
                "status": "HALTED_ON_CRITICAL",
                "detail": "Skipped kernel regression because earlier LK gate failed",
            })
        else:
            reg_label = f"{safe_label}_kernel_regression"
            runs_dir = os.path.join(HARNESS_ROOT, "runs")
            before_dirs = set(os.listdir(runs_dir)) if os.path.isdir(runs_dir) else set()
            kcmd = [sys.executable, os.path.join(HARNESS_ROOT, "c17s_accept.py"), "--label", reg_label]
            if args.serial:
                kcmd += ["--serial", args.serial]
            if args.interactive:
                kcmd.append("--interactive")
            if args.allow_disruptive:
                kcmd.append("--allow-disruptive")
            rc_k = subprocess.call(kcmd)
            after_dirs = set(os.listdir(runs_dir)) if os.path.isdir(runs_dir) else set()
            new_dirs = sorted(d for d in (after_dirs - before_dirs) if d.endswith(reg_label))
            if rc_k != 0 or not new_dirs:
                results.append({
                    "gate": "LK07_kernel_regression_33",
                    "critical": False,
                    "status": "FAIL",
                    "detail": f"c17s_accept.py rc={rc_k} new_dirs={new_dirs}",
                })
                any_fail = True
            else:
                reg_summary = os.path.join(runs_dir, new_dirs[-1], "summary.json")
                require_full = bool(args.interactive and args.allow_disruptive)
                reg_ok, reg_detail = validate_kernel_regression_summary(reg_summary, require_full_33=require_full)
                results.append({
                    "gate": "LK07_kernel_regression_33",
                    "critical": False,
                    "status": "PASS" if reg_ok else "FAIL",
                    "detail": f"{reg_detail} ({reg_summary})",
                })
                if not reg_ok:
                    any_fail = True

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "expected_lk": exp,
        "halted_on_critical": critical_failed,
        "results": results,
    }
    write_evidence(run_dir, "summary.json", json.dumps(summary, indent=2) + "\n")

    md_lines = [
        "# C17S Clean Little Kernel Hardware Acceptance Report",
        "",
        f"- Expected `LK_VER_TAG`: `{exp['ver_tag']}`",
        f"- Expected `lk.bin` SHA-256: `{exp['lk_bin_sha256']}`",
        f"- Halted on critical: `{critical_failed}`",
        "",
        "| Gate | Status |",
        "| --- | --- |",
    ]
    for r in results:
        md_lines.append(f"| {r['gate']} | {r['status']} |")
    write_evidence(run_dir, "acceptance_report.md", "\n".join(md_lines) + "\n")
    generate_sha256sums(run_dir)

    print(f"=== C17S LK Acceptance Summary ({run_dir}) ===")
    for r in results:
        print(f"  {r['gate']:30s}: {r['status']}")
    print(f"  Report    : {os.path.join(run_dir, 'acceptance_report.md')}")
    print(f"  SHA256SUMS: {os.path.join(run_dir, 'SHA256SUMS')}")

    return 1 if any_fail else 0


if __name__ == "__main__":
    sys.exit(main())
