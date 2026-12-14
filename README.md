# Project Black Boxx — Clean MT6765 / MT6762V/WB Little Kernel (LK) Bootloader (Version 1.0)

**Target Device:** LOKMAT APPLLP 5 MAX (`C17S` / `WP_C17S_PIX_TFT_D4`)  
**Silicon:** MediaTek MT6762V/WB (MT6765 ALPS Q0 BSP, ARM32 LK at `0x48000000`)  
**Branch:** `c17s-aosp10`  
**Release:** **Version 1.0** — First complete, independently source-built, hardware-verified Little Kernel bootloader replacing the proprietary factory LK from the preloader handoff upward.

---

> [!CAUTION]
> **IMMUTABLE ELECTRICAL, THERMAL & BRICK-SAFETY POLICY (LOKMAT APPLLP 5 MAX / C17S)**
>
> 1. **Electrical & Charging Limits Are Immutable:** LK-stage MT6357/MT6370 charger configuration (including `MIVR=4500mV`, input/charging current limits, and battery temperature thresholds) preserves the exact verified factory electrical contract for this wrist-worn device. **No commits or pull requests modifying PMIC, charger, battery, or thermal limits will be accepted without complete physical bench-test evidence.**
> 2. **Permanently Unlocked Research Platform (Do NOT Re-Enable Relocking):** Disassembly of the retained factory preloader (`mmcblk0boot0`) proved `sboot_state=1` and `sbcen_lock=3` (hash+signature enforcement when locked) vs. `sbcen_unlock=0` (unsigned MKIMG allowed when unlocked). Re-enabling `fastboot flashing lock` would brick any independently compiled LK. Bootloader relocking is **intentionally disabled in compiled code**.
> 3. **Never Overwrite `lk` and `lk2` Simultaneously:** Always keep factory `lk2` untouched during bring-up and retain a verified backup of factory `lk.bin` for MediaTek BROM / `mtkclient` recovery.

---

## Overview

In **Project Black Boxx**, the reconstruction boundary is the **factory preloader handoff**, not Little Kernel. Preloader (`mmcblk0boot0`), ARM Trusted Firmware (`tee1`/`tee2`), `scp1`/`scp2`, `sspm_1`/`sspm_2`, `spmfw`, and device calibration partitions remain untouched, while Little Kernel is rebuilt cleanly from source (`target/lokmat_c17s` and `project/lokmat_c17s.mk`).

This repository provides:
- A **clean, zero-ODM-bloat MT6765/MT6762 Little Kernel** implementation with all proprietary Wiite/ODM assumptions removed.
- **Native ST7701S 480×640 MIPI DSI video LCM** driver (`dev/lcm/lk_st7701S_V3_480X640_dsi_vdo`) matching the verified kernel panel contract.
- **Hardened AVB 2.0 & Fastboot behavior:**
  - Project-controlled AVB root public key in `avbkey.h` (zero stock AOSP test key remaining).
  - `libavb` `RESTART` hashtree mode with structural AVB error preservation.
  - Strictly read-only AVB persistent-value loading during boot.
  - BCB `fastbootd` writes strictly contained to the 2048-byte `bootloader_message` region.
  - Proprietary `MTK_ULTRA_FLASH` fastboot OEM commands disabled.
  - `fastboot flashing lock` permanently disabled to protect against factory preloader `sbcen_lock=3` lock-out.
- **Deterministic packaging, static auditing & hardware acceptance tooling** under `tools/c17s-lk-tools/`.

---

## Engineering Verification Highlights

- **Preloader & MKIMG Safety Gate:** Byte-exact 512-byte MKIMG header parity with `./scripts/mkimage`, compound container (`lk` + `lk_main_dtb`) fits cleanly within the `1,048,576 B` (2048-sector) GPT partition with `242,848 B` headroom (`docs/audit/preloader_mkimg_gate_report.txt`).
- **Electrical & Charger Parity:** Verified LK-stage `MT6370` MIVR (`4500 mV`), charging currents, and temperature limits match live factory `/proc/pl_lk` captures (`docs/audit/charger_electrical_parity_report.txt`); dead `cust_battery.h` removed.
- **DTB Parity:** `lk_main_dtb` preserves all 12 LK-consumed hardware/electrical nodes and removes all 5 proprietary ODM/Wiite ghost nodes (`docs/audit/lk_main_dtb_parity_report.txt`).
- **Host-Side Negative & Mutation Suite:** **13 / 13 negative tests PASS** (MKIMG corruption, DTB mutation, AVB key mutation & stock-key rejection, BCB 2048-byte containment, private-key non-leakage, AVB `RESTART` mode propagation) (`docs/audit/negative_tests_report.txt`).
- **Physical Hardware Acceptance:** **7 / 7 LK acceptance gates PASS** on live C17S hardware (`LK01`–`LK07`), including `/proc/pl_lk` identity, cmdline contract, live FDT & 6 GiB `mblock`, partition integrity, witnessed boot logo, fastboot protocol, and full **33 / 33 kernel regression pass** booted by this clean LK (`docs/audit/lk_physical_acceptance_report.md`).

---

## Repository Layout

```text
project/lokmat_c17s.mk                      # Clean C17S LK project configuration
target/lokmat_c17s/                         # C17S target config & project AVB root key (avbkey.h)
dev/lcm/lk_st7701S_V3_480X640_dsi_vdo/      # Verified ST7701S 480x640 MIPI DSI video LCM driver
platform/mt6765/                            # MT6765 platform, PMIC, charger, display, GPT & ATF handoff
platform/common/                            # AVB 2.0, lk_main_dtb_loader, boot image v2

tools/c17s-lk-tools/
├── pack_lk_mkimg.py                        # Deterministic compound MKIMG container packer
├── audit_lk_build.py                       # Static ELF/symbol/MKIMG/AVB & 13-test negative auditor
└── harness/
    ├── c17s_lk_accept.py                   # 7-gate host-side LK physical hardware acceptance runner
    └── tests/test_lk_harness_selftest.py   # Offline self-test suite

docs/
├── PRELOADER_AND_AVB_ARCHITECTURE.md       # Preloader ABI, trust boundary, MKIMG & recovery policy
├── BUILD_AND_TEST_GUIDE.md                 # Reproducible build, packing, static audit & hardware test guide
└── audit/                                  # Text-only static audits, public AVB key & physical test report
```

---

## Quick Start

### Verify the Offline LK Acceptance Harness

```bash
python3 tools/c17s-lk-tools/harness/tests/test_lk_harness_selftest.py
```

### Build, Pack, and Audit `lk.bin`

See [docs/BUILD_AND_TEST_GUIDE.md](docs/BUILD_AND_TEST_GUIDE.md) for the exact ARM32 GCC `4.9` toolchain, deterministic `make lokmat_c17s` invocation, `pack_lk_mkimg.py` compound MKIMG assembly with `mt6765.dtb`, `audit_lk_build.py` verification, and safe single-partition (`lk` only) flashing procedure.

---

## Documentation Index

- **[Preloader ABI, Trust Boundary & AVB Architecture](docs/PRELOADER_AND_AVB_ARCHITECTURE.md)** — Disassembled preloader policy proof, MKIMG layout, and brick-recovery contract.
- **[Reproducible Build, Packing & Test Guide](docs/BUILD_AND_TEST_GUIDE.md)** — End-to-end compilation, deterministic packing, static audit, and 7-gate hardware acceptance.
- **[Physical Hardware Acceptance Report](docs/audit/lk_physical_acceptance_report.md)** — 7/7 LK hardware gates PASS (including 33/33 kernel regression).
- **[Contributing & Safety Policy](CONTRIBUTING.md)** — Mandatory electrical/thermal bench-test gate and relock prohibition.

---

## License

This repository is derived from MediaTek's MT6765 Little Kernel baseline (`MIT` / `BSD`, see [LICENSE](LICENSE), [MODULE_LICENSE_BSD](MODULE_LICENSE_BSD), and [NOTICE](NOTICE)). Private AVB signing keys are never stored in this repository.
