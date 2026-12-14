# Reproducible Build, Packing & Hardware Acceptance Guide

This guide documents how to compile **Version 1.0** of the clean C17S Little Kernel, pack the deterministic compound MKIMG `lk.bin`, run the 13-test static/negative auditor, and validate the bootloader on physical hardware.

---

## Verified Toolchain

- **ARM32 Cross-Compiler:** AOSP 10 `arm-linux-androideabi-4.9` (`arm-linux-androideabi-gcc`)
- **Host:** Linux x86_64, GNU Make `4.3`, Python `3.10+`, `dtc`, `adb`, `fastboot`
- **Clean Kernel DTB Input:** `mt6765.dtb` compiled from [`android-kernel-lokmat-mt6765`](https://github.com/Beright1976/android-kernel-lokmat-mt6765)

---

## Compile Little Kernel (`lokmat_c17s`)

```bash
export TOOLCHAIN_PREFIX="/path/to/aosp10/prebuilts/gcc/linux-x86/arm/arm-linux-androideabi-4.9/bin/arm-linux-androideabi-"
export OUT_DIR="../out_lk_c17s"

make -j"$(nproc)" \
  PROJECT=lokmat_c17s \
  BOOTLOADER_OUT="$OUT_DIR" \
  TOOLCHAIN_PREFIX="$TOOLCHAIN_PREFIX" \
  TARGET_BUILD_VARIANT=userdebug
```

This produces `$OUT_DIR/build-lokmat_c17s/lk.bin` (raw ARM32 payload) and `$OUT_DIR/build-lokmat_c17s/lk` (ELF with symbols).

---

## Pack Compound MKIMG Partition Image (`lk.bin`)

Combine the raw LK binary and the clean kernel's `mt6765.dtb` into an exact `1,048,576`-byte (`2048`-sector) MediaTek MKIMG container:

```bash
python3 tools/c17s-lk-tools/pack_lk_mkimg.py \
  --lk-raw "$OUT_DIR/build-lokmat_c17s/lk.bin" \
  --dtb "/path/to/out_kernel_c17s/audit_bundle/mt6765.dtb" \
  --output "$OUT_DIR/lk.bin"
```

---

## Run Static Audit & 13-Test Negative Mutation Suite

Verify ELF symbols, absence of stock AOSP AVB key, absence of `fastboot_oem_lock`, MKIMG header parity, charger electrical parity, and all 13 negative mutation tests:

```bash
python3 tools/c17s-lk-tools/audit_lk_build.py --help
```

*(Supply your local build/audit paths as documented in `--help`; all 13/13 negative checks must pass before flashing.)*

---

## Safe Single-Partition Flashing Policy

- **Never flash `lk` and `lk2` together.** Flash **only** the `lk` partition (GPT start sector `929792`, `2048` sectors) via `mtkclient`, leaving factory `lk2` untouched and keeping a verified backup of factory `lk.bin` on the host for instant BROM restoration.

---

## Hardware Acceptance Verification (7 Gates + 33-Gate Kernel Regression)

Run the offline harness self-test first (no device required):

```bash
python3 tools/c17s-lk-tools/harness/tests/test_lk_harness_selftest.py
```

On physical C17S hardware booted with your compiled `lk.bin`, run the 7-gate LK acceptance suite (`LK01`–`LK07`, including fastboot verification, boot logo witness, and full 33/33 kernel regression):

```bash
python3 tools/c17s-lk-tools/harness/c17s_lk_accept.py --help
```

See [audit/lk_physical_acceptance_report.md](audit/lk_physical_acceptance_report.md) for the verified **7 / 7 PASS** physical hardware record.
