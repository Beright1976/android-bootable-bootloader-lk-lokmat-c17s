# Contributing to `android-bootable-bootloader-lk-lokmat-c17s`

Project Black Boxx enforces strict electrical, thermal, and brick-prevention rules for the Little Kernel bootloader on the LOKMAT APPLLP 5 MAX (`C17S`).

---

## Mandatory Hardware & Brick-Safety Gates (Non-Negotiable)

> [!CAUTION]
> 1. **No Unverified Electrical or Charger Changes:** No commits or pull requests may alter MT6357/MT6370 PMIC initialization, `MIVR` (`4500 mV`), input/charging current limits, battery voltage thresholds, or temperature qualification parameters without complete, reproducible physical bench-test evidence.
> 2. **No Re-Enabling Bootloader Relocking:** `fastboot flashing lock` / `fastboot oem lock` must remain permanently disabled. The retained factory preloader enforces `sbcen_lock=3` when `seccfg` is locked, which will reject any independently built LK and brick the boot path until BROM recovery.
> 3. **No Proprietary Flash Backdoors:** Do not re-enable `MTK_ULTRA_FLASH` or other unverified OEM fastboot commands.
> 4. **No Private Keys or Compiled Binaries:** Never commit private AVB keys (`*.key`, `*private*.pem`), compiled `lk.bin`/`lk.elf`, or device-identifying `hwparam.json` files.

---

## Engineering Verification Requirements

Before submitting any change:
- Run the offline LK acceptance harness self-test:
  ```bash
  python3 tools/c17s-lk-tools/harness/tests/test_lk_harness_selftest.py
  ```
- Run `tools/c17s-lk-tools/audit_lk_build.py` against your compiled output and confirm all **13 / 13 negative & mutation tests pass** and the compound MKIMG fits within `1,048,576` bytes.
- Keep commits atomic, clean, and explicitly grounded in verified hardware/preloader behavior.
