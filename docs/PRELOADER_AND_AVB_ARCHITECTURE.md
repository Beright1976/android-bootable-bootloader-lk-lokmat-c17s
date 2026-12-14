# Preloader ABI, Trust Boundary & AVB 2.0 Architecture

This document summarizes the verified hardware and firmware contract between the retained factory preloader (`mmcblk0boot0`) and our clean source-built Little Kernel (`lk`). Full evidence is recorded in [audit/preloader_mkimg_gate_report.txt](audit/preloader_mkimg_gate_report.txt), [audit/elf_symbol_and_security_audit.txt](audit/elf_symbol_and_security_audit.txt), and [audit/persistent_write_callgraph_audit.txt](audit/persistent_write_callgraph_audit.txt).

---

## Retained Preloader Handoff Contract

- **Execution Chain:** MediaTek Boot ROM → Retained Factory Preloader (`mmcblk0boot0`, `241,844 B` GFH) → Retained ARM Trusted Firmware (`tee1` @ `0x47D805C0`) → **Clean ARM32 LK (`0x48000000`, `MEMSIZE=4 MiB`)** → Clean ARM64 Linux `4.9.190+`.
- **ATAG / Boot Argument Block:** Passed at `0x47eada80` (`bootarg_size=0x169e`), parsed by `dram_init()` for the 6 GiB DRAM map (`mblock[0]=0x40000000+0x80000000`, `mblock[1]=0xC0000000+0x100000000`).
- **Entry Vector:** `0xea000007` (exact match with factory LK).

---

## Disassembled Preloader Security Policy & Permanent Unlock Architecture

Direct disassembly of the retained factory preloader (`C17S_FACTORY_mmcblk0boot0.bin`) established:

- Hardware eFuse `hw sbc = 0` (`0x11C50060` bit 1 = 0).
- Preloader software policy `ROM_INFO sw sbc = 0x11` → `sboot_state = 0x1`.
- `get_vfy_policy` (`0x00227840`) indexes `g_policy_map` (`0x0023a71c`), entry `[02]` (`lk`):
  - **When unlocked (`seccfg lock_state = 0x3`, `LKS_UNLOCK`):** `sbcen_unlock = 0` → `img_auth_required = 0`. Preloader loads unsigned MKIMG `lk` and `lk_main_dtb` without OEM `cert1`/`cert2`.
  - **When locked:** `sbcen_lock = 3` (hash + OEM signature required).

**Architectural Consequence:**
1. Project Black Boxx is intentionally a **permanently unlocked (`ORANGE`) security research platform**.
2. `fastboot flashing lock` is **disabled in compiled code** (`fastboot_oem_lock`, `fastboot_oem_lock_chk`, and `sec_set_device_lock(1)` are absent from the compiled ELF).
3. Hardware-rooted trust claims are **not** made above the factory preloader boundary because `hw sbc = 0`.
4. Independent brick recovery relies on **MediaTek BROM / `mtkclient`** (`usbdl_vfy_da:disabled`), which operates independently of LK.

---

## Compound MKIMG Partition Layout

GPT partition `lk` spans sectors `929792`–`931839` (`2048` sectors = `1,048,576` bytes). `lk2` spans sectors `931840`–`933887` (`1,048,576` bytes).

`tools/c17s-lk-tools/pack_lk_mkimg.py` packs a deterministic 2-entry compound MKIMG container:

| Entry | Name | Alignment | Purpose |
| --- | --- | --- | --- |
| `00` | `lk` | 16-byte | Compiled ARM32 `lk_raw.bin` (`~715 KiB`), `list_end=0` |
| `01` | `lk_main_dtb` | 16-byte | Clean compiled `mt6765.dtb` (`~89 KiB`), `list_end=1` |

Zero-padded to exactly `1,048,576` bytes (`~242 KiB` free headroom).

---

## AVB 2.0 & BCB Hardening Summary

- **Custom Root Key:** `target/lokmat_c17s/inc/avbkey.h` embeds the project-controlled AVB public key (`docs/audit/c17s_avb_vbmeta_pub.pem`); stock AOSP test key bytes are verified absent from `lk.bin`.
- **Hashtree & Structural Errors:** `libavb` runs with `AVB_HASHTREE_ERROR_MODE_RESTART` and preserves structural AVB errors.
- **Read-Only Boot Path:** AVB persistent-value loading is strictly read-only on boot (`docs/audit/persistent_write_callgraph_audit.txt`).
- **BCB Containment:** `fastbootd` BCB writes are strictly bounded to the 2048-byte `bootloader_message` structure, preventing writes into adjacent vendor space.
