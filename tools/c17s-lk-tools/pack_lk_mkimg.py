#!/usr/bin/env python3
"""Deterministic MediaTek extended MKIMG compound container packer for C17S LK.

Produces a 1,048,576-byte (2048-sector) lk.bin containing:
  [0] lk          (raw ARM32 LK binary, list_end=0, align=16)
  [1] lk_main_dtb (clean C17S mt6765.dtb, list_end=1, align=16)
"""

import hashlib
import os
import struct
import sys

MKIMG_MAGIC = 0x58881688
MKIMG_EXT_MAGIC = 0x58891689
HDR_SIZE = 512
HDR_VERSION = 1
ALIGN_SIZE = 16
LK_PART_SIZE = 1048576  # 2048 * 512 B (GPT lk / lk2 partition size)


def build_mkimg_hdr(name: str, payload_size: int, list_end: int,
                    maddr: int = 0xFFFFFFFF, mode: int = 0xFFFFFFFF,
                    img_type: int = 0, align: int = ALIGN_SIZE) -> bytes:
    name_b = name.encode("ascii")
    if len(name_b) > 32:
        raise ValueError(f"MKIMG name too long: {name}")
    name_padded = name_b + b"\x00" * (32 - len(name_b))
    # Layout matches MediaTek part_hdr_t / scripts/mkimage byte-for-byte:
    # 0x00: magic (u32)
    # 0x04: dsize (u32)
    # 0x08: name[32]
    # 0x28: maddr (u32)
    # 0x2c: mode (u32)
    # 0x30: ext_magic (u32)
    # 0x34: hdr_size (u32)
    # 0x38: hdr_version (u32)
    # 0x3c: img_type (u32)
    # 0x40: img_list_end (u32)
    # 0x44: align_size (u32)
    # 0x48: dsize_extend (u32)
    # 0x4c: maddr_extend (u32)
    # 0x50..0x200: 0xFF padding
    hdr = struct.pack(
        "<II32sIIIIIIIIII",
        MKIMG_MAGIC,
        payload_size,
        name_padded,
        maddr,
        mode,
        MKIMG_EXT_MAGIC,
        HDR_SIZE,
        HDR_VERSION,
        img_type,
        list_end,
        align,
        0,
        0,
    )
    assert len(hdr) == 80
    return hdr + b"\xff" * (HDR_SIZE - len(hdr))


def parse_mkimg_container(data: bytes) -> list:
    entries = []
    pos = 0
    while pos + HDR_SIZE <= len(data):
        fields = struct.unpack_from("<II32sIIIIIIIIII", data, pos)
        magic, dsize, name_raw, maddr, mode, ext_magic, hdr_sz, hdr_ver, img_type, list_end, align, dsize_ext, maddr_ext = fields
        if magic != MKIMG_MAGIC:
            raise ValueError(f"Bad MKIMG magic 0x{magic:08x} at 0x{pos:x}")
        if ext_magic != MKIMG_EXT_MAGIC or hdr_sz != HDR_SIZE or hdr_ver != HDR_VERSION:
            raise ValueError(f"Unsupported MKIMG ext header at 0x{pos:x}")
        if align == 0 or (align & (align - 1)) != 0:
            raise ValueError(f"Invalid align {align} at 0x{pos:x}")
        total_dsize = dsize | (dsize_ext << 32)
        data_start = pos + HDR_SIZE
        data_end = data_start + total_dsize
        if data_end > len(data):
            raise ValueError(f"Truncated payload at 0x{pos:x}: need {data_end}, have {len(data)}")
        name = name_raw.split(b"\x00", 1)[0].decode("ascii")
        payload = data[data_start:data_end]
        entries.append({
            "offset": pos,
            "name": name,
            "dsize": total_dsize,
            "maddr": maddr | (maddr_ext << 32),
            "mode": mode,
            "img_type": img_type,
            "list_end": list_end,
            "align": align,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "payload": payload,
        })
        padded = ((total_dsize + align - 1) // align) * align
        pos = data_start + padded
        if list_end:
            break
    if not entries:
        raise ValueError("Empty MKIMG container")
    if not entries[-1]["list_end"]:
        raise ValueError("MKIMG chain missing list_end=1 terminator")
    # Verify trailing bytes are all zero
    trailing = data[pos:]
    if any(b != 0 for b in trailing):
        raise ValueError(f"Non-zero trailing data after MKIMG end at 0x{pos:x}")
    return entries


def pack_lk_bin(lk_raw_path: str, dtb_path: str, out_path: str,
                mkimage_ref_path: str = None) -> dict:
    lk_raw = open(lk_raw_path, "rb").read()
    dtb_raw = open(dtb_path, "rb").read()

    if len(lk_raw) < 64:
        raise ValueError("Raw LK payload unexpectedly small")
    if dtb_raw[:4] != b"\xd0\x0d\xfe\xed":
        raise ValueError("lk_main_dtb does not start with FDT magic 0xd00dfeed")
    fdt_tot = struct.unpack_from(">I", dtb_raw, 4)[0]
    if fdt_tot != len(dtb_raw):
        raise ValueError(f"FDT totalsize {fdt_tot} != file len {len(dtb_raw)}")

    hdr_lk = build_mkimg_hdr("lk", len(lk_raw), list_end=0)
    if mkimage_ref_path and os.path.exists(mkimage_ref_path):
        ref_hdr = open(mkimage_ref_path, "rb").read(HDR_SIZE)
        if hdr_lk != ref_hdr:
            raise ValueError("Generated LK MKIMG header differs from scripts/mkimage reference!")

    lk_pad = ((len(lk_raw) + ALIGN_SIZE - 1) // ALIGN_SIZE) * ALIGN_SIZE - len(lk_raw)
    hdr_dtb = build_mkimg_hdr("lk_main_dtb", len(dtb_raw), list_end=1)
    dtb_pad = ((len(dtb_raw) + ALIGN_SIZE - 1) // ALIGN_SIZE) * ALIGN_SIZE - len(dtb_raw)

    body = hdr_lk + lk_raw + (b"\x00" * lk_pad) + hdr_dtb + dtb_raw + (b"\x00" * dtb_pad)
    if len(body) > LK_PART_SIZE:
        raise ValueError(f"Compound LK container {len(body)} B exceeds partition limit {LK_PART_SIZE} B")

    full_img = body + b"\x00" * (LK_PART_SIZE - len(body))
    assert len(full_img) == LK_PART_SIZE

    # Round-trip parse verification
    entries = parse_mkimg_container(full_img)
    assert len(entries) == 2
    assert entries[0]["name"] == "lk" and entries[0]["payload"] == lk_raw
    assert entries[1]["name"] == "lk_main_dtb" and entries[1]["payload"] == dtb_raw

    with open(out_path, "wb") as fp:
        fp.write(full_img)

    return {
        "used_bytes": len(body),
        "partition_bytes": LK_PART_SIZE,
        "headroom_bytes": LK_PART_SIZE - len(body),
        "sha256": hashlib.sha256(full_img).hexdigest(),
        "entries": [{k: v for k, v in e.items() if k != "payload"} for e in entries],
    }


if __name__ == "__main__":
    base = "/home/beright1976/Downloads/LOKMAT_5_MAX_C17S_RESEARCH_DRIVE/C17S_LOKMAT5MAX_FACTORY_STATE/LOKMAT_C17S_MT6765_aosp10"
    res = pack_lk_bin(
        f"{base}/out_lk_c17s/build-lokmat_c17s/lk-no-mtk-header.bin",
        f"{base}/out_kernel_c17s/audit_bundle/mt6765.dtb",
        f"{base}/out_lk_c17s/lk.bin",
        mkimage_ref_path=f"{base}/out_lk_c17s/build-lokmat_c17s/lk.img",
    )
    import json
    print(json.dumps(res, indent=2))
