#!/usr/bin/env python3
"""Unpatches built-in Kaorios-Toolbox v2.0.4.0 hooks from framework.jar and services.jar."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import sys
import zipfile
import zlib

NOP_UNIT = b"\x00\x00"


@dataclass(frozen=True)
class DexPatchRule:
    """Represents a verified byte-level hook neutralization inside a DEX file."""

    name: str
    offset: int
    prefix: bytes
    hook: bytes
    suffix: bytes

    def expected_slice(self) -> bytes:
        return self.prefix + self.hook + self.suffix

    def slice_start(self) -> int:
        return self.offset - len(self.prefix)

    def hook_length(self) -> int:
        if len(self.hook) % 2 != 0:
            raise ValueError(f"{self.name}: hook length must be 2-byte aligned")
        return len(self.hook)


FRAMEWORK_PATCHES: dict[str, list[DexPatchRule]] = {
    "classes.dex": [
        DexPatchRule(
            name="ApplicationPackageManager.hasSystemFeature(String, int)",
            offset=0x5C554C,
            prefix=b"",
            hook=bytes.fromhex("712014f165000c00380007006e10a4fa00000a000f00"),
            suffix=bytes.fromhex("712073f86500"),
        ),
        DexPatchRule(
            name="Instrumentation.newApplication(Class, Context)",
            offset=0x638BC6,
            prefix=bytes.fromhex("6e20181b2000"),
            hook=bytes.fromhex("711015f10200"),
            suffix=bytes.fromhex("1100"),
        ),
        DexPatchRule(
            name="Instrumentation.newApplication(ClassLoader, String, Context)",
            offset=0x63AA06,
            prefix=bytes.fromhex("6e20181b4000"),
            hook=bytes.fromhex("711015f10400"),
            suffix=bytes.fromhex("1100"),
        ),
    ],
    "classes3.dex": [
        DexPatchRule(
            name="AndroidKeyStoreKeyPairGeneratorSpi.generateKeyPair()",
            offset=0x71783C,
            prefix=b"",
            hook=bytes.fromhex("7110b4970f000c0e380e0300110e"),
            suffix=bytes.fromhex("1a01d234"),
        ),
        DexPatchRule(
            name="AndroidKeyStoreSpi.engineGetCertificateChain(String)",
            offset=0x71CCB0,
            prefix=bytes.fromhex("4d020304"),
            hook=bytes.fromhex("7110b39703000c03"),
            suffix=bytes.fromhex("1103"),
        ),
    ],
}

SERVICES_PATCHES: dict[str, list[DexPatchRule]] = {
    "classes.dex": [
        DexPatchRule(
            name="SystemServer.run()",
            offset=0x759BB4,
            prefix=bytes.fromhex("6e10caf60000"),
            hook=bytes.fromhex("7100e9470000"),
            suffix=bytes.fromhex("7020cb674100"),
        ),
    ],
}

FRAMEWORK_DROP_ENTRIES: frozenset[str] = frozenset({"classes7.dex"})


def validate_dex_header(dex_name: str, data: bytes) -> None:
    """Validates DEX magic and header file_size before modifying bytecode."""
    if len(data) < 112 or not data.startswith(b"dex\n") or data[7:8] != b"\x00":
        raise ValueError(f"{dex_name}: invalid DEX magic header")
    header_size = struct.unpack_from("<I", data, 32)[0]
    if header_size != len(data):
        raise ValueError(
            f"{dex_name}: DEX header file_size ({header_size}) != actual ({len(data)})"
        )


def patch_dex_bytes(dex_name: str, raw: bytes, rules: list[DexPatchRule]) -> bytes:
    """Replaces verified hook opcodes with Dalvik NOPs and updates DEX checksums."""
    validate_dex_header(dex_name, raw)
    buf = bytearray(raw)

    for rule in rules:
        start = rule.slice_start()
        expected = rule.expected_slice()
        actual = bytes(buf[start : start + len(expected)])
        if actual != expected:
            raise ValueError(
                f"{dex_name} [{rule.name}] mismatch at 0x{rule.offset:x}: "
                f"expected {expected.hex()}, got {actual.hex()}"
            )

        nop_payload = NOP_UNIT * (rule.hook_length() // 2)
        buf[rule.offset : rule.offset + rule.hook_length()] = nop_payload
        print(f"  [OK] NOP {rule.hook_length()} bytes @ 0x{rule.offset:x} ({rule.name})")

    # Compute SHA-1 before Adler-32 because the checksum covers bytes 12..EOF.
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    checksum = zlib.adler32(buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, checksum)
    return bytes(buf)


def process_jar(
    src_jar: Path,
    dst_jar: Path,
    patch_map: dict[str, list[DexPatchRule]],
    drop_entries: frozenset[str] = frozenset(),
) -> None:
    """Atomically rewrites a JAR while dropping obsolete entries."""
    if not src_jar.is_file():
        raise FileNotFoundError(f"Source JAR not found: {src_jar}")

    dst_jar.parent.mkdir(parents=True, exist_ok=True)
    tmp_jar = dst_jar.with_suffix(".jar.tmp")

    print(f"Processing {src_jar} -> {dst_jar}")
    with zipfile.ZipFile(src_jar, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
        for info in zin.infolist():
            if info.filename in drop_entries:
                print(f"  [DROP] {info.filename}")
                continue

            payload = zin.read(info.filename)
            if info.filename in patch_map:
                payload = patch_dex_bytes(info.filename, payload, patch_map[info.filename])

            # Android ART mmap-loads framework DEX files directly, so preserve ZIP_STORED.
            out_info = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            out_info.compress_type = info.compress_type
            out_info.external_attr = info.external_attr
            out_info.create_system = info.create_system
            out_info.flag_bits = info.flag_bits
            zout.writestr(out_info, payload)

    tmp_jar.replace(dst_jar)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Remove built-in Kaorios-Toolbox v2.0.4.0 hooks from framework.jar and services.jar."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        default=Path("/home/luca/Downloads/kaori"),
        help="Directory containing patched framework.jar and services.jar",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "module" / "system" / "framework",
        help="Destination directory for clean JAR files",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    process_jar(
        src_jar=args.input_dir / "framework.jar",
        dst_jar=args.output_dir / "framework.jar",
        patch_map=FRAMEWORK_PATCHES,
        drop_entries=FRAMEWORK_DROP_ENTRIES,
    )
    process_jar(
        src_jar=args.input_dir / "services.jar",
        dst_jar=args.output_dir / "services.jar",
        patch_map=SERVICES_PATCHES,
    )
    print("Unpatched framework.jar and services.jar.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # pragma: no cover - top-level CLI error reporting
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
