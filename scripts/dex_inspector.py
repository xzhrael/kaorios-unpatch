#!/usr/bin/env python3
"""Dynamic Dalvik DEX binary parser and Kaorios-Toolbox hook inspector."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import zipfile

KAORIOS_PREFIXES: tuple[str, ...] = (
    "Landroid/security/kaorios/",
    "Lcom/kousei/framework/",
    "Lcom/android/internal/util/kaorios/",
)

# Standard Dalvik bytecode width (in 16-bit code units) indexed by opcode 0x00..0xFF.
# 0 marks unused/reserved opcodes; payload pseudo-opcodes (0x0100, 0x0200, 0x0300) are handled separately.
DALVIK_WIDTHS: tuple[int, ...] = (
    1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,  # 0x00..0x0f
    1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,  # 0x10..0x1f
    2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,  # 0x20..0x2f
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0,  # 0x30..0x3f
    0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  # 0x40..0x4f
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  # 0x50..0x5f
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,  # 0x60..0x6f
    3, 3, 3, 0, 3, 3, 3, 3, 3, 0, 0, 1, 1, 1, 1, 1,  # 0x70..0x7f
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  # 0x80..0x8f
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  # 0x90..0x9f
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  # 0xa0..0xaf
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  # 0xb0..0xbf
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  # 0xc0..0xcf
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  # 0xd0..0xdf
    2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  # 0xe0..0xef
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 3, 3, 2, 2,  # 0xf0..0xff
)

# Invoke opcodes that carry a method_id index in their second 16-bit code unit.
INVOKE_METHOD_OPCODES: frozenset[int] = frozenset({
    0x6E, 0x6F, 0x70, 0x71, 0x72,  # invoke-virtual/super/direct/static/interface
    0x74, 0x75, 0x76, 0x77, 0x78,  # invoke-*/range
})


@dataclass(frozen=True)
class MethodRef:
    """Resolved method_id descriptor from a DEX constant pool."""

    index: int
    class_desc: str
    name: str
    proto: str

    @property
    def full_sig(self) -> str:
        return f"{self.class_desc}->{self.name}{self.proto}"


@dataclass(frozen=True)
class DalvikInstruction:
    """Decoded Dalvik instruction inside a method's insns buffer."""

    unit_offset: int
    byte_offset: int
    opcode: int
    width_units: int
    raw_units: tuple[int, ...]

    @property
    def byte_length(self) -> int:
        return self.width_units * 2

    def invoke_registers(self) -> tuple[int, ...]:
        """Returns the physical register numbers passed to an invoke instruction."""
        if self.opcode in {0x6E, 0x6F, 0x70, 0x71, 0x72}:
            count = (self.raw_units[0] >> 12) & 0xF
            g = (self.raw_units[0] >> 8) & 0xF
            arg_word = self.raw_units[2]
            regs = (
                arg_word & 0xF,
                (arg_word >> 4) & 0xF,
                (arg_word >> 8) & 0xF,
                (arg_word >> 12) & 0xF,
                g,
            )
            return regs[:count]
        if self.opcode in {0x74, 0x75, 0x76, 0x77, 0x78}:
            count = (self.raw_units[0] >> 8) & 0xFF
            start = self.raw_units[2]
            return tuple(range(start, start + count))
        return ()


@dataclass(frozen=True)
class TryBlock:
    """Exception try range from a DEX code_item."""

    start_unit: int
    unit_count: int

    @property
    def end_unit(self) -> int:
        return self.start_unit + self.unit_count


@dataclass(frozen=True)
class HookCallSite:
    """Detected Kaorios method invocation inside a non-Kaorios DEX method."""

    dex_name: str
    caller_class: str
    caller_method: str
    caller_proto: str
    registers_size: int
    ins_size: int
    insns_byte_offset: int
    insns_unit_count: int
    call_unit_index: int
    target: MethodRef
    instructions: tuple[DalvikInstruction, ...]
    tries: tuple[TryBlock, ...]


@dataclass(frozen=True)
class DexInspection:
    """Summary of Kaorios classes and caller hook sites in a single DEX file."""

    dex_name: str
    dex_version: str
    total_classes: int
    kaorios_classes: tuple[str, ...]
    non_kaorios_classes_count: int
    hook_sites: tuple[HookCallSite, ...]
    detected_generation: str | None

    @property
    def classification(self) -> str:
        if not self.kaorios_classes and not self.hook_sites:
            return "clean"
        if self.kaorios_classes and self.non_kaorios_classes_count == 0 and not self.hook_sites:
            return "dedicated_kaorios"
        if self.kaorios_classes:
            return "mixed_kaorios"
        return "patched_caller"


def is_kaorios_descriptor(desc: str) -> bool:
    return desc.startswith(KAORIOS_PREFIXES)


def read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while shift < 35:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
    raise ValueError(f"Malformed ULEB128 at offset 0x{offset:x}")


def _payload_width_units(units: tuple[int, ...], pos: int) -> int:
    ident = units[pos]
    if ident == 0x0100:  # packed-switch-payload
        return units[pos + 1] * 2 + 4
    if ident == 0x0200:  # sparse-switch-payload
        return units[pos + 1] * 4 + 2
    if ident == 0x0300:  # fill-array-data-payload
        elem_width = units[pos + 1]
        elem_count = units[pos + 2] | (units[pos + 3] << 16)
        return (elem_count * elem_width + 1) // 2 + 4
    raise ValueError(f"Unknown Dalvik payload ident 0x{ident:04x} at unit {pos}")


def decode_instructions(insns_bytes: bytes, insns_file_offset: int) -> tuple[DalvikInstruction, ...]:
    """Decodes a code_item's insns array into exact-width Dalvik instructions."""
    unit_count = len(insns_bytes) // 2
    units = struct.unpack(f"<{unit_count}H", insns_bytes)
    decoded: list[DalvikInstruction] = []
    pos = 0
    while pos < unit_count:
        word0 = units[pos]
        opcode = word0 & 0xFF
        if opcode == 0x00 and (word0 >> 8) in (0x01, 0x02, 0x03):
            width = _payload_width_units(units, pos)
        else:
            width = DALVIK_WIDTHS[opcode]
            if width == 0:
                raise ValueError(
                    f"Unsupported Dalvik opcode 0x{opcode:02x} at byte 0x{insns_file_offset + pos * 2:x}"
                )
        if pos + width > unit_count:
            raise ValueError(
                f"Truncated Dalvik opcode 0x{opcode:02x} at unit {pos}/{unit_count}"
            )
        decoded.append(
            DalvikInstruction(
                unit_offset=pos,
                byte_offset=insns_file_offset + pos * 2,
                opcode=opcode,
                width_units=width,
                raw_units=units[pos : pos + width],
            )
        )
        pos += width
    return tuple(decoded)


class DexFile:
    """Lightweight read-only parser for DEX header, pools, classes, and code items."""

    def __init__(self, name: str, data: bytes) -> None:
        if len(data) < 112 or not data.startswith(b"dex\n") or data[7:8] != b"\x00":
            raise ValueError(f"{name}: invalid DEX magic header")
        self.name = name
        self.data = data
        self.version = data[4:7].decode("ascii", errors="replace")

        hdr_size = struct.unpack_from("<I", data, 32)[0]
        if hdr_size != len(data):
            raise ValueError(f"{name}: DEX header file_size ({hdr_size}) != {len(data)}")

        self.string_ids_size, self.string_ids_off = struct.unpack_from("<II", data, 56)
        self.type_ids_size, self.type_ids_off = struct.unpack_from("<II", data, 64)
        self.proto_ids_size, self.proto_ids_off = struct.unpack_from("<II", data, 72)
        self.method_ids_size, self.method_ids_off = struct.unpack_from("<II", data, 88)
        self.class_defs_size, self.class_defs_off = struct.unpack_from("<II", data, 96)

        self._strings: dict[int, str] = {}
        self._types: dict[int, str] = {}
        self._protos: dict[int, str] = {}
        self._methods: dict[int, MethodRef] = {}

    def get_string(self, idx: int) -> str:
        cached = self._strings.get(idx)
        if cached is not None:
            return cached
        str_off = struct.unpack_from("<I", self.data, self.string_ids_off + idx * 4)[0]
        _, cur = read_uleb128(self.data, str_off)
        end = self.data.find(b"\x00", cur)
        if end == -1:
            raise ValueError(f"{self.name}: unterminated string at 0x{str_off:x}")
        val = self.data[cur:end].decode("utf-8", errors="replace")
        self._strings[idx] = val
        return val

    def get_type(self, idx: int) -> str:
        cached = self._types.get(idx)
        if cached is not None:
            return cached
        str_idx = struct.unpack_from("<I", self.data, self.type_ids_off + idx * 4)[0]
        val = self.get_string(str_idx)
        self._types[idx] = val
        return val

    def get_proto(self, idx: int) -> str:
        cached = self._protos.get(idx)
        if cached is not None:
            return cached
        _, ret_type_idx, params_off = struct.unpack_from("<III", self.data, self.proto_ids_off + idx * 12)
        ret_desc = self.get_type(ret_type_idx)
        params = ""
        if params_off != 0:
            count = struct.unpack_from("<I", self.data, params_off)[0]
            param_idxs = struct.unpack_from(f"<{count}H", self.data, params_off + 4)
            params = "".join(self.get_type(ti) for ti in param_idxs)
        val = f"({params}){ret_desc}"
        self._protos[idx] = val
        return val

    def get_method(self, idx: int) -> MethodRef:
        cached = self._methods.get(idx)
        if cached is not None:
            return cached
        cls_idx, proto_idx, name_idx = struct.unpack_from(
            "<HHI", self.data, self.method_ids_off + idx * 8
        )
        ref = MethodRef(
            index=idx,
            class_desc=self.get_type(cls_idx),
            name=self.get_string(name_idx),
            proto=self.get_proto(proto_idx),
        )
        self._methods[idx] = ref
        return ref

    def kaorios_method_ids(self) -> dict[int, MethodRef]:
        """Returns only method_id entries targeting Kaorios/Kousei classes."""
        matches: dict[int, MethodRef] = {}
        for idx in range(self.method_ids_size):
            cls_idx = struct.unpack_from("<H", self.data, self.method_ids_off + idx * 8)[0]
            if is_kaorios_descriptor(self.get_type(cls_idx)):
                matches[idx] = self.get_method(idx)
        return matches

    def _parse_code_item(self, code_off: int) -> tuple[int, int, int, int, tuple[DalvikInstruction, ...], tuple[TryBlock, ...]]:
        registers_size, ins_size, _, tries_size, _, insns_size = struct.unpack_from(
            "<HHHHII", self.data, code_off
        )
        insns_byte_off = code_off + 16
        insns_bytes = self.data[insns_byte_off : insns_byte_off + insns_size * 2]
        instructions = decode_instructions(insns_bytes, insns_byte_off)

        tries: list[TryBlock] = []
        if tries_size > 0:
            # DEX aligns try_item array to 4 bytes when insns_size is odd.
            tries_off = insns_byte_off + insns_size * 2
            if insns_size % 2 == 1:
                tries_off += 2
            for t_idx in range(tries_size):
                start_addr, insn_count, _ = struct.unpack_from("<IHH", self.data, tries_off + t_idx * 8)
                tries.append(TryBlock(start_unit=start_addr, unit_count=insn_count))

        return registers_size, ins_size, insns_byte_off, insns_size, instructions, tuple(tries)

    def inspect(self) -> DexInspection:
        """Scans class_defs and code_items to locate Kaorios classes and caller hooks."""
        kaorios_classes: list[str] = []
        non_kaorios_count = 0
        kaorios_type_present = False

        for idx in range(self.type_ids_size):
            if is_kaorios_descriptor(self.get_type(idx)):
                kaorios_type_present = True
                break

        target_methods = self.kaorios_method_ids() if kaorios_type_present else {}
        hook_sites: list[HookCallSite] = []

        for c_idx in range(self.class_defs_size):
            cls_idx, _, _, _, _, _, class_data_off, _ = struct.unpack_from(
                "<8I", self.data, self.class_defs_off + c_idx * 32
            )
            cls_desc = self.get_type(cls_idx)
            if is_kaorios_descriptor(cls_desc):
                kaorios_classes.append(cls_desc)
                continue

            non_kaorios_count += 1
            if not target_methods or class_data_off == 0:
                continue

            cur = class_data_off
            static_fields, cur = read_uleb128(self.data, cur)
            instance_fields, cur = read_uleb128(self.data, cur)
            direct_methods, cur = read_uleb128(self.data, cur)
            virtual_methods, cur = read_uleb128(self.data, cur)

            for _ in range(static_fields + instance_fields):
                _, cur = read_uleb128(self.data, cur)
                _, cur = read_uleb128(self.data, cur)

            for method_count in (direct_methods, virtual_methods):
                method_idx = 0
                for _ in range(method_count):
                    diff, cur = read_uleb128(self.data, cur)
                    _, cur = read_uleb128(self.data, cur)
                    code_off, cur = read_uleb128(self.data, cur)
                    method_idx += diff
                    if code_off == 0:
                        continue

                    regs, ins, insns_off, insns_units, instructions, tries = self._parse_code_item(code_off)
                    for instr_pos, instr in enumerate(instructions):
                        if instr.opcode in INVOKE_METHOD_OPCODES:
                            m_idx = instr.raw_units[1]
                            target = target_methods.get(m_idx)
                            if target is not None:
                                caller = self.get_method(method_idx)
                                hook_sites.append(
                                    HookCallSite(
                                        dex_name=self.name,
                                        caller_class=cls_desc,
                                        caller_method=caller.name,
                                        caller_proto=caller.proto,
                                        registers_size=regs,
                                        ins_size=ins,
                                        insns_byte_offset=insns_off,
                                        insns_unit_count=insns_units,
                                        call_unit_index=instr_pos,
                                        target=target,
                                        instructions=instructions,
                                        tries=tries,
                                    )
                                )

        generation = _infer_dex_generation(kaorios_classes, hook_sites)
        return DexInspection(
            dex_name=self.name,
            dex_version=self.version,
            total_classes=self.class_defs_size,
            kaorios_classes=tuple(kaorios_classes),
            non_kaorios_classes_count=non_kaorios_count,
            hook_sites=tuple(hook_sites),
            detected_generation=generation,
        )


def _infer_dex_generation(kaorios_classes: list[str], hook_sites: list[HookCallSite]) -> str | None:
    all_descs = set(kaorios_classes) | {s.target.class_desc for s in hook_sites}
    all_names = {s.target.name for s in hook_sites}
    all_protos = {s.target.full_sig for s in hook_sites}

    if not all_descs:
        return None
    if any(d.startswith("Landroid/security/kaorios/settings/") for d in all_descs):
        return "v2.0.6+"
    if any(
        d in {
            "Landroid/security/kaorios/PifNative;",
            "Landroid/security/kaorios/CustomKeyStoreSpi;",
            "Landroid/security/kaorios/CustomProvider;",
        }
        for d in all_descs
    ):
        return "v2.0.6+"
    if any(
        n in {
            "shouldHideAppListForCaller",
            "filterInstallerPackageName",
            "filterPhenotypeQueryResult",
            "getSpoofedProperty",
        }
        for n in all_names
    ) or "Landroid/security/kaorios/KaoriosHook;->initActivityThread(Ljava/lang/Object;)V" in all_protos:
        return "v2.0.6+"
    if any(d.startswith("Landroid/security/kaorios/") or d.startswith("Lcom/kousei/framework/") for d in all_descs):
        return "v2.0.3+"
    if any(d.startswith("Lcom/android/internal/util/kaorios/") for d in all_descs):
        return "v1.0.9"
    return None


def inspect_jar(jar_path: Path) -> list[DexInspection]:
    """Inspects all classes*.dex entries inside a framework/services JAR."""
    results: list[DexInspection] = []
    with zipfile.ZipFile(jar_path, "r") as zf:
        dex_names = sorted(
            (n for n in zf.namelist() if n.startswith("classes") and n.endswith(".dex")),
            key=lambda s: (0 if s == "classes.dex" else 1, len(s), s),
        )
        for dex_name in dex_names:
            dex = DexFile(dex_name, zf.read(dex_name))
            results.append(dex.inspect())
    return results


def detect_jar_generation(inspections: list[DexInspection]) -> str | None:
    """Aggregates DEX inspection results to determine the overall Kaorios generation."""
    priority = {"v2.0.6+": 3, "v2.0.3+": 2, "v1.0.9": 1}
    best: str | None = None
    for item in inspections:
        gen = item.detected_generation
        if gen and (best is None or priority.get(gen, 0) > priority.get(best, 0)):
            best = gen
    return best
