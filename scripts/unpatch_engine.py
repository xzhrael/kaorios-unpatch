#!/usr/bin/env python3
"""Dynamic bytecode unpatcher for Kaorios-Toolbox v1.0.9, v2.0.3+, and v2.0.6+."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import zipfile
import zlib

from dex_inspector import (
    DalvikInstruction,
    DexFile,
    DexInspection,
    HookCallSite,
    TryBlock,
    inspect_jar,
)

IF_BRANCH_OPCODES: frozenset[int] = frozenset(range(0x32, 0x3E))
GOTO_OPCODES: frozenset[int] = frozenset({0x28, 0x29, 0x2A})
RETURN_OPCODES: frozenset[int] = frozenset({0x0E, 0x0F, 0x10, 0x11})
MOVE_RESULT_OPCODES: frozenset[int] = frozenset({0x0A, 0x0B, 0x0C})

# Maps Kaorios transform/filter method names to the 0-based argument index holding the original value.
PASSTHROUGH_ARG_INDEX: dict[str, dict[int, int]] = {
    "CertificateChainIfNeeded": {1: 0, 3: 2},
    "KaoriGetCertificateChain": {1: 0, 3: 2},
    "KaoriGetKeyEntry": {1: 0},
    "filterInstallerPackageName": {5: 4},
    "filterPhenotypeQueryResult": {3: 0},
    "getSpoofedProperty": {2: 1},
    "OnGetKeyEntry": {},
    "KaoriFeatureBlock": {2: 0},
}


@dataclass(frozen=True)
class PatchAction:
    """Represents a concrete verified rewrite inside a DEX insns array."""

    description: str
    start_unit: int
    end_unit: int
    replacement_units: tuple[int, ...]


@dataclass(frozen=True)
class JarUnpatchReport:
    """Summary of dynamic unpatching results for a single JAR."""

    jar_name: str
    dropped_dex: tuple[str, ...]
    mixed_dex: tuple[str, ...]
    patched_hooks: tuple[str, ...]
    skipped_or_unsupported: tuple[str, ...]


def _signed16(val: int) -> int:
    return val - 0x10000 if val & 0x8000 else val


def _signed8(val: int) -> int:
    return val - 0x100 if val & 0x80 else val


def _branch_target_unit(instr: DalvikInstruction) -> int | None:
    op = instr.opcode
    if op in IF_BRANCH_OPCODES:
        return instr.unit_offset + _signed16(instr.raw_units[1])
    if op == 0x28:  # goto +AA
        return instr.unit_offset + _signed8((instr.raw_units[0] >> 8) & 0xFF)
    if op == 0x29:  # goto/16 +AAAA
        return instr.unit_offset + _signed16(instr.raw_units[1])
    if op == 0x2A:  # goto/32 +AAAAAAAA
        offset = instr.raw_units[1] | (instr.raw_units[2] << 16)
        if offset & 0x80000000:
            offset -= 0x100000000
        return instr.unit_offset + offset
    return None


def _external_branch_into(
    instructions: tuple[DalvikInstruction, ...], start_unit: int, end_unit: int
) -> bool:
    for instr in instructions:
        if start_unit <= instr.unit_offset < end_unit:
            continue
        target = _branch_target_unit(instr)
        if target is not None and start_unit < target < end_unit:
            return True
    return False


def _partially_overlaps_try(
    tries: tuple[TryBlock, ...], start_unit: int, end_unit: int
) -> bool:
    for tb in tries:
        overlaps = tb.start_unit < end_unit and tb.end_unit > start_unit
        if not overlaps:
            continue
        contained = start_unit <= tb.start_unit and tb.end_unit <= end_unit
        covers_whole = tb.start_unit <= start_unit and end_unit <= tb.end_unit
        if not (contained or covers_whole):
            return True
    return False


def _encode_move(dest: int, src: int, is_object: bool, slot_units: int) -> tuple[int, ...]:
    """Encodes a register-to-register move padded with NOPs to fill slot_units."""
    if dest == src:
        return (0x0000,) * slot_units
    if dest < 16 and src < 16:
        op = 0x07 if is_object else 0x01
        words = [op | ((dest & 0xF) << 8) | ((src & 0xF) << 12)]
    elif dest < 256 and src < 65536 and slot_units >= 2:
        op = 0x08 if is_object else 0x02
        words = [op | ((dest & 0xFF) << 8), src]
    elif slot_units >= 3:
        op = 0x09 if is_object else 0x03
        words = [op, dest, src]
    else:
        raise ValueError(f"Cannot fit move v{dest}, v{src} into {slot_units} code units")
    words.extend([0x0000] * (slot_units - len(words)))
    return tuple(words)


def _find_guard_block(site: HookCallSite) -> PatchAction | None:
    """Detects early-return guard hooks (hasSystemFeature, HMA, KeyPairGen, NameValueCache)."""
    insns = site.instructions
    idx = site.call_unit_index
    if idx + 2 >= len(insns):
        return None

    move_res = insns[idx + 1]
    if move_res.opcode not in MOVE_RESULT_OPCODES:
        return None
    res_reg = (move_res.raw_units[0] >> 8) & 0xFF

    # Allow an intervening try/catch bridge (v1.0.9 KaoriFeatureOverrides) before if-eqz.
    branch_idx = None
    for probe in range(idx + 2, min(idx + 7, len(insns))):
        op = insns[probe].opcode
        if op in (0x38, 0x39) and ((insns[probe].raw_units[0] >> 8) & 0xFF) == res_reg:
            branch_idx = probe
            break
    if branch_idx is None:
        return None

    target_unit = _branch_target_unit(insns[branch_idx])
    if target_unit is None or target_unit <= insns[branch_idx].unit_offset:
        return None

    # Verify the guarded true-path terminates with return before target_unit.
    target_idx = next((i for i, ins in enumerate(insns) if ins.unit_offset == target_unit), None)
    if target_idx is None or target_idx <= branch_idx + 1:
        return None
    last_guarded = insns[target_idx - 1]
    if last_guarded.opcode not in RETURN_OPCODES:
        # Compiler-generated guards end the hook path with `goto <after stock>` instead of
        # `return`. Erasing the goto makes execution fall through into the stock code.
        goto_target = _branch_target_unit(last_guarded)
        if last_guarded.opcode not in (0x28, 0x29, 0x2A) or goto_target is None or goto_target < target_unit:
            return None

    # Expand backwards over leading Kaorios if-eqz null checks sharing the exact same target_unit
    # (e.g., ComputerEngine.shouldFilterApplication visibility block or v1.0.9 currentPackageName).
    start_idx = idx
    if site.target.name == "shouldHideAppListForCaller":
        for back in range(idx - 1, -1, -1):
            b_ins = insns[back]
            if b_ins.opcode in (0x38, 0x39) and _branch_target_unit(b_ins) == target_unit:
                start_idx = back
            elif b_ins.unit_offset == 0 and start_idx != idx:
                break
            elif b_ins.opcode in (0x07, 0x08, 0x09, 0x01, 0x02, 0x03) and b_ins.unit_offset < insns[start_idx].unit_offset:
                # Preserve high-register parameter copies at method prologue.
                break
    elif idx >= 3 and insns[idx - 1].opcode == 0x54:
        for back in range(idx - 1, max(-1, idx - 6), -1):
            if insns[back].unit_offset == 0:
                start_idx = back
                break

    start_unit = insns[start_idx].unit_offset
    end_unit = target_unit
    if _external_branch_into(insns, start_unit, end_unit):
        return None
    if _partially_overlaps_try(site.tries, start_unit, end_unit):
        return None

    unit_len = end_unit - start_unit
    return PatchAction(
        description=f"guard-nop {site.caller_class}->{site.caller_method} [{start_unit}..{end_unit})",
        start_unit=start_unit,
        end_unit=end_unit,
        replacement_units=(0x0000,) * unit_len,
    )


def _build_patch_action(site: HookCallSite) -> PatchAction:
    """Determines the safest structural neutralization for a detected hook call site."""
    insns = site.instructions
    call_instr = insns[site.call_unit_index]

    if site.target.proto.endswith(")V"):
        return PatchAction(
            description=f"void-nop {site.caller_class}->{site.caller_method} -> {site.target.name}",
            start_unit=call_instr.unit_offset,
            end_unit=call_instr.unit_offset + call_instr.width_units,
            replacement_units=(0x0000,) * call_instr.width_units,
        )

    guard = _find_guard_block(site)
    if guard is not None:
        return guard

    # Filter / transform hook followed by move-result(-object).
    if site.call_unit_index + 1 < len(insns):
        next_instr = insns[site.call_unit_index + 1]
        if next_instr.opcode in MOVE_RESULT_OPCODES:
            dest_reg = (next_instr.raw_units[0] >> 8) & 0xFF
            arg_regs = call_instr.invoke_registers()
            arg_map = PASSTHROUGH_ARG_INDEX.get(site.target.name, {})
            src_idx = arg_map.get(len(arg_regs))
            if src_idx is None and len(arg_regs) == 1 and ")" in site.target.proto:
                ret_type = site.target.proto.split(")", 1)[1]
                if site.target.proto == f"({ret_type}){ret_type}":
                    src_idx = 0
            if src_idx is not None:
                src_reg = arg_regs[src_idx]
                start_unit = call_instr.unit_offset
                end_unit = next_instr.unit_offset + next_instr.width_units
                is_obj = next_instr.opcode == 0x0C
                repl = _encode_move(dest_reg, src_reg, is_obj, end_unit - start_unit)
                return PatchAction(
                    description=f"filter-bypass {site.caller_class}->{site.caller_method} -> {site.target.name}",
                    start_unit=start_unit,
                    end_unit=end_unit,
                    replacement_units=repl,
                )
            if site.target.proto.endswith(")Z") and next_instr.opcode == 0x0A and dest_reg < 16:
                start_unit = call_instr.unit_offset
                end_unit = next_instr.unit_offset + next_instr.width_units
                # Replace boolean check with const/4 vDest, 0x0 (false) + NOPs.
                const_false = 0x12 | ((dest_reg & 0xF) << 8)
                repl = (const_false,) + (0x0000,) * (end_unit - start_unit - 1)
                return PatchAction(
                    description=f"bool-false {site.caller_class}->{site.caller_method} -> {site.target.name}",
                    start_unit=start_unit,
                    end_unit=end_unit,
                    replacement_units=repl,
                )

    raise ValueError(
        f"Unsupported hook pattern in {site.dex_name}: "
        f"{site.caller_class}->{site.caller_method}{site.caller_proto} calls {site.target.full_sig} "
        f"at code unit {call_instr.unit_offset} [{_describe_site(site)}]"
    )


def _describe_site(site: HookCallSite) -> str:
    """Compact instruction dump around the hook call so an install log shows the real shape."""
    from_idx = max(0, site.call_unit_index - 4)
    to_idx = min(len(site.instructions), site.call_unit_index + 12)
    parts = []
    for i in range(from_idx, to_idx):
        ins = site.instructions[i]
        marker = "*" if i == site.call_unit_index else ""
        parts.append(f"{marker}u{ins.unit_offset}:0x{ins.opcode:02x}")
    return " ".join(parts)


def _apply_dex_patches(dex_name: str, raw_dex: bytes, inspection: DexInspection) -> tuple[bytes, list[str]]:
    """Applies non-overlapping bytecode actions and recalculates DEX SHA-1 + Adler-32."""
    buf = bytearray(raw_dex)
    actions_by_method: dict[int, list[PatchAction]] = {}

    for site in inspection.hook_sites:
        action = _build_patch_action(site)
        actions_by_method.setdefault(site.insns_byte_offset, []).append(action)

    applied_logs: list[str] = []
    for insns_off, method_actions in actions_by_method.items():
        # Deduplicate blocks (e.g., if a single guard block wrapped multiple internal calls).
        unique_actions: list[PatchAction] = []
        seen_spans: set[tuple[int, int]] = set()
        for act in sorted(method_actions, key=lambda a: (a.start_unit, -a.end_unit)):
            if any(s <= act.start_unit and act.end_unit <= e for s, e in seen_spans):
                continue
            if any(not (act.end_unit <= s or e <= act.start_unit) for s, e in seen_spans):
                raise ValueError(f"{dex_name}: overlapping patch actions near insns 0x{insns_off:x}")
            seen_spans.add((act.start_unit, act.end_unit))
            unique_actions.append(act)

        for act in unique_actions:
            byte_start = insns_off + act.start_unit * 2
            byte_len = len(act.replacement_units) * 2
            buf[byte_start : byte_start + byte_len] = struct.pack(
                f"<{len(act.replacement_units)}H", *act.replacement_units
            )
            applied_logs.append(act.description)

    # Compute SHA-1 before Adler-32 because the checksum covers bytes 12..EOF.
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    checksum = zlib.adler32(buf[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, checksum)

    verified = DexFile(dex_name, bytes(buf)).inspect()
    if verified.hook_sites:
        remaining = ", ".join(s.target.full_sig for s in verified.hook_sites)
        raise ValueError(f"{dex_name}: verification failed, remaining hooks: {remaining}")

    return bytes(buf), applied_logs


def _dex_sort_key(filename: str) -> tuple[int, int, str]:
    return (0 if filename == "classes.dex" else 1, len(filename), filename)


def unpatch_jar(src_jar: Path, dst_jar: Path) -> JarUnpatchReport:
    """Dynamically unpatches Kaorios hooks from a JAR while keeping ROM classes safe."""
    if not src_jar.is_file():
        raise FileNotFoundError(f"Source JAR not found: {src_jar}")

    inspections = {item.dex_name: item for item in inspect_jar(src_jar)}
    dropped: list[str] = []
    mixed: list[str] = []
    patched_logs: list[str] = []

    dst_jar.parent.mkdir(parents=True, exist_ok=True)
    tmp_jar = dst_jar.with_suffix(".jar.tmp")

    with zipfile.ZipFile(src_jar, "r") as zin:
        kept_dex = [
            n
            for n in sorted(inspections.keys(), key=_dex_sort_key)
            if inspections[n].classification != "dedicated_kaorios"
        ]
        # Renumber remaining classes*.dex sequentially so ART never hits a numbering gap.
        dex_rename: dict[str, str] = {}
        for idx, old_name in enumerate(kept_dex, start=1):
            dex_rename[old_name] = "classes.dex" if idx == 1 else f"classes{idx}.dex"

        with zipfile.ZipFile(tmp_jar, "w") as zout:
            for info in zin.infolist():
                insp = inspections.get(info.filename)
                if insp is not None:
                    if insp.classification == "dedicated_kaorios":
                        dropped.append(info.filename)
                        continue
                    if insp.classification == "mixed_kaorios":
                        mixed.append(info.filename)

                    payload = zin.read(info.filename)
                    if insp.hook_sites:
                        payload, logs = _apply_dex_patches(info.filename, payload, insp)
                        patched_logs.extend(logs)
                    out_name = dex_rename[info.filename]
                else:
                    payload = zin.read(info.filename)
                    out_name = info.filename

                # Android ART mmap-loads framework DEX files directly, so preserve ZIP_STORED.
                out_info = zipfile.ZipInfo(filename=out_name, date_time=info.date_time)
                out_info.compress_type = info.compress_type
                out_info.external_attr = info.external_attr
                out_info.create_system = info.create_system
                out_info.flag_bits = info.flag_bits
                zout.writestr(out_info, payload)

    tmp_jar.replace(dst_jar)
    return JarUnpatchReport(
        jar_name=src_jar.name,
        dropped_dex=tuple(dropped),
        mixed_dex=tuple(mixed),
        patched_hooks=tuple(patched_logs),
        skipped_or_unsupported=(),
    )
