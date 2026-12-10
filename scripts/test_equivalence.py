#!/usr/bin/env python3
"""Equivalence test: the Java port (scripts/java/Unpatcher.java) must produce
byte-identical DEX output to the Python engine (unpatch_engine.py)."""

from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from unpatch_engine import unpatch_jar as py_unpatch_jar
from dex_inspector import inspect_jar, detect_jar_generation

JAVA_CP = str(ROOT / "scripts" / "java" / "build")

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" - {detail}" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def test_width_table() -> None:
    py_src = (ROOT / "scripts" / "dex_inspector.py").read_text(encoding="utf-8")
    m = re.search(r"DALVIK_WIDTHS: tuple\[int, \.\.\.\] = \((.*?)\)", py_src, re.S)
    py_widths = ast.literal_eval(f"({m.group(1)})")
    java_src = (ROOT / "scripts" / "java" / "Unpatcher.java").read_text(encoding="utf-8")
    m = re.search(r"DALVIK_WIDTHS = \{(.*?)\}", java_src, re.S)
    table_body = re.sub(r"//[^\n]*", "", m.group(1))
    java_widths = tuple(int(x) for x in re.findall(r"\d+", table_body))
    check("DALVIK_WIDTHS table identical", py_widths == java_widths and len(java_widths) == 256,
          f"python={len(py_widths)} java={len(java_widths)}")


def java_patch(src: Path, dst: Path, profile: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["java", "-cp", JAVA_CP, "Unpatcher", "patch", profile, str(src), str(dst)],
        capture_output=True, text=True)


def java_detect(jars: list[Path]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["java", "-cp", JAVA_CP, "Unpatcher", "detect", *[str(j) for j in jars]],
        capture_output=True, text=True)


def jar_entries(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist()}


def compare_jars(label: str, src: Path, profile: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        py_out = td / "py.jar"
        java_out = td / "java.jar"
        py_unpatch_jar(src, py_out)
        proc = java_patch(src, java_out, profile)
        if proc.returncode != 0:
            check(f"{label}: java patch exit", False, proc.stderr.strip())
            return
        py_entries = jar_entries(py_out)
        java_entries = jar_entries(java_out)
        same_names = set(py_entries) == set(java_entries)
        diff = [n for n in py_entries
                if not same_names or py_entries.get(n) != java_entries.get(n)]
        check(f"{label}: entries + dex bytes identical", same_names and not diff,
              f"different entries: {diff}" if diff else "entry name sets differ")


def compare_detect(label: str, jars: list[Path]) -> None:
    all_inspections = []
    for j in jars:
        all_inspections.extend(inspect_jar(j))
    expected = detect_jar_generation(all_inspections) or "none"
    proc = java_detect(jars)
    line = next((l for l in proc.stdout.splitlines() if l.startswith("DETECTED=")), "")
    got = line.split("=", 1)[1] if line else "<missing>"
    check(f"{label}: detect generation", got == expected, f"expected {expected}, got {got}")


def build_test_jars(td: Path) -> dict[str, Path]:
    jars: dict[str, Path] = {}

    def wrap(dex: Path, name: str) -> Path:
        p = td / f"{name}.jar"
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(dex, "classes.dex")
        return p

    # 112-byte empty DEX: valid magic/header, zero counts. Passthrough fixture.
    import struct
    minimal = bytearray(112)
    minimal[0:4] = b"dex\n"
    minimal[4:7] = b"035"
    minimal[7] = 0
    struct.pack_into("<I", minimal, 32, 112)
    struct.pack_into("<I", minimal, 36, 0x70)
    struct.pack_into("<I", minimal, 40, 0x12345678)

    jars["v1.0.9"] = wrap(ROOT / "kaori/1.0.9/classes-V1.0.9.dex", "v109")
    jars["v2.0.3"] = wrap(ROOT / "kaori/2.0.3/classes_V2.0.3.9-2.dex", "v203")
    jars["v2.0.6"] = wrap(ROOT / "kaori/2.0.6+/classes.dex", "v206")
    # Compiler-generated guard: hook path ends in `goto <stock>` instead of `return`.
    jars["guard_goto"] = wrap(ROOT / "scripts/testdata/guard_goto.dex", "guard_goto")

    clean = td / "clean.jar"
    with zipfile.ZipFile(clean, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("classes.dex", bytes(minimal))
    jars["clean"] = clean

    # payload dex at classes.dex, clean dex at classes2.dex: drop + renumber path
    multi = td / "multi.jar"
    with zipfile.ZipFile(multi, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(ROOT / "kaori/2.0.6+/classes.dex", "classes.dex")
        z.writestr("classes2.dex", bytes(minimal))
    jars["multi_dex"] = multi
    return jars


def main() -> int:
    test_width_table()
    with tempfile.TemporaryDirectory() as td:
        jars = build_test_jars(Path(td))
        for label, path in jars.items():
            gen = detect_jar_generation(inspect_jar(path)) or "v2.0.3+"
            compare_jars(label, path, gen)
        compare_detect("single jar", [jars["v2.0.6"]])
        compare_detect("multi jar", [jars["clean"], jars["v2.0.6"]])

    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("\nAll equivalence checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
