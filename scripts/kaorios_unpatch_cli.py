#!/usr/bin/env python3
"""Interactive CLI to unpatch Kaorios-Toolbox (v1.0.9, v2.0.3+, v2.0.6+) into a root module ZIP."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from dex_inspector import DexInspection, detect_jar_generation, inspect_jar, is_kaorios_descriptor
from unpatch_engine import JarUnpatchReport, unpatch_jar

PROFILES: tuple[str, ...] = ("v1.0.9", "v2.0.3+", "v2.0.6+")
PROJECT_ROOT = SCRIPT_DIR.parent
TEMPLATE_MODULE_DIR = PROJECT_ROOT / "module"


def _find_sdk_tool(name: str) -> Path | None:
    which = shutil.which(name)
    if which:
        return Path(which)
    sdk_root = Path.home() / "Android" / "Sdk" / "build-tools"
    if sdk_root.is_dir():
        for version_dir in sorted(sdk_root.iterdir(), reverse=True):
            candidate = version_dir / name
            if candidate.is_file():
                return candidate
    return None


def _print_inspection(jar_name: str, inspections: list[DexInspection]) -> None:
    print(f"\n[{jar_name}]")
    for item in inspections:
        hooks = len(item.hook_sites)
        kaori = len(item.kaorios_classes)
        print(
            f"  - {item.dex_name} (DEX {item.dex_version}): "
            f"{item.classification}, kaorios_classes={kaori}, hooks={hooks}"
        )
        for site in item.hook_sites:
            print(
                f"      * {site.caller_class}->{site.caller_method}{site.caller_proto} "
                f"-> {site.target.name}"
            )


def _select_profile(detected: str | None, requested: str | None) -> str:
    if requested and requested != "auto":
        return requested
    if requested == "auto" and detected in PROFILES:
        return detected

    print("\nSelect Kaorios-Toolbox version present in ROM:")
    print("  [1] v1.0.9")
    print("  [2] v2.0.3+ (includes v2.0.4 / v2.0.5)")
    print("  [3] v2.0.6+")

    default_idx = PROFILES.index(detected) + 1 if detected in PROFILES else None
    if default_idx is not None:
        prompt = f"Detected {detected}. Press Enter to accept or choose 1-3: "
    else:
        prompt = "Version not auto-detected. Choose 1-3: "

    while True:
        choice = input(prompt).strip()
        if not choice and default_idx is not None:
            return PROFILES[default_idx - 1]
        if choice in {"1", "2", "3"}:
            return PROFILES[int(choice) - 1]
        if choice in PROFILES:
            return choice
        print("Invalid selection. Enter 1, 2, or 3.")


def _zipalign_jar(jar_path: Path, zipalign_bin: Path | None) -> None:
    if zipalign_bin is None:
        return
    aligned = jar_path.with_suffix(".jar.aligned")
    subprocess.run(
        [str(zipalign_bin), "-p", "-f", "4", str(jar_path), str(aligned)],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    aligned.replace(jar_path)


def _verify_with_dexdump(jar_path: Path, dexdump_bin: Path | None) -> None:
    if dexdump_bin is None:
        return
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        with zipfile.ZipFile(jar_path, "r") as zf:
            for name in zf.namelist():
                if not (name.startswith("classes") and name.endswith(".dex")):
                    continue
                dex_path = tmp / name
                dex_path.write_bytes(zf.read(name))
                proc = subprocess.run(
                    [str(dexdump_bin), "-d", str(dex_path)],
                    check=True,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                in_kaorios_class = False
                for line in proc.stdout.splitlines():
                    if line.startswith("  Class descriptor"):
                        desc = line.split(":", 1)[1].strip().strip("'")
                        in_kaorios_class = is_kaorios_descriptor(desc)
                        continue
                    if in_kaorios_class:
                        continue
                    if "invoke-" in line and (
                        "KaoriosHook" in line
                        or "com/kousei/" in line
                        or "com/android/internal/util/kaorios/" in line
                    ):
                        raise RuntimeError(
                            f"Remaining Kaorios call in {jar_path.name}:{name}: {line.strip()}"
                        )


def _render_module_prop(profile: str) -> str:
    return (
        "id=kaorios_unpatch\n"
        "name=Kaorios-Toolbox Unpatch\n"
        "version=v1.0.0\n"
        "versionCode=100\n"
        "author=luca\n"
        f"description=Replaces patched framework/services JARs ({profile}) with unpatched builds and hides built-in KaoriosToolbox.\n"
    )


def _package_module_zip(
    staging_dir: Path,
    out_zip: Path,
    profile: str,
    processed_jars: list[Path],
) -> None:
    if not TEMPLATE_MODULE_DIR.is_dir():
        raise FileNotFoundError(f"Module template missing: {TEMPLATE_MODULE_DIR}")

    for item in ("customize.sh", "service.sh", "system.prop", "META-INF"):
        src = TEMPLATE_MODULE_DIR / item
        if not src.exists():
            continue
        dst = staging_dir / item
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)

    (staging_dir / "module.prop").write_text(_render_module_prop(profile), encoding="utf-8")

    fw_dir = staging_dir / "system" / "framework"
    fw_dir.mkdir(parents=True, exist_ok=True)
    for jar in processed_jars:
        shutil.copy2(jar, fw_dir / jar.name)

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = out_zip.with_suffix(".zip.tmp")
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        for path in sorted(staging_dir.rglob("*")):
            if path.is_file():
                zout.write(path, path.relative_to(staging_dir))
    tmp_zip.replace(out_zip)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Universal CLI unpatcher for Kaorios-Toolbox (v1.0.9, v2.0.3+, v2.0.6+)."
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=Path.cwd(),
        help="Directory containing framework.jar (and optional services.jar). Defaults to cwd.",
    )
    parser.add_argument(
        "--profile",
        choices=("auto", *PROFILES),
        default=None,
        help="ROM Kaorios version profile (skips interactive prompt when specified).",
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="Inspect only: print the hook report and exit without writing files.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory for unpatched JARs and module ZIP (default: <work-dir>/out/output).",
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    work_dir = args.work_dir.resolve()
    fw_jar = work_dir / "framework.jar"
    svc_jar = work_dir / "services.jar"

    if not fw_jar.is_file():
        print(f"ERROR: framework.jar not found in {work_dir}", file=sys.stderr)
        return 2 if args.inspect else 1

    fw_inspections = inspect_jar(fw_jar)
    svc_inspections = inspect_jar(svc_jar) if svc_jar.is_file() else []

    all_inspections = fw_inspections + svc_inspections
    detected = detect_jar_generation(all_inspections)
    has_work = any(i.classification != "clean" for i in all_inspections)

    _print_inspection("framework.jar", fw_inspections)
    if svc_inspections:
        _print_inspection("services.jar", svc_inspections)
    else:
        print("\n[services.jar] not present in working directory (skipping).")

    # Exit codes for scripting: 0 = hooks found (work available), 1 = clean, 2 = error.
    if args.inspect:
        return 0 if has_work else 1

    if not has_work:
        print("\nNo Kaorios-Toolbox hooks or payload classes found.")
        return 0

    profile = _select_profile(detected, args.profile)
    if detected and profile != detected:
        print(f"Note: using selected profile {profile} (auto-detected {detected}).")

    out_dir = args.out.resolve() if args.out else work_dir / "out" / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_tag = profile.replace("+", "plus")
    out_zip = out_dir / f"Kaorios_Unpatch_{safe_tag}.zip"

    zipalign_bin = _find_sdk_tool("zipalign")
    dexdump_bin = _find_sdk_tool("dexdump")

    reports: list[JarUnpatchReport] = []
    processed_jars: list[Path] = []

    print(f"\nUnpatching using profile {profile}...")
    for src_jar, insps in ((fw_jar, fw_inspections), (svc_jar, svc_inspections)):
        if not src_jar.is_file():
            continue
        if all(i.classification == "clean" for i in insps):
            print(f"  - {src_jar.name}: already clean, skipping")
            continue
        dst_jar = out_dir / src_jar.name
        try:
            report = unpatch_jar(src_jar, dst_jar)
            _zipalign_jar(dst_jar, zipalign_bin)
            _verify_with_dexdump(dst_jar, dexdump_bin)
        except (ValueError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        reports.append(report)
        processed_jars.append(dst_jar)

    if not processed_jars:
        print("Nothing to package.")
        return 0

    with tempfile.TemporaryDirectory() as td:
        _package_module_zip(Path(td), out_zip, profile, processed_jars)

    print("\nSummary:")
    for rep in reports:
        print(
            f"  {rep.jar_name}: {len(rep.patched_hooks)} hook(s) neutralized, "
            f"dropped_dex={list(rep.dropped_dex) or 'none'}, "
            f"mixed_dex={list(rep.mixed_dex) or 'none'}"
        )
        if rep.mixed_dex:
            print(
                f"    Note: {rep.jar_name} shares {list(rep.mixed_dex)} with ROM classes, "
                "so those DEX files were retained with 0 remaining Kaorios calls."
            )

    print(f"\nOutput directory: {out_dir}")
    print(f"Flashable ZIP:    {out_zip}")
    return 0


def run() -> int:
    """Entry point with top-level error reporting, shared by the CLI and the kaorios-unpatch launcher."""
    try:
        return main()
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
