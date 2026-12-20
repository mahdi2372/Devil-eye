"""Compile optional DevilsEyeNative.dll on Windows (MSVC cl.exe or MinGW g++).

Pure-Python fallbacks always exist if compilation is skipped or unavailable.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_CPP = ROOT / "native" / "devils_eye_native.cpp"
OUT_DIR = ROOT / "src" / "devils_eye" / "native"
OUT_DLL = OUT_DIR / "DevilsEyeNative.dll"


def main() -> int:
    if sys.platform != "win32":
        print("Non-Windows host: skipping DevilsEyeNative.dll build (pure-Python fallback active).")
        return 0
    if not SRC_CPP.is_file():
        print(f"Missing C++ source: {SRC_CPP}")
        return 1
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    cl = shutil.which("cl")
    if cl:
        cmd = [
            cl, "/nologo", "/O2", "/LD", "/MT", "/EHsc",
            str(SRC_CPP), f"/Fe:{OUT_DLL}", "advapi32.lib", "psapi.lib", "wintrust.lib", "crypt32.lib",
        ]
        print("Compiling DevilsEyeNative.dll via MSVC cl.exe...")
        rc = subprocess.call(cmd, cwd=str(OUT_DIR))
        if rc == 0 and OUT_DLL.is_file():
            print(f"Built {OUT_DLL} ({OUT_DLL.stat().st_size} bytes)")
            return 0

    gpp = shutil.which("g++")
    if gpp:
        cmd = [
            gpp, "-O2", "-shared", "-static", "-o", str(OUT_DLL),
            str(SRC_CPP), "-ladvapi32", "-lpsapi", "-lwintrust", "-lcrypt32",
        ]
        print("Compiling DevilsEyeNative.dll via g++...")
        rc = subprocess.call(cmd, cwd=str(ROOT))
        if rc == 0 and OUT_DLL.is_file():
            print(f"Built {OUT_DLL} ({OUT_DLL.stat().st_size} bytes)")
            return 0

    print("WARNING: neither cl.exe nor g++ found; continuing with pure-Python fallback.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
