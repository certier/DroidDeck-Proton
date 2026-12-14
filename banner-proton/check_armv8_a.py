#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Audit native AArch64 Proton binaries for instructions unsupported by the ARMv8.0 runtime."""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

# LSE atomic operations, including acquire/release and byte/halfword forms.
LSE = re.compile(
    r"^(?:cas(?:p)?|swp|ld(?:add|clr|eor|set|smax|smin|umax|umin)|"
    r"st(?:add|clr|eor|set|smax|smin|umax|umin))(?:a|al|l)?(?:b|h)?$",
    re.IGNORECASE,
)
# RCpc acquire loads introduced after the ARMv8.0 baseline.
RCPC = re.compile(r"^(?:ldapr|ldapur)(?:b|h|sb|sh)?$", re.IGNORECASE)
INSTRUCTION = re.compile(
    r"^\s*[0-9a-f]+:\s+(?:(?:[0-9a-f]{2,8})\s+)+([a-z][a-z0-9.]*)\b",
    re.IGNORECASE,
)
ARM64_PE_MACHINES = {0xAA64, 0xA641, 0xA64E}
EM_AARCH64 = 183


def forbidden_mnemonic(mnemonic: str, allow_lse: bool = False) -> bool:
    # DroidDeck's LSE-Emu runtime can trap and emulate LSE atomics on ARMv8.0.
    # RCpc is not covered by that emulator and remains forbidden.
    if allow_lse and LSE.fullmatch(mnemonic):
        return False
    return bool(LSE.fullmatch(mnemonic) or RCPC.fullmatch(mnemonic))


def parse_disassembly(disassembly: str, allow_lse: bool = False) -> list[tuple[int, str]]:
    found = []
    for number, line in enumerate(disassembly.splitlines(), 1):
        match = INSTRUCTION.match(line)
        if match and forbidden_mnemonic(match.group(1), allow_lse=allow_lse):
            found.append((number, match.group(1).lower()))
    return found


def is_aarch64_binary(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            header = stream.read(64)
            if header.startswith(b"\x7fELF") and len(header) >= 20:
                endian = "little" if header[5] == 1 else "big" if header[5] == 2 else None
                return endian is not None and int.from_bytes(header[18:20], endian) == EM_AARCH64
            if header.startswith(b"MZ") and len(header) >= 64:
                pe_offset = int.from_bytes(header[0x3C:0x40], "little")
                stream.seek(pe_offset)
                pe = stream.read(6)
                return pe[:4] == b"PE\0\0" and int.from_bytes(pe[4:6], "little") in ARM64_PE_MACHINES
    except OSError:
        return False
    return False


def modules_from(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for supplied in paths:
        if not supplied.exists():
            raise FileNotFoundError(f"input does not exist: {supplied}")
        candidates = supplied.rglob("*") if supplied.is_dir() else [supplied]
        for candidate in candidates:
            if not candidate.is_file() or not is_aarch64_binary(candidate):
                continue
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(candidate)
    if not found:
        raise ValueError("no AArch64 ELF/PE binaries found")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objdump", default="llvm-objdump")
    parser.add_argument(
        "--allow-lse", action="store_true",
        help="allow LSE atomics handled by DroidDeck's LSE-Emu runtime; RCpc remains forbidden",
    )
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args(argv)

    try:
        modules = modules_from(args.paths)
        failures: list[tuple[Path, int, str]] = []
        for module in modules:
            result = subprocess.run(
                [args.objdump, "-d", str(module)],
                check=False, capture_output=True, text=True,
            )
            if result.returncode:
                raise RuntimeError(f"{args.objdump} failed for {module}: {result.stderr.strip()}")
            failures.extend((module, line, mnemonic)
                            for line, mnemonic in parse_disassembly(result.stdout, allow_lse=args.allow_lse))
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as error:
        print(f"armv8.0-audit: error: {error}", file=sys.stderr)
        return 2

    if failures:
        for module, line, mnemonic in failures:
            print(f"{module}: disassembly line {line}: forbidden {mnemonic}")
        print(f"armv8.0-audit: FAIL ({len(failures)} post-v8.0 instruction(s))", file=sys.stderr)
        return 1

    if args.allow_lse:
        print(f"armv8.0-audit: PASS ({len(modules)} AArch64 ELF/PE binaries; no RCpc instructions; LSE permitted via LSE-Emu)")
    else:
        print(f"armv8.0-audit: PASS ({len(modules)} AArch64 ELF/PE binaries; no LSE/RCpc instructions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
