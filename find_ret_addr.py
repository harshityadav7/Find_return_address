#!/usr/bin/env python3
"""
find_ret_addr.py

Generic MIPS ELF call-site finder.

This script:
- Accepts a binary path via flag
- Accepts either:
    --func-name  (symbol name)
    --target-addr (raw virtual address)
- Finds all direct JAL calls to the target function
- Prints the return address (JAL + delay slot)

Compatible with Python 3.6+

Requirements:
    pip install capstone

Examples:
    python3 find_ret_addr.py \
        --binary ./usr/sbin/uhttpd \
        --func-name FUN_00403884

    python3 find_ret_addr.py \
        --binary ./usr/sbin/uhttpd \
        --target-addr 0x00403884
"""

import argparse
import re
import struct
import subprocess
import sys

try:
    from capstone import *
except ImportError:
    print("[-] Install capstone first:")
    print("    pip install capstone")
    sys.exit(1)


# ============================================================
# Argument parsing
# ============================================================

def parse_args():
    parser = argparse.ArgumentParser(
        description="Find return addresses for calls to a target function."
    )

    parser.add_argument(
        "--binary",
        "-b",
        required=True,
        help="Path to ELF binary"
    )

    group = parser.add_mutually_exclusive_group(required=True)

    group.add_argument(
        "--func-name",
        "-n",
        help="Function name to resolve from ELF symbols"
    )

    group.add_argument(
        "--target-addr",
        "-a",
        help="Raw target function address (example: 0x403884)"
    )

    parser.add_argument(
        "--little-endian",
        action="store_true",
        help="Treat binary as little-endian MIPS"
    )

    return parser.parse_args()


# ============================================================
# ELF parsing
# ============================================================

def find_load_segments(data, big_endian=True):
    """
    Parse ELF PT_LOAD segments.
    """

    if data[:4] != b'\x7fELF':
        print("[-] Not an ELF file")
        sys.exit(1)

    endian = ">" if big_endian else "<"

    e_phoff = struct.unpack_from(endian + 'I', data, 0x1c)[0]
    e_phentsize = struct.unpack_from(endian + 'H', data, 0x2a)[0]
    e_phnum = struct.unpack_from(endian + 'H', data, 0x2c)[0]

    segments = []

    for i in range(e_phnum):
        off = e_phoff + (i * e_phentsize)

        p_type = struct.unpack_from(endian + 'I', data, off)[0]
        p_offset = struct.unpack_from(endian + 'I', data, off + 4)[0]
        p_vaddr = struct.unpack_from(endian + 'I', data, off + 8)[0]
        p_filesz = struct.unpack_from(endian + 'I', data, off + 16)[0]

        # PT_LOAD
        if p_type == 1:
            segments.append((p_offset, p_vaddr, p_filesz))

    return segments


# ============================================================
# Symbol resolution
# ============================================================

def resolve_symbol_addr(binary_path, symbol_name):
    """
    Resolve symbol using readelf.
    Compatible with Python 3.6.
    """

    try:
        out = subprocess.check_output(
            ["readelf", "-Ws", binary_path],
            stderr=subprocess.DEVNULL
        ).decode()

    except FileNotFoundError:
        print("[-] readelf not found")
        sys.exit(1)

    except subprocess.CalledProcessError:
        print("[-] Failed to run readelf")
        sys.exit(1)

    #
    # Example readelf line:
    #
    # 123: 00403884    84 FUNC    GLOBAL DEFAULT   13 FUN_00403884
    #

    pattern = re.compile(
        r'^\s*\d+:\s*([0-9a-fA-F]+)\s+\d+\s+FUNC\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$'
    )

    for line in out.splitlines():
        m = pattern.match(line)

        if m:
            addr = int(m.group(1), 16)
            name = m.group(2)

            if name == symbol_name:
                return addr

    print("[-] Symbol not found:", symbol_name)
    sys.exit(1)


# ============================================================
# Main
# ============================================================

def main():

    args = parse_args()

    with open(args.binary, "rb") as f:
        data = f.read()

    big_endian = not args.little_endian

    # --------------------------------------------------------
    # Resolve target address
    # --------------------------------------------------------

    if args.func_name:
        target_addr = resolve_symbol_addr(
            args.binary,
            args.func_name
        )
    else:
        target_addr = int(args.target_addr, 16)

    print("[+] Target function: 0x%08x" % target_addr)

    # --------------------------------------------------------
    # Parse ELF
    # --------------------------------------------------------

    segments = find_load_segments(
        data,
        big_endian=big_endian
    )

    print("[+] Found %d LOAD segment(s)" % len(segments))

    for seg in segments:
        print(
            "    file_off=0x%08x  vaddr=0x%08x  size=0x%08x"
            % seg
        )

    # --------------------------------------------------------
    # Use first LOAD segment as code region
    # --------------------------------------------------------

    exec_seg = segments[0]

    file_off, vaddr_base, size = exec_seg

    code = data[file_off:file_off + size]

    # --------------------------------------------------------
    # Configure Capstone
    # --------------------------------------------------------

    mode = CS_MODE_MIPS32

    if args.little_endian:
        mode |= CS_MODE_LITTLE_ENDIAN
    else:
        mode |= CS_MODE_BIG_ENDIAN

    md = Cs(CS_ARCH_MIPS, mode)

    print("\n[+] Scanning for JAL calls...\n")

    insns = list(md.disasm(code, vaddr_base))

    call_sites = []

    # --------------------------------------------------------
    # Scan instructions
    # --------------------------------------------------------

    for i, insn in enumerate(insns):

        if insn.mnemonic != "jal":
            continue

        try:
            target = int(insn.op_str, 16)
        except:
            continue

        if target != target_addr:
            continue

        #
        # MIPS:
        #
        #   jal target
        #   delay_slot
        #
        # Return address lands AFTER delay slot:
        #
        #   jal addr
        #   delay
        #   RET HERE
        #

        ret_addr = insn.address + 8

        call_sites.append((insn.address, ret_addr))

        # ----------------------------------------------------
        # Print context
        # ----------------------------------------------------

        start = max(0, i - 2)
        end = min(len(insns), i + 4)

        print("--------------------------------------------------")
        print("CALL SITE : 0x%08x" % insn.address)
        print("RET ADDR  : 0x%08x" % ret_addr)
        print("--------------------------------------------------")

        for ctx in insns[start:end]:

            marker = ""

            if ctx.address == insn.address:
                marker = " <<< JAL"

            elif ctx.address == ret_addr:
                marker = " <<< RET"

            print(
                "0x%08x:  %-8s %-20s %s"
                % (
                    ctx.address,
                    ctx.mnemonic,
                    ctx.op_str,
                    marker
                )
            )

        print()

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    if not call_sites:
        print("[-] No call sites found")
        print()
        print("Possible causes:")
        print("  - Wrong target address")
        print("  - Indirect call via jalr")
        print("  - Wrong endianness")
        print("  - Binary stripped / relocated")
        return

    print("==================================================")
    print("[+] Found %d call site(s)" % len(call_sites))
    print("==================================================")

    for call, ret in call_sites:
        print(
            "CALL: 0x%08x    RET: 0x%08x"
            % (call, ret)
        )


if __name__ == "__main__":
    main()
