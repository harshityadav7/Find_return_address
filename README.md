# find_ret_addr.py

A lightweight utility for locating **MIPS JAL call sites** and calculating their corresponding **return addresses** inside ELF binaries.

Useful during:

* AFL++ QEMU persistent-mode setup
* Firmware reverse engineering
* Embedded binary analysis
* MIPS vulnerability research
* Static call-flow inspection

---

## Features

* Works with stripped MIPS ELF binaries
* Finds all direct `jal` calls to a target function
* Calculates:

  * call site address
  * return address (`jal + delay slot`)
* Supports:

  * raw function addresses
  * symbol-name resolution (non-stripped binaries)
* Compatible with Python 3.6+

---

## Requirements

Install Capstone:

```bash
pip install capstone
```

---

# Usage

## Using a Raw Function Address

Most firmware binaries are stripped, so this is the recommended method.

```bash
python3 find_ret_addr.py \
    --binary ./usr/sbin/uhttpd \
    --target-addr 0x00403884
```

Short form:

```bash
python3 find_ret_addr.py \
    -b ./usr/sbin/uhttpd \
    -a 0x00403884
```

---

## Using a Function Name

Works only if symbols are present in the ELF.

```bash
python3 find_ret_addr.py \
    --binary ./test_binary \
    --func-name target_function
```

---

# Example Output

```text
[+] Target function: 0x00403884

[+] Scanning for JAL calls...

--------------------------------------------------
CALL SITE : 0x00404510
RET ADDR  : 0x00404518
--------------------------------------------------

0x00404508:  addiu    sp, sp, -0x40
0x0040450c:  sw       ra, 0x3c(sp)
0x00404510:  jal      0x403884          <<< JAL
0x00404514:  move     a0, s0
0x00404518:  lw       ra, 0x3c(sp)      <<< RET
```

---

# Why Return Address Matters

In MIPS:

```asm
jal target
delay_slot_instruction
```

Execution returns **after** the delay slot:

```asm
jal target
nop
<return address here>
```

Therefore:

```text
RET = JAL_ADDRESS + 8
```

This is especially useful when configuring:

* AFL++ QEMU persistent mode
* Function-loop fuzzing
* Emulation-based instrumentation

---

# Notes

* Designed primarily for **MIPS32**
* Supports:

  * Big-endian MIPS
  * Little-endian MIPS (`--little-endian`)
* Detects direct `jal` calls only
* Indirect `jalr` calls are not currently handled

---

# Example Use Cases

* Finding AFL persistent loop return addresses
* Inspecting firmware HTTP handlers
* Reverse engineering embedded web servers
* Mapping call flows inside stripped binaries
* Static analysis of router firmware

---


