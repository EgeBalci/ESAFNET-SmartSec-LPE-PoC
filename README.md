# FileLock.sys Local Privilege Escalation (ESAFENET SmartSec)

Standard user to SYSTEM local privilege escalation in the `FileLock.sys` kernel
driver shipped with ESAFENET "SmartSec" (file name `FileLock.sys`, internal
version `V1.0.240`, vendor Beijing Esafenet / ESAFENET S&T CO.,LTD).

The driver exposes a file-system mini-filter communication port that any
non-privileged user can open and drive. Through it, the driver performs
file copy, file rename/move, and process termination as kernel-mode `Zw*`
operations with access checks bypassed. A local attacker uses the file-copy
and file-rename primitives to plant code that a SYSTEM context later executes,
yielding a full user-to-SYSTEM boundary crossing.

- **Component:** `FileLock.sys`, PE32+/AMD64, subsystem Native, Authenticode
  signed by the vendor.
- **SHA-256:** `3f4c8f8ddcf2838071ff38099dac9af81935d88b7d62d94b1628b81626b8a353`
  (586,232 bytes).
- **Class:** Local privilege escalation (CWE-284, CWE-250, CWE-269, CWE-287).
- **Access required:** Local, standard user, medium integrity. No special
  privileges.
- **Impact:** Arbitrary code execution as `NT AUTHORITY\SYSTEM`; arbitrary
  kernel-context file read/write/delete; termination of arbitrary processes
  including security services.

> This repository is security research for defensive and disclosure purposes.
> The PoC is intended only for an isolated lab VM against a driver you control.
> Do not run it on systems you are not authorized to test.

## Root cause

The vulnerability is not a single bug but an unauthenticated, unauthorized
kernel interface. Four weaknesses combine (see
[`analysis/driver-security-report.md`](analysis/driver-security-report.md),
findings F1-F4):

1. **No access control on the port (F4).** The mini-filter port
   `\eFileLockPort` is created with a **NULL DACL**
   (`RtlSetDaclSecurityDescriptor(sd, TRUE, NULL, FALSE)`), so every user can
   connect. The connect callback always returns `STATUS_SUCCESS`; there is no
   token, SID, privilege, integrity, or image-signature check anywhere on the
   path.

2. **A defeatable "authentication" gate (F4).** Gated commands check a global
   "related PID" value. An attacker takes the gate over with command `0x0a`
   (`StartRelate`), which accepts a caller-supplied PID when a 4-byte
   "password" matches a **fixed arithmetic function of the PID** with no
   secret input. The function was recovered from the driver and verified
   against emulation, so any caller can compute it. Several high-value
   commands are also on an explicit **bypass list** and need no gate at all.

3. **Privileged file operations with access checks bypassed (F1, F2).** The
   gated/bypassed commands call `ZwCreateFile` / `ZwReadFile` / `ZwWriteFile`
   / `ZwSetInformationFile` from kernel mode with object attributes
   `OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE` and **without**
   `OBJ_FORCE_ACCESS_CHECK` and without impersonating the caller. Running with
   previous mode KernelMode, the I/O manager and file system skip the DACL
   check, so a standard user reaches any path the kernel can open.

4. **Privileged process termination (F3).** Command `0x16` opens an
   attacker-chosen PID with `PROCESS_TERMINATE` from kernel mode and
   terminates it, past the DACL, guarded only by a small name-based deny list
   that does not cover security software.

## The primitives

All reachable by a standard user over `\eFileLockPort`:

| Port command | Primitive | Report finding |
|---|---|---|
| `0x3a` | Kernel-context file **copy** (and optional source delete) between caller-chosen paths | [F1](analysis/driver-security-report.md) (CRITICAL) |
| `0x54` | Kernel-context file **rename/move** of a protected file, no gate | [F2](analysis/driver-security-report.md) (HIGH) |
| `0x16` | **Terminate** an arbitrary process by PID | [F3](analysis/driver-security-report.md) (HIGH) |
| `0x0a` / `0x0b` | **Take over / clear** the trusted-PID gate using the computable password | [F4](analysis/driver-security-report.md) (HIGH) |

Because the copy destination inherits the DACL of the directory it lands in,
the copy primitive also reads otherwise-unreadable files by copying them to a
user-writable location.

## From primitive to SYSTEM

The copy and rename primitives let a standard user replace a file that a
SYSTEM context executes, then trigger that execution. The PoC demonstrates
this by vacating a legitimate image with the kernel rename (works even while
the image is mapped, since the driver opens it with `DELETE` from kernel
mode), copying a payload into the vacated path with the kernel copy, and
letting the system launch the replaced image as SYSTEM. The payload writes a
proof file recording its token SID (`S-1-5-18`) and opens a SYSTEM shell on
the interactive console, then restores the original file.

The exact launch trigger and cleanup are described in
[`analysis/poc/lpe/README.md`](analysis/poc/lpe/README.md).

## Repository layout

```
analysis/
  driver-security-report.md   Full static security assessment (findings F1-F8)
  ioctl-inventory.csv         Port commands and \VFSFileLock IOCTLs
  evidence/                   Key-function notes and the commands used
  poc/
    filelock_copy_poc.c/.exe  Minimal PoC: the F1 kernel file-copy primitive
    lpe/                      Full standard-user -> SYSTEM LPE chain + payload
README.md                     This file
```

- **Minimal primitive PoC** ([`analysis/poc/filelock_copy_poc.c`](analysis/poc/filelock_copy_poc.c)):
  connects to the port, optionally takes the gate, and performs one kernel
  file copy into a protected path to prove the access-check bypass. Sends no
  kill, delete, or rename.
- **Full LPE chain** ([`analysis/poc/lpe/`](analysis/poc/lpe)): orchestrator
  plus SYSTEM payload that chains the primitives into code execution as
  SYSTEM. Lab-only; self-healing where possible. See its own README for build,
  prerequisites, usage, and cleanup.

## Affected / fixed

- **Affected:** `FileLock.sys` V1.0.240 (hash above). Other versions were not
  examined.
- **Fixed:** No fixed version is known to this research.

