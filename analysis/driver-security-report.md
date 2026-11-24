# Windows Driver Security Assessment

## Executive summary
- **Driver:** `FileLock.sys` (internal name FileLock.sys, "Windows x64 Driver for SmartSec", ESAFENET S&T CO.,LTD, version V1.0.240). PDB: `d:\drv-project\00.code\trunk\FileLock\bin\fre\amd64\FilelockW764.pdb` (vendor build artifact embedded in the binary).
- **SHA-256:** `3f4c8f8ddcf2838071ff38099dac9af81935d88b7d62d94b1628b81626b8a353` (586,232 bytes)
- **Architecture:** PE32+, AMD64, subsystem Native. Hybrid file-system mini-filter (FltMgr) plus a legacy file-system driver object (`\Driver\vmfilelock`, created with `IoCreateDriver`), plus WFP callouts (fwpkclnt) and process/image notify routines.
- **Signer:** Embedded Authenticode chain: EV code-signing certificate for 北京亿赛通科技发展有限责任公司 (Beijing Esafenet), issued by GlobalSign GCC R45 EV CodeSigning CA 2020, cross-chained to Microsoft Code Verification Root. Chain extracted with openssl; cryptographic signature and revocation status were **not** verified (no Authenticode verifier available locally).
- **Overall risk:** **Critical.** Any standard user can connect to the mini-filter port `\eFileLockPort` (NULL DACL, no client authentication). Through it, the user can make the driver copy any file to any path, delete or move protected files, and terminate arbitrary processes. All of these run as kernel-mode `Zw*` calls with access checks bypassed. The only caller gate is a PID check, and any caller can take it over because the "password" is a fixed arithmetic function of the PID.
- **Assessment limitations:** Static analysis only; the driver was not loaded and no message was sent. Behavior of the Windows I/O manager and object manager (access-check bypass for kernel-mode `Zw*` calls, rename target checks, PPL handling) is stated from platform knowledge and marked where it affects severity. The legacy `\VFSFileLock` create path (`fcn.003f2f30`, about 15 KB) and the policy parser were not fully analyzed. Linker timestamp 2026-09-23 09:06:28 UTC may be forged.

## Attack-surface summary
| Surface | Evidence | Reachability | Risk |
|---|---|---|---|
| Mini-filter port `\eFileLockPort` | `fcn.00039830`: NULL DACL via `RtlSetDaclSecurityDescriptor(sd, TRUE, NULL, FALSE)`; ConnectNotify `0x3eddd0` accepts all; MessageNotify `0x3ebc10` (93-way switch) | Confirmed low-privilege (standard user, medium integrity) | Critical |
| Legacy FS control device `\VFSFileLock` | `0x4c5e8`: `IoCreateDevice(..., "\VFSFileLock", FILE_DEVICE_DISK_FILE_SYSTEM, Characteristics=0, Exclusive=FALSE)`; DEVICE_CONTROL `0x3fac10` | Unknown (default SD; no `FILE_DEVICE_SECURE_OPEN`; create path not fully resolved) | Medium (pending) |
| `\Device\EstRegMon` | `0x3ff2e2`: `IoCreateDevice(type 0x22)`; dispatch routines at 0x5dbf0..0x5d904 installed into an existing driver's extension | Not analyzed in depth (no IOCTL dispatcher identified) | Unknown |
| Notify routines / WFP callouts | `PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`, `FwpsCalloutRegister0` | Kernel-only triggers | Not assessed |

## Device and access-control analysis
### Device objects and interfaces
- `\eFileLockPort`: FltMgr communication port, `MaxConnections = 5`, created at `0x398f4`.
- `\VFSFileLock`: created in the root of the object namespace (not under `\Device`), type `FILE_DEVICE_DISK_FILE_SYSTEM` (8), registered with `IoRegisterFileSystem`. Reachable from Win32 as `\\?\GLOBALROOT\VFSFileLock`. The unload routine deletes `\DosDevices\vmfilelock`, but this build never creates that link (`IoCreateSymbolicLink` is not imported).
- `\Device\EstRegMon`: type 0x22, created only if not already present.

### Security descriptors
- Port: absolute SD with **NULL DACL** (grants all access to everyone). No `FltBuildDefaultSecurityDescriptor`, no SDDL.
- `\VFSFileLock`: plain `IoCreateDevice` with no security descriptor, so the I/O manager default for file-system device types applies. `Characteristics = 0`, so `FILE_DEVICE_SECURE_OPEN` is absent and opens with a trailing name may skip the device ACL.
- No `IoCreateDeviceSecure` or INF security was found.

### Create/open authorization
- Port ConnectNotify (`0x3eddd0`) always returns `STATUS_SUCCESS`. If the 4-byte connection context equals `0x00545345` ("EST"), the client is recorded as the service port (global `0x7fa58`) used for kernel-to-user `FltSendMessage`. This is a copyable constant, not authentication.
- MessageNotify (`0x3ebc10`) applies a PID gate to commands that are **not** on a bypass list:
  - Bypass list (no gate at all): `0x0a, 0x0b, 0x0c, 0x1e, 0x1f, 0x20, 0x31, 0x34, 0x35, 0x36, 0x53, 0x54, 0x55, 0x56`.
  - Gate (mode `0x3a05ec == 0`): if `g_RelateProcessPid (0x3a2300) != 0` and differs from the caller PID, the call returns `STATUS_INVALID_PARAMETER`. If it is 0, every command is allowed.
  - Gate (mode `0x3a05ec != 0`): uses a per-process context (`fcn.00017cb0`). The call is **allowed** when no context exists, when `ctx->RelatedPid == 0`, or when it equals the caller PID.
  - Cmd `0x0a` (`StartRelate`, on the bypass list) sets `g_RelateProcessPid` to an **arbitrary caller-supplied PID** when `in[0xc] == F(in[8])`. `F` is a fixed arithmetic function (`fcn.0003d720`, 0x3d773..0x3d8c9) with no secret input. Verified by ESIL emulation against an independent reimplementation for five PIDs.
  - Cmd `0x0b` (`StopRelate`) clears the gate when called by the current related PID.
- No token, SID, privilege, integrity, or signature check exists anywhere on the port path.

### Reachability conclusion
- `\eFileLockPort`: **Confirmed low-privilege.** Any standard user can connect. Every command is reachable either directly (bypass list) or after cmd `0x0a`. Low-integrity and AppContainer callers were not assessed: an object with no explicit label gets an implicit medium label.
- `\VFSFileLock`: **Unknown.** Needs resolution of `fcn.003f2f30` behavior for opens of the control device.

## Dispatch map
| Major function / callback | Address | Purpose |
|---|---:|---|
| FltMgr ConnectNotify | 0x3eddd0 | Accept all clients; record "EST" client as service port |
| FltMgr DisconnectNotify | 0x3ede10 | Clear service port, close client port |
| FltMgr MessageNotify | 0x3ebc10 | Command dispatcher (switch at 0x3ebdd7, table 0x3edc50, cases 0x00..0x5c) |
| vmfilelock IRP_MJ_CREATE | 0x3f2e10 | FS create (common create 0x3f2f30) |
| vmfilelock IRP_MJ_CLOSE | 0x3f04a0 | |
| vmfilelock IRP_MJ_READ / WRITE | 0x59e10 / 0x4d8d0 | |
| vmfilelock IRP_MJ_QUERY/SET_INFORMATION | 0x3f6a30 / 0x3f6b20 | |
| vmfilelock IRP_MJ_DEVICE_CONTROL | 0x3fac10 -> 0x3facb0 | IOCTLs 0x140410, 0x140414, 0x222000, 0x222004, 0x222008 |
| vmfilelock IRP_MJ_INTERNAL_DEVICE_CONTROL | 0x4cfd0 | Default handler |
| vmfilelock IRP_MJ_CLEANUP | 0x55130 | |
| vmfilelock others | see `evidence/key-functions.md` | Fast I/O table at 0x1a1510 |

## IOCTL inventory
`ioctl-inventory.csv` has 88 rows: the 83 non-default port commands and 5 `\VFSFileLock` IOCTLs. Port commands 0x10..0x15, 0x3d..0x3f, and 0x43 fall to the default case. A depth-6 call-graph sweep from every case handler found dangerous kernel APIs reachable only from `0x05`, `0x06`, `0x0a`/`0x0b` (process lookups), `0x16`, `0x3a`, `0x51`, and `0x54`. `KeBugCheckEx` reachability is the /GS failure path (`fcn.0005de50`) and was discarded.

High-risk handlers:
- **cmd 0x3a** `0x3ed1e0`: kernel file copy (and optional delete of the source) between caller-chosen paths.
- **cmd 0x54** `0x3ed27d`: kernel file rename with ReplaceIfExists; also an unbounded copy into a paged pool entry. On the bypass list.
- **cmd 0x16** `0x3ed02a`: kernel process termination by caller-chosen PID.
- **cmd 0x0a** `0x3ec1a3`: takeover of the trusted-PID gate. On the bypass list.
- **IOCTL 0x222008** (`\VFSFileLock`): dereferences a caller-supplied kernel pointer (reachability unknown).

## Findings

### [CRITICAL] F1: Arbitrary file copy and move in kernel context via `\eFileLockPort` cmd 0x3a
- **Confidence:** High (static chain fully traced). Not dynamically verified.
- **CWE:** CWE-284 Improper Access Control; CWE-250 Execution with Unnecessary Privileges; CWE-269 Improper Privilege Management
- **Affected IOCTL:** port command `0x3a`
- **Handler:** case `0x3ed1e0` -> `fcn.00012e90` (copy) -> `fcn.000121e0` / `fcn.00012480` / `fcn.00012300`; optional `fcn.00011cd0` (delete source)
- **Reachability:** Confirmed low-privilege. NULL-DACL port. The command is PID-gated, but any caller can open the gate with cmd `0x0a` (F4), and the gate is open whenever no service has registered.
- **Attacker-controlled input:** `in+0x008` source NT path (`wchar[0x400]`), `in+0x808` destination NT path (`wchar[0x400]`), `in+0x1008` delete-source flag.
- **Privileged sink:** `ZwCreateFile` with `OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE` (0x240), no `OBJ_FORCE_ACCESS_CHECK`:
  - source: `GENERIC_READ|SYNCHRONIZE`, `FILE_OPEN`, then `ZwReadFile`
  - destination: `GENERIC_WRITE|SYNCHRONIZE`, `FILE_OPEN_IF`, then `ZwWriteFile` at increasing offsets (no truncation)
  - delete: `DELETE`, clears read-only via `FileBasicInformation`, then `FileDispositionInformation`
  
  The calls run in the caller's thread with previous mode KernelMode, so the I/O manager and file system skip DACL checks.
- **Impact:** A standard user can create or overwrite any file the kernel can open, including under `%SystemRoot%\System32` and `Program Files`. They can read any non-exclusively-locked file by copying it to a user-writable location, where the new file inherits that directory's DACL. They can delete protected files. This crosses the user-to-SYSTEM boundary: planting or replacing binaries and DLLs loaded by SYSTEM services gives code execution as SYSTEM.
- **Evidence:** `0x3ed1e0` (size check `InputBufferLength >= 0x1004`), `0x3ed20c`/`0x3ed227` (copy 0x800 bytes of each path to stack), `0x3ed239` (`fcn.00012e90`), `0x3ed242` (flag test), `0x3ed251` (`fcn.00011cd0`). Write open at `0x123b9` (`edx=0x40100000`, disposition 3, attrs 0x240); read open at `0x12539` (`edx=0x80100000`, disposition 1); delete at `0x11d6d`/`0x11ed5`.
- **Missing or ineffective controls:** NULL port DACL; no caller identity or privilege check; PID gate defeatable (F4); no path allowlist; no `OBJ_FORCE_ACCESS_CHECK` and no impersonation-based check.
- **Limitations:** Files held open without share access (for example, live registry hives) fail with sharing violations. Writes do not truncate, so overwriting a longer file leaves trailing bytes. Copy size is taken from `FileStandardInformation`.
- **Remediation:** Remove this capability from the user-reachable port, or perform it on behalf of the caller with `OBJ_FORCE_ACCESS_CHECK` / `IO_FORCE_ACCESS_CHECK` while impersonating the client. Restrict the port DACL to SYSTEM and the service SID. Authenticate the client by signed image or protected-service identity, not by PID.

#### Call chain
```text
FilterConnectCommunicationPort("\eFileLockPort")  [NULL DACL, ConnectNotify always succeeds]
  -> FilterSendMessage(in, len >= 0x100c)
  -> MessageNotify 0x3ebc10: len >= 8, ProbeForRead, cmd = in[0] = 0x3a
  -> PID gate (passes if g_RelateProcessPid == 0, or after cmd 0x0a sets it to caller PID)
  -> case 0x3a (0x3ed1e0): len >= 0x1004; memcpy 0x800 bytes of in+8 and in+0x808 to stack
  -> KCopyFile(src, dst) 0x12e90
       -> KGetFileSize(src): ZwCreateFile(0x100080, attrs 0x240, FILE_OPEN)
       -> loop: KReadFileAt(src) ZwCreateFile(GENERIC_READ, attrs 0x240, FILE_OPEN) + ZwReadFile
                KWriteFileAt(dst) ZwCreateFile(GENERIC_WRITE, attrs 0x240, FILE_OPEN_IF) + ZwWriteFile
  -> if in[0x1008] != 0: KDeleteFile(src) ZwCreateFile(DELETE) + FileDispositionInformation
  => kernel-context file read/create/overwrite/delete for any path
```

#### Reconstructed logic
```c
case 0x3a:
    if (InputBufferLength < 0x1004) return STATUS_INVALID_PARAMETER;   // reads up to 0x100c
    WCHAR src[0x400], dst[0x400];
    memcpy(src, In + 0x008, 0x800);                                    // not NUL-terminated by driver
    memcpy(dst, In + 0x808, 0x800);
    if (!KCopyFile(src, dst)) return STATUS_UNSUCCESSFUL;
    if (*(ULONG*)(In + 0x1008)) KDeleteFile(src);
    return STATUS_SUCCESS;
// KWriteFileAt: InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE, NULL, NULL);
//               ZwCreateFile(&h, GENERIC_WRITE|SYNCHRONIZE, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
//                            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, FILE_OPEN_IF,
//                            FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE, NULL, 0);
```

### [HIGH] F2: Arbitrary protected-file move-out and delete via cmd 0x54, with no gate
- **Confidence:** Medium. The source-side bypass is confirmed statically. The target-side restriction depends on I/O manager rename behavior (see Limitations).
- **CWE:** CWE-284; CWE-250
- **Affected IOCTL:** port command `0x54` (on the gate bypass list)
- **Handler:** case `0x3ed27d` -> `fcn.00012a20` -> `fcn.00012900`
- **Reachability:** Confirmed low-privilege. No PID gate.
- **Attacker-controlled input:** `in+0x008` existing file, `in+0x808` new name, `in+0x1008` ReplaceIfExists (low byte).
- **Privileged sink:** `ZwCreateFile(existing, 0x130089 incl. DELETE, attrs 0x240, FILE_OPEN)` from kernel mode, then `ZwSetInformationFile(FileRenameInformation)`.
- **Impact:** The open of the existing file bypasses its DACL, so a standard user can rename or move any non-locked protected file. The rename target directory is, to our knowledge, opened by the I/O manager (`IopOpenLinkOrRenameTarget`) with a forced access check against the calling thread's token, which is the attacker's token here. If so, files can be moved **out** to user-writable directories but not **into** protected ones. The result is an arbitrary delete or relocation of protected files, a well-known stepping stone to elevation, and a reliable way to disable security products by removing their files.
- **Evidence:** `0x3ed27d` (`cmp r15d, 0x1004`), `0x3ed286..0x3ed299` (args `rcx=in+0x808`, `rdx=in+8`, `r8d=in[0x1008]`), `0x12abf` (`edx=0x130089`), `0x12acc` (`ZwCreateFile`), `0x129b7` (`ZwSetInformationFile` class 0xa).
- **Missing or ineffective controls:** Same as F1. The command is explicitly exempt from the PID gate.
- **Limitations:** Target-directory access-check behavior was not dynamically confirmed. If no check applies on the target, this is Critical, equivalent to F1. Cross-volume renames fail.
- **Remediation:** As in F1. Also drop `0x54` from the gate bypass list.

#### Call chain
```text
port connect -> FilterSendMessage(cmd=0x54, len >= 0x100c) -> 0x3ebc10 (bypass list, no gate)
  -> 0x3ed27d -> KRenameFile(newName=in+0x808, existing=in+8, replace=in[0x1008]) 0x12a20
     -> ZwCreateFile(existing, DELETE|..., attrs 0x240)        [no access check]
     -> KSetRename 0x12900 -> ZwSetInformationFile(FileRenameInformation)
```

### [HIGH] F3: Arbitrary process termination via cmd 0x16
- **Confidence:** High for non-protected processes. Medium for protected and PPL processes (platform behavior, not verified).
- **CWE:** CWE-284; CWE-269
- **Affected IOCTL:** port command `0x16`
- **Handler:** case `0x3ed02a` -> `fcn.0003e4d0` (deny-list) -> `fcn.0003f730` (kill)
- **Reachability:** Confirmed low-privilege, with gate bypass via F4.
- **Attacker-controlled input:** `in+0x8` PID (`InputBufferLength >= 12`).
- **Privileged sink:** `ZwOpenProcess(&h, PROCESS_TERMINATE, OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE, {pid, 0})` then `ZwTerminateProcess(h, 0)`, from kernel mode. On failure, two fallback function pointers (`0x3d0158`, `0x3d0150`) are tried.
- **Impact:** A standard user can terminate processes owned by other users and by SYSTEM, including security-software services. Kernel-mode handle acquisition normally bypasses both the DACL and the protected-process access restriction, so PPL anti-malware processes are likely also killable. This was not verified here and should be confirmed in a lab.
- **Evidence:** `0x3ed033` (`edi = in[8]`), `0x3ed03a` (deny check), `0x3ed055` (kill), `0x3f790`, `0x3f7d8`.
- **Missing or ineffective controls:** The only target restriction (`fcn.0003e4d0`) refuses PIDs that are in the driver's own tracking table **and** named CSRSS, SVCHOST, WINLOGON, LSASS, SERVICES, or SMSS. Everything else, including EDR/AV services and the vendor's own service, is accepted. No protected-process check and no caller privilege check.
- **Limitations:** PPL behavior not verified. Deny-list effectiveness depends on table population.
- **Remediation:** Remove the command, or require an authenticated caller plus `SeSinglePrivilegeCheck(SeDebugPrivilege, UserMode)`, open with `UserMode`/`OBJ_FORCE_ACCESS_CHECK`, and refuse protected processes (`PsIsProtectedProcess`/`PsIsProtectedProcessLight`).

### [HIGH] F4: Port authentication and authorization are ineffective (NULL DACL, magic constant, computable "password", bypass list)
- **Confidence:** High
- **CWE:** CWE-287 Improper Authentication; CWE-285 Improper Authorization; CWE-782 Exposed IOCTL with Insufficient Access Control
- **Affected IOCTL:** port creation; ConnectNotify; commands `0x0a`, `0x0b`; the gate in MessageNotify
- **Handler:** `0x39830`, `0x3eddd0`, `0x3ebc85..0x3ebdba`, `0x3d720`, `0x3db60`
- **Reachability:** Confirmed low-privilege
- **Attacker-controlled input:** connection context (4 bytes); `in+8` PID and `in+0xc` password for cmd `0x0a`
- **Privileged sink:** `g_RelateProcessPid` (0x3a2300) and the service-port global (0x7fa58)
- **Impact:** Any process can (a) connect, (b) register as the service endpoint by sending context "EST", (c) make itself (or any PID) the trusted related process, and (d) clear the gate. This unlocks every gated command (F1, F3) and lets an attacker displace the legitimate service.
- **Evidence:** NULL DACL at `0x39861`; ConnectNotify always returns 0 at `0x3eddf9`; password compare `0x3d8c9`, store `0x3d8dd`. ESIL-verified values: F(4)=0xed26c, F(1234)=0xecfea, F(5678)=0xefe6e, F(99999)=0xecfee, F(31337)=0xf9a68.
- **Missing or ineffective controls:** Obscured constants are not authorization. The gate is keyed on PID, which is reusable and attacker-chosen.
- **Remediation:** Build the port SD with `FltBuildDefaultSecurityDescriptor(FLT_PORT_ALL_ACCESS)` or an SDDL limited to SYSTEM and the service SID. In ConnectNotify, verify the client's token, for example SYSTEM, a specific service SID, or a protected-process signer. Store authorization per connection in the port cookie rather than in a global PID.

### [HIGH] F5: Paged pool overflow in rename helper (cmd 0x54)
- **Confidence:** Medium. Allocation size and copy are confirmed. Exploitability and crash behavior were not tested.
- **CWE:** CWE-787 Out-of-bounds Write; CWE-120
- **Affected IOCTL:** port command `0x54` (no gate)
- **Handler:** `fcn.00012900`
- **Reachability:** Confirmed low-privilege
- **Attacker-controlled input:** new-name string at `in+0x808`. Its length comes from `wcslen` on the raw user buffer, which is not bounded and not necessarily terminated within the message.
- **Privileged sink:** `memcpy(entry + 0x14, newName, 2*wcslen(newName))` (`0x1298e`) into an entry from the paged lookaside list at `0x7fb80` (initialized in DriverEntry as 0x440 bytes, tag "ENAM").
- **Impact:** Names longer than 534 WCHARs overflow the 0x440-byte paged-pool block with attacker-controlled data. At minimum this causes a bugcheck (DoS). It is a potential memory-corruption primitive.
- **Evidence:** `0x3ff8b5..0x3ff8db` (lookaside 0x7fbxx init, size 0x440), `0x1292b` (pop entry), `0x1297b..0x1298e` (wcslen + copy).
- **Remediation:** Bound the length by `min(field size, entry size - 0x14)`, require termination inside the captured buffer, and capture the message into kernel memory before use.

### [MEDIUM] F6: Dispatcher dereferences raw user buffers without exception handling; double fetch
- **Confidence:** Low. FltMgr's own exception handling around MessageNotify was not verified.
- **CWE:** CWE-822 Untrusted Pointer Dereference; CWE-367
- **Handler:** `0x3ebc10`. `ProbeForRead` covers the input range, but the function has no SEH scope. Handlers read `in` directly, repeatedly, and pass user pointers down (for example, cmd `0x54` passes `in+8`/`in+0x808` straight to `ZwCreateFile` path building and `wcslen`).
- **Impact:** A concurrent unmap or protection change may fault in kernel mode (DoS). Values can change between checks and use.
- **Remediation:** Wrap in `__try/__except` and copy the message into a kernel buffer once.

### [MEDIUM] F7: `\VFSFileLock` IOCTL 0x222008 dereferences a caller-supplied kernel pointer
- **Confidence:** Low (handle reachability unresolved)
- **CWE:** CWE-822
- **Affected IOCTL:** `0x00222008` (DeviceType 0x22, Function 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
- **Handler:** `0x3fadc6` -> `fcn.0005c1b0`
- **Reachability:** Unknown. Default SD, no `FILE_DEVICE_SECURE_OPEN`, create path `0x3f2f30` not resolved.
- **Attacker-controlled input:** `SystemBuffer[0]` (treated as `PDEVICE_OBJECT`), `[8]` pointer, `[0x10]`, `[0x11]` bytes. Exact `InputBufferLength == 0x18`.
- **Privileged sink:** `*(ULONG*)(ptr + 0x48)` read (`DEVICE_OBJECT.DeviceType`), then the pointer flows into device-creation and attach logic.
- **Impact:** If a user can open the device, arbitrary kernel pointer use, at least a bugcheck. This looks like a kernel-to-kernel interface (`fcn.00038100` builds it with `IoBuildDeviceIoControlRequest`).
- **Remediation:** Accept this IOCTL only as `IRP_MJ_INTERNAL_DEVICE_CONTROL`, or check `Irp->RequestorMode == KernelMode`. Create the device with `IoCreateDeviceSecure` and `FILE_DEVICE_SECURE_OPEN`.

### [LOW] F8: Off-by-8 length checks and unterminated strings
- **Confidence:** High
- **CWE:** CWE-125
- Cmds `0x3a` and `0x54` check `InputBufferLength >= 0x1004` but read a DWORD at `+0x1008`. Cmd `0x3a` copies 0x800 bytes into stack buffers and calls `RtlInitUnicodeString` without guaranteeing a terminator, so it can read past the buffer.
- **Remediation:** Check `>= sizeof(struct)` and force termination.

## Non-findings and effective mitigations
- `KeBugCheckEx` reachability from most cases is the /GS cookie failure path (`0x5de50`), not attacker-triggerable logic.
- Cmd `0x51` only toggles the driver's own log-to-file flag (Informational).
- Cmd `0x0b` can only clear the gate when issued by the current related PID. On its own it is not a bypass, but cmd `0x0a` is.
- The kill deny-list does protect the six named system processes when they are present in the driver's table. It does not cover security software.
- `\VFSFileLock` IOCTLs 0x140410/0x140414 return `STATUS_INVALID_PARAMETER` unconditionally.
- No physical-memory, MSR, port-I/O, or token-manipulation primitives were found reachable from the port (no such imports beyond MDL helpers used internally).

## Unresolved questions
1. Rename target directory access check for F2 (confirming it or not moves F2 between High and Critical).
2. PPL termination behavior for F3 on current Windows builds.
3. Whether a user-mode `CreateFile` on `\\?\GLOBALROOT\VFSFileLock` succeeds (`fcn.003f2f30`), which decides F7 reachability.
4. Whether FltMgr wraps MessageNotify in an exception handler (F6).
5. Semantics of gate mode `0x3a05ec` (only reads found; it is likely set through a policy or registry path).
6. Policy-upload commands (`0x05`, `0x06`, IOCTL `0x222000`): the parser `fcn.00018bb0` reaches registry and file APIs and was not fully audited.

## Remediation priorities
1. Restrict `\eFileLockPort` to SYSTEM and the service SID, and authenticate the client token in ConnectNotify (fixes reachability for F1 to F6).
2. Remove the file copy, delete, and rename (`0x3a`, `0x54`) and process-kill (`0x16`) commands from the user-reachable surface, or perform them with caller impersonation and `OBJ_FORCE_ACCESS_CHECK`/`IO_FORCE_ACCESS_CHECK`.
3. Replace the PID and password gate with per-connection authorization, and remove the gate bypass list.
4. Capture and bound all message input in kernel memory, wrap it in SEH, and fix the 0x440 lookaside overflow.
5. Secure `\VFSFileLock` (`IoCreateDeviceSecure`, `FILE_DEVICE_SECURE_OPEN`) and restrict IOCTL 0x222008 to kernel-mode requestors.
6. Add negative tests from standard-user and low-integrity contexts.

## Appendix A: IOCTL decoding
| IOCTL | DeviceType | Function | Method | Access |
|---|---|---|---|---|
| 0x00140410 | 0x14 (NETWORK_FILE_SYSTEM) | 0x104 | METHOD_BUFFERED | FILE_ANY_ACCESS |
| 0x00140414 | 0x14 | 0x105 | METHOD_BUFFERED | FILE_ANY_ACCESS |
| 0x00222000 | 0x22 (UNKNOWN) | 0x800 | METHOD_BUFFERED | FILE_ANY_ACCESS |
| 0x00222004 | 0x22 | 0x801 | METHOD_BUFFERED | FILE_ANY_ACCESS |
| 0x00222008 | 0x22 | 0x802 | METHOD_BUFFERED | FILE_ANY_ACCESS |

Port commands are not IOCTLs. They are a 32-bit selector at `InputBuffer+0`, dispatched through a 93-entry jump table at `0x3edc50` (target = `dword + 0x10000`).

## Appendix B: Key functions
See `evidence/key-functions.md`.

## Appendix C: Evidence commands
See `evidence/commands.txt`.
