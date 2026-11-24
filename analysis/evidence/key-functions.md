# Key functions

Addresses are virtual addresses at the preferred image base 0x10000 (as reported by radare2).

| Address | Proposed name | Role | Evidence |
|---:|---|---|---|
| 0x40034c | `DriverEntry` (GsDriverEntry stub) | Entry; jumps to 0x3ff010 after cookie init | `entry0` |
| 0x3ff010 | `FileLockDriverEntry` | Creates `\Device\EstRegMon`, registers process/image notify, `FltRegisterFilter`, comm port, `FltStartFiltering`, `IoCreateDriver(\Driver\vmfilelock)` | calls at 0x3ff2e2, 0x3fff2b, 0x3fff45, 0x3fff5f, 0x3fff99 |
| 0x39830 | `CreateCommPort` | `RtlCreateSecurityDescriptor` + `RtlSetDaclSecurityDescriptor(sd, TRUE, NULL, FALSE)` (NULL DACL); `FltCreateCommunicationPort("\eFileLockPort", MaxConnections=5)` | 0x39846, 0x39861, 0x398f4 |
| 0x3eddd0 | `PortConnectNotify` | Always returns STATUS_SUCCESS. If context is 4 bytes equal to 0x00545345 ("EST"), stores the client port in global 0x7fa58 | 0x3edddc..0x3eddf9 |
| 0x3ede10 | `PortDisconnectNotify` | Clears 0x7fa58 if it matches; `FltCloseClientPort` | |
| 0x3ebc10 | `FileLockIoControl` (MessageNotify) | `InputBufferLength >= 8`; `ProbeForRead(in, len, 4)` when previous mode is UserMode; `cmd = *(int32*)in`; PID gate; 93-entry switch (`jmp rax` at 0x3ebdd7, table 0x3edc50). No SEH frame in this function | 0x3ebc59..0x3ebdd7 |
| 0x17cb0 | `LookupProcessContext` | Returns per-PID context used by gate branch when 0x3a05ec != 0 | |
| 0x3d720 | `StartRelate(pid, password)` | Password = fixed arithmetic of `pid` (no secret). On match: `g_RelateProcessPid(0x3a2300) = pid` | 0x3d8c9 cmp, 0x3d8dd store |
| 0x3db60 | `KrnlStopRelate(curPid)` | Clears `g_RelateProcessPid` if equal to caller PID | 0x3db7c |
| 0x3e4d0 | `IsProtectedTrackedProcess(pid)` | Looks up PID in driver table 0x810b0 (stride 0x60) and compares name (+0x10) with CSRSS, SVCHOST, WINLOGON, LSASS, SERVICES, SMSS | list at 0x7cb90 |
| 0x3f730 | `KillProcess(pid)` | IRQL check (cr8 == 0); `ZwOpenProcess(&h, PROCESS_TERMINATE, attrs 0x240, {pid,0})`; fallback via fn ptr 0x3d0158; `ZwTerminateProcess(h, 0)`; fallback fn ptr 0x3d0150 | 0x3f790, 0x3f7d8 |
| 0x12e90 | `KCopyFile(src, dst)` | Allocates 64 KiB, loops `KReadFileAt(src)` then `KWriteFileAt(dst)` | |
| 0x121e0 | `KGetFileSize(path)` | `ZwCreateFile(0x100080, attrs 0x240, FILE_OPEN)` + `ZwQueryInformationFile(FileStandardInformation)` | |
| 0x12480 | `KReadFileAt` | `ZwCreateFile(GENERIC_READ|SYNCHRONIZE, attrs 0x240, share 7, FILE_OPEN, 0x60)`, set position, `ZwReadFile` | 0x12539, 0x125ab |
| 0x12300 | `KWriteFileAt` | `ZwCreateFile(GENERIC_WRITE|SYNCHRONIZE, attrs 0x240, share 7, FILE_OPEN_IF, 0x60)`, set position, `ZwWriteFile` | 0x123b9, 0x1242b |
| 0x11cd0 | `KDeleteFile(path)` | `ZwCreateFile(DELETE, attrs 0x240)`; clears read-only via `FileBasicInformation`; `FileDispositionInformation{TRUE}` | 0x11d6d, 0x11e45, 0x11ed5 |
| 0x12a20 | `KRenameFile(newName, existing, replace)` | `ZwCreateFile(existing, 0x130089, attrs 0x240, FILE_OPEN)` then `KSetRename` | 0x12acc |
| 0x12900 | `KSetRename(h, newName, replace)` | Pops 0x440-byte entry from paged lookaside 0x7fb80 ("ENAM"); `memcpy(entry+0x14, newName, 2*wcslen(newName))` unbounded; `ZwSetInformationFile(h, ..., 0x400, FileRenameInformation)` | 0x1297b..0x1298e, 0x129b7 |
| 0x4c590 | `VfsDriverInit` | `IoCreateDevice(drv, 0, "\VFSFileLock", FILE_DEVICE_DISK_FILE_SYSTEM, 0, FALSE)`; MajorFunction table; `IoRegisterFileSystem` | 0x4c5e8 |
| 0x3f2e10 | `VfsCreate` | IRP_MJ_CREATE; short-circuit success for device 0x1a16a8; else common create 0x3f2f30 (15 KB, not fully analyzed) | |
| 0x3fac10 / 0x3facb0 | `VfsDeviceControl` / `VfsCommonDeviceControl` | IOCTLs 0x140410, 0x140414, 0x222000, 0x222004, 0x222008 | |
| 0x5c1b0 | `VfsMountOnDevice` | Called from 0x222008 with caller-supplied `DEVICE_OBJECT*`; calls `IoCreateDevice` | 0x5c36c |
| 0x5de50 | `__report_gsfailure` | `KeBugCheckEx` on /GS cookie mismatch (explains KeBugCheckEx reachability noise) | |

## MajorFunction table for `\Driver\vmfilelock` (from 0x4c60b..0x4c812)

All 28 entries first set to 0x4cfd0 (default), then overridden:

| Offset | IRP_MJ | Handler |
|---:|---|---:|
| 0x70 | CREATE (0x00) | 0x3f2e10 |
| 0x80 | CLOSE (0x02) | 0x3f04a0 |
| 0x88 | READ (0x03) | 0x59e10 |
| 0x90 | WRITE (0x04) | 0x4d8d0 |
| 0x98 | QUERY_INFORMATION (0x05) | 0x3f6a30 |
| 0xa0 | SET_INFORMATION (0x06) | 0x3f6b20 |
| 0xb8 | FLUSH_BUFFERS (0x09) | 0x3fafb0 |
| 0xc0 | QUERY_VOLUME_INFORMATION (0x0a) | 0x3faa20 |
| 0xe0 | DEVICE_CONTROL (0x0e) | 0x3fac10 |
| 0xf0 | SHUTDOWN (0x10) | 0x3fa350 |
| 0xf8 | LOCK_CONTROL (0x11) | 0x3f1dd0 |
| 0x100 | CLEANUP (0x12) | 0x55130 |
| 0x110 | QUERY_SECURITY (0x14) | 0x3f27b0 |
| 0x118 | SET_SECURITY (0x15) | 0x3f2ae0 |
| others | (incl. FILE_SYSTEM_CONTROL 0x0d, INTERNAL_DEVICE_CONTROL 0x0f) | 0x4cfd0 |

DriverUnload = 0x4ce10 (deletes `\DosDevices\vmfilelock`, which this build never creates; `IoCreateSymbolicLink` is not imported).

## Reconstructed message layout (`\eFileLockPort`)

```c
typedef struct _FL_MSG {          // passed as InputBuffer to FilterSendMessage
    int32_t  Command;             // +0x000  switch selector (0x00..0x5c)
    int32_t  Unknown4;            // +0x004  not used by analyzed cases
    union {
        struct { uint32_t Pid; uint32_t Password; } Relate;   // cmd 0x0a
        struct { uint32_t Pid; } Kill;                         // cmd 0x16
        struct {                                               // cmd 0x3a, 0x54
            wchar_t  Path1[0x400];   // +0x008  source / existing file (NT path)
            wchar_t  Path2[0x400];   // +0x808  destination / new name (NT path)
            uint32_t Flag;           // +0x1008 0x3a: delete source; 0x54: ReplaceIfExists
        } File;
    };
} FL_MSG;                         // size check: >= 0x1004 for 0x3a/0x54 (field at 0x1008 read regardless)
```
