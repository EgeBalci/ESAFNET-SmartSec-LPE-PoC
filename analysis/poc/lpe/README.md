# FileLock.sys LPE PoC (ESAFENET "SmartSec" V1.0.240)

Lab-only proof-of-concept weaponizing `driver-security-report.md` findings
F1-F4 for a **standard user -> SYSTEM** local privilege escalation.
Nothing here is ever run by the analyst; execution happens only on your
isolated lab VM.

## Files
| File | Role |
|---|---|
| `filelock_lpe.c` / `filelock_lpe.exe` | Orchestrator run as the standard user; talks to `\eFileLockPort`; embeds the payload via `payload.h` |
| `payload_exe.c` / `filelock_payload.exe` | SYSTEM payload: writes proof file, opens SYSTEM `cmd.exe` on the user's console session, services a minimal SCM handshake, and (method=logonui) self-restores the swapped files through the driver |
| `payload.h` | generated: `xxd -i filelock_payload.exe > payload.h` (byte array `filelock_payload_exe[]` + `..._len`) |
| `Makefile` | builds payload -> generates `payload.h` -> builds orchestrator |
| `install_vuln_driver.ps1` | lab-VM setup: registers/starts the vulnerable driver (`sc create` + minifilter `Instances` keys at altitude 370030), `-Remove` to undo |

## Build
```
make            # payload first, then xxd -i payload.h, then the orchestrator
make clean
```
Equivalent manual commands:
```
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o filelock_payload.exe payload_exe.c  -ladvapi32 -lfltlib
xxd -i filelock_payload.exe > payload.h
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -municode -o filelock_lpe.exe filelock_lpe.c -lfltlib -ladvapi32 -luser32
```
(MSVC: same order, `cl /W3 /O2 ...` plus `fltlib.lib advapi32.lib user32.lib`;
generate `payload.h` with any hex-dump tool matching the `xxd -i` layout.)
Both x64. Because `filelock_lpe.c` includes `payload.h`, a lone
`filelock_lpe.exe` is self-contained: with no external image given and none
beside the exe, it writes the embedded payload to
`%TEMP%\fl_payload_<pid>.exe` and uses it there. An external
`filelock_payload.exe` (or `--payload`) always wins, so you can iterate on
the payload without relinking the orchestrator.
`filelock_lpe.exe --selftest` verifies the StartRelate password
transcription against the ESIL-derived vectors and touches nothing else.

## Lab prerequisites
* FileLock.sys loaded (vendor product installed and started - or install the
  driver standalone on the lab VM with `install_vuln_driver.ps1`, elevated,
  which performs `sc create` + the `Instances` registry keys + `sc start`;
  the mini-filter port `\eFileLockPort` exists only after `FltStartFiltering`).
* Shell is a **standard, non-elevated** user (the PoC warns otherwise).
* For `--method logonui` (default chain): a Windows edition that has
  `%SystemRoot%\System32\LogonUI.exe` (Workstation / Server with Desktop
  Experience; Server Core has none and the PoC falls back cleanly). The
  method **replaces a Microsoft OS binary** for a few seconds - see cleanup.
* For `--method service`: at least one third-party AUTO_START service that
  is running, not one of the six denied image names, and has a
  *Restart the Service* recovery action. `--list` shows candidates; the
  vendor's own service (path containing esafe/smartsec/filelock/esa) is
  tried first and normally qualifies.
* For `--method task`: Task Scheduler service running (default).

## Usage
```
filelock_lpe.exe --list                      # candidate enumeration only (safe)
filelock_lpe.exe                             # auto: logonui chain, falling back to task
filelock_lpe.exe --method logonui            # LogonUI swap + forced logoff (no fallback)
filelock_lpe.exe --method service --timeout 300
filelock_lpe.exe --method task --kill-schedule   # force the Schedule kill even without recovery action
filelock_lpe.exe --check                     # verify the proof file (e.g. after a reboot/re-login)
filelock_lpe.exe --dump-xml task.xml           # emit the exact task XML (UTF-16LE+BOM) to inspect/import by hand
filelock_lpe.exe --copy-from C:\Windows\System32\drivers\etc\hosts \
                 --copy-to   %TEMP%\hosts.copy # primitive mode: raw kernel copy (cmd 0x3a), then exit
filelock_lpe.exe --service FooSvc            # force a target (skips safety filters - be careful)
filelock_lpe.exe --no-restore                # leave the payload image in place (service method)
```
With the embedded `payload.h` a lone `filelock_lpe.exe` suffices; an
external `filelock_payload.exe` beside it (or `--payload`) overrides the
embedded copy.

## What it does
1. Connects to `\eFileLockPort` - accepted by the NULL-DACL port as anyone
   (F4).
2. **logonui method** (`auto` default; explicit with `--method logonui`,
   which then does *not* fall back):
   * Writes the restore job `%PUBLIC%\fl_lpe_job.ini` first (`REN1/REN2`
     rename pairs), so the self-heal exists before anything is touched.
   * `cmd 0x54` kernel *rename*: `System32\LogonUI.exe` ->
     `%PUBLIC%\fl_logonui_bak.exe` (works even while mapped, F2).
   * `cmd 0x3a` kernel *copy*: payload image -> the `LogonUI.exe` path
     (F1; gate via `cmd 0x0a` + `relate_password` if active).
   * Clears the gate (`cmd 0x0b`) and calls `ExitWindowsEx(EWX_LOGOFF |
     EWX_FORCE)` - **all your user processes close**, same as
     `shutdown /l /f /t 0`. Exit code 2 = staged but the automatic logoff
     failed; sign out manually.
   * The Welcome screen starts the replaced LogonUI **as SYSTEM** (winlogon
     spawns it). The payload runs the restore job *before* anything else:
     two more kernel renames move the running payload image to
     `fl_logonui_old.exe` and put the real `LogonUI.exe` back, delete the
     job, then write the proof and pop the SYSTEM shell. Diagnostics:
     `%PUBLIC%\fl_lpe_restore.log`.
   * Because the logoff kills the orchestrator, verification is deferred:
     log back in, then `filelock_lpe.exe --check`. Before dying, the PoC
     holds 2 s so winlogon's payload launch can already put the real
     `LogonUI.exe` back, and reports whether the path holds a
     different-size (restored) file - best-effort integrity confirmation,
     `--check` after re-login remains the authority.
3. **service method** (`--method service` only; per candidate):
   * `cmd 0x54` kernel *rename*: service image -> `%TEMP%\fl_bak_<pid>.exe`.
     The source is opened by the driver with `DELETE` from kernel mode, so
     the DACL never applies and the rename works even though the image is
     mapped (F2).
   * `cmd 0x3a` kernel *copy*: payload image -> the vacated image path. If
     the PID gate rejects the call, `cmd 0x0a` + the computed
     `relate_password(pid)` registers our PID as trusted (F4) and the copy
     is retried (F1).
   * `cmd 0x16` kernel *terminate* of the running service process (F3).
     The SCM's restart-on-failure action then re-launches the service -
     from **our** image - as `SYSTEM`.
4. Payload (as SYSTEM) writes `%PUBLIC%\fl_lpe_proof.txt`
   (`sid=S-1-5-18` + fresh nonce) and pops a `cmd.exe` into the active
   console session via `NtSetInformationToken(TokenSessionId)` +
   `CreateProcessAsUser`.
5. Orchestrator polls the proof file; on success (or timeout) it restores
   the original service image with two more kernel renames.
6. **task fallback**: `cmd 0x3a` drops a valid Task-Scheduler-1.2 XML
   (principal `S-1-5-18`, overdue time trigger with 1-minute repetition +
   BootTrigger) into `%windir%\System32\Tasks`. **Windows does not import
   dropped files while the service runs** - registration happens when the
   Schedule service starts and rescans `Tasks\`; the overdue trigger +
   `StartWhenAvailable` then fires the action as SYSTEM within seconds.
   The PoC therefore kills the Schedule host with `cmd 0x16` **only when
   the service is configured to restart on failure** (so the rescan
   happens automatically; if it lacks that recovery action you are told
   to reboot or run `Restart-Service Schedule` as admin instead of being
   left with a dead scheduler). Verify later with
   `filelock_lpe.exe --check`. Unregistered drops are moved back out;
   registered ones are left with the cleanup command shown
   (`schtasks /delete /tn flLpe_<pid>.xml /f` as SYSTEM).
7. `cmd 0x0b` clears the PID gate at exit.

All path fields are normalized to the `\??\` NT form the driver consumes
verbatim (`ZwCreateFile` performs no DOS-device map, so plain `C:\...`
strings would be rejected with `STATUS_OBJECT_PATH_INVALID`).

## Primitive demo (--copy-from / --copy-to)
Runs the raw F1 primitive and nothing else: connects to the port, takes the
PID gate if active, and issues one `cmd 0x3a` kernel copy from `--copy-from`
to `--copy-to` - neither end access-checked, so it reads protected files and
writes anywhere the kernel can open (System32, Program Files). Notes printed
at runtime: destination parent must already exist; an existing destination
is overwritten in place **without truncation** (longer originals keep
trailing bytes); running/mapped images fail share-resolved - vacate them
with `cmd 0x54` first (the service method does exactly this). The gate is
cleared with `cmd 0x0b` on exit.

## Lab effects / cleanup
* Success: SYSTEM shell on the console; proof at
  `C:\Users\Public\fl_lpe_proof.txt` (delete).
* logonui method: normally fully self-healing - after re-login
  `System32\LogonUI.exe` is the original file again (payload restored it as
  SYSTEM). Leftovers to delete: `%PUBLIC%\fl_lpe_job.ini` (deleted by the
  payload on success), `fl_logonui_old.exe` (junk copy of the payload
  image), `%PUBLIC%\fl_lpe_restore.log`. If the payload could NOT
  self-restore (driver stopped before it ran - see the restore log), move
  `%PUBLIC%\fl_logonui_bak.exe` back to `System32\LogonUI.exe` as admin.
  Note the trigger itself closes all user applications (forced logoff),
  and on WDAC/hardened-SI builds an unsigned LogonUI replacement may be
  blocked from launching - nothing is lost, `--check` shows it and the
  backup is still in `%PUBLIC%`.
* The chosen service was restarted from our payload and then the original
  image restored; restart the service (admin) to run the original again.
  `--no-restore` leaves the payload at the service path - restore
  `fl_bak_<pid>.exe` manually.
* Vendor service: its registered related-PID was replaced and then cleared
  (`cmd 0x0a`/`0x0b`); **restart the vendor service or reboot** to restore
  its gate registration.
* Task method may leave a registered task; remove as SYSTEM:
  `schtasks /delete /tn flLpe_<pid>.xml /f`, and delete the file under
  `System32\Tasks` if the move-back failed.
* Kill side effects: the target service was terminated once (and with
  `--kill-schedule`, every service sharing that svchost group). Lab only.
* `%TEMP%\fl_bak_*.exe` / `%TEMP%\fl_payload_<pid>.exe` (the embedded
  payload dropped at run time) are user-owned, deletable by the user.

* MSXML (console *Import Task* and the service-start rescan) validates the
  declared encoding against the byte stream: `unable to switch the
  encoding` at `(1,40)` means the prolog's `encoding=` token and the
  actual bytes disagree. The PoC now writes the same format the OS uses:
  `encoding="UTF-16"` declaration + UTF-16LE + BOM
  (`--dump-xml task.xml` produces the identical bytes).
* Principal rules learned the hard way: `LogonType: ServiceAccount` is a
  **COM-API-only** value - the XML schema enumeration only accepts
  `S4U | Password | InteractiveToken | InteractiveTokenOrPassword`, so
  the element is omitted entirely and the engine infers service-account
  logon from the built-in `S-1-5-18` UserId (same shape as on-disk
  SYSTEM tasks and as `schtasks /xml` imports that are known to work).

## Known limitations (from the report)
* `0x54` target-directory access check is done against the caller token -
  move destinations must be user-writable (%TEMP%, %PUBLIC%); moving *out*
  of protected dirs is the confirmed direction.
* Kernel copy does not truncate; we always write into freshly vacated or
  brand-new paths, so this never bites.
* If gate mode `0x3a05ec != 0` and a foreign process context exists,
  StartRelate may not clear the way for us; the PoC reports and bails.
* F5/F6/F7 are DoS/crash territory and are deliberately not exercised.
