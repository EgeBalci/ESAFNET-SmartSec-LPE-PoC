<#
.SYNOPSIS
    Register and start the vulnerable FileLock.sys minifilter on an
    ISOLATED LAB VM (FileLock.sys LPE PoC test environment).

.DESCRIPTION
    Performs the classic minifilter registration sequence:

      sc.exe create FileLock binPath= "<abs path>\FileLock.sys" type= kernel
      reg add HKLM\SYSTEM\CurrentControlSet\Services\FileLock\Instances
              /v DefaultInstance /t REG_SZ /d "FileLock Instance" /f
      reg add ...\Instances\FileLock Instance /v Altitude /t REG_SZ /d 370030 /f
      reg add ...\Instances\FileLock Instance /v Flags     /t REG_DWORD /d 0 /f
      sc.exe start FileLock

    The absolute driver path is resolved automatically: by default the
    FileLock.sys sitting next to this script is used; override with -Path.
    After a successful start the communication port \eFileLockPort exists
    and filelock_lpe.exe can be run against it.

    A previously registered FileLock service is stopped and deleted first,
    so the script is re-runnable. -Remove performs the inverse (stop,
    delete service, drop the whole Services\FileLock key incl. Instances).

    ! The driver is vulnerable BY DESIGN here: any standard user can
      escalate to SYSTEM through it. Lab VM only, snapshot first.

.NOTES
    Run from an ELEVATED PowerShell. If the start fails with Win32 error
    577/578 (invalid signature), the lab VM needs test signing:
        bcdedit /set testsigning on
        reboot
#>
#Requires -Version 5
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [string]$Path,          # FileLock.sys to register (default: beside this script)
    [switch]$Remove         # stop, delete, drop registry, exit
)

$svc   = 'FileLock'
$base  = "HKLM\SYSTEM\CurrentControlSet\Services\$svc"
$inst  = "$base\Instances"
$instK = "$inst\FileLock Instance"

function Invoke-Step {
    param([string]$Desc, [scriptblock]$Cmd, [int[]]$Ok = @(0))
    Write-Host "[*] $Desc"
    & $Cmd 2>&1 | ForEach-Object { Write-Host "    $_" }
    if ($Ok -notcontains $LASTEXITCODE) {
        Write-Host "[-] $Desc failed (exit $LASTEXITCODE)"
        exit 1
    }
    Write-Host "[+] $Desc"
}

# ---------------------------------------------------------- removal mode ----
if ($Remove) {
    Write-Host "[*] removing $svc (stop, delete service, drop registry)"
    & sc.exe stop $svc 2>&1 | ForEach-Object { Write-Host "    $_" }    # 1062 if not running
    Start-Sleep -Seconds 1
    & sc.exe delete $svc 2>&1 | ForEach-Object { Write-Host "    $_" }  # 1060 if not registered
    & reg.exe delete $base /f 2>&1 | ForEach-Object { Write-Host "    $_" }
    Write-Host "[+] done. A reboot fully clears a minifilter that refused to unload."
    exit 0
}

# ------------------------------------------------------------ driver path ----
if (-not $Path) { $Path = Join-Path $PSScriptRoot 'FileLock.sys' }
try {
    $drv = (Resolve-Path -LiteralPath $Path).Path
} catch {
    Write-Host "[-] driver file not found: $Path"
    Write-Host "    copy FileLock.sys next to this script or pass -Path <abs path>"
    exit 1
}
if (-not (Test-Path -LiteralPath $drv -PathType Leaf)) {
    Write-Host "[-] not a regular file: $drv"
    exit 1
}
Write-Host "[*] driver image : $drv"

# ------------------------------------------------------ fresh registration --
& sc.exe query $svc *> $null
if ($LASTEXITCODE -eq 0) {
    Write-Host "[*] $svc already registered - replacing it"
    & sc.exe stop $svc 2>&1 | ForEach-Object { Write-Host "    $_" }
    Start-Sleep -Seconds 2
    Invoke-Step "sc delete $svc" { & sc.exe delete $svc }
    Start-Sleep -Seconds 2          # let the SCM finish the pending delete
}

Invoke-Step "sc create $svc (kernel driver, image = $drv)" {
    # literal quotes around the path survive the SCM even with spaces;
    # sc.exe wants the "key= value" split exactly like on the cmd line
    & sc.exe create $svc binPath= "`"$drv`"" type= kernel
}
Invoke-Step "reg add Instances /v DefaultInstance" {
    & reg.exe add $inst  /v DefaultInstance /t REG_SZ   /d "FileLock Instance" /f
}
Invoke-Step "reg add Instance /v Altitude = 370030" {
    & reg.exe add $instK /v Altitude        /t REG_SZ   /d 370030              /f
}
Invoke-Step "reg add Instance /v Flags = 0" {
    & reg.exe add $instK /v Flags           /t REG_DWORD /d 0                  /f
}

# ------------------------------------------------------------------ start --
Write-Host "[*] sc start $svc  (FilterLoad; opens \eFileLockPort)"
& sc.exe start $svc 2>&1 | ForEach-Object { Write-Host "    $_" }
if ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 1056) {   # 1056 = already running
    Write-Host "[+] $svc running. Verifying:"
    & sc.exe query $svc | ForEach-Object { Write-Host "    $_" }
    if (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\fltmc.exe')) {
        Write-Host "[*] fltmc filters:"
        fltmc filters | Select-String -Pattern $svc | ForEach-Object { Write-Host "    $_" }
    }
    Write-Host "[+] lab flow: run filelock_lpe.exe as a STANDARD user;"
    Write-Host "    remove the driver afterwards with:  .\install_vuln_driver.ps1 -Remove"
    exit 0
}
Write-Host "[-] $svc failed to start (exit $LASTEXITCODE)"
Write-Host "    If the lines above show Win32 error 577 or 578, enable test"
Write-Host "    signing for this driver build and reboot:"
Write-Host "        bcdedit /set testsigning on"
Write-Host "    Also check Secure Boot (blocks unsigned drivers outright)."
exit 1
