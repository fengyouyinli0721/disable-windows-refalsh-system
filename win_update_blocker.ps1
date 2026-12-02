#Requires -Version 5.1
<#
.SYNOPSIS
    Windows 10/11 永久禁用自动更新工具（含开机防复活守护与一键恢复）
.DESCRIPTION
    提供多层防护（服务禁用 + 组策略/WSUS拦截 + 暂停更新至2099年 + 禁用更新计划任务 + 清理待装缓存 + 开机自检防复活），
    并提供一键完整恢复功能。
#>
param(
    [ValidateSet('Menu', 'Disable', 'Lock', 'Restore', 'Status', 'Enforce')]
    [string]$Mode = 'Menu'
)

$ErrorActionPreference = 'SilentlyContinue'

# ==============================================================================
# 配置常量
# ==============================================================================
$GuardTaskName   = 'WinUpdatePermanentBlocker_Guard'
$GuardInstallDir = 'C:\ProgramData\WinUpdateBlocker'
$GuardScriptPath = Join-Path $GuardInstallDir 'win_update_blocker.ps1'

$TargetServices = @(
    @{ Name = 'wuauserv';     Display = 'Windows Update';                DefaultStart = 3 },
    @{ Name = 'UsoSvc';       Display = 'Update Orchestrator Service';   DefaultStart = 2 },
    @{ Name = 'WaaSMedicSvc'; Display = 'Windows Update Medic Service';  DefaultStart = 3 },
    @{ Name = 'uhssvc';       Display = 'Microsoft Update Health Svc';   DefaultStart = 3 }
)

$TargetTaskPaths = @(
    '\Microsoft\Windows\WindowsUpdate\',
    '\Microsoft\Windows\UpdateOrchestrator\',
    '\Microsoft\Windows\WaaSMedic\'
)

$PolicyWUKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$PolicyAUKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$UXSettingsKey = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$DriverSearchKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching'

# ==============================================================================
# 基础工具函数
# ==============================================================================
function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Step {
    param([string]$Message, [string]$Color = 'Cyan')
    if ($Mode -ne 'Enforce') {
        Write-Host "[*] $Message" -ForegroundColor $Color
    }
}

function Write-Ok {
    param([string]$Message)
    if ($Mode -ne 'Enforce') {
        Write-Host "    [OK] $Message" -ForegroundColor Green
    }
}

function Write-Warn {
    param([string]$Message)
    if ($Mode -ne 'Enforce') {
        Write-Host "    [!]  $Message" -ForegroundColor Yellow
    }
}

# ==============================================================================
# 注册表提权与 ACL 控制（用于处理 WaaSMedicSvc 等受保护服务键）
# ==============================================================================
$PrivilegeHelperCode = @'
using System;
using System.Runtime.InteropServices;

public static class Win32PrivilegeHelper {
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct TokPriv1Luid {
        public int Count;
        public long Luid;
        public int Attr;
    }

    private const int SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int TOKEN_QUERY = 0x00000008;
    private const int TOKEN_ADJUST_PRIVILEGES = 0x00000020;

    public static bool EnablePrivilege(string privilegeName) {
        IntPtr hToken = IntPtr.Zero;
        try {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref hToken))
                return false;
            TokPriv1Luid tp = new TokPriv1Luid();
            tp.Count = 1;
            tp.Luid = 0;
            tp.Attr = SE_PRIVILEGE_ENABLED;
            if (!LookupPrivilegeValue(null, privilegeName, ref tp.Luid))
                return false;
            return AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        } finally {
            if (hToken != IntPtr.Zero) CloseHandle(hToken);
        }
    }
}
'@

function Enable-RegistryPrivileges {
    if (-not ('Win32PrivilegeHelper' -as [type])) {
        try {
            Add-Type -TypeDefinition $PrivilegeHelperCode -Language CSharp -ErrorAction Stop | Out-Null
        } catch {
            return
        }
    }
    [void][Win32PrivilegeHelper]::EnablePrivilege('SeTakeOwnershipPrivilege')
    [void][Win32PrivilegeHelper]::EnablePrivilege('SeRestorePrivilege')
    [void][Win32PrivilegeHelper]::EnablePrivilege('SeBackupPrivilege')
}

function Grant-AdminFullControlOnHKLMKey {
    param([string]$SubKeyPath)
    Enable-RegistryPrivileges
    try {
        $adminAccount = New-Object System.Security.Principal.NTAccount('BUILTIN', 'Administrators')
        $keyTakeOwn = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
            $SubKeyPath,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::TakeOwnership
        )
        if ($null -ne $keyTakeOwn) {
            $acl = $keyTakeOwn.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Owner)
            $acl.SetOwner($adminAccount)
            $keyTakeOwn.SetAccessControl($acl)
            $keyTakeOwn.Close()
        }

        $keyPerm = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
            $SubKeyPath,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::ChangePermissions
        )
        if ($null -ne $keyPerm) {
            $acl = $keyPerm.GetAccessControl()
            $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
                $adminAccount,
                [System.Security.AccessControl.RegistryRights]::FullControl,
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $acl.AddAccessRule($rule)
            $keyPerm.SetAccessControl($acl)
            $keyPerm.Close()
        }
        return $true
    } catch {
        return $false
    }
}

function Set-SystemWriteLockOnHKLMKey {
    param([string]$SubKeyPath, [bool]$Lock)
    Enable-RegistryPrivileges
    [void](Grant-AdminFullControlOnHKLMKey -SubKeyPath $SubKeyPath)
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
            $SubKeyPath,
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [System.Security.AccessControl.RegistryRights]::ChangePermissions
        )
        if ($null -eq $key) { return $false }

        $acl = $key.GetAccessControl()
        $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $writeRights = [System.Security.AccessControl.RegistryRights]::SetValue -bor
                       [System.Security.AccessControl.RegistryRights]::CreateSubKey -bor
                       [System.Security.AccessControl.RegistryRights]::Delete -bor
                       [System.Security.AccessControl.RegistryRights]::ChangePermissions

        # 先移除已有的 SYSTEM Deny 规则
        $existingRules = $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])
        foreach ($r in $existingRules) {
            if ($r.IdentityReference -eq $sysSid -and $r.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny) {
                [void]$acl.RemoveAccessRuleSpecific($r)
            }
        }

        if ($Lock) {
            $denyRule = New-Object System.Security.AccessControl.RegistryAccessRule(
                $sysSid,
                $writeRights,
                [System.Security.AccessControl.InheritanceFlags]::None,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Deny
            )
            $acl.AddAccessRule($denyRule)
        }

        $key.SetAccessControl($acl)
        $key.Close()
        return $true
    } catch {
        return $false
    }
}

# ==============================================================================
# 核心功能实现
# ==============================================================================
function Disable-UpdateServices {
    param(
        [ValidateSet('Keep', 'Lock', 'Unlock')]
        [string]$LockMode = 'Keep'
    )
    Write-Step '正在停止并禁用 Windows 更新核心服务...'

    foreach ($svc in $TargetServices) {
        $name = $svc.Name
        $subKey = "SYSTEM\CurrentControlSet\Services\$name"
        $psKey  = "HKLM:\$subKey"

        if (-not (Test-Path $psKey)) {
            continue
        }

        $currentStart = (Get-ItemProperty -Path $psKey -Name 'Start' -ErrorAction SilentlyContinue).Start
        $serviceObj = Get-Service -Name $name -ErrorAction SilentlyContinue
        $isStopped = ($null -eq $serviceObj -or $serviceObj.Status -eq 'Stopped')

        # 守护模式下若服务已被禁用且未运行，无需重复改动 ACL 或注册表
        if ($LockMode -eq 'Keep' -and $currentStart -eq 4 -and $isStopped) {
            continue
        }

        # 如需修改注册表值或调整锁定状态，先解除可能已有的 SYSTEM 写锁
        if ($LockMode -ne 'Keep' -or $currentStart -ne 4) {
            [void](Set-SystemWriteLockOnHKLMKey -SubKeyPath $subKey -Lock $false)
        }

        # 尝试停止服务
        if (-not $isStopped) {
            try {
                Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            } catch {}
        }

        # 清空失败自动重启策略（避免服务崩溃后被 SCM 自动拉起）
        try {
            Start-Process -FilePath 'sc.exe' -ArgumentList "failure $name reset= 86400 actions= `"`"" -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
        } catch {}

        # 修改 Start = 4 (Disabled)
        $updated = ($currentStart -eq 4)
        if (-not $updated) {
            try {
                Set-ItemProperty -Path $psKey -Name 'Start' -Value 4 -Type DWord -ErrorAction Stop
                $updated = $true
            } catch {
                # 若受 TrustedInstaller 保护，尝试提权后再写入
                if (Grant-AdminFullControlOnHKLMKey -SubKeyPath $subKey) {
                    try {
                        Set-ItemProperty -Path $psKey -Name 'Start' -Value 4 -Type DWord -ErrorAction Stop
                        $updated = $true
                    } catch {}
                }
            }
        }

        if ($updated) {
            Write-Ok "已禁用服务: $name ($($svc.Display))"
        } else {
            Write-Warn "修改服务 $name 失败（可能被安全软件拦截）"
        }

        if ($LockMode -eq 'Lock') {
            if (Set-SystemWriteLockOnHKLMKey -SubKeyPath $subKey -Lock $true) {
                Write-Ok "已锁定服务注册表写入权限: $name (禁止 SYSTEM 修改)"
            } else {
                Write-Warn "锁定服务 $name 权限失败"
            }
        }
    }
}

function Apply-UpdatePolicies {
    Write-Step '正在写入组策略、WSUS 空地址拦截及 2099 年暂停规则...'

    # 1. 组策略拦截（禁止连网检查更新、禁止自动更新、禁止自动替换驱动）
    if (-not (Test-Path $PolicyWUKey)) { New-Item -Path $PolicyWUKey -Force | Out-Null }
    if (-not (Test-Path $PolicyAUKey)) { New-Item -Path $PolicyAUKey -Force | Out-Null }

    Set-ItemProperty -Path $PolicyWUKey -Name 'DoNotConnectToWindowsUpdateInternetLocations' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyWUKey -Name 'DisableWindowsUpdateAccess' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyWUKey -Name 'SetDisableUXWUAccess' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyWUKey -Name 'ExcludeWUDriversInQualityUpdate' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyWUKey -Name 'WUServer' -Value 'http://127.0.0.1' -Type String -Force
    Set-ItemProperty -Path $PolicyWUKey -Name 'WUStatusServer' -Value 'http://127.0.0.1' -Type String -Force

    Set-ItemProperty -Path $PolicyAUKey -Name 'NoAutoUpdate' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyAUKey -Name 'AUOptions' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyAUKey -Name 'NoAutoRebootWithLoggedOnUsers' -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $PolicyAUKey -Name 'UseWUServer' -Value 1 -Type DWord -Force
    Write-Ok '已写入 WindowsUpdate 组策略与本地无效 WSUS 拦截'

    # 2. 禁止联网自动下载设备驱动
    if (-not (Test-Path $DriverSearchKey)) { New-Item -Path $DriverSearchKey -Force | Out-Null }
    Set-ItemProperty -Path $DriverSearchKey -Name 'SearchOrderConfig' -Value 0 -Type DWord -Force
    Write-Ok '已关闭 Windows 自动联网搜索驱动'

    # 3. 暂停更新至 2099-12-31（兼容 Win10/Win11 家庭版与专业版，同时消除催更弹窗）
    if (-not (Test-Path $UXSettingsKey)) { New-Item -Path $UXSettingsKey -Force | Out-Null }
    Set-ItemProperty -Path $UXSettingsKey -Name 'FlightSettingsMaxPauseDays'      -Value 36500 -Type DWord -Force
    Set-ItemProperty -Path $UXSettingsKey -Name 'PauseFeatureUpdatesStartTime'    -Value '2024-01-01T00:00:00Z' -Type String -Force
    Set-ItemProperty -Path $UXSettingsKey -Name 'PauseFeatureUpdatesEndTime'      -Value '2099-12-31T23:59:59Z' -Type String -Force
    Set-ItemProperty -Path $UXSettingsKey -Name 'PauseQualityUpdatesStartTime'    -Value '2024-01-01T00:00:00Z' -Type String -Force
    Set-ItemProperty -Path $UXSettingsKey -Name 'PauseQualityUpdatesEndTime'      -Value '2099-12-31T23:59:59Z' -Type String -Force
    Set-ItemProperty -Path $UXSettingsKey -Name 'PauseUpdatesStartTime'           -Value '2024-01-01T00:00:00Z' -Type String -Force
    Set-ItemProperty -Path $UXSettingsKey -Name 'PauseUpdatesExpiryTime'          -Value '2099-12-31T23:59:59Z' -Type String -Force
    Write-Ok '已将系统更新暂停期限延长至 2099-12-31'
}

function Set-UpdateScheduledTasks {
    param([bool]$Disable)
    $actionText = if ($Disable) { '禁用' } else { '恢复' }
    Write-Step "正在${actionText} Windows 更新相关计划任务..."

    $okCount = 0
    $skipCount = 0

    foreach ($taskPath in $TargetTaskPaths) {
        $tasks = Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue
        foreach ($task in $tasks) {
            try {
                if ($Disable) {
                    if ($task.State -ne 'Disabled') {
                        Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-Null
                    }
                } else {
                    if ($task.State -eq 'Disabled') {
                        Enable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-Null
                    }
                }
                $okCount++
            } catch {
                $skipCount++
            }
        }
    }

    Write-Ok "已处理 $okCount 个计划任务"
    if ($skipCount -gt 0 -and $Disable) {
        Write-Warn "有 $skipCount 个受 SYSTEM 保护的任务将在守护任务启动后自动以 SYSTEM 身份禁用"
    }
}

function Clear-PendingUpdateCache {
    Write-Step '正在清理已下载但未安装的更新缓存（防止重启偷跑安装）...'
    $downloadDir = 'C:\Windows\SoftwareDistribution\Download'
    if (Test-Path $downloadDir) {
        try {
            Get-ChildItem -Path $downloadDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            Write-Ok '已清理 SoftwareDistribution\Download 缓存目录'
        } catch {
            Write-Warn '部分缓存文件正被占用，不影响禁用效果'
        }
    }
}

function Install-GuardScheduledTask {
    Write-Step '正在部署开机防复活自检任务（无后台常驻，开机自动复查）...'

    try {
        if (-not (Test-Path $GuardInstallDir)) {
            New-Item -Path $GuardInstallDir -ItemType Directory -Force | Out-Null
        }

        if ($PSCommandPath -and ($PSCommandPath -ne $GuardScriptPath)) {
            Copy-Item -Path $PSCommandPath -Destination $GuardScriptPath -Force
        }

        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$GuardScriptPath`" -Mode Enforce"
        $triggerStartup = New-ScheduledTaskTrigger -AtStartup
        $triggerStartup.Delay = 'PT30S'
        $triggerDaily = New-ScheduledTaskTrigger -Daily -At '04:00'

        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

        Register-ScheduledTask -TaskName $GuardTaskName `
            -Action $action `
            -Trigger @($triggerStartup, $triggerDaily) `
            -Principal $principal `
            -Settings $settings `
            -Description '防止 Windows 自动更新服务和计划任务被系统暗中复活' `
            -Force | Out-Null

        # 立即以 SYSTEM 身份执行一次，顺带把受 SYSTEM 保护的 WaaSMedic 计划任务也禁掉
        Start-ScheduledTask -TaskName $GuardTaskName -ErrorAction SilentlyContinue
        Write-Ok "已注册并立即触发防复活自检任务: $GuardTaskName (SYSTEM 权限)"
    } catch {
        Write-Warn "注册防复活自检任务失败: $($_.Exception.Message)"
    }
}

function Invoke-DisableAll {
    param([bool]$LockRegistry = $false)
    Write-Host ''
    if ($LockRegistry) {
        Write-Host '=== 开始执行：极致锁死模式（禁用 + 防复活守护 + 锁定服务注册表权限）===' -ForegroundColor Magenta
    } else {
        Write-Host '=== 开始执行：强力永久禁用 Windows 自动更新 ===' -ForegroundColor Cyan
    }
    Write-Host ''

    $lockMode = if ($LockRegistry) { 'Lock' } else { 'Unlock' }
    Disable-UpdateServices -LockMode $lockMode
    Apply-UpdatePolicies
    Set-UpdateScheduledTasks -Disable $true
    Clear-PendingUpdateCache
    Install-GuardScheduledTask

    Write-Host ''
    Write-Host '================================================================' -ForegroundColor Green
    Write-Host '  完成！Windows 自动更新已被全面禁用，并已部署防复活守护。' -ForegroundColor Green
    Write-Host '  提示：' -ForegroundColor Yellow
    Write-Host '  1. 建议重启一次电脑，让系统彻底刷新服务与策略状态。' -ForegroundColor Yellow
    Write-Host '  2. 禁用期间 Microsoft Store 下载应用 / 安装 WSL / 系统补丁会暂停。' -ForegroundColor Yellow
    Write-Host '  3. 日后需要更新时，再次双击本工具按 [4] 即可一键完全恢复。' -ForegroundColor Yellow
    Write-Host '================================================================' -ForegroundColor Green
}

function Invoke-EnforceSilent {
    # 由 SYSTEM 守护任务静默调用：仅在发现被系统暗中复活时重新按回禁用，不破坏已有 ACL 锁定状态
    Disable-UpdateServices -LockMode 'Keep'
    Apply-UpdatePolicies
    Set-UpdateScheduledTasks -Disable $true
}

function Invoke-RestoreAll {
    Write-Host ''
    Write-Host '=== 开始执行：一键完全恢复 Windows 更新 ===' -ForegroundColor Cyan
    Write-Host ''

    # 1. 移除防复活守护任务与副本
    Write-Step '正在移除防复活自检任务...'
    Unregister-ScheduledTask -TaskName $GuardTaskName -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $GuardInstallDir) {
        Remove-Item -Path $GuardInstallDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Ok '已移除防复活自检任务'

    # 2. 解锁并恢复服务
    Write-Step '正在解锁并恢复 Windows 更新核心服务...'
    foreach ($svc in $TargetServices) {
        $name = $svc.Name
        $subKey = "SYSTEM\CurrentControlSet\Services\$name"
        $psKey  = "HKLM:\$subKey"
        if (-not (Test-Path $psKey)) { continue }

        [void](Set-SystemWriteLockOnHKLMKey -SubKeyPath $subKey -Lock $false)
        try {
            Set-ItemProperty -Path $psKey -Name 'Start' -Value $svc.DefaultStart -Type DWord -ErrorAction Stop
            Write-Ok "已恢复服务启动类型: $name (Start=$($svc.DefaultStart))"
        } catch {
            if (Grant-AdminFullControlOnHKLMKey -SubKeyPath $subKey) {
                Set-ItemProperty -Path $psKey -Name 'Start' -Value $svc.DefaultStart -Type DWord -ErrorAction SilentlyContinue
                Write-Ok "已提权并恢复服务启动类型: $name"
            } else {
                Write-Warn "恢复服务 $name 失败"
            }
        }
    }

    # 3. 清理组策略与 2099 暂停设置
    Write-Step '正在移除组策略拦截与 2099 暂停规则...'
    if (Test-Path $PolicyWUKey) {
        Remove-Item -Path $PolicyWUKey -Recurse -Force -ErrorAction SilentlyContinue
        Write-Ok '已移除 Policies\Microsoft\Windows\WindowsUpdate 策略项'
    }

    if (Test-Path $DriverSearchKey) {
        Set-ItemProperty -Path $DriverSearchKey -Name 'SearchOrderConfig' -Value 1 -Type DWord -Force
        Write-Ok '已恢复自动驱动搜索设置'
    }

    if (Test-Path $UXSettingsKey) {
        $pauseProps = @(
            'FlightSettingsMaxPauseDays',
            'PauseFeatureUpdatesStartTime',
            'PauseFeatureUpdatesEndTime',
            'PauseQualityUpdatesStartTime',
            'PauseQualityUpdatesEndTime',
            'PauseUpdatesStartTime',
            'PauseUpdatesExpiryTime'
        )
        foreach ($p in $pauseProps) {
            Remove-ItemProperty -Path $UXSettingsKey -Name $p -ErrorAction SilentlyContinue
        }
        Write-Ok '已取消 2099 年暂停更新设置'
    }

    # 4. 重新启用计划任务
    Set-UpdateScheduledTasks -Disable $false

    # 5. 尝试启动 wuauserv 验证
    try {
        Start-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
    } catch {}

    Write-Host ''
    Write-Host '================================================================' -ForegroundColor Green
    Write-Host '  完成！Windows 更新已恢复默认状态。建议重启电脑后前往设置检查更新。' -ForegroundColor Green
    Write-Host '================================================================' -ForegroundColor Green
}

function Show-UpdateStatus {
    Write-Host ''
    Write-Host '================ 当前 Windows 更新防护状态 ================' -ForegroundColor Cyan

    Write-Host ''
    Write-Host '[1] 核心服务状态 (Start: 2=自动, 3=手动, 4=已禁用)' -ForegroundColor White
    foreach ($svc in $TargetServices) {
        $psKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)"
        if (Test-Path $psKey) {
            $startVal = (Get-ItemProperty -Path $psKey -Name 'Start' -ErrorAction SilentlyContinue).Start
            $svcObj = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
            $runState = if ($svcObj) { $svcObj.Status } else { 'Unknown' }
            $startDesc = switch ($startVal) {
                2 { '自动(2)' }
                3 { '手动(3)' }
                4 { '已禁用(4)' }
                default { "其他($startVal)" }
            }
            $color = if ($startVal -eq 4 -and $runState -eq 'Stopped') { 'Green' } else { 'Yellow' }
            Write-Host ("    {0,-14} | 启动类型: {1,-10} | 运行状态: {2}" -f $svc.Name, $startDesc, $runState) -ForegroundColor $color
        }
    }

    Write-Host ''
    Write-Host '[2] 组策略与 2099 暂停状态' -ForegroundColor White
    $noAuto = (Get-ItemProperty -Path $PolicyAUKey -Name 'NoAutoUpdate' -ErrorAction SilentlyContinue).NoAutoUpdate
    $wuServer = (Get-ItemProperty -Path $PolicyWUKey -Name 'WUServer' -ErrorAction SilentlyContinue).WUServer
    $pauseEnd = (Get-ItemProperty -Path $UXSettingsKey -Name 'PauseUpdatesExpiryTime' -ErrorAction SilentlyContinue).PauseUpdatesExpiryTime

    Write-Host ("    NoAutoUpdate 策略   : {0}" -f $(if ($noAuto -eq 1) { '已启用禁用(1)' } else { '未设置' })) -ForegroundColor $(if ($noAuto -eq 1) { 'Green' } else { 'Yellow' })
    Write-Host ("    WSUS 拦截地址       : {0}" -f $(if ($wuServer) { $wuServer } else { '未设置' })) -ForegroundColor $(if ($wuServer) { 'Green' } else { 'Yellow' })
    Write-Host ("    暂停更新截止日期    : {0}" -f $(if ($pauseEnd) { $pauseEnd } else { '未暂停' })) -ForegroundColor $(if ($pauseEnd -like '2099*') { 'Green' } else { 'Yellow' })

    Write-Host ''
    Write-Host '[3] 开机防复活守护任务' -ForegroundColor White
    $guardTask = Get-ScheduledTask -TaskName $GuardTaskName -ErrorAction SilentlyContinue
    if ($guardTask) {
        Write-Host ("    守护任务状态        : 已部署 ({0})" -f $guardTask.State) -ForegroundColor Green
    } else {
        Write-Host '    守护任务状态        : 未部署' -ForegroundColor Yellow
    }

    Write-Host ''
    Write-Host '[4] 系统更新计划任务统计' -ForegroundColor White
    foreach ($taskPath in $TargetTaskPaths) {
        $tasks = @(Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue)
        if ($tasks.Count -gt 0) {
            $disabledCount = @($tasks | Where-Object { $_.State -eq 'Disabled' }).Count
            $color = if ($disabledCount -eq $tasks.Count) { 'Green' } else { 'Yellow' }
            Write-Host ("    {0,-40} : {1}/{2} 已禁用" -f $taskPath, $disabledCount, $tasks.Count) -ForegroundColor $color
        }
    }
    Write-Host '===========================================================' -ForegroundColor Cyan
}

function Show-InteractiveMenu {
    while ($true) {
        Clear-Host
        Write-Host '============================================================' -ForegroundColor Cyan
        Write-Host '        Windows 10/11 永久禁用自动更新工具 (可完全恢复)     ' -ForegroundColor Cyan
        Write-Host '============================================================' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  [1] 强力永久禁用 Windows 更新（推荐）' -ForegroundColor Green
        Write-Host '      禁用核心服务 + 组策略/WSUS拦截 + 暂停至2099年' -ForegroundColor DarkGray
        Write-Host '      + 禁用更新计划任务 + 清缓存 + 部署开机防复活守护' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  [2] 极致锁死模式（在 [1] 基础上额外禁止 SYSTEM 修改服务注册表）' -ForegroundColor Magenta
        Write-Host '      适合曾被系统反复复活更新的电脑，同样可由 [4] 完整恢复' -ForegroundColor DarkGray
        Write-Host ''
        Write-Host '  [3] 查看当前 Windows 更新防护状态' -ForegroundColor Cyan
        Write-Host ''
        Write-Host '  [4] 一键完全恢复 Windows 更新（还原全部设置）' -ForegroundColor Yellow
        Write-Host ''
        Write-Host '  [0] 退出' -ForegroundColor White
        Write-Host ''
        Write-Host '============================================================' -ForegroundColor Cyan

        $choice = Read-Host '请输入选项编号 (0-4)'
        switch ($choice.Trim()) {
            '1' {
                Invoke-DisableAll -LockRegistry $false
                Write-Host ''
                Read-Host '按回车键返回主菜单'
            }
            '2' {
                Invoke-DisableAll -LockRegistry $true
                Write-Host ''
                Read-Host '按回车键返回主菜单'
            }
            '3' {
                Show-UpdateStatus
                Write-Host ''
                Read-Host '按回车键返回主菜单'
            }
            '4' {
                Invoke-RestoreAll
                Write-Host ''
                Read-Host '按回车键返回主菜单'
            }
            '0' {
                return
            }
            default {
                Write-Host '无效选项，请重新输入。' -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
    }
}

# ==============================================================================
# 主入口
# ==============================================================================
if ($Mode -ne 'Status' -and -not (Test-IsAdmin)) {
    Write-Host '[错误] 请以管理员身份运行本脚本（直接双击“禁用Windows更新.bat”会自动提权）。' -ForegroundColor Red
    if ($Mode -eq 'Menu') { Read-Host '按回车键退出' }
    exit 1
}

switch ($Mode) {
    'Menu'    { Show-InteractiveMenu }
    'Disable' { Invoke-DisableAll -LockRegistry $false }
    'Lock'    { Invoke-DisableAll -LockRegistry $true }
    'Restore' { Invoke-RestoreAll }
    'Status'  { Show-UpdateStatus }
    'Enforce' { Invoke-EnforceSilent }
}
