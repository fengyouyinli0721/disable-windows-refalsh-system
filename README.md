# Windows 10/11 永久禁用自动更新工具

一套用于彻底禁用 Windows 10/11 自动更新的脚本工具，提供**多层拦截 + 开机防复活守护 + 一键完整恢复**。

## 文件说明

- `禁用Windows更新.bat`：双击启动器，自动请求管理员（UAC）权限并打开交互式菜单。
- `win_update_blocker.ps1`：核心 PowerShell 脚本，支持菜单交互与命令行参数调用。

## 快速使用

1. 下载本仓库所有文件到同一目录。
2. 双击运行 **`禁用Windows更新.bat`**，在 UAC 提示中点击 **是**。
3. 根据菜单输入对应编号并回车：
   - **`[1]` 强力永久禁用 Windows 更新（推荐）**：执行 6 层全面禁用并部署开机防复活守护，建议重启一次电脑生效。
   - **`[2]` 极致锁死模式**：在 `[1]` 的基础上，额外锁定核心更新服务的注册表写入权限（禁止 `SYSTEM` 修改），适合曾被系统反复复活更新的电脑。
   - **`[3]` 查看当前 Windows 更新防护状态**：检查核心服务、组策略、暂停期限、守护任务及计划任务状态。
   - **`[4]` 一键完全恢复 Windows 更新**：完整卸载守护任务、解除注册表权限锁并恢复系统默认更新设置。

### 命令行模式

也可以在管理员权限的 PowerShell 中直接传参运行：

```powershell
# 强力永久禁用
powershell -ExecutionPolicy Bypass -File .\win_update_blocker.ps1 -Mode Disable

# 极致锁死模式
powershell -ExecutionPolicy Bypass -File .\win_update_blocker.ps1 -Mode Lock

# 查看当前防护状态（无需管理员权限）
powershell -ExecutionPolicy Bypass -File .\win_update_blocker.ps1 -Mode Status

# 一键完全恢复
powershell -ExecutionPolicy Bypass -File .\win_update_blocker.ps1 -Mode Restore
```

## 防护机制

1. **核心服务禁用**：停止并禁用 `wuauserv`、`UsoSvc`、`WaaSMedicSvc`、`uhssvc`（自动提权接管受保护注册表项），并清空服务失败自动重启策略。
2. **组策略与本地 WSUS 拦截**：写入 `WindowsUpdate` 策略项禁止连网检查更新和自动替换驱动，并将更新服务器指向本地无效地址 `http://127.0.0.1`。
3. **暂停更新至 2099 年**：延长更新暂停截止时间至 `2099-12-31`，同时消除家庭版/专业版催更弹窗。
4. **禁用更新计划任务**：禁用 `\Microsoft\Windows\WindowsUpdate\`、`\UpdateOrchestrator\`、`\WaaSMedic\` 下的扫描与自愈任务。
5. **清理待安装缓存**：清空 `C:\Windows\SoftwareDistribution\Download` 中的未安装更新缓存，防止重启偷跑安装。
6. **开机防复活守护（无后台常驻）**：注册 `SYSTEM` 权限计划任务 `WinUpdatePermanentBlocker_Guard`（副本位于 `C:\ProgramData\WinUpdateBlocker`），每次开机延迟 30 秒及每日定时复查，若发现服务或计划任务被系统暗中恢复则自动重新禁用。

## 注意事项

- 禁用期间，**Microsoft Store 应用下载/更新、Windows 可选功能（如 WSL / Hyper-V / 语言包）、系统安全补丁以及通过 Windows Update 自动下发的驱动**会一并暂停。
- 需要更新或安装商店应用时，运行本工具选择 **`[4]`** 即可一键恢复，完成后再选 **`[1]`** 重新禁用。
