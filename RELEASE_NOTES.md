# CodeSentinel v2.1.1 · Windows x64

推荐下载 **CodeSentinel-Setup-x64-v2.1.1.exe**，按当前用户安装，无需管理员权限。需要免安装完整工具包时请选择 **CodeSentinel-Windows-v2.1.1.zip**。独立 **CodeSentinel.exe** 包含核心扫描、快照和报告对比，CMD 和 PowerShell 包装器随安装包及 ZIP 提供。

- 正式发布前分别验证安装程序和独立程序的 Authenticode 签名、证书主体和时间戳。
- Windows 10 和 11 桌面验证包括便携版、安装、中文路径、功能回归及卸载。
- SHA-256 清单采用 LF 换行，兼容 Windows 和 macOS 校验工具。
- 保持包装器协议与报告格式版本 2.0.0。包装器需要 PowerShell 7，核心 EXE 无需另装 Python。

Windows x64 users can choose the per-user installer, portable ZIP or standalone CLI. For the complete wrapper and examples use Setup or ZIP. Check downloads with SHA-256 against `checksums.txt`. Verify each Authenticode signature before installation. SmartScreen reputation is evaluated separately. User configuration and locally created reports can remain after uninstall.

```powershell
Get-FileHash .\CodeSentinel-Setup-x64-v2.1.1.exe -Algorithm SHA256
.\CodeSentinel.exe --version
.\CodeSentinel.exe compare --help
```

[安装指南](https://github.com/superFRANK666/CodeSentinel/blob/v2.1.1/INSTALLATION.md) · [报告对比](https://github.com/superFRANK666/CodeSentinel/blob/v2.1.1/docs/report-review.md)
