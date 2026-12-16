# CodeSentinel v2.1.0 · Windows x64

推荐下载 **CodeSentinel-Setup-x64-v2.1.0.exe**，按当前用户安装，无需管理员权限。需要免安装完整工具包时请选择 **CodeSentinel-Windows-v2.1.0.zip**。独立 **CodeSentinel.exe** 包含核心扫描、快照和报告对比，CMD 和 PowerShell 包装器随安装包及 ZIP 提供。

- 新增离线报告对比、精简快照和 CI 新增问题门槛。交互菜单第 6、7 项可直接使用。
- HTML 报告支持搜索、按严重级别筛选、按页浏览和打印。共享统计时可使用 `--summary-only`。
- 改善低配置设备的并发控制、弱网超时和不完整扫描提示。
- 保持包装器协议与报告格式版本 2.0.0。包装器需要 PowerShell 7，核心 EXE 无需另装 Python。

Windows x64 users can choose the per-user installer, portable ZIP or standalone CLI. For the complete wrapper and examples use Setup or ZIP. Check downloads with SHA-256 against `checksums.txt`. The executables are unsigned. User configuration and locally created reports can remain after uninstall.

```powershell
Get-FileHash .\CodeSentinel-Setup-x64-v2.1.0.exe -Algorithm SHA256
.\CodeSentinel.exe --version
.\CodeSentinel.exe compare --help
```

[安装指南](https://github.com/superFRANK666/CodeSentinel/blob/v2.1.0/INSTALLATION.md) · [报告对比](https://github.com/superFRANK666/CodeSentinel/blob/v2.1.0/docs/report-review.md)
