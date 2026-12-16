## Windows x64 预发布版 / Preview

新增桌面工作台、报告中心和扫描偏好。使用开始菜单或 `CodeSentinel.exe --gui` 打开。终端和自动化命令继续可用。

本版使用独立的安装目录和卸载项。可选安装包、便携 ZIP 或独立 EXE。GitHub 签名证明可验证构建来源。EXE 未嵌入 Authenticode 签名，Windows 仍可能显示“未知发布者”。请保留系统安全设置。Windows 10 尚未实机验证。

The installer uses a separate preview directory and uninstall entry. CI exercises the x64 package on Windows Server 2025 and Windows 11 Arm under x64 emulation. Windows 10 remains unverified. GitHub provenance covers the three downloads, manifest and checksum list. Windows may still show Unknown Publisher.

Download the installer and `provenance.sigstore.json` together. Verify with GitHub CLI before installing. Substitute the ZIP or standalone executable name to check another download.

```powershell
gh attestation verify .\CodeSentinel-Setup-x64-v2.2.0-rc.1.exe --repo superFRANK666/CodeSentinel --signer-workflow superFRANK666/CodeSentinel/.github/workflows/ci.yml --source-ref refs/heads/master --bundle .\provenance.sigstore.json
```

[稳定版 / Stable release](https://github.com/superFRANK666/CodeSentinel/releases/latest)
