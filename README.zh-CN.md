<p align="right"><a href="README.md">English</a></p>

# CodeSentinel

**稳定版 v2.1.0**

[Windows x64 Setup](https://github.com/superFRANK666/CodeSentinel/releases/download/v2.1.0/CodeSentinel-Setup-x64-v2.1.0.exe) · [ZIP](https://github.com/superFRANK666/CodeSentinel/releases/download/v2.1.0/CodeSentinel-Windows-v2.1.0.zip) · [SHA-256](https://github.com/superFRANK666/CodeSentinel/releases/download/v2.1.0/checksums.txt)

## 桌面预览版 2.2.0-rc.1

当前源码新增桌面界面。上方稳定版尚未包含此功能。在 Python 3.10+ 和 Tk 环境中运行 `python -m pip install .`，再运行 `codesentinel --gui`。新构建的 Windows 安装包可从开始菜单启动，也支持 `CodeSentinel.exe --gui`。

- **开始扫描** 选择文件或目录，默认本地处理。AI 模式需要设置环境变量 `OPENAI_API_KEY` 并逐次确认。
- **报告中心** 按 Ctrl/⌘ + F 搜索目标或日期，按状态筛选，打开、导出或删除本地记录。按住 Ctrl 或 ⌘ 选中两次扫描即可对比，也可以导入两份 JSON。
- **设置与诊断** 在侧栏切换深浅主题，配置并发数、最低风险级别和缓存。桌面偏好不会改变原有 CLI 或 PowerShell 配置。
- **使用帮助** 提供操作和隐私提示。报告可能含代码片段，导出前请检查。

## 核心能力

- 多语言扫描：Python、JavaScript、TypeScript（可扩展）
- 双模式分析：本地确定性分析 + 可选 AI 辅助分析
- Secret 扫描：模式、熵值与上下文联合检测
- 依赖风险扫描：manifest/lockfile 风险与策略支持
- 多格式输出：JSON、SARIF、Markdown、HTML、XML、控制台
- 增量扫描：基于文件哈希的差异扫描
- 策略引擎：严重级别/置信度阈值与 CI 策略配置
- 基线抑制：基于指纹的已知问题抑制
- 可移植退出码：适合自动化流水线

## 在 macOS、Linux 或 Windows 上运行源码

在 Python 3.10 及以上版本的虚拟环境中运行下列命令。

```sh
python -m pip install .
codesentinel src --format html --output reports/audit.html
codesentinel src --workers 2 --progress --format json > reports/audit.json
```

Python 入口默认只在本地分析。HTML 报告支持按路径搜索、折叠文件和筛选未完成项。JSON 的 `summary.failed_files` 和 `summary.cache_hits` 分别显示未完成文件数和缓存命中数。扫描完成退出码为 0，扫描不完整为 1。策略门禁和 SARIF 使用 Windows 包装器。

选择 AI 或混合模式可能向外部服务发送源码，正则脱敏无法保证清除所有敏感信息。缓存与报告中可能保留代码片段，可用 `--no-cache` 禁用缓存。插件目录需通过 `CODESENTINEL_PLUGIN_DIR` 显式指定。JS 和 TS 依赖安装方法见 [Python CLI 指南](docs/python-cli.md)。

## 离线对比两次扫描

在终端中运行不带参数的 `codesentinel` 或 `CodeSentinel.exe`，进入「报告中心」保存本地快照或对比报告。原快捷键 6 和 7 仍可用。

也可以先用仓库自带的模拟数据体验。打开生成的 HTML，点击状态数字筛选，也可以搜索文件和规则、查看位置变化或打印筛选结果。

```sh
codesentinel compare examples/review/before.json examples/review/after.json -f html -o reports/changes.html
```

在同一项目根目录分别保存修改前后的精简快照，再按新增和升级的条目判断是否通过 CI。

```sh
codesentinel src --no-cache -f snapshot -o reports/before.json
# 修改代码后再次运行
codesentinel src --no-cache -f snapshot -o reports/after.json
codesentinel compare reports/before.json reports/after.json --fail-on-new high -f json -o reports/changes.json
```

- 新增或升级到高危及以上时，示例命令返回 11。两次范围不完整、文件缺失或设置不可比时优先返回 12，报告仍会保存。未再出现的条目需要人工确认修复情况。
- 快照保留相对路径、规则名、位置和可选的片段摘要，适合内部保存。向团队共享统计时，可在对比命令后加 `--summary-only` 隐去路径与规则名。
- 使用本次源码构建的 Windows 版本，也可运行 `.\codesentinel.cmd compare current.json -DiffFrom previous.json -Format html -Output changes.html`。详见[离线对比指南](docs/report-review.md)。

## Windows 发布版快速开始（需要 PowerShell 7+）

```powershell
# 检查版本与环境
.\codesentinel.cmd spec-version
.\codesentinel.cmd doctor -Format json

# 扫描当前目录并输出 JSON
.\codesentinel.cmd scan . -Format json -Output report.json

# 启用 secrets + deps 并输出 SARIF
.\codesentinel.cmd scan . -Enable secrets,deps -Format sarif -Output report.sarif
```

## 安装与配置

1. 下载并解压发布包
2. 在 PowerShell 中进入目录
3. 运行 `.\codesentinel.cmd spec-version` 验证

如需 AI 分析：

1. 将 `.env.example` 复制为 `.env`
2. 填写 `OPENAI_API_KEY`

详细说明见 [INSTALLATION.md](INSTALLATION.md)。

## 架构分层

```text
codesentinel.cmd
  └─ codesentinel.ps1
       └─ CodeSentinel.exe
```

`codesentinel.ps1` 负责稳定 CLI 合约、配置合并、范围过滤、策略决策和输出标准化。

## 仓库目录说明

- `src/`：应用层、核心分析接口与基础设施实现
- `tests/`：单元与集成测试
- `test-fixtures/`：golden 样例与模拟扫描目标
- `docs/`：规范、架构说明、路线图与实现状态文档
- `schemas/`：报告、配置、策略、baseline、batch 清单等 JSON Schema
- `scripts/`：发布与环境初始化脚本
- `config/`：默认配置模板
- `rulepacks/` 与 `policies/`：内置规则索引与策略包
- `release/`：发布产物相关说明

## 常用命令

- `scan [target]`：执行扫描
- `doctor`：环境诊断
- `config-validate`：配置校验
- `spec-version`：输出规范版本
- `rules-list`：列出规则包
- `rules-pin`：写入规则锁定文件
- `baseline-create`：生成 baseline
- `batch-scan`：按清单执行组合扫描

## 退出码

- `0`：成功（无阻断）
- `10`：发现问题
- `11`：触发策略阻断
- `12`：部分结果（非完整覆盖）
- `20`：用法错误
- `30`：配置错误
- `40`：运行时错误
- `50`：依赖错误
- `60`：内部错误

## 文档入口

- [CLI 规范](docs/CLI_SPEC_v2.md)
- [实现状态](docs/IMPLEMENTATION_STATUS.md)
- [路线图](docs/ROADMAP.md)
- [变更日志](CHANGELOG.md)

## 许可证

[MIT](LICENSE)
