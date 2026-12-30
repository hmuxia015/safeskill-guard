# safeskill-guard

联动 [SafeSkill](https://safeskill.cn) 安全检测平台，为 DeepSeek Harness 做插件安全守门：每次下载/安装插件时自动检测，恶意拦截、可疑告警，把检测结论告诉用户，防止恶意插件被利用。

A DeepSeek Harness plugin guard that scans plugins against [SafeSkill](https://safeskill.cn) on install — blocks malicious, warns on suspicious, and reports every verdict.

## 功能特性

- **三层防护**：安装前拦截（真正拦住）+ 安装后旁路复检 + 手动扫描工具
- **省配额**：白名单（信任插件跳过检测）+ 缓存（检测过的插件不重复提交）
- **完整面板**（设置 → 安全检测）：API Key 管理、已装插件列表 + 单个/一键检测、白名单、检测历史
- **持久化**：白名单、缓存、检测历史跨重启保留

## 要求

- DeepSeek Harness `^0.4.0-rc.1`（即 0.4.0-rc.1 及以上 0.4.x 版本）

Requires DeepSeek Harness `^0.4.0-rc.1` (0.4.x).

## 安装

在 DeepSeek Harness 的「插件」页面点「添加插件」，输入 `safeskill-guard` 安装；或命令行：

```sh
dsh plugin --profile <profile> add safeskill-guard
```

## 配置

安装后，打开「设置 → 安全检测」，在 API Key 卡片里填入你的 SafeSkill API Key（到 [safeskill.cn](https://safeskill.cn) 注册后在用户中心获取）。保存时自动验证有效性，更新即时生效、无需重启。

其余策略项（是否拦截恶意、是否询问可疑、是否自动禁用等）在插件设置里按需调整。

## 使用

- 面板里点某个插件的「检测」，或「一键全部检测」，直接出报告；
- 或在对话中让 Agent 调用 `safeskill_scan`（检测任意插件/目录/URL）、`safeskill_whitelist`（管理白名单）。

## 外部服务

本插件仅与 [SafeSkill](https://safeskill.cn)（`https://api.safeskill.cn`）通信：提交插件源码包做安全检测、拉取检测报告。不访问任何其他外部服务，不收集用户数据。API Key 存放在本机插件配置中。

## License

[MIT](LICENSE)
