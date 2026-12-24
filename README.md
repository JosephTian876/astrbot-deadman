<div align="center">

# astrbot-deadman

**跨平台零服务器死手开关引擎 · 为 AstrBot 与通用目录打造的深度脱敏归档移交方案**

[![License: MIT](https://img.shields.io/badge/License-MIT-0F8A5F.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/JosephTian876/astrbot-deadman?color=C92B24&label=Release)](https://github.com/JosephTian876/astrbot-deadman/releases/latest)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-2563EB.svg)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Docker-475569.svg)](#3-分钟快速上手)
[![Zero-Leak Audit](https://img.shields.io/badge/Audit-7%2F7%20Zero--Leak%20Gates-C9353F.svg)](SECURITY.md)

**简体中文** | [English](README_EN.md)

</div>

---

`astrbot-deadman` 是一套开源（MIT）、跨平台、无需自建云服务器的**本地 + GitHub 私有库双保险死手开关（Dead-Man's Switch）与深度脱敏归档引擎**。

当你持续失联超过设定阈值（默认 72 小时）且未在本地倒计时窗口或手机端拦截时，它会自动将预先完成**深度脱敏与 7/7 零泄漏审计**的私有仓库切换为公开（或交付给持有密码的亲友），同时向预设联系人发送通知与详尽的恢复指南，让你长期陪伴社区的 **AstrBot 机器人记忆与人设**（或任意指定目录的数字资产）得以安全延续。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-overview-zh-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/hero-overview-zh-light.webp" />
    <img src="docs/screenshots/hero-overview-zh-dark.webp" alt="astrbot-deadman 黑匣子控制台全景（自动适配 GitHub 深/浅色模式）" width="100%" />
  </picture>
</p>

<p align="center">
  <sub>黑匣子主控台驾驶舱 · 自动适配你的 GitHub 深/浅色模式（内置 3D 物理安全保护盖、72h 精密微点阵倒计时与四铆钉寄语铭牌）</sub>
</p>

<details>
<summary>🎨 展开同屏对比：黑曜石暗黑 × 暖白博朗陶瓷浅色双主题</summary>
<br />
<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/hero-overview-zh-dark.webp" alt="黑曜石暗黑主题" width="100%" />
      <sub><strong>黑曜石钨钢暗黑主题</strong>（Obsidian Tungsten）</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/hero-overview-zh-light.webp" alt="暖白博朗陶瓷浅色主题" width="100%" />
      <sub><strong>暖白博朗陶瓷浅色主题</strong>（Warm Braun Alabaster Ceramic）</sub>
    </td>
  </tr>
</table>
</details>

---

## 何时适合使用 / 何时不适合使用

开源安全工具的第一原则是坦诚边界。在启用前，请确认它是否匹配你的需求：

| ✅ 适合使用的场景 | ❌ 不适合使用的场景 |
| :--- | :--- |
| 长期运营 **AstrBot** 群聊机器人，希望意外失联后将「干净的群聊记忆、人设、插件配置与迁移指南」安全移交给群友或社区继任者 | **替代法律遗嘱、公证文件或遗产分配工具**（本工具不具备任何法律效力，详见 [DISCLAIMER.md](DISCLAIMER.md)） |
| 需要把任意本地目录（笔记、项目归档、创作手稿）做成带「48h 预警 + 72h 触发 + 可选 AEAD 加密」的零服务器托管保险箱 | **直接以明文托管密码库、银行凭证、助记词或未加密的敏感私聊记录**（密码请用专业密码管理器；若需留存私聊给亲友，强烈建议开启 `ADME1` AEAD 加密） |
| 电脑可能长期关机、断电或跑在无桌面 Linux/NAS/Docker 上，需要 **GitHub 私有库 + Actions** 实现无额外 VPS 成本的云端兜底 | **期望自动识别并抹除图片/截图里的文字、照片 EXIF、语音声纹等二进制多媒体隐私**（文本/SQLite 审计无法审查图像与音频内容） |
| 需要随时用手机（GitHub Mobile App）在出差或假期一键暂停、恢复或重置计时，拒绝误触发 | **要求秒级精确触发**（GitHub Actions `cron` 调度受平台队列影响，存在数分钟至数十分钟弹性延迟） |

---

## 核心特性一览

- **零服务器双保险 + 双独立开机自启开关**：本机守护（Task Scheduler / `systemd` / `launchd` / Docker Daemon）与 GitHub 私有库 Actions 看门狗互相兜底；控制台「开机自启与后台守护」提供两个独立开关——**「开机静默守护」**（登录即刻唤醒 + 每 15 分钟静默巡检心跳 + 每日补跑快照，**平时 0 MB 常驻内存**）与可选的**「开机静默启动 Web 控制台」**（登录后台静默监听端口、绝不自动弹出浏览器，方便随时秒开或接收外部 Webhook 续命）；平时仓库锁定 `PRIVATE`，本机关机后云端无缝接管，触发后自动写入 `trigger_locked` 只读锁防止误覆盖。
- **AstrBot 18 平台通用脱敏 + 3 档私聊策略 + 4 档插件管理**：严格按 `split(":", 2)` 解析全部 18 个内置平台（含 AstrBot 4.30+ 规范 UMO 群聊去重、停用平台折叠，以及 Telegram `#`、WebChat `!`、飞书/Misskey `%`、微信 `@`、钉钉 `+/=`、Matrix `:` 与 `unique_session=True` 复合会话）；私聊默认 **`strip_all`（清除全部私聊）**，亦可按需切换 **`whitelist_only`（仅保留白名单私聊，未选陌生人私聊仍由审计门禁 3/5/7 硬拦截）** 或 **`keep_all`（保留全部私聊）**——无论哪种模式，API 密钥、Token、中转站、`admins_id`、Cookie、OS 本机路径与自定义敏感词始终 **100% 强制脱敏**。
- **智能插件识别与 4 档处置策略**：零依赖自动解析插件中文名与简介（`metadata.yaml` + `.astrbot-plugin/i18n/`）、自动识别 **`已卸载残留`** 孤儿数据目录，并提供一键预设、批量管理、可展开 `plugin_data/` 文件抽屉与悬浮说明提示；未知第三方插件默认 **`仅留插件·不含数据`（`holdback`）**。
- **独立 7/7 零泄漏审计门禁 & ~3.6× 高速 SQLite 清洗引擎**：归档构建后在独立黑盒校验器中依次跑完 7 道硬拦截门禁（清单 SHA-256、禁用路径与运行时 DB、主人与私聊策略核验、密钥含 AstrBot OpenAPI `abk_*` 与中转站、SQLite `secure_delete` / `VACUUM` 残影与 FTS5 完整性、OS 用户路径与自定义敏感词、主库关系链与安全表不变量），配合优化后的 SQLite 批量清洗管线（大型数据库处理提速约 **3.6×**）；**只要任意一门命中 ≥ 1 条，立即销毁本地产物并中止上传**。
- **通用目录适配器（`folder`）**：不局限于 AstrBot，可打包任意目录；支持 `.deadmanignore`、严格反符号链接/NTFS 联接逃逸检查、**运行目录与密钥状态自动自排除**（自动排除嵌套的 `state_dir`/`secrets_dir`/`output_dir`/`workdir`、`.master_key` 与 `local_state.json` 并由审计门禁硬拦截）、活态 WAL SQLite 只读安全快照、`scan_only` / `scrub_and_audit` 双模式与 ZIP64 自动分卷。
- **可选 AEAD 加密归档模式（默认关闭）**：默认公开脱敏归档以实现社区零门槛恢复；若移交对象仅限持有口令的亲友，可一键开启 `ADME1` 流式认证加密（`AES-256-GCM` + `scrypt`），发布时自动附带零依赖离线解密脚本 `decrypt_archive.py`。
- **云端 48h 离线预警 + 公开后 IM 群聊/私聊自动告别与防重复去重**：即使本机已关机断网，云端 Actions 满 48h 仍会通过预设通道向你发出离线预警；超时公开后自动向 `Trusted Contacts`（Webhook / SMTP）与**公开后 IM 群聊/私聊告别目标**发送仓库链接与双语 `RESTORE-GUIDE.md` 指引——原生支持 **AstrBot OpenAPI（18 平台通用推送）** 与 **OneBot v11 HTTP 协议**（支持原生 `@全体成员` / `@指定群友` 与无权限时的 **2 层自动降级重试**），配合 **Local ↔ Cloud 双向防重复投递去重**、每条目标独立的 **`im_token_*` SecretStore 凭证隔离**（绝不落盘明文 `config.json`），以及控制台内安全的**三按钮演练发送确认弹窗**（默认屏蔽 `@` 并发送温和测试语，绝不误惊扰群友）。
- **AstrBot 主人聊天自动保活**：无头服务器没有键鼠操作也没关系——以只读模式（`mode=ro`）监测主人在 AstrBot 的真实发言（`turn.started` 且 `trigger.kind IN ('agent', 'im_wake')`），**严格过滤机器人定时任务 `cron` 与 `subagent` 防止假活跃**。
- **10 平台零依赖 Webhook 通知中心（含云端原生 `@提及`）**：纯 Python 标准库实现，内置 **Telegram、Discord、Bark、Server酱、PushPlus、飞书、钉钉、企业微信、ntfy、Generic JSON**，支持公开后 10 平台云端 Webhook 原生 `@提及` 语法、云端同步自动过滤本地回环地址，并支持 AstrBot OpenAPI、OneBot v11、桌面通知与 SMTP 邮件，全部可在控制台逐条在线测试。
- **PAT 过期监控 & 60 天 Actions 防停用看门狗**：本地与云端均读取 GitHub 响应头监测 Fine-Grained PAT 有效期并在 `30d / 7d / 1d / expired` 分级预警；云端每 ≥45 天向独立 `state/cloud_state.json` 写入看门狗心跳防止 GitHub 60 天自动停用定时任务，且绝不污染 `heartbeat.json` 里的 `last_alive_utc`。
- **模块化双语黑匣子 Web 控制台 + 4 步向导 + Demo 演练模式**：零构建原生 ES 模块前端（无外部 CDN），工业仪表风格深/浅双主题（`中文 / EN` 即时切换），集成**向导与规则页统一的数据范围选择器**、带脏状态标签与 `Ctrl+S` 的**底部悬浮保存栏**、**3+4 均衡排布的 7 道审计门禁矩阵**、**动态交互式原理架构图**、物理掀盖安全锁、实时 SSE 构建日志与零风险 `astrbot-deadman demo` 体验模式。

---

## 界面与交互画廊

<p align="center">
  <img src="docs/screenshots/motion-cockpit-zh.gif" alt="3D 安全保护盖掀盖、正式上膛核验窗与深/浅主题一帧原子切换实机演示" width="88%" />
</p>
<p align="center">
  <sub>实机交互动效：掀开 3D 博朗红安全保护盖 → 触发 4/4 上膛核验窗 → 一帧原子切换暖白陶瓷主题 → 重置计时翠绿脉冲</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-wizard-zh.webp" alt="4 步零门槛新手向导" width="100%" />
      <br />
      <sub><strong>① 4 步零门槛新手向导</strong> · 全程图形化配置与 2×2 就绪总览，免手写 YAML</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-scope-plugins-zh.webp" alt="3 档私聊策略与 4 档插件快配" width="100%" />
      <br />
      <sub><strong>② 3 档私聊 + 4 档插件快配</strong> · 自动识别插件中文名、已卸载残留与大白话悬停气泡</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-audit-zh.webp" alt="7/7 零泄漏审计门禁矩阵" width="100%" />
      <br />
      <sub><strong>③ 7/7 零泄漏独立审计矩阵</strong> · 任意门禁命中即中止上传，醒目核验 <code>0 泄露</code></sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-autostart-notify-zh.webp" alt="双独立开机自启与 10 平台通知中心" width="100%" />
      <br />
      <sub><strong>④ 双开机自启 + 10 平台通知中心</strong> · 0 MB 静默守护、可选后台控制台与多通道 Webhook</sub>
    </td>
  </tr>
</table>

---

## 工作原理与双保险架构

<p align="center">
  <img src="docs/astrbot-deadman-architecture.png" alt="astrbot-deadman 本地与云端双保险工作原理架构图" width="100%" />
</p>

---

## 与现有开源死手项目对比

每个项目都有其擅长的定位。下表基于公开仓库特性进行客观对比，帮助你选出最合适的工具：

| 维度 | `astrbot-deadman` (MIT) | 离线恢复包类<br>*(如 `rememory`)* | 自托管 VPS 死手类<br>*(如 `lastsignal` / `dead-mans-switch` / `aeterna`)* | 运维心跳告警类<br>*(如 `deadcheck`)* |
| :--- | :---: | :---: | :---: | :---: |
| **是否需要常驻自建 VPS** | **不需要**（本机 + GitHub 私有库） | 不需要（纯静态） | 需要（单机宕机/欠费即失效） | 需要或外部托管 |
| **大体积归档 & 自动分卷** | **支持**（ZIP64 + >1.8 GiB 自动分卷 + 双层 SHA-256） | 小中型静态包 | 多为纯文本 / 轻量文件 | 仅告警，无归档 |
| **隐私深度脱敏 & 7/7 审计** | **内置**（AstrBot 18 平台 + 4 档插件 + 通用目录） | 不适用 | 无 | 无 |
| **被动活跃检测** | **OS 键鼠 + AstrBot 真人对话 + Webhook** | 无 | 仅手动点击/邮件/Webhook | 仅主动 Ping |
| **本机关机云端兜底 + 48h 预警** | **支持**（GitHub Actions 看门狗） | 无自动触发 | 依赖单台 VPS 在线 | 仅告警 |
| **可选 AEAD 流式加密** | **支持**（默认关，附零依赖离线解密器） | 原生加密分片 | 部分支持 | 不适用 |
| **Web UI 向导 & 安全 Demo 模式** | **内置**（双语黑匣子 + 4 步向导 + `demo`） | 离线 HTML 恢复器 | 部分支持 | CLI / API |

---

## 3 分钟快速上手

### 🚀 Windows 小白免安装一键体验（无需安装 Python）

> **Windows 小白免安装一键体验：直接去 [Releases](https://github.com/JosephTian876/astrbot-deadman/releases/latest) 下载 `astrbot-deadman-windows-x64.exe` 双击即可运行（无需安装 Python）**

1. 前往 [**GitHub Releases**](https://github.com/JosephTian876/astrbot-deadman/releases/latest) 下载单文件可执行程序 `astrbot-deadman-windows-x64.exe`（可选对照同页 `SHA256SUMS.txt` 校验哈希）。
2. 将 `astrbot-deadman-windows-x64.exe` 放到任意固定文件夹（如 `D:\astrbot-deadman\`），**直接双击**即可自动拉起无黑框后台服务，并以独立桌面窗口打开双语黑匣子 Web 控制台。
3. **100% 绿色便携**：`config.json`、`state/`、`output/` 全部就地保存在 `.exe` 同级目录，不污染系统目录或 `%TEMP%`；命令行下同样支持全部子命令（例如 `.\astrbot-deadman-windows-x64.exe demo`、`status`、`discover`、`decrypt`、`tasks install`）。

### 0. 先体验零风险 Demo 模式（30 秒）

不想先配置 GitHub Token 或动任何本地文件？直接用内建演练数据启动控制台体验全流程：

```bash
# 方式 A：Windows 绿色版 EXE 直接运行
.\astrbot-deadman-windows-x64.exe demo

# 方式 B：Python / 跨平台环境安装后运行
pip install "astrbot-deadman[all]"
astrbot-deadman demo
```

浏览器将自动打开 `http://127.0.0.1:18972`，你可以自由体验 4 步向导、安全掀盖、4 档插件选择器、7/7 审计报告与原理图——**Demo 模式绝不读写你的真实 AstrBot 目录，也绝不发起任何 GitHub 写操作**。

### 1. Windows 桌面端（完整原生体验）

```powershell
# 推荐 Python 3.10 – 3.13
pip install "astrbot-deadman[all]"

# 启动双语 Web 控制台（独立后台进程，关闭终端窗口不受影响）
astrbot-deadman console
```

首次打开会自动弹出 **4 步引导向导**：
1. **自动扫描数据目录与隐私范围**：一键探测 AstrBot `data/`（或切换为通用目录），通过与「规则与周期」完全统一的交互式范围选择器勾选白名单群聊、确认 3 档私聊策略（默认彻底清除所有私聊），并借助自动识别的中文插件名、一键预设与 `plugin_data/` 文件抽屉确认第三方插件 4 档策略。
2. **绑定 GitHub 私有库**：新建一个**私有仓库** `<your-username>/<your-private-vault>`，填入仅授权该单仓的 Fine-Grained PAT，选择云端巡检间隔（默认 `3h ≈ 240 分钟/月`），点击「一键初始化私有库」。
3. **首次试打包与 7/7 审计**：观察实时日志跑通脱敏打包、7/7 零泄漏审计与沙箱校验。
4. **演练与收尾**：预览 5 分钟确认弹窗、测试 Webhook/邮件提醒，并在「规则与周期 → 开机自启与后台守护」中按需开启 **开机静默守护（0 MB）** 以及可选的 **开机静默启动 Web 控制台（后台静默不弹窗）**（或命令行运行 `astrbot-deadman tasks install`）。系统默认保持在 **演练模式（DRILL）**，确认一切满意后再手动掀开红色安全盖正式上膛。

### 2. Linux / macOS（桌面或无头服务器）

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "astrbot-deadman[all]"

# 桌面环境（自动打开浏览器）或无头 SSH 环境（打印访问地址）
astrbot-deadman console --no-browser

# 安装系统后台调度（Linux 自动使用 systemd --user / crontab；macOS 使用 launchd）
astrbot-deadman tasks install

# 或者直接以前台守护模式同时运行定时巡检与 Web 控制台（适合 systemd 服务 / screen / tmux）
astrbot-deadman daemon --with-console --host 127.0.0.1 --port 18972
```

> **提示**：无头 Linux 服务器没有键鼠活跃信号，建议在控制台「规则与周期」中开启 **AstrBot 主人聊天自动保活** 或 **Webhook 保活**（`POST /api/webhooks/keepalive`）。

### 3. Docker / NAS 部署（Synology / Unraid / TrueNAS / VPS）

本仓库提供多阶段非 root `Dockerfile` 与开箱即用的 `docker-compose.yml`：

```bash
git clone https://github.com/JosephTian876/astrbot-deadman.git
cd astrbot-deadman

# 1. 创建 .env（建议 chmod 600 .env）
cat <<'EOF' > .env
TZ=Asia/Shanghai
ASTRBOT_DATA_PATH=/srv/astrbot/data
ASTRBOT_DEADMAN_GITHUB_TOKEN=github_pat_REPLACE_ME
ASTRBOT_DEADMAN_CONSOLE_AUTH_TOKEN=replace-with-a-strong-passphrase
# 如需从局域网 IP 或反代域名访问，添加到逗号分隔白名单：
ASTRBOT_DEADMAN_WEB_ALLOWED_HOSTS=localhost,127.0.0.1
EOF

# 2. 启动守护进程 + 无头 Web 控制台（AstrBot 目录默认以 :ro 只读挂载）
docker compose up -d --build

# 3. 检查健康状态
docker compose ps
```

> **安全建议**：`docker-compose.yml` 默认仅监听 `127.0.0.1:18972`，推荐通过 SSH 端口转发、Tailscale 或带 HTTPS 的反向代理访问，并始终保持 `ASTRBOT_DEADMAN_WEB_HEADLESS_AUTH_ENABLED=true`。

### 常用 CLI 命令速查

| 命令 | 说明 |
| :--- | :--- |
| `astrbot-deadman console` | 启动独立后台 Web 控制台（默认 `127.0.0.1:18972`） |
| `astrbot-deadman demo` | 启动零副作用安全演练控制台 |
| `astrbot-deadman daemon --with-console --host 0.0.0.0 --port 18972` | 以单进程守护模式同时运行定时巡检与 Web 控制台 |
| `astrbot-deadman discover` | 只读扫描 AstrBot 或目标目录，预览群聊与插件风险分类 |
| `astrbot-deadman backup-sync` | 执行完整脱敏打包 → 7/7 审计 → 校验 → 原子上传到私有 Release |
| `astrbot-deadman status` | 查看当前阶段、剩余倒计时、活跃信号与云端/PAT 状态 |
| `astrbot-deadman heartbeat` | 手动上报一次保活心跳并重置倒计时 |
| `astrbot-deadman pause` / `resume` | 暂停或恢复监控（带时间戳同步云端） |
| `astrbot-deadman arm` / `disarm` | 正式上膛或退回演练模式 |
| `astrbot-deadman unlock-trigger` | 触发公开后显式解除 `trigger_locked` 只读锁 |
| `astrbot-deadman decrypt <file.enc>` | 使用口令解密 `ADME1` 加密归档 |
| `astrbot-deadman tasks {install\|uninstall\|status} [--scope guardian\|web\|all]` | 安装、卸载或查看系统定时任务（`guardian` 守护任务 / `web` 控制台静默自启 / `all` 全部） |

---

## 3 档私聊策略与 4 档第三方插件处置说明

### 3 档私聊处置策略（默认最安全）

无论你选择哪种私聊保留策略，**API 密钥、机器人 Token、私有中转站、`admins_id`（强制重置为 `["astrbot"]`）、Cookie、`api_keys`/`attachments` 等敏感表、OS 本机用户路径与自定义敏感词均始终 100% 强制脱敏**，绝不因保留私聊而放宽：

| 私聊策略 | 配置值 | 保留范围 | 审计门禁 3 / 5 / 7 保障 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **彻底清除所有私聊**<br>*(默认)* | `strip_all` | 仅保留白名单群聊与机器人设定；清除全部 IM 私聊与 WebChat | 强制核验文本、SQLite 行、FTS5 与原始空闲页零私聊/主人身份残留 | 公开移交社区群友（最安全默认） |
| **仅保留白名单私聊** | `whitelist_only` | 仅保留显式勾选的白名单私聊及其关联插件记忆 | 仅放行已选会话，**所有未选陌生人私聊仍由门禁 3/5/7 硬拦截** | 向特定亲友移交精选回忆（建议配合 AEAD 加密） |
| **保留全部私聊** | `keep_all` | 保留全部 IM 私聊、WebChat 线程与插件私聊记忆 | 保留私聊记录并明确写入审计摘要；密钥、路径、`admins_id` 与安全表依旧硬拦截 | 私人完整备份或亲友持口令解密（强烈建议开启 AEAD 加密） |

### 4 档第三方插件处置策略与智能管理器

AstrBot 生态拥有大量社区插件，其数据结构各不相同。控制台会自动解析插件中文名与简介（读取 `metadata.yaml` 与 `.astrbot-plugin/i18n/`），标记已卸载却仍遗留目录的 **`已卸载残留`** 插件，支持**一键预设**（`一键推荐配置` / `排除已卸载残留` / `未知插件全设「仅留插件」`）、多选**批量管理**、点击体积徽章展开 **`plugin_data/` 文件抽屉**，以及每个档位的**悬浮解释提示**：

| 档位 | 策略值（界面名称） | 插件源码 | 插件配置 | `plugin_data/` 数据 | 适用对象与说明 |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **1 档** | `rule`<br>*规则脱敏* | 清理运行时 DB/日志后保留 | 3 层自动脱敏 | **按声明式 JSON 规则精准脱敏** | 匹配内置或用户自定义 `plugin_rules/<id>.json` 的插件（内置覆盖记忆伴侣、群管理、积分系统、视频订阅、地图/私聊伴侣等 6 类规则，并自动联动私聊策略） |
| **2 档** | `holdback`<br>*仅留插件·不含数据（默认）* | 清理运行时 DB/日志/Cookie 后保留 | 3 层自动脱敏 | **跳过不入包**（并在 `RESTORE-GUIDE.md` 注明） | **所有未命中规则的未知第三方插件默认归入此档**。恢复后插件功能结构完整可用，同时 100% 阻断未知隐私数据泄漏 |
| **3 档** | `generic_scrub`<br>*通用清洗* | 清理后保留 | 3 层自动脱敏 | **用户显式授权的通用深度清洗** | 递归清洗 JSON/文本/SQLite（按私聊策略清理未放行私聊、重映射群号、强制 `PRAGMA secure_delete=ON` + 重建 FTS5 + `VACUUM`），并同样接受 7/7 审计门禁检查 |
| **4 档** | `exclude`<br>*彻底排除* | **彻底排除** | **彻底排除** | **彻底排除** | 已卸载残留目录、纯私聊插件或强敏感个人工具；由审计门禁 2 强制验证零残留 |

想为你常用的社区插件贡献精准的 `rule` 规则？只需写一个约 20 行的 JSON 文件，无需改一行 Python 代码——详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 常见问题（FAQ）

<details>
<summary><strong>1. 关掉浏览器窗口或重启电脑后，监控还会继续运行吗？</strong></summary>

会。Web 控制台只是交互界面，不是核心计时器。开启控制台「开机自启与后台守护」中的 **开机静默守护（平时 0 MB）** 后，由系统原生计划任务（Windows Task Scheduler、Linux `systemd --user` / `crontab`、macOS `launchd`）或 Docker `daemon` 独立运行，关闭窗口、注销甚至重启后都会自动恢复巡检与同步；若希望开机后也能直接秒开控制台或接收外部 Webhook 续命，可按需同时打开可选的 **开机静默启动 Web 控制台**（后台静默运行，绝不自动弹出浏览器窗口）。
</details>

<details>
<summary><strong>2. 电脑长期关机、断电或彻底损坏，系统还能正常触发吗？</strong></summary>

能。平时本机会把最新活跃时间同步到你私有库 `<your-username>/<your-private-vault>` 的 `state/heartbeat.json`，并定期把通过 7/7 审计的归档原子上传到私有 Release。电脑关机后，GitHub Actions 看门狗按设定频率（默认每 3 小时）在云端巡检：满 48 小时先发送**云端离线预警**；超过 `trigger_hours + cloud_grace_minutes` 仍无手机端 `keepalive` 或 `pause` 干预，云端将自动公开仓库并向预设亲友发送通知。
</details>

<details>
<summary><strong>3. 我装了很多未知第三方 AstrBot 插件，会不会把私聊记录或密钥漏出去？</strong></summary>

不会默认入包。所有未匹配内置规则的插件都会自动标记为 **`仅留插件·不含数据`（`holdback`）**——只保留清理过 `.db`/`.env`/`*cookie*`/`.log` 的源码与 3 层脱敏配置，不打包其 `plugin_data/`；你也可以在控制台中点击展开每个插件的 `plugin_data/` 文件抽屉，或用「排除已卸载残留」一键清理卸载后的孤儿目录。即便你手动把某个插件切换为 `通用清洗`（`generic_scrub`），最终归档也必须 100% 通过独立的 **7/7 零泄漏审计门禁**（包含对所有 SQLite 二进制残影的扫描），有任何 1 条可疑命中都会中止上传。
</details>

<details>
<summary><strong>4. 我的备份超过了 GitHub Release 单文件 2 GiB 限制怎么办？</strong></summary>

内置自动分卷机制。默认不打包体积庞大的媒体缓存（`include_media_cache: false`）；若最终归档仍超过 `max_single_file_mib`（默认 `1800 MiB`），系统会自动按 `1.8 GiB` 切分为 `.part001`、`.part002`…，并生成**双层 `SHA256SUMS.txt`**（同时记录每个分卷哈希与合并后完整 ZIP 哈希），在自动生成的 `RESTORE-GUIDE.md` 中附上 Windows（`copy /b`）与 Linux/macOS（`cat`）一键合并校验命令。
</details>

<details>
<summary><strong>5. Fine-Grained PAT 快过期了怎么办？如何安全轮换？</strong></summary>

GitHub 推荐为 Fine-Grained PAT 设置有效期。本机与云端看门狗都会持续读取 GitHub 响应头里的 `github-authentication-token-expiration`，在到期前 **30 天、7 天、1 天** 以及过期后分级提醒（并在 Web 控制台顶部显示倒计时徽章）。轮换时只需在 GitHub 生成新 PAT（仅授权你的单个私有仓库：`Contents` + `Administration` + `Workflows` + `Secrets`），粘贴到控制台「封存与上膛 → 更新 Token」并勾选同步 `DEADMAN_RELEASE_TOKEN`，系统会自动覆盖本地加密存储与云端 Secret，并将告警状态清零。
</details>

<details>
<summary><strong>6. 如果开启了可选 AEAD 加密归档模式，未来亲友怎么离线解密？</strong></summary>

开启 `encryption_enabled: true` 并设置强口令后，每次上传前会先对明文归档跑完 7/7 零泄漏审计，再用 `ADME1`（`AES-256-GCM + scrypt`）流式加密生成 `.enc` 文件并删除明文中间产物，同时把**零依赖单文件解密脚本 `decrypt_archive.py`** 与详细步骤一并附在 Release 和 `RESTORE-GUIDE.md` 中。多年后收件人只需任意一台装有 Python 3.10+ 的电脑：
```bash
pip install cryptography
python decrypt_archive.py continuity-backup.zip.enc
```
按交互提示输入口令即可离线还原并自动校验完整 SHA-256（也可使用 `astrbot-deadman decrypt`）。请务必提前通过安全线下方式把口令交给可信亲友——本工具无法找回丢失的口令。
</details>

---

## 安全、免责与参与贡献

- **威胁模型与 7/7 审计 / AEAD 规范**：请阅读 [SECURITY.md](SECURITY.md)
- **免责声明与演练先行原则**：请阅读 [DISCLAIMER.md](DISCLAIMER.md)
- **20 行 JSON 贡献新插件规则 & 本地开发指南**：请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)
- **第三方开源致谢与许可声明**：请阅读 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## 开源协议

本项目基于 [MIT License](LICENSE) 开源，全部代码均为 Clean-Room 原创实现。
