# CampusNetAutoLogin

Windows 校园网（Dr.COM / 哆点 Portal）开机自动认证与后台看门狗工具，支持通用 HTML 表单兜底、假在线自愈、多虚拟网卡过滤以及切网/唤醒即时重连。

v1.2.0 新增：认证失败分类与指数退避（服务器拒绝长退避、网络问题短退避）、心跳独立线程防误杀、配置校验与热加载、WiFi 优先级可配置、弱信号漫游、源 IP 绑定、表单目标校验、账号脱敏、`--doctor` 一键自检、结构化最近结果、连续失败 Windows 通知、`--pause-wifi` 支持时长。

当前版本：1.2.0

> ⚠️ 安全提醒：`credentials.json` 含你的校园网账号密码，**切勿随项目分享、打包或提交到 Git 仓库**（`.gitignore` 已排除它）。填好后请运行 `--encrypt-password` 把密码改为 DPAPI 密文存储。

## 目录结构

- `campus_login.py`：核心认证与看门狗程序
- `run_hidden.vbs`：无窗口后台守护进程（心跳保活 + 异常退出自动拉起 + 僵死清理）
- `install_autostart_task.bat`：安装 Windows 计划任务（登录后 20 秒启动 `run_hidden.vbs`，普通权限）
- `uninstall_autostart.bat`：卸载计划任务/启动项并停止后台守护与看门狗进程
- `credentials.example.json`：账号配置示例（复制为 `credentials.json` 后填写）
- `config.example.json`：可选配置示例（复制为 `config.json` 后按需修改；不创建则用内置默认值）
- `requirements.txt`：Python 依赖（`requests`、`beautifulsoup4`、`psutil`）
- `tests/test_campus_login.py`：隔离单元测试（Mock 网络与临时目录，不写入生产日志、不读真实凭证）

## 快速开始

### 1. 安装依赖

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

启动时程序会自检依赖：缺 `requests`/`beautifulsoup4` 会明确报错并退出；缺 `psutil` 只警告一次并退化为默认路由探测。

### 2. 配置账号密码

方式一：复制 `credentials.example.json` 为 `credentials.json` 并填入账号、密码、运营商及后缀，然后加密存储密码：

```powershell
.\.venv\Scripts\python.exe campus_login.py --encrypt-password
```

该命令把明文 `password` 改为 DPAPI（当前 Windows 用户）加密的 `password_encrypted` 字段并删除明文，不回显密码。注意密文只能由同一用户在同一台电脑解密，换电脑/换用户需重新运行。旧版明文 `password` 仍兼容读取，但会提示迁移。

方式二：设置环境变量 `CAMPUS_ACCOUNT`、`CAMPUS_PASSWORD`（可选 `CAMPUS_OPERATOR`、`CAMPUS_SUFFIX`）。优先级：环境变量 > DPAPI 密文 > 明文字段。

### 3. 可选配置 config.json

不创建 `config.json` 时行为与内置默认值完全一致。换宿舍/换学校时，复制 `config.example.json` 为 `config.json`，可覆盖：`portal_map`（网段→网关）、`campus_wifi_prefixes`、`campus_wifi_allowlist`（默认含 203+205）、`campus_wifi_priority`（默认 205 优先）、`default_operator`、`default_suffix`、主要超时/间隔（如 `watch_interval`、`http_timeout`），以及失败退避（`auth_reject_backoff_*`、`network_backoff_max`）、通知（`notify_enabled`、`notify_failure_threshold`）、弱信号漫游阈值（`wifi_roam_*`）等。示例文件与代码默认值保持同步。非法键或超出范围的值会被警告并忽略（`--doctor` 可见），不会静默失效。`config.json` 里新增的网关会自动进入 Portal 白名单；`--portal` 参数仍只允许白名单内的网关，防止把密码发到任意主机。`config.json` 已被 `.gitignore` 排除。

看门狗运行中修改 `config.json` 或 `credentials.json`（如改密码、加密密码）会自动热加载，无需重启；文件损坏时保留旧配置并警告。

### 4. 运行与调试

```powershell
# 查看版本
.\.venv\Scripts\python.exe campus_login.py --version

# 查看当前状态（IP / SSID+信号 / WiFi 暂停状态 / 凭证存储方式 / 在线状态 / 看门狗心跳 / 最近失败原因；无凭证也能跑，账号脱敏显示）
.\.venv\Scripts\python.exe campus_login.py --status

# 一键自检（依赖/配置警告/凭证存储/计划任务/守护与看门狗进程/Portal 可达性），输出已脱敏可直接分享排障
.\.venv\Scripts\python.exe campus_login.py --doctor

# 单次测试认证（看门狗正在运行时会提示并退出，退出码 4，避免争抢 WiFi/重复登录）
.\.venv\Scripts\python.exe campus_login.py --once

# 暂停自动切换 WiFi 2 小时（到期自动恢复；30m/1d/120 也可，纯数字为分钟；不带时长为无限期）
.\.venv\Scripts\python.exe campus_login.py --pause-wifi 2h
.\.venv\Scripts\python.exe campus_login.py --resume-wifi

# 常驻看门狗模式（前台调试）
.\.venv\Scripts\python.exe campus_login.py --watch

# 临时覆盖网关地址（需在白名单内，或通过 CAMPUS_EXTRA_PORTALS 临时放行）
.\.venv\Scripts\python.exe campus_login.py --once --portal 192.168.40.2
```

日志说明：重复状态（如暂无物理网卡 IP）只记首次，恢复时记一条汇总，不再刷屏；日志保留最近 2 天且单文件上限 5MB（超限截断保留后半部分），`crash.log` 上限 1MB。日志与状态输出中的账号/uid 均脱敏（如 `20***89@cmcc`）。

失败处理：服务器明确拒绝（密码错误/欠费/设备数超限等）时按 30 秒起指数退避、最长约 10 分钟，避免高频重试触发账号锁定，失败原因会记入 `last_result.json` 并在 `--status`/`--doctor` 显示；网络不通类失败短退避（5 秒起、最长 60 秒）。连续失败达到阈值（默认 5 次）会发一次 Windows 通知，恢复时再通知一次，可用 `notify_enabled: false` 关闭。

WiFi 漫游：已连允许的 AP 但信号偏弱、且另一候选明显更强并连续多轮成立时，自动切换到更强的 AP（阈值见 `wifi_roam_*` 配置），避免粘在弱信号上。多网卡时登录请求绑定选定的校园网源 IP；通用表单兜底会校验提交目标必须是网关/可信私网地址，且不跟随可能带走密码的重定向。

### 5. 开机自启（二选一）

- **方式 A（计划任务）**：运行 `install_autostart_task.bat`（普通权限即可），由系统拉起 `run_hidden.vbs` 守护后台看门狗。脚本会先校验解释器能导入 `requests`/`bs4`/`psutil`（与守护进程同一检查），项目 `.venv` 不可用时自动回退 PATH 中的 `pythonw.exe`。注：`netsh` 为当前用户连接 WiFi/添加配置在常规环境下不需要提权。
- **方式 B（启动文件夹）**：为 `run_hidden.vbs` 创建快捷方式放入 `shell:startup` 目录。
- **卸载**：运行 `uninstall_autostart.bat` 即可清除自启项并终止后台进程。升级时若旧计划任务是最高权限版，建议先卸载再重新运行安装脚本。

## 运行单元测试

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## 升级说明（从 v1.1.0 升级到 v1.2.0）

1. 保留你自己的 `credentials.json` 与 `config.json`（不要用示例文件覆盖），其余文件直接替换；CLI 与 config 向后兼容，`last_result.json` 保留原 `time`/`result` 键并新增字段。
2. 运行 `pip install -r requirements.txt` 更新依赖（无新增依赖）。
3. 若密码还是明文，运行 `--encrypt-password` 改为 DPAPI 密文（可选但推荐；看门狗运行中加密也会热加载）。
4. 重新运行 `install_autostart_task.bat`（普通权限 + 依赖校验），并重启看门狗使新代码生效（卸载脚本停旧进程后，再运行 `run_hidden.vbs` 或重新登录）。
5. 运行 `--doctor` 自检，再 `--status` 确认状态；需要手动验证认证时先停看门狗再 `--once`（看门狗运行时 `--once` 会提示退出，退出码 4）。
