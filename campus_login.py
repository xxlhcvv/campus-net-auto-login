# -*- coding: utf-8 -*-
"""
校园以太网开机自动认证程序（Dr.COM / 哆点 Portal 专用适配 + 通用表单兜底）
========================================================================
认证系统：Dr.COM EPortal（页面 http://192.168.40.2/a79.htm，已实测确认）

工作流程：
  1. 识别本机物理网卡 IP，按网段选择 Portal 网关（见 PORTAL_MAP）：
       - 10.5.x.x        -> 192.168.40.2
       - 192.168.40.x    -> 192.168.40.2
       - 仅存在虚拟网卡/无 IP -> 判定网络未就绪，快速重试
       - 其他物理网段（手机热点/家庭宽带）-> 跳过认证
  2. 调内核接口 /drcom/chkstatus 查询在线状态：
       - result==1 且公网可达 -> 直接返回在线；
       - result==1 但公网不可达 -> 判定假在线并尝试重新认证。
  3. 不在线则向 /eportal/portal/login 提交登录
     （默认运营商中国移动 -> 账号后缀 @cmcc，与 chkstatus 实测 uid 一致）。
  4. 提交后用 chkstatus + 公网探测双重确认结果。
  5. 若 Dr.COM 接口不可用（portal 改版），回退到通用 HTML 表单解析提交。
  6. 看门狗模式支持网卡 IP 变化即时唤醒，状态无变化时不重复刷写日志。

依赖：requests、beautifulsoup4、psutil（见 requirements.txt）
账号密码：环境变量 CAMPUS_ACCOUNT / CAMPUS_PASSWORD 优先，
          否则读同目录 credentials.json（支持 DPAPI 加密的 password_encrypted）
可选配置：同目录 config.json 可覆盖网段/网关/SSID 白名单/超时等（见 config.example.json），
          无 config.json 时行为与内置默认值完全一致。
"""

from __future__ import annotations

__version__ = "1.2.0"

import argparse
import base64
import getpass
import importlib.util
from dataclasses import dataclass, field
import datetime
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import tempfile
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse
from xml.sax.saxutils import escape as xml_escape

try:
    import requests
except ImportError:  # 依赖自检在 main() 里统一报错；--help/--version/--status 仍可用
    requests = None  # type: ignore[assignment]

# ----------------------------------------------------------------------
# 配置区（按需修改）
# ----------------------------------------------------------------------
# 网段 -> Portal 网关 映射（按顺序匹配本机 IP 前缀）
# 注：10.5.x.x 网段实测 192.168.40.2 可达且认证通过（2026-09-23 于 10.5.213.111 验证）。
#     用户确认（2026-10-14 及之后多次）：本校只有宿舍区（10.5.x）有校园网，
#     教室/其他楼宇均无校园网 WiFi、只能连手机热点，因此只需维护宿舍这一个校园网段，
#     其余物理网段一律识别为非校园网直接跳过。
PORTAL_MAP = (
    ("10.5.", "192.168.40.2"),        # 宿舍区校园 WiFi 的 portal 网关（唯一校园网段）
    ("192.168.40.", "192.168.40.2"),  # 192.168.40.x 网段的原网关
)

# --portal 调试参数允许覆盖的网关白名单：只允许已确认的校园网地址，
# 防止误把账号密码发到任意主机。确需测试新网关时用环境变量临时放行。
ALLOWED_PORTAL_OVERRIDE = {gateway for _prefix, gateway in PORTAL_MAP if gateway}

PORTAL_PATH     = "/a79.htm"           # 认证页面路径
EPORTAL_PORT    = 801                  # EPortal 服务端口
CREDENTIALS_FILE = Path(__file__).with_name("credentials.json")
CONFIG_FILE = Path(__file__).with_name("config.json")
LAST_RESULT_FILE = Path(__file__).with_name("last_result.json")
# 存在该文件时暂停自动切换 WiFi（例如临时使用手机热点），删除后恢复。
WIFI_SWITCH_PAUSE_FILE = Path(__file__).with_name("wifi_switch.pause")
DEFAULT_OPERATOR = "中国移动"          # 默认运营商显示名（仅用于日志/表单匹配）
DEFAULT_SUFFIX   = "@cmcc"             # 默认账号后缀（chkstatus 实测 uid 确认）

MAX_RETRIES     = 12     # 最大重试轮数（开机时网络可能尚未就绪）
RETRY_INTERVAL  = 5      # 每轮间隔秒数
HTTP_TIMEOUT    = 8      # 单次 HTTP 请求超时秒数
WATCH_INTERVAL  = 120    # 看门狗模式：在线状态检测间隔秒数
WATCH_SKIP_INTERVAL = 30 # 非校园网时短一点复查，回寝室能更快发现并连上可用校园 WiFi
WATCH_IP_POLL   = 3.0    # 看门狗睡眠期间本地网卡 IP 变化检测周期（秒）
WATCH_HEARTBEAT = 7200   # 看门狗静默上限：状态长期不变时，每 2 小时记录一次心跳
HEARTBEAT_INTERVAL = 30  # 心跳文件刷新间隔秒数（独立线程，避免长轮次被守护进程误杀）

# 认证失败退避：服务器明确拒绝（密码错误/欠费/设备数等）时退避更久，
# 避免拿错误密码高频敲服务器触发账号锁定；网络类失败较短退避。
AUTH_REJECT_BACKOFF_BASE = 30    # 拒绝类首次退避秒数，之后翻倍
AUTH_REJECT_BACKOFF_MAX = 600    # 拒绝类退避上限（约 10 分钟）
NETWORK_BACKOFF_MAX = 60         # 网络类退避上限秒数（从 RETRY_INTERVAL 起翻倍）

# Windows 通知（连续失败提醒）：尽力而为，失败静默，可在 config.json 关闭。
NOTIFY_ENABLED = True
NOTIFY_FAILURE_THRESHOLD = 5     # 连续失败达到该次数才通知
NOTIFY_COOLDOWN = 1800           # 两次失败通知的最小间隔秒数（防刷屏）

HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/124.0 Safari/537.36"),
}

# 常见虚拟网卡名称关键字与虚拟网段前缀（用于在 WiFi 未就绪时避免误选虚拟网卡）
VIRTUAL_IFACE_KEYWORDS = (
    "vmware", "vmnet", "virtualbox", "vbox", "vethernet", "hyper-v",
    "wsl", "docker", "loopback", "tap", "tun", "tailscale", "zerotier",
    "wireguard", "clash", "mihomo", "npcap", "bluetooth", "teredo", "isatap",
)
# 仅保留已确认的虚拟/不可用网段；不要放 192.168.10/16/28 这类常见真实 LAN 网段，
# 否则真实路由器会被误判为虚拟网卡，导致一直“等待网络就绪”而不跳过。
VIRTUAL_IP_PREFIXES = ("169.254.", "192.168.56.", "192.168.125.", "192.168.191.")

# 校园 WiFi 前缀用于识别 jxyy/JXYY 家族；用户允许 203 和 205 两个宿舍的 AP，
# 连接时按信号强弱选择。其它宿舍的 jxyy/JXYY 仍不会被自动连接。
CAMPUS_WIFI_PREFIXES = ("jxyy",)
CAMPUS_WIFI_ALLOWLIST = (
    "jxyy-28-203-5g",
    "jxyy-28-203",
    "jxyy-28-205-5g",
    "jxyy-28-205",
)
# 校园网连接顺序：205 优先，205 失败后再 203。
CAMPUS_WIFI_PRIORITY = (
    "jxyy-28-205-5g",
    "jxyy-28-205",
    "jxyy-28-203-5g",
    "jxyy-28-203",
)
CAMPUS_WIFI_MIN_SIGNAL = 15      # 低于该信号的候选 AP 不尝试（0 表示解析不到，仍尝试）
WIFI_CONNECT_TIMEOUT = 18        # 请求连接后等待 DHCP/校园 IP 的秒数
WIFI_DHCP_TIMEOUT = 20           # 已连接校园 WiFi 但尚无 IP 时的等待秒数
WIFI_MAX_ATTEMPTS = 4            # 每轮最多尝试几个候选 SSID（205/203 两个频段）
WIFI_FAIL_COOLDOWN = 600         # 失败的 SSID 冷却时间（秒），避免每轮反复连坏 AP
# 弱信号漫游（信号评分 + 滞回）：当前 AP 信号弱、且有明显更强的候选并连续
# 多轮成立时才切换，避免粘在弱信号 AP 上，也避免在两个 AP 间来回横跳。
WIFI_ROAM_MAX_CURRENT_SIGNAL = 65   # 当前信号高于该值时不考虑漫游
WIFI_ROAM_MIN_CANDIDATE_SIGNAL = 50 # 候选信号至少达到该值才值得切换
WIFI_ROAM_SIGNAL_DELTA = 25         # 候选须比当前强至少该百分点
WIFI_ROAM_CONFIRM_ROUNDS = 3        # 连续成立该轮数才真正切换

_wifi_fail_until: dict[str, float] = {}

# ----------------------------------------------------------------------
# 日志（单文件 campus_login.log；启动及跨天时按行首时间戳原地清理 2 天前记录，
#       不创建任何新的日志文件/备份文件）
# ----------------------------------------------------------------------
LOG_FILE = Path(__file__).with_name("campus_login.log")
LOG_KEEP_DAYS = 2
LOG_MAX_BYTES = 5 * 1024 * 1024  # 单日志文件大小上限，超限截断保留后半部分
# 看门狗心跳文件：每轮写入「PID 时间戳」，供守护进程 run_hidden.vbs 判断
# 看门狗是否真的活着（可区分“看门狗卡死/退出”与“机器上有其它 pythonw 在跑”）。
HEARTBEAT_FILE = Path(__file__).with_name("watchdog_heartbeat.txt")
CRASH_LOG_FILE = Path(__file__).with_name("crash.log")
CRASH_LOG_MAX_BYTES = 1024 * 1024  # crash.log 大小上限，超限截断保留后半部分
LOG_TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")

log = logging.getLogger("campus_login")


# ----------------------------------------------------------------------
# 可选配置 config.json（无此文件时与内置默认值完全一致）
# ----------------------------------------------------------------------
# 数值配置：键 -> (模块变量名, 最小值, 最大值)。超出范围视为非法并警告，
# 防止笔误（如 watch_interval 写成 0.001 或 999999）让看门狗行为失控。
_NUMERIC_CONFIG_KEYS = {
    "eportal_port": ("EPORTAL_PORT", 1, 65535),
    "max_retries": ("MAX_RETRIES", 1, 100),
    "retry_interval": ("RETRY_INTERVAL", 1, 600),
    "http_timeout": ("HTTP_TIMEOUT", 1, 120),
    "watch_interval": ("WATCH_INTERVAL", 10, 3600),
    "watch_skip_interval": ("WATCH_SKIP_INTERVAL", 5, 3600),
    "watch_ip_poll": ("WATCH_IP_POLL", 0.5, 60),
    "watch_heartbeat": ("WATCH_HEARTBEAT", 60, 86400),
    "heartbeat_interval": ("HEARTBEAT_INTERVAL", 5, 120),
    "auth_reject_backoff_base": ("AUTH_REJECT_BACKOFF_BASE", 5, 3600),
    "auth_reject_backoff_max": ("AUTH_REJECT_BACKOFF_MAX", 30, 7200),
    "network_backoff_max": ("NETWORK_BACKOFF_MAX", 5, 3600),
    "notify_failure_threshold": ("NOTIFY_FAILURE_THRESHOLD", 1, 100),
    "notify_cooldown": ("NOTIFY_COOLDOWN", 60, 86400),
    "campus_wifi_min_signal": ("CAMPUS_WIFI_MIN_SIGNAL", 0, 100),
    "wifi_connect_timeout": ("WIFI_CONNECT_TIMEOUT", 3, 300),
    "wifi_dhcp_timeout": ("WIFI_DHCP_TIMEOUT", 3, 300),
    "wifi_max_attempts": ("WIFI_MAX_ATTEMPTS", 1, 20),
    "wifi_fail_cooldown": ("WIFI_FAIL_COOLDOWN", 0, 86400),
    "wifi_roam_max_current_signal": ("WIFI_ROAM_MAX_CURRENT_SIGNAL", 0, 100),
    "wifi_roam_min_candidate_signal": ("WIFI_ROAM_MIN_CANDIDATE_SIGNAL", 0, 100),
    "wifi_roam_signal_delta": ("WIFI_ROAM_SIGNAL_DELTA", 1, 100),
    "wifi_roam_confirm_rounds": ("WIFI_ROAM_CONFIRM_ROUNDS", 1, 20),
    "log_keep_days": ("LOG_KEEP_DAYS", 1, 365),
    "log_max_bytes": ("LOG_MAX_BYTES", 10240, 1024 * 1024 * 1024),
    "crash_log_max_bytes": ("CRASH_LOG_MAX_BYTES", 10240, 1024 * 1024 * 1024),
}
_STRING_CONFIG_KEYS = {
    "portal_path": "PORTAL_PATH", "default_operator": "DEFAULT_OPERATOR",
    "default_suffix": "DEFAULT_SUFFIX",
}
_LIST_CONFIG_KEYS = {
    "campus_wifi_prefixes": "CAMPUS_WIFI_PREFIXES",
    "campus_wifi_allowlist": "CAMPUS_WIFI_ALLOWLIST",
    "campus_wifi_priority": "CAMPUS_WIFI_PRIORITY",
}
_BOOL_CONFIG_KEYS = {"notify_enabled": "NOTIFY_ENABLED"}
_KNOWN_CONFIG_KEYS = (
    set(_NUMERIC_CONFIG_KEYS) | set(_STRING_CONFIG_KEYS)
    | set(_LIST_CONFIG_KEYS) | set(_BOOL_CONFIG_KEYS) | {"portal_map"}
)

# 内置默认值快照（config 热加载时先恢复默认值再应用，避免删掉的键残留）。
_CONFIG_DEFAULT_ATTRS = (
    "PORTAL_MAP", "PORTAL_PATH", "EPORTAL_PORT", "DEFAULT_OPERATOR",
    "DEFAULT_SUFFIX", "CAMPUS_WIFI_PREFIXES", "CAMPUS_WIFI_ALLOWLIST",
    "CAMPUS_WIFI_PRIORITY",
) + tuple(attr for attr, _lo, _hi in _NUMERIC_CONFIG_KEYS.values()) \
    + tuple(_BOOL_CONFIG_KEYS.values())
_CONFIG_DEFAULTS = {name: globals()[name] for name in _CONFIG_DEFAULT_ATTRS}
_last_config_warnings: list[str] = []


def reset_config_to_defaults() -> None:
    """把所有可配置项恢复为内置默认值，并重算 Portal 白名单。"""
    global ALLOWED_PORTAL_OVERRIDE
    for name, value in _CONFIG_DEFAULTS.items():
        globals()[name] = value
    ALLOWED_PORTAL_OVERRIDE = {gw for _p, gw in PORTAL_MAP if gw}


def apply_config(data: dict) -> list[str]:
    """把 config.json 的内容应用到模块级配置，返回已应用的键名列表。

    非法键/值不抛异常（保证坏配置不会让看门狗起不来），但会逐条警告并
    记入 _last_config_warnings 供 --doctor 展示，不再静默忽略。
    Portal 白名单随 PORTAL_MAP 一起重算：config 新增网关自动进入白名单，
    --portal 参数仍只允许白名单内的网关。以 "_" 开头的键视为注释，忽略。
    """
    global PORTAL_MAP, ALLOWED_PORTAL_OVERRIDE, _last_config_warnings
    applied: list[str] = []
    warnings: list[str] = []
    if not isinstance(data, dict):
        warnings.append("config.json 顶层不是对象，已忽略全部配置")
        _last_config_warnings = warnings
        for w in warnings:
            log.warning("config.json: %s", w)
        return applied
    for key in data:
        if not str(key).startswith("_") and key not in _KNOWN_CONFIG_KEYS:
            warnings.append("未知配置键 %r 已忽略" % (key,))
    if "portal_map" in data:
        pm = data["portal_map"]
        if isinstance(pm, list) and pm and all(
            isinstance(x, (list, tuple)) and len(x) == 2
            and all(isinstance(v, str) and v for v in x) for x in pm
        ):
            PORTAL_MAP = tuple((str(a), str(b)) for a, b in pm)
            ALLOWED_PORTAL_OVERRIDE = {gw for _p, gw in PORTAL_MAP if gw}
            applied.append("portal_map")
        else:
            warnings.append("portal_map 格式非法（应为 [[网段前缀, 网关], ...]），已忽略")
    for key, attr in _LIST_CONFIG_KEYS.items():
        if key not in data:
            continue
        val = data[key]
        if isinstance(val, list) and val and all(isinstance(v, str) and v for v in val):
            globals()[attr] = tuple(v.lower() for v in val)
            applied.append(key)
        else:
            warnings.append("%s 应为非空字符串列表，已忽略" % key)
    for key, attr in _STRING_CONFIG_KEYS.items():
        if key not in data:
            continue
        val = data[key]
        if isinstance(val, str) and val:
            globals()[attr] = val
            applied.append(key)
        else:
            warnings.append("%s 应为非空字符串，已忽略" % key)
    for key, (attr, lo, hi) in _NUMERIC_CONFIG_KEYS.items():
        if key not in data:
            continue
        val = data[key]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            warnings.append("%s 应为数字，已忽略" % key)
        elif not lo <= val <= hi:
            warnings.append("%s=%s 超出允许范围 [%s, %s]，已忽略" % (key, val, lo, hi))
        else:
            globals()[attr] = val
            applied.append(key)
    for key, attr in _BOOL_CONFIG_KEYS.items():
        if key not in data:
            continue
        val = data[key]
        if isinstance(val, bool):
            globals()[attr] = val
            applied.append(key)
        else:
            warnings.append("%s 应为 true/false，已忽略" % key)
    _last_config_warnings = warnings
    for w in warnings:
        log.warning("config.json: %s", w)
    return applied


def load_config(config_file: Path = CONFIG_FILE, reset: bool = False) -> list[str]:
    """读取并应用 config.json。文件不存在时使用内置默认值。

    reset=True（热加载）时先恢复默认值再应用，删掉的键不会残留；
    文件损坏时保留当前配置并警告（reset 也不先生效，避免坏文件把
    正在用的配置清掉）。
    """
    global _last_config_warnings
    try:
        text = config_file.read_text(encoding="utf-8")
    except OSError:
        if reset:
            reset_config_to_defaults()
            _last_config_warnings = []
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        _last_config_warnings = ["config.json 解析失败（%s），保留当前配置" % e]
        log.warning("config.json 解析失败，保留当前配置: %s", e)
        return []
    if reset:
        reset_config_to_defaults()
    applied = apply_config(data)
    if applied:
        log.info("已加载 config.json 配置覆盖: %s", ", ".join(applied))
    return applied


# ----------------------------------------------------------------------
# 脱敏 / 原子写 / 最近失败状态（供日志、--status、--doctor、退避共用）
# ----------------------------------------------------------------------
def mask_account(value) -> str:
    """账号/uid 脱敏：保留首尾各 2 位与运营商后缀，如 20***89@cmcc。"""
    text = str(value or "").strip()
    if not text:
        return ""
    name, sep, suffix = text.partition("@")
    if len(name) <= 4:
        masked = (name[:1] + "***") if name else "***"
    else:
        masked = name[:2] + "***" + name[-2:]
    return masked + (sep + suffix if sep else "")


def atomic_write_text(path: Path, text: str) -> bool:
    """原子写文本文件（临时文件 + os.replace），避免读者读到残缺内容。"""
    tmp = path.with_name("%s.tmp.%d.%d" % (path.name, os.getpid(), threading.get_ident()))
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        return False


# 最近一轮失败的类别与原因。类别取值：auth_rejected（服务器明确拒绝）、
# network（网络不通/无 IP/网关不可达）、linkdown（假在线）、
# security（目标主机不可信，拒绝发送密码）、config、unknown。
_last_failure: dict = {"category": "", "reason": ""}
_last_result_info: dict = {}


def _set_failure(category: str, reason: str) -> None:
    _last_failure["category"] = category
    _last_failure["reason"] = str(reason or "")[:200]


def _clear_failure() -> None:
    _last_failure["category"] = ""
    _last_failure["reason"] = ""


def classify_auth_failure(msg: str, ret_code=None) -> tuple[str, str]:
    """把服务器登录拒绝消息分类为 (类别, 人话原因)。

    只要服务器返回了明确的拒绝结果（result!=1），无论 msg 是否认识，
    都按 auth_rejected 处理并走长退避，避免高频重试触发账号锁定。
    """
    text = str(msg or "").strip()
    low = text.lower()
    rules = (
        (("密码错误", "密码不正确", "密码有误", "password error", "invalid password"),
         "密码错误，请核对 credentials.json 后运行 --encrypt-password 更新"),
        (("账号不存在", "用户不存在", "账号错误", "user not exist", "invalid user"),
         "账号不存在或账号填写错误"),
        (("余额不足", "欠费", "费用不足", "已停机", "停机", "过期", "到期", "已失效"),
         "账号欠费/停机/过期，请充值或续费后重试"),
        (("设备", "终端", "同时在线", "在线数量", "超过限制", "达到上限"),
         "在线设备数超限，请先在其它设备下线"),
        (("mac", "绑定"), "MAC 地址绑定校验未通过，可能需要解绑旧设备"),
        (("上网时间", "时段", "不在允许"), "当前不在允许上网的时段内"),
    )
    for keywords, reason in rules:
        if any(k in low for k in keywords):
            return "auth_rejected", reason + ("（服务器消息: %s）" % text[:80] if text else "")
    if text:
        return "auth_rejected", "服务器拒绝登录: %s" % text[:120]
    return "auth_rejected", "服务器拒绝登录（ret_code=%s，无消息）" % (ret_code,)


def compute_backoff(category: str, consecutive_failures: int,
                    boot_fast: bool = False) -> float:
    """按失败类别与连续失败次数计算下一轮等待秒数（指数退避）。"""
    n = max(1, int(consecutive_failures))
    if category in ("auth_rejected", "security", "config"):
        return min(AUTH_REJECT_BACKOFF_MAX,
                   AUTH_REJECT_BACKOFF_BASE * (2 ** (n - 1)))
    if category == "linkdown":
        return WATCH_INTERVAL
    if boot_fast:
        return 1.0
    return min(NETWORK_BACKOFF_MAX, RETRY_INTERVAL * (2 ** (n - 1)))


# ----------------------------------------------------------------------
# 重复状态日志去重：同一状态不变时只记首次，恢复时记一条汇总
# ----------------------------------------------------------------------
class StateLogDeduper:
    """高频重复状态日志去重器（线程不安全，本程序单线程使用）。"""

    def __init__(self):
        self._active: dict[str, dict] = {}

    def log_once(self, key: str, level: int, msg: str, *args) -> bool:
        """首次出现该状态时记录并返回 True；持续期间只计数、返回 False。"""
        entry = self._active.get(key)
        if entry is not None:
            entry["count"] += 1
            return False
        self._active[key] = {"since": time.monotonic(), "count": 1, "label": msg % args if args else msg}
        log.log(level, msg, *args)
        return True

    def clear(self, key: str) -> bool:
        """状态结束/恢复时调用；若期间有重复，补记一条汇总。"""
        entry = self._active.pop(key, None)
        if entry is None:
            return False
        if entry["count"] > 1:
            minutes = (time.monotonic() - entry["since"]) / 60
            log.info("状态已恢复/变化：%s（持续约 %.1f 分钟，期间重复 %d 次已省略）",
                     entry["label"], minutes, entry["count"] - 1)
        return True

    def reset(self) -> None:
        self._active.clear()


_state_log = StateLogDeduper()


def check_dependencies() -> tuple[list[str], list[str]]:
    """检查依赖可导入性，返回 (缺失的必需依赖, 缺失的可选依赖)。"""
    required = [name for name in ("requests", "bs4") if importlib.util.find_spec(name) is None]
    optional = [name for name in ("psutil",) if importlib.util.find_spec(name) is None]
    return required, optional


_psutil_warned = False


load_config()


@dataclass(frozen=True)
class Credentials:
    """认证凭据与运营商配置。"""

    account: str
    password: str = field(repr=False)
    operator_text: str = DEFAULT_OPERATOR
    account_suffix: str = DEFAULT_SUFFIX


def setup_logging(log_file: Path = LOG_FILE) -> None:
    """初始化日志处理器（仅在程序入口调用，避免模块导入产生文件副作用）。"""
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    resolved = log_file.resolve()
    has_file_handler = any(
        isinstance(h, logging.FileHandler) and Path(h.baseFilename).resolve() == resolved
        for h in root.handlers
    )
    if not has_file_handler:
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
        # pythonw（无控制台）下 sys.stdout 为 None，不挂 StreamHandler 以免刷出 handleError
        if sys.stdout:
            sh = logging.StreamHandler(sys.stdout)
            sh.setFormatter(fmt)
            root.addHandler(sh)


def prune_old_log_entries(log_file: Path = LOG_FILE, keep_days: int = LOG_KEEP_DAYS) -> int:
    """直接在 log_file 内删除 keep_days 天前的日志内容（按每行开头的时间戳识别）。

    无时间戳的续行（如异常堆栈）跟随上一条记录的去留；
    重写前会暂停并刷新同路径的 FileHandler，重写后立即恢复句柄，防止流偏移错位。
    只由持有单实例锁的进程调用，避免多实例并发改写同一文件。返回删除的行数。
    """
    try:
        text = log_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0

    cutoff = datetime.datetime.now() - datetime.timedelta(days=keep_days)
    kept, removed, keep_prev = [], 0, True
    for line in text.splitlines(keepends=True):
        m = LOG_TS_RE.match(line)
        if m:
            try:
                ts = datetime.datetime(*map(int, m.groups()))
            except ValueError:
                ts = None
            keep_prev = True if ts is None else ts >= cutoff
        if keep_prev:
            kept.append(line)
        else:
            removed += 1

    if not removed:
        return 0

    resolved = log_file.resolve()
    paused_handlers = []
    for h in logging.getLogger().handlers:
        if isinstance(h, logging.FileHandler) and Path(h.baseFilename).resolve() == resolved:
            paused_handlers.append(h)

    for h in paused_handlers:
        h.acquire()
        if h.stream is not None:
            h.flush()
            h.stream.close()
            h.stream = None
    try:
        log_file.write_text("".join(kept), encoding="utf-8")
    except OSError:
        return 0
    finally:
        for h in paused_handlers:
            try:
                if h.stream is None:
                    h.stream = h._open()
            finally:
                h.release()
    return removed



def enforce_log_size_cap(log_file: Path = LOG_FILE, max_bytes: int = LOG_MAX_BYTES) -> int:
    """日志超过 max_bytes 时原地截断，保留后半部分（对齐到行首）。返回删除字节数。"""
    try:
        size = log_file.stat().st_size
    except OSError:
        return 0
    if size <= max_bytes:
        return 0
    try:
        data = log_file.read_bytes()
    except OSError:
        return 0
    keep = data[len(data) // 2:]
    nl = keep.find(b"\n")
    if nl >= 0:
        keep = keep[nl + 1:]
    resolved = log_file.resolve()
    paused = [h for h in logging.getLogger().handlers
              if isinstance(h, logging.FileHandler) and Path(h.baseFilename).resolve() == resolved]
    for h in paused:
        h.acquire()
        if h.stream is not None:
            h.flush(); h.stream.close(); h.stream = None
    try:
        log_file.write_bytes(keep)
    except OSError:
        return 0
    finally:
        for h in paused:
            try:
                if h.stream is None:
                    h.stream = h._open()
            finally:
                h.release()
    return size - len(keep)



# ----------------------------------------------------------------------
# Windows DPAPI 密码加密（当前用户范围，密文 base64 存 credentials.json）
# ----------------------------------------------------------------------
def _dpapi_crypt(data: bytes, encrypt: bool) -> bytes:
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅在 Windows 上可用")
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    func = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    if not func(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("DPAPI %s失败（错误码 %d）" % ("加密" if encrypt else "解密", ctypes.GetLastError()))
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def dpapi_encrypt(plaintext: str) -> str:
    """把明文密码加密为 base64 字符串（DPAPI 当前用户）。"""
    return base64.b64encode(_dpapi_crypt(plaintext.encode("utf-8"), True)).decode("ascii")


def dpapi_decrypt(encoded: str) -> str:
    """解密 dpapi_encrypt 产生的 base64 密文。"""
    return _dpapi_crypt(base64.b64decode(encoded), False).decode("utf-8")


def encrypt_password_command(credentials_file: Path = CREDENTIALS_FILE, encryptor=None) -> int:
    """--encrypt-password：把 credentials.json 的明文密码加密写回（不回显密码）。

    文件里已有明文 password 时直接加密它；否则交互式输入（getpass 不回显）。
    写回后删除明文字段，只保留 password_encrypted。
    """
    if encryptor is None:
        if os.name != "nt":
            print("错误：DPAPI 加密仅在 Windows 上可用，请在 Windows 上运行本命令。")
            return 2
        encryptor = dpapi_encrypt
    data: dict = {}
    try:
        raw = json.loads(credentials_file.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = raw
    except (OSError, json.JSONDecodeError):
        pass
    password = str(data.get("password", ""))
    if not password:
        password = getpass.getpass("请输入校园网密码（输入不回显）: ")
        if not password:
            print("错误：密码为空，未做任何修改。")
            return 2
        if getpass.getpass("请再次输入确认: ") != password:
            print("错误：两次输入不一致，未做任何修改。")
            return 2
    try:
        data["password_encrypted"] = encryptor(password)
    except Exception as e:
        print("错误：加密失败: %s" % e)
        return 2
    data.pop("password", None)
    tmp = credentials_file.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, credentials_file)
    print("已把密码以 DPAPI 密文写入 %s，明文字段已删除。" % credentials_file)
    print("注意：密文只能由当前 Windows 用户在本机解密，换电脑/换用户需重新加密。")
    return 0


def load_credentials(credentials_file: Path = CREDENTIALS_FILE, quiet: bool = False) -> Optional[Credentials]:
    """加载账号密码：环境变量优先，其次同目录 credentials.json。

    返回 None 表示两者都没有配置（调用方应直接退出，避免用空账号反复登录）。
    """
    data = {}
    try:
        raw = json.loads(credentials_file.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = raw
    except (OSError, json.JSONDecodeError):
        pass

    env_account = os.environ.get("CAMPUS_ACCOUNT", "").strip()
    account = env_account or str(data.get("account", "")).strip()
    # 密码优先级：环境变量 > DPAPI 密文 > 明文字段（兼容旧版）
    password = os.environ.get("CAMPUS_PASSWORD", "")
    if not password and data.get("password_encrypted"):
        try:
            password = dpapi_decrypt(str(data["password_encrypted"]))
        except Exception as e:
            if not quiet:
                log.error("解密 password_encrypted 失败（%s）：密文可能来自其它电脑/用户，"
                          "请在本机重新运行 --encrypt-password", type(e).__name__)
            return None
    if not password and data.get("password"):
        password = str(data["password"])
        if not quiet:
            log.warning("credentials.json 中是明文密码，建议运行 --encrypt-password 改为 DPAPI 密文存储")
    operator_text = os.environ.get("CAMPUS_OPERATOR", "") or str(data.get("operator", DEFAULT_OPERATOR))
    account_suffix = os.environ.get("CAMPUS_SUFFIX", "") or str(data.get("suffix", DEFAULT_SUFFIX))

    if not account or not password:
        if not quiet:
            log.error("未配置账号密码：请设置 CAMPUS_ACCOUNT/CAMPUS_PASSWORD 环境变量，"
                      "或在 %s 中填写 account/password（或运行 --encrypt-password）", credentials_file)
        return None
    if not quiet:
        log.info("账号配置已加载（来源: %s）",
                 "环境变量" if env_account else credentials_file.name)
    return Credentials(
        account=account,
        password=password,
        operator_text=operator_text,
        account_suffix=account_suffix,
    )


def credential_storage_info(credentials_file: Path = CREDENTIALS_FILE) -> dict:
    """报告凭证来源与密码存储方式（只报方式，绝不返回密码值）。

    返回 {configured, source, storage, account_masked}，供 --status/--doctor
    展示；账号只以脱敏形式出现。
    """
    data = {}
    try:
        raw = json.loads(credentials_file.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = raw
    except (OSError, json.JSONDecodeError):
        pass
    env_account = os.environ.get("CAMPUS_ACCOUNT", "").strip()
    env_password = bool(os.environ.get("CAMPUS_PASSWORD", ""))
    account = env_account or str(data.get("account", "")).strip()
    if env_password:
        storage = "环境变量"
    elif data.get("password_encrypted"):
        storage = "DPAPI 密文"
    elif data.get("password"):
        storage = "明文（建议运行 --encrypt-password）"
    else:
        storage = "未配置"
    source = "环境变量" if (env_account or env_password) else credentials_file.name
    return {
        "configured": bool(account and storage != "未配置"),
        "source": source,
        "storage": storage,
        "account_masked": mask_account(account),
    }


def _file_mtime(path: Path):
    try:
        return path.stat().st_mtime
    except OSError:
        return None


class RuntimeReloader:
    """看门狗热加载：每轮按 mtime 检测 credentials.json / config.json 变化。

    配置文件改好后无需重启看门狗即可生效（改密码、加密密码、调阈值等）。
    重载失败（文件损坏/凭证不完整）时保留旧配置，同一版本文件只警告一次。
    """

    def __init__(self, creds: Credentials,
                 credentials_file: Path = CREDENTIALS_FILE,
                 config_file: Path = CONFIG_FILE):
        self.creds = creds
        self.credentials_file = credentials_file
        self.config_file = config_file
        self._creds_mtime = _file_mtime(credentials_file)
        self._config_mtime = _file_mtime(config_file)
        self._warned: set = set()
        self.creds_changed = False

    def _warn_once(self, key, msg, *args):
        if key not in self._warned:
            self._warned.add(key)
            log.warning(msg, *args)

    def check(self) -> Credentials:
        """检测并应用文件变化，返回当前应使用的凭证。"""
        self.creds_changed = False
        config_mtime = _file_mtime(self.config_file)
        if config_mtime != self._config_mtime:
            if config_mtime is None:
                load_config(self.config_file, reset=True)
                log.info("config.json 已删除，恢复内置默认配置")
                self._config_mtime = None
            else:
                # 先验证 JSON 可解析，坏文件不触碰正在用的配置。
                try:
                    json.loads(self.config_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as e:
                    self._warn_once(("config", config_mtime),
                                    "config.json 热加载失败（%s），保留旧配置", e)
                else:
                    load_config(self.config_file, reset=True)
                    log.info("config.json 已热加载")
                    self._config_mtime = config_mtime
        creds_mtime = _file_mtime(self.credentials_file)
        if creds_mtime != self._creds_mtime and creds_mtime is not None:
            new_creds = load_credentials(self.credentials_file, quiet=True)
            if new_creds is None:
                self._warn_once(("creds", creds_mtime),
                                "credentials.json 热加载失败（不完整或解密失败），保留旧凭证")
            else:
                self.creds = new_creds
                self.creds_changed = True
                self._creds_mtime = creds_mtime
                log.info("凭证已热加载（账号 %s）", mask_account(new_creds.account))
        return self.creds


# ----------------------------------------------------------------------
# 网络与工具函数
# ----------------------------------------------------------------------
def is_virtual_iface(name: str) -> bool:
    """根据网卡名称判断是否为虚拟/隧道网卡。"""
    lower = (name or "").lower()
    return any(kw in lower for kw in VIRTUAL_IFACE_KEYWORDS)


def list_active_ipv4() -> Optional[list[tuple[str, str]]]:
    """枚举所有已启用（isup）网卡的非回环 IPv4，返回 [(网卡名, IP), ...]。

    psutil 不可用或枚举失败时返回 None。
    """
    try:
        import psutil
        stats = psutil.net_if_stats()
        result: list[tuple[str, str]] = []
        seen_ips: set[str] = set()
        for name, addrs in psutil.net_if_addrs().items():
            st = stats.get(name)
            if st is not None and not st.isup:
                continue
            for a in addrs:
                if a.family == socket.AF_INET and a.address and not a.address.startswith("127."):
                    if a.address not in seen_ips:
                        seen_ips.add(a.address)
                        result.append((name, a.address))
        return result
    except ImportError:
        global _psutil_warned
        if not _psutil_warned:
            _psutil_warned = True
            log.warning("psutil 不可用，无法枚举全部网卡，将退化为默认路由探测（多网卡环境可能误判；此警告只记一次）")
        return None
    except Exception as e:
        log.warning("枚举网卡失败: %s，将退化为默认路由探测", e)
        return None


def filter_physical_ipv4(ifaces) -> frozenset:
    """从 [(网卡名, IP)] 中过滤虚拟网卡与虚拟网段，只留物理网卡地址。"""
    return frozenset(
        ip for name, ip in (ifaces or [])
        if not is_virtual_iface(name)
        and not any(ip.startswith(p) for p in VIRTUAL_IP_PREFIXES)
    )


def get_active_ipv4_set() -> Optional[frozenset[str]]:
    """返回物理网卡 IPv4 集合（已过滤虚拟网卡）；psutil 不可用时返回 None。

    供看门狗 IP 变化检测使用：VPN/Tailscale 等虚拟网卡开关不应误触发
    一整轮校园网检测。
    """
    ifaces = list_active_ipv4()
    if ifaces is None:
        return None
    return filter_physical_ipv4(ifaces)


def _probe_default_route_ip() -> str:
    """通过 UDP connect 探测默认路由出口 IP（不产生真实流量）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0] or ""
    except OSError:
        return ""
    finally:
        s.close()


def get_local_ip() -> str:
    """获取本机主物理网卡 IP。

    多网卡（VMware/热点/VPN 虚拟网卡）环境下，优先返回匹配校园网段的 IPv4；
    若仅存在虚拟网卡/APIPA 地址而无物理网卡 IP，返回空串以触发启动期快速重试，
    避免误判成“非校园网段”并干等完整看门狗周期。
    """
    ifaces = list_active_ipv4()
    if ifaces is not None:
        all_ips = [ip for _name, ip in ifaces]
        if len(all_ips) > 1:
            _state_log.log_once("multi_nic:" + ",".join(sorted(all_ips)), logging.INFO,
                                "检测到 %d 个网卡 IPv4: %s", len(all_ips), ", ".join(sorted(all_ips)))

        # 1) 先只信物理网卡上的校园网段 IP。
        #    不能先用“任意匹配校园网段的 IP”，否则 VPN/虚拟网卡分配了
        #    10.5.x / 192.168.40.x 时会被优先选中，登录请求携带错误的
        #    wlan_user_ip，认证会失败。
        for name, ip in ifaces:
            if select_portal(ip) is not None and not is_virtual_iface(name):
                return ip

        # 2) 再过滤虚拟网卡与 APIPA 地址，仅在物理网卡中挑选非校园网 IP
        physical_ips = [
            ip for name, ip in ifaces
            if not is_virtual_iface(name) and not any(ip.startswith(p) for p in VIRTUAL_IP_PREFIXES)
        ]
        if not physical_ips:
            return ""

        route_ip = _probe_default_route_ip()
        if route_ip and route_ip in physical_ips:
            return route_ip
        return physical_ips[0]

    # psutil 不可用时的兜底：默认路由出口 IP（过滤虚拟前缀）
    route_ip = _probe_default_route_ip()
    if route_ip and not any(route_ip.startswith(p) for p in VIRTUAL_IP_PREFIXES):
        return route_ip
    return ""


def select_portal(ip: str):
    """按网段前缀选择 Portal 网关；非校园网段返回 None。"""
    for prefix, gateway in PORTAL_MAP:
        if ip.startswith(prefix):
            return gateway
    return None


def _run_netsh(args: list[str], timeout: float = 15) -> tuple[int, str]:
    """执行 netsh wlan 子命令，返回 (returncode, 合并后的输出)。"""
    try:
        p = subprocess.run(
            ["netsh", "wlan", *args],
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        log.warning("netsh 执行失败: %s", type(e).__name__)
        return 1, ""


def parse_wifi_interfaces(out: str) -> tuple[str, int]:
    """从 netsh wlan show interfaces 输出解析 (SSID, 信号%)；解析不到为 ("", 0)。"""
    ssid, signal = "", 0
    for line in (out or "").splitlines():
        # 注意不要匹配 BSSID
        m = re.match(r"^\s*SSID\s*:\s*(.+?)\s*$", line, re.I)
        if m and not ssid:
            ssid = m.group(1).strip()
            continue
        m = re.match(r"^\s*(?:Signal|信号)\s*:\s*(\d+)\s*%", line, re.I)
        if m:
            signal = int(m.group(1))
    return ssid, signal


def get_wifi_status() -> tuple[str, int]:
    """返回当前 WLAN 的 (SSID, 信号%)；未连接/非 Windows 为 ("", 0)。"""
    if os.name != "nt":
        return "", 0
    rc, out = _run_netsh(["show", "interfaces"], timeout=10)
    if rc != 0:
        return "", 0
    return parse_wifi_interfaces(out)


def get_wifi_ssid() -> str:
    """返回当前 WLAN 已连接的 SSID；未连接返回空串。"""
    return get_wifi_status()[0]


def get_wifi_signal() -> int:
    """返回当前 WLAN 信号百分比；未知为 0。"""
    return get_wifi_status()[1]



def parse_pause_duration(value) -> Optional[float]:
    """解析 --pause-wifi 时长：如 30m / 2h / 1d / 90s；纯数字按分钟。

    返回秒数；None/空串表示无限期暂停。非法值抛 ValueError。
    """
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", text)
    if not m:
        raise ValueError("时长格式应为 30m / 2h / 1d / 90s 或纯数字（分钟）: %s" % value)
    amount = float(m.group(1))
    factor = {"": 60, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    seconds = amount * factor
    if seconds <= 0 or seconds > 7 * 86400:
        raise ValueError("暂停时长须在 0 到 7 天之间: %s" % value)
    return seconds


def wifi_pause_status(pause_file: Path = WIFI_SWITCH_PAUSE_FILE,
                      now: Optional[float] = None) -> tuple[bool, str]:
    """返回 (是否暂停中, 说明)。兼容旧格式（只有时间戳=无限期暂停）。

    新格式第二行为 expires=<epoch 秒>，到期后视为未暂停（由调用方清理）。
    """
    if now is None:
        now = time.time()
    try:
        text = pause_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False, "未暂停"
    m = re.search(r"expires=(\d+(?:\.\d+)?)", text)
    if m:
        expires = float(m.group(1))
        if now >= expires:
            return False, "暂停已到期"
        remain = expires - now
        when = datetime.datetime.fromtimestamp(expires).strftime("%m-%d %H:%M")
        return True, "已暂停自动切换 WiFi，%s 自动恢复（还剩约 %s）" % (
            when, fmt_interval(int(remain)) if remain >= 60 else "%d 秒" % remain)
    return True, "已暂停自动切换 WiFi（无限期，--resume-wifi 恢复）"


def write_wifi_pause(duration_seconds: Optional[float],
                     pause_file: Path = WIFI_SWITCH_PAUSE_FILE) -> str:
    """写入暂停标记，返回说明文字。duration_seconds=None 为无限期。"""
    lines = [time.strftime("%Y-%m-%d %H:%M:%S")]
    if duration_seconds:
        expires = time.time() + duration_seconds
        lines.append("expires=%.0f" % expires)
        when = datetime.datetime.fromtimestamp(expires).strftime("%Y-%m-%d %H:%M")
        desc = "已暂停自动切换 WiFi，%s 自动恢复" % when
    else:
        desc = "已暂停自动切换 WiFi（无限期，--resume-wifi 恢复）"
    pause_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return desc


def is_campus_wifi(ssid: str) -> bool:
    """jxyy / JXYY 开头的 SSID 属于校园 WiFi 家族（大小写不敏感）。"""
    return (ssid or "").strip().lower().startswith(CAMPUS_WIFI_PREFIXES)


def is_allowed_campus_wifi(ssid: str) -> bool:
    """只允许用户指定的 203 / 205 两个宿舍 AP；其它 jxyy/JXYY 不自动连接。"""
    return (ssid or "").strip().lower() in CAMPUS_WIFI_ALLOWLIST


def _wifi_priority(ssid: str) -> int:
    """205 两个频段优先，其次 203；未知 SSID 排最后。"""
    try:
        return CAMPUS_WIFI_PRIORITY.index((ssid or "").strip().lower())
    except ValueError:
        return len(CAMPUS_WIFI_PRIORITY)


def scan_campus_wifi() -> list[tuple[str, int]]:
    """扫描可见 WiFi，返回 203/205 候选，205 优先，同优先级按信号降序。"""
    rc, out = _run_netsh(["show", "networks", "mode=bssid"], timeout=20)
    if rc != 0:
        return []

    current = ""
    found: dict[str, int] = {}
    for line in out.splitlines():
        m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*?)\s*$", line, re.I)
        if m:
            current = m.group(1).strip()
            if is_allowed_campus_wifi(current):
                found.setdefault(current, 0)
            continue
        if current and is_allowed_campus_wifi(current):
            pct = re.search(r"(\d+)\s*%", line)
            if pct:
                found[current] = max(found[current], int(pct.group(1)))
    return sorted(found.items(), key=lambda kv: (_wifi_priority(kv[0]), -kv[1], kv[0]))



_roam_state: dict = {"target": "", "streak": 0}


def evaluate_roam(current_ssid: str, current_signal: int, candidates,
                  state: Optional[dict] = None,
                  max_current_signal: Optional[int] = None,
                  min_candidate_signal: Optional[int] = None,
                  signal_delta: Optional[int] = None,
                  confirm_rounds: Optional[int] = None) -> tuple[bool, str, dict]:
    """弱信号漫游判定（信号评分 + 滞回），返回 (是否切换, 目标SSID, 新状态)。

    只有当前信号弱、存在明显更强的候选、且同一目标连续成立多轮时才切换，
    避免粘在弱 AP 上，也避免两个 AP 信号接近时来回横跳。
    """
    if state is None:
        state = {"target": "", "streak": 0}
    if max_current_signal is None:
        max_current_signal = WIFI_ROAM_MAX_CURRENT_SIGNAL
    if min_candidate_signal is None:
        min_candidate_signal = WIFI_ROAM_MIN_CANDIDATE_SIGNAL
    if signal_delta is None:
        signal_delta = WIFI_ROAM_SIGNAL_DELTA
    if confirm_rounds is None:
        confirm_rounds = WIFI_ROAM_CONFIRM_ROUNDS
    reset = {"target": "", "streak": 0}
    current = (current_ssid or "").strip().lower()
    if not current or not current_signal or current_signal > max_current_signal:
        return False, "", reset
    best_ssid, best_signal = "", 0
    for ssid, signal in candidates or []:
        if (ssid or "").strip().lower() == current:
            continue
        if signal > best_signal:
            best_ssid, best_signal = ssid, signal
    if (not best_ssid or best_signal < min_candidate_signal
            or best_signal - current_signal < signal_delta):
        return False, "", reset
    streak = state.get("streak", 0) + 1 if state.get("target") == best_ssid else 1
    new_state = {"target": best_ssid, "streak": streak}
    return streak >= confirm_rounds, best_ssid, new_state


def _maybe_roam(previous_ssid: str) -> bool:
    """当前连着允许的 AP 且有校园 IP 时，检查是否应漫游到明显更强的 AP。

    返回 True 表示已切换成功（或无需切换且现状可用）；切换失败时尽量
    连回原 AP。只在当前信号偏弱时才扫描，信号好时零额外开销。
    """
    global _roam_state
    signal = get_wifi_signal()
    if not signal or signal > WIFI_ROAM_MAX_CURRENT_SIGNAL:
        _roam_state = {"target": "", "streak": 0}
        return True
    candidates = scan_campus_wifi()
    should, target, _roam_state = evaluate_roam(
        previous_ssid, signal, candidates, _roam_state)
    if not target:
        return True
    log.info("当前 WiFi '%s' 信号 %d%% 偏弱，候选 '%s' 更强（连续第 %d/%d 轮确认）",
             previous_ssid, signal, target, _roam_state["streak"],
             WIFI_ROAM_CONFIRM_ROUNDS)
    if not should:
        return True
    log.info("漫游切换到信号更强的校园 WiFi '%s'...", target)
    _roam_state = {"target": "", "streak": 0}
    if connect_wifi(target) and wait_for_campus_ip(WIFI_CONNECT_TIMEOUT):
        log.info("已漫游到 '%s' 并获取校园网 IP", target)
        _wifi_fail_until.pop(target, None)
        return True
    log.warning("漫游到 '%s' 失败，尝试连回 '%s'", target, previous_ssid)
    _wifi_fail_until[target] = time.monotonic() + WIFI_FAIL_COOLDOWN
    if connect_wifi(previous_ssid) and wait_for_campus_ip(WIFI_CONNECT_TIMEOUT):
        return True
    return False


def _wifi_profile_exists(ssid: str) -> bool:
    rc, out = _run_netsh(["show", "profile", "name=" + ssid], timeout=10)
    if rc != 0:
        return False
    lowered = out.lower()
    return "not found" not in lowered and "找不到" not in out


def _build_open_profile_xml(ssid: str) -> str:
    """生成开放网络（无密码）的 WLAN 配置 XML。"""
    name = xml_escape(ssid)
    return (
        '<?xml version="1.0"?>\n'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
        f"    <name>{name}</name>\n"
        "    <SSIDConfig><SSID>"
        f"<name>{name}</name>"
        "</SSID></SSIDConfig>\n"
        "    <connectionType>ESS</connectionType>\n"
        "    <connectionMode>manual</connectionMode>\n"
        "    <MSM><security><authEncryption>\n"
        "        <authentication>open</authentication>\n"
        "        <encryption>none</encryption>\n"
        "        <useOneX>false</useOneX>\n"
        "    </authEncryption></security></MSM>\n"
        "</WLANProfile>\n"
    )


def _add_open_profile(ssid: str) -> bool:
    """为未保存的开放 WiFi 创建当前用户配置。"""
    tmp = ""
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".xml", delete=False, encoding="utf-8"
        ) as f:
            f.write(_build_open_profile_xml(ssid))
            tmp = f.name
        rc, out = _run_netsh(["add", "profile", "filename=" + tmp, "user=current"], timeout=15)
        if rc != 0:
            log.warning("创建 WiFi 配置失败 '%s': %s", ssid, out.strip()[:200])
        return rc == 0
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def connect_wifi(ssid: str, force_reconnect: bool = False) -> bool:
    """连接指定开放 SSID；未保存配置时自动创建。"""
    if not _wifi_profile_exists(ssid):
        if not _add_open_profile(ssid):
            return False
    if force_reconnect:
        _run_netsh(["disconnect"], timeout=10)
        time.sleep(1)
    rc, out = _run_netsh(["connect", "name=" + ssid, "ssid=" + ssid], timeout=15)
    if rc != 0:
        log.warning("请求连接 WiFi '%s' 失败: %s", ssid, out.strip()[:200])
        return False
    return True


def wait_for_campus_ip(timeout: Optional[float] = None) -> str:
    if timeout is None:
        timeout = WIFI_DHCP_TIMEOUT
    """等待 DHCP 分配校园网段 IP；超时返回空串。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ip = get_local_ip()
        if ip and select_portal(ip) is not None:
            return ip
        time.sleep(2)
    return ""


def ensure_campus_wifi() -> bool:
    """确保当前连接到用户允许的校园 WiFi：205 优先，205 失败后再试 203。

    任何非校园网络（手机热点等）都尊重用户的手动选择，不主动切换。
    返回 True 表示已拿到校园网段 IP；False 表示当前没有可用的 203/205 WiFi。
    认证仍由 run_once 完成。
    """
    paused, pause_desc = wifi_pause_status(WIFI_SWITCH_PAUSE_FILE)
    if paused:
        _state_log.log_once("wifi_switch_paused", logging.INFO, "%s", pause_desc)
        return False
    if pause_desc == "暂停已到期":
        try:
            WIFI_SWITCH_PAUSE_FILE.unlink()
        except OSError:
            pass
        log.info("WiFi 暂停已到期，恢复自动切换")
    _state_log.clear("wifi_switch_paused")

    previous_ssid = get_wifi_ssid()
    if previous_ssid and not is_campus_wifi(previous_ssid):
        # 只要当前是任意非校园网络（手机热点、随身 WiFi、别人分享的热点等），
        # 都尊重用户的手动选择，不主动切换。想回校园网时断开该网络即可。
        _state_log.log_once(
            "wifi_manual_respected",
            logging.INFO,
            "当前连接的是手动网络 '%s'，不自动切换（断开后会自动连 205/203）",
            previous_ssid,
        )
        return False
    _state_log.clear("wifi_manual_respected")

    ip = get_local_ip()
    if ip and select_portal(ip) is not None:
        # 已连上允许的 203/205 且在线时保持现状，避免频繁切换造成抖动；
        # 其它未列入白名单的 jxyy AP 即使拿到 10.5.x 也切走。
        # 有线/非 jxyy 校园网络不受影响。
        if not is_campus_wifi(previous_ssid):
            return True
        if is_allowed_campus_wifi(previous_ssid):
            # 现状可用，但信号太弱且有明显更强的 AP 时漫游过去。
            return _maybe_roam(previous_ssid)
        log.info("当前连接的是未允许的校园 WiFi '%s'，准备切换", previous_ssid)

    if is_allowed_campus_wifi(previous_ssid):
        log.info("已连接校园 WiFi '%s'，等待获取校园网 IP...", previous_ssid)
        ip = wait_for_campus_ip(WIFI_DHCP_TIMEOUT)
        if ip:
            return True
        log.warning("校园 WiFi '%s' 未获取到校园网 IP，准备换一个", previous_ssid)
        # 断开坏 AP 以触发一次主动扫描，否则 Windows 可能只返回当前连接的网络
        _run_netsh(["disconnect"], timeout=10)
        time.sleep(2)
    elif is_campus_wifi(previous_ssid):
        # 当前是未列入白名单的 jxyy AP；没有校园 IP 时立即断开，避免继续使用。
        log.info("当前连接的是未允许的校园 WiFi '%s'，断开后重新选择", previous_ssid)
        _run_netsh(["disconnect"], timeout=10)
        time.sleep(2)

    candidates = scan_campus_wifi()
    if not candidates:
        _state_log.log_once("wifi_not_found", logging.INFO,
                            "未发现可用的 203/205 校园 WiFi")
        return False
    _state_log.clear("wifi_not_found")

    # 当前 AP 若刚失败，放到最后再试，优先换另一个宿舍/频段。
    ordered = [c for c in candidates if c[0] != previous_ssid]
    ordered += [c for c in candidates if c[0] == previous_ssid]

    attempts = 0
    for ssid, signal in ordered:
        if attempts >= WIFI_MAX_ATTEMPTS:
            break
        if signal and signal < CAMPUS_WIFI_MIN_SIGNAL:
            log.info("跳过信号过弱的 WiFi '%s'（%d%%）", ssid, signal)
            continue
        if time.monotonic() < _wifi_fail_until.get(ssid, 0):
            log.info("跳过冷却中的 WiFi '%s'", ssid)
            continue

        attempts += 1
        log.info("尝试连接校园 WiFi '%s'（信号 %d%%）...", ssid, signal)
        connected = connect_wifi(ssid, force_reconnect=(ssid == previous_ssid))
        if connected:
            ip = wait_for_campus_ip(WIFI_CONNECT_TIMEOUT)
            if ip:
                log.info("已连接 '%s'，获取到校园网 IP: %s", ssid, ip)
                _wifi_fail_until.pop(ssid, None)
                return True
            log.warning("WiFi '%s' 未获取到校园网 IP，换下一个", ssid)
        else:
            log.warning("连接 WiFi '%s' 失败", ssid)
        _wifi_fail_until[ssid] = time.monotonic() + WIFI_FAIL_COOLDOWN

    # 203/205 都不可用时，尽量恢复原来的非校园网络，避免把用户弄断网。
    if previous_ssid and not is_campus_wifi(previous_ssid):
        log.warning("校园 WiFi 暂不可用，恢复原网络 '%s'", previous_ssid)
        connect_wifi(previous_ssid)
    return False


def portal_override_allowed(host: str) -> bool:
    """校验 --portal 覆盖值是否在允许的校园网网关内。

    默认只允许 PORTAL_MAP 中出现过的网关；调试新网关时可设置
    环境变量 CAMPUS_EXTRA_PORTALS（逗号分隔）临时放行。
    """
    host = (host or "").strip()
    if not host:
        return True
    extra = {h.strip() for h in os.environ.get("CAMPUS_EXTRA_PORTALS", "").split(",") if h.strip()}
    return host in ALLOWED_PORTAL_OVERRIDE or host in extra


def discovered_portal_allowed(host: str) -> bool:
    """校验自动发现的 Portal 主机，避免把密码发到公网/未知主机。

    规则：白名单（含 CAMPUS_EXTRA_PORTALS）直接放行；否则只接受 RFC1918
    私网 IPv4 字面量。域名一律不自动信任（除非显式写进白名单），避免
    DNS 解析或重定向被利用。
    """
    host = (host or "").strip()
    if not host:
        return False
    extra = {h.strip() for h in os.environ.get("CAMPUS_EXTRA_PORTALS", "").split(",") if h.strip()}
    if host in ALLOWED_PORTAL_OVERRIDE or host in extra:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_private and not ip.is_loopback and not ip.is_link_local


def parse_jsonp(text: str):
    """解析 dr1001({...}); 形式的 JSONP 响应。"""
    m = re.search(r"\((\{.*\})\)", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return None


def tcp_ok(host: str, port: int = 80, timeout: float = 3.0) -> bool:
    """快速 TCP 连通性检查（避免不可达时每个 HTTP 请求都等满超时）。"""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def discover_portal(session: requests.Session):
    """利用 Captive Portal 劫持特性发现当前区域真实的认证服务器地址。"""
    probes = (
        "http://www.msftconnecttest.com/connecttest.txt",
        "http://connect.rom.miui.com/generate_204",
        "http://neverssl.com/",
        "http://detectportal.firefox.com/canonical.html",
    )
    for url in probes:
        orig_host = url.split("/")[2]
        try:
            r = session.get(url, timeout=6, allow_redirects=True)
        except requests.RequestException:
            continue
        final_host = r.url.split("/")[2].split(":")[0] if "://" in r.url else ""
        if final_host and final_host != orig_host:
            log.info("探测 %s 被重定向到 portal: %s", url, r.url[:120])
            return final_host, r.url
        if r.status_code in (200, 204) and "portal" not in r.text[:500].lower():
            continue
    return None, None


class SourceAddressAdapter(requests.adapters.HTTPAdapter if requests else object):
    """把请求出口绑定到指定源 IP 的 requests 适配器。

    多网卡（有线+WiFi+热点）时保证登录请求从选定的校园网网卡发出，
    出口 IP 与提交的 wlan_user_ip 一致，避免认证服务器校验失败。
    """

    def __init__(self, source_ip: str, **kwargs):
        self._source_ip = source_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["source_address"] = (self._source_ip, 0)
        return super().init_poolmanager(connections, maxsize, block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        proxy_kwargs["source_address"] = (self._source_ip, 0)
        return super().proxy_manager_for(proxy, **proxy_kwargs)


def make_session(source_ip: str = ""):
    """创建直连 session；source_ip 非空时绑定出口网卡，无 IP 时不绑定。"""
    session = requests.Session()
    session.headers.update(HEADERS)
    # 认证服务器是内网地址，必须直连：忽略系统代理/VPN，避免请求被劫持到本地代理而超时
    session.trust_env = False
    if source_ip:
        adapter = SourceAddressAdapter(source_ip)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
    return session


def form_action_allowed(action_url: str, gateway: str) -> bool:
    """校验表单提交目标：必须是网关本身或可信私网地址。

    校园 WiFi 是开放网络，认证页可能被劫持；action 指向外部主机时
    拒绝发送密码。域名一律不信任（除非在白名单/环境变量中显式放行）。
    """
    try:
        parsed = urlparse(action_url or "")
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip()
    if not host:
        return False
    if gateway and host == gateway:
        return True
    return discovered_portal_allowed(host)


def public_net_ok(session: requests.Session, portal_host: str = "") -> bool:
    """公网连通性探测（预期状态码 + 预期内容双重判定）。"""
    probes = (
        ("http://connect.rom.miui.com/generate_204", "204", ""),
        ("http://www.gstatic.com/generate_204", "204", ""),
        ("http://www.msftconnecttest.com/connecttest.txt", "200", "Microsoft Connect Test"),
        ("http://captive.apple.com/hotspot-detect.html", "200", "Success"),
    )
    for url, expect_code, expect_text in probes:
        try:
            r = session.get(url, timeout=5, allow_redirects=False)
        except requests.RequestException:
            continue
        if str(r.status_code) != expect_code:
            continue
        body = r.text[:4096]
        if expect_text and expect_text not in body:
            continue
        if portal_host and portal_host in body:
            continue
        return True
    return False


# ----------------------------------------------------------------------
# Dr.COM 协议实现（已对本校 portal 实测）
# ----------------------------------------------------------------------
class DrCom:
    """Dr.COM EPortal HTTP/JSONP 客户端。"""

    def __init__(self, session: requests.Session, host: str, creds: Optional[Credentials] = None):
        self.s = session
        self.host = host
        self.creds = creds
        self.chkstatus_url = f"http://{host}/drcom/chkstatus"
        self.login_url = f"http://{host}:{EPORTAL_PORT}/eportal/portal/login"

    def chkstatus(self):
        """查询内核在线状态。返回 dict 或 None（接口不可用）。"""
        try:
            r = self.s.get(
                self.chkstatus_url,
                params={"callback": "dr100", "_": int(time.time() * 1000)},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
            r.encoding = "utf-8"
            return parse_jsonp(r.text)
        except requests.RequestException as e:
            log.warning("chkstatus 请求失败: %s", type(e).__name__)
            return None

    def online_uid(self):
        """已在线返回 uid（如 <账号>@cmcc），不在线返回 ''；接口异常返回 None。"""
        j = self.chkstatus()
        if j is None:
            return None
        if j.get("result") == 1:
            return j.get("uid") or ""
        return ""

    def login(self, ip: str, account_candidates):
        """依次尝试候选账号格式登录。返回 (是否成功, 消息, 失败类别, 失败原因)。

        失败类别区分服务器明确拒绝（auth_rejected，走长退避）与网络不通
        （network，短退避）：只要有一种格式是网络错误，就按网络类处理，
        因为正确格式可能只是没发出去；全部被服务器拒绝才按拒绝类处理。
        请求不跟随重定向，防止密码随 URL 查询串被带到外部主机。
        """
        rejected = None   # (msg, category, reason)
        network_error = ""
        for idx, acc in enumerate(account_candidates, 1):
            params = {
                "callback": f"dr20{idx}",
                "login_method": "1",
                "user_account": acc,
                "user_password": self.creds.password,
                "wlan_user_ip": ip,
                "wlan_user_ipv6": "",
                "wlan_user_mac": "000000000000",
                "wlan_ac_ip": "",
                "wlan_ac_name": "",
                "jsVersion": "4.1",
                "terminal_type": "1",
                "lang": "zh-cn",
                "v": str(int(time.time() * 1000) % 10000),
                "_": str(int(time.time() * 1000)),
            }
            log.info("提交登录(%d/%d): user_account=%s", idx,
                     len(account_candidates), mask_account(acc.lstrip(",0,")))
            try:
                r = self.s.get(self.login_url, params=params,
                               timeout=HTTP_TIMEOUT, allow_redirects=False)
                r.encoding = "utf-8"
            except requests.RequestException as e:
                # 只记录异常类型：requests 异常文本可能包含完整 URL（内含明文密码）。
                log.warning("登录请求失败: %s", type(e).__name__)
                network_error = "登录请求失败（%s），网络可能未就绪" % type(e).__name__
                continue
            if r.status_code in (301, 302, 303, 307, 308):
                log.warning("登录接口返回重定向 HTTP %s，已拒绝跟随（防密码外泄）",
                            r.status_code)
                network_error = "登录接口返回重定向，已拒绝跟随"
                continue
            j = parse_jsonp(r.text)
            if j is None:
                log.warning("登录响应非 JSONP，片段: %s", r.text[:150])
                network_error = "登录响应格式异常（非 JSONP），Portal 可能已改版"
                continue
            msg = str(j.get("msg", ""))
            log.info("服务器返回: result=%s ret_code=%s msg=%s",
                     j.get("result"), j.get("ret_code"), msg[:120])
            if j.get("result") == 1 or j.get("ret_code") == 2 or "已经在线" in msg:
                return True, msg, "", ""
            category, reason = classify_auth_failure(msg, j.get("ret_code"))
            rejected = (msg, category, reason)
            log.warning("该账号格式未通过（%s），尝试下一种", reason)
        if network_error:
            return False, "", "network", network_error
        if rejected:
            return False, rejected[0], rejected[1], rejected[2]
        return False, "", "network", "登录未完成（无候选账号格式）"


def _account_candidates(creds: Credentials) -> list[str]:
    """构造 Dr.COM 候选账号格式列表。"""
    full = creds.account + creds.account_suffix if creds.account_suffix else creds.account
    return [full, ",0," + full, creds.account]


def drcom_flow(session: requests.Session, gateway: str, ip: str, creds: Credentials):
    """Dr.COM 主流程。返回 True=网络可用 / False=认证失败 / 'linkdown'=认证在线但公网不通。"""
    dr = DrCom(session, gateway, creds)

    uid = dr.online_uid()
    if uid is None:
        log.warning("Dr.COM 内核接口不可用，尝试通用表单兜底")
        return generic_form_flow(session, gateway, ip, creds)
    if uid:
        if public_net_ok(session, gateway):
            log.info("chkstatus: 已在线 (uid=%s)，公网可达，无需认证", mask_account(uid))
            _clear_failure()
            return True
        log.warning("chkstatus 显示在线 (uid=%s) 但公网不可达，判定为链路异常（假在线）",
                    mask_account(uid))
        log.info("尝试重新认证以恢复链路...")
        ok, _msg, category, reason = dr.login(ip, _account_candidates(creds))
        if ok and public_net_ok(session, gateway):
            log.info("重新认证后公网恢复，已在线 (uid=%s)", mask_account(uid))
            _clear_failure()
            return True
        _set_failure("linkdown",
                     "认证显示在线但公网不通（假在线）" + ("；" + reason if reason else ""))
        return "linkdown"

    log.info("chkstatus: 当前不在线，开始认证")
    ok, _msg, category, reason = dr.login(ip, _account_candidates(creds))
    if not ok:
        _set_failure(category or "network", reason or "认证失败")
        return False

    time.sleep(2)
    uid2 = dr.online_uid()
    if uid2:
        log.info("认证成功，当前在线账号: %s", mask_account(uid2))
    else:
        log.warning("登录接口返回成功但 chkstatus 仍未在线")
    if public_net_ok(session, gateway):
        _clear_failure()
        return True
    _set_failure("linkdown", "登录接口返回成功但公网仍不可达")
    return False


# ----------------------------------------------------------------------
# 通用表单兜底（portal 改版为非 Dr.COM 结构时使用）
# ----------------------------------------------------------------------
USERNAME_NAME_RE = re.compile(r"(user|name|account|ddddd|uid)", re.I)
OPERATOR_NAME_RE = re.compile(r"(operator|isp|carrier|domain|isp_select)", re.I)


def generic_form_flow(session: requests.Session, gateway: str, ip: str, creds: Credentials) -> bool:
    """当 Dr.COM JSONP 接口不可用时，解析 HTML 表单并提交认证。"""
    from bs4 import BeautifulSoup

    page_url = f"http://{gateway}{PORTAL_PATH}?wlanuserip={ip}&wlanacname="
    log.info("通用兜底: 请求 %s", page_url)
    # 逐跳手动跟随重定向，每跳都校验目标主机可信，防止被带到外部页面。
    r = None
    for _hop in range(4):
        try:
            r = session.get(page_url, timeout=HTTP_TIMEOUT, allow_redirects=False)
        except requests.RequestException as e:
            log.warning("认证页访问失败: %s", type(e).__name__)
            _set_failure("network", "认证页访问失败（%s）" % type(e).__name__)
            return False
        if r.status_code not in (301, 302, 303, 307, 308):
            break
        location = urljoin(page_url, r.headers.get("Location", ""))
        if not form_action_allowed(location, gateway):
            log.error("认证页重定向到不可信主机 %s，已拒绝跟随",
                      urlparse(location).hostname)
            _set_failure("security", "认证页重定向到不可信主机，已拒绝跟随")
            return False
        page_url = location
    if r is None or r.status_code in (301, 302, 303, 307, 308):
        _set_failure("network", "认证页重定向次数过多")
        return False
    if not r.encoding or r.encoding.lower() == "iso-8859-1":
        r.encoding = r.apparent_encoding or "gbk"

    soup = BeautifulSoup(r.text, "html.parser")
    forms = soup.find_all("form")
    form = next((f for f in forms if f.find("input", {"type": re.compile("password", re.I)})), None)
    form = form or (forms[0] if forms else None)
    if not form:
        log.warning("页面无表单，片段: %s", re.sub(r"\s+", " ", r.text[:200]))
        if public_net_ok(session, gateway):
            _clear_failure()
            return True
        _set_failure("network", "认证页无登录表单且公网不可达，Portal 可能已改版")
        return False

    payload = {}
    for inp in form.find_all("input"):
        name = inp.get("name")
        if not name:
            continue
        t = (inp.get("type") or "text").lower()
        if t in ("submit", "button", "image", "reset", "file"):
            continue
        if t in ("checkbox", "radio") and not inp.has_attr("checked"):
            continue
        payload[name] = inp.get("value", "")
    for sel in form.find_all("select"):
        name = sel.get("name")
        if not name:
            continue
        opt = sel.find("option", selected=True) or sel.find("option")
        payload[name] = opt.get("value", opt.text.strip()) if opt else ""

    user_field = next(
        (
            i.get("name")
            for i in form.find_all("input")
            if i.get("name")
            and (i.get("type") or "text").lower() in ("text", "")
            and USERNAME_NAME_RE.search(i.get("name"))
        ),
        None,
    )
    if not user_field:
        user_field = next(
            (
                i.get("name")
                for i in form.find_all("input")
                if i.get("name") and (i.get("type") or "text").lower() in ("text", "")
            ),
            None,
        )
    pass_inp = form.find("input", {"type": re.compile("password", re.I)})
    pass_field = pass_inp.get("name") if pass_inp else None

    if user_field and payload.get(user_field, "").strip() and pass_field and payload.get(pass_field, "").strip():
        log.info("检测到页面已预填账号密码，直接提交")
    else:
        log.info("页面未预填，填入配置账号密码与运营商(%s)", creds.operator_text)
        if user_field:
            payload[user_field] = creds.account + creds.account_suffix if creds.account_suffix else creds.account
        if pass_field:
            payload[pass_field] = creds.password
        for sel in form.find_all("select"):
            sname = sel.get("name")
            if not sname:
                continue
            if not OPERATOR_NAME_RE.search(sname) and not any(
                creds.operator_text in o.text for o in sel.find_all("option")
            ):
                continue
            for o in sel.find_all("option"):
                if creds.operator_text in o.text:
                    payload[sname] = o.get("value", o.text.strip())
                    log.info("运营商下拉框 '%s' 已选择: %s", sname, o.text.strip())
                    break

    action = urljoin(page_url, form.get("action") or page_url)
    if not form_action_allowed(action, gateway):
        # 表单指向外部主机：宁可不登录，也不能把密码发过去。
        log.error("表单提交目标 %s 不是网关/可信私网地址，拒绝发送密码",
                  urlparse(action).hostname)
        _set_failure("security", "表单提交目标不可信，已拒绝发送密码")
        return False
    method = (form.get("method") or "post").lower()
    try:
        # 不跟随重定向：GET 表单的密码在 URL 里，跟随可能被带到外部主机。
        if method == "get":
            rr = session.get(action, params=payload, timeout=HTTP_TIMEOUT,
                             allow_redirects=False)
        else:
            rr = session.post(action, data=payload, timeout=HTTP_TIMEOUT,
                              allow_redirects=False)
        log.info("兜底表单已提交 -> %s [%s]，HTTP %s",
                 urlparse(action).hostname, method.upper(), rr.status_code)
    except requests.RequestException as e:
        # 仅记录异常类型，避免 GET 方式下 URL 参数中的明文密码写入日志
        log.warning("兜底表单提交失败: %s", type(e).__name__)
        _set_failure("network", "兜底表单提交失败（%s）" % type(e).__name__)
        return False
    time.sleep(2)
    if public_net_ok(session, gateway):
        _clear_failure()
        return True
    _set_failure("auth_rejected", "表单已提交但公网仍不可达，账号/密码可能不正确")
    return False


# ----------------------------------------------------------------------
# 入口与看门狗
# ----------------------------------------------------------------------
def _run_once_impl(creds: Credentials, portal_override: str = "", allow_wifi_switch: bool = True):
    """执行一轮。返回 True=已连网 / False=失败需重试 / 'skip'=非校园网段直接跳过。"""
    if portal_override and not portal_override_allowed(portal_override):
        log.error("拒绝 --portal %s：不在允许的校园网网关 %s 内。"
                  "如确需测试，请设置 CAMPUS_EXTRA_PORTALS 环境变量临时放行。",
                  portal_override, sorted(ALLOWED_PORTAL_OVERRIDE))
        _set_failure("config", "--portal %s 不在网关白名单内" % portal_override)
        return False

    # 不指定 --portal 调试时才自动切换 WiFi；--portal 场景保持当前网络，避免干扰排查。
    if allow_wifi_switch and not portal_override:
        ensure_campus_wifi()

    ip = get_local_ip()
    if not ip:
        _state_log.log_once("no_ip", logging.WARNING,
                            "本机暂无物理网卡 IP，网络可能未就绪，稍后重试")
        _set_failure("network", "本机暂无物理网卡 IP，网络可能未就绪")
        return False
    _state_log.clear("no_ip")
    log.info("识别到本机 IP: %s", ip)

    gateway = portal_override or select_portal(ip)
    if gateway is None:
        _state_log.log_once("non_campus:" + ip, logging.INFO,
                            "当前网段 %s 非校园网（手机热点/家庭宽带），直接退出，不执行登录", ip)
        _clear_failure()
        return "skip"
    # 绑定选定的校园网源 IP，多网卡时出口与 wlan_user_ip 一致。
    session = make_session(ip)
    _state_log.clear("non_campus:" + ip)
    log.info("选中 Portal 网关: %s", gateway or "(待自动发现)")

    if not gateway or (not tcp_ok(gateway, 80) and not tcp_ok(gateway, EPORTAL_PORT)):
        if public_net_ok(session, gateway or ""):
            log.info("公网可直接访问，当前已在线，无需认证")
            _clear_failure()
            return True
        _state_log.log_once("gateway_unreachable:" + (gateway or "?"), logging.WARNING,
                            "网关 %s 不可达且当前不在线，尝试自动发现真实认证地址...", gateway or "(未知)")
        host, final_url = discover_portal(session)
        if host:
            if not discovered_portal_allowed(host):
                log.error("自动发现的主机 %s 不在可信私网范围，拒绝发送认证信息"
                          "（如确认可信，请加入 CAMPUS_EXTRA_PORTALS）", host)
                _set_failure("security", "自动发现的 Portal 主机 %s 不可信" % host)
                return False
            log.info("自动发现 Portal 地址: %s (来源: %s)", host, (final_url or "")[:100])
            gateway = host
        else:
            _state_log.log_once("portal_not_found", logging.WARNING,
                                "未能发现 Portal 地址，本轮失败（可尝试断开重连 WiFi 刷新网络）")
            _set_failure("network", "网关不可达且未能发现 Portal 地址")
            return False

    try:
        return drcom_flow(session, gateway, ip, creds)
    except Exception as e:
        log.exception("流程异常: %s", e)
        _set_failure("unknown", "认证流程异常（%s）" % type(e).__name__)
        return False



def write_last_result(result, duration_seconds=None, ssid: str = "",
                      signal: int = 0, last_result_file: Optional[Path] = None) -> dict:
    """结构化记录最近一轮结果到 last_result.json（原子写入，失败静默）。

    保留原有 time/result 键兼容旧版 --status；新增失败类别/原因、SSID、
    信号、耗时、连续失败次数与最近成功/失败时间，供 --status/--doctor 展示。
    """
    global _last_result_info
    path = last_result_file if last_result_file is not None else LAST_RESULT_FILE
    prev = {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            prev = raw
    except (OSError, json.JSONDecodeError):
        pass
    now = datetime.datetime.now().isoformat(timespec="seconds")
    prev_streak = prev.get("consecutive_failures")
    prev_streak = prev_streak if isinstance(prev_streak, int) else 0
    if result is True:
        streak = 0
    elif result == "skip":
        streak = prev_streak
    else:
        streak = prev_streak + 1
    info = {
        "time": now,
        "result": str(result),
        "category": "" if result is True or result == "skip" else _last_failure["category"],
        "reason": "" if result is True or result == "skip" else _last_failure["reason"],
        "ssid": ssid or "",
        "signal": int(signal or 0),
        "duration_seconds": (round(duration_seconds, 2)
                             if isinstance(duration_seconds, (int, float)) else None),
        "consecutive_failures": streak,
        "last_success_time": now if result is True else prev.get("last_success_time", ""),
        "last_failure_time": (now if result is False or result == "linkdown"
                              else prev.get("last_failure_time", "")),
        "version": __version__,
    }
    atomic_write_text(path, json.dumps(info, ensure_ascii=False, indent=2) + "\n")
    _last_result_info = info
    return info


def run_once(creds: Credentials, portal_override: str = "", allow_wifi_switch: bool = True):
    """执行一轮并记录结果。返回 True=已连网 / False=失败需重试 / 'skip'=非校园网段。"""
    started = time.monotonic()
    result = _run_once_impl(creds, portal_override, allow_wifi_switch)
    ssid, signal = get_wifi_status()
    write_last_result(result, duration_seconds=time.monotonic() - started,
                      ssid=ssid, signal=signal)
    return result


# ----------------------------------------------------------------------
# Windows 通知（连续失败提醒）：尽力而为、非阻塞、失败静默、可配置关闭
# ----------------------------------------------------------------------
def notify_windows(title: str, body: str, _platform: Optional[str] = None) -> bool:
    """发送 Windows Toast 通知；非 Windows/已关闭/失败时静默返回 False。"""
    if not NOTIFY_ENABLED:
        return False
    if (_platform or sys.platform) != "win32":
        return False
    toast_xml = (
        '<toast><visual><binding template="ToastGeneric">'
        "<text>%s</text><text>%s</text>"
        "</binding></visual></toast>"
    ) % (xml_escape(str(title)), xml_escape(str(body)))
    script = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
        "ContentType = WindowsRuntime] | Out-Null; "
        "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; "
        "$xml.LoadXml('%s'); "
        "$toast = New-Object Windows.UI.Notifications.ToastNotification $xml; "
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
        "'{1AC14E77-02E5-4C1D-9655-742EF750DD53}\\WindowsPowerShell\\v1.0\\powershell.exe'"
        ").Show($toast)"
    ) % toast_xml.replace("'", "''")
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive",
             "-WindowStyle", "Hidden", "-Command", script],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            close_fds=True,
        )
        return True
    except OSError:
        return False


def should_notify_failure(streak: int, already_notified: bool,
                          last_notify_at: float, now: float,
                          threshold: Optional[int] = None,
                          cooldown: Optional[float] = None) -> bool:
    """失败通知节流判定：达到阈值、未通知过、且距上次通知超过冷却期。"""
    if threshold is None:
        threshold = NOTIFY_FAILURE_THRESHOLD
    if cooldown is None:
        cooldown = NOTIFY_COOLDOWN
    if already_notified or streak < threshold:
        return False
    return (now - last_notify_at) >= cooldown if last_notify_at else True


class FailureNotifier:
    """连续失败达到阈值时通知一次，恢复时通知一次，中间不刷屏。"""

    def __init__(self):
        self.notified = False
        self.last_notify_at = 0.0

    def update(self, result, streak: int, reason: str = "",
               now: Optional[float] = None) -> bool:
        if now is None:
            now = time.time()
        if result is True:
            if self.notified:
                self.notified = False
                return notify_windows("校园网已恢复", "认证成功，网络已连接。")
            return False
        if result is False or result == "linkdown":
            if should_notify_failure(streak, self.notified, self.last_notify_at, now):
                self.notified = True
                self.last_notify_at = now
                body = "已连续失败 %d 次。%s" % (streak, reason or "请运行 --doctor 查看原因。")
                return notify_windows("校园网认证失败", body)
        return False


# ----------------------------------------------------------------------
# --status / --doctor：脱敏状态与一键自检（输出可直接分享排障）
# ----------------------------------------------------------------------
def scheduled_task_status() -> str:
    """查询计划任务 CampusNetAutoLogin 状态（仅 Windows）。"""
    if os.name != "nt":
        return "非 Windows，跳过"
    try:
        p = subprocess.run(
            ["schtasks", "/query", "/tn", "CampusNetAutoLogin", "/fo", "LIST"],
            capture_output=True, text=True, encoding="mbcs", errors="replace",
            timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        return "无法查询"
    if p.returncode != 0:
        return "未安装"
    for line in (p.stdout or "").splitlines():
        if re.match(r"^\s*(Status|状态)\s*:", line):
            return "已安装（%s）" % line.split(":", 1)[1].strip()
    return "已安装"


def guardian_status() -> dict:
    """守护/看门狗存活状态：心跳年龄 + 进程命令行核对（尽力而为）。"""
    info = {"heartbeat_age": None, "watchdog_alive": None,
            "guardian_alive": None, "pid": None}
    try:
        info["heartbeat_age"] = time.time() - HEARTBEAT_FILE.stat().st_mtime
        first = HEARTBEAT_FILE.read_text(encoding="utf-8", errors="replace").split()
        if first and first[0].isdigit():
            info["pid"] = int(first[0])
    except OSError:
        pass
    try:
        import psutil
    except ImportError:
        return info
    watchdog = guardian = False
    try:
        for proc in psutil.process_iter(["name", "cmdline"]):
            try:
                name = (proc.info.get("name") or "").lower()
                cmdline = " ".join(proc.info.get("cmdline") or []).lower()
            except Exception:
                continue
            if "campus_login.py" in cmdline and "--watch" in cmdline:
                watchdog = True
            if name == "wscript.exe" and "run_hidden.vbs" in cmdline:
                guardian = True
    except Exception:
        return info
    info["watchdog_alive"] = watchdog
    info["guardian_alive"] = guardian
    return info


def _last_result_lines() -> list[str]:
    try:
        last = json.loads(LAST_RESULT_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ["最近认证结果: 无记录"]
    lines = ["最近认证结果: %s 于 %s" % (last.get("result"), last.get("time"))]
    if last.get("reason"):
        lines.append("最近失败原因: [%s] %s" % (last.get("category") or "-", last["reason"]))
    if last.get("consecutive_failures"):
        lines.append("连续失败次数: %s" % last["consecutive_failures"])
    if last.get("last_success_time"):
        lines.append("最近成功时间: %s" % last["last_success_time"])
    return lines


def print_status() -> int:
    """--status：输出当前网络/认证/看门狗状态。无凭证、无依赖时也能运行。"""
    print("CampusNetAutoLogin %s" % __version__)
    try:
        ip = get_local_ip()
    except Exception:
        ip = ""
    print("本机 IP: %s" % (ip or "(未获取到)"))
    ssid, signal = get_wifi_status()
    print("WiFi SSID: %s%s" % (ssid or "(未知/未连接/非 Windows)",
                               "（信号 %d%%）" % signal if signal else ""))
    paused, pause_desc = wifi_pause_status(WIFI_SWITCH_PAUSE_FILE)
    print("WiFi 自动切换: %s" % (pause_desc if paused else "正常"))
    gateway = select_portal(ip) if ip else None
    print("Portal 网关: %s" % (gateway or "(当前网段非校园网或无 IP)"))
    storage = credential_storage_info(CREDENTIALS_FILE)
    if storage["configured"]:
        print("账号配置: 已配置（账号 %s，来源 %s，密码存储: %s）"
              % (storage["account_masked"], storage["source"], storage["storage"]))
    else:
        print("账号配置: 未配置（设置环境变量或填写 credentials.json）")
    required, optional = check_dependencies()
    print("依赖: %s" % ("正常" if not required and not optional else
          "缺失必需 %s / 缺失可选 %s" % (required or "-", optional or "-")))
    creds = load_credentials(quiet=True)
    if gateway and requests is not None:
        session = make_session(ip)
        uid = DrCom(session, gateway, creds).online_uid() if tcp_ok(gateway, 80) else None
        if uid:
            print("在线状态: 已在线 (uid=%s)" % mask_account(uid))
        elif uid == "":
            print("在线状态: 未在线")
        else:
            print("在线状态: 无法查询（网关不可达或接口异常）")
    else:
        print("在线状态: 未查询（无校园网网关或依赖缺失）")
    guard = guardian_status()
    if guard["heartbeat_age"] is None:
        print("看门狗心跳: 无记录（看门狗未运行过）")
    else:
        age = guard["heartbeat_age"]
        print("看门狗心跳: %.0f 秒前（%s）" % (age, "存活" if age < 300 else "可能已停止"))
    for line in _last_result_lines():
        print(line)
    return 0


def print_doctor() -> int:
    """--doctor：一键自检并输出脱敏报告，可直接复制分享排障。

    返回 0=无硬故障，1=存在 FAIL 项。只做只读检查，不触发登录/切 WiFi。
    """
    checks: list[tuple[str, str]] = []

    def add(level, text):
        checks.append((level, text))

    add("OK", "版本 CampusNetAutoLogin %s（Python %s，%s）"
        % (__version__, sys.version.split()[0], sys.platform))
    required, optional = check_dependencies()
    if required:
        add("FAIL", "缺少必需依赖 %s，请运行 pip install -r requirements.txt" % required)
    elif optional:
        add("WARN", "缺少可选依赖 %s，多网卡环境可能误判" % optional)
    else:
        add("OK", "依赖完整（requests/beautifulsoup4/psutil）")
    if CONFIG_FILE.exists():
        add("OK", "config.json 存在")
    else:
        add("OK", "无 config.json，使用内置默认值")
    for w in _last_config_warnings:
        add("WARN", "config.json: %s" % w)
    storage = credential_storage_info(CREDENTIALS_FILE)
    if not storage["configured"]:
        add("FAIL", "账号未配置（设置环境变量或填写 credentials.json）")
    elif "明文" in storage["storage"]:
        add("WARN", "账号 %s 已配置（来源 %s），但密码为明文，建议 --encrypt-password"
            % (storage["account_masked"], storage["source"]))
    else:
        add("OK", "账号 %s 已配置（来源 %s，密码存储: %s）"
            % (storage["account_masked"], storage["source"], storage["storage"]))
    try:
        ip = get_local_ip()
    except Exception:
        ip = ""
    gateway = select_portal(ip) if ip else None
    if not ip:
        add("WARN", "未获取到物理网卡 IP（WiFi 未连接或网络未就绪）")
    elif gateway:
        add("OK", "本机 IP %s，Portal 网关 %s" % (ip, gateway))
    else:
        add("OK", "本机 IP %s，非校园网段（热点/家庭宽带时属正常）" % ip)
    ssid, signal = get_wifi_status()
    if ssid:
        level = "WARN" if signal and signal < CAMPUS_WIFI_MIN_SIGNAL else "OK"
        add(level, "WiFi %s（信号 %s）" % (ssid, "%d%%" % signal if signal else "未知"))
    else:
        add("WARN", "未检测到已连接的 WiFi SSID")
    paused, pause_desc = wifi_pause_status(WIFI_SWITCH_PAUSE_FILE)
    add("WARN" if paused else "OK", "WiFi 自动切换: %s" % (pause_desc if paused else "正常"))
    if gateway:
        p80, p801 = tcp_ok(gateway, 80), tcp_ok(gateway, EPORTAL_PORT)
        if p80 or p801:
            add("OK", "Portal 可达（80 端口 %s，%d 端口 %s）"
                % ("通" if p80 else "不通", EPORTAL_PORT, "通" if p801 else "不通"))
        else:
            add("FAIL", "Portal 网关 %s 不可达（80/%d 端口均不通）" % (gateway, EPORTAL_PORT))
        if requests is not None and p80:
            creds = load_credentials(quiet=True)
            uid = DrCom(make_session(ip), gateway, creds).online_uid()
            if uid:
                add("OK", "认证状态: 已在线 (uid=%s)" % mask_account(uid))
            elif uid == "":
                add("WARN", "认证状态: 未在线（看门狗应会自动登录）")
            else:
                add("WARN", "认证状态: 接口无响应")
    task = scheduled_task_status()
    add("OK" if task.startswith("已安装") else "WARN", "计划任务: %s" % task)
    guard = guardian_status()
    if guard["heartbeat_age"] is None:
        add("WARN", "看门狗心跳: 无记录（看门狗未运行过）")
    elif guard["heartbeat_age"] < 300:
        add("OK", "看门狗心跳: %.0f 秒前，存活" % guard["heartbeat_age"])
    else:
        add("WARN", "看门狗心跳: %.0f 秒前，可能已停止" % guard["heartbeat_age"])
    if guard["watchdog_alive"] is not None:
        add("OK" if guard["watchdog_alive"] else "WARN",
            "看门狗进程: %s" % ("运行中" if guard["watchdog_alive"] else "未发现"))
    if guard["guardian_alive"] is not None:
        add("OK" if guard["guardian_alive"] else "WARN",
            "守护进程 run_hidden.vbs: %s" % ("运行中" if guard["guardian_alive"] else "未发现"))
    for line in _last_result_lines():
        add("OK", line)
    print("CampusNetAutoLogin 自检报告（已脱敏，可直接分享）")
    for level, text in checks:
        print("[%s] %s" % (level, text))
    return 1 if any(level == "FAIL" for level, _ in checks) else 0


def _try_lock_file(f) -> bool:
    """对打开的文件尝试非阻塞排他锁，成功返回 True。"""
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def acquire_instance_lock(wait_timeout: float = 30.0, lock_path: Optional[Path] = None):
    """单实例锁：看门狗与 --once/默认模式共用，防止争抢 WiFi/重复登录。

    成功返回保持锁的文件对象（关闭即释放）；超时仍被占用返回 None。
    """
    if lock_path is None:
        lock_path = Path(__file__).with_name("campus_login.lock")
    f = open(lock_path, "a+b")
    deadline = time.monotonic() + wait_timeout
    while True:
        if _try_lock_file(f):
            return f
        if time.monotonic() >= deadline:
            f.close()
            return None
        time.sleep(min(1.0, max(0.05, deadline - time.monotonic())))


def fmt_interval(seconds: int) -> str:
    """把秒数格式化为 “2 小时 / 30 分钟 / 120 秒” 形式。"""
    if seconds >= 3600:
        hours, rem = divmod(int(seconds), 3600)
        return "%d 小时" % hours if rem < 60 else "%d 小时 %d 分钟" % (hours, rem // 60)
    if seconds >= 60:
        return "%d 分钟" % (seconds // 60)
    return "%d 秒" % seconds


class _BufferHandler(logging.Handler):
    """临时缓存一个检测轮次内的日志，由看门狗决定是否落盘。"""

    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def run_cycle_quiet(
    creds: Credentials, portal_override: str = "", allow_wifi_switch: bool = True
):
    """执行一轮检测，但本轮日志先缓存不落盘。返回 (结果, 本轮日志)。"""
    root = logging.getLogger()
    saved = list(root.handlers)
    buf = _BufferHandler()
    for h in saved:
        root.removeHandler(h)
    root.addHandler(buf)
    try:
        try:
            result = run_once(creds, portal_override, allow_wifi_switch)
        except Exception as e:
            log.exception("看门狗轮次异常: %s", e)
            result = False
    finally:
        root.removeHandler(buf)
        for h in saved:
            root.addHandler(h)
    return result, buf.records


def write_heartbeat(heartbeat_file: Path = HEARTBEAT_FILE) -> None:
    """原子写入看门狗心跳（PID + 时间），供 run_hidden.vbs 判断存活。"""
    atomic_write_text(
        heartbeat_file,
        "%d %s\n" % (os.getpid(),
                      datetime.datetime.now().isoformat(timespec="seconds")),
    )


class HeartbeatThread(threading.Thread):
    """独立心跳线程：长轮次/睡眠期间也定期刷新心跳文件。

    避免一轮检测（切 WiFi+探测）耗时较长时，被守护进程 300 秒判定误杀。
    """

    def __init__(self, heartbeat_file: Path = HEARTBEAT_FILE,
                 interval: Optional[float] = None):
        super().__init__(daemon=True, name="campus-heartbeat")
        self.heartbeat_file = heartbeat_file
        self.interval = interval
        self._stop_event = threading.Event()

    def run(self):
        while not self._stop_event.is_set():
            write_heartbeat(self.heartbeat_file)
            wait = self.interval if self.interval is not None else HEARTBEAT_INTERVAL
            self._stop_event.wait(max(0.05, float(wait)))

    def stop(self):
        self._stop_event.set()


def sleep_with_ip_watch(
    interval: float,
    baseline_ips: Optional[frozenset[str]],
    poll_interval: Optional[float] = None,
) -> bool:
    """休眠等待并在期间检测本地网卡 IP 集合变化，变化则立即提前唤醒。

    返回 True 表示因 IP 变化提前唤醒，False 表示自然睡满 interval。
    """
    if poll_interval is None:
        poll_interval = WATCH_IP_POLL
    if interval <= 0:
        return False
    if baseline_ips is None or interval <= poll_interval:
        time.sleep(interval)
        return False

    deadline = time.monotonic() + interval
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(poll_interval, remaining))
        current_ips = get_active_ipv4_set()
        if current_ips is not None and current_ips != baseline_ips:
            return True


def watch_loop(creds: Credentials, portal_override: str = "", allow_wifi_switch: bool = True):
    """常驻看门狗：周期性检测在线状态与网卡变化，掉线/切网自动重认证。

    失败按类别指数退避（服务器拒绝长退避、网络问题短退避）；凭证与
    config.json 按 mtime 热加载；连续失败达到阈值时发 Windows 通知；
    心跳由独立线程刷新，长轮次不会被守护进程误杀。
    """
    lock = acquire_instance_lock()
    if lock is None:
        log.warning("已有实例在运行（看门狗或手动认证），本进程退出")
        return 0
    heartbeat = HeartbeatThread()
    heartbeat.start()
    try:
        log.info("进入看门狗模式：每 %s检测一次（网卡变化即时唤醒），掉线自动重认证 (Ctrl+C 停止)",
                 fmt_interval(WATCH_INTERVAL))
        log.info("状态无变化时不重复记录日志，每 %s记录一次心跳", fmt_interval(WATCH_HEARTBEAT))
        removed = prune_old_log_entries()
        enforce_log_size_cap()
        enforce_log_size_cap(CRASH_LOG_FILE, CRASH_LOG_MAX_BYTES)
        last_prune = datetime.date.today()
        if removed:
            log.info("已清理 %d 天前的日志记录 %d 行（日志仅保留最近 %d 天）",
                     LOG_KEEP_DAYS, removed, LOG_KEEP_DAYS)

        state_desc = {
            True: "在线",
            False: "离线/认证失败",
            "skip": "非校园网段",
            "linkdown": "认证在线但公网不通(链路异常)",
        }
        reloader = RuntimeReloader(creds)
        notifier = FailureNotifier()
        last_state = None
        last_heartbeat_log = time.time()
        boot_fast_rounds = 6
        round_no = 0
        streak = 0
        while True:
            try:
                if datetime.date.today() != last_prune:
                    try:
                        removed = prune_old_log_entries()
                        enforce_log_size_cap()
                        enforce_log_size_cap(CRASH_LOG_FILE, CRASH_LOG_MAX_BYTES)
                        last_prune = datetime.date.today()
                        if removed:
                            log.info("已清理 %d 天前的日志记录 %d 行（日志仅保留最近 %d 天）",
                                     LOG_KEEP_DAYS, removed, LOG_KEEP_DAYS)
                    except Exception:
                        pass

                round_no += 1
                creds = reloader.check()
                if reloader.creds_changed:
                    streak = 0  # 新凭证重新计数，退避从头开始
                result, records = run_cycle_quiet(creds, portal_override, allow_wifi_switch)
                # 基线在本轮结束后取：自己切 WiFi 造成的 IP 变化不误触发下一轮；
                # 且已过滤虚拟网卡，VPN 开关不唤醒。
                baseline_ips = get_active_ipv4_set()
            except Exception as e:
                log.exception("看门狗主循环异常（已捕获，继续运行）: %s", e)
                _set_failure("unknown", "看门狗轮次异常（%s）" % type(e).__name__)
                baseline_ips = get_active_ipv4_set()
                result = False
                records = []

            if result is True or result == "skip":
                streak = 0
            else:
                streak += 1
            category = "linkdown" if result == "linkdown" else _last_failure["category"]
            notifier.update(result, streak, _last_failure["reason"])

            heartbeat_due = (time.time() - last_heartbeat_log) >= WATCH_HEARTBEAT
            state_changed = result != last_state
            has_warning = any(r.levelno >= logging.WARNING for r in records)

            if state_changed or heartbeat_due or has_warning:
                for r in records:
                    logging.getLogger().handle(r)

            if state_changed:
                log.info("** 网络状态: %s **", state_desc.get(result, result))
                last_state = result
            if heartbeat_due:
                log.info("心跳：当前状态保持 %s（每 %s例行记录一次）",
                         state_desc.get(result, result), fmt_interval(WATCH_HEARTBEAT))
                last_heartbeat_log = time.time()

            if result is True:
                wait = WATCH_INTERVAL
            elif result == "skip":
                # 手机热点/其它网络下缩短复查间隔，回寝室后更快发现 203/205
                wait = WATCH_SKIP_INTERVAL
            else:
                wait = compute_backoff(category, streak,
                                       boot_fast=round_no <= boot_fast_rounds)
                if wait >= 30 or state_changed:
                    log.info("认证失败（%s，连续 %d 次），%s 后重试。原因: %s",
                             category or "unknown", streak,
                             fmt_interval(int(wait)), _last_failure["reason"] or "-")
            sleep_with_ip_watch(wait, baseline_ips)
    finally:
        heartbeat.stop()
        lock.close()


def _install_excepthook() -> None:
    """把未捕获异常写入同目录 crash.log（有大小上限，超限截断）。"""
    crash_path = CRASH_LOG_FILE
    enforce_log_size_cap(crash_path, CRASH_LOG_MAX_BYTES)

    def _hook(exc_type, exc_value, exc_tb):
        import traceback

        lines = traceback.format_exception(exc_type, exc_value, exc_tb)
        enforce_log_size_cap(crash_path, CRASH_LOG_MAX_BYTES)
        try:
            with open(crash_path, "a", encoding="utf-8") as f:
                f.write("=" * 50 + "\n")
                f.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n")
                f.write("".join(lines))
                f.write("=" * 50 + "\n")
        except OSError:
            pass
        sys.__excepthook__(exc_type, exc_value, exc_tb)

    sys.excepthook = _hook


def main():
    _install_excepthook()
    parser = argparse.ArgumentParser(description="校园以太网自动认证 (Dr.COM)")
    parser.add_argument("--version", action="version", version="CampusNetAutoLogin " + __version__)
    parser.add_argument("--status", action="store_true",
                        help="查看当前 IP/SSID/信号/暂停状态/在线状态/看门狗心跳后退出")
    parser.add_argument("--doctor", action="store_true",
                        help="一键自检并输出脱敏报告（依赖/配置/凭证存储/计划任务/守护进程/Portal）")
    parser.add_argument("--encrypt-password", action="store_true",
                        help="把 credentials.json 中的明文密码改为 DPAPI 密文存储（仅 Windows）")
    parser.add_argument("--once", action="store_true", help="只尝试一轮（调试用）")
    parser.add_argument("--portal", default="",
                        help="临时指定 Portal 网关地址（调试用，覆盖网段自动识别）")
    parser.add_argument("--watch", action="store_true",
                        help="看门狗模式：常驻后台，周期性检测在线状态，掉线自动重认证")
    parser.add_argument("--no-wifi-switch", action="store_true",
                        help="不自动连接/切换 203/205 校园 WiFi（调试用）")
    parser.add_argument("--pause-wifi", nargs="?", const="", default=None,
                        metavar="时长",
                        help="暂停自动切换 WiFi；可带时长如 30m/2h/1d/120（纯数字为分钟），"
                             "到期自动恢复；不带时长为无限期暂停")
    parser.add_argument("--resume-wifi", action="store_true",
                        help="恢复自动切换 WiFi（删除暂停标记）")
    args = parser.parse_args()

    if args.pause_wifi is not None:
        try:
            duration = parse_pause_duration(args.pause_wifi)
        except ValueError as e:
            print("错误：%s" % e)
            return 2
        print(write_wifi_pause(duration, WIFI_SWITCH_PAUSE_FILE))
        return 0
    if args.resume_wifi:
        try:
            WIFI_SWITCH_PAUSE_FILE.unlink()
        except FileNotFoundError:
            pass
        print("已恢复自动切换 WiFi")
        return 0
    if args.status:
        return print_status()
    if args.doctor:
        return print_doctor()
    if args.encrypt_password:
        return encrypt_password_command()

    setup_logging()
    enforce_log_size_cap()
    enforce_log_size_cap(CRASH_LOG_FILE, CRASH_LOG_MAX_BYTES)
    log.info("=" * 50)
    log.info("校园网自动认证程序启动 (Dr.COM 适配版) v%s", __version__)

    required, optional = check_dependencies()
    if required:
        log.error("缺少必需依赖 %s，无法运行。请执行: pip install -r requirements.txt",
                  ", ".join(required))
        print("错误：缺少必需依赖 %s，请执行 pip install -r requirements.txt" % ", ".join(required))
        return 3
    if optional:
        log.warning("缺少可选依赖 %s，将退化为默认路由探测（多网卡环境可能误判）",
                    ", ".join(optional))

    creds = load_credentials()
    if creds is None:
        return 2

    # 先做一次入口校验，避免 --watch 下每分钟重复报同一个 --portal 错误
    if args.portal and not portal_override_allowed(args.portal):
        log.error("拒绝 --portal %s：不在允许的校园网网关 %s 内。"
                  "如确需测试，请设置 CAMPUS_EXTRA_PORTALS 环境变量临时放行。",
                  args.portal, sorted(ALLOWED_PORTAL_OVERRIDE))
        return 2

    allow_wifi_switch = not args.no_wifi_switch
    if args.watch:
        return watch_loop(creds, args.portal, allow_wifi_switch)

    # --once/默认多轮与看门狗共用单实例锁：看门狗在跑时不与之争抢
    # WiFi/重复登录，直接提示退出（--status/--doctor 等只读命令不受限）。
    lock = acquire_instance_lock(wait_timeout=0)
    if lock is None:
        msg = ("看门狗正在运行，已跳过本次手动认证（避免争抢 WiFi/重复登录）。"
               "查看状态请用 --status / --doctor；确需手动认证请先停止看门狗。")
        log.warning(msg)
        print(msg)
        return 4
    try:
        prune_old_log_entries()
        rounds = 1 if args.once else MAX_RETRIES
        for i in range(1, rounds + 1):
            log.info("---- 第 %d/%d 轮尝试 ----", i, rounds)
            try:
                result = run_once(creds, args.portal, allow_wifi_switch)
            except Exception as e:
                log.exception("本轮异常: %s", e)
                _set_failure("unknown", "认证流程异常（%s）" % type(e).__name__)
                result = False
            if result is True:
                log.info("认证完成，网络已连接")
                return 0
            if result == "skip":
                log.info("非校园网络环境，程序退出")
                return 0
            if _last_failure["category"] in ("auth_rejected", "security", "config"):
                # 服务器明确拒绝/目标不可信：同凭证重试无意义且可能锁账号。
                log.error("认证被拒绝，不再重试。原因: %s", _last_failure["reason"])
                print("认证被拒绝: %s" % _last_failure["reason"])
                return 1
            if i < rounds:
                time.sleep(RETRY_INTERVAL)
        log.error("经过 %d 轮尝试仍未连网，请检查网线/账号或查看日志 %s", rounds, LOG_FILE)
        return 1
    finally:
        lock.close()


if __name__ == "__main__":
    sys.exit(main())
