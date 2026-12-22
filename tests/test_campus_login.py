# -*- coding: utf-8 -*-
"""CampusNetAutoLogin 隔离单元测试。

不访问网络、不读真实凭证、不写生产日志：所有文件操作都在临时目录，
网络相关函数用 mock 替代。Windows 专有路径（DPAPI、msvcrt 锁）mock 或 skip。
"""
import io
import json
import logging
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import campus_login as cl  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._env = {k: os.environ.get(k) for k in
                     ("CAMPUS_ACCOUNT", "CAMPUS_PASSWORD", "CAMPUS_OPERATOR",
                      "CAMPUS_SUFFIX", "CAMPUS_EXTRA_PORTALS")}
        for k in self._env:
            os.environ.pop(k, None)
        # 保存并恢复模块级配置，避免用例间互相污染
        cl.reset_config_to_defaults()
        cl._last_config_warnings = []
        cl._clear_failure()
        cl._roam_state = {"target": "", "streak": 0}
        cl._wifi_fail_until.clear()
        cl._state_log.reset()
        # 隔离真实的 wifi_switch.pause，避免测试受本机状态影响
        self._pause_patch = mock.patch.object(
            cl, "WIFI_SWITCH_PAUSE_FILE", self.dir / "wifi_switch.pause"
        )
        self._pause_patch.start()
        self.addCleanup(self._pause_patch.stop)

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        cl.reset_config_to_defaults()
        cl._last_config_warnings = []
        cl._clear_failure()
        cl._roam_state = {"target": "", "streak": 0}
        cl._wifi_fail_until.clear()
        cl._state_log.reset()
        self.tmp.cleanup()

    def write_creds(self, data):
        p = self.dir / "credentials.json"
        p.write_text(json.dumps(data), encoding="utf-8")
        return p


class TestCredentials(Base):
    def test_env_overrides_file(self):
        p = self.write_creds({"account": "file_acc", "password": "file_pw"})
        os.environ["CAMPUS_ACCOUNT"] = "env_acc"
        os.environ["CAMPUS_PASSWORD"] = "env_pw"
        creds = cl.load_credentials(p, quiet=True)
        self.assertEqual(creds.account, "env_acc")
        self.assertEqual(creds.password, "env_pw")

    def test_file_plaintext_compat(self):
        p = self.write_creds({"account": "acc", "password": "pw",
                              "operator": "中国电信", "suffix": "@telecom"})
        creds = cl.load_credentials(p, quiet=True)
        self.assertEqual((creds.account, creds.password), ("acc", "pw"))
        self.assertEqual(creds.account_suffix, "@telecom")

    def test_encrypted_preferred_over_plaintext(self):
        p = self.write_creds({"account": "acc", "password": "plain",
                              "password_encrypted": "cipher"})
        with mock.patch.object(cl, "dpapi_decrypt", return_value="decrypted") as m:
            creds = cl.load_credentials(p, quiet=True)
        m.assert_called_once_with("cipher")
        self.assertEqual(creds.password, "decrypted")

    def test_env_password_beats_encrypted(self):
        p = self.write_creds({"account": "acc", "password_encrypted": "cipher"})
        os.environ["CAMPUS_PASSWORD"] = "env_pw"
        with mock.patch.object(cl, "dpapi_decrypt") as m:
            creds = cl.load_credentials(p, quiet=True)
        m.assert_not_called()
        self.assertEqual(creds.password, "env_pw")

    def test_missing_returns_none(self):
        self.assertIsNone(cl.load_credentials(self.dir / "nope.json", quiet=True))

    def test_password_not_in_repr(self):
        creds = cl.Credentials(account="acc", password="secret-pw")
        self.assertNotIn("secret-pw", repr(creds))

    def test_encrypt_command_with_injected_encryptor(self):
        p = self.write_creds({"account": "acc", "password": "pw123"})
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cl.encrypt_password_command(p, encryptor=lambda s: "ENC:" + s[::-1])
        self.assertEqual(rc, 0)
        data = json.loads(p.read_text(encoding="utf-8"))
        self.assertNotIn("password", data)
        self.assertEqual(data["password_encrypted"], "ENC:321wp")
        self.assertNotIn("pw123", out.getvalue())

    @unittest.skipIf(os.name == "nt", "非 Windows 才测明确报错")
    def test_dpapi_unavailable_off_windows(self):
        with self.assertRaises(RuntimeError):
            cl.dpapi_encrypt("x")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cl.encrypt_password_command(self.dir / "credentials.json")
        self.assertEqual(rc, 2)
        self.assertIn("Windows", out.getvalue())


class TestPortalWhitelist(Base):
    def test_default_gateway_allowed(self):
        self.assertTrue(cl.portal_override_allowed("192.168.40.2"))

    def test_public_ip_rejected(self):
        self.assertFalse(cl.portal_override_allowed("8.8.8.8"))

    def test_extra_env_allows(self):
        os.environ["CAMPUS_EXTRA_PORTALS"] = "10.9.9.1"
        self.assertTrue(cl.portal_override_allowed("10.9.9.1"))

    def test_discovered_private_only(self):
        self.assertTrue(cl.discovered_portal_allowed("192.168.1.1"))
        self.assertFalse(cl.discovered_portal_allowed("8.8.8.8"))
        self.assertFalse(cl.discovered_portal_allowed("evil.example.com"))

    def test_select_portal_defaults(self):
        self.assertEqual(cl.select_portal("10.5.1.2"), "192.168.40.2")
        self.assertIsNone(cl.select_portal("172.20.10.2"))


class TestConfig(Base):
    def test_apply_config_overrides_and_whitelist(self):
        applied = cl.apply_config({
            "portal_map": [["10.9.", "10.9.0.1"]],
            "campus_wifi_allowlist": ["MySSID"],
            "default_suffix": "@test",
            "watch_interval": 60,
            "bogus_key": 123,
            "http_timeout": -1,
        })
        self.assertIn("portal_map", applied)
        self.assertEqual(cl.select_portal("10.9.1.5"), "10.9.0.1")
        self.assertTrue(cl.portal_override_allowed("10.9.0.1"))
        self.assertFalse(cl.portal_override_allowed("192.168.40.2"))
        self.assertEqual(cl.CAMPUS_WIFI_ALLOWLIST, ("myssid",))
        self.assertEqual(cl.DEFAULT_SUFFIX, "@test")
        self.assertEqual(cl.WATCH_INTERVAL, 60)
        self.assertNotIn("http_timeout", applied)  # 非正数被忽略

    def test_load_config_missing_file(self):
        self.assertEqual(cl.load_config(self.dir / "config.json"), [])


class TestLogDedupe(Base):
    def test_dedupe_and_recovery_summary(self):
        deduper = cl.StateLogDeduper()
        with self.assertLogs("campus_login", level="INFO") as cm:
            self.assertTrue(deduper.log_once("no_ip", logging.WARNING, "暂无 IP"))
            self.assertFalse(deduper.log_once("no_ip", logging.WARNING, "暂无 IP"))
            self.assertFalse(deduper.log_once("no_ip", logging.WARNING, "暂无 IP"))
            self.assertTrue(deduper.clear("no_ip"))
        self.assertEqual(len(cm.output), 2)  # 首次 + 恢复汇总
        self.assertIn("重复 2 次", cm.output[1])

    def test_log_size_cap(self):
        log_file = self.dir / "x.log"
        # 用二进制写入，避免 Windows 把 \n 转成 \r\n 影响体积断言
        log_file.write_bytes(b"line\n" * 1000)
        removed = cl.enforce_log_size_cap(log_file, max_bytes=1000)
        self.assertGreater(removed, 0)
        self.assertLessEqual(log_file.stat().st_size, 2600)
        # 未超限时不动
        self.assertEqual(cl.enforce_log_size_cap(log_file, max_bytes=10 ** 9), 0)


class TestStatusAndDeps(Base):
    def test_status_without_credentials(self):
        with mock.patch.object(cl, "CREDENTIALS_FILE", self.dir / "nope.json"), \
             mock.patch.object(cl, "HEARTBEAT_FILE", self.dir / "hb.txt"), \
             mock.patch.object(cl, "LAST_RESULT_FILE", self.dir / "last.json"), \
             mock.patch.object(cl, "get_local_ip", return_value=""), \
             mock.patch.object(cl, "load_credentials", return_value=None):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cl.print_status()
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn(cl.__version__, text)
        self.assertIn("未配置", text)

    def test_check_dependencies_shape(self):
        required, optional = cl.check_dependencies()
        self.assertIsInstance(required, list)
        self.assertIsInstance(optional, list)
        self.assertTrue(set(optional) <= {"psutil"})

    def test_version(self):
        self.assertEqual(cl.__version__, "1.2.0")



class TestWifiSelection(Base):
    """PC 现行版已有的 203/205 选择逻辑回归（v1.2 合并保留）。"""

    def test_203_and_205_are_allowed(self):
        self.assertTrue(cl.is_allowed_campus_wifi("jxyy-28-203-5G"))
        self.assertTrue(cl.is_allowed_campus_wifi("jxyy-28-203"))
        self.assertTrue(cl.is_allowed_campus_wifi("JXYY-28-205-5G"))
        self.assertTrue(cl.is_allowed_campus_wifi("jxyy-28-205"))
        self.assertFalse(cl.is_allowed_campus_wifi("JXYY-28-305"))
        self.assertFalse(cl.is_allowed_campus_wifi("CMCC-28-208"))

    def test_get_wifi_ssid_ignores_bssid(self):
        sample = (
            "    Name                   : WLAN\n"
            "    State                  : connected\n"
            "    SSID                   : jxyy-28-203-5G\n"
            "    BSSID                  : 3e:ec:de:c5:e0:a6\n"
        )
        self.assertEqual(cl.parse_wifi_interfaces(sample)[0], "jxyy-28-203-5G")
        with mock.patch.object(cl.os, "name", "nt"), \
             mock.patch.object(cl, "_run_netsh", return_value=(0, sample)):
            self.assertEqual(cl.get_wifi_ssid(), "jxyy-28-203-5G")

    def test_scan_returns_203_205_by_signal(self):
        sample = (
            "SSID 1 : jxyy-28-203-5G\n"
            "    BSSID 1                 : aa:aa:aa:aa:aa:aa\n"
            "         Signal             : 55%\n"
            "    BSSID 2                 : bb:bb:bb:bb:bb:bb\n"
            "         Signal             : 99%\n"
            "SSID 2 : CMCC-28-208\n"
            "         Signal             : 99%\n"
            "SSID 3 : JXYY-28-305\n"
            "         Signal             : 90%\n"
            "SSID 4 : jxyy-28-205\n"
            "         Signal             : 88%\n"
        )
        with mock.patch.object(cl, "_run_netsh", return_value=(0, sample)):
            # 203 信号更强，但 205 优先级更高，仍排在前面
            self.assertEqual(
                cl.scan_campus_wifi(),
                [("jxyy-28-205", 88), ("jxyy-28-203-5G", 99)],
            )

    def test_respects_any_non_campus_hotspot(self):
        with mock.patch.object(cl, "WIFI_SWITCH_PAUSE_FILE", self.dir / "none.pause"), \
             mock.patch.object(cl, "get_wifi_ssid", return_value="iQOO 13"), \
             mock.patch.object(cl, "get_local_ip") as get_ip, \
             mock.patch.object(cl, "_run_netsh") as netsh:
            self.assertFalse(cl.ensure_campus_wifi())
            get_ip.assert_not_called()
            netsh.assert_not_called()

    def test_pause_file_disables_switching(self):
        pause = self.dir / "wifi_switch.pause"
        pause.write_text("", encoding="utf-8")
        with mock.patch.object(cl, "WIFI_SWITCH_PAUSE_FILE", pause), \
             mock.patch.object(cl, "get_wifi_ssid") as get_ssid, \
             mock.patch.object(cl, "get_local_ip") as get_ip, \
             mock.patch.object(cl, "_run_netsh") as netsh:
            self.assertFalse(cl.ensure_campus_wifi())
            get_ssid.assert_not_called()
            get_ip.assert_not_called()
            netsh.assert_not_called()

    def test_profile_xml_escapes_ssid(self):
        xml = cl._build_open_profile_xml("jxyy-&<>")
        self.assertIn("jxyy-&amp;&lt;&gt;", xml)
        self.assertIn("<authentication>open</authentication>", xml)
        self.assertIn("<encryption>none</encryption>", xml)

    def test_ensure_keeps_allowed_wifi_with_campus_ip(self):
        for ssid in ("jxyy-28-203-5G", "jxyy-28-205-5G"):
            with mock.patch.object(cl, "get_wifi_ssid", return_value=ssid), \
                 mock.patch.object(cl, "get_local_ip", return_value="10.5.201.100"), \
                 mock.patch.object(cl, "get_wifi_signal", return_value=90), \
                 mock.patch.object(cl, "_run_netsh") as netsh:
                self.assertTrue(cl.ensure_campus_wifi())
                netsh.assert_not_called()

    def test_ensure_switches_away_from_unlisted_jxyy(self):
        with mock.patch.object(cl, "get_wifi_ssid", return_value="JXYY-28-305"), \
             mock.patch.object(cl, "get_local_ip", return_value="10.5.201.100"), \
             mock.patch.object(cl, "scan_campus_wifi", return_value=[]), \
             mock.patch.object(cl.time, "sleep"), \
             mock.patch.object(cl, "_run_netsh") as netsh:
            self.assertFalse(cl.ensure_campus_wifi())
            netsh.assert_any_call(["disconnect"], timeout=10)


class TestRunOnceSkip(Base):
    def test_non_campus_skips_without_network(self):
        creds = cl.Credentials(account="acc", password="pw")
        with mock.patch.object(cl, "ensure_campus_wifi", return_value=False), \
             mock.patch.object(cl, "get_local_ip", return_value="172.20.10.2"), \
             mock.patch.object(cl, "LAST_RESULT_FILE", self.dir / "last.json"):
            self.assertEqual(cl.run_once(creds), "skip")
        last = json.loads((self.dir / "last.json").read_text(encoding="utf-8"))
        self.assertEqual(last["result"], "skip")



class FakeResponse:
    def __init__(self, text="", status_code=200, headers=None):
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}
        self.encoding = "utf-8"
        self.apparent_encoding = "utf-8"


class TestFailureClassification(Base):
    def test_classify_known_rejections(self):
        for msg, keyword in (("密码错误", "密码"), ("余额不足", "欠费"),
                             ("在线设备数量超过限制", "设备"),
                             ("账号不存在", "账号")):
            category, reason = cl.classify_auth_failure(msg)
            self.assertEqual(category, "auth_rejected")
            self.assertIn(keyword, reason)

    def test_classify_unknown_still_rejected(self):
        category, reason = cl.classify_auth_failure("some portal message")
        self.assertEqual(category, "auth_rejected")
        self.assertIn("some portal message", reason)

    def test_backoff_sequences_and_caps(self):
        self.assertEqual([cl.compute_backoff("auth_rejected", n) for n in (1, 2, 3)],
                         [30, 60, 120])
        self.assertEqual(cl.compute_backoff("auth_rejected", 99), 600)
        self.assertEqual([cl.compute_backoff("network", n) for n in (1, 2, 3, 9)],
                         [5, 10, 20, 60])
        # 开机快速重试只适用于网络类，拒绝类不快速敲服务器
        self.assertEqual(cl.compute_backoff("network", 1, boot_fast=True), 1.0)
        self.assertEqual(cl.compute_backoff("auth_rejected", 1, boot_fast=True), 30)
        self.assertEqual(cl.compute_backoff("linkdown", 3), cl.WATCH_INTERVAL)

    def test_login_rejected_masked_and_no_redirect(self):
        creds = cl.Credentials(account="202612345689", password="pw")
        session = mock.Mock()
        session.get.return_value = FakeResponse(
            'dr201({"result":0,"ret_code":1,"msg":"密码错误"});')
        dr = cl.DrCom(session, "192.168.40.2", creds)
        with self.assertLogs("campus_login", level="INFO") as cm:
            ok, _msg, category, reason = dr.login(
                "10.5.1.2", cl._account_candidates(creds))
        self.assertFalse(ok)
        self.assertEqual(category, "auth_rejected")
        self.assertIn("密码", reason)
        joined = "\n".join(cm.output)
        self.assertNotIn("202612345689", joined)  # 日志脱敏
        self.assertIn("20***89", joined)
        for call in session.get.call_args_list:
            self.assertFalse(call.kwargs["allow_redirects"])

    def test_login_network_error_category(self):
        creds = cl.Credentials(account="acc", password="pw")
        session = mock.Mock()
        session.get.side_effect = cl.requests.ConnectionError("boom")
        ok, _msg, category, _reason = cl.DrCom(
            session, "192.168.40.2", creds).login("10.5.1.2", ["acc@cmcc"])
        self.assertFalse(ok)
        self.assertEqual(category, "network")

    def test_login_mixed_reject_and_network_is_network(self):
        creds = cl.Credentials(account="acc", password="pw")
        session = mock.Mock()
        session.get.side_effect = [
            FakeResponse('dr201({"result":0,"msg":"密码错误"});'),
            cl.requests.Timeout("slow"),
        ]
        _ok, _msg, category, _reason = cl.DrCom(
            session, "192.168.40.2", creds).login(
                "10.5.1.2", ["acc@cmcc", ",0,acc@cmcc"])
        self.assertEqual(category, "network")


class TestFormSafety(Base):
    def test_form_action_allowed(self):
        self.assertTrue(cl.form_action_allowed(
            "http://192.168.40.2/login", "192.168.40.2"))
        self.assertTrue(cl.form_action_allowed(
            "http://10.5.0.1/login", "192.168.40.2"))  # 可信私网
        self.assertFalse(cl.form_action_allowed(
            "http://evil.example.com/login", "192.168.40.2"))
        self.assertFalse(cl.form_action_allowed(
            "http://8.8.8.8/login", "192.168.40.2"))
        self.assertFalse(cl.form_action_allowed(
            "javascript:alert(1)", "192.168.40.2"))

    def test_generic_form_refuses_external_action(self):
        html = ('<form action="http://evil.example.com/steal" method="post">'
                '<input name="user" type="text">'
                '<input name="pass" type="password"></form>')
        session = mock.Mock()
        session.get.return_value = FakeResponse(html)
        creds = cl.Credentials(account="acc", password="secret-pw")
        with mock.patch.object(cl, "public_net_ok", return_value=False):
            self.assertFalse(cl.generic_form_flow(
                session, "192.168.40.2", "10.5.1.2", creds))
        session.post.assert_not_called()  # 密码没有发出去
        self.assertEqual(cl._last_failure["category"], "security")


class TestSessionBinding(Base):
    def test_source_ip_bound(self):
        session = cl.make_session("10.5.1.2")
        adapter = session.get_adapter("http://192.168.40.2/")
        self.assertIsInstance(adapter, cl.SourceAddressAdapter)
        self.assertEqual(
            adapter.poolmanager.connection_pool_kw.get("source_address"),
            ("10.5.1.2", 0))
        self.assertFalse(session.trust_env)

    def test_no_ip_not_bound(self):
        session = cl.make_session("")
        adapter = session.get_adapter("http://192.168.40.2/")
        self.assertNotIsInstance(adapter, cl.SourceAddressAdapter)


class TestMaskAndAtomic(Base):
    def test_mask_account(self):
        self.assertEqual(cl.mask_account("202612345689@cmcc"), "20***89@cmcc")
        self.assertEqual(cl.mask_account("abc"), "a***")
        self.assertEqual(cl.mask_account(""), "")

    def test_atomic_write_no_tmp_left(self):
        target = self.dir / "x.txt"
        self.assertTrue(cl.atomic_write_text(target, "hello"))
        self.assertEqual(target.read_text(encoding="utf-8"), "hello")
        self.assertEqual(list(self.dir.glob("*.tmp.*")), [])

    def test_write_last_result_structured(self):
        path = self.dir / "last.json"
        cl._set_failure("auth_rejected", "密码错误")
        info = cl.write_last_result(False, duration_seconds=1.234,
                                    ssid="jxyy-28-205-5g", signal=80,
                                    last_result_file=path)
        self.assertEqual(info["result"], "False")  # 兼容旧键
        self.assertIn("time", info)
        self.assertEqual(info["category"], "auth_rejected")
        self.assertEqual(info["consecutive_failures"], 1)
        self.assertEqual(info["ssid"], "jxyy-28-205-5g")
        cl._set_failure("network", "网关不可达")
        info = cl.write_last_result(False, last_result_file=path)
        self.assertEqual(info["consecutive_failures"], 2)
        self.assertTrue(info["last_failure_time"])
        cl._clear_failure()
        info = cl.write_last_result(True, last_result_file=path)
        self.assertEqual(info["consecutive_failures"], 0)
        self.assertTrue(info["last_success_time"])
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["result"], "True")


class TestHeartbeat(Base):
    def test_heartbeat_thread_refreshes(self):
        hb = self.dir / "hb.txt"
        thread = cl.HeartbeatThread(hb, interval=0.05)
        thread.start()
        try:
            deadline = time.time() + 2
            while not hb.exists() and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(hb.exists())
            first = hb.stat().st_mtime_ns
            time.sleep(0.16)
            self.assertGreater(hb.stat().st_mtime_ns, first)
        finally:
            thread.stop()
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())


class TestConfigV12(Base):
    def test_example_in_sync_with_defaults(self):
        example = Path(__file__).resolve().parent.parent / "config.example.json"
        data = json.loads(example.read_text(encoding="utf-8"))
        self.assertEqual(set(data["campus_wifi_allowlist"]),
                         set(cl._CONFIG_DEFAULTS["CAMPUS_WIFI_ALLOWLIST"]))
        self.assertEqual(tuple(data["campus_wifi_priority"]),
                         cl._CONFIG_DEFAULTS["CAMPUS_WIFI_PRIORITY"])
        applied = cl.apply_config(data)
        self.assertEqual(cl._last_config_warnings, [])
        self.assertEqual(set(applied),
                         {k for k in data if not k.startswith("_")})

    def test_invalid_config_warns_not_silent(self):
        with self.assertLogs("campus_login", level="WARNING"):
            applied = cl.apply_config({
                "bogus_key": 1,
                "watch_interval": 0.001,      # 超出范围
                "notify_enabled": "yes",      # 类型错误
                "campus_wifi_priority": ["B-SSID", "A-SSID"],
            })
        self.assertNotIn("watch_interval", applied)
        self.assertEqual(cl.WATCH_INTERVAL, 120)  # 未被非法值改掉
        self.assertEqual(cl.CAMPUS_WIFI_PRIORITY, ("b-ssid", "a-ssid"))
        self.assertEqual(len(cl._last_config_warnings), 3)

    def test_load_config_reset_drops_removed_keys(self):
        cfg = self.dir / "config.json"
        cfg.write_text(json.dumps({"watch_interval": 60}), encoding="utf-8")
        cl.load_config(cfg, reset=True)
        self.assertEqual(cl.WATCH_INTERVAL, 60)
        cfg.write_text(json.dumps({}), encoding="utf-8")
        cl.load_config(cfg, reset=True)
        self.assertEqual(cl.WATCH_INTERVAL, 120)  # 删掉的键不残留


class TestHotReload(Base):
    def _bump(self, path, offset):
        t = time.time() + offset
        os.utime(path, (t, t))

    def test_reload_creds_and_config(self):
        creds_file = self.write_creds({"account": "old_acc", "password": "old_pw"})
        cfg_file = self.dir / "config.json"
        cfg_file.write_text(json.dumps({"watch_interval": 60}), encoding="utf-8")
        cl.load_config(cfg_file, reset=True)
        reloader = cl.RuntimeReloader(
            cl.load_credentials(creds_file, quiet=True), creds_file, cfg_file)
        # 改密码 + 改配置
        creds_file.write_text(json.dumps(
            {"account": "new_acc", "password": "new_pw"}), encoding="utf-8")
        cfg_file.write_text(json.dumps({"watch_interval": 90}), encoding="utf-8")
        self._bump(creds_file, 10)
        self._bump(cfg_file, 10)
        creds = reloader.check()
        self.assertTrue(reloader.creds_changed)
        self.assertEqual(creds.account, "new_acc")
        self.assertEqual(cl.WATCH_INTERVAL, 90)
        # 配置损坏：保留旧配置
        cfg_file.write_text("{broken", encoding="utf-8")
        self._bump(cfg_file, 20)
        reloader.check()
        self.assertEqual(cl.WATCH_INTERVAL, 90)
        # 配置删除：恢复默认值
        cfg_file.unlink()
        reloader.check()
        self.assertEqual(cl.WATCH_INTERVAL, 120)

    def test_reload_bad_creds_keeps_old(self):
        creds_file = self.write_creds({"account": "acc", "password": "pw"})
        reloader = cl.RuntimeReloader(
            cl.load_credentials(creds_file, quiet=True),
            creds_file, self.dir / "config.json")
        creds_file.write_text(json.dumps({"account": "acc"}), encoding="utf-8")
        self._bump(creds_file, 10)
        creds = reloader.check()
        self.assertFalse(reloader.creds_changed)
        self.assertEqual(creds.password, "pw")


class TestPauseWifi(Base):
    def test_parse_duration(self):
        self.assertEqual(cl.parse_pause_duration("2h"), 7200)
        self.assertEqual(cl.parse_pause_duration("30m"), 1800)
        self.assertEqual(cl.parse_pause_duration("120"), 7200)  # 纯数字为分钟
        self.assertIsNone(cl.parse_pause_duration(""))
        self.assertIsNone(cl.parse_pause_duration(None))
        with self.assertRaises(ValueError):
            cl.parse_pause_duration("abc")
        with self.assertRaises(ValueError):
            cl.parse_pause_duration("30d")

    def test_pause_status_formats(self):
        pause = self.dir / "wifi_switch.pause"
        pause.write_text("2026-12-19 23:00:00", encoding="utf-8")  # 旧格式
        paused, desc = cl.wifi_pause_status(pause, now=time.time())
        self.assertTrue(paused)
        self.assertIn("无限期", desc)
        cl.write_wifi_pause(3600, pause)
        paused, desc = cl.wifi_pause_status(pause, now=time.time())
        self.assertTrue(paused)
        self.assertIn("自动恢复", desc)
        paused, desc = cl.wifi_pause_status(pause, now=time.time() + 7200)
        self.assertFalse(paused)
        self.assertEqual(desc, "暂停已到期")

    def test_ensure_wifi_clears_expired_pause(self):
        pause = self.dir / "wifi_switch.pause"
        pause.write_text("2026-12-19 23:00:00\nexpires=1\n", encoding="utf-8")
        with mock.patch.object(cl, "WIFI_SWITCH_PAUSE_FILE", pause), \
             mock.patch.object(cl, "get_wifi_ssid", return_value="MyHotspot"):
            self.assertFalse(cl.ensure_campus_wifi())  # 手动网络不切换
        self.assertFalse(pause.exists())  # 过期标记已清理


class TestRoam(Base):
    def test_evaluate_roam_hysteresis(self):
        state = {"target": "", "streak": 0}
        for expected in (False, False, True):  # 连续 3 轮才切换
            should, target, state = cl.evaluate_roam(
                "jxyy-28-203", 40, [("jxyy-28-205-5g", 85)], state)
            self.assertEqual(should, expected)
            self.assertEqual(target, "jxyy-28-205-5g")

    def test_evaluate_roam_no_switch_cases(self):
        # 当前信号好
        should, target, _ = cl.evaluate_roam(
            "jxyy-28-203", 90, [("jxyy-28-205-5g", 95)], None)
        self.assertFalse(should)
        self.assertEqual(target, "")
        # 候选只强一点点（防横跳）
        should, target, _ = cl.evaluate_roam(
            "jxyy-28-203", 50, [("jxyy-28-205-5g", 60)], None)
        self.assertFalse(should)
        self.assertEqual(target, "")
        # 目标中途变化则重新计数
        _s, _t, state = cl.evaluate_roam(
            "jxyy-28-203", 40, [("jxyy-28-205-5g", 85)],
            {"target": "jxyy-28-205", "streak": 2})
        self.assertEqual(state["streak"], 1)

    def test_parse_wifi_interfaces(self):
        out = ("    SSID                   : jxyy-28-205-5g\n"
               "    BSSID                  : aa:bb:cc:dd:ee:ff\n"
               "    Signal                 : 82%\n")
        self.assertEqual(cl.parse_wifi_interfaces(out), ("jxyy-28-205-5g", 82))
        out_cn = "    SSID : jxyy-28-203\n    信号 : 45%\n"
        self.assertEqual(cl.parse_wifi_interfaces(out_cn), ("jxyy-28-203", 45))

    def test_filter_physical_ipv4(self):
        ifaces = [("Wi-Fi", "10.5.1.2"), ("Tailscale", "100.64.0.1"),
                  ("VMware Network Adapter VMnet8", "192.168.56.1"),
                  ("以太网", "192.168.1.5"), ("WLAN", "169.254.1.1")]
        self.assertEqual(cl.filter_physical_ipv4(ifaces),
                         frozenset({"10.5.1.2", "192.168.1.5"}))


class TestLockAndNotify(Base):
    def test_instance_lock_contention(self):
        lock_path = self.dir / "campus_login.lock"
        first = cl.acquire_instance_lock(wait_timeout=0, lock_path=lock_path)
        self.assertIsNotNone(first)
        try:
            self.assertIsNone(
                cl.acquire_instance_lock(wait_timeout=0, lock_path=lock_path))
        finally:
            first.close()
        second = cl.acquire_instance_lock(wait_timeout=0, lock_path=lock_path)
        self.assertIsNotNone(second)
        second.close()

    def test_main_once_lock_conflict_returns_4(self):
        creds = cl.Credentials(account="acc", password="pw")
        with mock.patch.object(cl, "_install_excepthook"), \
             mock.patch.object(cl, "setup_logging"), \
             mock.patch.object(cl, "check_dependencies", return_value=([], [])), \
             mock.patch.object(cl, "load_credentials", return_value=creds), \
             mock.patch.object(cl, "acquire_instance_lock", return_value=None), \
             mock.patch.object(sys, "argv", ["campus_login.py", "--once"]):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cl.main()
        self.assertEqual(rc, 4)
        self.assertIn("看门狗正在运行", out.getvalue())

    def test_notifier_threshold_and_recovery(self):
        notifier = cl.FailureNotifier()
        with mock.patch.object(cl, "notify_windows", return_value=True) as notify:
            for streak in range(1, 5):
                self.assertFalse(notifier.update(False, streak, "原因", now=1000))
            self.assertTrue(notifier.update(False, 5, "密码错误", now=1000))
            self.assertFalse(notifier.update(False, 6, "密码错误", now=1100))
            self.assertTrue(notifier.update(True, 0, now=1200))  # 恢复通知
            # 冷却期内再次失败不重复通知
            self.assertFalse(notifier.update(False, 5, "密码错误", now=1300))
        self.assertEqual(notify.call_count, 2)

    def test_notify_disabled_and_non_windows(self):
        self.assertFalse(cl.notify_windows("t", "b", _platform="linux"))
        with mock.patch.object(cl, "NOTIFY_ENABLED", False):
            self.assertFalse(cl.notify_windows("t", "b", _platform="win32"))
        with mock.patch.object(cl.subprocess, "Popen") as popen:
            self.assertTrue(cl.notify_windows("标题", "正文", _platform="win32"))
            popen.assert_called_once()


class TestStorageAndDoctor(Base):
    def test_credential_storage_info(self):
        p = self.write_creds({"account": "202612345689", "password": "plain-pw"})
        info = cl.credential_storage_info(p)
        self.assertTrue(info["configured"])
        self.assertIn("明文", info["storage"])
        self.assertEqual(info["account_masked"], "20***89")
        self.assertNotIn("plain-pw", str(info))
        p.write_text(json.dumps({"account": "202612345689",
                                 "password_encrypted": "cipher"}), encoding="utf-8")
        self.assertEqual(cl.credential_storage_info(p)["storage"], "DPAPI 密文")
        os.environ["CAMPUS_ACCOUNT"] = "env_acc_1234"
        os.environ["CAMPUS_PASSWORD"] = "env-pw"
        info = cl.credential_storage_info(p)
        self.assertEqual(info["storage"], "环境变量")
        self.assertNotIn("env-pw", str(info))

    def test_doctor_output_masked(self):
        creds_file = self.write_creds(
            {"account": "202612345689", "password": "plain-pw"})
        with mock.patch.object(cl, "CREDENTIALS_FILE", creds_file), \
             mock.patch.object(cl, "CONFIG_FILE", self.dir / "config.json"), \
             mock.patch.object(cl, "HEARTBEAT_FILE", self.dir / "hb.txt"), \
             mock.patch.object(cl, "LAST_RESULT_FILE", self.dir / "last.json"), \
             mock.patch.object(cl, "WIFI_SWITCH_PAUSE_FILE", self.dir / "pause"), \
             mock.patch.object(cl, "get_local_ip", return_value=""), \
             mock.patch.object(cl, "scheduled_task_status", return_value="已安装（Ready）"), \
             mock.patch.object(cl, "guardian_status", return_value={
                 "heartbeat_age": 10, "watchdog_alive": True,
                 "guardian_alive": True, "pid": 123}):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cl.print_doctor()
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("20***89", text)
        self.assertNotIn("202612345689", text)
        self.assertNotIn("plain-pw", text)
        self.assertIn("计划任务", text)

    def test_crash_log_cap_on_hook_install(self):
        crash = self.dir / "crash.log"
        crash.write_text("x" * 5000, encoding="utf-8")
        old_hook = sys.excepthook
        try:
            with mock.patch.object(cl, "CRASH_LOG_FILE", crash), \
                 mock.patch.object(cl, "CRASH_LOG_MAX_BYTES", 1000):
                cl._install_excepthook()
            self.assertLessEqual(crash.stat().st_size, 2600)
        finally:
            sys.excepthook = old_hook


class TestWatchLoopWiring(Base):
    def test_watch_auth_failure_uses_long_backoff(self):
        creds = cl.Credentials(account="acc", password="pw")
        waits = []

        def fake_sleep(wait, baseline):
            waits.append(wait)
            raise KeyboardInterrupt

        def fake_cycle(c, portal, allow):
            cl._set_failure("auth_rejected", "密码错误")
            return False, []

        lock = mock.Mock()
        with mock.patch.object(cl, "acquire_instance_lock", return_value=lock), \
             mock.patch.object(cl, "HeartbeatThread") as heartbeat, \
             mock.patch.object(cl, "prune_old_log_entries", return_value=0), \
             mock.patch.object(cl, "enforce_log_size_cap", return_value=0), \
             mock.patch.object(cl, "run_cycle_quiet", side_effect=fake_cycle), \
             mock.patch.object(cl, "get_active_ipv4_set",
                               return_value=frozenset({"10.5.1.2"})), \
             mock.patch.object(cl, "sleep_with_ip_watch", side_effect=fake_sleep):
            with self.assertRaises(KeyboardInterrupt):
                cl.watch_loop(creds)
        self.assertEqual(waits, [30])  # 拒绝类首次退避 30 秒，不是 5 秒
        heartbeat.return_value.start.assert_called_once()
        heartbeat.return_value.stop.assert_called_once()
        lock.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
