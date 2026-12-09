#!/usr/bin/env python3
"""Interactive wizard for adding and testing a school profile."""

from __future__ import annotations

import argparse
import base64
import getpass
import importlib.util
import json
import os
import re
import sys
import tempfile
import urllib.parse
from datetime import date
from pathlib import Path
from typing import Any


PROJECT_DIR = Path(__file__).resolve().parent
CORE_PATH = PROJECT_DIR / "ConnectU.py"
DEFAULT_SCHOOLS_DIR = PROJECT_DIR / "schools"
HELP_EPILOG = """\
工作流程：
  1. 自动探测 SRun + CAS 或 Dr.COM，也可手动选择；
  2. 输入学校 ID、名称和认证地址；
  3. 使用本人账号、密码和 MFA 实际测试登录；
  4. 只有测试成功后才写入 schools/<ID>/config.toml。

凭据只保存在当前进程内存中，不会写入配置、状态文件或日志。
"""
DEFAULT_IDENTITY_PATHS = {
    "login_path": "/login",
    "cas_captcha_path": "/checkNeedCaptcha.htl",
    "qr_token_path": "/qrCode/getToken",
    "qr_image_path": "/qrCode/getCode",
    "qr_status_path": "/qrCode/getStatus.htl",
    "reauth_submit_path": "/reAuthCheck/reAuthSubmit.do",
    "mfa_code_path": "/dynamicCode/getDynamicCodeByReauth.do",
}
DEFAULT_PASSWORD_FIELDS = {
    "cipher": "aes-cbc-prefix64",
    "salt_field": "pwdEncryptSalt",
    "execution_field": "execution",
    "login_ticket_field": "lt",
}
DEFAULT_MFA = {
    "otp_type": "10",
    "qr_type": "14",
    "dynamic_types": ["3", "4", "5", "11", "12", "13", "15"],
    "names": {
        "3": "短信验证码",
        "4": "企业微信验证码",
        "5": "今日校园验证码",
        "10": "安全令牌 OTP",
        "11": "邮箱验证码",
        "12": "钉钉验证码",
        "13": "学校 APP/WeLink 验证码",
        "15": "公众号验证码",
    },
    "code_types": {
        "3": "reAuthDynamicCodeType",
        "4": "reAuthWChatDynamicCodeType",
        "5": "reAuthCpdailyDynamicCodeType",
        "11": "reAuthEmailDynamicCodeType",
        "12": "reAuthDingTalkDynamicCodeType",
        "13": "reAuthWeLinkDynamicCodeType",
        "15": "reAuthWeChatServiceDynamicCodeType",
    },
}
DEFAULT_CONNECTIVITY = {
    "enabled": True,
    "hosts": ["www.bing.com", "114.114.114.114", "223.5.5.5"],
    "timeout_seconds": 3,
}


def load_core() -> Any:
    if not CORE_PATH.is_file():
        raise RuntimeError(f"找不到核心脚本：{CORE_PATH}")
    spec = importlib.util.spec_from_file_location("connectu_core", CORE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("无法加载核心脚本")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def prompt(
    label: str,
    *,
    default: str = "",
    required: bool = True,
) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"{label}{suffix}：").strip()
        if value:
            return value
        if default:
            return default
        if not required:
            return ""
        print("此项不能为空。")


def prompt_yes_no(label: str, *, default: bool) -> bool:
    marker = "Y/n" if default else "y/N"
    while True:
        value = input(f"{label} [{marker}]：").strip().lower()
        if not value:
            return default
        if value in {"y", "yes", "是"}:
            return True
        if value in {"n", "no", "否"}:
            return False
        print("请输入 y 或 n。")


def normalize_portal_base(value: str) -> str:
    raw = value.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if not parsed.netloc:
        raise RuntimeError("门户地址格式不正确")
    if parsed.path not in {"", "/"}:
        print(f"检测到路径 {parsed.path}，将只使用站点根地址。")
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, "", "", "")
    ).rstrip("/")


def infer_cas_base(redirect_url: str) -> str:
    parsed = urllib.parse.urlsplit(redirect_url)
    path = parsed.path.rstrip("/")
    marker = "/login"
    index = path.rfind(marker)
    if index < 0:
        raise RuntimeError(
            "无法从统一认证地址推断 CAS 根地址，请使用 --advanced"
        )
    base_path = path[:index]
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, base_path, "", "")
    ).rstrip("/")


def candidate_origins(portal_base: str) -> list[str]:
    parsed = urllib.parse.urlsplit(portal_base)
    origins = [portal_base]
    if parsed.hostname and parsed.port is None:
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        origins.append(
            urllib.parse.urlunsplit(
                (parsed.scheme, f"{host}:801", "", "", "")
            )
        )
    return list(dict.fromkeys(origins))


def detect_portal_candidates(
    core: Any,
    *,
    portal_base: str,
    insecure: bool,
) -> list[dict[str, Any]]:
    session = core.Session(insecure=insecure)
    candidates: list[dict[str, Any]] = []
    for origin in candidate_origins(portal_base):
        try:
            srun_url = core.append_query(
                origin + "/v1/srun_portal_sso",
                [("ac_id", "1"), ("theme", "basic4")],
            )
            response = session.request(
                srun_url,
                headers={"Accept": "application/json"},
                timeout=5,
            )
            data = json.loads(
                response.body.decode("utf-8", "replace")
            )
            if response.status == 200 and data.get("Redirect"):
                candidates.append(
                    {
                        "key": "srun-cas",
                        "label": "SRun + CAS",
                        "driver": "srun",
                        "variant": "",
                        "portal_base": origin,
                        "login_url": "",
                        "status_url": "",
                        "confidence": 100,
                    }
                )
        except Exception:
            pass

        v1_status_url = origin + "/api/portal/v1/getinfo"
        try:
            response = session.request(
                v1_status_url,
                headers={
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                    "X-Requested-With": "XMLHttpRequest",
                },
                timeout=5,
            )
            data = core.parse_jsonp_object(
                response.body.decode("utf-8", "replace")
            )
            if response.status == 200 and (
                "reply_code" in data or "results" in data
            ):
                candidates.append(
                    {
                        "key": "drcom-v1",
                        "label": "Dr.COM v1 JSON",
                        "driver": "drcom",
                        "variant": "v1",
                        "portal_base": origin,
                        "login_url": origin + "/api/portal/v1/login",
                        "status_url": v1_status_url,
                        "confidence": 96,
                    }
                )
        except Exception:
            pass

        legacy_status_url = core.append_query(
            origin + "/drcom/chkstatus",
            [("callback", "dr1002")],
        )
        try:
            response = session.request(
                legacy_status_url,
                headers={
                    "Accept": "*/*",
                    "X-Requested-With": "XMLHttpRequest",
                },
                timeout=5,
            )
            data = core.parse_jsonp_object(
                response.body.decode("utf-8", "replace"),
                expected_callback="dr1002",
            )
            if response.status == 200 and (
                "result" in data or "uid" in data
            ):
                candidates.append(
                    {
                        "key": "drcom-legacy",
                        "label": "Dr.COM 旧式接口",
                        "driver": "drcom",
                        "variant": "legacy",
                        "portal_base": origin,
                        "login_url": origin + "/drcom/login",
                        "status_url": origin + "/drcom/chkstatus",
                        "confidence": 90,
                    }
                )
        except Exception:
            pass

        local_ip = core.local_ip_for_url(origin)
        load_config_params = [
            ("callback", "dr1003"),
            ("jsVersion", "4.1.3"),
            (
                "wlan_user_ip",
                base64.b64encode(local_ip.encode()).decode()
                if local_ip
                else "",
            ),
        ]
        load_config_url = core.append_query(
            origin + "/eportal/portal/page/loadConfig",
            load_config_params,
        )
        try:
            response = session.request(
                load_config_url,
                headers={
                    "Accept": "*/*",
                    "Referer": origin + "/eportal/",
                    "X-Requested-With": "XMLHttpRequest",
                },
                timeout=5,
            )
            data = core.parse_jsonp_object(
                response.body.decode("utf-8", "replace"),
                expected_callback="dr1003",
            )
            if response.status == 200 and (
                "data" in data or "result" in data
            ):
                candidates.append(
                    {
                        "key": "drcom-eportal",
                        "label": "Dr.COM ePortal",
                        "driver": "drcom",
                        "variant": "eportal",
                        "portal_base": origin,
                        "login_url": origin + "/eportal/portal/login",
                        "status_url": origin + "/drcom/chkstatus",
                        "confidence": 88,
                    }
                )
        except Exception:
            pass

    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in candidates:
        key = (str(candidate["driver"]), str(candidate["variant"]))
        existing = unique.get(key)
        if existing is None or candidate["confidence"] > existing["confidence"]:
            unique[key] = candidate
    return sorted(
        unique.values(),
        key=lambda item: (-int(item["confidence"]), str(item["label"])),
    )


def page_supports_qr(page: str) -> bool:
    return (
        'id="qrLoginForm"' in page
        and re.search(
            r'\bisQrLoginEnabled\s*=\s*"true"',
            page,
            re.IGNORECASE,
        )
        is not None
    )


def build_profile(
    *,
    school_id: str,
    name: str,
    portal_base: str,
    cas_base: str,
    ac_id: str,
    theme: str,
    qr_enabled: bool,
    app_name: str,
) -> dict[str, Any]:
    return {
        "schema": 1,
        "id": school_id,
        "name": name,
        "portal_driver": "srun",
        "identity_driver": "cas",
        "portal_base": portal_base,
        "cas_base": cas_base,
        "verified_at": date.today().isoformat(),
        "verified": True,
        "portal": {
            "ac_id": ac_id,
            "theme": theme,
            "sso_api": "/v1/srun_portal_sso",
            "sso_page": "/srun_portal_sso",
            "info_api": "/cgi-bin/rad_user_info",
        },
        "identity": dict(DEFAULT_IDENTITY_PATHS),
        "password": dict(DEFAULT_PASSWORD_FIELDS),
        "qr": {
            "enabled": qr_enabled,
            "app_name": app_name,
            "default_timeout": 150,
            "output_name": "ConnectU-qr.png",
        },
        "mfa": {
            "otp_type": DEFAULT_MFA["otp_type"],
            "qr_type": DEFAULT_MFA["qr_type"],
            "dynamic_types": list(DEFAULT_MFA["dynamic_types"]),
            "names": dict(DEFAULT_MFA["names"]),
            "code_types": dict(DEFAULT_MFA["code_types"]),
        },
        "connectivity": {
            "enabled": DEFAULT_CONNECTIVITY["enabled"],
            "hosts": list(DEFAULT_CONNECTIVITY["hosts"]),
            "timeout_seconds": DEFAULT_CONNECTIVITY["timeout_seconds"],
        },
    }


def build_srun_local_profile(
    *,
    school_id: str,
    name: str,
    portal_base: str,
    ac_id: str,
    theme: str,
    portal_page: str = "/srun_portal_pc",
    account_prefix: str = "",
    account_suffix: str = "",
) -> dict[str, Any]:
    return {
        "schema": 1,
        "id": school_id,
        "name": name,
        "portal_driver": "srun",
        "identity_driver": "local",
        "portal_base": portal_base,
        "verified_at": date.today().isoformat(),
        "verified": True,
        "portal": {
            "ac_id": ac_id,
            "theme": theme,
            "portal_page": portal_page,
            "challenge_api": "/cgi-bin/get_challenge",
            "auth_api": "/cgi-bin/srun_portal",
            "info_api": "/cgi-bin/rad_user_info",
            "n": 200,
            "type": 1,
            "enc_ver": "srun_bx1",
            "double_stack": 0,
            "account_prefix": account_prefix,
            "account_suffix": account_suffix,
        },
        "connectivity": {
            "enabled": DEFAULT_CONNECTIVITY["enabled"],
            "hosts": list(DEFAULT_CONNECTIVITY["hosts"]),
            "timeout_seconds": DEFAULT_CONNECTIVITY["timeout_seconds"],
        },
    }


def build_drcom_profile(
    *,
    school_id: str,
    name: str,
    portal_base: str,
    variant: str,
    login_url: str,
    status_url: str,
    account_prefix: str = "",
    content_type: str = "urlencoded",
    domain: str = "default",
) -> dict[str, Any]:
    drcom: dict[str, Any] = {
        "variant": variant,
        "login_url": login_url,
        "status_url": status_url,
        "account_prefix": account_prefix,
        "account_suffix": "",
        "password_mode": "plain",
    }
    if variant == "v1":
        drcom["domain"] = domain
        drcom["content_type"] = content_type
    else:
        drcom.update(
            {
                "login_callback": "dr1003",
                "status_callback": "dr1002",
                "login_method": "1",
                "terminal_type": "1",
                "lang": "zh-cn",
                "js_version": "4.1.3",
                "mac": "000000000000",
                "zero_mk_key": "123456",
            }
        )
    return {
        "schema": 1,
        "id": school_id,
        "name": name,
        "portal_driver": "drcom",
        "identity_driver": "local",
        "portal_base": portal_base,
        "verified_at": date.today().isoformat(),
        "verified": True,
        "drcom": drcom,
        "connectivity": {
            "enabled": DEFAULT_CONNECTIVITY["enabled"],
            "hosts": list(DEFAULT_CONNECTIVITY["hosts"]),
            "timeout_seconds": DEFAULT_CONNECTIVITY["timeout_seconds"],
        },
    }


def ask_advanced_overrides(profile: dict[str, Any]) -> None:
    print("\n高级配置：直接回车保留默认值。")
    for key in (
        "sso_api",
        "sso_page",
        "info_api",
    ):
        profile["portal"][key] = prompt(
            f"portal.{key}",
            default=profile["portal"][key],
        )
    for key in (
        "login_path",
        "cas_captcha_path",
        "qr_token_path",
        "qr_image_path",
        "qr_status_path",
        "reauth_submit_path",
        "mfa_code_path",
    ):
        profile["identity"][key] = prompt(
            f"identity.{key}",
            default=profile["identity"][key],
        )
    for key in (
        "salt_field",
        "execution_field",
        "login_ticket_field",
    ):
        profile["password"][key] = prompt(
            f"password.{key}",
            default=profile["password"][key],
        )


def discover_services(
    core: Any,
    *,
    profile: dict[str, Any],
    insecure: bool,
) -> tuple[Any, str, str]:
    session = core.Session(insecure=insecure)
    print("\n正在探测 SRun 单点登录入口……")
    sso_url = core.get_sso_redirect(session, profile)
    print(f"SSO：{core.redact_url(sso_url)}")
    cas_base = infer_cas_base(sso_url)
    profile["cas_base"] = cas_base
    print(f"CAS：{cas_base}")

    response = session.request(
        sso_url,
        headers={"Accept-Language": "zh-CN,zh;q=0.9"},
    )
    if response.status != 200:
        raise RuntimeError(f"CAS 登录页返回 HTTP {response.status}")
    page = response.body.decode("utf-8-sig", "replace")
    core.read_hidden_input(
        page,
        profile["password"]["salt_field"],
    )
    core.read_hidden_input(
        page,
        profile["password"]["execution_field"],
    )
    qr_enabled = page_supports_qr(page)
    print(f"CAS 登录页检查通过；扫码登录：{'检测到' if qr_enabled else '未检测到'}")
    return session, sso_url, page


def assert_online(
    core: Any,
    session: Any,
    profile: dict[str, Any],
    expected_user: str | None,
) -> None:
    info = core.get_portal_info(session, profile)
    online_user = str(info.get("user_name", ""))
    online_ip = str(info.get("online_ip", ""))
    if not online_user or not online_ip:
        raise RuntimeError("门户未返回有效的在线账号/IP")
    if expected_user and online_user != expected_user:
        raise RuntimeError(
            f"在线账号与测试账号不一致：{online_user} != {expected_user}"
        )
    print(f"测试成功：{online_user} 已在线，IP {online_ip}")


def test_password_login(
    core: Any,
    *,
    session: Any,
    profile: dict[str, Any],
) -> None:
    username = prompt("统一身份认证测试账号")
    kind, value = core.authenticate_password(
        session,
        profile,
        username,
    )
    if kind == "ticket":
        result = core.complete_portal(session, profile, value)
    else:
        re_auth, page_url = value
        account_type = str(re_auth.get("reAuthType", ""))
        dynamic_types = {
            str(item)
            for item in profile["mfa"].get("dynamic_types", [])
        }
        otp_type = str(profile["mfa"].get("otp_type", ""))
        if account_type in dynamic_types:
            sent = core.send_mfa_code(session, profile, re_auth)
            print(
                "验证码已发送："
                f"{sent.get('returnMessage', '请查收')}"
            )
        elif account_type == otp_type:
            print("请输入安全令牌 OTP。")
        else:
            raise RuntimeError(
                "当前 MFA 类型未包含在默认配置中："
                f"{account_type}"
            )
        result = core.submit_mfa(
            session,
            profile,
            username=username,
            re_auth=re_auth,
            page_url=page_url,
            resend=False,
            trust_device=False,
        )
    if result.get("error"):
        raise RuntimeError(f"门户认证失败：{result['error']}")
    assert_online(core, session, profile, username)


def test_qr_login(
    core: Any,
    *,
    session: Any,
    profile: dict[str, Any],
) -> None:
    result = core.login_with_qr(
        session,
        profile,
        qr_image_path=None,
        timeout_seconds=int(profile["qr"]["default_timeout"]),
        qr_style="auto",
        qr_open=False,
    )
    if result.get("error"):
        raise RuntimeError(f"门户认证失败：{result['error']}")
    assert_online(core, session, profile, None)


def test_srun_local_login(
    core: Any,
    *,
    session: Any,
    profile: dict[str, Any],
) -> None:
    username = prompt("校园网测试账号")
    result = core.authenticate_srun_local(
        session,
        profile,
        username,
    )
    if not result.get("success"):
        raise RuntimeError(
            "SRun 本地登录失败："
            f"{result.get('message') or result.get('error') or '未知错误'}"
        )
    print(
        "SRun 本地测试成功："
        f"{result.get('user_name') or username}，"
        f"IP {result.get('online_ip') or '未知'}"
    )


def test_drcom_login(
    core: Any,
    *,
    session: Any,
    profile: dict[str, Any],
) -> None:
    username = prompt("Dr.COM 测试账号")
    result = core.authenticate_drcom(
        session,
        profile,
        username,
    )
    if not result.get("success"):
        raise RuntimeError(
            "Dr.COM 登录失败："
            f"{result.get('message') or result.get('error') or '未知错误'}"
        )
    print(
        "Dr.COM 测试成功："
        f"{result.get('user_name') or username}，"
        f"IP {result.get('online_ip') or '未知'}"
    )


def toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def render_school_toml(
    profile: dict[str, Any],
    *,
    maintainer: str = "",
) -> str:
    lines = [
        "schema = 1",
        f"id = {toml_value(profile['id'])}",
        f"name = {toml_value(profile['name'])}",
        f"portal_driver = {toml_value(profile['portal_driver'])}",
        f"identity_driver = {toml_value(profile['identity_driver'])}",
        "requires_external = false",
        f"portal_base = {toml_value(profile['portal_base'])}",
    ]
    if profile["portal_driver"] == "srun" and profile["identity_driver"] == "cas":
        lines.append(
            f"cas_base = {toml_value(profile['cas_base'])}",
        )
    lines.extend(
        [
            f"verified_at = {toml_value(profile['verified_at'])}",
            "verified = true",
        ]
    )
    if maintainer:
        lines.append(f"maintainer = {toml_value(maintainer)}")

    if profile["portal_driver"] == "srun" and profile["identity_driver"] == "local":
        lines.extend(["", "[portal]"])
        for key, value in profile["portal"].items():
            lines.append(f"{key} = {toml_value(value)}")
        lines.extend(
            [
                "",
                "[connectivity]",
                "enabled = "
                + toml_value(profile["connectivity"]["enabled"]),
                "hosts = ["
                + ", ".join(
                    toml_value(value)
                    for value in profile["connectivity"]["hosts"]
                )
                + "]",
                "timeout_seconds = "
                + toml_value(
                    profile["connectivity"]["timeout_seconds"]
                ),
            ]
        )
        return "\n".join(lines) + "\n"

    if profile["portal_driver"] == "drcom":
        lines.extend(["", "[drcom]"])
        for key, value in profile["drcom"].items():
            if isinstance(value, dict):
                continue
            lines.append(f"{key} = {toml_value(value)}")
        extra_login = profile["drcom"].get("extra_login")
        if isinstance(extra_login, dict) and extra_login:
            lines.extend(["", "[drcom.extra_login]"])
            for key, value in extra_login.items():
                lines.append(f"{toml_value(key)} = {toml_value(value)}")
        lines.extend(
            [
                "",
                "[connectivity]",
                "enabled = "
                + toml_value(profile["connectivity"]["enabled"]),
                "hosts = ["
                + ", ".join(
                    toml_value(value)
                    for value in profile["connectivity"]["hosts"]
                )
                + "]",
                "timeout_seconds = "
                + toml_value(
                    profile["connectivity"]["timeout_seconds"]
                ),
            ]
        )
        return "\n".join(lines) + "\n"

    lines.extend(["", "[portal]"])
    for key in ("ac_id", "theme", "sso_api", "sso_page", "info_api"):
        lines.append(f"{key} = {toml_value(profile['portal'][key])}")

    lines.extend(["", "[identity]"])
    for key, value in profile["identity"].items():
        lines.append(f"{key} = {toml_value(value)}")

    lines.extend(["", "[password]"])
    for key, value in profile["password"].items():
        lines.append(f"{key} = {toml_value(value)}")

    lines.extend(["", "[qr]"])
    for key, value in profile["qr"].items():
        lines.append(f"{key} = {toml_value(value)}")

    lines.extend(
        [
            "",
            "[mfa]",
            f"otp_type = {toml_value(profile['mfa']['otp_type'])}",
            f"qr_type = {toml_value(profile['mfa']['qr_type'])}",
            "dynamic_types = ["
            + ", ".join(
                toml_value(value)
                for value in profile["mfa"]["dynamic_types"]
            )
            + "]",
            "",
            "[mfa.names]",
        ]
    )
    for key, value in profile["mfa"]["names"].items():
        lines.append(f"{toml_value(key)} = {toml_value(value)}")
    lines.extend(["", "[mfa.code_types]"])
    for key, value in profile["mfa"]["code_types"].items():
        lines.append(f"{toml_value(key)} = {toml_value(value)}")
    lines.extend(
        [
            "",
            "[connectivity]",
            "enabled = "
            + toml_value(profile["connectivity"]["enabled"]),
            "hosts = ["
            + ", ".join(
                toml_value(value)
                for value in profile["connectivity"]["hosts"]
            )
            + "]",
            "timeout_seconds = "
            + toml_value(profile["connectivity"]["timeout_seconds"]),
        ]
    )
    return "\n".join(lines) + "\n"


def write_profile(
    path: Path,
    profile: dict[str, Any],
    *,
    maintainer: str,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = render_school_toml(profile, maintainer=maintainer)
    with tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        dir=path.parent,
        delete=False,
        prefix=f".{path.stem}-",
        suffix=".tmp",
    ) as file:
        temporary_path = Path(file.name)
        file.write(content)
    os.replace(temporary_path, path)


def parse_arguments() -> argparse.Namespace:
    raw = sys.argv[1:]
    if raw == ["help"]:
        raw = ["--help"]
    parser = argparse.ArgumentParser(
        description="交互式测试并添加 SRun/CAS 或 Dr.COM 学校配置",
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--schools-dir",
        type=Path,
        default=DEFAULT_SCHOOLS_DIR,
        help="学校配置输出目录",
    )
    parser.add_argument(
        "--advanced",
        action="store_true",
        help="手动覆盖门户、CAS 和登录字段路径",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="跳过 HTTPS 证书校验（仅受控环境）",
    )
    return parser.parse_args(raw)


def main() -> int:
    args = parse_arguments()
    if not sys.stdin.isatty():
        raise RuntimeError("add_school.py 需要交互终端")

    core = load_core()
    schools_dir = args.schools_dir.resolve()
    schools_dir.mkdir(parents=True, exist_ok=True)

    print("校园配置添加向导")
    print("只应测试本人账号；不会绕过 MFA，也不会保存凭据。")
    school_id = prompt("学校 ID（仅限小写字母、数字、-、_）").lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", school_id):
        raise RuntimeError("学校 ID 格式不正确")
    output_path = schools_dir / school_id.upper() / "config.toml"
    legacy_path = schools_dir / f"{school_id.upper()}.toml"
    if legacy_path.exists():
        raise RuntimeError(
            f"检测到旧版配置 {legacy_path}，请先移动到 "
            f"{output_path}"
        )
    if output_path.exists() and not prompt_yes_no(
        f"{output_path} 已存在，是否覆盖",
        default=False,
    ):
        raise RuntimeError("用户取消覆盖")

    name = prompt("学校显示名称")
    portal_base = normalize_portal_base(
        prompt("校园网门户地址（例如 https://net.example.edu.cn）")
    )
    print("\n请选择门户类型：")
    print("  [0] 自动探测（推荐）")
    print("  [1] SRun + CAS")
    print("  [2] Dr.COM ePortal")
    print("  [3] Dr.COM 旧式接口")
    print("  [4] Dr.COM v1 JSON 接口（/api/portal/v1/login）")
    print("  [5] SRun 本地认证（challenge + xEncode）")
    while True:
        driver_choice = (
            input("请选择 [0-5]（回车自动探测）：").strip() or "0"
        )
        if driver_choice in {"0", "1", "2", "3", "4", "5"}:
            break
        print("请输入 0、1、2、3、4 或 5。")

    selected_candidate: dict[str, Any] | None = None
    if driver_choice == "0":
        print("\n正在尝试已知门户接口……")
        candidates = detect_portal_candidates(
            core,
            portal_base=portal_base,
            insecure=args.insecure,
        )
        if candidates:
            print("检测到以下门户：")
            for index, candidate in enumerate(candidates, start=1):
                print(
                    f"  [{index}] {candidate['label']}"
                    f"  {candidate['confidence']}%"
                    f"  {candidate['portal_base']}"
                )
            while True:
                raw = input(
                    f"请选择门户 [1-{len(candidates)}]"
                    "（回车选择 1）："
                ).strip() or "1"
                try:
                    selected_index = int(raw)
                except ValueError:
                    print("请输入数字编号。")
                    continue
                if 1 <= selected_index <= len(candidates):
                    selected_candidate = candidates[selected_index - 1]
                    break
                print(f"编号必须在 1 到 {len(candidates)} 之间。")
            driver_choice = {
                "srun-cas": "1",
                "drcom-eportal": "2",
                "drcom-legacy": "3",
                "drcom-v1": "4",
            }[str(selected_candidate["key"])]
            portal_base = str(selected_candidate["portal_base"])
        else:
            print("未自动识别门户类型，请手动选择。")
            while True:
                driver_choice = (
                    input("请选择 [1-5]（回车选择 1）：").strip() or "1"
                )
                if driver_choice in {"1", "2", "3", "4", "5"}:
                    break
                print("请输入 1、2、3、4 或 5。")

    if driver_choice == "5":
        ac_id = prompt("SRun ac_id", default="1")
        theme = prompt("SRun theme", default="pro")
        portal_page = prompt("SRun 登录页路径", default="/srun_portal_pc")
        account_prefix = prompt("账号前缀（可留空）", required=False)
        account_suffix = prompt("账号后缀（可留空）", required=False)
        profile = build_srun_local_profile(
            school_id=school_id,
            name=name,
            portal_base=portal_base,
            ac_id=ac_id,
            theme=theme,
            portal_page=portal_page,
            account_prefix=account_prefix,
            account_suffix=account_suffix,
        )
        core.validate_school_profile(
            profile,
            f"{output_path}（待保存）",
            expected_id=school_id,
        )
        print(
            "\n即将进行真实 SRun 本地认证测试。账号和密码仅保存在"
            "当前进程内存中，不会写入配置文件。"
        )
        confirmation = input("输入 YES 继续：").strip()
        if confirmation != "YES":
            raise RuntimeError("用户未确认测试")
        session = core.Session(insecure=args.insecure)
        test_srun_local_login(
            core,
            session=session,
            profile=profile,
        )
        maintainer = prompt(
            "维护者/GitHub 标识（可选）",
            required=False,
        )
        profile["verified_at"] = date.today().isoformat()
        profile["verified"] = True
        write_profile(
            output_path,
            profile,
            maintainer=maintainer,
        )
        core.load_school_profile(school_id, schools_dir)
        print(f"\n配置已写入并校验：{output_path}")
        return 0

    if driver_choice in {"2", "3", "4"}:
        variant = {"2": "eportal", "3": "legacy", "4": "v1"}[driver_choice]
        if variant == "v1":
            login_url = prompt(
                "Dr.COM 登录接口 URL",
                default=str(
                    (selected_candidate or {}).get("login_url")
                    or portal_base + "/api/portal/v1/login"
                ),
            )
            status_url = prompt(
                "Dr.COM 在线状态接口 URL",
                default=str(
                    (selected_candidate or {}).get("status_url")
                    or portal_base + "/api/portal/v1/getinfo"
                ),
            )
            content_type = prompt(
                "登录请求 Content-Type（urlencoded 或 json）",
                default="urlencoded",
            ).lower()
            if content_type not in {"urlencoded", "json"}:
                raise RuntimeError("Content-Type 只能是 urlencoded 或 json")
            domain = prompt("登录域 domain", default="default")
        else:
            login_url = prompt(
                "Dr.COM 登录接口 URL",
                default=str(
                    (selected_candidate or {}).get("login_url")
                    or portal_base
                    + (
                        "/eportal/portal/login"
                        if variant == "eportal"
                        else "/drcom/login"
                    )
                ),
            )
            status_url = prompt(
                "Dr.COM 在线状态接口 URL",
                default=str(
                    (selected_candidate or {}).get("status_url")
                    or portal_base + "/drcom/chkstatus"
                ),
            )
            content_type = "urlencoded"
            domain = "default"
        account_prefix = prompt(
            "Dr.COM 账号前缀（可留空）",
            required=False,
        )
        profile = build_drcom_profile(
            school_id=school_id,
            name=name,
            portal_base=portal_base,
            variant=variant,
            login_url=login_url,
            status_url=status_url,
            account_prefix=account_prefix,
            content_type=content_type,
            domain=domain,
        )
        core.validate_school_profile(
            profile,
            f"{output_path}（待保存）",
            expected_id=school_id,
        )
        print(
            "\n即将进行真实 Dr.COM 认证测试。账号和密码仅保存在"
            "当前进程内存中，不会写入配置文件。"
        )
        confirmation = input("输入 YES 继续：").strip()
        if confirmation != "YES":
            raise RuntimeError("用户未确认测试")
        session = core.Session(insecure=args.insecure)
        test_drcom_login(
            core,
            session=session,
            profile=profile,
        )
        maintainer = prompt(
            "维护者/GitHub 标识（可选）",
            required=False,
        )
        profile["verified_at"] = date.today().isoformat()
        profile["verified"] = True
        write_profile(
            output_path,
            profile,
            maintainer=maintainer,
        )
        core.load_school_profile(school_id, schools_dir)
        print(f"\n配置已写入并校验：{output_path}")
        return 0

    ac_id = prompt("SRun ac_id", default="1")
    theme = prompt("SRun theme", default="basic4")

    profile = build_profile(
        school_id=school_id,
        name=name,
        portal_base=portal_base,
        cas_base="",
        ac_id=ac_id,
        theme=theme,
        qr_enabled=False,
        app_name=f"{name} APP",
    )
    if args.advanced:
        ask_advanced_overrides(profile)

    session, _sso_url, page = discover_services(
        core,
        profile=profile,
        insecure=args.insecure,
    )
    qr_enabled = page_supports_qr(page)
    profile["qr"]["enabled"] = qr_enabled
    if qr_enabled:
        profile["qr"]["app_name"] = prompt(
            "扫码使用的 APP 名称",
            default=f"{name} APP",
        )
    else:
        profile["qr"]["app_name"] = f"{name} APP"

    core.validate_school_profile(
        profile,
        f"{output_path}（待保存）",
        expected_id=school_id,
    )

    print("\n请选择实际登录测试方式：")
    print("  [1] 账号密码 + 二次认证（推荐）")
    print("  [2] 学校 APP 扫码")
    while True:
        method = input("请选择 [1-2]（回车选择 1）：").strip() or "1"
        if method in {"1", "2"}:
            break
        print("请输入 1 或 2。")
    if method == "2" and not qr_enabled:
        raise RuntimeError("该登录页未检测到扫码认证")

    print(
        "\n即将进行真实认证测试。账号、密码和 MFA 仅保存在"
        "当前进程内存中，不会写入配置文件。"
    )
    confirmation = input("输入 YES 继续：").strip()
    if confirmation != "YES":
        raise RuntimeError("用户未确认测试")

    if method == "1":
        test_password_login(
            core,
            session=session,
            profile=profile,
        )
    else:
        test_qr_login(
            core,
            session=session,
            profile=profile,
        )

    maintainer = prompt(
        "维护者/GitHub 标识（可选）",
        required=False,
    )
    profile["verified_at"] = date.today().isoformat()
    profile["verified"] = True
    write_profile(
        output_path,
        profile,
        maintainer=maintainer,
    )
    core.load_school_profile(school_id, schools_dir)
    print(f"\n配置已写入并校验：{output_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        raise SystemExit(130)
    except Exception as error:
        print(f"失败：{error}", file=sys.stderr)
        raise SystemExit(1)
