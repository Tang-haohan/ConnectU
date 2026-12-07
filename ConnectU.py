#!/usr/bin/env python3
"""Lightweight campus network authentication client."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import hmac
import http.cookiejar
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from email.message import Message
from pathlib import Path
from typing import Any


REDIRECT_CODES = {301, 302, 303, 307, 308}
AES_ALPHABET = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"
QR_STANDARD_SIZES = set(range(21, 178, 4))
QR_FG_WHITE = "\x1b[38;2;255;255;255m"
QR_FG_BLACK = "\x1b[38;2;0;0;0m"
QR_BG_WHITE = "\x1b[48;2;255;255;255m"
QR_BG_BLACK = "\x1b[48;2;0;0;0m"
ANSI_RESET = "\x1b[0m"
DEFAULT_PING_HOSTS = ("www.bing.com", "114.114.114.114", "223.5.5.5")
PING_HOST_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
DRCOM_VARIANTS = {"legacy", "eportal", "v1"}
DRCOM_V1_CONTENT_TYPES = {"urlencoded", "json"}
SRUN_BASE64_STD = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
SRUN_BASE64_ALT = (
    "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
)
SRUN_BASE64_TABLE = str.maketrans(SRUN_BASE64_STD, SRUN_BASE64_ALT)
SRUN_ERROR_MESSAGES = {
    "E2531": "用户不存在",
    "E2532": "两次认证间隔太短，请 10 秒后重试",
    "E2533": "密码错误次数超过限制，请 5 分钟后重试",
    "E2534": "有代理行为被暂时禁用",
    "E2535": "认证系统已经被禁用",
    "E2536": "授权已过期",
    "E2553": "账号或密码错误",
    "E2606": "用户被禁用",
    "E2607": "产品被禁用",
    "E2611": "当前设备非该账号绑定设备",
    "E2613": "NAS PORT 绑定错误",
    "E2614": "MAC 地址绑定错误",
    "E2615": "IP 地址绑定错误",
    "E2616": "用户已欠费",
    "E2620": "已经在线了",
    "E2621": "已经达到授权人数",
    "E2806": "找不到符合条件的产品",
    "E2807": "找不到符合条件的计费策略",
    "E2808": "找不到符合条件的控制策略",
    "E2833": "IP 不在 DHCP 表中，需要重新获取地址",
    "E2840": "校内地址不允许访问外网",
    "E2841": "IP 地址绑定错误",
    "E2842": "IP 地址无需认证可直接上网",
    "E2843": "IP 地址不在 IP 表中",
    "E2844": "IP 地址在黑名单中",
    "E2901": "第三方认证接口返回错误",
    "ip_already_online_error": "当前 IP 已在线",
    "not_online_error": "当前设备不在线",
    "no_response_data_error": "认证服务无响应",
    "user_must_modify_password": "请先在门户修改密码",
}
TITLE_LINES = (
    "       0011111000                                                                 000      0000      000",
    "     0111    0110                                                                 1110    01111     0011",
    "    0111       10     0110       01100010      01000110       0110        0110   0111000  01111       10",
    "    1111          00110  0111   11111111110  011111111110   111  0110  0111 011101111111  01111       10",
    "    1111          0111    1110  0111   1110   0111   1110  11111111110 1110  111  1110    01111       10",
    "    1111        0 1111   01111  0111   1110   1111   1110  1111 00    0111        1110    01111       10",
    "    01111     001 0111    1110  0111   1110   0111   1110  11110    00 11100   0  1111     0111      110",
    "     00111111110   0111 01110  111111 0111110011111 0111110 0111111100 011111111  0111110   01111111100",
)
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36"
)
PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_SCHOOLS_DIR = PROJECT_DIR / "schools"
HELP_EPILOG = """\
参数速查表：
  参数                         说明
  ---------------------------  ---------------------------------------------
  help, -h, --help             显示完整参数说明和示例
  --list-schools               列出所有学校配置，不执行登录
  --check-config               只校验配置，不执行登录
  --school <id>                指定学校配置文件，例如 hitsz
  --schools-dir <path>         指定学校配置目录
  --qr                         使用学校 APP 扫码登录
  --qr-style <mode>            auto/dark/light/ansi/image
  --qr-image <path>            指定二维码 PNG 保存位置
  --qr-open                    主动打开二维码 PNG
  --qr-timeout <seconds>       单个二维码的等待时间
  --trust-device               二次认证时提交“信任此设备”
  --resend                     重新发送二次认证验证码
  --no-ping                    跳过认证后的公网连通性检测
  --ping-host <host>           增加或覆盖连通性检测目标
  --ac-id <id>                 手动指定 SRun 认证 ac_id
  --insecure                   跳过 HTTPS 证书校验（仅受控环境）
  [username]                   可选账号参数；省略时交互输入

常用示例：
  ConnectU.py                                 无参数：选择学校后登录
  ConnectU.py help                            显示帮助
  ConnectU.py --school hitsz                  指定学校并使用账号密码
  ConnectU.py --school hitsz --qr             指定学校并使用扫码登录
  ConnectU.py --qr --qr-style image           只生成二维码 PNG，不绘制方块
  ConnectU.py --list-schools                  列出可用学校
  ConnectU.py --check-config                  校验配置后退出
"""


def list_school_profiles(
    schools_dir: Path = DEFAULT_SCHOOLS_DIR,
) -> list[tuple[str, str, Path]]:
    schools: list[tuple[str, str, Path]] = []
    for path in sorted(schools_dir.glob("*.toml")):
        try:
            with path.open("rb") as file:
                data = tomllib.load(file)
            schools.append(
                (
                    str(data.get("id", path.stem)),
                    str(data.get("name", path.stem)),
                    path,
                )
            )
        except (OSError, tomllib.TOMLDecodeError):
            continue
    return schools


def print_school_list(
    profiles: list[tuple[str, str, Path]],
    *,
    show_path: bool = False,
) -> None:
    for index, (school_id, name, path) in enumerate(profiles, start=1):
        suffix = f"\t{path}" if show_path else ""
        print(f"  [{index}] {school_id:<16} {name}{suffix}")


def prompt_school_choice(
    profiles: list[tuple[str, str, Path]],
) -> str:
    if not profiles:
        raise RuntimeError("没有可用的学校配置")
    if not sys.stdin.isatty():
        raise RuntimeError(
            "交互选择学校需要终端，请通过 --school 指定学校"
        )
    print("\n可用学校：")
    print_school_list(profiles)
    while True:
        raw = input(
            f"请选择学校 [1-{len(profiles)}]（回车选择 1）："
        ).strip()
        if not raw:
            return profiles[0][0]
        try:
            index = int(raw)
        except ValueError:
            print("请输入数字编号。")
            continue
        if 1 <= index <= len(profiles):
            return profiles[index - 1][0]
        print(f"编号必须在 1 到 {len(profiles)} 之间。")


def school_config_path(
    school_id: str,
    schools_dir: Path = DEFAULT_SCHOOLS_DIR,
) -> Path:
    path = schools_dir / f"{school_id}.toml"
    candidates = [
        item
        for item in sorted(schools_dir.glob("*.toml"))
        if item.is_file()
        and item.stem.casefold() == school_id.casefold()
    ]
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        raise RuntimeError(
            f"学校 ID {school_id} 匹配到多个大小写不同的配置"
        )
    available = ", ".join(item[0] for item in list_school_profiles(schools_dir))
    suffix = f"；可用配置：{available}" if available else ""
    raise RuntimeError(f"找不到学校配置 {path}{suffix}")


def validate_school_profile(
    profile: dict[str, Any],
    source: Path | str,
    *,
    expected_id: str | None = None,
) -> dict[str, Any]:
    label = str(source)
    if profile.get("schema") != 1:
        raise RuntimeError(f"{label} 使用了不支持的配置版本")
    if expected_id and profile.get("id") != expected_id:
        raise RuntimeError(f"{label} 的 id 必须与文件名一致")
    for key in ("id", "portal_driver", "identity_driver", "portal_base"):
        if not profile.get(key):
            raise RuntimeError(f"{label} 缺少 {key}")
    portal_driver = str(profile["portal_driver"]).lower()
    identity_driver = str(profile["identity_driver"]).lower()
    if portal_driver == "srun":
        if identity_driver == "cas":
            if not profile.get("cas_base"):
                raise RuntimeError(f"{label} 缺少 cas_base")
            for section in ("portal", "identity", "password", "qr", "mfa"):
                if not isinstance(profile.get(section), dict):
                    raise RuntimeError(f"{label} 缺少 [{section}] 配置")
            required_values = {
                "portal.ac_id": profile["portal"].get("ac_id"),
                "portal.theme": profile["portal"].get("theme"),
                "portal.sso_api": profile["portal"].get("sso_api"),
                "portal.sso_page": profile["portal"].get("sso_page"),
                "portal.info_api": profile["portal"].get("info_api"),
                "identity.login_path": profile["identity"].get("login_path"),
                "identity.cas_captcha_path": profile["identity"].get(
                    "cas_captcha_path"
                ),
                "identity.reauth_submit_path": profile["identity"].get(
                    "reauth_submit_path"
                ),
                "identity.mfa_code_path": profile["identity"].get(
                    "mfa_code_path"
                ),
                "password.cipher": profile["password"].get("cipher"),
                "password.salt_field": profile["password"].get("salt_field"),
                "password.execution_field": profile["password"].get(
                    "execution_field"
                ),
                "password.login_ticket_field": profile["password"].get(
                    "login_ticket_field"
                ),
                "mfa.otp_type": profile["mfa"].get("otp_type"),
                "mfa.dynamic_types": profile["mfa"].get("dynamic_types"),
                "mfa.names": profile["mfa"].get("names"),
                "mfa.code_types": profile["mfa"].get("code_types"),
            }
            missing = [
                name for name, value in required_values.items() if not value
            ]
            if missing:
                raise RuntimeError(
                    f"{label} 缺少配置项：{', '.join(missing)}"
                )
            if profile["qr"].get("enabled", False):
                qr_values = {
                    "identity.qr_token_path": profile["identity"].get(
                        "qr_token_path"
                    ),
                    "identity.qr_image_path": profile["identity"].get(
                        "qr_image_path"
                    ),
                    "identity.qr_status_path": profile["identity"].get(
                        "qr_status_path"
                    ),
                    "qr.output_name": profile["qr"].get("output_name"),
                    "qr.app_name": profile["qr"].get("app_name"),
                }
                missing_qr = [
                    name for name, value in qr_values.items() if not value
                ]
                if missing_qr:
                    raise RuntimeError(
                        f"{label} 缺少扫码配置项：{', '.join(missing_qr)}"
                    )
            if profile["password"]["cipher"] != "aes-cbc-prefix64":
                raise RuntimeError(
                    f"{label} 使用了不支持的密码加密方式："
                    f"{profile['password']['cipher']}"
                )
        elif identity_driver == "local":
            parsed_base = urllib.parse.urlsplit(str(profile["portal_base"]))
            if (
                parsed_base.scheme not in {"http", "https"}
                or not parsed_base.hostname
            ):
                raise RuntimeError(
                    f"{label} 的 portal_base 不是有效 HTTP URL"
                )
            portal = profile.get("portal")
            if not isinstance(portal, dict):
                raise RuntimeError(f"{label} 缺少 [portal] 配置")
            required_values = {
                "portal.ac_id": portal.get("ac_id"),
                "portal.challenge_api": portal.get("challenge_api"),
                "portal.auth_api": portal.get("auth_api"),
                "portal.info_api": portal.get("info_api"),
            }
            missing = [
                name for name, value in required_values.items() if not value
            ]
            if missing:
                raise RuntimeError(
                    f"{label} 缺少配置项：{', '.join(missing)}"
                )
            for int_key in ("n", "type", "double_stack"):
                if int_key in portal:
                    val = portal[int_key]
                    if not isinstance(val, int) or isinstance(val, bool):
                        raise RuntimeError(
                            f"{label} 的 portal.{int_key} 必须是整数"
                        )
            if portal.get("double_stack", 0) not in {0, 1}:
                raise RuntimeError(
                    f"{label} 的 portal.double_stack 必须是 0 或 1"
                )
            probe_urls = portal.get("ac_id_probe_urls")
            if probe_urls is not None:
                if not isinstance(probe_urls, list) or not all(
                    isinstance(item, str)
                    and urllib.parse.urlsplit(item).scheme in {"http", "https"}
                    and urllib.parse.urlsplit(item).hostname
                    for item in probe_urls
                ):
                    raise RuntimeError(
                        f"{label} 的 portal.ac_id_probe_urls 必须是有效 HTTP URL 数组"
                    )
        else:
            raise RuntimeError(
                f"{label} 的 SRun 配置必须使用 "
                'identity_driver="cas" 或 "local"'
            )
    elif portal_driver == "ruijie":
        settings = profile.get("ruijie", {})
        if identity_driver != "local" or not isinstance(settings, dict):
            raise RuntimeError(f"{label} 需要锐捷本地认证配置")
        services = settings.get("services")
        if not isinstance(services, dict) or not services or not all(
            isinstance(value, str) and value for value in services.values()
        ):
            raise RuntimeError(f"{label} 缺少锐捷服务选项")
        modulus = settings.get("rsa_modulus", "")
        if not isinstance(modulus, str) or not re.fullmatch(
            r"[1-9a-fA-F][0-9a-fA-F]{127,1023}", modulus
        ):
            raise RuntimeError(f"{label} 的锐捷门户 RSA 公钥配置无效")
        base = urllib.parse.urlsplit(profile["portal_base"])
        if (
            base.scheme not in {"http", "https"} or not base.hostname
            or base.username is not None or base.path.strip("/") or base.query or base.fragment
        ):
            raise RuntimeError(f"{label} 的 portal_base 必须是门户站点根地址")
    elif portal_driver == "drcom":
        if identity_driver != "local":
            raise RuntimeError(
                f"{label} 的 Dr.COM 配置必须使用 identity_driver=\"local\""
            )
        drcom = profile.get("drcom")
        if not isinstance(drcom, dict):
            raise RuntimeError(f"{label} 缺少 [drcom] 配置")
        variant = str(drcom.get("variant", "")).lower()
        if variant not in DRCOM_VARIANTS:
            raise RuntimeError(
                f"{label} 的 drcom.variant 必须是 legacy、eportal 或 v1"
            )
        for key in ("login_url", "status_url"):
            value = str(drcom.get(key) or "")
            parsed = urllib.parse.urlsplit(value)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
            ):
                raise RuntimeError(
                    f"{label} 的 drcom.{key} 不是有效 HTTP URL"
                )
        password_mode = str(drcom.get("password_mode", "plain"))
        if password_mode not in {"plain", "base64"}:
            raise RuntimeError(
                f"{label} 不支持 drcom.password_mode={password_mode}"
            )
        extra_login = drcom.get("extra_login", {})
        if not isinstance(extra_login, dict):
            raise RuntimeError(
                f"{label} 的 drcom.extra_login 必须是键值表"
            )
        extra_status = drcom.get("extra_status", {})
        if not isinstance(extra_status, dict):
            raise RuntimeError(
                f"{label} 的 drcom.extra_status 必须是键值表"
            )
        if variant == "v1":
            content_type = str(
                drcom.get("content_type", "urlencoded")
            ).lower()
            if content_type not in DRCOM_V1_CONTENT_TYPES:
                raise RuntimeError(
                    f"{label} 不支持 drcom.content_type={content_type}"
                )
            domain = drcom.get("domain", "default")
            if not isinstance(domain, str) or not domain.strip():
                raise RuntimeError(
                    f"{label} 的 drcom.domain 必须是非空字符串"
                )
    else:
        raise RuntimeError(
            f"暂不支持 portal_driver={profile['portal_driver']}"
        )
    connectivity = profile.get("connectivity")
    if connectivity is not None:
        if not isinstance(connectivity, dict):
            raise RuntimeError(f"{label} 的 [connectivity] 配置无效")
        hosts = connectivity.get("hosts", list(DEFAULT_PING_HOSTS))
        if not isinstance(hosts, list) or not hosts:
            raise RuntimeError(
                f"{label} 的 connectivity.hosts 必须是非空数组"
            )
        invalid_hosts = [
            str(host)
            for host in hosts
            if not PING_HOST_PATTERN.fullmatch(str(host))
        ]
        if invalid_hosts:
            raise RuntimeError(
                f"{label} 包含无效 ping 主机：{', '.join(invalid_hosts)}"
            )
        timeout = connectivity.get("timeout_seconds", 3)
        if (
            not isinstance(timeout, int)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= 30
        ):
            raise RuntimeError(
                f"{label} 的 connectivity.timeout_seconds "
                "必须是 1-30 的整数"
            )
    profile["_path"] = label
    return profile


def load_school_profile(
    school_id: str | None,
    schools_dir: Path = DEFAULT_SCHOOLS_DIR,
) -> dict[str, Any]:
    selected = (
        school_id
        or os.environ.get("CONNECTU_SCHOOL", "")
        or ""
    ).strip()
    if not selected:
        profiles = list_school_profiles(schools_dir)
        if len(profiles) == 1:
            selected = profiles[0][0]
        elif profiles:
            raise RuntimeError(
                "存在多个学校配置，请使用 --school 指定："
                + ", ".join(item[0] for item in profiles)
            )
        else:
            raise RuntimeError(f"{schools_dir} 中没有学校配置")

    path = school_config_path(selected, schools_dir)
    with path.open("rb") as file:
        profile = tomllib.load(file)
    return validate_school_profile(
        profile,
        path,
        expected_id=selected,
    )


def mfa_name(profile: dict[str, Any], account_type: str) -> str:
    return str(
        profile["mfa"].get("names", {}).get(
            account_type,
            "二次认证验证码",
        )
    )


def mfa_code_field(
    profile: dict[str, Any],
    account_type: str,
) -> str | None:
    value = profile["mfa"].get("code_types", {}).get(account_type)
    return str(value) if value else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def _return_response(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Message,
    ) -> Any:
        return fp

    http_error_301 = _return_response
    http_error_302 = _return_response
    http_error_303 = _return_response
    http_error_307 = _return_response
    http_error_308 = _return_response


@dataclass
class Response:
    status: int
    url: str
    headers: Message
    body: bytes


class Session:
    def __init__(
        self,
        *,
        insecure: bool = False,
    ) -> None:
        self.jar = http.cookiejar.CookieJar()
        context = (
            ssl._create_unverified_context()
            if insecure
            else ssl.create_default_context()
        )
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=context),
            NoRedirect(),
        )

    def request(
        self,
        url: str | urllib.parse.ParseResult,
        *,
        method: str = "GET",
        data: dict[str, Any] | str | bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> Response:
        if isinstance(data, dict):
            body = urllib.parse.urlencode(data).encode("utf-8")
        elif isinstance(data, str):
            body = data.encode("utf-8")
        else:
            body = data
        merged_headers = {"User-Agent": USER_AGENT}
        if headers:
            merged_headers.update(headers)
        request = urllib.request.Request(
            url,
            data=body,
            headers=merged_headers,
            method=method,
        )
        try:
            raw = self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            raw = error
        with raw:
            return Response(
                status=raw.status,
                url=raw.geturl(),
                headers=raw.headers,
                body=raw.read(),
            )

    def follow(
        self,
        url: str | urllib.parse.ParseResult,
        *,
        method: str = "GET",
        data: dict[str, Any] | str | bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[Response, list[tuple[int, str]]]:
        current_url = str(url)
        current_method = method
        current_data = data
        chain: list[tuple[int, str]] = []
        for _ in range(12):
            response = self.request(
                current_url,
                method=current_method,
                data=current_data,
                headers=headers,
            )
            chain.append((response.status, current_url))
            if response.status not in REDIRECT_CODES:
                return response, chain
            location = response.headers.get("Location")
            if not location:
                raise RuntimeError(
                    f"HTTP {response.status} 缺少 Location 响应头"
                )
            current_url = urllib.parse.urljoin(current_url, location)
            if response.status == 303 or (
                response.status in {301, 302}
                and current_method.upper() == "POST"
            ):
                current_method = "GET"
                current_data = None
        raise RuntimeError("认证重定向次数过多")

def redact_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    redacted = urllib.parse.urlencode(
        [(key, "<已隐藏>") for key, _ in query]
    )
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, redacted, parsed.fragment)
    )


def random_string(length: int) -> str:
    generator = random.SystemRandom()
    return "".join(generator.choice(AES_ALPHABET) for _ in range(length))


def encrypt_with_cryptography(plaintext: bytes, key: bytes, iv: bytes) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padding = 16 - len(plaintext) % 16
    padded = plaintext + bytes([padding]) * padding
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(ciphertext).decode("ascii")


def encrypt_with_openssl(plaintext: bytes, key: bytes, iv: bytes) -> str:
    configured = os.environ.get("OPENSSL_BIN", "openssl")
    executable = shutil.which(configured)
    if not executable:
        raise RuntimeError("找不到 openssl 命令")
    result = subprocess.run(
        [
            executable,
            "enc",
            "-aes-128-cbc",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
            "-nosalt",
            "-base64",
            "-A",
        ],
        input=plaintext,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"OpenSSL 加密失败：{message}")
    return result.stdout.decode("ascii").strip()


def encrypt_password(password: str, salt: str) -> str:
    key = salt.encode("utf-8")
    if len(key) != 16:
        raise RuntimeError("统一认证页返回了非预期的密码加密盐值")
    iv = random_string(16).encode("utf-8")
    plaintext = (random_string(64) + password).encode("utf-8")
    try:
        return encrypt_with_cryptography(plaintext, key, iv)
    except ImportError:
        return encrypt_with_openssl(plaintext, key, iv)


def decode_html(value: str) -> str:
    return (
        value.replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&amp;", "&")
    )


def read_hidden_input(page: str, field_id: str) -> str:
    match = re.search(
        rf'<input\b[^>]*\bid="{re.escape(field_id)}"[^>]*>',
        page,
        re.IGNORECASE,
    )
    if not match:
        raise RuntimeError(f"登录页缺少字段 {field_id}")
    value = re.search(r'\bvalue="([^"]*)"', match.group(0), re.IGNORECASE)
    return decode_html(value.group(1) if value else "")


def read_json_from_script(page: str, variable_name: str) -> dict[str, Any]:
    marker = page.find(f"var {variable_name} =")
    if marker < 0:
        raise RuntimeError(f"二次认证页缺少 {variable_name}")
    start = page.find("{", marker)
    if start < 0:
        raise RuntimeError(f"无法定位 {variable_name}")
    depth = 0
    quoted = False
    escaped = False
    for index in range(start, len(page)):
        character = page[index]
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
            continue
        if character == '"':
            quoted = True
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return json.loads(page[start : index + 1])
    raise RuntimeError(f"{variable_name} 的 JSON 结构不完整")


def visible_text(body: bytes) -> str:
    text = body.decode("utf-8-sig", "replace")
    text = re.sub(r"<script\b[^>]*>.*?</script>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<style\b[^>]*>.*?</style>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = text.replace("&nbsp;", " ")
    return re.sub(r"\s+", " ", text).strip()


def _paeth(left: int, above: int, upper_left: int) -> int:
    estimate = left + above - upper_left
    left_distance = abs(estimate - left)
    above_distance = abs(estimate - above)
    upper_left_distance = abs(estimate - upper_left)
    if left_distance <= above_distance and left_distance <= upper_left_distance:
        return left
    if above_distance <= upper_left_distance:
        return above
    return upper_left


def decode_png_luma(data: bytes) -> tuple[int, int, list[int]]:
    """Decode common non-interlaced PNG formats into 8-bit luminance."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("二维码接口没有返回 PNG 图片")
    position = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_parts: list[bytes] = []
    palette: list[tuple[int, int, int]] = []
    while position + 12 <= len(data):
        length = struct.unpack(">I", data[position : position + 4])[0]
        chunk_type = data[position + 4 : position + 8]
        chunk = data[position + 8 : position + 8 + length]
        position += length + 12
        if chunk_type == b"IHDR":
            (
                width,
                height,
                bit_depth,
                color_type,
                compression,
                filtering,
                interlace,
            ) = struct.unpack(">IIBBBBB", chunk)
            if compression != 0 or filtering != 0 or interlace != 0:
                raise RuntimeError("二维码 PNG 使用了不支持的编码方式")
        elif chunk_type == b"PLTE":
            palette = [
                tuple(chunk[index : index + 3])
                for index in range(0, len(chunk), 3)
            ]
        elif chunk_type == b"IDAT":
            idat_parts.append(chunk)
        elif chunk_type == b"IEND":
            break
    if not width or not height or not idat_parts:
        raise RuntimeError("二维码 PNG 数据不完整")

    channels_by_type = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    channels = channels_by_type.get(color_type)
    if channels is None or bit_depth not in {1, 2, 4, 8, 16}:
        raise RuntimeError("二维码 PNG 色彩格式不受支持")
    row_bytes = (width * channels * bit_depth + 7) // 8
    bytes_per_pixel = max(1, (channels * bit_depth + 7) // 8)
    inflated = zlib.decompress(b"".join(idat_parts))
    expected_size = height * (row_bytes + 1)
    if len(inflated) < expected_size:
        raise RuntimeError("二维码 PNG 像素数据长度不正确")

    previous = bytearray(row_bytes)
    rows: list[bytearray] = []
    offset = 0
    for _ in range(height):
        filter_type = inflated[offset]
        offset += 1
        raw_row = inflated[offset : offset + row_bytes]
        offset += row_bytes
        row = bytearray(row_bytes)
        for index, value in enumerate(raw_row):
            left = row[index - bytes_per_pixel] if index >= bytes_per_pixel else 0
            above = previous[index]
            upper_left = (
                previous[index - bytes_per_pixel]
                if index >= bytes_per_pixel
                else 0
            )
            if filter_type == 0:
                predictor = 0
            elif filter_type == 1:
                predictor = left
            elif filter_type == 2:
                predictor = above
            elif filter_type == 3:
                predictor = (left + above) // 2
            elif filter_type == 4:
                predictor = _paeth(left, above, upper_left)
            else:
                raise RuntimeError(f"二维码 PNG 使用了未知过滤器 {filter_type}")
            row[index] = (value + predictor) & 0xFF
        rows.append(row)
        previous = row

    def row_samples(row: bytearray) -> list[int]:
        sample_count = width * channels
        if bit_depth == 8:
            return list(row[:sample_count])
        if bit_depth == 16:
            return [
                row[index]
                for index in range(0, sample_count * 2, 2)
            ]
        samples: list[int] = []
        mask = (1 << bit_depth) - 1
        for index in range(sample_count):
            bit_offset = index * bit_depth
            byte_index = bit_offset // 8
            shift = 8 - bit_depth - (bit_offset % 8)
            samples.append((row[byte_index] >> shift) & mask)
        return samples

    luminance: list[int] = []
    for row in rows:
        samples = row_samples(row)
        for pixel_index in range(width):
            values = samples[
                pixel_index * channels : (pixel_index + 1) * channels
            ]
            if color_type == 0:
                luminance.append(round(values[0] * 255 / ((1 << bit_depth) - 1)))
            elif color_type == 2:
                luminance.append(
                    round(0.299 * values[0] + 0.587 * values[1] + 0.114 * values[2])
                )
            elif color_type == 3:
                if values[0] >= len(palette):
                    raise RuntimeError("二维码 PNG 调色板索引越界")
                red, green, blue = palette[values[0]]
                luminance.append(round(0.299 * red + 0.587 * green + 0.114 * blue))
            elif color_type == 4:
                luminance.append(values[0])
            else:
                luminance.append(
                    round(0.299 * values[0] + 0.587 * values[1] + 0.114 * values[2])
                )
    return width, height, luminance


def _finder_score(matrix: list[list[bool]]) -> float:
    patterns = [
        (0, 0),
        (0, len(matrix) - 7),
        (len(matrix) - 7, 0),
    ]
    expected = [
        "1111111",
        "1000001",
        "1011101",
        "1011101",
        "1011101",
        "1000001",
        "1111111",
    ]
    correct = 0
    for start_y, start_x in patterns:
        for row in range(7):
            for column in range(7):
                actual = matrix[start_y + row][start_x + column]
                if actual == (expected[row][column] == "1"):
                    correct += 1
    return correct / 147


def png_to_qr_matrix(data: bytes) -> list[list[bool]]:
    width, height, pixels = decode_png_luma(data)
    dark_points = [
        (index % width, index // width)
        for index, value in enumerate(pixels)
        if value < 128
    ]
    if not dark_points:
        raise RuntimeError("二维码图片中没有找到黑色模块")
    min_x = min(point[0] for point in dark_points)
    max_x = max(point[0] for point in dark_points)
    min_y = min(point[1] for point in dark_points)
    max_y = max(point[1] for point in dark_points)
    span_x = max_x - min_x + 1
    span_y = max_y - min_y + 1
    if span_x != span_y:
        raise RuntimeError("二维码图片不是正方形")

    candidates: list[tuple[float, int, int]] = []
    for scale in range(1, min(32, span_x) + 1):
        if span_x % scale:
            continue
        dimension = span_x // scale
        if dimension not in QR_STANDARD_SIZES:
            continue
        matrix = [
            [
                pixels[
                    (min_y + row * scale + scale // 2) * width
                    + min_x
                    + column * scale
                    + scale // 2
                ]
                < 128
                for column in range(dimension)
            ]
            for row in range(dimension)
        ]
        candidates.append((_finder_score(matrix), scale, dimension))
    if not candidates:
        raise RuntimeError("无法识别二维码的模块尺寸")
    score, scale, dimension = max(candidates)
    if score < 0.85:
        raise RuntimeError("二维码定位图案校验失败")
    return [
        [
            pixels[
                (min_y + row * scale + scale // 2) * width
                + min_x
                + column * scale
                + scale // 2
            ]
            < 128
            for column in range(dimension)
        ]
        for row in range(dimension)
    ]


def render_qr_terminal(
    matrix: list[list[bool]],
    quiet_zone: int = 4,
    style: str = "dark",
) -> str:
    dimension = len(matrix)
    padded_size = dimension + quiet_zone * 2

    def dark_at(row: int, column: int) -> bool:
        if (
            row < quiet_zone
            or column < quiet_zone
            or row >= quiet_zone + dimension
            or column >= quiet_zone + dimension
        ):
            return False
        return matrix[row - quiet_zone][column - quiet_zone]

    lines: list[str] = []
    for top_row in range(0, padded_size, 2):
        line: list[str] = [ANSI_RESET] if style == "ansi" else []
        for column in range(padded_size):
            upper_dark = dark_at(top_row, column)
            lower_dark = (
                dark_at(top_row + 1, column)
                if top_row + 1 < padded_size
                else False
            )
            if style == "ansi":
                line.append(QR_FG_BLACK if upper_dark else QR_FG_WHITE)
                line.append(QR_BG_BLACK if lower_dark else QR_BG_WHITE)
                line.append("▀")
            elif style == "dark":
                if not upper_dark and not lower_dark:
                    line.append("█")
                elif not upper_dark and lower_dark:
                    line.append("▀")
                elif upper_dark and not lower_dark:
                    line.append("▄")
                else:
                    line.append(" ")
            elif style == "light":
                if upper_dark and lower_dark:
                    line.append("█")
                elif upper_dark and not lower_dark:
                    line.append("▀")
                elif not upper_dark and lower_dark:
                    line.append("▄")
                else:
                    line.append(" ")
            else:
                raise RuntimeError(f"未知二维码显示样式：{style}")
        if style == "ansi":
            line.append(ANSI_RESET)
        lines.append("".join(line))
    return "\n".join(lines)


def enable_windows_virtual_terminal() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_virtual_terminal_processing = 0x0004
        return bool(
            kernel32.SetConsoleMode(
                handle,
                mode.value | enable_virtual_terminal_processing,
            )
        )
    except (AttributeError, OSError):
        return False


def open_image_file(path: Path) -> bool:
    try:
        if os.name == "nt":
            os.startfile(path)  # type: ignore[attr-defined]
            return True
        opener = shutil.which("xdg-open") or shutil.which("open")
        if not opener:
            return False
        subprocess.Popen(
            [opener, str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (OSError, AttributeError):
        return False


def read_secret(prompt: str, environment_name: str) -> str:
    from_environment = os.environ.get(environment_name)
    if from_environment is not None:
        return from_environment
    if not sys.stdin.isatty():
        raise RuntimeError(
            f"需要交互终端，或在当前进程设置环境变量 {environment_name}"
        )
    return getpass.getpass(prompt)


def local_ip_for_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        return ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect((host, port))
            return str(sock.getsockname()[0])
    except OSError:
        return ""


def parse_jsonp_object(
    text: str,
    *,
    expected_callback: str | None = None,
) -> dict[str, Any]:
    stripped = text.strip().lstrip("\ufeff")
    match = re.fullmatch(
        r"([A-Za-z_$][A-Za-z0-9_.$]*)\((.*)\)\s*;?",
        stripped,
        re.DOTALL,
    )
    if match:
        callback = match.group(1)
        if expected_callback and callback != expected_callback:
            raise RuntimeError(
                f"Dr.COM JSONP 回调不匹配：{callback}"
            )
        payload = match.group(2).strip()
    else:
        payload = stripped
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as error:
        raise RuntimeError("Dr.COM 返回内容不是有效 JSON") from error
    if not isinstance(data, dict):
        raise RuntimeError("Dr.COM 返回内容不是 JSON 对象")
    return data


def append_query(
    url: str,
    pairs: list[tuple[str, str]],
) -> str:
    separator = "&" if "?" in url else "?"
    return url + separator + urllib.parse.urlencode(pairs)


def request_drcom_jsonp(
    session: Session,
    *,
    url: str,
    pairs: list[tuple[str, str]],
    callback: str,
    referer: str,
) -> tuple[dict[str, Any], int]:
    response = session.request(
        append_query(url, pairs),
        headers={
            "Accept": "*/*",
            "Referer": referer,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    if not 200 <= response.status < 300:
        raise RuntimeError(f"Dr.COM 接口返回 HTTP {response.status}")
    text = response.body.decode("utf-8", "replace")
    return parse_jsonp_object(
        text,
        expected_callback=callback,
    ), response.status


def drcom_message(data: dict[str, Any]) -> str:
    for key in ("msg", "msga", "message", "errmsg", "error_msg"):
        value = data.get(key)
        if value not in (None, "", 0):
            if isinstance(value, dict):
                nested = drcom_message(value)
                if nested:
                    return nested
            return str(value)
    detail = data.get("data")
    if isinstance(detail, dict):
        return drcom_message(detail)
    return ""


def drcom_online(data: dict[str, Any]) -> bool:
    if not isinstance(data, dict):
        return False
    for key in ("success", "result", "ret_code", "code"):
        if key not in data:
            continue
        value = data[key]
        if value is True:
            return True
        if value is False or value is None:
            continue
        normalized = str(value).strip().lower()
        if normalized in {"1", "ok", "true", "success"}:
            return True
    text = drcom_message(data)
    return any(
        keyword in text
        for keyword in ("已在线", "已经在线", "认证成功", "登录成功")
    )


def set_ordered_param(
    pairs: list[tuple[str, str]],
    key: str,
    value: Any,
) -> None:
    text = str(value)
    for index, (existing_key, _) in enumerate(pairs):
        if existing_key == key:
            pairs[index] = (key, text)
            return
    pairs.append((key, text))


def drcom_output_ip(data: dict[str, Any], fallback: str) -> str:
    for key in ("v46ip", "ss5", "v4ip", "olip", "ip"):
        value = str(data.get(key) or "").strip()
        if value:
            return value
    return fallback


def drcom_output_account(
    data: dict[str, Any],
    fallback: str,
) -> str:
    for key in ("uid", "user_account", "account"):
        value = str(data.get(key) or "").strip().strip(",")
        if value:
            return value
    return fallback


def drcom_status(
    session: Session,
    profile: dict[str, Any],
) -> dict[str, Any] | None:
    config = profile["drcom"]
    callback = str(config.get("status_callback", "dr1002"))
    pairs: list[tuple[str, str]] = [("callback", callback)]
    for key, value in config.get("extra_status", {}).items():
        set_ordered_param(pairs, str(key), value)
    try:
        data, _ = request_drcom_jsonp(
            session,
            url=str(config["status_url"]),
            pairs=pairs,
            callback=callback,
            referer=str(config.get("referer") or config["status_url"]),
        )
    except Exception:
        return None
    return data


DRCOM_V1_REPLY_MESSAGES = {
    "1": "授权限制最大在线用户数",
    "2": "最大并发会话拒绝",
    "3": "接入时间段拒绝",
    "4": "接入区域拒绝",
    "5": "该用户被暂停",
    "6": "该用户被禁止",
    "7": "该用户已失效",
    "8": "该用户已销户",
    "9": "黑名单",
    "10": "密码无效",
    "11": "余额不足",
    "12": "用户名无效",
    "16": "账户余额低于计费策略设定值",
    "17": "超过最大使用量",
    "19": "密码长度低于系统值",
    "20": "密码和用户名相同",
    "25": "密码为证件号码",
    "27": "未发现账户信息",
    "29": "密码超过有效期",
    "30": "用户临时锁定",
    "254": "系统错误",
    "255": "认证成功",
}
DRCOM_V1_IO_HINTS = {
    "E002": "当前 IP 或账号已有在线会话，请先在门户下线一台设备",
    "E013": "当前 IP 或账号已有在线会话，请先在门户下线一台设备",
    "E028": "当前 IP 或账号已有在线会话，请先在门户下线一台设备",
    "E019": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E020": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E021": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E022": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E023": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E024": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E025": "上网账号密码包含证件号，请先在自助服务修改密码",
    "E031": "上网账号密码不符合学校策略，请先在自助服务修改密码",
    "E032": "上网账号密码不符合学校策略，请先在自助服务修改密码",
}


def drcom_v1_payload(data: dict[str, Any]) -> dict[str, Any]:
    results = data.get("results")
    return results if isinstance(results, dict) else {}


def drcom_v1_reply_code(data: dict[str, Any]) -> int | None:
    value = data.get("reply_code")
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def drcom_v1_message(data: dict[str, Any]) -> str:
    results = drcom_v1_payload(data)
    for key in ("io_reply_msg", "message", "msg", "errmsg", "error_msg"):
        value = results.get(key)
        if value not in (None, "", 0):
            return str(value)
    code = drcom_v1_reply_code(data)
    if code is None:
        return ""
    return DRCOM_V1_REPLY_MESSAGES.get(str(code), "")


def drcom_v1_hint(data: dict[str, Any]) -> str:
    results = drcom_v1_payload(data)
    text = str(results.get("io_reply_msg") or "").strip().upper()
    if text[:4] in DRCOM_V1_IO_HINTS:
        return DRCOM_V1_IO_HINTS[text[:4]]
    return ""


def drcom_v1_rows(data: dict[str, Any]) -> list[dict[str, Any]]:
    rows = drcom_v1_payload(data).get("rows")
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


def drcom_v1_account(row: dict[str, Any]) -> str:
    for key in ("username", "user_name", "account", "uid"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    return ""


def format_ipv4_value(value: Any) -> str:
    """部分 Dr.COM v1 门户把 IPv4 返回成整数，这里统一成点分十进制。"""
    text = str(value if value is not None else "").strip()
    if not text:
        return ""
    if re.fullmatch(r"\d{1,10}", text):
        number = int(text)
        if 0 <= number <= 0xFFFFFFFF:
            return ".".join(
                str((number >> shift) & 0xFF)
                for shift in (24, 16, 8, 0)
            )
    return text


def drcom_v1_status(
    session: Session,
    profile: dict[str, Any],
) -> dict[str, Any] | None:
    config = profile["drcom"]
    url = str(config["status_url"])
    pairs = [
        (str(key), str(value))
        for key, value in (config.get("extra_status") or {}).items()
    ]
    if pairs:
        url = append_query(url, pairs)
    headers = {
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Referer": str(
            config.get("referer")
            or str(profile["portal_base"]).rstrip("/") + "/portal/index.html"
        ),
        "X-Requested-With": "XMLHttpRequest",
    }
    try:
        response = session.request(url, headers=headers)
    except Exception:
        return None
    if not 200 <= response.status < 300:
        return None
    try:
        data = parse_jsonp_object(
            response.body.decode("utf-8", "replace")
        )
    except Exception:
        return None
    rows = drcom_v1_rows(data)
    row = rows[0] if rows else {}
    return {
        "online": drcom_v1_reply_code(data) == 0 and bool(rows),
        "reply_code": drcom_v1_reply_code(data),
        "account": drcom_v1_account(row),
        "online_ip": format_ipv4_value(
            row.get("user_ipv4")
            or row.get("user_ip")
            or row.get("ip")
            or ""
        ),
        "message": drcom_v1_message(data),
    }


def drcom_connection_message(
    error: Exception,
    *,
    url: str,
    portal_base: str,
) -> str:
    """门户连不上时给出可操作的提示，而不是只丢一句 WinError。"""
    text = str(error)
    lowered = text.lower()
    unreachable = (
        "refused" in lowered
        or "10061" in lowered
        or "timed out" in lowered
        or "getaddrinfo" in lowered
        or "name or service not known" in lowered
        or "temporary failure in name resolution" in lowered
    )
    if not unreachable:
        return text
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or url
    base_host = urllib.parse.urlsplit(portal_base).hostname or portal_base
    message = (
        f"无法连接门户 {host}：{text}；"
        "请先确认 portal_base 与 login_url 是学校真实地址"
    )
    if host != base_host:
        message += f"（portal_base 当前填的是 {base_host}）"
    return message


def authenticate_drcom_v1(
    session: Session,
    profile: dict[str, Any],
    username: str,
) -> dict[str, Any]:
    config = profile["drcom"]
    login_url = str(config["login_url"])
    account = (
        str(config.get("account_prefix", ""))
        + username
        + str(config.get("account_suffix", ""))
    )
    source_ip = local_ip_for_url(login_url)
    print(f"[1/3] Dr.COM 门户：{profile['portal_base']}")
    print(f"      变体：v1（JSON 登录接口）；本机源 IP：{source_ip or '未知'}")
    print("[2/3] 查询当前在线状态")
    status = drcom_v1_status(session, profile)
    if status and status["online"]:
        online_account = status["account"] or account
        if username not in online_account:
            return {
                "success": False,
                "code": status["reply_code"],
                "message": (
                    f"当前 IP 已由其他账号在线：{online_account}；"
                    "请先在门户注销"
                ),
                "error": "account_mismatch",
                "user_name": online_account,
                "online_ip": status["online_ip"] or source_ip,
            }
        print(
            "      本机 IP 已有在线会话，未提交密码；"
            "这不等于账号密码登录成功"
        )
        return {
            "success": True,
            "code": status["reply_code"],
            "message": status["message"] or "当前已在线",
            "user_name": online_account,
            "online_ip": status["online_ip"] or source_ip,
        }

    print("[3/3] 提交 Dr.COM 账号密码")
    password = read_secret(
        "Dr.COM 密码（输入不回显）：",
        "CONNECTU_PASSWORD",
    )
    if not password:
        raise RuntimeError("密码为空")
    password_mode = str(config.get("password_mode", "plain")).lower()
    encoded_password = (
        base64.b64encode(password.encode("utf-8")).decode("ascii")
        if password_mode == "base64"
        else password
    )
    payload: dict[str, Any] = {
        "domain": str(config.get("domain", "default")).strip(),
        "username": account,
        "password": encoded_password,
    }
    for key, value in (config.get("extra_login") or {}).items():
        payload[str(key)] = value
    content_type = str(config.get("content_type", "urlencoded")).lower()
    headers = {
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Content-Type": (
            "application/json;charset=UTF-8"
            if content_type == "json"
            else "application/x-www-form-urlencoded; charset=UTF-8"
        ),
        "Referer": str(
            config.get("referer")
            or str(profile["portal_base"]).rstrip("/") + "/portal/index.html"
        ),
        "X-Requested-With": "XMLHttpRequest",
    }
    failure = {
        "success": False,
        "user_name": account,
        "online_ip": source_ip,
    }
    try:
        response = session.request(
            login_url,
            method="POST",
            data=json.dumps(payload, ensure_ascii=False),
            headers=headers,
        )
    except Exception as error:
        return {
            **failure,
            "error": "request_failed",
            "message": drcom_connection_message(
                error,
                url=login_url,
                portal_base=str(profile["portal_base"]),
            ),
        }
    if not 200 <= response.status < 300:
        return {
            **failure,
            "error": "request_failed",
            "message": f"Dr.COM 登录接口返回 HTTP {response.status}",
            "http_status": response.status,
        }
    try:
        login_data = parse_jsonp_object(
            response.body.decode("utf-8", "replace")
        )
    except Exception:
        return {
            **failure,
            "error": "invalid_response",
            "message": "Dr.COM 登录接口返回内容无法解析为 JSON",
            "http_status": response.status,
        }
    reply_code = drcom_v1_reply_code(login_data)
    success = reply_code == 0
    message = drcom_v1_message(login_data)
    hint = drcom_v1_hint(login_data)
    if hint:
        message = f"{message}（{hint}）" if message else hint
    verified = drcom_v1_status(session, profile)
    if verified and verified["online"]:
        if not verified["account"] or username in verified["account"]:
            success = True
    result = {
        "success": success,
        "code": reply_code,
        "message": message or ("登录成功" if success else "登录失败"),
        "error": None if success else (message or "门户未确认登录"),
        "user_name": (
            verified["account"]
            if verified and verified.get("account")
            else account
        ),
        "online_ip": (
            verified["online_ip"]
            if verified and verified.get("online_ip")
            else source_ip
        ),
        "http_status": response.status,
    }
    return result


def authenticate_drcom(
    session: Session,
    profile: dict[str, Any],
    username: str,
) -> dict[str, Any]:
    config = profile["drcom"]
    variant = str(config.get("variant", "")).lower()
    if variant == "v1":
        return authenticate_drcom_v1(session, profile, username)
    login_url = str(config["login_url"])
    referer = str(config.get("referer") or login_url)
    account = (
        str(config.get("account_prefix", ""))
        + username
        + str(config.get("account_suffix", ""))
    )
    source_ip = local_ip_for_url(login_url)
    print(f"[1/3] Dr.COM 门户：{profile['portal_base']}")
    print(f"      变体：{variant}；本机源 IP：{source_ip or '未知'}")
    print("[2/3] 查询当前在线状态")
    current_status = drcom_status(session, profile)
    if current_status and drcom_online(current_status):
        current_account = drcom_output_account(current_status, account)
        if (
            not current_status.get("uid")
            or current_account.endswith(username)
            or username in current_account
        ):
            message = drcom_message(current_status) or "当前已在线"
            return {
                "success": True,
                "code": current_status.get("result"),
                "message": message,
                "user_name": current_account,
                "online_ip": drcom_output_ip(
                    current_status,
                    source_ip,
                ),
            }
        return {
            "success": False,
            "code": current_status.get("result"),
            "message": (
                f"当前 IP 已由其他账号在线：{current_account}；"
                "请先在门户注销"
            ),
            "error": "account_mismatch",
            "user_name": current_account,
            "online_ip": drcom_output_ip(
                current_status,
                source_ip,
            ),
        }

    print("[3/3] 提交 Dr.COM 账号密码")
    password = read_secret(
        "Dr.COM 密码（输入不回显）：",
        "CONNECTU_PASSWORD",
    )
    if not password:
        raise RuntimeError("密码为空")
    password_mode = str(config.get("password_mode", "plain")).lower()
    encoded_password = (
        base64.b64encode(password.encode("utf-8")).decode("ascii")
        if password_mode == "base64"
        else password
    )
    callback = str(config.get("login_callback", "dr1003"))
    pairs: list[tuple[str, str]] = [("callback", callback)]
    if variant == "legacy":
        pairs.extend(
            [
                ("DDDDD", account),
                ("upass", encoded_password),
                ("0MKKey", str(config.get("zero_mk_key", "123456"))),
                ("R1", str(config.get("r1", ""))),
                ("R2", str(config.get("r2", ""))),
                ("R3", str(config.get("r3", ""))),
                ("R6", str(config.get("r6", "0"))),
                ("para", str(config.get("para", "00"))),
                ("v6ip", str(config.get("v6ip", ""))),
                ("terminal_type", str(config.get("terminal_type", "1"))),
            ]
        )
    else:
        pairs.extend(
            [
                ("login_method", str(config.get("login_method", "1"))),
                ("user_account", account),
                ("user_password", encoded_password),
                ("wlan_user_ip", source_ip),
                ("wlan_user_ipv6", str(config.get("wlan_user_ipv6", ""))),
                ("wlan_user_mac", str(config.get("mac", "000000000000"))),
                ("wlan_ac_ip", str(config.get("wlan_ac_ip", ""))),
                ("wlan_ac_name", str(config.get("wlan_ac_name", ""))),
                ("terminal_type", str(config.get("terminal_type", "1"))),
                ("lang", str(config.get("lang", "zh-cn"))),
                ("jsVersion", str(config.get("js_version", "4.1.3"))),
            ]
        )
    for key, value in config.get("extra_login", {}).items():
        set_ordered_param(pairs, str(key), value)
    try:
        login_data, http_status = request_drcom_jsonp(
            session,
            url=login_url,
            pairs=pairs,
            callback=callback,
            referer=referer,
        )
    except Exception as error:
        return {
            "success": False,
            "error": "request_failed",
            "message": drcom_connection_message(
                error,
                url=login_url,
                portal_base=str(profile["portal_base"]),
            ),
            "user_name": account,
            "online_ip": source_ip,
        }
    success = drcom_online(login_data)
    message = drcom_message(login_data)
    verified_status = drcom_status(session, profile)
    if verified_status and drcom_online(verified_status):
        success = True
    result = {
        "success": success,
        "code": login_data.get("result", login_data.get("code")),
        "message": message or ("登录成功" if success else "登录失败"),
        "error": None if success else (
            message or f"HTTP {http_status}，门户未确认登录"
        ),
        "user_name": (
            drcom_output_account(verified_status, account)
            if verified_status
            else account
        ),
        "online_ip": drcom_output_ip(
            verified_status or {},
            source_ip,
        ),
        "http_status": http_status,
    }
    return result


def srun_xencode(message: str, key: str) -> bytes:
    """Encrypt JSON payload string with SRun's modified XXTEA algorithm."""
    if not message:
        return b""

    def to_words(text: str, include_length: bool) -> list[int]:
        length = len(text)
        words: list[int] = []
        for index in range(0, length, 4):
            value = ord(text[index])
            if index + 1 < length:
                value |= ord(text[index + 1]) << 8
            if index + 2 < length:
                value |= ord(text[index + 2]) << 16
            if index + 3 < length:
                value |= ord(text[index + 3]) << 24
            words.append(value & 0xFFFFFFFF)
        if include_length:
            words.append(length)
        return words

    v = to_words(message, True)
    k = to_words(key, False)
    while len(k) < 4:
        k.append(0)
    n = len(v) - 1
    z = v[n]
    y = v[0]
    delta = 0x86014019 | 0x183639A0
    rounds = 6 + 52 // (n + 1)
    total = 0
    while rounds > 0:
        rounds -= 1
        total = (total + delta) & 0xFFFFFFFF
        e = (total >> 2) & 3
        for pos in range(n):
            y = v[pos + 1]
            mix = (z >> 5) ^ ((y << 2) & 0xFFFFFFFF)
            mix = (mix + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (total ^ y))) & 0xFFFFFFFF
            mix = (mix + (k[(pos & 3) ^ e] ^ z)) & 0xFFFFFFFF
            z = v[pos] = (v[pos] + mix) & 0xFFFFFFFF
        y = v[0]
        mix = (z >> 5) ^ ((y << 2) & 0xFFFFFFFF)
        mix = (mix + (((y >> 3) ^ ((z << 4) & 0xFFFFFFFF)) ^ (total ^ y))) & 0xFFFFFFFF
        mix = (mix + (k[(n & 3) ^ e] ^ z)) & 0xFFFFFFFF
        z = v[n] = (v[n] + mix) & 0xFFFFFFFF

    output = bytearray()
    for word in v:
        output.extend(
            (
                word & 0xFF,
                (word >> 8) & 0xFF,
                (word >> 16) & 0xFF,
                (word >> 24) & 0xFF,
            )
        )
    return bytes(output)


def srun_encode_info(info: dict[str, Any], token: str) -> str:
    """Encode SRun user info dictionary into `{SRBX1}...` payload."""
    payload = json.dumps(info, separators=(",", ":"), ensure_ascii=False)
    encoded = base64.b64encode(srun_xencode(payload, token)).decode("ascii")
    return "{SRBX1}" + encoded.translate(SRUN_BASE64_TABLE)


def srun_hmac_md5(password: str, token: str) -> str:
    """Compute SRun HMAC-MD5 password digest keyed by the challenge token."""
    return hmac.new(
        token.encode("utf-8"),
        password.encode("utf-8"),
        hashlib.md5,
    ).hexdigest()


def srun_error_message(data: dict[str, Any]) -> str:
    """Format a human-readable SRun portal status/error message."""
    ecode = str(data.get("ecode") or "").strip()
    error_msg = str(data.get("error_msg") or "").strip()
    error = str(data.get("error") or "").strip()
    suc_msg = str(data.get("suc_msg") or "").strip()
    ploy_msg = str(data.get("ploy_msg") or "").strip()

    for key in (ecode, error_msg, error, suc_msg):
        if key in SRUN_ERROR_MESSAGES:
            base = SRUN_ERROR_MESSAGES[key]
            if error_msg and error_msg != key and error_msg not in base:
                return f"{base}（{error_msg}）"
            return base

    if ploy_msg and not ploy_msg.startswith("E0000"):
        code_prefix = ploy_msg.split(":", 1)[0].strip()
        if code_prefix in SRUN_ERROR_MESSAGES:
            return SRUN_ERROR_MESSAGES[code_prefix]
        return ploy_msg
    for candidate in (error_msg, suc_msg, error):
        if candidate and candidate != "ok":
            return candidate
    return ""


def request_srun_jsonp(
    session: Session,
    *,
    url: str,
    params: dict[str, Any],
    callback: str,
    referer: str,
) -> dict[str, Any]:
    """Send a SRun JSONP GET request and return the decoded JSON object."""
    pairs = [(str(k), str(v)) for k, v in params.items()]
    pairs.append(("_", str(int(time.time() * 1000))))
    response = session.request(
        append_query(url, pairs),
        headers={
            "Accept": "text/javascript, application/javascript, */*; q=0.01",
            "Referer": referer,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    if not 200 <= response.status < 300:
        raise RuntimeError(f"SRun 接口返回 HTTP {response.status}")
    text = response.body.decode("utf-8", "replace")
    return parse_jsonp_object(text, expected_callback=callback)


def _extract_srun_ac_id(text: str) -> str | None:
    for pattern in (
        r"[?&]ac_id=(\d+)",
        r"/index_(\d+)\.html",
        r"\bacid\s*:\s*[\"'](\d+)[\"']",
    ):
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def probe_srun_ac_id(
    session: Session,
    probe_urls: list[str],
) -> str | None:
    """Probe non-portal HTTP URLs to capture captive-portal redirected ac_id."""
    fallback_candidate: str | None = None
    for probe_url in probe_urls:
        current_url = probe_url
        for _ in range(4):
            try:
                response = session.request(
                    current_url,
                    headers={"Accept-Language": "zh-CN,zh;q=0.9"},
                    timeout=3,
                )
            except Exception:
                break
            location = response.headers.get("Location") or ""
            body = response.body.decode("utf-8-sig", "replace")
            candidates = [location, body]
            if response.url != probe_url:
                candidates.append(response.url)
            for candidate_text in candidates:
                if not candidate_text:
                    continue
                found = _extract_srun_ac_id(candidate_text)
                if found:
                    if found != "1":
                        return found
                    fallback_candidate = found
            if response.status in REDIRECT_CODES and location:
                current_url = urllib.parse.urljoin(current_url, location)
                continue
            refresh = re.search(
                r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+'
                r'content=["\'][^"\']*url=([^"\'>\s]+)',
                body,
                re.IGNORECASE,
            )
            if refresh:
                next_url = urllib.parse.urljoin(
                    response.url,
                    decode_html(refresh.group(1)),
                )
                if next_url != current_url:
                    current_url = next_url
                    continue
            break
    return fallback_candidate


def discover_srun_local_context(
    session: Session,
    profile: dict[str, Any],
    *,
    ac_id_override: str | None = None,
    run_probes: bool = False,
) -> tuple[str, str, str]:
    """Discover ac_id, client IP, and portal page URL from a SRun portal."""
    portal_base = str(profile["portal_base"]).rstrip("/")
    portal_cfg = profile["portal"]
    configured_ac_id = str(portal_cfg["ac_id"])
    ac_id = ac_id_override or configured_ac_id
    theme = str(portal_cfg.get("theme", "pro"))
    portal_page = str(portal_cfg.get("portal_page", "/srun_portal_pc"))

    if not ac_id_override and run_probes:
        probe_urls = [
            str(item) for item in portal_cfg.get("ac_id_probe_urls", [])
        ]
        if probe_urls:
            probed_ac_id = probe_srun_ac_id(session, probe_urls)
            if probed_ac_id:
                ac_id = probed_ac_id

    target_url = (
        f"{portal_base}{portal_page}?"
        + urllib.parse.urlencode({"ac_id": ac_id, "theme": theme})
    )
    page_url = target_url
    page_body = ""
    if not ac_id_override and ac_id == configured_ac_id:
        try:
            response, _ = session.follow(
                f"{portal_base}/",
                headers={"Accept-Language": "zh-CN,zh;q=0.9"},
            )
            page_url = response.url
            body = response.body.decode("utf-8-sig", "replace")
            refresh = re.search(
                r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+'
                r'content=["\'][^"\']*url=([^"\'>\s]+)',
                body,
                re.IGNORECASE,
            )
            if refresh:
                next_url = urllib.parse.urljoin(
                    response.url,
                    decode_html(refresh.group(1)),
                )
                page_resp, _ = session.follow(
                    next_url,
                    headers={"Accept-Language": "zh-CN,zh;q=0.9"},
                )
                page_url = page_resp.url
                page_body = page_resp.body.decode("utf-8-sig", "replace")
            else:
                page_body = body
        except Exception:
            page_body = ""

    if "CONFIG" not in page_body:
        try:
            page_resp, _ = session.follow(
                target_url,
                headers={"Accept-Language": "zh-CN,zh;q=0.9"},
            )
            page_url = page_resp.url
            page_body = page_resp.body.decode("utf-8-sig", "replace")
        except Exception:
            pass

    if not ac_id_override:
        query_ac_id = urllib.parse.parse_qs(
            urllib.parse.urlsplit(page_url).query
        ).get("ac_id", [])
        if query_ac_id and query_ac_id[0] and ac_id == configured_ac_id:
            ac_id = query_ac_id[0]
        acid_match = re.search(
            r'\bacid\s*:\s*["\']([^"\']+)["\']',
            page_body,
        )
        if acid_match and ac_id == configured_ac_id:
            ac_id = acid_match.group(1)

    ip_match = re.search(
        r'\bip\s*:\s*["\']([^"\']*)["\']',
        page_body,
    )
    client_ip = (
        ip_match.group(1).strip()
        if ip_match and ip_match.group(1).strip()
        else local_ip_for_url(portal_base)
    )
    return ac_id, client_ip, page_url


def authenticate_srun_local(
    session: Session,
    profile: dict[str, Any],
    username: str,
    *,
    ac_id_override: str | None = None,
) -> dict[str, Any]:
    """Authenticate against a SRun4000 portal via local challenge-response."""
    portal_base = str(profile["portal_base"]).rstrip("/")
    portal_cfg = profile["portal"]
    account = (
        str(portal_cfg.get("account_prefix", ""))
        + username
        + str(portal_cfg.get("account_suffix", ""))
    )

    print(f"[1/4] 查询 SRun 在线状态：{portal_base}")
    try:
        current_info = get_portal_info(session, profile)
    except Exception:
        current_info = {}
    if current_info.get("error") == "ok" and current_info.get("user_name"):
        online_account = str(current_info["user_name"])
        online_ip = str(
            current_info.get("online_ip") or local_ip_for_url(portal_base)
        )
        base_input = username.split("@", 1)[0]
        base_online = online_account.split("@", 1)[0]
        if base_input != base_online:
            return {
                "success": False,
                "code": 1,
                "message": (
                    f"当前 IP 已由其他账号在线：{online_account}；"
                    "请先在门户注销"
                ),
                "error": "account_mismatch",
                "user_name": online_account,
                "online_ip": online_ip,
            }
        print(
            "      本机 IP 已有在线会话，未提交密码；"
            "这不等于账号密码登录成功"
        )
        return {
            "success": True,
            "code": 0,
            "message": "当前已在线",
            "user_name": online_account,
            "online_ip": online_ip,
        }

    print("[2/4] 探测 SRun 门户与 ac_id")
    ac_id, client_ip, portal_page_url = discover_srun_local_context(
        session,
        profile,
        ac_id_override=ac_id_override,
        run_probes=True,
    )
    print(f"      ac_id={ac_id}；本机 IP：{client_ip or '自动检测'}")

    print("[3/4] 获取 SRun challenge 令牌")
    password = read_secret(
        "校园网密码（输入不回显）：",
        "CONNECTU_PASSWORD",
    )
    if not password:
        raise RuntimeError("密码为空")

    challenge_url = f"{portal_base}{portal_cfg['challenge_api']}"
    challenge_cb = f"cb_{int(time.time() * 1000)}"
    challenge_data = request_srun_jsonp(
        session,
        url=challenge_url,
        params={
            "callback": challenge_cb,
            "username": account,
            "ip": client_ip,
        },
        callback=challenge_cb,
        referer=portal_page_url,
    )
    token = str(challenge_data.get("challenge") or "")
    if challenge_data.get("error") != "ok" or not token:
        message = (
            srun_error_message(challenge_data)
            or "SRun 未返回 challenge 令牌"
        )
        return {
            "success": False,
            "code": challenge_data.get("ecode"),
            "message": message,
            "error": message,
            "user_name": account,
            "online_ip": client_ip,
        }
    if not client_ip and challenge_data.get("client_ip"):
        client_ip = str(challenge_data["client_ip"])

    print("[4/4] 提交 SRun 账号密码认证")
    n_value = int(portal_cfg.get("n", 200))
    auth_type = int(portal_cfg.get("type", 1))
    enc_ver = str(portal_cfg.get("enc_ver", "srun_bx1"))
    double_stack = int(portal_cfg.get("double_stack", 0))
    hmd5 = srun_hmac_md5(password, token)
    encoded_info = srun_encode_info(
        {
            "username": account,
            "password": password,
            "ip": client_ip,
            "acid": ac_id,
            "enc_ver": enc_ver,
        },
        token,
    )
    chksum_raw = (
        f"{token}{account}{token}{hmd5}{token}{ac_id}"
        f"{token}{client_ip}{token}{n_value}{token}{auth_type}"
        f"{token}{encoded_info}"
    )
    chksum = hashlib.sha1(chksum_raw.encode("utf-8")).hexdigest()

    auth_url = f"{portal_base}{portal_cfg['auth_api']}"
    auth_cb = f"cb_{int(time.time() * 1000)}"
    auth_data = request_srun_jsonp(
        session,
        url=auth_url,
        params={
            "callback": auth_cb,
            "action": "login",
            "username": account,
            "password": f"{{MD5}}{hmd5}",
            "os": str(portal_cfg.get("os_name", "Windows 10")),
            "name": str(portal_cfg.get("platform_name", "Windows")),
            "double_stack": double_stack,
            "chksum": chksum,
            "info": encoded_info,
            "ac_id": ac_id,
            "ip": client_ip,
            "n": n_value,
            "type": auth_type,
        },
        callback=auth_cb,
        referer=portal_page_url,
    )
    success = (
        auth_data.get("error") == "ok"
        or auth_data.get("res") == "ok"
    )
    message = srun_error_message(auth_data)
    if not success and str(auth_data.get("ecode") or "") == "E2808":
        message = (
            f"{message}（当前 ac_id={ac_id}；"
            "若您处于无线网或特定楼宇子网，请关闭代理后重试自动探测，"
            "或通过 --ac-id 指定实际 ac_id）"
        )
    verified_info: dict[str, Any] = {}
    if success:
        for _ in range(3):
            try:
                verified_info = get_portal_info(session, profile)
            except Exception:
                verified_info = {}
            if verified_info.get("error") == "ok":
                break
            time.sleep(0.5)
    return {
        "success": success,
        "code": 0 if success else auth_data.get("ecode"),
        "message": message or ("登录成功" if success else "登录失败"),
        "error": None if success else (message or "门户未确认登录"),
        "suc_msg": auth_data.get("suc_msg"),
        "user_name": str(verified_info.get("user_name") or account),
        "online_ip": str(
            verified_info.get("online_ip")
            or auth_data.get("online_ip")
            or auth_data.get("client_ip")
            or client_ip
        ),
    }


def get_sso_redirect(
    session: Session,
    profile: dict[str, Any],
) -> str:
    portal = profile["portal"]
    query = urllib.parse.urlencode(
        {
            "ac_id": portal["ac_id"],
            "theme": portal["theme"],
        }
    )
    page_url = (
        f"{profile['portal_base']}{portal['sso_page']}?{query}"
    )
    url = f"{profile['portal_base']}{portal['sso_api']}?{query}"
    response = session.request(
        url,
        headers={"Accept": "application/json", "Referer": page_url},
    )
    data = json.loads(response.body.decode("utf-8"))
    if not data.get("Redirect"):
        raise RuntimeError(
            "校园门户未返回统一认证地址："
            f"{data.get('message', '未知错误')}"
        )
    return data["Redirect"]


def get_qr_login_page(
    session: Session,
    profile: dict[str, Any],
) -> tuple[str, str, str]:
    sso_url = get_sso_redirect(session, profile)
    response = session.request(
        sso_url,
        headers={"Accept-Language": "zh-CN,zh;q=0.9"},
    )
    if response.status != 200:
        raise RuntimeError(f"统一认证页返回 HTTP {response.status}")
    page = response.body.decode("utf-8-sig", "replace")
    execution = read_hidden_input(
        page,
        profile["password"]["execution_field"],
    )
    try:
        lt = read_hidden_input(
            page,
            profile["password"]["login_ticket_field"],
        )
    except RuntimeError:
        lt = ""
    return sso_url, lt, execution


def create_initial_qr(
    session: Session,
    profile: dict[str, Any],
    sso_url: str,
) -> tuple[str, bytes]:
    token_url = (
        f"{profile['cas_base']}{profile['identity']['qr_token_path']}?"
        + urllib.parse.urlencode({"ts": int(time.time() * 1000)})
    )
    token_response = session.request(
        token_url,
        headers={
            "Accept": "text/plain, */*; q=0.01",
            "Referer": sso_url,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    uuid = token_response.body.decode("utf-8", "replace").strip()
    if token_response.status != 200 or not uuid:
        raise RuntimeError("统一认证未返回二维码令牌")
    code_url = (
        f"{profile['cas_base']}{profile['identity']['qr_image_path']}?"
        + urllib.parse.urlencode({"uuid": uuid})
    )
    code_response = session.request(
        code_url,
        headers={"Accept": "image/png,*/*", "Referer": sso_url},
    )
    if code_response.status != 200 or not code_response.body:
        raise RuntimeError("统一认证未返回二维码图片")
    return uuid, code_response.body


def wait_for_initial_qr(
    session: Session,
    profile: dict[str, Any],
    sso_url: str,
    uuid: str,
    timeout_seconds: int,
) -> str:
    deadline = time.monotonic() + timeout_seconds
    announced_scan = False
    last_status = ""
    while time.monotonic() < deadline:
        status_url = (
            f"{profile['cas_base']}{profile['identity']['qr_status_path']}?"
            + urllib.parse.urlencode(
                {
                    "ts": int(time.time() * 1000),
                    "uuid": uuid,
                }
            )
        )
        try:
            response = session.request(
                status_url,
                headers={
                    "Accept": "text/plain, */*; q=0.01",
                    "Referer": sso_url,
                    "X-Requested-With": "XMLHttpRequest",
                },
                timeout=10,
            )
            status = response.body.decode("utf-8", "replace").strip()
        except (OSError, urllib.error.URLError):
            time.sleep(1.5)
            continue
        if status != last_status:
            if status == "2" and not announced_scan:
                app_name = profile["qr"].get("app_name", "学校 APP")
                print(
                    f"\r二维码已扫描，请在 {app_name} 中确认登录……",
                    end="",
                    flush=True,
                )
                announced_scan = True
            last_status = status
        if status == "1":
            print("\r手机已确认登录。", flush=True)
            return "confirmed"
        if status == "3":
            return "expired"
        time.sleep(1.5)
    return "timeout"


def complete_initial_qr_login(
    session: Session,
    profile: dict[str, Any],
    *,
    sso_url: str,
    lt: str,
    execution: str,
    uuid: str,
) -> dict[str, Any]:
    services = urllib.parse.parse_qs(
        urllib.parse.urlsplit(sso_url).query
    ).get("service", [])
    if not services:
        raise RuntimeError("统一认证地址缺少 service 回调参数")
    service_url = services[0]
    action = (
        f"{profile['cas_base']}{profile['identity']['login_path']}?"
        + urllib.parse.urlencode(
            {"display": "qrLogin", "service": service_url}
        )
    )
    form = {
        "lt": lt,
        "uuid": uuid,
        "cllt": "qrLogin",
        "dllt": "generalLogin",
        "execution": execution,
        "_eventId": "submit",
        "rmShown": "1",
    }
    result, chain = session.follow(
        action,
        method="POST",
        data=form,
        headers={
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;"
                "q=0.9,*/*;q=0.8"
            ),
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": profile["cas_base"],
            "Referer": sso_url,
        },
    )
    print(
        "      "
        + " -> ".join(
            f"{status} {redact_url(url)}" for status, url in chain
        )
    )
    parsed = urllib.parse.urlsplit(result.url)
    if (
        parsed.path.endswith(profile["portal"]["sso_page"])
        and "ticket" in urllib.parse.parse_qs(parsed.query)
    ):
        return complete_portal(session, profile, result.url)
    if "/reAuthCheck/" in parsed.path:
        re_auth = read_json_from_script(
            result.body.decode("utf-8-sig", "replace"),
            "reAuthParams",
        )
        raise RuntimeError(
            "扫码身份验证已完成，但学校仍要求额外的 "
            f"{mfa_name(profile, str(re_auth.get('reAuthType')))}；"
            "请改用普通账号密码模式"
        )
    raise RuntimeError(
        "扫码后未取得 CAS 票据：" + visible_text(result.body)[:200]
    )


def login_with_qr(
    session: Session,
    profile: dict[str, Any],
    *,
    qr_image_path: Path | None,
    timeout_seconds: int,
    qr_style: str,
    qr_open: bool,
) -> dict[str, Any]:
    print(f"[1/3] 获取 {profile['portal_driver']} 统一认证入口")
    sso_url, lt, execution = get_qr_login_page(session, profile)
    print(f"      {redact_url(sso_url)}")

    for attempt in range(1, 4):
        print(f"[2/3] 获取扫码令牌（第 {attempt}/3 次）")
        uuid, image = create_initial_qr(session, profile, sso_url)
        saved_image_path = qr_image_path or (
            Path.cwd() / profile["qr"]["output_name"]
        )
        image_saved = False
        try:
            saved_image_path.parent.mkdir(parents=True, exist_ok=True)
            saved_image_path.write_bytes(image)
            try:
                saved_image_path.chmod(0o600)
            except OSError:
                pass
            image_saved = True
        except OSError as error:
            print(f"提示：无法保存二维码 PNG（{error}）")
        matrix = png_to_qr_matrix(image)
        effective_style = qr_style
        if effective_style == "auto":
            effective_style = "image" if os.name == "nt" else "dark"
        if effective_style == "ansi" and os.name == "nt":
            if not enable_windows_virtual_terminal():
                effective_style = "image"
        if effective_style == "ansi":
            print("\x1b[2J\x1b[H", end="")
        else:
            print()
        if effective_style == "image":
            if image_saved and (qr_open or os.name == "nt"):
                opened = open_image_file(saved_image_path)
                if opened:
                    print(
                        "已自动打开二维码图片，请使用 "
                        f"{profile['qr'].get('app_name', '学校 APP')} 扫描。"
                    )
                else:
                    print("无法自动打开图片，请手动打开下面的二维码文件：")
                print(f"二维码图片：{saved_image_path}")
            elif image_saved:
                print(
                    "请打开下面的二维码图片并使用 "
                    f"{profile['qr'].get('app_name', '学校 APP')} 扫描："
                )
                print(f"二维码图片：{saved_image_path}")
            else:
                print("二维码图片保存失败，改用终端方块显示。")
                effective_style = "dark"
        if effective_style != "image":
            print(
                "请使用 "
                f"{profile['qr'].get('app_name', '学校 APP')} "
                "扫描下面的二维码："
            )
            print(render_qr_terminal(matrix, style=effective_style))
            if image_saved:
                print(f"原始二维码图片：{saved_image_path}")
        print(
            f"等待手机确认，最长 {timeout_seconds} 秒。"
            "按 Ctrl+C 可取消。",
            flush=True,
        )
        status = wait_for_initial_qr(
            session,
            profile,
            sso_url,
            uuid,
            timeout_seconds,
        )
        if status == "confirmed":
            break
        if status == "timeout":
            raise RuntimeError("等待扫码确认超时")
        print("\n二维码已失效，正在刷新。")
    else:
        raise RuntimeError("连续三次二维码失效，登录未完成")

    print("[3/3] 回传 CAS 票据并完成校园网认证")
    return complete_initial_qr_login(
        session,
        profile,
        sso_url=sso_url,
        lt=lt,
        execution=execution,
        uuid=uuid,
    )


def send_mfa_code(
    session: Session,
    profile: dict[str, Any],
    re_auth: dict[str, Any],
) -> dict[str, Any]:
    account_type = str(re_auth.get("reAuthType", ""))
    code_type_name = mfa_code_field(profile, account_type)
    if not code_type_name:
        raise RuntimeError(
            f"当前二次认证类型为 {account_type}"
            f"（{mfa_name(profile, account_type)}），"
            "无法发送数字验证码"
        )
    response = session.request(
        f"{profile['cas_base']}{profile['identity']['mfa_code_path']}",
        method="POST",
        data={
            "userName": re_auth.get("reAuthUserId", ""),
            "authCodeTypeName": code_type_name,
        },
        headers={
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Content-Type": (
                "application/x-www-form-urlencoded; charset=UTF-8"
            ),
            "Origin": profile["cas_base"],
            "Referer": profile["cas_base"],
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    data = json.loads(response.body.decode("utf-8"))
    if data.get("res") not in {
        "success",
        "wechat_success",
        "cpdaily_success",
        "other_success",
    }:
        raise RuntimeError(
            "发送验证码失败："
            f"{data.get('returnMessage') or data.get('res') or '未知错误'}"
        )
    return data


def authenticate_password(
    session: Session,
    profile: dict[str, Any],
    username: str,
) -> tuple[str, Any]:
    print(f"[1/4] 获取 {profile['portal_driver']} 统一认证入口")
    sso_url = get_sso_redirect(session, profile)
    print(f"      {redact_url(sso_url)}")

    print("[2/4] 建立 CAS 会话并检查验证码策略")
    login_response = session.request(
        sso_url,
        headers={"Accept-Language": "zh-CN,zh;q=0.9"},
    )
    if login_response.status != 200:
        raise RuntimeError(
            f"统一认证页返回 HTTP {login_response.status}"
        )
    login_page = login_response.body.decode("utf-8-sig", "replace")
    password_config = profile["password"]
    salt = read_hidden_input(
        login_page,
        password_config["salt_field"],
    )
    execution = read_hidden_input(
        login_page,
        password_config["execution_field"],
    )
    try:
        lt = read_hidden_input(
            login_page,
            password_config["login_ticket_field"],
        )
    except RuntimeError:
        lt = ""

    captcha_url = (
        f"{profile['cas_base']}"
        f"{profile['identity']['cas_captcha_path']}?"
        + urllib.parse.urlencode({"username": username})
    )
    captcha_response = session.request(
        captcha_url,
        headers={
            "Accept": "application/json",
            "Referer": sso_url,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    captcha = json.loads(captcha_response.body.decode("utf-8"))
    if captcha.get("isNeed"):
        raise RuntimeError(
            "该账号当前要求滑块验证码；脚本不会绕过它，"
            "请先在浏览器完成一次登录。"
        )

    print("[3/4] 提交账号密码")
    password = read_secret(
        "统一身份认证密码（输入不回显）：",
        "CONNECTU_PASSWORD",
    )
    if not password:
        raise RuntimeError("密码为空")
    services = urllib.parse.parse_qs(
        urllib.parse.urlsplit(sso_url).query
    ).get("service", [])
    if not services:
        raise RuntimeError("统一认证地址缺少 service 回调参数")
    service_url = services[0]
    action = (
        f"{profile['cas_base']}{profile['identity']['login_path']}?"
        + urllib.parse.urlencode({"service": service_url})
    )
    form = {
        "username": username,
        "password": encrypt_password(password, salt),
        "captcha": "",
        "_eventId": "submit",
        "cllt": "userNameLogin",
        "dllt": "generalLogin",
        "lt": lt,
        "execution": execution,
    }
    result, chain = session.follow(
        action,
        method="POST",
        data=form,
        headers={
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;"
                "q=0.9,*/*;q=0.8"
            ),
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": profile["cas_base"],
            "Referer": sso_url,
        },
    )
    print(
        "      "
        + " -> ".join(
            f"{status} {redact_url(url)}" for status, url in chain
        )
    )
    if "/reAuthCheck/" in urllib.parse.urlsplit(result.url).path:
        page = result.body.decode("utf-8-sig", "replace")
        return "mfa", (read_json_from_script(page, "reAuthParams"), result.url)
    parsed = urllib.parse.urlsplit(result.url)
    if (
        parsed.path.endswith(profile["portal"]["sso_page"])
        and "ticket" in urllib.parse.parse_qs(parsed.query)
    ):
        return "ticket", result.url
    error = re.search(
        r'id="showErrorTip"[^>]*>([^<]+)<|'
        r'class="form-error[^"]*"[^>]*>([^<]+)<',
        page,
        re.IGNORECASE,
    ) if (page := result.body.decode("utf-8-sig", "replace")) else None
    message = (
        (error.group(1) or error.group(2))
        if error
        else visible_text(result.body)[:200]
    )
    raise RuntimeError(f"账号密码认证未完成：{message}")


def complete_portal(
    session: Session,
    profile: dict[str, Any],
    ticket_url: str,
) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(ticket_url)
    api_url = (
        f"{profile['portal_base']}{profile['portal']['sso_api']}?"
        + parsed.query
    )
    response = session.request(
        api_url,
        headers={"Accept": "application/json", "Referer": ticket_url},
    )
    return json.loads(response.body.decode("utf-8"))


def submit_mfa(
    session: Session,
    profile: dict[str, Any],
    *,
    username: str,
    re_auth: dict[str, Any],
    page_url: str,
    resend: bool,
    trust_device: bool,
) -> dict[str, Any]:
    account_type = str(re_auth.get("reAuthType", ""))
    dynamic_types = {
        str(value) for value in profile["mfa"].get("dynamic_types", [])
    }
    if account_type in dynamic_types and resend:
        sent = send_mfa_code(session, profile, re_auth)
        print(f"      已重发：{sent.get('returnMessage', '请查收验证码')}")

    print("[4/4] 输入二次认证验证码")
    code = read_secret(
        f"{mfa_name(profile, account_type)}"
        "（输入不回显）：",
        "CONNECTU_MFA_CODE",
    ).strip()
    if not code:
        raise RuntimeError("验证码为空")
    response = session.request(
        f"{profile['cas_base']}"
        f"{profile['identity']['reauth_submit_path']}",
        method="POST",
        data={
            "service": re_auth["service"],
            "reAuthType": account_type,
            "isMultifactor": str(
                re_auth.get("isMultifactor", "true")
            ).lower(),
            "password": "",
            "dynamicCode": code,
            "uuid": "",
            "answer1": "",
            "answer2": "",
            "otpCode": (
                code
                if account_type == str(profile["mfa"].get("otp_type", ""))
                else ""
            ),
            "skipTmpReAuth": "true" if trust_device else "false",
        },
        headers={
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Content-Type": (
                "application/x-www-form-urlencoded; charset=UTF-8"
            ),
            "Origin": profile["cas_base"],
            "Referer": page_url,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    result = json.loads(response.body.decode("utf-8"))
    if result.get("code") in {"reAuth_failed", "reAuth_unauthorized"}:
        raise RuntimeError(
            f"二次认证失败：{result.get('msg', result.get('code'))}"
        )

    login_url = (
        f"{profile['cas_base']}{profile['identity']['login_path']}?"
        + urllib.parse.urlencode({"service": re_auth["service"]})
    )
    login, chain = session.follow(
        login_url,
        headers={"Referer": page_url},
    )
    print(
        "      "
        + " -> ".join(
            f"{status} {redact_url(url)}" for status, url in chain
        )
    )
    parsed = urllib.parse.urlsplit(login.url)
    if (
        not parsed.path.endswith(profile["portal"]["sso_page"])
        or "ticket" not in urllib.parse.parse_qs(parsed.query)
    ):
        raise RuntimeError(
            "二次认证后未取得 CAS 票据："
            + visible_text(login.body)[:200]
        )
    return complete_portal(session, profile, login.url)


def get_portal_info(
    session: Session,
    profile: dict[str, Any],
) -> dict[str, Any]:
    callback = f"cb_{int(dt.datetime.now().timestamp() * 1000)}"
    url = (
        f"{profile['portal_base']}{profile['portal']['info_api']}?"
        + urllib.parse.urlencode({"callback": callback})
    )
    response = session.request(url)
    text = response.body.decode("utf-8", "replace").strip()
    if text.startswith("{"):
        return json.loads(text)
    start = text.find("(")
    end = text.rfind(")")
    if start >= 0 and end > start:
        return json.loads(text[start + 1 : end])
    raise RuntimeError("无法解析校园网在线状态")


def ruijie_encrypt_password(password: str, mac: str, modulus_hex: str) -> str:
    # The portal's JavaScript reverses UTF-16 code units and packs two per word.
    raw = (password + ">" + mac).encode("utf-16-le", errors="surrogatepass")
    units = [value for (value,) in struct.iter_unpack("<H", raw)][::-1]
    modulus = int(modulus_hex, 16)
    chunk_size = 2 * ((modulus.bit_length() + 15) // 16)
    units.extend([0] * (-len(units) % chunk_size))
    blocks = []
    for start in range(0, len(units), chunk_size):
        block = 0
        for offset in range(0, chunk_size, 2):
            lo, hi = units[start + offset:start + offset + 2]
            block |= (lo | hi << 8) << (8 * offset)
        blocks.append(format(pow(block, 65537, modulus), f"0{len(modulus_hex)}x"))
    return " ".join(blocks)


def ruijie_already_online(session: Session, base: str) -> bool:
    origin = urllib.parse.urlsplit(base)
    url = base.rstrip("/") + "/"
    try:
        for _ in range(3):
            response = session.request(url, timeout=3)
            path = urllib.parse.urlsplit(url).path
            if response.status == 200:
                return path.startswith("/eportal/") and path.endswith("/success.jsp")
            location = response.headers.get("Location")
            if response.status not in REDIRECT_CODES or not location:
                return False
            url = urllib.parse.urljoin(url, location)
            destination = urllib.parse.urlsplit(url)
            if (destination.scheme, destination.netloc) != (origin.scheme, origin.netloc):
                return False
    except (OSError, ValueError):
        pass
    return False


def authenticate_ruijie(session: Session, profile: dict[str, Any], username: str) -> dict[str, Any]:
    base = profile["portal_base"].rstrip("/")
    entry = read_secret(
        "粘贴本机浏览器当前的校园网登录页完整地址（输入隐藏），然后按回车：",
        "CONNECTU_PORTAL_URL",
    ).strip()
    url = urllib.parse.urlsplit(entry)
    origin = urllib.parse.urlsplit(base)
    if (url.scheme, url.netloc, url.path) != (origin.scheme, origin.netloc, "/eportal/index.jsp"):
        raise RuntimeError(f"需要来自 {base}/eportal/index.jsp 的登录页地址")
    fields = urllib.parse.parse_qs(url.query)
    mac = fields.get("mac", [""])[0]
    if not mac or not fields.get("wlanuserip"):
        raise RuntimeError("请复制当前设备登录页地址，包括问号后的完整参数")
    settings = profile["ruijie"]
    services = list(settings["services"].items())
    print("请选择与你在校园网登录页上使用的相同服务：")
    for index, (name, _) in enumerate(services, 1):
        print(f"  [{index}] {name}")
    choice = input("服务编号：").strip()
    if choice not in {str(i) for i in range(1, len(services) + 1)}:
        raise RuntimeError("无效的服务编号")
    password = read_secret("校园网密码（输入隐藏，完成后按回车）：", "CONNECTU_PASSWORD")
    response = session.request(
        base + "/eportal/InterFace.do?method=login",
        method="POST",
        data={
            "userId": username,
            "password": ruijie_encrypt_password(password, mac, settings["rsa_modulus"]),
            "service": urllib.parse.quote(services[int(choice) - 1][1], safe=""),
            "queryString": url.query,
            "operatorPwd": "", "operatorUserId": "", "validcode": "",
            "passwordEncrypt": "true",
        },
    )
    if response.status != 200:
        raise RuntimeError(f"门户返回 HTTP {response.status}，请在浏览器查看登录状态")
    try:
        encoding = response.headers.get_content_charset() or "utf-8-sig"
        reply = json.loads(response.body.decode(encoding))
    except (LookupError, UnicodeError, ValueError):
        raise RuntimeError("门户未返回有效的登录结果，请在浏览器查看登录状态") from None
    if not isinstance(reply, dict) or "result" not in reply:
        raise RuntimeError("门户响应缺少登录结果")
    success = reply["result"] == "success"
    return {"success": success, "message": reply.get("message") or ""}


def print_result(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
) -> None:
    if profile["portal_driver"] == "ruijie":
        print("锐捷门户返回成功（本次请求前的在线状态未知）" if result["success"] else "锐捷门户返回失败")
        if result["message"]:
            print("门户提示：" + str(result["message"]))
        return
    print(f"{profile['portal_driver']} 认证结果：")
    print(
        json.dumps(
            {
                "code": result.get("code"),
                "message": result.get("message"),
                "error": result.get("error"),
                "suc_msg": result.get("suc_msg"),
                "success": result.get("success"),
                "user_name": result.get("user_name"),
                "online_ip": result.get("online_ip"),
                "redirect": (
                    redact_url(result["Redirect"])
                    if result.get("Redirect")
                    else None
                ),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    if profile["portal_driver"] == "drcom":
        return
    try:
        info = get_portal_info(session, profile)
        print(
            json.dumps(
                {
                    "user_name": info.get("user_name"),
                    "online_ip": info.get("online_ip"),
                    "products_name": info.get("products_name"),
                    "online_device_total": info.get(
                        "online_device_total"
                    ),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    except Exception:
        pass


def portal_result_succeeded(result: dict[str, Any]) -> bool:
    if "success" in result:
        return bool(result["success"])
    if result.get("error"):
        return False
    message = str(result.get("message", "")).lower()
    return (
        result.get("code") == 0
        or "success" in message
        or "welcome" in message
        or "already_online" in message
    )


def ping_host(host: str, timeout_seconds: int) -> bool:
    ping_command = shutil.which("ping")
    if not ping_command:
        raise RuntimeError("系统中找不到 ping 命令")
    if os.name == "nt":
        command = [
            ping_command,
            "-n",
            "1",
            "-w",
            str(timeout_seconds * 1000),
            host,
        ]
    elif sys.platform == "darwin":
        command = [
            ping_command,
            "-c",
            "1",
            "-W",
            str(timeout_seconds * 1000),
            host,
        ]
    else:
        command = [
            ping_command,
            "-c",
            "1",
            "-W",
            str(timeout_seconds),
            host,
        ]
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds + 2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def run_connectivity_checks(
    profile: dict[str, Any],
    *,
    host_override: list[str] | None = None,
) -> bool:
    settings = profile.get("connectivity", {})
    if host_override is None and not settings.get("enabled", True):
        print("\n公网连通性检测：已按配置禁用。")
        return True
    hosts = host_override or settings.get("hosts") or list(DEFAULT_PING_HOSTS)
    timeout_seconds = int(settings.get("timeout_seconds", 3))
    print("\n公网连通性检测：")
    results: list[tuple[str, bool]] = []
    for host in hosts:
        success = ping_host(str(host), timeout_seconds)
        results.append((str(host), success))
        print(f"  [{'成功' if success else '失败'}] {host}")
    successful = sum(1 for _, success in results if success)
    overall = successful > 0
    print(
        f"结果：{successful}/{len(results)} 个目标可连通；"
        f"总体{'成功' if overall else '失败'}"
    )
    return overall


def finalize_login(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
    *,
    skip_ping: bool,
    ping_hosts: list[str] | None,
) -> int:
    print_result(session, profile, result)
    if not portal_result_succeeded(result):
        return 1
    if skip_ping:
        print("\n公网连通性检测：已跳过。")
        return 0
    return 0 if run_connectivity_checks(
        profile,
        host_override=ping_hosts,
    ) else 2


def parse_arguments(
    argv: list[str] | None = None,
) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="轻量校园网认证客户端（SRun/CAS、SRun 本地、Dr.COM、锐捷 ePortal）",
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--school",
        default=os.environ.get("CONNECTU_SCHOOL", ""),
        help="学校配置 ID；只有一个配置时可省略",
    )
    parser.add_argument(
        "--schools-dir",
        type=Path,
        default=DEFAULT_SCHOOLS_DIR,
        help="学校配置目录",
    )
    parser.add_argument(
        "--list-schools",
        action="store_true",
        help="列出可用的学校配置",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="只校验学校配置，不执行登录",
    )
    parser.add_argument(
        "username",
        nargs="?",
        default=os.environ.get("CONNECTU_USERNAME", ""),
        help="统一身份认证账号；省略时会交互输入",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="跳过 HTTPS 证书校验（仅用于证书链异常的受控环境）",
    )
    parser.add_argument(
        "--qr",
        action="store_true",
        help="使用学校 APP 扫码登录，不输入账号和密码",
    )
    parser.add_argument(
        "--qr-image",
        type=Path,
        help="同时把二维码 PNG 保存到指定路径",
    )
    parser.add_argument(
        "--qr-timeout",
        type=int,
        default=None,
        help="每个二维码的等待秒数，默认读取学校配置",
    )
    parser.add_argument(
        "--qr-style",
        choices=["auto", "dark", "light", "ansi", "image"],
        default="auto",
        help=(
            "二维码显示方式：auto 在 Windows 打开图片、"
            "其他系统显示深色方块；也可选 dark/light/ansi/image"
        ),
    )
    parser.add_argument(
        "--qr-open",
        action="store_true",
        help="打开保存的二维码 PNG；Windows 的 auto 模式会自动打开",
    )
    parser.add_argument(
        "--trust-device",
        action="store_true",
        help="二次认证时向学校提交“信任此设备”",
    )
    parser.add_argument(
        "--resend",
        action="store_true",
        help="重新发送二次认证验证码",
    )
    parser.add_argument(
        "--no-ping",
        action="store_true",
        help="认证成功后跳过公网连通性检测",
    )
    parser.add_argument(
        "--ping-host",
        action="append",
        dest="ping_hosts",
        metavar="HOST",
        help="指定连通性检测目标，可重复使用并覆盖配置中的地址",
    )
    parser.add_argument(
        "--ac-id",
        default=os.environ.get("CONNECTU_AC_ID", ""),
        help="手动指定 SRun 认证 ac_id（覆盖配置与自动探测）",
    )
    args = parser.parse_args(argv)
    if args.qr_timeout is not None and args.qr_timeout < 30:
        parser.error("--qr-timeout 不能小于 30 秒")
    if args.ping_hosts:
        invalid = [
            host
            for host in args.ping_hosts
            if not PING_HOST_PATTERN.fullmatch(host)
        ]
        if invalid:
            parser.error(
                "无效的 --ping-host：" + ", ".join(invalid)
            )
    return args


def main() -> int:
    print("\n".join(TITLE_LINES))
    print()
    raw_arguments = sys.argv[1:]
    parse_arguments_input = raw_arguments
    if raw_arguments == ["help"]:
        parse_arguments_input = ["--help"]
    args = parse_arguments(parse_arguments_input)
    schools_dir = args.schools_dir.resolve()
    if args.list_schools:
        profiles = list_school_profiles(schools_dir)
        if not profiles:
            raise RuntimeError(f"{schools_dir} 中没有学校配置")
        print("可用学校：")
        print_school_list(profiles, show_path=True)
        return 0

    profiles = list_school_profiles(schools_dir)
    if not profiles:
        raise RuntimeError(f"{schools_dir} 中没有学校配置")
    if not raw_arguments:
        selected_school = prompt_school_choice(profiles)
    elif args.school:
        selected_school = args.school
    elif len(profiles) == 1:
        selected_school = profiles[0][0]
    elif sys.stdin.isatty():
        selected_school = prompt_school_choice(profiles)
    else:
        raise RuntimeError(
            "存在多个学校配置，请通过 --school 指定学校"
        )
    profile = load_school_profile(selected_school, schools_dir)
    if args.check_config:
        print(f"配置有效：{profile['_path']}")
        print(f"学校：{profile['id']} - {profile['name']}")
        print(
            f"驱动：{profile['portal_driver']} + "
            f"{profile['identity_driver']}"
        )
        if profile["portal_driver"] == "srun":
            if profile["identity_driver"] == "cas":
                print(
                    "扫码登录："
                    + ("启用" if profile["qr"].get("enabled") else "未启用")
                )
            else:
                print("认证模式：SRun 本地认证（challenge + xEncode）")
        elif profile["portal_driver"] == "ruijie":
            print("可选服务：" + "、".join(profile["ruijie"]["services"]))
        else:
            print(
                "Dr.COM 变体："
                f"{profile['drcom'].get('variant', 'unknown')}"
            )
        connectivity = profile.get("connectivity", {})
        print(
            "公网连通性检测："
            + (
                ", ".join(
                    str(host)
                    for host in connectivity.get(
                        "hosts",
                        DEFAULT_PING_HOSTS,
                    )
                )
                if connectivity.get("enabled", True)
                else "未启用"
            )
        )
        return 0

    if args.qr:
        if (
            profile["portal_driver"] != "srun"
            or profile["identity_driver"] != "cas"
        ):
            raise RuntimeError("当前配置不支持二维码扫码登录")
        if not profile["qr"].get("enabled", False):
            raise RuntimeError(f"{profile['name']} 未启用扫码登录")
        session = Session(insecure=args.insecure)
        result = login_with_qr(
            session,
            profile,
            qr_image_path=args.qr_image,
            timeout_seconds=(
                args.qr_timeout
                if args.qr_timeout is not None
                else int(profile["qr"].get("default_timeout", 150))
            ),
            qr_style=args.qr_style,
            qr_open=args.qr_open,
        )
        return finalize_login(
            session,
            profile,
            result,
            skip_ping=args.no_ping,
            ping_hosts=args.ping_hosts,
        )

    session = Session(insecure=args.insecure)
    if profile["portal_driver"] == "ruijie" and ruijie_already_online(session, profile["portal_base"]):
        print("门户显示本机已经在线，本次跳过账号密码认证。")
        if args.no_ping:
            return 0
        return 0 if run_connectivity_checks(profile, host_override=args.ping_hosts) else 2
    username = args.username.strip()
    if not username:
        if not sys.stdin.isatty():
            raise RuntimeError(
                "当前不是交互终端，请通过 "
                "CONNECTU_USERNAME 提供账号"
            )
        prompt_label = (
            "校园网账号："
            if profile["identity_driver"] == "local"
            else "统一身份认证账号："
        )
        username = input(prompt_label).strip()
    if not username:
        raise RuntimeError("账号为空")
    if profile["portal_driver"] in {"drcom", "ruijie"}:
        login = authenticate_ruijie if profile["portal_driver"] == "ruijie" else authenticate_drcom
        result = login(session, profile, username)
        return finalize_login(
            session,
            profile,
            result,
            skip_ping=args.no_ping,
            ping_hosts=args.ping_hosts,
        )
    if (
        profile["portal_driver"] == "srun"
        and profile["identity_driver"] == "local"
    ):
        result = authenticate_srun_local(
            session,
            profile,
            username,
            ac_id_override=args.ac_id.strip() or None,
        )
        return finalize_login(
            session,
            profile,
            result,
            skip_ping=args.no_ping,
            ping_hosts=args.ping_hosts,
        )
    kind, value = authenticate_password(session, profile, username)
    if kind == "ticket":
        result = complete_portal(session, profile, value)
        return finalize_login(
            session,
            profile,
            result,
            skip_ping=args.no_ping,
            ping_hosts=args.ping_hosts,
        )
    re_auth, page_url = value
    account_type = str(re_auth.get("reAuthType", ""))
    dynamic_types = {
        str(item) for item in profile["mfa"].get("dynamic_types", [])
    }
    otp_type = str(profile["mfa"].get("otp_type", ""))
    if account_type in dynamic_types:
        sent = send_mfa_code(session, profile, re_auth)
        print(
            f"      已发送 {mfa_name(profile, account_type)}："
            f"{sent.get('returnMessage', '请查收')}"
        )
    elif account_type == otp_type:
        print("      当前为安全令牌 OTP，请从令牌读取 6 位数字")
    else:
        raise RuntimeError(
            f"当前二次认证类型 {account_type}"
            f"（{mfa_name(profile, account_type)}）"
            "不支持本脚本的数字验证码流程"
        )

    result = submit_mfa(
        session,
        profile,
        username=username,
        re_auth=re_auth,
        page_url=page_url,
        resend=args.resend,
        trust_device=args.trust_device,
    )
    return finalize_login(
        session,
        profile,
        result,
        skip_ping=args.no_ping,
        ping_hosts=args.ping_hosts,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        raise SystemExit(130)
    except Exception as error:
        print(f"失败：{error}", file=sys.stderr)
        raise SystemExit(1)
