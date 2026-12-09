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
import importlib.util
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
DEFAULT_PING_HOSTS = ("www.bing.com", "114.114.114.114", "223.5.5.5")
PING_HOST_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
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
DRIVERS_DIR = PROJECT_DIR / "drivers"
DRIVER_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_DRIVER_CACHE: dict[str, Any] = {}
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


@dataclass
class DriverRequest:
    """Runtime values collected by the core and passed to a protocol driver."""

    session: Session
    profile: dict[str, Any]
    username: str
    options: dict[str, Any]


def load_driver(name: str):
    normalized = str(name).strip().lower()
    if not DRIVER_NAME_PATTERN.fullmatch(normalized):
        raise RuntimeError(f"无效的驱动名称：{name}")
    cached = _DRIVER_CACHE.get(normalized)
    if cached is not None:
        return cached
    path = DRIVERS_DIR / normalized / "driver.py"
    if not path.is_file():
        available = ", ".join(
            sorted(
                item.parent.name
                for item in DRIVERS_DIR.glob("*/driver.py")
            )
        )
        suffix = f"；可用驱动：{available}" if available else ""
        raise RuntimeError(f"找不到协议驱动 {normalized}{suffix}")
    module_name = f"connectu_driver_{normalized}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载协议驱动：{path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    binder = getattr(module, "bind_core", None)
    if callable(binder):
        binder(sys.modules[__name__])
    _DRIVER_CACHE[normalized] = module
    return module


def driver_for_profile(profile: dict[str, Any]):
    return load_driver(str(profile["portal_driver"]))


def list_school_profiles(
    schools_dir: Path = DEFAULT_SCHOOLS_DIR,
) -> list[tuple[str, str, Path]]:
    schools: list[tuple[str, str, Path]] = []
    if not schools_dir.is_dir():
        return schools
    paths = list(schools_dir.glob("*.toml"))
    paths.extend(schools_dir.glob("*/config.toml"))
    for path in sorted(paths):
        if not path.is_file():
            continue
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
    path = schools_dir / school_id / "config.toml"
    if not schools_dir.is_dir():
        raise RuntimeError(f"学校配置目录不存在：{schools_dir}")
    candidates: list[Path] = []
    for item in sorted(schools_dir.iterdir()):
        if item.is_dir():
            config = item / "config.toml"
            if (
                config.is_file()
                and item.name.casefold() == school_id.casefold()
            ):
                candidates.append(config)
        elif (
            item.is_file()
            and item.suffix.casefold() == ".toml"
            and item.stem.casefold() == school_id.casefold()
        ):
            candidates.append(item)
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
    if (
        expected_id
        and str(profile.get("id", "")).casefold()
        != expected_id.casefold()
    ):
        raise RuntimeError(f"{label} 的 id 必须与文件名一致")
    for key in ("id", "portal_driver", "identity_driver"):
        if not profile.get(key):
            raise RuntimeError(f"{label} 缺少 {key}")
    portal_driver = str(profile["portal_driver"]).lower()
    identity_driver = str(profile["identity_driver"]).lower()
    profile["portal_driver"] = portal_driver
    profile["identity_driver"] = identity_driver
    requires_external = profile.get("requires_external", False)
    if not isinstance(requires_external, bool):
        raise RuntimeError(f"{label} 的 requires_external 必须是布尔值")
    if not requires_external or portal_driver != "external":
        if not profile.get("portal_base"):
            raise RuntimeError(f"{label} 缺少 portal_base")
    if requires_external:
        external = profile.get("external")
        if not isinstance(external, dict):
            raise RuntimeError(
                f"{label} 声明需要外部支持，但缺少 [external] 配置"
            )
        program = external.get("program")
        if not isinstance(program, str) or not program.strip():
            raise RuntimeError(f"{label} 的 external.program 必须是非空字符串")
        arguments = external.get("arguments", [])
        if not isinstance(arguments, list) or not all(
            isinstance(item, str) for item in arguments
        ):
            raise RuntimeError(f"{label} 的 external.arguments 必须是字符串数组")
    driver = load_driver(portal_driver)
    validator = getattr(driver, "validate", None)
    if not callable(validator):
        raise RuntimeError(f"驱动 {portal_driver} 缺少 validate 接口")
    validator(profile, label)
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


def _driver_call(
    driver_name: str,
    function_name: str,
    *args: Any,
    **kwargs: Any,
) -> Any:
    driver = load_driver(driver_name)
    function = getattr(driver, function_name, None)
    if not callable(function):
        raise RuntimeError(
            f"驱动 {driver_name} 缺少接口 {function_name}"
        )
    return function(*args, **kwargs)


def authenticate_srun_local(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "authenticate_srun_local", *args, **kwargs)


def authenticate_drcom(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("drcom", "authenticate_drcom", *args, **kwargs)


def get_sso_redirect(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "get_sso_redirect", *args, **kwargs)


def read_hidden_input(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "read_hidden_input", *args, **kwargs)


def get_portal_info(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "get_portal_info", *args, **kwargs)


def authenticate_password(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "authenticate_password", *args, **kwargs)


def complete_portal(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "complete_portal", *args, **kwargs)


def send_mfa_code(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "send_mfa_code", *args, **kwargs)


def submit_mfa(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "submit_mfa", *args, **kwargs)


def login_with_qr(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("srun", "login_with_qr", *args, **kwargs)


def ruijie_already_online(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("ruijie", "ruijie_already_online", *args, **kwargs)


def authenticate_ruijie(*args: Any, **kwargs: Any) -> Any:
    return _driver_call("ruijie", "authenticate_ruijie", *args, **kwargs)


def print_result(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
) -> None:
    driver = driver_for_profile(profile)
    reporter = getattr(driver, "report_result", None)
    if not callable(reporter):
        raise RuntimeError(
            f"驱动 {profile['portal_driver']} 缺少 report_result 接口"
        )
    reporter(session, profile, result)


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
    driver = driver_for_profile(profile)
    if args.check_config:
        print(f"配置有效：{profile['_path']}")
        print(f"学校：{profile['id']} - {profile['name']}")
        print(
            f"驱动：{profile['portal_driver']} + "
            f"{profile['identity_driver']}"
        )
        describer = getattr(driver, "describe", None)
        if not callable(describer):
            raise RuntimeError(
                f"驱动 {profile['portal_driver']} 缺少 describe 接口"
            )
        for line in describer(profile):
            print(line)
        if profile.get("requires_external", False):
            external = profile["external"]
            print(
                f"外部支持：{external['program']} "
                f"({external['protocol']})"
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

    options = {
        "qr": args.qr,
        "qr_image": str(args.qr_image) if args.qr_image else None,
        "qr_timeout": args.qr_timeout,
        "qr_style": args.qr_style,
        "qr_open": args.qr_open,
        "ac_id": args.ac_id,
        "resend": args.resend,
        "trust_device": args.trust_device,
        "no_ping": args.no_ping,
        "insecure": args.insecure,
    }
    supports_qr = getattr(driver, "supports_qr", None)
    if args.qr and (
        not callable(supports_qr) or not supports_qr(profile, options)
    ):
        raise RuntimeError("当前配置不支持二维码扫码登录")
    session = Session(insecure=args.insecure)

    precheck = getattr(driver, "precheck", None)
    pre_result = (
        precheck(session, profile, options)
        if callable(precheck)
        else None
    )
    if pre_result is not None:
        print(pre_result.get("message", "认证前检查已完成。"))
        if args.no_ping:
            return 0
        return (
            0
            if run_connectivity_checks(
                profile,
                host_override=args.ping_hosts,
            )
            else 2
        )

    needs_username = getattr(driver, "needs_username", None)
    requires_username = (
        needs_username(profile, options)
        if callable(needs_username)
        else True
    )
    username = args.username.strip()
    if requires_username and not username:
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
    if requires_username and not username:
        raise RuntimeError("账号为空")

    login = getattr(driver, "login", None)
    if not callable(login):
        raise RuntimeError(
            f"驱动 {profile['portal_driver']} 缺少 login 接口"
        )
    result = login(
        DriverRequest(
            session=session,
            profile=profile,
            username=username,
            options=options,
        )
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
