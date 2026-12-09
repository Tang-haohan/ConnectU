"""ConnectU drcom protocol driver."""

from __future__ import annotations


def bind_core(core) -> None:
    """Expose shared core helpers to this protocol implementation."""
    for name, value in vars(core).items():
        if not name.startswith("__") and name not in globals():
            globals()[name] = value


DRCOM_VARIANTS = {"legacy", "eportal", "v1"}


DRCOM_V1_CONTENT_TYPES = {"urlencoded", "json"}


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


def validate(profile: dict[str, Any], label: str) -> None:
    if profile.get("requires_external", False):
        raise RuntimeError(
            f"{label} 的 Dr.COM 驱动不支持 requires_external = true"
        )
    if profile["identity_driver"] != "local":
        raise RuntimeError(
            f'{label} 的 Dr.COM 配置必须使用 identity_driver="local"'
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
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise RuntimeError(f"{label} 的 drcom.{key} 不是有效 HTTP URL")
    password_mode = str(drcom.get("password_mode", "plain"))
    if password_mode not in {"plain", "base64"}:
        raise RuntimeError(
            f"{label} 不支持 drcom.password_mode={password_mode}"
        )
    extra_login = drcom.get("extra_login", {})
    if not isinstance(extra_login, dict):
        raise RuntimeError(f"{label} 的 drcom.extra_login 必须是键值表")
    extra_status = drcom.get("extra_status", {})
    if not isinstance(extra_status, dict):
        raise RuntimeError(f"{label} 的 drcom.extra_status 必须是键值表")
    if variant == "v1":
        content_type = str(drcom.get("content_type", "urlencoded")).lower()
        if content_type not in DRCOM_V1_CONTENT_TYPES:
            raise RuntimeError(
                f"{label} 不支持 drcom.content_type={content_type}"
            )
        domain = drcom.get("domain", "default")
        if not isinstance(domain, str) or not domain.strip():
            raise RuntimeError(f"{label} 的 drcom.domain 必须是非空字符串")


def describe(profile: dict[str, Any]) -> list[str]:
    return [
        "Dr.COM 变体："
        + str(profile.get("drcom", {}).get("variant", "unknown"))
    ]


def needs_username(profile: dict[str, Any], options: dict[str, Any]) -> bool:
    del profile, options
    return True


def supports_qr(profile: dict[str, Any], options: dict[str, Any]) -> bool:
    del profile, options
    return False


def precheck(
    session: Session,
    profile: dict[str, Any],
    options: dict[str, Any],
) -> dict[str, Any] | None:
    del session, profile, options
    return None


def login(request: DriverRequest) -> dict[str, Any]:
    return authenticate_drcom(
        request.session,
        request.profile,
        request.username,
    )


def report_result(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
) -> None:
    del session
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
