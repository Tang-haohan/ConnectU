"""ConnectU ruijie protocol driver."""

from __future__ import annotations


def bind_core(core) -> None:
    """Expose shared core helpers to this protocol implementation."""
    for name, value in vars(core).items():
        if not name.startswith("__") and name not in globals():
            globals()[name] = value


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


def validate(profile: dict[str, Any], label: str) -> None:
    if profile.get("requires_external", False):
        raise RuntimeError(
            f"{label} 的锐捷 ePortal 驱动不支持 requires_external = true"
        )
    settings = profile.get("ruijie", {})
    if profile["identity_driver"] != "local" or not isinstance(settings, dict):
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
        base.scheme not in {"http", "https"}
        or not base.hostname
        or base.username is not None
        or base.path.strip("/")
        or base.query
        or base.fragment
    ):
        raise RuntimeError(f"{label} 的 portal_base 必须是门户站点根地址")


def describe(profile: dict[str, Any]) -> list[str]:
    return ["可选服务：" + "、".join(profile["ruijie"]["services"])]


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
    del options
    if ruijie_already_online(session, profile["portal_base"]):
        return {
            "success": True,
            "already_online": True,
            "message": "门户显示本机已经在线，本次跳过账号密码认证。",
        }
    return None


def login(request: DriverRequest) -> dict[str, Any]:
    return authenticate_ruijie(
        request.session,
        request.profile,
        request.username,
    )


def report_result(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
) -> None:
    del session, profile
    print(
        "锐捷门户返回成功（本次请求前的在线状态未知）"
        if result.get("success")
        else "锐捷门户返回失败"
    )
    if result.get("message"):
        print("门户提示：" + str(result["message"]))
