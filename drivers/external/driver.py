"""External-program integration boundary for non-HTTP authentication."""

from __future__ import annotations


def bind_core(core) -> None:
    """Expose shared core helpers to this protocol implementation."""
    for name, value in vars(core).items():
        if not name.startswith("__") and name not in globals():
            globals()[name] = value


def validate(profile: dict[str, Any], label: str) -> None:
    if profile.get("requires_external") is not True:
        raise RuntimeError(f"{label} 的外部驱动必须设置 requires_external = true")
    external = profile.get("external")
    if not isinstance(external, dict):
        raise RuntimeError(f"{label} 缺少 [external] 配置")
    program = external.get("program")
    if not isinstance(program, str) or not program.strip():
        raise RuntimeError(f"{label} 的 external.program 必须是非空字符串")
    protocol = external.get("protocol")
    if not isinstance(protocol, str) or not protocol.strip():
        raise RuntimeError(f"{label} 的 external.protocol 必须是非空字符串")


def describe(profile: dict[str, Any]) -> list[str]:
    external = profile["external"]
    return [
        f"外部程序：{external['program']}",
        f"外部协议：{external['protocol']}",
    ]


def needs_username(profile: dict[str, Any], options: dict[str, Any]) -> bool:
    del profile
    return not bool(options.get("no_username"))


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


def build_request(request: DriverRequest) -> dict[str, Any]:
    external = request.profile["external"]
    return {
        "schema": 1,
        "school_id": request.profile["id"],
        "school_name": request.profile["name"],
        "protocol": external["protocol"],
        "program": external["program"],
        "arguments": list(external.get("arguments", [])),
        "username": request.username,
        "options": dict(request.options),
    }


def login(request: DriverRequest) -> dict[str, Any]:
    payload = build_request(request)
    raise RuntimeError(
        "该学校需要外部认证支持，但当前发布版尚未安装二级执行器。"
        f" 已构造请求：{json.dumps(payload, ensure_ascii=False)}"
    )


def report_result(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
) -> None:
    del session, profile
    print(json.dumps(result, ensure_ascii=False, indent=2))
