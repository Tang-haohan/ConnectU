"""ConnectU srun protocol driver."""

from __future__ import annotations


def bind_core(core) -> None:
    """Expose shared core helpers to this protocol implementation."""
    for name, value in vars(core).items():
        if not name.startswith("__") and name not in globals():
            globals()[name] = value


AES_ALPHABET = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"


QR_STANDARD_SIZES = set(range(21, 178, 4))


QR_FG_WHITE = "\x1b[38;2;255;255;255m"


QR_FG_BLACK = "\x1b[38;2;0;0;0m"


QR_BG_WHITE = "\x1b[48;2;255;255;255m"


QR_BG_BLACK = "\x1b[48;2;0;0;0m"


ANSI_RESET = "\x1b[0m"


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


def validate(profile: dict[str, Any], label: str) -> None:
    if profile.get("requires_external", False):
        raise RuntimeError(
            f"{label} 的 SRun 驱动不支持 requires_external = true"
        )
    identity_driver = profile["identity_driver"]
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
        missing = [name for name, value in required_values.items() if not value]
        if missing:
            raise RuntimeError(f"{label} 缺少配置项：{', '.join(missing)}")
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
        return
    if identity_driver != "local":
        raise RuntimeError(
            f'{label} 的 SRun 配置必须使用 identity_driver="cas" 或 "local"'
        )
    parsed_base = urllib.parse.urlsplit(str(profile["portal_base"]))
    if parsed_base.scheme not in {"http", "https"} or not parsed_base.hostname:
        raise RuntimeError(f"{label} 的 portal_base 不是有效 HTTP URL")
    portal = profile.get("portal")
    if not isinstance(portal, dict):
        raise RuntimeError(f"{label} 缺少 [portal] 配置")
    required_values = {
        "portal.ac_id": portal.get("ac_id"),
        "portal.challenge_api": portal.get("challenge_api"),
        "portal.auth_api": portal.get("auth_api"),
        "portal.info_api": portal.get("info_api"),
    }
    missing = [name for name, value in required_values.items() if not value]
    if missing:
        raise RuntimeError(f"{label} 缺少配置项：{', '.join(missing)}")
    for int_key in ("n", "type", "double_stack"):
        if int_key in portal:
            value = portal[int_key]
            if not isinstance(value, int) or isinstance(value, bool):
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


def describe(profile: dict[str, Any]) -> list[str]:
    if profile["identity_driver"] == "cas":
        return [
            "扫码登录："
            + ("启用" if profile["qr"].get("enabled") else "未启用")
        ]
    return ["认证模式：SRun 本地认证（challenge + xEncode）"]


def needs_username(profile: dict[str, Any], options: dict[str, Any]) -> bool:
    return not (
        profile["identity_driver"] == "cas"
        and bool(options.get("qr"))
    )


def supports_qr(profile: dict[str, Any], options: dict[str, Any]) -> bool:
    del options
    return profile["identity_driver"] == "cas"


def precheck(
    session: Session,
    profile: dict[str, Any],
    options: dict[str, Any],
) -> dict[str, Any] | None:
    del session, profile, options
    return None


def login(request: DriverRequest) -> dict[str, Any]:
    profile = request.profile
    options = request.options
    if profile["identity_driver"] == "cas" and options.get("qr"):
        if not profile["qr"].get("enabled", False):
            raise RuntimeError(f"{profile['name']} 未启用扫码登录")
        return login_with_qr(
            request.session,
            profile,
            qr_image_path=options.get("qr_image"),
            timeout_seconds=(
                options["qr_timeout"]
                if options.get("qr_timeout") is not None
                else int(profile["qr"].get("default_timeout", 150))
            ),
            qr_style=options.get("qr_style", "auto"),
            qr_open=bool(options.get("qr_open")),
        )
    if profile["identity_driver"] == "local":
        return authenticate_srun_local(
            request.session,
            profile,
            request.username,
            ac_id_override=str(options.get("ac_id") or "").strip() or None,
        )
    kind, value = authenticate_password(
        request.session,
        profile,
        request.username,
    )
    if kind == "ticket":
        return complete_portal(request.session, profile, value)
    re_auth, page_url = value
    account_type = str(re_auth.get("reAuthType", ""))
    dynamic_types = {
        str(item) for item in profile["mfa"].get("dynamic_types", [])
    }
    otp_type = str(profile["mfa"].get("otp_type", ""))
    if account_type in dynamic_types:
        sent = send_mfa_code(request.session, profile, re_auth)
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
    return submit_mfa(
        request.session,
        profile,
        username=request.username,
        re_auth=re_auth,
        page_url=page_url,
        resend=bool(options.get("resend")),
        trust_device=bool(options.get("trust_device")),
    )


def report_result(
    session: Session,
    profile: dict[str, Any],
    result: dict[str, Any],
) -> None:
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
    try:
        info = get_portal_info(session, profile)
        print(
            json.dumps(
                {
                    "user_name": info.get("user_name"),
                    "online_ip": info.get("online_ip"),
                    "products_name": info.get("products_name"),
                    "online_device_total": info.get("online_device_total"),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    except Exception:
        pass
