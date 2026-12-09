# 手动添加学校配置

当前核心实现以下认证组合：

- 门户：SRun + 统一认证：CAS（密码格式 `aes-cbc-prefix64`）
- 门户：SRun 本地认证（`/cgi-bin/get_challenge` + `/cgi-bin/srun_portal`，`xEncode` + `HMAC-MD5` + `SHA1`）
- 门户：Dr.COM 旧式 `/drcom/login`
- 门户：Dr.COM ePortal `/eportal/portal/login`
- 门户：Dr.COM v1 JSON 接口 `/api/portal/v1/login`
- 门户：锐捷 ePortal Web（RSA 加密密码）
- 外部程序：mentohust、wpa_supplicant 等二级执行器边界
- Dr.COM 本地账号密码与 JSONP / JSON 状态查询

如果学校使用 Sangfor、OIDC、OAuth 或其他密码加密方式，应在
`drivers/<protocol>/driver.py` 中新增协议驱动，不能只复制配置。

## 工作流程

1. 在 `schools/<ID>/config.toml` 中创建配置，或运行 `add_school.py` 自动探测。
2. 按下方模板填写非敏感配置。
3. 校验 TOML：

```bash
python3 ConnectU.py --school <id> --check-config
```

4. 使用本人在当前终端测试：

```bash
python3 ConnectU.py --school <id>
python3 ConnectU.py --school <id> --qr
```

5. 测试成功后再填写准确的 `verified_at`，并将 `verified` 设为 `true`。

## TOML 模板

将 `example`、域名和路径替换为学校实际值：

```toml
schema = 1
id = "example"
name = "示例大学"
portal_driver = "srun"
identity_driver = "cas"
requires_external = false
portal_base = "https://net.example.edu.cn"
cas_base = "https://ids.example.edu.cn/authserver"
verified_at = "2026-12-07"
verified = false
maintainer = "@github-name"

[portal]
ac_id = "1"
theme = "basic4"
sso_api = "/v1/srun_portal_sso"
sso_page = "/srun_portal_sso"
info_api = "/cgi-bin/rad_user_info"

[identity]
login_path = "/login"
cas_captcha_path = "/checkNeedCaptcha.htl"
qr_token_path = "/qrCode/getToken"
qr_image_path = "/qrCode/getCode"
qr_status_path = "/qrCode/getStatus.htl"
reauth_submit_path = "/reAuthCheck/reAuthSubmit.do"
mfa_code_path = "/dynamicCode/getDynamicCodeByReauth.do"

[password]
cipher = "aes-cbc-prefix64"
salt_field = "pwdEncryptSalt"
execution_field = "execution"
login_ticket_field = "lt"

[qr]
enabled = true
app_name = "示例大学 APP"
default_timeout = 150
output_name = "ConnectU-qr.png"

[mfa]
otp_type = "10"
qr_type = "14"
dynamic_types = ["3", "4", "5", "11", "12", "13", "15"]

[mfa.names]
"3" = "短信验证码"
"4" = "企业微信验证码"
"5" = "今日校园验证码"
"10" = "安全令牌 OTP"
"11" = "邮箱验证码"
"12" = "钉钉验证码"
"13" = "学校 APP/WeLink 验证码"
"15" = "公众号验证码"

[mfa.code_types]
"3" = "reAuthDynamicCodeType"
"4" = "reAuthWChatDynamicCodeType"
"5" = "reAuthCpdailyDynamicCodeType"
"11" = "reAuthEmailDynamicCodeType"
"12" = "reAuthDingTalkDynamicCodeType"
"13" = "reAuthWeLinkDynamicCodeType"
"15" = "reAuthWeChatServiceDynamicCodeType"

[connectivity]
enabled = true
hosts = ["www.bing.com", "114.114.114.114", "223.5.5.5"]
timeout_seconds = 3
```

### SRun 本地认证模板（challenge + xEncode）

部分高校的 SRun 门户（例如清华大学 `auth4.tsinghua.edu.cn`）不经 CAS，而是通过
`/cgi-bin/get_challenge` 获取挑战值，再对载荷进行 `xEncode` 与 `SHA1` 签名后提交到
`/cgi-bin/srun_portal`：

```toml
schema = 1
id = "example-srun-local"
name = "示例大学 SRun 本地认证"
portal_driver = "srun"
identity_driver = "local"
requires_external = false
portal_base = "https://auth4.example.edu.cn"
verified = false
maintainer = "@github-name"

[portal]
ac_id = "1"
theme = "pro"
portal_page = "/srun_portal_pc"
challenge_api = "/cgi-bin/get_challenge"
auth_api = "/cgi-bin/srun_portal"
info_api = "/cgi-bin/rad_user_info"
n = 200
type = 1
enc_ver = "srun_bx1"
double_stack = 0
account_prefix = ""
account_suffix = ""

[connectivity]
enabled = true
hosts = ["www.bing.com", "114.114.114.114", "223.5.5.5"]
timeout_seconds = 3
```

### Dr.COM ePortal 模板

```toml
schema = 1
id = "example-drcom"
name = "示例大学 Dr.COM"
portal_driver = "drcom"
identity_driver = "local"
requires_external = false
portal_base = "http://10.20.30.40:801"
verified_at = "2026-12-07"
verified = false
maintainer = "@github-name"

[drcom]
variant = "eportal"
login_url = "http://10.20.30.40:801/eportal/portal/login"
status_url = "http://10.20.30.40:801/drcom/chkstatus"
login_callback = "dr1003"
status_callback = "dr1002"
login_method = "1"
account_prefix = ""
account_suffix = ""
password_mode = "plain"
terminal_type = "1"
lang = "zh-cn"
js_version = "4.1.3"
mac = "000000000000"

[connectivity]
enabled = true
hosts = ["www.bing.com", "114.114.114.114", "223.5.5.5"]
timeout_seconds = 3
```

旧式 Dr.COM 只需将 `variant` 改为 `"legacy"`，并把登录地址改为
`/drcom/login`。旧式接口还可以通过 `[drcom.extra_login]` 添加或覆盖
`0MKKey`、`R1`、`R3`、`para` 等字段。

### Dr.COM v1 JSON 模板

部分 Dr.COM 门户（例如南京大学 `p.nju.edu.cn`）已换成 v1 JSON 接口：
登录是 `POST /api/portal/v1/login`，请求体是 JSON，状态查询是
`GET /api/portal/v1/getinfo` 且在线记录放在 `results.rows` 里。

```toml
schema = 1
id = "example-v1"
name = "示例大学 Dr.COM v1"
portal_driver = "drcom"
identity_driver = "local"
requires_external = false
portal_base = "https://p.example.edu.cn"
verified = false
maintainer = "@github-name"

[drcom]
variant = "v1"
login_url = "https://p.example.edu.cn/api/portal/v1/login"
status_url = "https://p.example.edu.cn/api/portal/v1/getinfo"
domain = "default"
content_type = "urlencoded"
password_mode = "plain"

[connectivity]
enabled = true
hosts = ["www.bing.com", "114.114.114.114", "223.5.5.5"]
timeout_seconds = 3
```

`content_type` 默认 `"urlencoded"`，与官方门户 jQuery 实际发出的请求头一致；
若门户要求严格的 JSON 请求头，改成 `"json"`。v1 变体的成功判定看
`reply_code == 0`，失败信息取 `results.io_reply_msg`，并会把
`E002/E013/E028`（并发在线）、`E019`–`E032`（密码策略）翻译成中文提示。

当前 Dr.COM 驱动支持普通账号密码和可选的 Base64 密码模式，不包含需要
学校额外密钥的 MD5 challenge 变体。若门户返回 `en_md5=1`，应提交脱敏后的
门户脚本和接口抓包，再扩展核心。

### 外部程序支持模板

二层认证或需要长期运行第三方客户端时，`ConnectU.py` 只负责收集学校、
账号、CLI 选项和外部程序参数，再把请求交给二级执行器：

```toml
schema = 1
id = "example-external"
name = "示例大学有线认证"
portal_driver = "external"
identity_driver = "local"
requires_external = true
verified = false

[external]
program = "mentohust"
protocol = "ruijie-l2"
arguments = ["--auth", "ruijie"]

[connectivity]
enabled = true
hosts = ["www.bing.com", "114.114.114.114", "223.5.5.5"]
timeout_seconds = 3
```

当前仓库只定义请求结构和 `drivers/external/driver.py` 边界，不包含
mentohust、wpa_supplicant 或其他外部程序的执行器。外部执行器不得把密码
写入命令行参数、仓库配置或日志。

## 协议驱动接口

新增协议时在 `drivers/<protocol>/driver.py` 实现以下接口：

| 接口 | 作用 |
|---|---|
| `validate(profile, label)` | 校验该协议所需的 TOML 字段 |
| `describe(profile)` | 为 `--check-config` 输出认证方式摘要 |
| `needs_username(profile, options)` | 当前模式是否需要账号 |
| `supports_qr(profile, options)` | 是否支持 `--qr` |
| `precheck(session, profile, options)` | 登录前在线检查，可返回已完成结果 |
| `login(request)` | 执行认证并返回统一结果字典 |
| `report_result(session, profile, result)` | 输出协议认证结果 |

`ConnectU.py` 会构造 `DriverRequest`，包含：

```text
session   已初始化的 HTTP 会话
profile   校验后的学校 TOML
username  CLI 或终端收集到的账号
options   二维码、MFA、ac_id 等非密码选项
```

驱动通过模块级 `bind_core(core)` 获取核心中的共享会话、网络和输出工具。
密码、MFA 验证码和 Cookie 不应写入请求诊断信息或外部日志。

## 字段说明

| 字段 | 说明 |
|---|---|
| `schema` | 配置格式版本，目前固定为 `1` |
| `id` | 必须与学校目录名一致（忽略大小写），只能使用小写字母、数字、`-`、`_` |
| `name` | 学校或校园网显示名称 |
| `portal_driver` | 支持 `srun`、`drcom`、`ruijie`、`external` |
| `identity_driver` | 支持 `cas`（配合 `srun`）或 `local` |
| `requires_external` | 是否需要二级外部程序；普通 HTTP 门户写 `false` |
| `external.program` | 仅外部驱动：需要调用的程序，例如 `mentohust` |
| `external.protocol` | 仅外部驱动：协议类型，例如 `ruijie-l2` |
| `external.arguments` | 仅外部驱动：额外字符串参数数组 |
| `portal_base` | 学校门户根地址；纯外部程序配置可省略 |
| `cas_base` | CAS 根路径，不包含 `/login` |
| `verified_at` | 最后一次真实测试成功的日期 |
| `verified` | 是否已经由用户实际测试成功 |
| `maintainer` | 可选的项目贡献者或 GitHub 标识 |
| `portal.ac_id` | SRun 接入控制器 ID，通常是 `1` |
| `portal.theme` | SRun 页面主题，常见值是 `basic4` |
| `portal.sso_api` | 返回 CAS 登录地址的 SRun 接口 |
| `portal.sso_page` | 接收 CAS ticket 的 SRun 页面路径 |
| `portal.info_api` | 查询在线状态的接口路径 |
| `identity.*` | CAS 登录、验证码、二维码和 MFA 路径 |
| `password.cipher` | 当前只支持 `aes-cbc-prefix64` |
| `password.*_field` | CAS 登录页隐藏字段的 `id` |
| `qr.enabled` | 学校是否支持 APP 扫码登录 |
| `qr.app_name` | 扫码提示中显示的 APP 名称 |
| `mfa.*` | CAS 返回的 MFA 类型编号、名称和代码字段映射 |
| `connectivity.enabled` | 认证成功后是否检测公网连通性 |
| `connectivity.hosts` | 需要 ping 的公网域名或 IP |
| `connectivity.timeout_seconds` | 每个目标的 ping 超时秒数 |
| `drcom.variant` | `eportal`、`legacy` 或 `v1` |
| `drcom.login_url` | Dr.COM 登录接口 |
| `drcom.status_url` | Dr.COM 在线状态接口 |
| `drcom.account_prefix` | 部分门户要求的账号前缀 |
| `drcom.password_mode` | `plain` 或 `base64` |
| `drcom.extra_login` | 额外或需要覆盖的登录参数 |
| `drcom.domain` | 仅 `v1`：登录请求体里的 `domain`，通常是 `default` |
| `drcom.content_type` | 仅 `v1`：`urlencoded` 或 `json` |

## 注意事项

- 不要把账号、密码、Cookie、ticket 或二维码令牌写入 TOML。
- 不要通过聊天、Issue 或 PR 提交真实凭据和完整认证日志。
- 所有 `portal_base` 和 `cas_base` 应使用 HTTPS，除非学校明确只支持 HTTP。
- 路径字段应保留开头的 `/`。
- `ac_id` 建议写成字符串，例如 `"1"`。
- 只有用户亲自完成真实登录测试后，才能把 `verified` 改为 `true`。
- 如果认证成功后门户返回“IP 已在线”，可用于测试，但不能证明新设备一定能建立会话。

## 可直接交给 Agent 的提示词

复制下面整段给一个具备文件和终端访问权限的 Coding Agent：

```text
你正在为 ConnectU 仓库添加一个学校配置。

仓库路径：
<填写仓库绝对路径>

目标学校：
- ID：<填写小写 school-id>
- 名称：<填写学校名称>
- 校园网门户：<填写门户根地址>

先阅读：
1. README.md
2. ADD_SCHOOL.md
3. ConnectU.py
4. schools/HITSZ/config.toml

你的任务：
1. 确认该学校属于 SRun + CAS，还是 Dr.COM `legacy`/`eportal`/`v1`。
2. 如果核心不支持该校的门户、认证或密码格式，停止修改配置，说明需要新增哪个适配器。
3. 只创建或修改 schools/<ID>/config.toml，不修改其他学校配置。
4. 优先使用 add_school.py 的自动探测流程；你也可以从脱敏后的跳转 URL 推断
   portal_base、cas_base 和接口路径。
5. 运行：
   python3 ConnectU.py --school <ID> --check-config
6. 请用户在自己的交互终端运行：
   python3 ConnectU.py --school <ID>
   或：
   python3 ConnectU.py --school <ID> --qr
7. 如果失败，只根据脱敏后的错误、HTTP 状态码和页面结构定位问题；要求用户提供
   去掉 Cookie、ticket、账号、姓名和二维码令牌的诊断信息。
8. 用户明确报告测试成功后，才填写 verified_at，并将 verified 改为 true。
9. 最后运行 --check-config 和 --list-schools，确认配置可加载。

安全限制：
- 永远不要在聊天中要求用户发送密码、MFA 验证码、Cookie、ticket 或会话状态文件。
- 不要把凭据写进 TOML、代码、注释、测试、日志、Issue 或 Git 提交。
- 不要绕过验证码、MFA、限速或学校访问控制。
- 不要新增个人信息、真实账号或完整认证 URL。
- 未经用户明确要求，不要修改核心脚本。

完成后输出：
- 新增/修改的文件列表；
- 支持的登录方式；
- 配置校验结果；
- 用户实际测试结果；
- 已知限制和未验证项。
```
