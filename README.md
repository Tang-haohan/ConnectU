# ConnectU

通用的校园网认证脚本。

**All You Need is ConnectU**

[![License: GPL v2](https://img.shields.io/badge/License-GPL_v2-blue.svg)](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html)

目前支持 SRun + CAS、SRun 本地认证（challenge + xEncode）、Dr.COM `legacy`/`eportal`/`v1` 和锐捷 ePortal。

## 演示视频 / Demo Video

<p align="center">
  <a href="https://www.bilibili.com/video/BV1sckRzJEAP">
    <img src="docs/assets/bilibili-cover.jpg" width="720" alt="ConnectU 演示视频：通用校园网登录脚本">
  </a>
</p>

<p align="center">
  <a href="https://www.bilibili.com/video/BV1sckRzJEAP"><strong>▶ 在 Bilibili 观看演示视频</strong></a>
</p>

## 当前支持高校 / Supported Universities

| 高校 / University | 配置文件 / Config | 门户 / Portal | 登录能力 / Sign-in | 贡献者 / Contributor |
|---|---|---|---|---|
| 哈尔滨工业大学（深圳）<br>Harbin Institute of Technology, Shenzhen | `schools/HITSZ/config.toml` | SRun + CAS | 账号密码、多因子认证、学校 APP 扫码<br>Password, MFA, APP QR login | [@Tang-haohan](https://github.com/Tang-haohan)<br>项目维护与 HITSZ 适配<br>Maintainer and HITSZ support |
| 重庆大学<br>Chongqing University | `schools/CQU/config.toml` | Dr.COM ePortal | 本地账号密码<br>Local account and password | [@za-embedded](https://github.com/za-embedded)<br>重庆大学适配<br>CQU support |
| 南京大学<br>Nanjing University | `schools/NJU/config.toml` | Dr.COM v1 JSON | 本地账号密码<br>Local account and password | [@yangche114514](https://github.com/yangche114514)<br>南京大学适配<br>NJU support |
| 四川大学（江安校区）<br>Sichuan University, Jiang'an Campus | `schools/SCU/config.toml` | 锐捷 ePortal | 本地账号密码、门户会话地址<br>Local password and portal session | [@OOOAAA-GIT](https://github.com/OOOAAA-GIT)<br>四川大学江安校区适配<br>SCU Jiang'an support |
| 清华大学<br>Tsinghua University | `schools/THU/config.toml` | SRun 本地认证 | 本地账号密码<br>Local account and password | [@Keee7](https://github.com/Keee7)<br>清华大学适配<br>THU support |

高校列表以 `schools/` 中现有配置为准，更多学校持续加入中。

The supported-university list is generated from the configurations in
`schools/`. More universities are welcome.

运行需要一个核心脚本和至少一个学校配置：

```text
ConnectU.py
drivers/<PROTOCOL>/driver.py
schools/<SCHOOL>/config.toml
```

## 快速上手


不带任何参数运行时，会列出已有学校并让用户按数字选择：

```bash
python3 ConnectU.py
```

只有一个学校配置时，带其他选项可省略 `--school`：

```bash
python3 ConnectU.py --qr
```

也可以显式指定：

```bash
python3 ConnectU.py --school hitsz
python3 ConnectU.py --school hitsz --qr
python3 ConnectU.py --list-schools
```

完整帮助：

```bash
python3 ConnectU.py --help
# 等价写法
python3 ConnectU.py help
```

参数速查：

| 参数 | 说明 |
|---|---|
| `help`, `-h`, `--help` | 显示完整参数表和常用示例 |
| `--list-schools` | 列出已有学校配置 |
| `--check-config` | 只校验配置，不执行登录 |
| `--school <id>` | 指定学校配置，例如 `hitsz` |
| `--schools-dir <path>` | 指定学校配置目录 |
| `--qr` | 使用学校 APP 扫码登录 |
| `--qr-style <mode>` | `auto`、`dark`、`light`、`ansi`、`image` |
| `--qr-image <path>` | 指定二维码 PNG 保存位置 |
| `--qr-open` | 主动打开二维码 PNG |
| `--qr-timeout <seconds>` | 单个二维码的等待时间 |
| `--trust-device` | 二次认证时提交“信任此设备” |
| `--resend` | 重新发送二次认证验证码 |
| `--no-ping` | 认证成功后跳过公网连通性检测 |
| `--ping-host <host>` | 指定 ping 目标，可重复使用 |
| `--insecure` | 跳过 HTTPS 证书校验 |
| `[username]` | 可选账号参数；省略时交互输入 |

## 添加新学校

###现在的school内支持的高校很少，欢迎向仓库提供更新的高校配置文件！若需脚本核心无法满足贵校认证环境，欢迎贡献更多的核心！

推荐使用交互式向导：

```bash
python3 add_school.py
```

向导支持 SRun + CAS 和 Dr.COM `legacy`/`eportal`/`v1`，要求使用本人账号实际测试，测试成功后才写入
`schools/<ID>/config.toml`。密码和 MFA 只保存在当前进程内存中。

向导默认会尝试探测所有已支持的门户类型，并列出命中的候选；
也可以在向导中手动选择门户。

手动编写配置的完整 TOML 模板、字段说明和可交给其他 Agent 使用的提示词见：

```text
ADD_SCHOOL.md
```

手动配置可以在不登录的情况下先校验：

```bash
python3 ConnectU.py --school <id> --check-config
```

账号密码模式会在终端中询问账号、密码和二次认证验证码。二维码模式不需要账号密码。

Windows CMD/PowerShell 下运行二维码模式时，程序会保存并自动打开
`ConnectU-qr.png`，避免 CMD 字体把终端方块二维码拉变形。Linux、
TrueNAS 默认直接在终端显示二维码。

认证成功后会自动 ping 学校配置中的公网地址，默认包括
`www.bing.com`、`114.114.114.114` 和 `223.5.5.5`，并逐项显示成功或失败：

```bash
python3 ConnectU.py --ping-host www.baidu.com
python3 ConnectU.py --no-ping
```

至少一个目标 ping 成功时退出码为 `0`；全部失败时退出码为 `2`。

常用二维码选项：

```bash
python3 ConnectU.py --qr --qr-style dark
python3 ConnectU.py --qr --qr-style light
python3 ConnectU.py --qr --qr-style image
python3 ConnectU.py --qr --qr-image ./login-qr.png
```

## 学校配置

每所学校只使用一个 `schools/<ID>/config.toml`。配置只描述门户、身份认证、
字段名称和 MFA 类型，不包含账号、密码、Cookie 或二维码令牌。

查看现有配置：

```text
schools/CQU/config.toml
schools/HITSZ/config.toml
schools/NJU/config.toml
schools/SCU/config.toml
schools/THU/config.toml
```

新增学校时复制模板，修改 `id`、域名、路径和认证参数，并将文件名
改为 `<ID>/config.toml`。当前核心实现支持：

```text
portal_driver = "srun"
identity_driver = "cas"
password.cipher = "aes-cbc-prefix64"

portal_driver = "srun"
identity_driver = "local"

portal_driver = "drcom"
identity_driver = "local"
drcom.variant = "legacy" | "eportal" | "v1"

portal_driver = "ruijie"
identity_driver = "local"

portal_driver = "external"
requires_external = true
```

Dr.COM 当前支持 JSONP 账号密码登录（`legacy`/`eportal`）、v1 JSON 接口
登录（`/api/portal/v1/login` + `/api/portal/v1/getinfo`）、在线状态查询和
可选 Base64 密码。需要学校额外密钥的 MD5 challenge 变体尚未包含。

### 架构 / Architecture

`ConnectU.py` 统一保留 CLI、配置加载、HTTP 会话、连通性检测和驱动调度。
门户协议分别放在：

```text
drivers/srun/driver.py       # SRun + CAS / SRun 本地
drivers/drcom/driver.py      # Dr.COM
drivers/ruijie/driver.py     # 锐捷 ePortal Web
drivers/external/driver.py   # 外部程序支持边界
```

所有学校配置使用 `requires_external` 明确是否依赖项目的二级外部程序。
普通 HTTP 门户写 `false`。需要 mentohust、wpa_supplicant 等外部程序的学校
写 `true`，并在 `[external]` 中声明程序、协议和参数：

```toml
portal_driver = "external"
requires_external = true

[external]
program = "mentohust"
protocol = "ruijie-l2"
arguments = ["--auth", "ruijie"]
```

当前版本只负责构造并传递外部程序请求，不包含 mentohust 等二级执行器。

## 依赖

- Python 3.x

脚本不会绕过验证码或多因子认证，也不会保存用户密码。

## 许可证 / License

本项目采用 [GNU General Public License v2.0 only](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) 发布。

SPDX-License-Identifier: `GPL-2.0-only`

完整许可证条款见 [LICENSE](LICENSE)。
