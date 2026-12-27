# 运行模式

[返回首页](../README.md) · [测试指南](../TESTING.md)

以下示例均以解压后的目录为工作目录。命令行程序本身无需 Python。自动演示和回归测试使用 Python 管理临时进程。

<a id="lab"></a>
## 在本机手动试一次

本节演示如何接入一个固定服务。只在可信设备上运行。Linux 示例需要 Python 3.11 或更高版本及 OpenSSL 3。使用新建的空目录，实验结束后不要复用其中的身份。

**终端一 · 创建测试证书和本地网页**

~~~bash
mkdir -m 700 trial
mkdir -m 700 trial/keys trial/site
python3 -B -c "import sys, pathlib; sys.path.insert(0, 'lab'); from pki import issue; issue(pathlib.Path('trial/keys'))"
printf '%s\n' 'Hello from OneLink' > trial/site/index.html
python3 -m http.server 18080 --bind 127.0.0.1 --directory trial/site
~~~

**终端二 · 启动服务端**

~~~bash
./bin/linux-x86_64/onelink server \
  --listen 127.0.0.1:18443 --target 127.0.0.1:18080 \
  --identity trial/keys/server --allow trial/keys/allow
~~~

**终端三 · 启动客户端**

~~~bash
./bin/linux-x86_64/onelink client \
  --listen 127.0.0.1:19080 --server 127.0.0.1:18443 \
  --identity trial/keys/client --transport auto
~~~

打开 [本机演示页面](http://127.0.0.1:19080/)，应看到 `Hello from OneLink`。分别在三个终端按 Ctrl+C 退出，确认进程已停止，再清理这次新建的 `trial` 目录。不要把含有证书的目录作为网页根目录。

`server` 和 `client` 适用于回环或私网。分开运行时，两端要能通过选定的传输互相访问，后端必须仍在服务端自己的回环地址上。固定使用 `--transport tcp` 或 `--transport quic` 可单独验证某一种通路。私网实验使用 HTTP/2 时，服务端和客户端需指定相同的 `--https-name relay.lab.test`，客户端使用 `--transport h2`。名称须与实验服务器证书一致，并以 `.test` 结尾。

<a id="personal"></a>
## 个人模式的前提和限制

**从 v0.7 起，`personal-server` 和 `personal-client` 必须各选一种传输，两端选择一致。** 不选或同时指定两种，程序都会拒绝启动。

| 两端参数 | 服务端证书名称 | 入口和恢复方式 |
| --- | --- | --- |
| `--https-name service.example.org` | 替换为你有权管理的服务名 | 只监听 TCP，使用 HTTP/2。中断后仍使用同一 HTTPS 服务，不自动切换到原生模式 |
| `--native` | `onelink.test` | 沿用 v0.6 的原生模式，在相同端口号上监听 TCP 和 UDP，自动选择 TLS/TCP 或 QUIC |

HTTPS 可以让多条同时打开的业务流共用一条 TLS 连接。服务名仍会出现在握手中，避免在名称里包含账号或设备信息。原生模式还会公开协议标识 `onelink/1`。需要了解可观察的信息和测试范围时，参阅[隐私评测](Privacy.md)。

### 先检查地址、端口和身份

| 参数 | 含义 |
| --- | --- |
| `personal-server --listen` | 服务端网卡上已分配、可直接绑定的具体公网 IPv4 地址及入口端口 |
| `--only-peer` | 唯一允许的客户端出口公网 IPv4。服务端还会检查设备证书和许可目录 |
| `--backend-port` | 受控服务在服务端 `127.0.0.1` 上的 TCP 端口，与入口端口不同 |
| `personal-client --port` | Windows 或 Linux 本机的回环 TCP 端口 |
| `--server` | 服务端数字 IPv4 地址及入口端口。个人 HTTPS 要求端口号与 `--listen` 相同 |
| `--interface` | 本机物理网卡索引。Windows 用 PowerShell 的 `Get-NetIPConfiguration` 查看，Linux 用 `ip -o link show` 查看 |
| `--source` | 可选的本机 IPv4 源地址。不要填网关地址 |

个人模式的端口均需在 1024–65535 之间。仅有私网地址、依赖上游公网映射的服务端不适用。移动网络或多出口环境中，服务端看到的来源可能改变。选定网卡不可用时连接会失败，程序会保留绑定限制。Linux 需要内核支持并允许 `SO_BINDTOIFINDEX`。

请先按[离线签发与授权](Identity.md)分别为两端准备身份。HTTPS 的 `sign server`、`install server`、`check server` 和两端启动命令都使用同一 `--https-name`。OneLink 使用该名称校验证书和 HTTP 请求，直接连接 `--server` 指定的地址，不为此名称发起 DNS 查询。服务端在监听前检查自身证书的名称、有效期及信任链。

- 两端的身份目录各含 `ca.pem`、`cert.pem` 和 `key.pem`，使用同一可信根及各自的私钥。服务端另有许可目录，每个 `.pem` 文件仅放一张获准的客户端公有叶证书。
- 使用非特权账户管理身份与许可目录。不要复制私钥、分发根私钥或将实验身份用于真实服务。见[安全说明](../SECURITY.md)。
- 固定后端若可访问其他目标，需另行配置授权、目标范围和出口权限。客户端回环端口也可能被同机其他进程访问。

### 启动个人 HTTPS

以下示例假设服务端为 Linux、客户端为 Windows，后端已在服务端 `127.0.0.1:18080` 监听。请将 `SERVER_IPV4`、`CLIENT_EGRESS_IPV4` 和 `IFINDEX` 替换为实际地址和网卡索引，将 `service.example.org` 换成证书中的服务名。

**服务端 · Bash**

~~~bash
./bin/linux-x86_64/onelink personal-server \
  --listen SERVER_IPV4:18443 --only-peer CLIENT_EGRESS_IPV4 \
  --backend-port 18080 --identity private/server --allow private/allow \
  --https-name service.example.org
~~~

**客户端 · PowerShell**

~~~powershell
.\bin\windows-x86_64\onelink.exe personal-client --port 19080 --server SERVER_IPV4:18443 --interface IFINDEX --identity private/client --https-name service.example.org
~~~

让本机应用使用后端支持的协议连接 `127.0.0.1:19080`。首次业务连接后，客户端应记录 `connected path=h2 epoch=0`。`client ready` 仅表示本机监听已就绪。Linux 客户端将程序路径换成 `./bin/linux-x86_64/onelink`，参数相同。

### 从 v0.6 迁移

- **保留原生模式**。两端升级后，在原有的个人模式命令末尾各加 `--native`，包括自动启动脚本。有效且已授权的原身份可以沿用。上面的示例也可把两处 `--https-name service.example.org` 替换成 `--native`，并改用原生服务端身份。
- **转到个人 HTTPS**。在新目录为所选服务名申请并安装服务端身份。原有 `onelink.test` 证书不能用于这个名称。若可信根保持一致，仍有效且获准的客户端身份可以沿用。两端同时改用 HTTPS 参数，核对端口、来源和许可目录，再用一次实际业务收发验证。
- **安排维护窗口**。进程重启会丢失会话状态，升级前先结束在途业务。如需恢复原生模式，两端须主动切回并使用对应的身份。私网实验的 `server` 和 `client` 命令用法保持不变。

## 常见问题

| 现象 | 检查方法 |
| --- | --- |
| 本机演示提示找不到程序 | 确认下载的是系统对应的预编译包，或者用 [源码方法](../TESTING.md) 指定可执行文件 |
| 个人模式提示缺少参数或选项冲突 | 两端各选 `--https-name` 或 `--native` 之一。个人命令不使用 `--transport` |
| `tls` 或 HTTPS 无法接入 | 核对服务名、证书有效期、根证书、两端端口和传输选项。可用 `lab/identity.py check server` 配合相同的 `--https-name` 复核 |
| `capacity` | 检查并发连接数，区分私网实验模式与个人模式。个人服务端的 `admission_summary` 会报告活动数、峰值和拒绝数 |
| `public_ipv4_and_distinct_ports_required` | 检查个人模式的公网地址、入口和后端端口及来源限制 |
| `invalid_source_ipv4` | 核对本机源地址，或省略可选的 `--source` |
| `unsupported_platform` | 个人客户端需要 Windows 或 Linux |
| `device_denied` | 核对服务端许可目录中的客户端叶证书、文件类型与访问权限 |
| `identity_changed_restart_required` | 检查身份文件是否被修改或移除，确认身份无误后重启该进程 |
| `timeout` | 分别检查端口、允许的来源、链路和后端。单次超时不能确定故障位置 |
| 浏览器可用但游戏不通 | 个人模式只承载可靠字节流。独立数据报模式面向固定的回环 UDP 服务，不能把应用的任意 UDP 流量交给 TCP 端口 |
