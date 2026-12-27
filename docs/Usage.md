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

`server` 和 `client` 适用于回环或私网。分开运行时，两端要能通过选定的传输互相访问，后端必须仍在服务端自己的回环地址上。固定使用 `--transport tcp` 或 `--transport quic` 可单独验证某一种通路。使用 HTTP/2 时，服务端和客户端需指定相同的 `--https-name`，客户端使用 `--transport h2`。

<a id="personal"></a>
## 个人模式的前提和限制

此模式面向有独立身份管理能力的用户。公开下载包不会连接任何预设服务器。这里的端口是示例，不能用于推断某个实际部署的端口。

| 参数 | 含义 |
| --- | --- |
| `personal-server --listen` | 服务端本地已分配的具体 IPv4 地址及端口。TCP 和 UDP 使用同一端口号 |
| `--only-peer` | 唯一允许的客户端出口 IPv4，服务端还会检查设备证书 |
| `--backend-port` | 受控服务在服务端 `127.0.0.1` 上的 TCP 端口，与入口端口不同 |
| `personal-client --port` | Windows 或 Linux 本机的回环 TCP 端口 |
| `--server` | 与服务端对应的 IPv4 地址和端口 |
| `--interface` | 本机物理网卡索引。Windows 用 PowerShell 的 `Get-NetIPConfiguration` 查看，Linux 用 `ip -o link show` 查看 |
| `--source` | 可选的本机 IPv4 源地址。不要填网关地址 |

用 `onelink personal-server --help` 和 `onelink personal-client --help` 查看完整参数。Windows 和 Linux 的个人客户端均使用自动选路。Linux 使用每套接字的 `SO_BINDTOIFINDEX`，需要内核支持并允许该操作。选定网卡不可用时连接会失败，不会自动去掉绑定限制。服务端要能直接绑定选定的公网 IPv4 地址。只有私网地址、由上游做公网地址映射的机器不适合此模式。个人模式本地端口、入口端口和后端端口均需在 1024–65535 之间。客户端在移动网络或多出口环境中可能出现来源不匹配。普通私网演示请使用上一节的命令。

### 身份初始化

建议用[离线签发与授权工具](Identity.md)分别创建两端身份。使用独立的根和设备密钥，禁止把演示生成的短期身份用于真实服务。

- 两端各有独立的身份目录，内含 `ca.pem`、`cert.pem` 和 `key.pem`。服务端另有允许接入的设备目录，里面每个 `.pem` 文件仅放一张获准的客户端公有叶证书。
- 服务端证书需有服务器认证用途，原生传输的名称为 `onelink.test`。客户端需有客户端认证用途。两端使用各自的私钥和相同的可信根。不要在两端之间复制私钥或分发根私钥。
- 以非特权用户运行。私钥和受信目录只允许服务账户管理。请参阅[安全说明](../SECURITY.md)。本地测试脚本会一次生成多套测试身份，仅适用于隔离演示。
- 选择自己管理的固定服务。若它本身能访问其他目标，要单独配置身份验证、目的地址限制和出口权限。OneLink 不代替这些控制。

## 常见问题

| 现象 | 检查方法 |
| --- | --- |
| 本机演示提示找不到程序 | 确认下载的是系统对应的预编译包，或者用 [源码方法](../TESTING.md) 指定可执行文件 |
| `capacity` | 检查并发连接数，区分私网实验模式与个人模式。个人服务端的 `admission_summary` 会报告活动数、峰值和拒绝数 |
| `public_ipv4_and_distinct_ports_required` | 检查个人模式的公网地址、入口和后端端口及来源限制 |
| `invalid_source_ipv4` | 核对本机源地址，或省略可选的 `--source` |
| `unsupported_platform` | 个人客户端需要 Windows 或 Linux |
| `device_denied` | 核对服务端许可目录中的客户端叶证书、文件类型与访问权限 |
| `identity_changed_restart_required` | 检查身份文件是否被修改或移除，确认身份无误后重启该进程 |
| `timeout` | 分别检查端口、允许的来源、链路和后端。单次超时不能确定故障位置 |
| 浏览器可用但游戏不通 | 个人模式只承载可靠字节流。独立数据报模式面向固定的回环 UDP 服务，不能把应用的任意 UDP 流量交给 TCP 端口 |
