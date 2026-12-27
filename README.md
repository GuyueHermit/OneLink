# OneLink

**让应用在网络短暂中断后，有机会继续使用原来的连接。**

例如，一次文件传输正在通过 QUIC 进行，途中 UDP 变得不可用。OneLink 可以尝试改走加密的 TCP，重新验证两端身份，再从对方确认的位置继续发送。只要两端进程和原来的应用连接还在，应用就有机会继续传输。

[下载 Windows 或 Linux 预发布版](https://github.com/GuyueHermit/OneLink/releases/tag/v0.6.0-personal.1) · [运行模式](docs/Usage.md) · [协议原理](docs/Protocol.md) · [测试与复现](TESTING.md)

> 当前版本为 `v0.6.0-personal.1`，供自有设备之间的实验使用。尚未经过独立安全审计。程序重启、断网时间过长、目标服务关闭连接，都可能使恢复失败。

## 新版实测

同一客户端的 192 条 QUIC 会话同时失去 UDP，随后通过 TCP 恢复。模拟 180 ms 往返延迟，三轮共 576 条会话，旧版完整恢复 336 条，新版完整恢复 576 条。新版从断路到收齐回声的第 95 百分位耗时为 5.01 秒。这是受控回环测试，包含故障检测、排队和恢复，不能预测公网表现。[方法与原始数据](docs/Burst.md)

| 场景 | 运行环境与前提 |
| --- | --- |
| 本机演示 | Windows 或 Linux x86-64，Python 3.11+ 和 OpenSSL 3 |
| 私网固定服务 | 两端受同一管理者控制，后端在服务端回环地址监听 |
| 个人模式 | Windows 或 Linux，客户端指定网卡，服务端可直接绑定公网 IPv4，客户端出口 IPv4 需要预先授权 |

两端部署前请阅读[离线身份管理](docs/Identity.md)。设备私钥在各自设备生成，离线签发机只需要证书请求。下载包的来源核验方法见[测试指南](TESTING.md#verify)。

## 第一次使用

先在一台电脑上试试。这个演示只使用本机回环地址和随机数据，不需要 VPS、订阅、账号或管理员权限。

1. 打开上方下载页，Windows 选名称包含 `windows-x86_64` 的 ZIP，Linux 选 `linux-x86_64-musl` 的压缩包。下载页自动生成的 Source code 只含源代码。
2. 解压后进入含有 `README.md` 的目录，打开终端。演示需要 Python 3.11 或以上版本和 OpenSSL 3。Windows 会查找独立安装、Git for Windows 和 PATH 中的 OpenSSL 3。若 Git 附带其他主版本，请单独安装 OpenSSL 3。
3. 按系统运行下面的命令。第一条显示版本，第二条启动演示。

**Windows  ·  PowerShell**

~~~powershell
.\bin\windows-x86_64\onelink.exe --version
python -B lab/quick.py
~~~

**Linux  ·  终端**

~~~bash
./bin/linux-x86_64/onelink --version
python3 -B lab/quick.py
~~~

看到 `PASS auto QUIC -> TCP` 和 `backend connections: 1`，说明在这次模拟中，传输切换了通路，后端仍是原来那条连接。演示还会分别检查 QUIC、TCP 和 HTTP/2，正常退出时清理临时证书与监听端口。

## OneLink 在哪里工作？

~~~text
应用程序
    │  本机连接
OneLink 客户端
    │  QUIC 或 TLS/TCP，双向证书认证
OneLink 服务端
    │  服务器本机连接
管理员指定的一个 TCP 服务
~~~

OneLink 负责在两端之间传送字节。如果后端提供的是 SOCKS5，应用仍然使用 SOCKS5。比如 Clash 中显示的 SOCKS5 指应用接入方式。SOCKS5 请求经过 OneLink 传输，最终由后端解析。软件包不附带代理账号、出口服务、Clash 订阅或自动部署脚本。

| 你想做什么 | 从哪里开始 |
| --- | --- |
| 看看断线切换的效果 | 运行上面的本机演示 |
| 在受控私网连接一个固定服务 | 查看 [client 与 server](docs/Usage.md#lab) |
| 了解 Windows 与 Linux 的个人试用模式 | 查看 [个人模式的前提和限制](docs/Usage.md#personal) |
| 了解恢复、设备许可和并发控制 | 阅读 [协议说明](docs/Protocol.md) |
| 自行编译或运行回归测试 | 阅读 [测试指南](TESTING.md) |

## 使用前要知道

- 自动模式在 QUIC 和 TLS/TCP 之间选择通路。HTTP/2 是独立的实验选项。使用 QUIC 承载字节流，不代表应用可以通过同一入口发送任意 UDP 数据报。
- 客户端只在本机监听。本机其他进程也可能访问该端口，请使用可信的单用户设备，并为后端设置独立的访问控制。
- 个人模式限定客户端出口 IPv4。公网来源改变时，需要由管理员重新核对授权。它不会自动修改网卡、路由或系统代理。
- 双向证书认证用于验证身份。加密连接仍会产生可观察的地址、时序和流量大小。不要用实验结果推断长期可用性或匿名性。

[链路测量](docs/Measure.md) · [连续运行](docs/Soak.md) · [版本记录](CHANGELOG.md) · [安全说明](SECURITY.md) · [第三方依赖](docs/ThirdParty.txt)
