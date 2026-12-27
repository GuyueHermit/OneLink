# OneLink

**让应用在网络短暂中断后，有机会继续使用原来的连接。**

当网络短暂中断，OneLink 会尝试重新验证两端身份，从对方确认的位置继续传输。应用和后端都可以保留原来的套接字。个人模式支持固定使用 HTTPS，也可选择在 QUIC 与 TLS/TCP 之间自动切换。

[视频播放与断线实测](docs/Playback.md) · [运行模式](docs/Usage.md) · [协议原理](docs/Protocol.md) · [测试与复现](TESTING.md)

> 此分支为 `v0.7.0-personal.2` 私有预览版，兼容使用相同传输方式的 `.1` 服务端。限自有设备实验，尚未通过独立安全审计。重启程序、长时间断网或目标服务关闭连接都可能使恢复失败。

## 观看视频时有什么变化？

原生自动模式会在下载过程中参考 QUIC 和 TCP 最近实际交付的数据来选择后续连接。原有连接继续使用当前通路。大段下载突然中断时，客户端会更早检查连接状态，仍需重新验证身份才能恢复。

在 ClashOne 里点 **连接详情**，可以分别看两条通路的下载速度和恢复次数。播放器存够一段视频后可能暂停下载，速度暂时归零很常见。[查看对照数据与限制](docs/Playback.md)

## 从 v0.6 升级

**个人模式的两端都要明确选择传输。** 沿用原有证书和 QUIC/TCP 自动切换时，两端启动命令各加 `--native`。选择新 HTTPS 模式时，先为自己管理的服务名签发服务端证书，两端指定同一个 `--https-name`。[启动示例与迁移步骤](docs/Usage.md#personal)

## v0.7.0-personal.1 历史测试

192 条同时打开的业务流通过 6 条 HTTPS 连接传送。与本版原生 TCP 对照相比，满载后约 8 秒空闲期内的双向 TLS 字节由 62,976 降到 1,872。模拟所有旧连接同时停止传送后，无论立即发送还是先保持空闲，两组都恢复了 192/192 条原后端连接。

以上是 Linux 回环实验。服务名、IP、长度和时序仍然可见。没有公网识别率或匿名性结论。[测试方法、原始数据与 ECH 评估](docs/Privacy.md)

| 场景 | 运行环境与前提 |
| --- | --- |
| 本机演示 | Windows 或 Linux x86-64，Python 3.11+ 和 OpenSSL 3 |
| 私网固定服务 | 两端受同一管理者控制，后端在服务端回环地址监听 |
| 个人模式 | Windows 或 Linux，客户端指定网卡，服务端可直接绑定公网 IPv4，客户端出口 IPv4 需要预先授权 |

两端部署前请阅读[离线身份管理](docs/Identity.md)。设备私钥在各自设备生成，离线签发机只需要证书请求。下载包的来源核验方法见[测试指南](TESTING.md#verify)。

## 第一次使用

先在一台电脑上试试。这个演示只使用本机回环地址和随机数据，不需要 VPS、订阅、账号或管理员权限。

1. 使用管理员提供并核对过的私有包。Windows 选名称包含 `windows-x86_64` 的 ZIP，Linux 选 `linux-x86_64-musl` 的压缩包。也可按[测试指南](TESTING.md)从源码构建。[旧版下载](https://github.com/GuyueHermit/OneLink/releases/tag/v0.7.0-personal.1)需仓库访问权限。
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

应用连接本机入口，OneLink 客户端将数据通过双向认证的加密通路送到服务端，服务端只连接预先指定的一个本机后端。

OneLink 负责在两端之间传送字节。如果后端提供的是 SOCKS5，应用仍然使用 SOCKS5。比如 Clash 中显示的 SOCKS5 指应用接入方式。SOCKS5 请求经过 OneLink 传输，最终由后端解析。软件包不附带代理账号、出口服务、Clash 订阅或自动部署脚本。

| 你想做什么 | 从哪里开始 |
| --- | --- |
| 看看断线切换的效果 | 运行上面的本机演示 |
| 在受控私网连接一个固定服务 | 查看 [client 与 server](docs/Usage.md#lab) |
| 了解 Windows 与 Linux 的个人试用模式 | 查看 [个人模式的前提和限制](docs/Usage.md#personal) |
| 了解恢复、设备许可和并发控制 | 阅读 [协议说明](docs/Protocol.md) |
| 自行编译或运行回归测试 | 阅读 [测试指南](TESTING.md) |

## 使用前要知道

- 自动模式在 QUIC 和 TLS/TCP 之间选择通路。个人 HTTPS 只通过 HTTP/2 恢复，不会自动降级。使用 QUIC 承载字节流，不代表应用可以通过同一入口发送任意 UDP 数据报。
- 客户端只在本机监听。本机其他进程也可能访问该端口，请使用可信的单用户设备，并为后端设置独立的访问控制。
- 个人模式限定客户端出口 IPv4。公网来源改变时，需要由管理员重新核对授权。它不会自动修改网卡、路由或系统代理。
- 双向证书认证用于验证身份。加密连接仍会产生可观察的地址、时序和流量大小。不要用实验结果推断长期可用性或匿名性。

[链路测量](docs/Measure.md) · [连续运行](docs/Soak.md) · [版本记录](CHANGELOG.md) · [安全说明](SECURITY.md) · [第三方依赖](docs/ThirdParty.txt)
