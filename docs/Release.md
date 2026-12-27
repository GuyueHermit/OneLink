这版主要改进短时断网时的批量恢复和连续连接时的选路。

- 同一设备上的 192 条 QUIC 会话同时断路，模拟 TCP 往返延迟为 180 ms 时，三轮完整恢复数从 336/576 提升到 576/576。新版回声 p95 为 5.01 秒。未延长 8 秒重连预算。
- 选路不再把 QUIC 超时算进 TCP 的建连耗时。增加 Linux 个人客户端和离线身份工具。两端私钥留在各自设备。
- 两个平台均在打包后重新解压运行演示。可用 GitHub CLI 验证发布来源，建议先核验再解压。

[入门](https://github.com/GuyueHermit/OneLink/blob/v0.6.0-personal.1/README.md) · [数据和测试口径](https://github.com/GuyueHermit/OneLink/blob/v0.6.0-personal.1/TESTING.md) · [身份与授权](https://github.com/GuyueHermit/OneLink/blob/v0.6.0-personal.1/docs/Identity.md) · [安全边界](https://github.com/GuyueHermit/OneLink/blob/v0.6.0-personal.1/SECURITY.md)

Windows x86-64 下载 ZIP，Linux x86-64 下载 musl 压缩包。演示需要 Python 3.11+ 和 OpenSSL 3。解压后在程序目录运行 `python -B lab/quick.py` 或 `python3 -B lab/quick.py`。

这是供自有设备试用的预发布版。以上结果来自 Linux 回环延迟模型，不能推算真实公网恢复率。连续 24 小时和公网验证将单独报告。项目尚未接受独立安全审计。
