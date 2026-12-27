# 在本机验证连续运行与内存变化

[测试指南](../TESTING.md) · [长测脚本](../lab/soak.py)

脚本使用一个客户端进程、一个服务端进程和一条应用连接。它从 QUIC 开始，定期切换至 TLS/TCP 再切回，在同一个回环服务上核对回声。全程使用临时证书和随机数据，流量仅经过本机回环地址。它不改动系统网卡、路由或防火墙。

## 运行

需要 Python 3.11 以上和 OpenSSL 3。Linux 直接读取测试进程的 /proc 内存数据。Windows 还需要在当前 Python 环境安装 psutil。请在可信的单用户环境下运行，避免机器进入休眠。每次指定一个尚不存在的输出目录，便于保留各轮原始结果。

在仓库根目录先运行一分钟，确认环境可用。

```sh
python3 -B lab/soak.py --bin target/release/onelink --seconds 60 --out trial/soak-60s
```

Windows PowerShell 对应的短测命令如下。

```powershell
python -B lab/soak.py --bin target/release/onelink.exe --seconds 60 --out trial/soak-60s
```

使用预编译包时，在解压后的根目录运行，将程序路径替换为 `bin/linux-x86_64/onelink` 或 `bin/windows-x86_64/onelink.exe`。

长测需要让同一个进程连续运行。以下两条命令分别运行 24 和 72 小时，按需选择一条。

```sh
python3 -B lab/soak.py --bin target/release/onelink --seconds 86400 --out trial/soak-24h
python3 -B lab/soak.py --bin target/release/onelink --seconds 259200 --out trial/soak-72h
```

脚本支持 15 至 259200 秒，默认 60 秒。长测默认每秒发送约 64 KiB，每 60 秒切换一次，每 30 秒记录两端进程的常驻内存。可用 `--switch-every` 和 `--sample-every` 分别指定秒数。短测会自动缩短默认间隔。按 Ctrl+C 可中断测试，常规退出和中断会清理临时文件及测试进程。

## 结果解读

- `summary.json` 在采样时原子更新，记录程序 SHA-256、累计回声次数、核对字节数、切换次数、最长切换耗时和两端常驻内存的首值、末值、变化及采样峰值。时间以 UTC 记录。通过时退出码为 0，且 `ok` 为 true、`status` 为 passed。状态为 running、interrupted 或 failed 的记录不能计作通过。
- `samples.jsonl` 每行记录一次采样，保留实际经过的时间、客户端和服务端各自的 RSS、已核对数据量、后端连接数与字节数。RSS 的单位为字节。输出不包含原始载荷、证书、密钥、进程日志、网络地址或主机名。
- `elapsed_s` 从首个预热回声完成开始计时，截至最近一次采样。正常完成时包含最终回声和关闭检查。`runtime_s` 还包括证书生成、进程启动及清理。中断后的字节计数可能比最后一个采样点更新。
- 每次切换前让后端暂存一条待回复的消息，等新通路建立后才交付回声。脚本逐条核对字节顺序和内容，要求后端始终只有一条连接，最终检查 FIN、字节总量和两端代次。它还核对最低交换量与切换次数，防止进程长时间未运行却得到通过结果。
- 采样峰值可能遗漏短时尖峰。观察内存时，应检查预热后曲线是否持续增长，避免仅凭首尾差值判断泄漏。可选的 `--max-growth-mib 64` 会在任一端的采样 RSS 比该端首值高出 64 MiB 以上时终止并报告失败。默认不设阈值。

每轮只评估普通私网模式、单条连接和主动切换。自动断路检测、高延迟并发恢复和真实公网表现需单独测试。若持续集成平台限时较短，可分多个独立任务运行，每轮分别报告时长。多轮短测不能合并为一次连续 24 小时的证据。
