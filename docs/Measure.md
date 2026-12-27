# 测量 QUIC 和 TLS/TCP 的吞吐与往返时间

[测试指南](../TESTING.md) · [测量脚本](../lab/measure.py) · [身份管理](Identity.md)

脚本分别核对两种通路的下载、上传和小消息往返，最后验证一次主动切换序列。两端必须运行兼容的 OneLink。测试服务只在内存中生成和校验合成数据，不能指定转发目标。

## 在一台电脑上验证

需要 Python 3.11 以上和 OpenSSL 3。在仓库根目录运行，输出文件必须尚不存在。

~~~sh
python3 -B lab/measure.py --bin target/release/onelink --out trial/measure.json
~~~

预编译包可将程序路径替换为 `bin/linux-x86_64/onelink` 或 `bin/windows-x86_64/onelink.exe`。Windows 可用 `python` 运行。脚本自动生成临时身份，在回环地址启动限时服务，结束后清理进程和临时目录。此时 JSON 里 `network` 为 `loopback`。测得的数值受 CPU、操作系统和负载影响，不能用于预测公网速度。

## 在两台自有且获准测试的设备上复测

先按[身份管理](Identity.md)为此次测试准备独立身份，服务端仅授权指定客户端证书。两端使用同一组受信根。服务端需有一个已分配的具体 IPv4 地址和空闲的高位端口。选择允许同一端口上 TCP 和 UDP 双向通信的受控网络。服务端还会核对实际看到的客户端来源 IPv4。NAT 环境下，该地址可能与客户端本地源地址不同。

下面的地址仅作私网示例。将其替换为自己的测试设备地址。以普通账户运行，服务端默认 180 秒后退出。在这段时间内启动一次客户端测试。完成后可在服务端按 Ctrl+C 提前关闭。

**服务端**

~~~sh
target/release/onelink bench-server --listen 192.168.10.20:18443 --only-peer 192.168.10.10 --identity private/server --allow private/allow --seconds 180
~~~

**客户端**

~~~sh
python3 -B lab/measure.py --bin target/release/onelink --server 192.168.10.20:18443 --source 192.168.10.10 --identity private/client --out trial/measure-pair.json
~~~

`--server`、`--source` 和 `--identity` 必须一起指定。地址为数字 IPv4，入口端口范围为 1024 至 65535。请核对服务器身份和授权范围，只对明确获准的测试服务执行。非回环目标标为 `specified_endpoint`，脚本无法自行判定是否经过公网。记录实验时请另行说明链路类型、两端版本和时间段。

## 时长、流量和结果

- 每轮测两种通路的两个方向，每个方向先预热 1 MiB，再传输 `--mib` 指定的数据量，允许 1 至 16 MiB，默认 4 MiB。吞吐可用 `--rounds` 测 1 至 3 轮。每轮交替选择先测哪条通路。默认大块应用数据量为 20 MiB，三轮默认大小为 60 MiB，最大组合为 204 MiB。实际计费流量还包含报文头、双向握手、确认、摘要、小消息、重传等开销。
- 每项测试启动一个独立客户端，单项等待最多 35 秒，整组测量约 150 秒超时，不含临时身份和服务端准备时间。任一项失败便停止。失败时 `ok` 为 false，`stage` 标出阶段，已完成的记录保留。不要把未完成的测试当作零吞吐。脚本不保存端点地址、身份路径、原始终端日志或数据内容。
- `median_mbps` 为各方向有效载荷吞吐的中位数，单位为十进制 Mbit/s。只有一轮时等于本轮测值。测试包含数据校验等处理开销。建连和预热时间单独处理，不进入有效载荷吞吐计时。
- `ping` 在已认证通路上进行 16 次小消息摘要往返，去掉第一次后报告 15 个样本的 p50、p95 和最大值，单位为微秒。小样本下的 p95 等于最大值，不能推断长期尾延迟。
- `switch` 在 20 次往返过程中主动请求 QUIC → TCP → QUIC，核对数据、实际通路顺序和代次。其统计包括切换期间和其他时段的小消息。每次建连耗时见 `setup_ms`。本测试没有制造异常中断，`outage_tested` 始终为 false。自动发现断路与恢复时间另见 `lab/run.py` 的 `auto_udp_outage` 用例。
