本版新增个人 HTTPS 模式，使用标准 HTTP/2、TLS 1.3 双向认证和独立设备授权。支持自有服务名、连接复用和同一 HTTPS 服务内的断线恢复。

**从 v0.6 升级需要修改启动参数。** 继续原有 QUIC/TCP 自动模式时，两端各加 `--native`。选择 HTTPS 时，先为自己管理的服务名签发新的服务端证书，两端使用相同的 `--https-name`。HTTPS 失败不会退回原生通路。重启前请结束正在传输的业务。

在 Linux 回环测试中，192 条同时打开的业务流共用 6 条 TLS 连接。与同版本原生 TCP 对照相比，满载后约 8 秒的空闲 TLS 字节由 62,976 降至 1,872。立即发送和先空闲两种断线测试均有 192/192 条流恢复到原后端。

服务名、IP、长度和时序仍可见。未启用 ECH，未验证公网隐蔽性或 24 小时稳定性。本版为预发布，尚未接受独立安全审计。

[迁移和启动](https://github.com/GuyueHermit/OneLink/blob/v0.7.0-personal.1/docs/Usage.md#personal) · [证书](https://github.com/GuyueHermit/OneLink/blob/v0.7.0-personal.1/docs/Identity.md) · [测量与边界](https://github.com/GuyueHermit/OneLink/blob/v0.7.0-personal.1/docs/Privacy.md) · [验证下载包](https://github.com/GuyueHermit/OneLink/blob/v0.7.0-personal.1/TESTING.md#verify)
