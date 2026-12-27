# 如何验证 OneLink

[返回首页](README.md) · [运行模式](docs/Usage.md)

## v0.5.2-personal.2 的验证结果

以下统计针对发布构建。两个平台有大量相同用例，表中的数字按平台分别计数。

| 平台 | Rust 单元测试 | 集成测试 | 授权与恢复专项 |
| --- | ---: | ---: | ---: |
| Windows 11 x86-64 | 58 / 58 | 39 / 39 | 23 / 23 |
| Ubuntu 26.04.1 LTS x86-64 | 59 / 59 | 44 / 44 | 23 / 23 |

Windows 使用本机回环测试。Ubuntu 在 QEMU 虚拟机运行，内核为 7.0.0-48-generic。虚拟机增加独立网络命名空间、veth 和客户端出口单向 5% 随机丢包测试。每组专项包含身份文件变化、错误凭据拒绝、客户端进程短暂停顿和其他检查，不代表独立安全审计。

个人模式另做了两轮 192 条并发的服务端测试。使用虚拟机独立网络和合成回声，每轮建立连接、核对载荷、关闭后重新申请名额。两轮均为 192 / 192。单个 Windows 客户端的自动模式压力用例见下文。该结果描述封闭条件下的连接容量，不能推断日常吞吐、跨网络长期可用性或整机休眠恢复。

## 从源代码构建

发布时使用 Rust 1.101.0。建议安装稳定版 Rust、Cargo、平台对应的 C 编译工具链、Python 3.11 或以上版本以及 OpenSSL 3。首次构建需要获取锁文件列出的依赖。Windows 的专项脚本还需要 Python 包 `psutil`。

~~~sh
cargo build --release --locked
cargo test --release --locked
cargo fmt --check
cargo clippy --release --locked --all-targets -- -D warnings
~~~

下面是从仓库根目录运行的命令。输出放在单独目录。常规脚本使用临时测试身份和本机回环网络。`lab/quick.py` 默认也能找到本机 Cargo 生成的 release 程序。

**Windows PowerShell**

~~~powershell
python -B lab/quick.py
python -B lab/run.py --bin target/release/onelink.exe --out trial/run
python -B lab/hardening.py --bin target/release/onelink.exe --out trial/hardening.json
~~~

**Linux**

~~~bash
python3 -B lab/quick.py
python3 -B lab/run.py --bin target/release/onelink --out trial/run
python3 -B lab/hardening.py --bin target/release/onelink --out trial/hardening.json
~~~

在发布压缩包中直接运行时，可将可执行文件路径替换成 `bin/windows-x86_64/onelink.exe` 或 `bin/linux-x86_64/onelink`。仅从源代码构建时才需要 Rust。自定义 Cargo 目标目录时，可在运行快速演示时传入 `--bin`。

## 如何复测并发

在源码仓库根目录运行以下命令。脚本使用临时目录构建独立测试程序，附加的模拟通路只存在于临时测试中，不会修改工作树或访问真实服务器。

~~~sh
python -B lab/browser.py
~~~

一次本机回环实验创建两轮各 192 条连接。每轮校验所有连接的数据，在满员后确认额外连接被拒绝，再次确认原有连接可用。检查两类握手名额在结束后均已释放。为减小环境差异，请确保可用的文件描述符和本机端口充足。

## 隔离虚拟机的额外测试

仅在可丢弃的 Linux 虚拟机内以 root 运行。虚拟机需支持网络命名空间，安装 `iproute2`、`ethtool`、`openssl` 和支持 `os.setns` 的 Python。不要在日常电脑或生产服务器上运行以下命令。

~~~bash
ONELINK_ISOLATED=1 python3 -B lab/run.py --vm --bin target/release/onelink --out trial/vm
~~~

运行目录有可选的第三方基准程序时，额外用例数会不同。公开发行包不包含这些程序。额外的证书有效期和 HTTP/2 互通脚本分别需要 `cryptography` 和 `h2`。

## 校验下载

从同一预发布页面下载 `SHA256SUMS.txt`，对照对应的文件名。在 Windows 使用 `Get-FileHash -Algorithm SHA256 文件名`，在 Linux 使用 `sha256sum 文件名`。摘要用于检查文件是否与发布内容一致。本次二进制和清单未提供独立数字签名。
