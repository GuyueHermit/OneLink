# 如何验证 OneLink

[返回首页](README.md) · [运行模式](docs/Usage.md)

## v0.7.0-personal.2 私有预览

本地预览包附带 SHA-256 清单，未发布 GitHub Release，也没有 GitHub Actions 构建来源证明。部署前应从受信渠道核对摘要。此分支没有更改 .1 服务端所需的身份或传输参数。按[播放实验说明](docs/Playback.md)运行新旧对照。

~~~sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
cargo build --release --locked
~~~

若需要二进制分发包，在对应平台以 Python 3.11 或更高版本运行 `python -B tools/package.py --bin <编译出的程序> --revision <完整的40位提交号>`。Linux 目标需静态链接的 x86-64 musl 程序。脚本拒绝覆盖同名归档，打包后会重新解压并运行回环演示。固定文件内容和运行环境后可比较两次归档的 SHA-256。历史版本的验证方法和数据保留在下面。

## v0.7.0-personal.1

[隐私与恢复报告](docs/Privacy.md)列出 Linux 本机的对照方法、原始 JSON 和复现命令。客户与服务端均为本次源代码。个人模式测试在临时副本里直接调用传输与会话函数，私网入口回归使用编译好的程序。所有证书和数据均为测试生成。

- 两个平台继续检查格式、Clippy、单元、集成、安全与短时运行。新增服务名签发、错误证书拒绝、可见握手字段、协议不匹配时无额外连接、空闲流量与复用检查。
- 并发任务在 Linux 下分别运行原生切换和个人 HTTPS 恢复。三组个人满载测试每组 192 条流，核对实际握手、后端连接编号、字节、恢复代次与 EOF。单向中断另有内存通道测试。
- [自动检查](https://github.com/GuyueHermit/OneLink/actions/workflows/verify.yml)在主分支上重新构建和测试，只有全部任务通过才会发布预发布包并签发来源证明。下方的旧版长测、吞吐和延迟记录不代表 v0.7 的公网表现。

## v0.6.0-personal.1 的历史结果

[自动检查](https://github.com/GuyueHermit/OneLink/actions/workflows/verify.yml)分别构建 Windows x86-64 MSVC 和 Linux x86-64 musl，检查 Rust 格式、Clippy、单元测试、回环集成、设备与身份、连续选路和短时间运行。打包后重新解压再运行演示。独立的 Linux 任务验证 192 路接入、回收和并发恢复。CI 的一分钟检查与单进程连续 24 小时测试分开报告。

| 试验 | 方法与记录 |
| --- | --- |
| 同进程连续连接 | UDP 始终无回应，顺序打开五条短连接，重复三次。第二条的首个回声时间中位数由 659.1 ms 降至 6.8 ms。[旧版](docs/results/selection-old.json) · [新版](docs/results/selection-new.json) |
| 同时断路 | [192 路与 80、120、180 ms 三档延迟](docs/Burst.md) |
| 临时证书与授权 | [离线工具及核验流程](docs/Identity.md) |
| 吞吐与回声 | [双端测试说明](docs/Measure.md) · [本机回环样本](docs/results/measure-loopback.json) |
| 长测 | [持续采样与判定标准](docs/Soak.md) |

本次公开的原始记录来自 Linux 受控实验。模拟延迟、主动切换和真实网络中断必须分开解读。测速与选路对照使用本地构建的 Linux musl 二进制，摘要随各记录保存。GitHub 工作流另行从源码构建发布包，二进制摘要可能不同。当前没有公网或连续 24 小时通过的结论。

## v0.5.2-personal.2 的历史结果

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

## 复测新版功能

以下以 Linux 发布构建为例。Windows 将 `python3` 换成 `python`，并给可执行文件名加上 `.exe`。使用新建输出目录，避免覆盖原始测量结果。

~~~sh
python3 -B lab/selection.py --bin target/release/onelink --out trial/selection.json
python3 -B lab/test_identity.py --bin target/release/onelink
python3 -B lab/soak.py --bin target/release/onelink --seconds 60 --out trial/soak
python3 -B lab/measure.py --bin target/release/onelink --rounds 3 --out trial/measure.json
~~~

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

<a id="verify"></a>
## 校验下载

下列来源证明步骤仅适用于由发布工作流签署的历史版本。私有预览包请核对随附清单。

从同一预发布页面下载 `SHA256SUMS.txt`，对照对应的文件名。在 Windows 使用 `Get-FileHash -Algorithm SHA256 文件名`，在 Linux 使用 `sha256sum 文件名`。摘要用于检查文件是否与发布内容一致。自 v0.6.0-personal.1 起，发布流程还对两个压缩包和校验清单生成 GitHub 构建来源证明。使用支持 attestation 的 GitHub CLI，在解压前运行以下命令。把 `ARCHIVE` 换成实际下载文件名。

~~~sh
gh attestation verify ARCHIVE --repo GuyueHermit/OneLink --signer-workflow GuyueHermit/OneLink/.github/workflows/verify.yml
~~~

预期来源是上述工作流和本次发布提交。无法核实时先停止运行并检查下载来源。构建来源证明不能替代源码审计。
