# 为两台设备配置 OneLink 身份

[首页](../README.md) · [运行模式](Usage.md) · [安全说明](../SECURITY.md)

只想在本机体验断线恢复时，运行 `lab/quick.py` 即可。下面的流程供管理两台设备的人使用，适用于使用 `onelink.test` 的 QUIC 与 TLS/TCP 模式。

需要 Python 3.11 或更新版本、OpenSSL 3 和可信的本地终端。Windows 优先使用独立安装的 OpenSSL 3，若 Git for Windows 自带 3.x 也可直接使用。将示例中的 `python3` 换成 `python`。工具只处理本地文件，不联网，也不修改系统信任库。

## 先安排好三处工作目录

各台设备在自己可信的程序目录运行命令，使用不同的私有存储目录。示例假设每台机器都已准备好名为 `private` 的空目录。更新、删除程序之前要保留自己的身份目录。也可将示例中的 `private` 改成程序目录外的绝对路径。

- Linux 可执行 `mkdir -m 700 private`。使用自己的普通账户，工具生成的私钥权限为 0600。身份目录、许可目录及其父目录禁止其他用户写入。
- Windows 请先在目录属性的「安全」页检查 ACL，确保只有本人或实际服务账户能读取和修改私有文件。工具会提示你核对权限，无法替你判断 ACL 是否合适。
- 三处目录都不要放进同步盘、网页根目录或版本库。始终由一人操作同一授权目录。不要使用符号链接或目录联接。
- **任何名为 `key.pem` 的文件都留在原设备。** 可传递的文件仅为请求 `.csr`、根证书 `ca.pem`、签发的公有证书。工具输出的 `sha256=` 后面是 DER 内容的 64 位十六进制指纹。通过可信的独立渠道核对，不能只信随文件一起发来的数字。

| 操作方 | 本地保管 | 交给对方 |
| --- | --- | --- |
| 离线签发机 | 加密的根私钥与独立保管的口令 | 根证书、各端公有证书和经过核实的指纹 |
| 服务端 | 服务端私钥、身份目录、许可目录 | 服务端 CSR 及其指纹 |
| 客户端 | 客户端私钥、身份目录 | 客户端 CSR 及其指纹 |

## 1. 离线创建根证书

在离线签发机执行一次。交互输入独立的长口令，长度为 16 至 256 个 UTF-8 字节。根证书有效期为 730 天。记录输出的根指纹，后面两台终端安装时使用。

~~~sh
python3 -B lab/identity.py ca private/authority
~~~

## 2. 两端各自在本地生成密钥和请求

在服务端运行第一条，在客户端运行第二条。各自记录输出的请求指纹。设备私钥供 OneLink 启动时直接读取，未用口令加密，应限制文件访问。

~~~sh
python3 -B lab/identity.py request server private/server
python3 -B lab/identity.py request client private/client
~~~

仅将两个目录内的 `request.csr` 交给离线签发机，分别存为 `private/server.csr`、`private/client.csr`。核实请求来自哪台设备以及它被允许使用的角色。为每台新设备单独申请。

## 3. 离线签发

在签发机把命令末尾的大写占位符替换为步骤 2 相应设备提供的请求指纹。每次都需要根口令。默认签发 30 天，可使用 `--days` 指定 1 至 90 天。

~~~sh
python3 -B lab/identity.py sign server private/authority private/server.csr private/server.pem --confirm SERVER_CSR_SHA256
python3 -B lab/identity.py sign client private/authority private/client.csr private/client.pem --confirm CLIENT_CSR_SHA256
~~~

签发时仅使用所选角色的固定用途，不继承请求提供的证书扩展。服务端证书的 DNS 名称固定为 `onelink.test`。记录第二条输出的**客户端证书指纹**，授权和撤回时需要它。

把 `private/authority/ca.pem` 及各端自己的公有证书交给对应设备，存入各自的 `private` 目录。另将一份 `client.pem` 交给服务端用于授权。

## 4. 安装并授权

安装时使用步骤 1 的根指纹。工具先检查指定根、有效期、证书用途和私钥匹配情况。服务端随后用步骤 3 的客户端证书指纹授权。

**服务端**

~~~sh
python3 -B lab/identity.py install server private/server private/ca.pem private/server.pem --confirm ROOT_SHA256
python3 -B lab/identity.py grant private/server private/allow private/client.pem --confirm CLIENT_CERT_SHA256
~~~

**客户端**

~~~sh
python3 -B lab/identity.py install client private/client private/ca.pem private/client.pem --confirm ROOT_SHA256
~~~

启动时，服务端使用 `--identity private/server --allow private/allow`，客户端使用 `--identity private/client`。其他参数见[运行模式](Usage.md)。可以在各端用 `check` 复核身份及到期时间。

~~~sh
python3 -B lab/identity.py check server private/server
python3 -B lab/identity.py check client private/client
~~~

## 5. 撤回与轮换

在服务端执行以下命令，使用要撤回的客户端证书指纹。

~~~sh
python3 -B lab/identity.py revoke private/allow --confirm CLIENT_CERT_SHA256
~~~

`revoke` 只删除此许可目录中工具管理的对应授权，不会删除设备私钥，也不影响其他服务器。请检查活动会话已经断开、旧证书无法再次接入。若许可目录中存在手动复制或重命名的证书，工具会停止并提示核对。需要管理员逐一查清并清除所有同一证书的副本。

轮换时在新目录生成新私钥和请求，签发、安装、核对后再切换身份。客户端换证须由服务端重新授权并撤回旧证书；更换进程自身身份或根证书后需要重启。签发密钥若有泄露风险，应停止信任旧根并为所有设备重新配置身份。

工具不会覆盖已有文件。遇到 `FileExistsError` 先核查已有目录，使用新的空路径重试。遇到指纹不符、证书验证失败、文件权限错误时先查明原因，避免直接修改已投入使用的信任文件。
