# SoftEther 指纹速查（检测视角）

> 这份与 `softether-ssl-l2-vpn/references/opsec-surface.md` 互为镜像：那份讲「怎么把痕迹抹掉」，这份讲「抹不掉的还剩什么」。

## 一、主机侧：最难伪装的三件事

| 痕迹 | 为什么难改 | 检测方式 | 强度 |
|---|---|---|---|
| **`vpn_*` 虚拟接口** | 建 L2 隧道必须创建虚拟网卡，内核里看得见 | `ip -br link \| grep ^vpn_` + `ip monitor link` | ★★★★★ |
| **`.se2` 内核文件** | `hamcore.se2` 是二进制资源包，改名后 ELF 仍会找它 | `find / -name 'hamcore.se2'` | ★★★★ |
| **配置文件结构** | `vpn_client.config` 的 `declare/串` 语法独一无二 | `grep -l 'declare ClientOption'` | ★★★★ |
| 进程名/路径 | 可改名、可 `memfd_create` 无文件执行 | 不可单靠 | ★★ |
| 监听 992/5555 | 可关（默认就能关） | 只能作辅助 | ★★ |
| ELF 字符串 | 可抹（`strip`/改字符串） | `strings \| grep SoftEther` | ★★★ |

**结论**：主机侧定性的黄金组合是「虚拟接口 + `.se2`/配置结构」——二者同时命中基本无解释余地。

## 二、网络侧：能看与不能看

**看不到**：SoftEther 原生协议在 TLS 记录层之内，应用层是它自己的帧（含以太网帧），无明文特征、无固定 magic。

**能看到**：

| 观测点 | 良性 SoftEther（正规部署） | 可疑用法 |
|---|---|---|
| 目标端口 | 自选（常 443/8443） | 同样 443/8443，与 HTTPS 混在一起 |
| ALPN | **通常无 ALPN** | 同样无——所以这是个弱信号，不是铁证 |
| 证书 | 长期 LE，CN=自持域名，与 SNI 一致 | 自签 / 短期 LE / 免费域名 / CN 与 SNI 不一致 |
| 连接寿命 | 长（VPN 本来就长连接） | 长；但 C2 常做**连接轮换**避特征 |
| 心跳 | 有（keepalive） | 有，但间隔可能人为抖动 |
| 上下行比 | 依业务（可能很偏） | 小流量均衡或周期性突发 |
| 以太网帧 | L2 模式下频繁广播帧 | 同 |

> **ALPN 缺失不是 SoftEther 独有**，但「无 ALPN + 长寿命 + 目标不是已知业务」三者叠加值得深查。不要拿 ALPN 单条定罪。

## 三、JA3/JA4 的边界

- SoftEther 自带 TLS 栈（MbedTLS/自有实现），JA3 与浏览器/nginx 明显不同 → 可以用作「这个主机不像在访问普通网站」的辅证。
- 但**多个 VPN 类工具（OpenVPN、Outline、tun2socks）的 JA3 也都不像浏览器**，不能据此归因到 SoftEther。
- 真正的归因靠主机侧（接口 + 配置），网络侧只做筛选。

## 四、DNS 侧信号

- 默认启用 DDNS 时，客户端/服务端会主动访问 `softether.net` 家族域名（`vpnXXXXXX.softether.net`）。
- 内网 DNS 日志里出现 `*.softether.net` 查询 = 有人在本网内跑 SoftEther DDNS（自家部署关掉 DDNS 后不应再出现）。
- 已知攻击基础设施常把域名伪装成 CDN/云厂商子域，但 **DDNS 注册域不会变**。

## 五、可信度阶梯（从高到低）

1. 虚拟接口 + `.se2`/配置结构双命中 → 确认
2. 虚拟接口 + 长寿命外连且目标不在白名单 → 高度可疑
3. ELF 字符串 + 配置目录 → 高度可疑
4. 无 ALPN 长 TLS + 伪 HTTPS 响应 → 线索
5. 仅有端口 992/5555 监听 → 几乎无意义

## 六、基线要留什么

自家合法部署要在基线文件里固定六个维度，少一样就会误报（只放前三个时，自家机器会被顶到「确认」—100 分）：

```ini
ALLOW_BIN_SHA256=<vpnclient 二进制 sha256>      # 防「同名不同文件」
ALLOW_IFACE=vpn_tun0                            # 已知虚拟接口名
ALLOW_PEER=<自家服务端公网 IP>                  # 防「到境外 443 长连接」误报
ALLOW_CERT_CN=<自持域名>                        # 分自家 LE 与攻击者自签
ALLOW_PATH="/opt/softether-client ..."    # 路径前缀：目录/配置/日志不再计分
ALLOW_UNIT="softether- ..."                    # 单元前缀：自家 systemd 单元不再计分
```

**不要**用「接口名以 vpn_ 开头就放行」这种模糊规则——后门默认就叫 `vpn_*`。

## 七、配置语法要点（写/改解析器必看）

`vpn_client.config` 是自描述树形文本，四个细节错一个就解不出东西（实测均踩过）：

1. **`declare X` 与 `{` 分两行**（官方格式就是如此）：
   ```
   declare root
   {
       bool DontSavePassword false
   ```
   正则要求大括号同行会得到 0 个块，看起来像「配置为空」。
2. **行格式是 `<类型> <键> <值>`**，且键名前总有一个类型词（`bool` / `byte` / `uint` / `uint64` / `int` / `string` / `data`）。
   直接用 `(\w+)\s+(.+)` 取键，会把类型名当键名（所有字段都变成 `string`/`bool`）——必须把类型限定在词表内。
3. **文件带 UTF-8 BOM + CRLF**，读取用 `utf-8-sig`，每行还要去掉 `\r`。
4. **关键字段名**：`Hostname` / `Port` / **`HubName`**（不是 `Hub`）/ `Username` / `AccountName` / `AuthType`；
   凭据是 `byte HashedPassword`（账号级）与 `byte EncryptedPassword`（全局），**均为不可逆密文，不做离线爆破**。

对取证有用的非端点字段：`CheckServerCert false` = 客户端**不校验证书**（中间人风险，写进报告与加固建议）、
`StartupAccount true` = 开机自连、`KeepConnectHost keepalive.softether.org` = 保活目标可作 DNS 侧旁证。
