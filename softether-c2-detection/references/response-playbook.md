# 响应手册：从发现到处置的取舍

## 一、处置顺序（不按这个顺序，证据会先丢）

```
保全 → 定性 → 隔离出站 → 追溯可达范围 → 清持久化 → 轮换凭据 → 加固 → 恢复
```

每一步的「为什么不能跳」：

| 步骤 | 跳过的后果 |
|---|---|
| 保全（目录+/proc） | `vpn_client.config` 里的 C2 端点与账号永久丢失，溯源链断头 |
| 定性（三层交叉） | 把自家 VPN 当后门处置 → 自断运维通道（自有环境就有这条风险） |
| 隔离出站（而非断网） | 断网让攻击者立刻知道被发现；SSH/监控也一起死 |
| 追溯可达范围 | 忘了 `vpn_*` 路由后面的网段 → 同一批主机被漏扫 |
| 清持久化 | 只杀进程 → systemd/cron 几分钟后拉起来 |
| 轮换凭据 | 配置里口令若与内部系统复用 → 横向移动继续 |

## 二、断网 vs 保持观察

| 场景 | 选择 | 理由 |
|---|---|---|
| 已确认是 C2 且外泄在进行 | 立即封出站（ipset 目标 IP），**保留 SSH** | 止血优先于诱捕 |
| 疑似但未确认 | 保持观察 + 增加审计，不扰动 | 确认后一次性处置，避免打草惊蛇让对手换手法 |
| 核心资产 / 已在取证合同内 | 听客户 IR 负责人指挥 | 法律与取证规范性优先 |

## 三、封禁怎么做

```bash
# 单目标封禁（24h 自动过期，不影响其他出站）
ipset create -exist se_c2_block hash:ip timeout 86400
ipset add se_c2_block <C2_IP>
iptables -I OUTPUT -m set --match-set se_c2_block dst -j REJECT
iptables -I FORWARD -m set --match-set se_c2_block dst -j REJECT
```

不要直接 `DROP` 整个 OUTPUT：会把自己的 tailnet / SSH / 监控一起弄死（自有环境常有 tailnet 与端口转发）。

## 四、清理清单（只杀进程 = 没清）

- [ ] systemd 单元（`systemctl list-unit-files | grep -i vpn`）+ `daemon-reload`
- [ ] cron：`/etc/crontab`、`/etc/cron.d/*`、用户 crontab
- [ ] `rc.local`、`~/.bashrc`、`/etc/profile.d/*`
- [ ] `/etc/ld.so.preload`
- [ ] 二进制与目录：`/usr/local/softether*`、`/tmp`、`/dev/shm`
- [ ] 虚拟接口残留（`ip link del vpn_xxx`）与路由
- [ ] `ipset` / firewall 里攻击者加的规则（对照 `iptables-save -c` 与基线）
- [ ] SSH `authorized_keys`、新增系统账户

## 五、追溯：`vpn_*` 后面是谁

这是最容易漏的一步。SoftEther L2 模式下，那条虚拟接口等于一根插在内网的网线：

```bash
ip route show dev vpn_xxx            # 可达网段
ip neigh show dev vpn_xxx            # 对端 MAC（SoftEther 虚拟交换机 MAC 有固定 OUI 段）
ip -s link show vpn_xxx              # 包计数：出过多少流量
```

- 可达网段里的主机全部要单独排查（它们可能被直连过）
- 接口收发计数能估算外泄体量（`RX/TX bytes`），写进报告
- 若接口曾桥接到物理网卡（bridge），影响面扩大到整个二层域

## 六、加固（处置完再做，避免自己断网）

优先级从高到低：

1. **出站白名单/默认 DROP**：一次性弄死所有隧道类工具（SoftEther / WireGuard / frp / mihomo）
2. **auditd 规则落地**：`scripts/auditd-softether.rules` → `/etc/audit/rules.d/` → `augenrules --load`
3. **新接口告警**：`ip monitor link | grep -o 'vpn_[^:]*'` 接进现有告警与巡检体系
4. **DNS 黑洞**：内网 DNS 把 `softether.net` 及其子域指向 127.0.0.1
5. **生产机不装 VPN 客户端**：确有需要在隔离 VM 里跑（参见 `isolated-vm-agent-deploy`）

## 七、报告要写清的三件事

1. **定性依据**（哪几层、各自命中什么），而不是只给结论
2. **白名单放行项**（哪些命中被基线排除了、为什么）
3. **可达范围**（`vpn_*` 后面的网段）—— 这决定还要排查多少台
