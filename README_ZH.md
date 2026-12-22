# doroga
[English](README.md) | [Русский](README_RU.md)

<p align="center">
  <img src="assets/icon.svg" width="128" alt="doroga">
</p>

**能够规避俄罗斯深度包检测（DPI）的无头VPN堆栈。** 一个控制平面将您的流量路由至三个传输通道：REALITY、AmneziaWG 和上游提供商。它会自动选择当前可用的传输通道。在广告、诈骗和恶意软件到达设备上的任何应用程序之前，便将其拦截。

它的所有功能都是自动的。屏蔽列表会自动更新。订阅内容每小时刷新一次。当某个传输通道因审查而中断时，监视程序会自动切换到下一个可用的传输通道，并在第一个通道恢复后悄然切回。紧急调整功能位于策略菜单中，而非配置文件中。

## 交互式菜单

版本历史请参见 **CHANGELOG.md**。


运行 **`doroga`**（不带参数）以显示全屏菜单——顶部显示实时层级健康状态，下方为编号操作（切换、深度测试、策略、引擎、日志、实时监控）。`q` 退出。空输入可刷新状态。所有选项均已预设连接。

## 安装

每个平台一条命令。每个链接都会自动检测操作系统和 CPU；安装程序固定一个经过审核的发布标签。

Linux 和 macOS（amd64、arm64 —— 包括树莓派级别的单板机）：

```console
curl -fsSL https://doroga.cache-node.online | sh
```

Windows（PowerShell；amd64 核心，ARM64 通过 x64 模拟运行）：

```console
irm doroga.cache-node.online | iex
```

裸链接会提供一个小型引导脚本，按操作系统进行分支；PowerShell 客户端获得的引导脚本会强制启用 TLS 1.2，并在进程内运行安装程序。`DOROGA_TAG=latest`（Linux）或 `DOROGA_REF=latest`（Windows）跟踪 main 而非审核标签。zapret 绝不会默认安装：AWG 引擎用 `DOROGA_AWG=1 bash install.sh` 安装，zapret 用 `sudo bash ~/.doroga/root-setup.sh --zapret` 安装。

## 快速入门

默认安装配置为 **sing-box + XHTTP (xray)**。AmneziaWG 和 zapret 仅支持 **按需安装**——必须手动安装，绝不会默认安装。

默认路径中唯一的根文件是 TUN 文件权限，一个 sudo 提示符：

```console
sudo bash ~/.doroga/root-setup.sh
```

其他所有操作均以您的用户身份运行：

```console
doroga start          # core + engines (AWG if provisioned, XHTTP)
doroga switch sb      # pick a tier: sb, awg, 4diana, us, de
doroga status         # selector, tier health, engines
```

> [!IMPORTANT]
> run_enabled — 谁可以启动核心
> `doroga start`、`doroga tun on` 和剪切序列是唯一的
> 将 `~/.doroga/run_enabled` 设为 `~/.doroga/run_enabled` 的操作。在它存在之前，`build`
> 而延迟的核心更新会应用配置/二进制文件替换，但绝不会启动
> 核心（预先切分的阶段保持惰性）。`doroga stop` 将其清除。
> 对于已经正在运行的核心，构建操作总会将其重启——一个
> 运行中的进程绝不能保留过时的配置。

按需附加组件（绝不会自动安装）：

```console
DOROGA_AWG=1 bash install.sh     # stage the AWG engine unit
sudo bash ~/.doroga/root-setup.sh --zapret   # zapret nfqws + NFQUEUE (strictly manual)
```

> [!IMPORTANT]
> `doroga stop` 会导致机器处于 **无保护** 状态：流量将直接通过
> 您的真实IP地址。

## 命令界面

```console
doroga status                # selector, tier health, exit IP
doroga switch sb             # tiers: sb, awg, 4diana, us, de, se, auto-<sub>
doroga test deep             # real-traffic matrix through every tier
doroga build force           # regenerate config (subs, rules, tiers)
doroga install             # THE CUT: enables units + timers (watchdog/
                                   # build/update), sets run_enabled, starts the
                                   # core — run ONLY at the cut; a pre-cut run
                                   # IS the commit moment
doroga update                # rule-sets; auto-updates the core when possible
doroga start | stop | restart
doroga tun on | off | status
doroga strategy <proto> <param>   # zapret presets, awg junk/padding,
                                   # port map — per-link REALITY tuning
                                   # lives in subscription links (per-node
                                   # since v1.8.20), not in a global
                                   # strategy file
doroga zapret probe [--apply]  # AUTO-DETECT the best desync strategy
                                   # (sweeps udp/51820-only candidates,
                                   # ONE root prompt for the whole run)
doroga reality-direct status|refresh|install|remove
doroga sub add <url> [name]  # auto-detect format, convert, import
doroga monitor [--journal]   # 实时面板：吞吐量、各层级速率、热门连接、
                             # 日志（默认为 sing-box /logs 流，全平台；
                             # --journal = journald，仅限 Linux）
doroga zapret status|install|on|off
doroga awg status|install|on|off
doroga log [N] | check | watchdog | install | uninstall [--purge]
```

交互式菜单可以完成命令行界面（CLI）所能完成的所有操作。选项 4 涵盖策略以及 zapret 和 AWG 的生命周期。订阅功能位于选项 11 下。卸载功能位于选项 12，需要通过键入命令进行确认。实时监控位于选项 13。

## 实时监控

`doroga monitor` 打开全屏面板。它显示吞吐量、各层级速率、热门连接、日志窗口和监视程序状态。默认日志源是 sing-box 的 `/logs` 流，适用于所有平台。`--journal` 在 Linux 上切换到 journald。安静的核心显示 `STALE`——流在首个事件之前不会输出任何内容。每个会过期的值都会打印自己的年龄。`Ctrl-C` 返回菜单。

## 路由原理

主sing-box进程会对每个连接进行分类：

- **RU域名和地理站点类别**（银行、政府、零售、媒体）如下
**直连**：速度快，且无需隧道即可使用。
- **屏蔽类别**（广告、诈骗、网络钓鱼、恶意软件、赌博、虚假新闻）
在路由层被黑洞处理。发往被封锁主机的 `curl` 数据包将在 **4 毫秒** 内消失。
- **被彻底封锁的服务**（YouTube、Telegram、Discord、Instagram、X）以及
被列入屏蔽列表的任何内容都会通过隧道传输。DNS 解析是通过该隧道经由 Quad9 进行的，因此 ISP 的 DNS 污染永远不会生效。
- **其余所有内容**均直接传输。分流隧道是默认模式。

传输选择通过一个带有分层健康检查的选择器进行。层级是**按传输划分**的，而非按提供商划分： `doroga-sb`（REALITY 加上从您的自定义订阅中导入的每个单盒协议节点）、`doroga-awg`（AmneziaWG 引擎）、`auto-diana` 以及来自公共订阅的国家池。 添加一个包含 `doroga sub add` 的订阅会将其节点自动分类到匹配的传输层中。zapret（当手动安装时）是所有组件之下的数据包层，并非可选的传输层。

## 辅助发动机

无法作为主机的 Sing-Box 1.14 传输服务，因为 urltest 成员以独立进程的形式运行，每个进程都会暴露一个本地 SOCKS 端口，主核心会引用这些端口。xray 默认随附。AWG 引擎按需启用：

引擎端口传输 doroga-awg.service     127.0.0.1:18394   AmneziaWG → VPS UDP 51820 doroga-xhttp.service   127.0.0.1:18396   XHTTP (xray) → VPS 8443

主核心本身在 **127.0.0.1:20808** 上提供 mixed SOCKS/HTTP 代理，Clash API 位于
**127.0.0.1:9097**（控制平面）。三个引擎/核心端口可通过 `doroga strategy port`
迁移；9097 固定不变。

这些引擎仅支持**IP地址目的地**。主内核会先通过Quad9 DoH解析每个主机名——amnezia-box分支的内部DNS解析器存在故障。SOCKS v4通过协议强制执行该约定。

**AWG 引擎配置 (`awg-engine.json`) 采用 amnezia-box 分支模式** — AWG 是 `endpoint`，而非出站类型：

```json
{
  "endpoints": [{
    "type": "awg", "tag": "awg",
    "private_key": "<client-private-key>",
    "address": ["<client-ip>/24"], "mtu": 1408,
    "jc": 10, "jmin": 1, "jmax": 3,
    "peers": [{"address": "<vps-ip>", "port": 51820,
                "public_key": "<server-public-key>",
                "allowed_ips": ["0.0.0.0/0"]}]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "awg"}
}
```

`doroga strategy awg junk <jc> <jmin> <jmax>` 和 `padding <s1>` 重写这些端点字段并重启引擎。 随附的核心是基于 `with_awg` + `with_clash_api` 构建的 amnezia-box 分支——上游的标准 sing-box 会拒绝此配置（缺少 awg 端点类型）。

> [!注]
> v1.6.0 移除了 ShadowTLS v3：俄罗斯电信（Rostelecom）的深度包检测（DPI）在
> 协议层，而非基于IP信誉。AWG使用UDP协议，而DPI不会对UDP进行分析。

## “策略”菜单

无需深入研究配置文件即可进行基于协议的调优：

```console
doroga strategy zapret list                     # 5 desync presets
doroga strategy zapret set disorder             # switch strategy
doroga strategy awg junk 10 1 3                 # junk packet profile
doroga strategy awg padding 512                 # init junk size
```

> [!注]
> 自 v1.8.20 起，REALITY 调优（sni/fingerprint/mux）按链路进行：
> 它会随每个导入的订阅链接一起传输
> (`doroga sub add <vless://...>`)。不存在全服务提供商范围的
> 不再是`strategy reality`/`strategy mux`的表面了。

每个命令都会写入其引擎配置并立即应用。Zapret 预设会重新渲染服务文件。AWG junk/padding 会重写引擎配置并重启引擎。

## 本地端口

```console
doroga strategy port list              # what your apps connect to
doroga strategy port awg 2040          # move any transport's local port
doroga strategy port mixed 8080        # main socks, AWG engine, XHTTP engine
```
依赖引用（指向引擎袜子的层级成员）会自动重新连接。构建器会拒绝端口冲突。

## 导入（仅两个选项）

**1. 手动 — 通用。** `doroga sub add` 可接受、自动检测并将以下任意一种格式转换为层级（此外还包括 `doroga sub list` / `remove`）：

```console
doroga sub add <http(s) subscription URL> [name]
doroga sub add <local file path> [name]     # txt, md, json, yaml, clash, ...,
doroga sub add <vless:// or trojan/ss/vmess link> [name]
doroga sub add                              # prompts: paste link/file path
```

自由文本和包含嵌入链接的 Markdown 同样有效。除非文本是 JSON 数组/对象或 `proxies:` YAML，否则导入器会处理正文中的每个 `vless:// / trojan:// / ss:// / vmess://` 链接。 导入程序会检测**amneziawg 配置文件**（[Interface]/[Peer] 配置），并自行配置 AWG ENGINE，而非配置某个层级。 之前的引擎配置保留在 `awg-engine.json.bak`。`file://` 个 URL 仍被拒绝（远程注入面）。导入程序信任您输入的真实路径。

**2. 4Diana — 内置。** 4Diana 公共数据源作为捆绑默认项提供（`auto-diana` 层级始终内置）。 `doroga sub diana` 将其显式注册到自定义注册表中。*免费节点来源：[EEvanescence/4Diana](https://github.com/EEvanescence/4Diana)。*

这两个选项都通过菜单操作：菜单 11 = 1) 导入 4Diana 订阅，2) 手动导入。

## zapret 集成（完全手动）

zapret **默认情况下绝不会安装**：数据包级别的脱步功能仅在需要时启用。要启用该功能：

```console
sudo bash ~/.doroga/root-setup.sh --zapret
```

`nfqws`（bol-van zapret v72.13，从源代码编译而成）随后作为系统服务运行，并将**UDP 51820（AWG通道）**的数据包通过NFQUEUE进行转发。伪造的数据包会干扰DPI的检测。 `disorder2` 规避了数据包重组。`autottl` 根据您的跳数距离进行自适应调整。

> [!IMPORTANT]
> zapret **仅**会导致 AWG UDP 通道出现同步错误。REALITY 端口（8443 XHTTP
> / 8444 TCP）被有意排除在外。`fake,disorder2+badseq`
> split 会破坏原始的 REALITY ClientHello。随后的新握手会失败
> 返回目标并保持连接（已建立的会话通过保持活动机制得以维持）。
> REALITY 的入站流量则由 **reality-direct** 直接处理
> unit**（见下文）。请勿将 `--dport 8443/8444` 重新添加到失步中。

> [!警告]
> zapret 是一个全系统范围的数据包过滤器。在它处于活动状态时，它还会
> 会影响**同一台机器上的其他 VPN 客户端**（它们与
> VPS 的 IP 地址也会出现不同步的情况）。这就是为什么这是手动操作，而不是默认设置。运行
> 只能在专门用于“多罗加”的机器上运行，否则就停止运行
> (`sudo systemctl stop zapret`) 然后测试另一个客户端。

> [!TIP]
> `doroga strategy zapret list` 显示了当前的去同步策略以及
> 五个预设。切换预设会重写服务文件并打印
> 一行代码即可实现。

## REALITY direct（默认已安装）

`root-setup.sh`（仅需一次 sudo 提示的步骤，无参数）总是会安装 `doroga-reality-direct.service`。 该单元是 REALITY 流的根 nft 标记：fwmark `0x2024` 的优先级为 mangle-1，即 **直接**，在任何隧道的预匹配链捕获流量之前。

原因：如果某个 TUN 的自身端点是 VPS（Throne，doroga 的 AWG 引擎），否则它会捕获未标记的 REALITY 数据流。该数据流会进入一个无法完成握手过程的“发夹”结构。

哪些内容会被标记（三个来源，绝不能将可选内容放在首位）：

1. **VPS 安装基准配置** — hosts.json 中的 IP 地址监听 8443 端口（XHTTP）以及
8444（TCP）始终会被标记。添加其他提供商时，该对端口绝不会被丢弃。
2. **VPS 范围内的配置推导** —— 构建结果反映实际情况
仅当其服务器正是安装该软件的VPS时，才允许在已构建的配置中进行出站连接。这包括config.json和xray-engine.json（非标准VPS端口）。
3. **覆盖文件 `~/.doroga/doroga-reality-ports`** — 一行
每个目标：一个裸`PORT`（假定为安装VPS）或一个`IP,PORT`对。这就是任何第三方REALITY提供商被标记为“直接”的方式（已通过第三方提供商验证，3/3在线）。 公共数据源节点（auto-diana）会刻意通过隧道传输数据——若将其标记为“直接”，将导致其工作路径中断（504错误 vs 384 毫秒隧道传输）。

```console
doroga reality-direct status     # unit state + live rule count
doroga reality-direct refresh    # re-derive rules NOW (no reboot)
doroga reality-direct install    # (re)run root-setup.sh
doroga reality-direct remove     # sudo systemctl disable --now the unit
```

> [!IMPORTANT]
> 绝不能将 `zapret` 不同步设置应用于 REALITY 端口——它
> 会篡改原始的 ClientHello（参见 zapret 部分）。REALITY 依然有效
> 通过直接连接，而不是通过脱同步。

## 建筑

这种混合模式是指两位专家各展所长：

**sing-box**（核心组件，单进程）负责处理所有与*路由*相关的事务：透明 TUN、分隧道规则、基于域的 DNS 策略，以及规则集的执行（将广告/诈骗/恶意软件/赌博/假新闻内容阻断）。 它还通过 urltest 组执行层级选择，并运行 doroga 控制平面所调用的 Clash API。

**辅助引擎**（每个传输单盒对应一个进程，无法直接通信）负责处理所有与*协议*相关的事务：AmneziaWG 使用的 amnezia-box 进程，以及用于 XHTTP 和 ML-KEM 的 xray。 每个引擎都暴露一个本地 SOCKS 端口（v4，仅限 IP），主内核将其作为普通的 SOCKS 成员进行引用。该桥接机制使 sing-box 能够通过其本身不原生支持的协议路由流量。

**zapret**（nfqws，系统级，**可选/手动**）负责处理所有*数据包级*的事务：伪造数据包、失步、分片。对所有应用程序和所有传输层而言都是透明的——它在整个协议栈的底层运行。

```
app -> sing-box core (TUN/socks) -> tier selector -> transport
                                                     |-- sing-box: REALITY, ws, etc (native)
                                                     |-- xray engine: XHTTP, ML-KEM (socks)
                                                     |-- AWG engine: AmneziaWG (socks)
                                                     \-- direct (RU, unlisted)
zapret (nfqws, optional) sits at the packet layer for all of the above
```

## 设计决策

- **IPv6 保持启用。** 俄罗斯的深度包检测（DPI）对 IPv6 的限制较弱。这便是一条出路。
舱口，而不是需要堵住的漏点。
- **多路复用已关闭。** 这会导致基于速率的触发器无法获得带宽，但其流量
该模式本身可被“指纹识别”。它并未作为全局开关暴露出来：多路复用现在在导入的订阅链接内部按节点进行。
- **分片机制存在于 zapret 中**，而不是内核中。有一层负责处理数据包
整台机器的维修。

## 要求

搭载标准内核（NFQUEUE、virtio）、systemd 用户会话和 Python 3 的 Linux 系统。核心二进制文件是 sing-box 的 amnezia-box 分支（支持 AWG）。 该容器通过源代码进行编译。主机无需任何构建工具链。Xray 引擎作为发布资源随容器提供。可在任何拥有用户账户的 Linux 系统上运行。默认路径中唯一涉及 root 权限的内容是一个用于 TUN 权限的 sudo 提示符。

## 回滚地图（每项破坏性操作都有撤销功能）

| Action | Safe by | Undo |
|---|---|---|
| `build`（配置替换） | `config.json.bak` 在“replace”之前写下的 | `doroga revert` |
| `strategy awg junk/padding` | `awg-engine.json.bak`（首次突变，从未被覆盖） | copy .bak back + engine restart |
| `strategy zapret set` | `/etc/systemd/system/zapret.service.bak` 通过 sudo | `sudo cp` 返回 + 重启 |
| core update (staged) | `STAGED_BIN` 仅在隧道失效时应用。`BIN.bak` 保持 | `apply_pending` 中的自动回滚 |
| `tun on` | auto-rollback on failed interface/traffic check | 自动，或 `doroga tun off` |
| `uninstall --purge` | 在执行任何删除操作之前创建了配置压缩包 `~/doroga-config-backup-<uid>.tar.gz` (0600) —— 这是清理过程中的安全保障 | the tarball exists only if the purge itself failed midway. A COMPLETED purge removes it (leave-no-traces) |
| `reality-direct refresh` | idempotent re-derivation | re-run root-setup or refresh |
| tier failover | selector returns to best tier | watchdog auto-recovers |

`doroga revert` 恢复最后一个已知有效的配置并重启核心——这是针对通过了 `check` 测试但在运行时导致路由故障（经证实往返数据字节完全一致）的构建所提供的“撤销”按钮。

## zapret 策略自动检测器

`doroga strategy zapret probe`（两个平台）回答了“该网络的DPI是否会破坏AWG信道，以及哪种去同步策略可以解决这个问题？”：

1. 停止实时 zapret，在测试端口上运行 REAL AWG 引擎
2. 对出口 IP 进行端到端检测 — 正常（无需 zapret） /
损坏（全面） / 无法访问（连接故障）
3. 遍历候选策略，每个策略的范围仅限于 udp/51820 ——
REALITY 的 8443/8444 端口永远不会出现同步失调（惨痛的教训）
4. 报告最佳结果（出口IP匹配 + 最低延迟）。`--apply`
通过常规的 zapret 预设机制将其保留下来

Linux 驱动程序：nfqws 配合临时 NFQUEUE（一个根提示符）。Windows 驱动程序：winws2，并使用 --wf-udp/--filter-udp 51820 参数。

## 卸载

```console
doroga uninstall            # remove user units + timers; keeps ~/.doroga
                            # and the CLI so `--purge` stays runnable.
                            # Root marks are INTENTIONALLY kept: they are
                            # the REALITY-direct protection of a still-
                            # live tunnel (tearing them down breaks it).
doroga uninstall --purge    # complete leave-no-traces: user units +
                            # root units (reality-direct, zapret) + nft
                            # tables + zapret wrappers + NFQUEUE rule +
                            # app dir + CLI + the config backup archive
                            # itself. ONE sudo prompt for the root part.
```

`--purge` 执行顺序：先处理配置 tarball（作为清理过程中的安全保障），然后是根目录的清理（一次 sudo 调用），最后是应用目录和 CLI。 tarball 本身放在最后——只有在所有操作都成功之后才会处理。如果清理过程中途失败，tarball 会保留在 `~/doroga-config-backup-<uid>.tar.gz` 处。

## macOS

显式形式 `bash <(curl -fsSL https://doroga.cache-node.online/mac)` — 基于 frs-mac 规范构建的原生安装程序：

- 已固定且经过审计的发布版本 + **针对每个的 SHA256 侧车文件验证
artifact**（tarball、sing-box fork darwin 构建版、xray darwin）
- Python 3.11+ 环境检测，venv + certifi（符合 PEP 668 / CA-store 安全标准）
- gates：py_compile 以及完整的 112 个测试用例的回归测试套件在
在任何 plist 文件存在之前，mac
- launchd：TUN 内核（utun 需要 root 权限）作为 SYSTEM 守护进程运行
(com.doroga.core / com.doroga.awg，一个管理员提示)。xhttp 引擎和定时器是 GUI 代理。 每个 plist 文件均通过 plutil -lint 检查。引擎守护进程仅在配置文件存在时才会启用 KeepAlive。若守护进程无配置文件，将导致 launchd 的重启限流机制陷入崩溃循环。缺少引擎配置仅会触发 WARN 警告，而非导致服务半死状态。
- Bootstrap 后的健康状况调查（Clash API + SOCKS 出站）
- 拆解：`bash <(curl -fsSL https://doroga.cache-node.online/mac-remove)`
（先备份配置。--purge 会将其删除 = 不留任何痕迹）
- macOS 注意事项：zapret 仅适用于 Linux（未安装）。REALITY-direct
nft 表仅适用于 Linux（在 macOS 上，fork 配置中的路由规则会使 REALITY 流量保持直连）。

darwin sing-box 二进制文件是基于源代码编译的 amnezia-box 分支（go1.26，标签为 with_awg、with_clash_api、with_utls、with_gvisor），支持 arm64 和 amd64 架构。Xray 是官方的 darwin 构建版本，已锁定版本且校验和匹配。

## Windows

原生 Windows 安装程序（PowerShell 5.1 及以上版本，核心部分无需管理员权限，仅在安装可选的 zapret WinDivert 驱动程序时会出现一次 UAC 提示）。核心仅提供 amd64 版本；在 ARM64 Windows 上，它们通过 Windows x64 模拟安装并运行：

从 cmd.exe 启动时，请使用包装形式
`powershell -ExecutionPolicy Bypass -Command "irm ... | iex"`；
`/win` 则直接指向安装程序。

提供内容：fork sing-box.exe（支持 AWG）+ xray.exe、完整的通用导入和分层界面，以及替代 systemd 单元（units）的计划任务。 对于 DPI 层，它随附了 Flowseal 的 Windows zapret（winws2.exe + WinDivert）。它仅对 AWG UDP 通道进行脱同步处理，绝不会对 REALITY 端口进行脱同步。Linux doroga 则保留了 bol-van 的 Linux zapret 原样不变。

它不支持的内容：仅限 Linux 的层（nfqws/NFQUEUE、reality-direct nft 标记、TUN 自动路由）在 Windows 上的映射方式不同。不适用的组件会通过显式消息返回无操作（no-op）。 一台 Windows 虚拟机验证了 AWG 实时握手可延伸至出站路径。该虚拟机的上游网络会吞噬来自任何虚拟机的 AWG UDP 数据包——Linux 环境下的控制机制与此相同。最终的握手验证需在普通网络环境中的机器上进行。

卸载：`powershell -File %USERPROFILE%\.doroga\windows\doroga-win-uninstall.ps1`（`--purge` 还会删除配置备份——彻底清除所有痕迹）。

## 测试

该回归测试套件是自包含的（无需网络，无需root权限）：

```console
python3 ~/.doroga/test_doroga.py     # or: python3 test_doroga.py in the repo
```

112 个测试涵盖了 URI/转换器管道、通用导入（路径、协议链接、Markdown、AWG 配置文件）、层级构建以及原子写入。 另一组测试则涵盖了基于实际环境的直接推导（VPS 基线 + 覆盖语义）、fork-core 连接以及回滚保护机制。该组还锁定了 Windows 适配层、run_enabled 门控以及 zapret 探测器——即所有发布回归测试的锁定项。

## 释放纪律

- 安装程序会挂上一个**经过审核的发布标签**，绝不会是 `latest`（一个
可重新指向的目标会允许被篡改的推送自行安装）。`DOROGA_TAG`（Linux）/`DOROGA_REF`（Windows）用于测试的覆盖设置。
- 每次发布都会将 `install.sh` + `windows/doroga-win.ps1` 中的位值递增
在创建该标签的同一提交中。全新安装或升级始终对应其所命名的发布版本。固定标签始终包含将其版本号递增的发布版本。
- `./make-release-tarball.sh <tag>` 构建发布版 tarball
(git archive)，因此工作树中被 git 忽略的垃圾文件绝不会进入构建产物。

## 故障排除

`doroga monitor` 显示实时画面：吞吐量、各层级速率、日志。`doroga test` 会扫描每个层级，并输出各层级的判定结果。`journalctl --user -u doroga -f` 跟随核心。各引擎将日志记录到各自的单元中：`doroga-awg`、`doroga-xhttp`。

<details>
<summary><strong>Credits &amp; lineage</strong> — what doroga borrows, adapts and builds on</summary>

**核心**

核心组件是上游的 [sing-box](https://github.com/SagerNet/sing-box)。[amnezia-vpn/amnezia-box](https://github.com/amnezia-vpn/amnezia-box) 分支构建了用于支持 AmneziaWG 的发布版二进制文件。XHTTP 辅助引擎是
[XTLS/Xray-core](https://github.com/XTLS/Xray-core)。数据包级别的DPI规避工具是[bol-van/zapret](https://github.com/bol-van/zapret)（`nfqws`，从源代码编译而成）。

**协议**

AmneziaWG 的混淆技术源自 [AmneziaVPN/AmneziaWG](https://github.com/AmneziaVPN/AmneziaWG)，REALITY 源自 [XTLS/REALITY](https://github.com/XTLS/REALITY)。

**数据**

免费套餐节点来自 [EEvanescence/4Diana](https://github.com/EEvanescence/4Diana)。屏蔽列表来自 [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists)， [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) 以及由 [razaxq](https://github.com/razaxq/dns-blocklists-sing-box) 转换的 Sing-Box 规则集。

**研究**

用于确定策略默认值的 TSPU/DPI 状态跟踪功能源自 [DanielLavrushin/tspu-docs](https://github.com/DanielLavrushin/tspu-docs)、 [MarkSinD/freeze-check](https://github.com/MarkSinD/freeze-check) 以及 [net4people/bbs](https://github.com/net4people/bbs)。

**基于**

在人工指导下，使用 [Hermes Agent](https://github.com/NousResearch/hermes-agent) 进行构建和维护。

</details>
