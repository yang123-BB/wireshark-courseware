# 第10章 在 Tshark 中应用捕获过滤器

> 📡 **Wireshark 网络分析入门指南** — 命令行下的精准数据包狩猎

---

## 📋 目录

1. [学习目标](#1-学习目标)
2. [背景知识](#2-背景知识)
   - [2.1 什么是 BPF（Berkeley Packet Filter）](#21-什么是-bpfberkeley-packet-filter)
   - [2.2 BPF 语法彻底解析](#22-bpf-语法彻底解析)
   - [2.3 捕获过滤器 vs 显示过滤器：根本区别](#23-捕获过滤器-vs-显示过滤器根本区别)
   - [2.4 Tshark 命令行基础](#24-tshark-命令行基础)
3. [实验环境](#3-实验环境)
4. [实验步骤](#4-实验步骤)
   - [4.1 实验一：BPF 基础语法入门](#41-实验一bpf-基础语法入门)
   - [4.2 实验二：host 过滤 — 精准定位主机](#42-实验二host-过滤--精准定位主机)
   - [4.3 实验三：net 过滤 — 按网段批量捕获](#43-实验三net-过滤--按网段批量捕获)
   - [4.4 实验四：port 过滤 — 按端口号定位服务](#44-实验四port-过滤--按端口号定位服务)
   - [4.5 实验五：proto 过滤 — 按协议类型捕获](#45-实验五proto-过滤--按协议类型捕获)
   - [4.6 实验六：组合过滤器 — 逻辑运算的艺术](#46-实验六组合过滤器--逻辑运算的艺术)
   - [4.7 实验七：常见 BPF 实战场景](#47-实验七常见-bpf-实战场景)
5. [解题技巧](#5-解题技巧)
6. [防御措施](#6-防御措施)
7. [课后练习](#7-课后练习)
8. [FAQ](#8-faq)
9. [总结 + 检查清单](#9-总结--检查清单)

---

## 1. 学习目标

通过本章的学习，你将能够：

| 序号 | 目标 | 掌握程度 |
|:---:|------|:------:|
| 1 | 理解 BPF（Berkeley Packet Filter）的底层工作原理 | ⭐⭐⭐ |
| 2 | 掌握 BPF 捕获过滤器的完整语法体系 | ⭐⭐⭐ |
| 3 | 深刻区分捕获过滤器与显示过滤器的本质差异 | ⭐⭐⭐ |
| 4 | 熟练使用 Tshark 命令行工具执行捕获过滤 | ⭐⭐⭐⭐ |
| 5 | 能够编写 host、net、port、proto 等各类 BPF 表达式 | ⭐⭐⭐⭐ |
| 6 | 掌握逻辑运算符（and/or/not）组装复杂过滤器 | ⭐⭐⭐⭐ |
| 7 | 能够将捕获过滤器应用于真实网络故障排查场景 | ⭐⭐⭐⭐⭐ |
| 8 | 了解捕获过滤器的局限性与规避方法 | ⭐⭐⭐ |

---

## 2. 背景知识

### 2.1 什么是 BPF（Berkeley Packet Filter）

BPF（Berkeley Packet Filter）是一种在内核层面运行的**包过滤虚拟机**，最早由 Steven McCanne 和 Van Jacobson 于 1992 年在劳伦斯伯克利实验室提出。它的核心思想是：**在内核空间直接丢弃不感兴趣的数据包，仅将符合条件的数据包传递给用户空间的应用程序**。

```
┌─────────────────────────────────────────────────┐
│                  用户空间 (User Space)            │
│  ┌──────────┐  ┌──────────┐  ┌───────────────┐  │
│  │ Tshark   │  │ tcpdump  │  │ 其他应用程序   │  │
│  └────┬─────┘  └────┬─────┘  └───────┬───────┘  │
│       │             │               │           │
├───────┼─────────────┼───────────────┼───────────┤
│       │   内核空间 (Kernel Space)    │           │
│  ┌────▼─────────────▼───────────────▼─────────┐  │
│  │           BPF 虚拟机 (内核级包过滤)         │  │
│  │  ┌─────────────────────────────────────┐   │  │
│  │  │  BPF 指令序列 (由过滤器表达式编译)    │   │  │
│  │  │  逐包执行, 决定: ACCEPT / DROP       │   │  │
│  │  └─────────────────────────────────────┘   │  │
│  └────────────────┬───────────────────────────┘  │
│                   │                              │
│  ┌────────────────▼───────────────────────────┐  │
│  │            网卡驱动 (NIC Driver)            │  │
│  │        原始数据包 → BPF → 过滤后传递        │  │
│  └────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────┘
```

**BPF 的三大优势：**

1. **性能极高**：在内核层过滤，避免了数据包在内核与用户空间之间的昂贵拷贝。如果网卡收到的数据包速率是 1 Gbps，但实际关心的只有其中 1%，那么使用 BPF 可以将 99% 的不相关数据包在到达用户空间之前就丢弃。

2. **安全可靠**：BPF 虚拟机只包含有限的指令集（加载、存储、算术、跳转等），不允许无限循环或任意内存访问，保证了内核的稳定性。

3. **标准化**：BPF 语法已经成为类 Unix 系统（Linux、macOS、FreeBSD）以及 Windows（通过 Npcap/WinPcap）上的事实标准，`tcpdump`、`tshark`、`dumpcap` 等工具都使用相同的 BPF 语法。

> 📖 **扩展阅读**：现代 Linux 内核中的 eBPF（extended BPF）是对经典 BPF 的重大扩展，但 Tshark/Wireshark 的捕获过滤器仍使用的是 **经典 BPF（cBPF）**。

### 2.2 BPF 语法彻底解析

BPF 过滤器表达式由**原语（Primitives）**通过**逻辑运算符**组合而成。理解 BPF 语法的关键在于掌握三个核心要素：限定词、标识符和运算符。

#### 2.2.1 语法三要素

```
BPF 表达式 = 原语 [运算符 原语] [运算符 原语] ...

原语 = [类型限定词] [方向限定词] [协议限定词] 标识符
```

三种限定词的详细说明：

**（1）类型限定词（Type Qualifiers）** — "我要过滤什么东西"

| 限定词 | 含义 | 示例 |
|--------|------|------|
| `host` | 主机 IP 地址 | `host 192.168.1.1` |
| `net` | 网络地址/子网 | `net 192.168.1.0/24` |
| `port` | TCP/UDP 端口号 | `port 80` |
| `portrange` | 端口范围 | `portrange 8000-9000` |

**（2）方向限定词（Direction Qualifiers）** — "数据包往哪个方向流动"

| 限定词 | 含义 | 示例 |
|--------|------|------|
| `src` | 源地址/源端口 | `src host 10.0.0.1` |
| `dst` | 目标地址/目标端口 | `dst port 443` |
| `src or dst` | 源或目标（两侧都匹配） | `src or dst port 53` |
| `src and dst` | 源与目标都匹配 | `src and dst port 53` |
| *(省略)* | 默认表示 src or dst | `port 80` 等价于 `src or dst port 80` |

**（3）协议限定词（Protocol Qualifiers）** — "我要捕获哪种协议的数据包"

| 限定词 | 匹配的协议 | 可简写 |
|--------|-----------|--------|
| `ether` | 以太网帧（链路层） | — |
| `ip` | IPv4 数据包 | — |
| `ip6` | IPv6 数据包 | — |
| `arp` | ARP 请求/应答 | — |
| `rarp` | RARP 数据包 | — |
| `tcp` | TCP 数据段 | — |
| `udp` | UDP 数据报 | — |
| `icmp` | ICMP 数据包 | — |
| `icmp6` | ICMPv6 数据包 | — |

> 💡 **注意**：协议限定词会**自动触发**对应的类型限定词。例如，`tcp port 80` 中的 `tcp` 限定了 `port` 仅匹配 TCP 端口，而 `port 80` 则同时匹配 TCP 和 UDP 的 80 端口。

#### 2.2.2 逻辑运算符

| 运算符 | 替代写法 | 含义 | 优先级 |
|--------|---------|------|:------:|
| `and` | `&&` | 逻辑与（同时满足） | 中 |
| `or` | `\|\|` | 逻辑或（满足其一） | 低 |
| `not` | `!` | 逻辑非（取反） | 高 |

优先级从高到低：`not > and > or`

**示例对比：**

```
host 192.168.1.1 and port 80 or port 443
```
解析为：`(host 192.168.1.1 and port 80) or port 443`
即：要么是"来自/去往 192.168.1.1 的 80 端口流量"，要么是"任意主机的 443 端口流量"。

```
host 192.168.1.1 and (port 80 or port 443)
```
解析为：`host 192.168.1.1 and (port 80 or port 443)`
即：来自/去往 192.168.1.1 的 80 或 443 端口流量。

> ⚠️ **强烈建议**：始终使用括号 `()` 明确表达意图，避免因优先级问题导致错误的过滤结果！

#### 2.2.3 高级 BPF 原语一览

| 类别 | 原语 | 格式 | 说明 |
|------|------|------|------|
| 链路层 | `ether host` | `ether host 00:11:22:33:44:55` | 按 MAC 地址过滤 |
| 链路层 | `ether broadcast` | `ether broadcast` | 匹配广播帧 |
| 链路层 | `ether multicast` | `ether multicast` | 匹配组播帧 |
| 链路层 | `vlan` | `vlan 100` | 匹配 VLAN 100 的帧 |
| 网络层 | `ip proto` | `ip proto 1` | IP 协议号 1 (ICMP) |
| 网络层 | `ip[offset:len]` | `ip[9]=6` | IP 头部第 9 字节 = 6 (即协议字段 = TCP) |
| 网络层 | `ip multicast` | `ip multicast` | 匹配 IP 组播地址 |
| 网络层 | `broadcast` | `broadcast` | 匹配链路层广播 |
| 传输层 | `tcp[tcpflags]` | `tcp[tcpflags] & tcp-syn != 0` | 匹配 SYN 标志 |
| 传输层 | `tcp[offset:len]` | `tcp[0:2] > 1024` | 源端口 > 1024 |
| 传输层 | `greater` | `greater 128` | 数据包总长度 > 128 字节 |
| 传输层 | `less` | `less 64` | 数据包总长度 < 64 字节 |

### 2.3 捕获过滤器 vs 显示过滤器：根本区别

这是 Wireshark/Tshark 初学者最常混淆的概念。两者虽然都叫"过滤器"，但工作层面、语法、性能截然不同。

#### 2.3.1 核心区别对照表

| 对比维度 | 捕获过滤器 (Capture Filter) | 显示过滤器 (Display Filter) |
|----------|---------------------------|----------------------------|
| **语法标准** | BPF（Berkeley Packet Filter） | Wireshark 自有语法 |
| **工作层面** | 操作系统内核层 | 用户空间（Wireshark/Tshark 应用层） |
| **过滤时机** | 数据包到达网卡后**立即**过滤 | 数据包已被完整捕获到内存/文件**之后** |
| **被丢弃的包** | **彻底丢弃**，不占内存，不写入文件 | 文件/内存中**仍然存储**，只是不显示 |
| **性能影响** | 极低，内核高效处理 | 需要逐包解析和匹配，内存消耗大 |
| **适用场景** | 高流量环境、长时间抓包、节省磁盘 | 事后分析、灵活查询、复杂匹配 |
| **语法复杂度** | 相对简单，功能受限 | 极其强大，支持深层协议字段匹配 |
| **能否二次修改** | 不能，已丢弃的包无法找回 | 可以，随时修改过滤器重新显示 |

#### 2.3.2 形象比喻

```
捕获过滤器 = 渔网的网眼大小
  → 网眼 10cm：只捕获大于 10cm 的鱼，小鱼直接漏过

显示过滤器 = 从捕到的所有鱼中筛选
  → 捕到 100 条鱼，然后从中挑出红色的鱼
```

#### 2.3.3 同一过滤需求的写法对比

| 需求 | BPF 捕获过滤器 | Wireshark 显示过滤器 |
|------|---------------|---------------------|
| HTTP 流量 | `tcp port 80` | `http` |
| DNS 查询 | `udp port 53` | `dns` |
| 去往某个 IP | `dst host 10.0.0.1` | `ip.dst == 10.0.0.1` |
| SYN 包 | `tcp[tcpflags] & tcp-syn != 0` | `tcp.flags.syn == 1` |
| ICMP 包 | `icmp` | `icmp` |
| 排除 SSH | `not port 22` | `!tcp.port == 22` |
| 特定 MAC 地址 | `ether host aa:bb:cc:dd:ee:ff` | `eth.addr == aa:bb:cc:dd:ee:ff` |

#### 2.3.4 什么时候用哪个？

```
使用捕获过滤器的场景：
  ✅ 千兆/万兆高速网络，包量巨大
  ✅ 需要连续抓包数小时甚至数天
  ✅ 磁盘空间有限，只想保存相关数据
  ✅ 明确知道要什么，不需要事后反悔
  ✅ 隐私/合规要求，不允许捕获无关流量

使用显示过滤器的场景：
  ✅ 事后分析已有的 pcap 文件
  ✅ 需要灵活切换不同视角查看数据
  ✅ 过滤条件涉及深层协议字段（如 HTTP URI）
  ✅ 需要保留原始抓包数据以便回顾
  ✅ 不确定具体要过滤什么，需要探索性分析
```

### 2.4 Tshark 命令行基础

Tshark 是 Wireshark 的命令行版本，拥有与 Wireshark 相同的数据包解析引擎，但无需图形界面。

#### 2.4.1 基本命令格式

```bash
tshark [选项] [捕获过滤器]
```

#### 2.4.2 核心选项速查

| 选项 | 长格式 | 说明 | 示例 |
|------|--------|------|------|
| `-i` | `--interface` | 指定网络接口 | `-i eth0` |
| `-f` | *(仅短格式)* | **指定捕获过滤器** (BPF) | `-f "port 80"` |
| `-Y` | `--display-filter` | 指定显示过滤器 | `-Y "http"` |
| `-w` | *(仅短格式)* | 写入 pcap 文件 | `-w capture.pcap` |
| `-r` | `--read-file` | 读取 pcap 文件 | `-r capture.pcap` |
| `-c` | *(仅短格式)* | 捕获指定数量数据包后停止 | `-c 100` |
| `-a` | `--autostop` | 自动停止条件 | `-a duration:60` |
| `-b` | `--ring-buffer` | 环形缓冲区 | `-b filesize:10240` |
| `-D` | `--list-interfaces` | 列出可用网络接口 | `-D` |
| `-V` | *(仅短格式)* | 详细输出（解析每个字段） | `-V` |
| `-T fields` | `--fields` | 输出指定字段 | `-T fields -e ip.src -e ip.dst` |
| `-E` | `--separator` | 指定字段分隔符 | `-E separator=,` |
| `-q` | *(仅短格式)* | 安静模式（减少输出） | `-q` |
| `-n` | *(仅短格式)* | 禁用名称解析（更快） | `-n` |
| `-p` | `--no-promiscuous-mode` | 不使用混杂模式 | `-p` |

#### 2.4.3 `-f` 选项：捕获滤波器的灵魂

`-f` 后跟的字符串就是 BPF 过滤表达式，它是本章的核心。在命令行中使用时，**务必用引号包裹过滤器表达式**，避免 Shell 误解特殊字符。

```bash
# ✅ 正确：使用引号
tshark -i eth0 -f "port 80" -c 10

# ❌ 错误：没有引号，Shell 可能将某些字符解释为管道或重定向
tshark -i eth0 -f port 80 -c 10

# ✅ 正确：使用单引号（更安全，阻止 Shell 展开变量）
tshark -i eth0 -f 'host 192.168.1.1 and port 80' -c 10

# ✅ 正确：使用双引号（允许 Shell 展开变量）
TARGET_IP="192.168.1.1"
tshark -i eth0 -f "host $TARGET_IP" -c 10
```

---

## 3. 实验环境

### 3.1 软件要求

| 组件 | 版本要求 | 用途 |
|------|---------|------|
| Tshark | 4.0+ | 命令行抓包工具 |
| Tcpdump | 4.9+ | BPF 验证对比工具（可选） |
| Python 3 | 3.8+ | 生成测试流量（可选） |
| Ncat / Netcat | 任意 | 生成 TCP/UDP 测试流量 |
| curl / wget | 任意 | 生成 HTTP 测试流量 |

### 3.2 环境准备

请在实验开始前完成以下环境检查：

#### 步骤 1：确认 Tshark 已安装

```bash
tshark --version
```

预期输出示例：
```
TShark (Wireshark) 4.2.0 ...
```

如果未安装，请执行以下命令：

- **Windows**：安装 Wireshark 时勾选 "TShark" 组件
- **macOS**：`brew install wireshark`
- **Ubuntu/Debian**：`sudo apt install tshark`
- **CentOS/RHEL**：`sudo yum install wireshark`

#### 步骤 2：列出可用网络接口

```bash
tshark -D
```

输出示例：
```
1. \Device\NPF_{...} (Ethernet0)
2. \Device\NPF_{...} (Wi-Fi)
3. \Device\NPF_{...} (Loopback)
```

> 📝 **请记录你的实验接口编号**，本章示例中使用 `eth0` 或 `1`，你需要替换为实际接口。

#### 步骤 3：确认抓包权限

```bash
# Windows：以管理员身份运行终端
# Linux/macOS：检查是否有权限
sudo tshark -i 1 -c 1
```

如果看到类似 `Capturing on 'Ethernet0'` 的输出，说明权限正常。

> ⚠️ **Windows 用户注意**：如果收到 `WinPcap/Npcap` 相关错误，请确保已安装最新版 Npcap（https://npcap.com），安装时勾选 "Install Npcap in WinPcap API-compatible Mode"。

#### 步骤 4：创建实验目录

```bash
mkdir -p ~/wireshark-lab/chapter10
cd ~/wireshark-lab/chapter10
```

### 3.3 实验拓扑说明

本章实验均在本机完成，不涉及多机网络拓扑。我们将通过以下方式生成测试流量：

- **本地环回接口**：用于 localhost 通信测试
- **外部网站请求**：用于真实 Internet 流量测试（如无网络，可使用本地服务模拟）
- **netcat 命令**：用于生成自定义 TCP/UDP 流量

### 3.4 环境验证清单

在继续之前，请逐项确认：

- [ ] `tshark --version` 正常输出版本号
- [ ] `tshark -D` 至少显示一个接口
- [ ] 有管理员权限执行抓包命令
- [ ] 已创建实验目录 `~/wireshark-lab/chapter10`

---

## 4. 实验步骤

### 4.1 实验一：BPF 基础语法入门

> 🎯 **目标**：理解 BPF 过滤器的基本结构，学会编写最简单的捕获过滤器，观察过滤器是否生效。

#### 4.1.1 无过滤器捕获（基线测试）

首先，进行一次无过滤器的捕获，感受一下不设过滤器时数据包的数量：

```bash
# 捕获 20 个任意数据包，安静模式，显示包计数
tshark -i 1 -c 20 -q
```

**预期结果**：你应该看到约 20 个不同类型（TCP、UDP、ARP、DNS 等）的数据包被捕获。

```
Capturing on 'Ethernet0'
20 packets captured
```

> 💡 这 20 个包就是"全网混杂"状态 —— BT下载、系统更新、浏览器流量、后台服务心跳等等，全部混在一起。

#### 4.1.2 第一个捕获过滤器：只捕获 IP 包

```bash
# 只捕获 IPv4 数据包
tshark -i 1 -f "ip" -c 20 -q
```

**观察**：ARP 数据包被排除了，因为 ARP 不是 IP 协议。

#### 4.1.3 只捕获 TCP 包

```bash
tshark -i 1 -f "tcp" -c 20 -q
```

**观察**：UDP、ICMP 数据包都被排除，只留下 TCP 流量。

#### 4.1.4 验证过滤器是否生效

使用 `-V`（详细模式）确认每个包的类型：

```bash
# 捕获 3 个 TCP 包，详细输出
tshark -i 1 -f "tcp" -c 3 -V | grep -E "Protocol|Frame"
```

**预期输出**：每个被捕获的包都应包含 TCP 相关信息。

#### 4.1.5 查看过滤器的编译结果

BPF 过滤器会被编译为 BPF 虚拟机指令。你可以用 tcpdump 查看编译后的指令：

```bash
# 查看 BPF 过滤器编译后的指令码
tcpdump -d "tcp port 80"
```

**输出示例**：
```
(000) ldh      [12]             # 加载以太网帧类型
(001) jeq      #0x86dd  jt 2    # 如果是 IPv6, 跳转到 2
(002) ldb      [23]             # 加载 IP 协议号
(003) jeq      #0x6     jt 4    # 如果是 TCP (协议号 6)
(004) ldh      [20]             # 加载 IP 头部标志+偏移
(005) jset     #0x1fff  jt 8    # 检查是否有分片
...
```

> 📖 这是经典 BPF 的 32 位指令集，每条指令包含操作码、源寄存器和目标操作数。虽然日常不需要手写 BPF 指令，但了解其存在有助于理解为什么有些复杂的过滤逻辑在 BPF 中无法表达。

#### 4.1.6 重要提示：引号的使用

```bash
# 空格和特殊字符必须用引号包裹
tshark -i 1 -f "host 192.168.1.1" -c 5    # ✅

# 包含括号的复杂表达式
tshark -i 1 -f "(port 80 or port 443) and host 10.0.0.1" -c 5    # ✅

# 在 Windows CMD 中，使用双引号
tshark -i 1 -f "port 80" -c 5              # ✅

# 在 PowerShell 中，使用单引号避免变量展开
tshark -i 1 -f 'port 80' -c 5              # ✅
```

---

### 4.2 实验二：host 过滤 — 精准定位主机

> 🎯 **目标**：掌握按 IP 地址和 MAC 地址过滤，能够隔离特定主机的网络流量。

#### 4.2.1 按 IP 地址过滤

**基础语法：** `host <IP地址>`

```bash
# 捕获所有与本机 IP 相关的流量（请替换为你的实际 IP）
tshark -i 1 -f "host 192.168.1.100" -c 10
```

> 💡 `host` 默认匹配**源或目标**（即 `src or dst`）。这对应了双向通信的常见需求：既看到发出去的包，也看到收回来的包。

#### 4.2.2 仅过滤源 IP

**基础语法：** `src host <IP地址>`

```bash
# 仅捕获从指定 IP 发出的数据包
tshark -i 1 -f "src host 192.168.1.100" -c 10
```

**验证**：查看捕获包中的源 IP：

```bash
tshark -i 1 -f "src host 192.168.1.100" -c 10 -T fields -e ip.src
```

> 预期：所有输出的 IP 都是 `192.168.1.100`

#### 4.2.3 仅过滤目标 IP

**基础语法：** `dst host <IP地址>`

```bash
# 仅捕获发往指定 IP 的数据包
tshark -i 1 -f "dst host 192.168.1.100" -c 10
```

**验证**：

```bash
tshark -i 1 -f "dst host 192.168.1.100" -c 10 -T fields -e ip.dst
```

> 预期：所有输出的 IP 都是 `192.168.1.100`

#### 4.2.4 按 MAC 地址（以太网地址）过滤

**基础语法：** `ether host <MAC地址>`

```bash
# 获取本机的 MAC 地址（Windows）
ipconfig /all

# 获取本机的 MAC 地址（Linux/macOS）
ifconfig

# 按 MAC 地址过滤（请替换为实际 MAC）
tshark -i 1 -f "ether host aa:bb:cc:dd:ee:ff" -c 10
```

> 💡 MAC 地址过滤在链路层生效，比 IP 过滤更底层。即使在网络层使用了 NAT、代理等手段改变了 IP，MAC 地址依然是真实的（在同一广播域内）。这在追踪局域网内特定设备时非常有用。

#### 4.2.5 按广播/组播 MAC 过滤

```bash
# 捕获以太网广播帧
tshark -i 1 -f "ether broadcast" -c 10

# 捕获以太网组播帧
tshark -i 1 -f "ether multicast" -c 10

# 捕获广播 IP 包
tshark -i 1 -f "ip broadcast" -c 10
```

#### 4.2.6 实战练习：排查某台服务器是否在对外通信

**场景**：怀疑内网某台 Windows 服务器（192.168.1.50）在未经授权的情况下对外发送数据。

```bash
# 方案 1：实时监控该服务器发出的所有流量，持续 30 秒
tshark -i 1 -f "src host 192.168.1.50" -a duration:30

# 方案 2：保存为文件，便于后续使用 Wireshark 深入分析
tshark -i 1 -f "src host 192.168.1.50" -a duration:30 -w server_outbound.pcap
```

**分析技巧**：

```bash
# 快速查看目标 IP 分布
tshark -r server_outbound.pcap -q -z ip_hosts,tree
```

> 📊 `-z ip_hosts,tree` 会生成 IP 通信的树状统计，一眼看出该服务器都在跟谁聊。

---

### 4.3 实验三：net 过滤 — 按网段批量捕获

> 🎯 **目标**：掌握按子网（CIDR）过滤流量，能够批量隔离整个网段的数据通信。

#### 4.3.1 按子网过滤

**基础语法：** `net <网络地址>/<子网掩码位数>`

```bash
# 捕获 192.168.1.0/24 网段（即 192.168.1.0～192.168.1.255）的所有流量
tshark -i 1 -f "net 192.168.1.0/24" -c 20
```

> 📝 **关键知识点**：`net` 与 `host` 最本质的区别在于，`net` 使用了子网掩码来定义 IP 范围。`/24` 意味着子网掩码为 `255.255.255.0`，即前 24 位是网络位，后 8 位是主机位。

#### 4.3.2 CIDR 记法速查

| CIDR | 子网掩码 | 可用主机数 | 典型场景 |
|:----:|----------|:---------:|---------|
| /8 | 255.0.0.0 | 16,777,214 | A 类大网（如 10.0.0.0/8） |
| /16 | 255.255.0.0 | 65,534 | B 类网（如 172.16.0.0/16） |
| /24 | 255.255.255.0 | 254 | C 类网（最常见的局域网） |
| /28 | 255.255.255.240 | 14 | 小型子网 |
| /32 | 255.255.255.255 | 1 | 单个 IP（等价于 host） |

#### 4.3.3 限定源网络或目标网络

```bash
# 只捕获来自 10.0.0.0/8 网络的流量
tshark -i 1 -f "src net 10.0.0.0/8" -c 20

# 只捕获发送到 192.168.0.0/16 网络的流量
tshark -i 1 -f "dst net 192.168.0.0/16" -c 20

# 捕获两个网段之间的通信
tshark -i 1 -f "src net 192.168.1.0/24 and dst net 10.0.0.0/8" -c 20
```

#### 4.3.4 实战练习：监控办公网段的上网行为

**场景**：你是网络管理员，需要了解办公网段（192.168.10.0/24）访问外网的 HTTP/HTTPS 流量情况。

```bash
# 捕获办公网段的 Web 流量，持续 60 秒
tshark -i 1 -f "src net 192.168.10.0/24 and (port 80 or port 443)" \
  -a duration:60 -w office_web.pcap
```

**事后快速分析**：

```bash
# 查看 HTTP 请求的主机名
tshark -r office_web.pcap -Y "http.request" -T fields \
  -e ip.src -e http.host 2>/dev/null

# 统计访问域名 TOP 10
tshark -r office_web.pcap -Y "http.request" -T fields \
  -e http.host 2>/dev/null | sort | uniq -c | sort -rn | head -10
```

---

### 4.4 实验四：port 过滤 — 按端口号定位服务

> 🎯 **目标**：掌握按 TCP/UDP 端口过滤，能够隔离特定服务的网络流量。

#### 4.4.1 基础端口过滤

**基础语法：** `port <端口号>`

```bash
# 捕获 HTTP 流量（TCP 80 端口）
tshark -i 1 -f "port 80" -c 20

# 捕获 HTTPS 流量（TCP 443 端口）
tshark -i 1 -f "port 443" -c 20

# 捕获 DNS 流量（UDP 53 端口）
tshark -i 1 -f "port 53" -c 20
```

> ⚠️ 注意：`port 53` 会同时匹配 TCP/53 和 UDP/53。对于 DNS，通常只需要 UDP/53（常规查询），但有时 DNS over TCP 也需要关注（如区域传输、大响应）。

#### 4.4.2 限定协议的端口过滤

```bash
# 只捕获 TCP 80 端口（排除 UDP 80）
tshark -i 1 -f "tcp port 80" -c 20

# 只捕获 UDP 53 端口（排除 TCP 53，即排除 DNS 区域传输）
tshark -i 1 -f "udp port 53" -c 20
```

#### 4.4.3 源端口与目标端口

```bash
# 仅源端口为 443（服务器发出的 HTTPS 响应）
tshark -i 1 -f "src port 443" -c 20

# 仅目标端口为 80（客户端发出的 HTTP 请求）
tshark -i 1 -f "dst port 80" -c 20

# 源和目标端口都在 1024 以上（通常是客户端间通信）
tshark -i 1 -f "src portrange 1024-65535 and dst portrange 1024-65535" -c 20
```

#### 4.4.4 端口范围过滤

**基础语法：** `portrange <起始端口>-<结束端口>`

```bash
# 捕获 8000-9000 端口的流量
tshark -i 1 -f "portrange 8000-9000" -c 20

# 捕获 6881-6889 端口的流量（典型 BT 下载端口范围）
tshark -i 1 -f "tcp portrange 6881-6889" -c 20
```

#### 4.4.5 常见服务端口速查表

| 服务 | 端口 | 协议 | BPF 表达式 |
|------|:---:|------|-----------|
| HTTP | 80 | TCP | `tcp port 80` |
| HTTPS | 443 | TCP | `tcp port 443` |
| SSH | 22 | TCP | `tcp port 22` |
| FTP 控制 | 21 | TCP | `tcp port 21` |
| FTP 数据 | 20 | TCP | `tcp port 20` |
| SMTP | 25 | TCP | `tcp port 25` |
| DNS | 53 | UDP/TCP | `port 53` |
| DHCP | 67,68 | UDP | `port 67 or port 68` |
| NTP | 123 | UDP | `udp port 123` |
| MySQL | 3306 | TCP | `tcp port 3306` |
| PostgreSQL | 5432 | TCP | `tcp port 5432` |
| Redis | 6379 | TCP | `tcp port 6379` |
| RDP | 3389 | TCP | `tcp port 3389` |
| SMB | 445 | TCP | `tcp port 445` |
| LDAP | 389 | TCP | `tcp port 389` |
| LDAPS | 636 | TCP | `tcp port 636` |

#### 4.4.6 实战练习：分析服务器的对外开放端口

**场景**：你怀疑一台 Web 服务器（假设运行在本地 localhost）除了 80 和 443 之外还可能暴露了其他端口。

首先，在本机启动一个简单的 HTTP 服务和 SSH 服务（或模拟端口监听）：

```bash
# 终端 1：启动一个 Python HTTP 服务（端口 8080）
python3 -m http.server 8080

# 终端 2：同时监听 80、443、8080 端口的流量
# 使用 127.0.0.1 的环回接口（需要支持 loopback 抓包）
tshark -i <loopback_interface> -f "host 127.0.0.1 and (port 80 or port 443 or port 8080)" -c 50
```

**生成测试流量**：

```bash
# 终端 3：模拟不同端口的请求
curl http://127.0.0.1:8080/
curl -k https://127.0.0.1:443/  2>/dev/null
```

---

### 4.5 实验五：proto 过滤 — 按协议类型捕获

> 🎯 **目标**：掌握按网络协议类型进行过滤，理解各协议在 TCP/IP 协议栈中的位置。

#### 4.5.1 基本协议过滤

```bash
# 只捕获 ARP 协议数据包
tshark -i 1 -f "arp" -c 20

# 只捕获 ICMP（Ping）协议数据包
tshark -i 1 -f "icmp" -c 20

# 只捕获 IPv6 数据包
tshark -i 1 -f "ip6" -c 20

# 只捕获 STP（生成树协议）数据包
tshark -i 1 -f "stp" -c 20
```

#### 4.5.2 按 IP 协议号过滤

有时需要捕获某个特定 IP 协议号的数据包（如 OSPF 使用协议号 89，GRE 使用协议号 47）：

```bash
# IP 协议号为 1 = ICMP
tshark -i 1 -f "ip proto 1" -c 20

# IP 协议号为 6 = TCP
tshark -i 1 -f "ip proto 6" -c 20

# IP 协议号为 17 = UDP
tshark -i 1 -f "ip proto 17" -c 20

# IP 协议号为 89 = OSPF
tshark -i 1 -f "ip proto 89" -c 20

# IP 协议号为 47 = GRE
tshark -i 1 -f "ip proto 47" -c 20
```

**常用 IP 协议号速查**：

| 协议号 | 协议名称 | 说明 |
|:------:|---------|------|
| 1 | ICMP | Internet 控制消息协议 |
| 2 | IGMP | Internet 组管理协议 |
| 6 | TCP | 传输控制协议 |
| 17 | UDP | 用户数据报协议 |
| 41 | IPv6 | IPv6 封装 |
| 47 | GRE | 通用路由封装 |
| 50 | ESP | IPsec 封装安全载荷 |
| 51 | AH | IPsec 认证头 |
| 89 | OSPF | 开放最短路径优先 |

#### 4.5.3 按以太网帧类型过滤

```bash
# 以太网类型 0x0800 = IPv4
tshark -i 1 -f "ether proto 0x0800" -c 20

# 以太网类型 0x0806 = ARP
tshark -i 1 -f "ether proto 0x0806" -c 20

# 以太网类型 0x86dd = IPv6
tshark -i 1 -f "ether proto 0x86dd" -c 20

# 以太网类型 0x8100 = VLAN tagged frame
tshark -i 1 -f "ether proto 0x8100" -c 20
```

#### 4.5.4 按 TCP 标志位过滤（高级）

TCP 标志位过滤是网络排错中最常用的高级技巧之一。BPF 允许通过字节偏移来精确匹配 TCP 头部中的标志位字段。

**TCP 头部结构（关键部分）**：
```
Byte 12: | Reserved (4 bits) | Data Offset (4 bits) |
Byte 13: | CWR | ECE | URG | ACK | PSH | RST | SYN | FIN |
```

```bash
# 捕获所有 SYN 包（TCP 连接请求）
tshark -i 1 -f "tcp[tcpflags] & (tcp-syn) != 0" -c 20

# 捕获 SYN-ACK 包（TCP 连接建立第二步）
tshark -i 1 -f "tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)" -c 20

# 捕获 RST 包（TCP 连接重置）
tshark -i 1 -f "tcp[tcpflags] & (tcp-rst) != 0" -c 20

# 捕获 FIN 包（TCP 连接关闭）
tshark -i 1 -f "tcp[tcpflags] & (tcp-fin) != 0" -c 20

# 捕获 PSH 包（立即推送数据）
tshark -i 1 -f "tcp[tcpflags] & (tcp-push) != 0" -c 20

# 捕获仅 SYN 的包（不含 ACK，即第一次握手）
tshark -i 1 -f "tcp[tcpflags] == tcp-syn" -c 20
```

> 🔬 **深度理解**：`tcp[tcpflags] & (tcp-syn) != 0` 的含义是：读取 TCP 头部第 14 字节（从 0 开始计数的第 13 字节）的标志位字段，按位与 `tcp-syn`（值为 0x02），如果结果不为 0，说明 SYN 标志被置位。

#### 4.5.5 按数据包大小过滤

```bash
# 捕获大于 1500 字节的数据包（可能是巨帧问题）
tshark -i 1 -f "greater 1500" -c 20

# 捕获小于 64 字节的数据包（可能是碎片化攻击）
tshark -i 1 -f "less 64" -c 20

# 捕获在 100-500 字节之间的数据包
tshark -i 1 -f "greater 100 and less 500" -c 20
```

#### 4.5.6 按 VLAN 过滤

```bash
# 仅捕获 VLAN 100 的帧
tshark -i 1 -f "vlan 100" -c 20

# 捕获 VLAN 100 中特定端口的数据
tshark -i 1 -f "vlan 100 and port 80" -c 20
```

---

### 4.6 实验六：组合过滤器 — 逻辑运算的艺术

> 🎯 **目标**：掌握使用 `and`、`or`、`not` 等逻辑运算符组合多个过滤条件，构建精确的捕获过滤器。

#### 4.6.1 逻辑与（AND）— 同时满足

```bash
# 来自特定 IP 的 HTTP 流量
tshark -i 1 -f "src host 192.168.1.50 and tcp port 80" -c 20

# 两个子网之间通过特定端口的通信
tshark -i 1 -f "src net 10.0.0.0/8 and dst net 192.168.0.0/16 and tcp port 443" -c 20

# 等效写法（使用 &&）
tshark -i 1 -f "src host 192.168.1.50 && tcp port 80" -c 20
```

#### 4.6.2 逻辑或（OR）— 满足其一

```bash
# 捕获 HTTP 或 HTTPS 流量
tshark -i 1 -f "tcp port 80 or tcp port 443" -c 20

# 等效写法（使用 ||）
tshark -i 1 -f "tcp port 80 || tcp port 443" -c 20

# 捕获 DNS 或 DHCP 流量（常见网络服务）
tshark -i 1 -f "port 53 or port 67 or port 68" -c 20
```

#### 4.6.3 逻辑非（NOT）— 排除

```bash
# 捕获除了 SSH (22) 之外的所有 TCP 流量
tshark -i 1 -f "tcp and not port 22" -c 20

# 等效写法
tshark -i 1 -f "tcp and ! port 22" -c 20

# 排除整个网段
tshark -i 1 -f "not net 10.0.0.0/8" -c 20
```

#### 4.6.4 优先级与括号

**这是 BPF 新手最容易出错的地方！** 务必使用括号明确优先级。

```bash
# ❌ 歧义写法：意图是 "来自 A 的 80 端口 或 来自 B 的 443 端口"
tshark -i 1 -f "src host 192.168.1.10 and port 80 or src host 192.168.1.20 and port 443" -c 20

# 实际被解析为：
# (src host 192.168.1.10 and port 80) or (src host 192.168.1.20 and port 443)
# 这刚好是意图！但不要依赖巧合，始终用括号明确。

# ✅ 正确的写法：使用括号明确表达意图
tshark -i 1 -f "(src host 192.168.1.10 and port 80) or (src host 192.168.1.20 and port 443)" -c 20
```

#### 4.6.5 实战：构建综合过滤表达式

**场景**：监控内网两台 Web 服务器（192.168.1.10 和 192.168.1.11），只关心它们的 HTTP/HTTPS 流量和 ICMP 健康检查，但不包括 SSH 管理流量。

```bash
tshark -i 1 -f "(host 192.168.1.10 or host 192.168.1.11) and ((port 80 or port 443) or icmp) and not port 22" \
  -a duration:60 -w web_servers.pcap
```

**过滤器分解**：
```
(host 192.168.1.10 or host 192.168.1.11)     ← 两台目标服务器
  and
((port 80 or port 443) or icmp)               ← HTTP/HTTPS 或 ICMP
  and
not port 22                                    ← 排除 SSH
```

#### 4.6.6 更多组合示例

```bash
# 捕获来自外网（非内网）的 TCP SYN 扫描行为
tshark -i 1 -f "not src net 192.168.0.0/16 and tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] == tcp-syn" -c 100

# 捕获 DNS 查询和对应的 ICMP 不可达
tshark -i 1 -f "(port 53 and udp) or (icmp and icmp[0] = 3)" -c 50

# 捕获 80 端口的请求但排除来自搜索引擎爬虫的 IP（请替换为实际爬虫 IP 段）
tshark -i 1 -f "port 80 and not src net 66.249.64.0/20" -c 50
```

---

### 4.7 实验七：常见 BPF 实战场景

> 🎯 **目标**：将所学知识应用到真实网络运维和安全分析场景中。

#### 4.7.1 场景一：抓取完整的 TCP 三次握手

```bash
# 抓取与特定 IP 建立 TCP 连接的三次握手
# 第一步(通常不需要特殊过滤器，因为三次握手的 SYN/SYN-ACK/ACK 都是 TCP 包)
tshark -i 1 -f "host 192.168.1.1 and tcp" -c 100 -w tcp_handshake.pcap

# 只看握手包：SYN, SYN-ACK, ACK
tshark -r tcp_handshake.pcap -Y "tcp.flags.syn == 1 or (tcp.flags.syn == 0 and tcp.flags.ack == 1 and tcp.len == 0)" 2>/dev/null
```

#### 4.7.2 场景二：检测 ARP 欺骗攻击

```bash
# ARP 欺骗的特征：短时间内大量 ARP 响应
tshark -i 1 -f "arp" -a duration:30 -w arp_check.pcap

# 分析 ARP 响应来源
tshark -r arp_check.pcap -Y "arp.opcode == 2" -T fields \
  -e arp.src.proto_ipv4 -e arp.src.hw_mac 2>/dev/null | sort | uniq -c | sort -rn
```

> 如果同一个 IP 关联了多个不同的 MAC 地址，那就是 ARP 欺骗的典型特征。

#### 4.7.3 场景三：检测端口扫描行为

```bash
# 捕获发往本机的 SYN 包（端口扫描的特征）
# 排除已知的正常通信主机
tshark -i 1 -f "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] == tcp-syn" \
  -a duration:60 -w syn_scan.pcap

# 分析：按源 IP 统计 SYN 包数量，大量 SYN 的 IP 可能是扫描器
tshark -r syn_scan.pcap -Y "tcp.flags.syn == 1" -T fields \
  -e ip.src -e tcp.dstport 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -10
```

#### 4.7.4 场景四：HTTP 明文密码嗅探

> ⚠️ **此实验仅限教学环境，严禁在生产网络中使用！**

```bash
# 捕获 HTTP POST 请求（通常包含登录表单提交）
tshark -i 1 -f "tcp port 80" -a duration:30 -w http_capture.pcap

# 查找 POST 请求中的表单数据
tshark -r http_capture.pcap -Y "http.request.method == POST" -T fields \
  -e ip.src -e http.host -e http.request.uri -e http.file_data 2>/dev/null
```

> 🔒 **安全教训**：这就是为什么必须使用 HTTPS 的原因 —— HTTP 明文传输意味着任何能在网络中抓包的人都能看到密码。

#### 4.7.5 场景五：分析网络延迟问题

```bash
# 同时捕获 ICMP 和特定服务的 TCP 流量
tshark -i 1 -f "icmp or (host 8.8.8.8 and tcp port 443)" \
  -a duration:60 -w latency_check.pcap

# 分析 TCP 连接的 RTT
tshark -r latency_check.pcap -Y "tcp.analysis.ack_rtt" -T fields \
  -e frame.number -e tcp.analysis.ack_rtt 2>/dev/null
```

#### 4.7.6 场景六：捕获 DHCP 过程（排查 IP 获取问题）

```bash
# DHCP 使用 UDP 端口 67（服务器）和 68（客户端）
tshark -i 1 -f "port 67 or port 68" -a duration:30 -w dhcp_capture.pcap

# 提取 DHCP 消息类型
tshark -r dhcp_capture.pcap -Y "bootp.option.dhcp" -T fields \
  -e frame.number -e ip.src -e ip.dst -e bootp.option.dhcp 2>/dev/null
```

> 💡 DHCP 的四个步骤（DORA）：Discover → Offer → Request → Acknowledgment。如果在抓包中只看到 Discover 而没看到 Offer，说明 DHCP 服务器没有响应。

#### 4.7.7 场景七：大流量环境下的捕获策略

```bash
# 使用环形缓冲区，每 50MB 一个文件，最多 10 个文件
tshark -i 1 -f "port 80 or port 443" \
  -b filesize:51200 -b files:10 \
  -w ring_buffer_capture.pcap
```

```bash
# 结合 autostop 条件，捕获到 10000 个包或 5 分钟后自动停止
tshark -i 1 -f "tcp" -c 10000 -a duration:300 -w auto_stop.pcap
```

#### 4.7.8 综合实验：完整的数据包捕获工作流

下面是一次完整的数据包分析工作流演示：

```bash
# ============================================================
# 完整工作流：从捕获到分析
# ============================================================

# 步骤 1：用 BPF 过滤器精准捕获目标流量
tshark -i 1 -f "(host 192.168.1.100 or host 192.168.1.200) and (port 80 or port 443 or port 53)" \
  -a duration:120 -w step1_capture.pcap

# 步骤 2：查看捕获文件的统计信息
tshark -r step1_capture.pcap -q -z io,phs

# 步骤 3：应用显示过滤器进行深入分析
# 3a: 查看所有 HTTP 请求
tshark -r step1_capture.pcap -Y "http.request" -T fields \
  -e frame.time -e ip.src -e http.host -e http.request.uri 2>/dev/null

# 3b: 查看 DNS 查询统计
tshark -r step1_capture.pcap -Y "dns.flags.response == 0" -T fields \
  -e dns.qry.name 2>/dev/null | sort | uniq -c | sort -rn

# 3c: 导出统计为 CSV（便于 Excel 进一步分析）
tshark -r step1_capture.pcap -Y "http.request" -T fields \
  -E header=y -E separator=, \
  -e frame.time -e ip.src -e ip.dst -e http.host -e http.request.uri \
  2>/dev/null > http_requests.csv

echo "分析完成！请查看 http_requests.csv"
```

---

## 5. 解题技巧

在实际工作中使用捕获过滤器时，以下技巧能帮你事半功倍。

### 5.1 先宽后紧原则

捕获前先放宽条件，确保不会遗漏关键数据包，捕获完成后再用显示过滤器逐步收紧。

```
❌ 错误做法：一上来就写一个极其复杂的 BPF 过滤器
   → 风险：如果过滤器有逻辑错误，可能漏掉关键证据

✅ 正确做法：
   1. 先用宽松的过滤器（如只限 IP/端口范围）捕获
   2. 保存为 pcap 文件
   3. 用灵活的显示过滤器层层筛选
```

### 5.2 使用 tcpdump 验证 BPF 表达式

在 Tshark 上使用前，可以先用 tcpdump 快速验证过滤器语法是否正确：

```bash
# 如果 tcpdump 能正确解析，Tshark 也一定能
tcpdump -d "你的过滤器表达式"

# 如果输出 BPF 指令，说明语法正确
# 如果输出 "syntax error"，说明表达式有问题
```

### 5.3 善用查看接口信息

```bash
# 查看接口详细信息（IP、MAC、速率等）
tshark -D

# 查看接口的统计信息
tshark -i 1 -a duration:5 -q -z io,stat,1
```

### 5.4 BPF 表达式的调试方法

```bash
# 方法 1：先不加过滤器，看都能捕获到什么
tshark -i 1 -c 100

# 方法 2：逐步添加条件，观察变化
tshark -i 1 -f "ip" -c 50
tshark -i 1 -f "host 10.0.0.1" -c 50
tshark -i 1 -f "host 10.0.0.1 and tcp" -c 50
tshark -i 1 -f "host 10.0.0.1 and tcp and port 80" -c 50

# 方法 3：使用 -q 查看捕获计数，确认过滤器是否在工作
tshark -i 1 -f "host 8.8.8.8" -c 100 -q
# 如果输出 "0 packets captured"，可能是过滤器太严格
```

### 5.5 捕获过滤器的局限性

了解 BPF 做不到的事情，避免浪费时间：

```
BPF 捕获过滤器 做不到 的事情：
  ❌ 按 HTTP URL 路径过滤（如 /api/login）
  ❌ 按 HTTP 请求方法过滤（GET/POST）
  ❌ 按 HTTP Host 头过滤
  ❌ 按 DNS 查询域名过滤
  ❌ 按应用层 Payload 内容过滤（如包含 "password" 的数据包）
  ❌ 按 SSL/TLS 证书信息过滤

  → 这些只能用 显示过滤器（-Y）实现！
```

### 5.6 Windows 用户的特殊注意事项

```bash
# Windows CMD 中，管道符 | 需要转义或在引号内
tshark -i 1 -f "port 80 or port 443" -c 10   # ✅

# PowerShell 中，建议使用单引号
tshark -i 1 -f 'port 80 or port 443' -c 10   # ✅

# 接口名称含空格时需要引号
tshark -i "Ethernet 2" -f "port 80" -c 10     # ✅
```

### 5.7 提高捕获效率的实用建议

1. **始终使用 `-n` 禁用名称解析**：DNS 反向查询会严重拖慢抓包速度
2. **使用 `-q` 安静模式**：如果只需要统计信息而非详细包内容
3. **合理使用 `-s` 快照长度**：`-s 0` 表示捕获完整包，`-s 96` 只捕获前 96 字节（包含所有头部信息）
4. **使用环形缓冲区 `-b`**：长时间抓包时防止磁盘被写满
5. **在高速网络中使用 `dumpcap`**：`dumpcap` 是 Wireshark 自带的轻量级抓包工具，比 Tshark 更快

---

## 6. 防御措施

> 🔒 本节从**防守方**视角，讲解如何防范利用数据包捕获进行的信息窃取和网络侦察。

### 6.1 加密通信：最根本的防御

攻击者即使捕获了数据包，如果内容被加密，也无法直接读取。

| 协议 | 明文版本 | 加密版本 | 加密层级 |
|------|---------|---------|---------|
| Web | HTTP (80) | HTTPS/TLS (443) | 传输层 |
| 远程登录 | Telnet (23) | SSH (22) | 应用层 |
| 文件传输 | FTP (21) | SFTP/SCP (22) | 应用层 |
| 邮件 | SMTP (25) | SMTPS (465/587) | 传输层 |
| DNS | DNS (53) | DNS over HTTPS (443) | 应用层 |
| 数据库 | MySQL (3306) | MySQL over TLS | 传输层 |

```bash
# 管理者：检查是否有服务在监听明文协议端口
netstat -tlnp | grep -E ':23 |:21 |:25 '

# 网络层：检查网络中明文密码的传输
# (仅限授权的安全审计)
tshark -i 1 -f "tcp port 21 or tcp port 23 or tcp port 25" -a duration:30 -w plaintext_check.pcap
```

### 6.2 网络分段与隔离

```bash
# 使用 VLAN 将不同安全等级的设备物理隔离
# 敏感服务器（数据库、财务系统）部署在独立 VLAN
# 通过 ACL 限制跨 VLAN 访问

# 检查当前网络中的 VLAN 流量
tshark -i 1 -f "vlan" -c 10
```

### 6.3 端口安全与 MAC 地址过滤

```bash
# 交换机上配置端口安全（Cisco 示例）
# interface GigabitEthernet0/1
#   switchport port-security
#   switchport port-security maximum 1
#   switchport port-security mac-address sticky
#   switchport port-security violation shutdown

# 监控是否有 MAC 地址泛洪攻击
tshark -i 1 -f "ether broadcast" -a duration:10 -q -z io,stat,1
```

### 6.4 检测混杂模式网卡

攻击者通常需要将网卡设置为混杂模式才能捕获不属于自己的数据包。

```bash
# Linux 上检查网卡是否处于混杂模式
ip link show | grep -i promisc

# 或
ifconfig | grep -i promisc
```

### 6.5 入侵检测系统（IDS）规则示例

在 Snort/Suricata 等 IDS 中，可以配置规则检测可疑的数据包捕获行为：

```
# Snort 规则示例：检测大量 ARP 请求（可能的 ARP 扫描 / 嗅探前奏）
alert tcp any any -> any any (msg:"Possible Port Scan Detected"; \
  flags:S; threshold:type threshold, track by_src, count 20, seconds 5; \
  sid:1000001;)
```

### 6.6 安全审计检查清单

作为网络安全管理员，定期检查以下内容：

- [ ] 所有 Web 服务是否强制使用 HTTPS
- [ ] 是否已禁用 Telnet、FTP 等明文协议
- [ ] SSH 是否使用密钥认证而非密码
- [ ] 关键网络段是否部署了 VLAN 隔离
- [ ] 交换机端口是否配置了端口安全
- [ ] 是否部署了网络监控（NetFlow/sFlow）以检测异常流量模式
- [ ] 是否有定期的网络抓包安全审计流程
- [ ] 员工是否接受过网络安全意识培训

---

## 7. 课后练习

### 练习一：选择题

**1. 以下哪个 BPF 表达式用于捕获从 192.168.1.1 发出的所有 TCP 流量？**

A. `src host 192.168.1.1 and tcp`
B. `dst host 192.168.1.1 and tcp`
C. `host 192.168.1.1 or tcp`
D. `tcp and host 192.168.1.1 and src`

**2. BPF 表达式 `port 80 or port 443` 捕获的是什么？**

A. 仅 TCP 端口 80 和 443
B. TCP 和 UDP 的端口 80 和 443
C. 仅 UDP 端口 80 和 443
D. 端口 80 到 443 的所有流量

**3. 要排除 22 端口的 SSH 流量，正确的 BPF 表达式是？**

A. `port not 22`
B. `not port 22`
C. `! port 22`
D. `exclude port 22`

**4. 捕获过滤器与显示过滤器的主要区别是？**

A. 语法不同
B. 捕获过滤器在内核层工作，显示过滤器在用户层工作
C. 捕获过滤器更快
D. 以上都是

**5. `tcp[tcpflags] & tcp-syn != 0` 的含义是？**

A. 捕获所有 TCP 包
B. 捕获设置了 SYN 标志的 TCP 包
C. 捕获不包含 SYN 标志的 TCP 包
D. 捕获仅设置 SYN 标志的包（不含 ACK）

> *答案见本章末尾*

### 练习二：实操题

**任务 1：编写一个 BPF 过滤器，只捕获 TCP 80 端口和 UDP 53 端口的流量**

<details>
<summary>点击查看答案</summary>

```bash
tshark -i 1 -f "(tcp port 80) or (udp port 53)" -c 20
```
</details>

**任务 2：你的网段是 10.10.0.0/16，编写过滤器排除这个网段，只捕获来自外网的流量**

<details>
<summary>点击查看答案</summary>

```bash
tshark -i 1 -f "not net 10.10.0.0/16" -c 20
# 或
tshark -i 1 -f "not src net 10.10.0.0/16 and not dst net 10.10.0.0/16" -c 20
```
</details>

**任务 3：编写一个过滤器，捕获所有 TCP SYN 扫描行为（仅 SYN 包，来源非内网 192.168.0.0/16）**

<details>
<summary>点击查看答案</summary>

```bash
tshark -i 1 -f "tcp[tcpflags] == tcp-syn and not src net 192.168.0.0/16" -c 20
```
</details>

**任务 4：监控两台 Web 服务器（192.168.1.10:80 和 192.168.1.11:443），捕获它们的流量并保存到文件**

<details>
<summary>点击查看答案</summary>

```bash
tshark -i 1 -f "host 192.168.1.10 and tcp port 80 or host 192.168.1.11 and tcp port 443" \
  -a duration:60 -w web_monitor.pcap
```
</details>

### 练习三：故障排查场景

**场景**：用户报告无法访问 `https://example.com`。请设计一个逐层排查的数据包捕获方案。

<details>
<summary>点击查看排查思路</summary>

```bash
# 步骤 1：检查 DNS 是否正常解析
tshark -i 1 -f "port 53" -c 10
# 预期：看到 DNS 查询和响应

# 步骤 2：检查是否能到达目标 IP（假设为 93.184.216.34）
tshark -i 1 -f "host 93.184.216.34" -c 10
# 预期：看到 TCP SYN 包发出

# 步骤 3：检查 TCP 握手是否完成
tshark -i 1 -f "host 93.184.216.34 and tcp" -c 10
# 预期：看到 SYN → SYN-ACK → ACK 的完整三次握手

# 步骤 4：检查 TLS 握手
tshark -i 1 -f "host 93.184.216.34 and port 443" -c 20 -w tls_debug.pcap
# 用 Wireshark 打开 tls_debug.pcap 分析 TLS Client Hello / Server Hello
```
</details>

---

## 8. FAQ

### Q1：为什么我的捕获过滤器明明语法正确，却一个包都抓不到？

**A**：可能的原因有：
1. **接口选错了**：使用 `tshark -D` 确认接口编号
2. **过滤器条件太严格**：尝试放宽条件排查
3. **没有流量经过该接口**：同时运行 `ping 8.8.8.8` 生成流量测试
4. **权限不足**：需要管理员/root 权限才能抓包
5. **混杂模式未开启**：默认情况下可能只捕获本机流量（使用 `-p` 关闭混杂模式时）

```bash
# 调试方法：先用最宽松的条件确认能抓包
tshark -i 1 -c 5
# 如果这一步有输出，再逐步收紧过滤条件
```

### Q2：捕获过滤器和显示过滤器的语法能混用吗？

**A**：不能。BPF 和 Wireshark 显示过滤器是两套完全不同的语法体系。`-f` 只能接受 BPF 语法，`-Y` 只能接受 Wireshark 显示过滤器语法。但可以同时使用：

```bash
# -f：捕获时过滤（BPF 语法）
# -Y：显示时过滤（Wireshark 语法）
tshark -i 1 -f "port 80" -Y "http.request.method == GET" -c 10
```

### Q3：如何在 Windows 上抓取本地回环（127.0.0.1）流量？

**A**：Windows 默认不提供回环抓包支持。需要安装 **Npcap** 而非 WinPcap，并在安装时勾选 "Support loopback traffic"。

```bash
# 安装 Npcap 后，回环接口会出现在列表中
tshark -D | find "loopback"    # Windows CMD
tshark -D | grep loopback      # Git Bash / PowerShell with grep

# 使用回环接口
tshark -i <loopback_interface_id> -f "host 127.0.0.1 and port 8080" -c 10
```

### Q4：如何在 Tshark 中实现"捕获所有 TCP 80 端口的流量，但不包括来自 IP X 的"？

**A**：

```bash
tshark -i 1 -f "tcp port 80 and not src host X.X.X.X" -c 20
```

### Q5：`port 53` 和 `udp port 53` 有什么区别？

**A**：`port 53` 同时匹配 TCP 53 和 UDP 53。DNS 查询通常使用 UDP 53，DNS 区域传输和大于 512 字节的响应使用 TCP 53。如果只想捕获常规 DNS 查询，使用 `udp port 53` 更精确。

### Q6：如何处理名称解析导致的抓包速度变慢？

**A**：使用 `-n` 参数禁用所有名称解析：

```bash
# 不禁用解析（慢）：Tshark 会尝试反向 DNS 查询每个 IP
tshark -i 1 -f "port 80" -c 100

# 禁用解析（快）：直接显示 IP 地址
tshark -n -i 1 -f "port 80" -c 100
```

### Q7：抓包文件太大怎么办？

**A**：使用 `-b` 环形缓冲区和 `-a` 自动停止：

```bash
# 方案 A：环形缓冲区，10 个文件，每个 10MB
tshark -i 1 -f "port 80" -b filesize:10240 -b files:10 -w ring.pcap

# 方案 B：定时分割
tshark -i 1 -f "port 80" -b duration:300 -w timed.pcap

# 方案 C：只保留最新 N 个包
tshark -i 1 -f "port 80" -b files:1 -w single.pcap
```

### Q8：BPF 过滤器有长度限制吗？

**A**：理论上有。过长的 BPF 表达式可能导致编译后的指令超出 BPF 虚拟机的指令数限制（经典 BPF 通常限制为 4096 条指令）。实际上正常的过滤器表达式不会触及这个限制。

---

## 9. 总结 + 检查清单

### 📝 本章核心知识点回顾

```
┌──────────────────────────────────────────────────────────────────┐
│                    第10章 知识体系全景图                           │
├──────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌─────────────┐    ┌─────────────┐    ┌──────────────────────┐  │
│  │  BPF 语法   │    │  Tshark CLI │    │  实战场景             │  │
│  ├─────────────┤    ├─────────────┤    ├──────────────────────┤  │
│  │ • host/net  │    │ • -f 选项   │    │ • 三次握手分析        │  │
│  │ • port/     │    │ • -i 接口   │    │ • ARP 欺骗检测        │  │
│  │   portrange │    │ • -w 写入   │    │ • 端口扫描检测        │  │
│  │ • src/dst   │    │ • -c 计数   │    │ • HTTP 明文嗅探       │  │
│  │ • proto     │    │ • -a 自停   │    │ • DHCP 排错           │  │
│  │ • tcpflags  │    │ • -b 环形   │    │ • 延迟分析            │  │
│  │ • greater/  │    │ • -n 无解析 │    │ • 完整分析工作流      │  │
│  │   less      │    │ • -D 列接口 │    │                       │  │
│  │ • 逻辑运算  │    │ • -q 安静   │    │                       │  │
│  │   and/or/not│    │ • -V 详细   │    │                       │  │
│  └─────────────┘    └─────────────┘    └──────────────────────┘  │
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐    │
│  │              捕获过滤器 vs 显示过滤器                      │    │
│  │  ───────────────────────────────────────────────────      │    │
│  │  捕获过滤器(BPF):  内核层 → 丢弃 → 不可恢复 → 高性能      │    │
│  │  显示过滤器(DF):   用户层 → 隐藏 → 可恢复   → 灵活强大    │    │
│  └──────────────────────────────────────────────────────────┘    │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
```

### ✅ 学习完成检查清单

仔细核对以下每一项，确保你已经掌握了本章的核心技能：

| # | 检查项 | 状态 |
|:-:|--------|:----:|
| 1 | 我能解释 BPF（Berkeley Packet Filter）的工作原理 | ☐ |
| 2 | 我能说出捕获过滤器和显示过滤器的 3 个本质区别 | ☐ |
| 3 | 我能正确编写 host 过滤表达式（src/dst/ether host） | ☐ |
| 4 | 我能正确编写 net 过滤表达式（含 CIDR 记法） | ☐ |
| 5 | 我能正确编写 port/portrange 过滤表达式 | ☐ |
| 6 | 我能正确编写 proto 过滤表达式（tcp/udp/icmp/arp 等） | ☐ |
| 7 | 我能用 and/or/not 组合多个过滤条件 | ☐ |
| 8 | 我能理解并正确使用括号控制优先级 | ☐ |
| 9 | 我能写出 TCP 标志位过滤表达式（SYN/RST/FIN） | ☐ |
| 10 | 我能使用 tshark 的 -f / -w / -c / -a / -b 等常用选项 | ☐ |
| 11 | 我知道何时应该使用捕获过滤器而非显示过滤器 | ☐ |
| 12 | 我能独立完成课后的实操题和故障排查场景题 | ☐ |
| 13 | 我了解捕获过滤器的局限性（不能按应用层内容过滤） | ☐ |
| 14 | 我了解防御数据包嗅探的基本措施 | ☐ |

### 📌 扩展学习建议

1. **阅读官方文档**：`man pcap-filter`（Linux/macOS）查看完整的 BPF 语法参考
2. **Wireshark 官方 Wiki**：https://wiki.wireshark.org/CaptureFilters
3. **进阶话题**：学习 eBPF（extended BPF），了解现代 Linux 内核中 BPF 的发展
4. **实践是最好的老师**：在自己的网络中设置不同的过滤条件，对比捕获结果
5. **安全方向**：学习如何将 BPF 过滤器与 Snort/Suricata IDS 规则结合使用

### 📎 选择题答案

| 题号 | 1 | 2 | 3 | 4 | 5 |
|:---:|:---:|:---:|:---:|:---:|:---:|
| 答案 | A | B | B | D | B |

---

> 📅 **本章编写日期**：2026年6月  
> 📖 **所属课程**：Wireshark 网络分析入门指南  
> 📝 **版本**：v1.0  
> 🎓 **下一章预告**：第11章 — 在 Wireshark 中应用显示过滤器
