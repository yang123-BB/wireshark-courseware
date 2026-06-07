# 🔍 第06章：使用 Wireshark 显示过滤器分析网络流量

> **难度**：⭐⭐ 中级 &nbsp;&nbsp;|&nbsp;&nbsp; **预计时长**：60-90 分钟 &nbsp;&nbsp;|&nbsp;&nbsp; **核心技能**：BPF 语法、精准过滤、流量定位

---

## 📖 本章概述

在日常网络分析工作中，一次抓包可能产生数千甚至数万条数据包。面对海量的网络流量，如何快速定位到你关心的那些数据包，是每一位网络分析师的必备技能。**显示过滤器（Display Filter）** 正是 Wireshark 提供的最强大工具之一——它能让你在海量数据中精准"捞针"。

本章将带你从零开始，系统性地学习 Wireshark 显示过滤器的语法规则、常用表达式和实战技巧。你将掌握从基础过滤到高级正则匹配的完整技能链，并能够独立编写复杂的组合过滤条件来应对真实场景下的流量分析任务。

---

## 🎯 学习目标

完成本章学习后，你应当能够：

| 序号 | 目标 | 检验标准 |
|:---:|------|---------|
| 1 | 理解显示过滤器与捕获过滤器的区别 | 能准确描述二者的使用时机和语法差异 |
| 2 | 掌握 BPF（Berkeley Packet Filter）基础语法 | 能独立编写过滤表达式，理解比较运算符和逻辑运算符的使用 |
| 3 | 熟练使用协议过滤、IP 过滤、端口过滤 | 能在 3 秒内写出常见场景的过滤表达式 |
| 4 | 掌握组合过滤和逻辑运算符 | 能编写包含 AND/OR/NOT 的复合过滤条件 |
| 5 | 学会使用 `contains`、`matches` 等高级运算符 | 能通过正则表达式匹配数据包内容 |
| 6 | 掌握过滤器快捷键和自动补全技巧 | 能高效使用 Wireshark 的过滤工具栏 |
| 7 | 能够独立完成流量分析任务 | 能从万级数据包中精准定位目标流量 |

---

## 📚 背景知识

### 1. 什么是显示过滤器？

Wireshark 中有两种过滤器，初学者常常混淆：

| 特性 | 捕获过滤器（Capture Filter） | 显示过滤器（Display Filter） |
|------|---------------------------|---------------------------|
| **语法** | BPF 语法（libpcap） | Wireshark 自有语法（基于 BPF 扩展） |
| **作用时机** | 抓包时生效，丢弃不匹配的包 | 抓包后生效，仅隐藏不匹配的包 |
| **是否可逆** | ❌ 被丢弃的包无法恢复 | ✅ 清除过滤器后所有包重新可见 |
| **典型场景** | 限制抓包范围，减少文件大小 | 分析已有数据，快速定位目标流 |
| **表达式示例** | `tcp port 80` | `tcp.port == 80` |
| **支持协议数** | 约 40 种 | 约 3000+ 种 |

> 💡 **核心区别**：捕获过滤器是"抓什么"，显示过滤器是"看什么"。在实际工作中，通常先用捕获过滤器限定范围，再用显示过滤器精细分析。

### 2. BPF 语法详解

Wireshark 显示过滤器基于 **BPF（Berkeley Packet Filter）** 语法扩展而来。了解 BPF 的底层原理有助于理解过滤器的行为。

#### 2.1 BPF 的诞生

BPF 最初由 Steven McCanne 和 Van Jacobson 在 1992 年的论文《The BSD Packet Filter: A New Architecture for User-level Packet Capture》中提出。其核心思想是：**在内核态用虚拟机执行过滤程序，只将匹配的数据包拷贝到用户态**，从而大幅提升抓包性能。

在 Wireshark 显示过滤器语境下，BPF 语法被扩展为 **Display Filter Expression（显示过滤表达式）**，它运行在用户态，对已捕获的数据包进行筛选。

#### 2.2 显示过滤器的语法结构

一条显示过滤器表达式由以下元素组成：

```
<协议>.<字段> <比较运算符> <值>
```

**示例解析**：

```
ip.src == 192.168.1.100
│   │    │        │
│   │    │        └── 值（Value）：要匹配的内容
│   │    └── 比较运算符（Operator）：等于
│   └── 字段（Field）：IP 头中的源地址
└── 协议（Protocol）：IPv4
```

#### 2.3 常用比较运算符

| 运算符 | 含义 | 示例 | 等效写法 |
|--------|------|------|---------|
| `==` | 等于 | `ip.src == 192.168.1.1` | `eq` |
| `!=` | 不等于 | `ip.src != 192.168.1.1` | `ne` |
| `>` | 大于 | `tcp.port > 1024` | `gt` |
| `<` | 小于 | `frame.len < 100` | `lt` |
| `>=` | 大于等于 | `frame.len >= 1500` | `ge` |
| `<=` | 小于等于 | `tcp.port <= 1023` | `le` |
| `contains` | 包含（字节序列） | `http.host contains "google"` | — |
| `matches` | 正则匹配 | `http.host matches ".*\.com"` | `~` |
| `in` | 集合成员 | `tcp.port in {80, 443, 8080}` | — |

> ⚠️ **注意**：`matches` 运算符支持 **PCRE（Perl Compatible Regular Expressions）** 正则语法。

#### 2.4 逻辑运算符

| 运算符 | 含义 | 示例 | 等效写法 |
|--------|------|------|---------|
| `and` / `&&` | 逻辑与 | `ip.src == 10.0.0.1 and tcp` | `&&` |
| `or` / `||` | 逻辑或 | `tcp.port == 80 or tcp.port == 443` | `||` |
| `not` / `!` | 逻辑非 | `not arp` | `!` |
| `(...)` | 括号分组（改变优先级） | `(tcp or udp) and !icmp` | — |

**运算符优先级（从高到低）**：

1. `==`、`!=`、`>`、`<`、`>=`、`<=`（比较运算符）
2. `not` / `!`（逻辑非）
3. `and` / `&&`（逻辑与）
4. `or` / `||`（逻辑或）

> 💡 **建议**：复杂表达式务必使用 `()` 明确优先级，这既避免歧义，也提升可读性。

#### 2.5 数据类型的理解

Wireshark 显示过滤器中的值有不同的数据类型，理解这一点有助于写出正确的表达式：

| 类型 | 说明 | 示例 |
|------|------|------|
| **整数（Integer）** | 十进制/八进制/十六进制 | `tcp.port == 80` / `ip.proto == 0x06` |
| **布尔（Boolean）** | `True`/`False` 或 `1`/`0` | `tcp.flags.syn == 1` |
| **字符串（String）** | 通常用双引号包裹 | `http.host == "www.example.com"` |
| **字节序列（Byte sequence）** | 十六进制表示 | `tcp.flags == 0x002` |
| **IPv4/IPv6 地址** | 点分十进制或冒号分隔 | `ip.addr == 192.168.1.1` |
| **以太网地址（MAC）** | 冒号/横线/点分隔 | `eth.addr == aa:bb:cc:dd:ee:ff` |

---

## 🧪 实验环境

### 实验拓扑

本实验环境基于 **LabEx 在线实验平台**，拓扑如下：

```
┌─────────────────────────────────────────────────┐
│                    Internet                      │
│                       │                         │
│               ┌───────┴───────┐                 │
│               │   Gateway     │                 │
│               │ 192.168.1.1   │                 │
│               └───────┬───────┘                 │
│                       │                         │
│          ┌────────────┼────────────┐            │
│          │            │            │            │
│    ┌─────┴─────┐ ┌───┴─────┐ ┌───┴─────┐      │
│    │  Victim   │ │ Attacker│ │ Monitor │      │
│    │ .100      │ │ .50     │ │ .10     │      │
│    └───────────┘ └─────────┘ └─────────┘      │
│         Kali Linux    Kali Linux  Wireshark     │
│                                                   │
│              子网：192.168.1.0/24                 │
└─────────────────────────────────────────────────┘
```

### 环境信息

| 项目 | 说明 |
|------|------|
| **操作系统** | Ubuntu 22.04 / Kali Linux |
| **Wireshark 版本** | 4.x（GUI + Tshark） |
| **网络接口** | `eth0`（实验主接口） |
| **工作目录** | `/home/labex/labs/` |
| **示例抓包文件** | `lab01.pcapng`（课程提供的练习文件） |

### 实验准备

在开始实验之前，请执行以下步骤确认环境就绪：

```bash
# 1. 验证 Wireshark 安装
wireshark --version

# 2. 检查网卡状态
ip addr show eth0

# 3. 检查是否存在练习 pcap 文件（如果没有则需要先抓包）
ls -la /home/labex/labs/*.pcapng 2>/dev/null || echo "请先执行第05章实验生成抓包文件"

# 4. 启动 Wireshark 图形界面
wireshark &
```

如果使用纯命令行环境，可以使用 Tshark：

```bash
# 使用 Tshark 练习显示过滤器
tshark -r lab01.pcapng -Y "你的过滤器表达式"
```

> ⚠️ **注意**：`-Y` 参数指定的是显示过滤器（Display Filter），`-f` 参数指定的是捕获过滤器（Capture Filter），两者不可混淆。

---

## 🧭 实验步骤

### 第一部分：基础过滤 —— 认识过滤工具栏

> 🎯 **目标**：熟悉 Wireshark 过滤工具栏的使用方式，掌握过滤器的基本操作。

#### 步骤 1.1：定位过滤工具栏

启动 Wireshark 后，主窗口顶部有一个显眼的 **过滤工具栏（Filter Toolbar）**，就是它：

```
┌──────────────────────────────────────────────────────────────┐
│  [🔽 书签]  [Apply a display filter ... _______________] [▶] │
│              ↑ 在此输入过滤表达式           ↑ 应用按钮       │
└──────────────────────────────────────────────────────────────┘
```

工具栏功能说明：

| 组件 | 功能 | 快捷键 |
|------|------|--------|
| 输入框 | 输入/编辑过滤表达式 | — |
| 书签按钮（🔽） | 访问保存的过滤器 | — |
| 应用按钮（▶） | 应用当前表达式 | `Enter` |
| 清除按钮（✕） | 清除过滤器，显示所有包 | `Ctrl+/` |
| 表达式构建器（📝） | 图形化构建过滤器 | `Ctrl+E` |
| 最近使用 | 下拉选择最近用过的表达式 | — |

#### 步骤 1.2：观察过滤器颜色提示

Wireshark 的过滤输入框会根据表达式的**语法正确性**显示不同背景色：

| 背景色 | 含义 | 处理方式 |
|--------|------|---------|
| 🟢 **绿色** | 表达式语法正确 | 可直接使用 |
| 🔴 **红色** | 表达式语法错误 | 检查拼写和语法 |
| 🟡 **黄色** | 表达式可能不正确（警告） | 检查字段是否存在 |

> 💡 **实用技巧**：写过滤器时看一眼颜色，绿色再按回车，能省去很多反复试错的时间！

#### 步骤 1.3：掌握自动补全

在过滤输入框中输入时，Wireshark 会弹出**自动补全列表**。这是编写复杂过滤器的高效助手。

```bash
# 尝试在过滤输入框中输入以下内容，观察自动补全：
tcp.       # 显示所有 tcp 相关字段
http.      # 显示所有 http 相关字段
ip.add     # 缩小匹配范围
```

**鼠标/键盘操作**：

- 使用 `↑` `↓` 方向键在补全列表中导航
- 按 `Tab` 或 `Enter` 接受当前补全项
- 按 `Esc` 关闭补全列表

#### 步骤 1.4：使用表达式构建器

如果你不熟悉字段名称，可以使用图形化方式构建表达式：

1. 点击过滤输入框右侧的 **📝 表达式（Expression）** 按钮
2. 在弹出的对话框中：
   - 左侧选择 **协议**（如 TCP）
   - 右侧选择 **字段**（如 `tcp.port`）
   - 中间选择 **关系运算符**（如 `==`）
   - 底部输入 **值**（如 `80`）
3. 点击 **OK**，表达式会自动填充到输入框

---

### 第二部分：协议过滤 —— 按网络协议层筛选

> 🎯 **目标**：掌握按协议类型过滤数据包的方法，理解 TCP/IP 各层协议的过滤技巧。

#### 步骤 2.1：链路层协议过滤

链路层（Layer 2）的过滤主要用于筛选以太网帧、ARP 请求等。

**ARP 协议过滤**：

```bash
# 显示所有 ARP 数据包
arp

# 显示所有 ARP 请求包
arp.opcode == 1

# 显示所有 ARP 响应包
arp.opcode == 2

# 显示特定 IP 的 ARP 请求（谁有 192.168.1.1 的 MAC 地址？）
arp.dst.proto_ipv4 == 192.168.1.1

# 免费 ARP（Gratuitous ARP）：源 IP 等于目标 IP
arp.src.proto_ipv4 == arp.dst.proto_ipv4
```

**以太网帧过滤**：

```bash
# 显示所有以太网广播帧
eth.dst == ff:ff:ff:ff:ff:ff

# 显示所有组播帧
eth.dst[0] & 1

# 按源 MAC 地址过滤
eth.src == aa:bb:cc:dd:ee:ff

# 按目标 MAC 地址过滤
eth.dst == aa:bb:cc:dd:ee:ff

# 按任意方向 MAC 地址过滤（源或目标）
eth.addr == aa:bb:cc:dd:ee:ff

# 过滤特定 EtherType（例如 0x0800 = IPv4）
eth.type == 0x0800

# 过滤 IPv6 流量（EtherType = 0x86DD）
eth.type == 0x86DD
```

**VLAN 过滤**：

```bash
# 显示所有带 VLAN 标签的帧
vlan

# 过滤特定 VLAN ID
vlan.id == 100

# 过滤特定 VLAN 优先级
vlan.priority == 5
```

#### 步骤 2.2：网络层协议过滤

网络层（Layer 3）是最常用的过滤层级之一。

**IPv4 过滤**：

```bash
# 显示所有 IPv4 数据包
ip

# 按源 IP 地址过滤
ip.src == 192.168.1.100

# 按目标 IP 地址过滤
ip.dst == 10.0.0.50

# 按任意方向 IP 过滤（源或目标）
ip.addr == 192.168.1.100

# 按源网段过滤（CIDR 表示法）
ip.src == 192.168.1.0/24

# 按目标网段过滤
ip.dst == 10.0.0.0/8

# 过滤私有地址范围
ip.src == 10.0.0.0/8 or ip.src == 172.16.0.0/12 or ip.src == 192.168.0.0/16

# 过滤非本机流量（排除 127.0.0.0/8）
!(ip.src == 127.0.0.0/8 or ip.dst == 127.0.0.0/8)

# 按 IP 协议号过滤（1=ICMP, 6=TCP, 17=UDP）
ip.proto == 6

# 按 TTL（Time To Live）过滤
ip.ttl < 64

# 按 IP ID 过滤（追踪分片）
ip.id == 0x1234

# 过滤 IP 分片包
ip.flags.mf == 1 or ip.frag_offset > 0

# 过滤不分片包（Don't Fragment 标志）
ip.flags.df == 1

# 按 DSCP/ToS 字段过滤（QoS 标记）
ip.dsfield == 0x2e
```

**IPv6 过滤**：

```bash
# 显示所有 IPv6 数据包
ipv6

# 按源 IPv6 地址过滤
ipv6.src == fe80::1

# 按子网过滤
ipv6.src == fe80::/10

# 过滤 IPv6 多播
ipv6.dst == ff02::1

# 按流标签过滤
ipv6.flow == 0x12345

# 按下一头部过滤（6=TCP, 17=UDP, 58=ICMPv6）
ipv6.nxt == 58
```

**ICMP 过滤**：

```bash
# 显示所有 ICMP 数据包
icmp

# 显示 ICMP Echo Request（ping 请求）
icmp.type == 8

# 显示 ICMP Echo Reply（ping 响应）
icmp.type == 0

# 显示 ICMP Destination Unreachable
icmp.type == 3

# 按 Destination Unreachable 的具体原因码过滤
icmp.type == 3 and icmp.code == 1

# 显示 ICMP Time Exceeded（TTL 超时，Traceroute 特征）
icmp.type == 11

# 显示不是 ping 的 ICMP 流量
icmp and !(icmp.type == 8 or icmp.type == 0)

# 过滤所有 ICMP 错误报文（type 3/4/5/11/12）
icmp.type >= 3
```

#### 步骤 2.3：传输层协议过滤

传输层（Layer 4）是应用流量分析的重中之重。

**TCP 过滤**：

```bash
# 显示所有 TCP 数据包
tcp

# 按源端口过滤
tcp.srcport == 80

# 按目标端口过滤
tcp.dstport == 443

# 按任意方向端口过滤
tcp.port == 22

# 按端口范围过滤
tcp.port >= 1024 and tcp.port <= 65535

# 过滤 SYN 包（TCP 三次握手的第一步）
tcp.flags.syn == 1 and tcp.flags.ack == 0

# 过滤 SYN-ACK 包（握手第二步）
tcp.flags.syn == 1 and tcp.flags.ack == 1

# 过滤 FIN 包（连接关闭）
tcp.flags.fin == 1

# 过滤 RST 包（连接重置）
tcp.flags.reset == 1

# 过滤 PSH 包（推送数据）
tcp.flags.push == 1

# 过滤所有带 SYN 标志的包（包括 SYN 和 SYN-ACK）
tcp.flags.syn == 1

# 过滤带有不常见标志组合的包（可能是扫描探测）
tcp.flags == 0x000     # NULL 扫描
tcp.flags == 0x029     # Xmas 扫描（FIN+PSH+URG）
tcp.flags == 0x002     # SYN（可能是 SYN 扫描）
tcp.flags.fin == 1 and tcp.flags.push == 1 and tcp.flags.urg == 1

# 按窗口大小过滤
tcp.window_size < 1000

# 按序列号范围过滤
tcp.seq >= 100000

# 过滤 TCP 重传包
tcp.analysis.retransmission

# 过滤 TCP 快速重传
tcp.analysis.fast_retransmission

# 过滤 TCP 重复 ACK
tcp.analysis.duplicate_ack

# 过滤 TCP 零窗口通告
tcp.analysis.zero_window

# 过滤 TCP Keep-Alive 包
tcp.analysis.keep_alive

# 过滤 TCP Keep-Alive ACK
tcp.analysis.keep_alive_ack

# 过滤 TCP 乱序包
tcp.analysis.out_of_order

# 过滤 TCP 窗口已满
tcp.analysis.window_full
```

**UDP 过滤**：

```bash
# 显示所有 UDP 数据包
udp

# 按端口过滤
udp.port == 53

# 按源端口过滤
udp.srcport == 67

# 按目标端口过滤
udp.dstport == 53

# 按数据长度过滤
udp.length > 512

# 过滤 DNS 流量
udp.port == 53

# 过滤 DHCP 流量
udp.port == 67 or udp.port == 68

# 过滤 SNMP 流量
udp.port == 161 or udp.port == 162
```

#### 步骤 2.4：应用层协议过滤

应用层（Layer 7）是协议种类最丰富的层级。

**HTTP 过滤**：

```bash
# 显示所有 HTTP 流量
http

# 按请求方法过滤
http.request.method == "GET"
http.request.method == "POST"
http.request.method == "PUT"
http.request.method == "DELETE"

# 按请求 URI 过滤（包含特定路径）
http.request.uri contains "/admin"

# 按 Host 头过滤（按域名）
http.host == "www.example.com"
http.host contains "google"

# 按 User-Agent 过滤（识别客户端类型）
http.user_agent contains "Chrome"
http.user_agent contains "curl"
http.user_agent contains "Python"

# 按响应状态码过滤
http.response.code == 200     # 成功
http.response.code == 301     # 永久重定向
http.response.code == 302     # 临时重定向
http.response.code == 403     # 禁止访问
http.response.code == 404     # 未找到
http.response.code == 500     # 服务器内部错误
http.response.code >= 400     # 所有客户端错误
http.response.code >= 500     # 所有服务器错误

# 按 Content-Type 过滤
http.content_type contains "application/json"
http.content_type contains "text/html"

# 按 Cookie 过滤
http.cookie contains "session"

# 过滤 HTTP 认证相关流量
http.authorization

# 过滤包含特定请求头的流量
http.request

# 结合端口和协议过滤 HTTPS 流量（TLS 握手可见部分）
tcp.port == 443
```

**DNS 过滤**：

```bash
# 显示所有 DNS 流量
dns

# 过滤 DNS 查询
dns.flags.response == 0

# 过滤 DNS 响应
dns.flags.response == 1

# 过滤特定域名的查询
dns.qry.name == "www.google.com"
dns.qry.name contains "example"

# 过滤 DNS 查询类型（A 记录）
dns.qry.type == 1

# 过滤 DNS 查询类型（AAAA 记录 = IPv6）
dns.qry.type == 28

# 过滤 DNS 查询类型（MX 记录 = 邮件交换）
dns.qry.type == 15

# 过滤 DNS 查询类型（TXT 记录）
dns.qry.type == 16

# 过滤 DNS 查询类型（PTR 记录 = 反向解析）
dns.qry.type == 12

# 过滤 DNS 响应中的特定 IP
dns.a == 192.168.1.100

# 过滤 DNS 无响应查询（可能有故障）
dns.flags.response == 0 and not dns.resp.name

# 过滤 DNS NXDOMAIN 响应（域名不存在）
dns.flags.rcode == 3
```

**TLS/SSL 过滤**：

```bash
# 显示所有 TLS 流量
tls

# 过滤 TLS Client Hello（握手开始）
tls.handshake.type == 1

# 过滤 TLS Server Hello
tls.handshake.type == 2

# 过滤特定 SNI（Server Name Indication）
tls.handshake.extensions_server_name contains "google.com"

# 过滤特定 TLS 版本
tls.handshake.version == 0x0303   # TLS 1.2
tls.handshake.version == 0x0304   # TLS 1.3

# 过滤特定加密套件
tls.handshake.ciphersuite == 0xc02f   # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

# 过滤 TLS Alert（包含错误信息）
tls.alert_message

# 过滤证书信息
tls.handshake.certificate
```

---

### 第三部分：IP 地址过滤 —— 精准定位通信端点

> 🎯 **目标**：掌握基于 IP 地址的各种过滤方式，能够按源、目标、网段精准定位通信双方。

#### 步骤 3.1：单个 IP 过滤

```bash
# 所有与 192.168.1.100 相关的流量（推荐）
ip.addr == 192.168.1.100

# 仅作为源 IP
ip.src == 192.168.1.100

# 仅作为目标 IP
ip.dst == 192.168.1.100

# 排除某个 IP 的所有流量
!(ip.addr == 192.168.1.1)
```

#### 步骤 3.2：IP 范围/子网过滤

```bash
# CIDR 表示法 —— 192.168.1.0/24 网段内的所有 IP
ip.addr == 192.168.1.0/24

# 更大范围 —— 10.0.0.0/8 所有私有 A 类地址
ip.addr == 10.0.0.0/8

# 过滤 RFC 1918 定义的三个私有地址段
ip.addr == 10.0.0.0/8 or ip.addr == 172.16.0.0/12 or ip.addr == 192.168.0.0/16

# 过滤特定范围（192.168.1.100 到 192.168.1.200）
ip.addr >= 192.168.1.100 and ip.addr <= 192.168.1.200
```

#### 步骤 3.3：多 IP 过滤

```bash
# 两个特定 IP 之间的流量
ip.addr == 192.168.1.100 and ip.addr == 192.168.1.200

# 使用 `in` 语法（Wireshark 3.6+ 支持）
ip.addr in {192.168.1.1, 192.168.1.100, 192.168.1.200}

# 从特定源到多个目标
ip.src == 10.0.0.50 and (ip.dst == 192.168.1.100 or ip.dst == 192.168.1.200)

# 排除网关流量（只看内网主机间通信）
ip.addr == 192.168.1.0/24 and !(ip.addr == 192.168.1.1)
```

#### 步骤 3.4：实战练习

```bash
# 场景 1：查看某台服务器（192.168.1.100）的所有出站流量
ip.src == 192.168.1.100

# 场景 2：查看所有访问服务器的 HTTP 请求
ip.dst == 192.168.1.100 and tcp.port == 80

# 场景 3：查看内网主机访问外网的流量
ip.src == 192.168.1.0/24 and !(ip.dst == 192.168.1.0/24) and !(ip.dst == 10.0.0.0/8) and !(ip.dst == 172.16.0.0/12)

# 场景 4：查看从特定网段发起的扫描流量（SYN 包数量异常）
ip.src == 10.0.0.0/24 and tcp.flags.syn == 1 and tcp.flags.ack == 0
```

---

### 第四部分：端口过滤 —— 按服务/应用定位

> 🎯 **目标**：掌握基于端口号的过滤技巧，能够根据常见服务端口快速定位应用层流量。

#### 步骤 4.1：单端口过滤

```bash
# 按 TCP 端口过滤
tcp.port == 80        # HTTP
tcp.port == 443       # HTTPS
tcp.port == 22        # SSH
tcp.port == 21        # FTP 控制
tcp.port == 3389      # RDP（远程桌面）

# 按 UDP 端口过滤
udp.port == 53        # DNS
udp.port == 67        # DHCP Server
udp.port == 123       # NTP（时间同步）
udp.port == 161       # SNMP

# 区分源端口和目标端口
tcp.srcport == 443    # 从 HTTPS 服务端发出的流量
tcp.dstport == 443    # 发往 HTTPS 服务端的流量
```

#### 步骤 4.2：端口范围过滤

```bash
# 知名端口（0-1023）
tcp.port <= 1023

# 注册端口（1024-49151）
tcp.port >= 1024 and tcp.port <= 49151

# 动态/私有端口（49152-65535）
tcp.port >= 49152

# 大于 1024 的端口（非特权端口）
tcp.port > 1024
```

#### 步骤 4.3：多端口过滤

```bash
# Web 服务常见端口
tcp.port in {80, 443, 8080, 8443}

# 邮件服务常见端口
tcp.port in {25, 110, 143, 465, 587, 993, 995}

# 数据库常见端口
tcp.port in {3306, 5432, 1433, 1521, 27017, 6379}

# FTP 完整流量（控制 + 数据）
tcp.port == 21 or tcp.port == 20

# 排除常见服务端口（只看非标准流量）
!(tcp.port in {80, 443, 22, 53, 25, 110, 143})
```

#### 步骤 4.4：常见服务端口速查表

| 服务 | TCP 端口 | UDP 端口 | 过滤表达式 |
|------|---------|---------|-----------|
| HTTP | 80 | — | `tcp.port == 80` |
| HTTPS | 443 | — | `tcp.port == 443` |
| SSH | 22 | — | `tcp.port == 22` |
| Telnet | 23 | — | `tcp.port == 23` |
| FTP 控制 | 21 | — | `tcp.port == 21` |
| FTP 数据 | 20 | — | `tcp.port == 20` |
| SMTP | 25/587 | — | `tcp.port == 25` |
| DNS | 53 | 53 | `tcp.port == 53 or udp.port == 53` |
| DHCP | — | 67/68 | `udp.port == 67 or udp.port == 68` |
| NTP | — | 123 | `udp.port == 123` |
| SNMP | — | 161/162 | `udp.port == 161 or udp.port == 162` |
| SMB | 445 | — | `tcp.port == 445` |
| RDP | 3389 | — | `tcp.port == 3389` |
| MySQL | 3306 | — | `tcp.port == 3306` |
| PostgreSQL | 5432 | — | `tcp.port == 5432` |
| MSSQL | 1433 | — | `tcp.port == 1433` |
| Redis | 6379 | — | `tcp.port == 6379` |
| MongoDB | 27017 | — | `tcp.port == 27017` |
| VNC | 5900 | — | `tcp.port == 5900` |

---

### 第五部分：组合过滤 —— 复杂条件的逻辑编排

> 🎯 **目标**：学会使用 AND/OR/NOT 将多个过滤条件组合，实现精准的多维度流量筛选。

#### 步骤 5.1：AND（逻辑与）组合

AND 用于同时满足多个条件，是缩小结果集的首选运算符。

```bash
# 特定 IP 访问特定端口的流量
ip.src == 10.0.0.50 and tcp.dstport == 80

# 特定子网的非加密 HTTP 流量
ip.src == 192.168.1.0/24 and tcp.port == 80

# 特定源 IP 发送到特定目标 IP 且使用特定端口
ip.src == 10.0.0.50 and ip.dst == 192.168.1.100 and tcp.dstport == 22

# 从特定主机发出的大数据包
ip.src == 192.168.1.100 and frame.len > 1400

# 局域网内的 DNS 查询
ip.src == 192.168.1.0/24 and udp.dstport == 53
```

#### 步骤 5.2：OR（逻辑或）组合

OR 用于满足任一条件即匹配，是扩大结果集的手段。

```bash
# HTTP 或 HTTPS 流量
tcp.port == 80 or tcp.port == 443

# 两个目标服务器的流量
ip.dst == 192.168.1.100 or ip.dst == 192.168.1.200

# DNS 或 DHCP 流量（常见的 UDP 服务）
udp.port == 53 or udp.port == 67 or udp.port == 68

# ICMP 或 DNS 流量（网络诊断相关）
icmp or dns

# HTTP 请求返回错误码（400+）
http.response.code >= 400 or http.response.code == 0

# 常用替代写法（使用括号分组）
udp.port in {53, 67, 68, 123, 161}
```

#### 步骤 5.3：NOT（逻辑非）组合

NOT 用于排除不需要的数据包，是最常用的"降噪"手段。

```bash
# 排除 ARP 和 DHCP 等广播流量
not arp and not (udp.port == 67 or udp.port == 68)

# 排除本地回环流量
!(ip.addr == 127.0.0.0/8)

# 排除 DNS 和 ICMP，只看应用层数据
not dns and not icmp

# 排除常见的网络"噪音"协议
not arp and not stp and not lldp and not cdp

# 排除特定源 IP
not ip.src == 192.168.1.254

# 排除 ACK 包（只看有数据的包）
not tcp.flags.ack == 1 or tcp.len > 0
```

#### 步骤 5.4：复杂组合实战

以下是一些真实场景中的复杂组合过滤示例：

```bash
# 场景 1：定位内网主机向外的 Web 请求
ip.src == 192.168.1.0/24 and !(ip.dst == 192.168.1.0/24) and tcp.dstport == 80

# 场景 2：查找 HTTP 请求中的登录页面访问
http.request.method == "POST" and (http.request.uri contains "login" or http.request.uri contains "signin")

# 场景 3：检测可能的端口扫描（多个 SYN 包发往不同端口）
tcp.flags.syn == 1 and tcp.flags.ack == 0 and !(tcp.port == 80 or tcp.port == 443)

# 场景 4：查看与外部 C2 服务器（已知恶意 IP）的通信
ip.addr == 203.0.113.50 and (tcp.port == 443 or tcp.port == 8080 or tcp.port == 4444)

# 场景 5：排查客户端无法访问某网站的问题
ip.addr == 192.168.1.100 and (dns.qry.name contains "example.com" or ip.addr == 93.184.216.34)

# 场景 6：分析 VoIP 质量（SIP + RTP）
sip or rtp or rtcp

# 场景 7：检查是否有人在使用 BitTorrent
tcp.port == 6881 or udp.port == 6881 or (tcp.port >= 6881 and tcp.port <= 6889)

# 场景 8：发现异常的大数据量传输
ip.src == 192.168.1.0/24 and tcp.len > 1000 and !(tcp.port in {80, 443})
```

---

### 第六部分：正则过滤 —— 深度内容匹配

> 🎯 **目标**：掌握 `matches` 和 `contains` 运算符，实现基于正则表达式的深度包内容过滤。

#### 步骤 6.1：`contains` 运算符

`contains` 用于检查字段中是否包含指定的字节序列或子字符串，**不区分大小写**。

```bash
# HTTP Host 头包含特定域名
http.host contains "google"

# HTTP URI 包含特定路径
http.request.uri contains "admin"

# User-Agent 包含特定字符串
http.user_agent contains "Firefox"

# HTTP 响应体包含特定内容（需注意性能）
http contains "password"

# 检查 Cookie 中是否包含会话信息
http.cookie contains "JSESSIONID"

# DNS 查询域名包含特定关键字
dns.qry.name contains "cdn"

# TLS SNI 包含特定域名
tls.handshake.extensions_server_name contains "example"
```

> ⚠️ **注意**：`contains` 对大的响应体数据包性能较差，建议配合其他条件缩小范围。

#### 步骤 6.2：`matches` 运算符（正则表达式）

`matches` 支持 **PCRE（Perl Compatible Regular Expressions）** 正则语法，是实现深度内容匹配的利器。

```bash
# HTTP Host 以 "www" 开头
http.host matches "^www"

# HTTP Host 以 ".com" 结尾
http.host matches "\\.com$"

# URI 中包含 "login" 或 "signin"
http.request.uri matches "(login|signin)"

# 匹配包含数字的 User-Agent（可能是爬虫）
http.user_agent matches "[0-9]"

# DNS 查询以 "api" 开头的子域名
dns.qry.name matches "^api\\."

# 匹配包含 "token=" 参数的 URL
http.request.uri matches "token=[a-zA-Z0-9]+"

# 匹配钓鱼域名（常见模式）
http.host matches "(paypal|apple|microsoft).*\\.(tk|ml|ga|cf)"

# 匹配中国常见域名后缀
http.host matches "\\.(cn|com\\.cn|org\\.cn|net\\.cn)$"
```

#### 步骤 6.3：正则表达式速查

| 模式 | 含义 | 示例 |
|------|------|------|
| `.` | 匹配任意单个字符 | `a.c` 匹配 `abc`、`a1c` |
| `*` | 匹配前一个字符 0 次或多次 | `ab*c` 匹配 `ac`、`abc`、`abbc` |
| `+` | 匹配前一个字符 1 次或多次 | `ab+c` 匹配 `abc`、`abbc` |
| `?` | 匹配前一个字符 0 次或 1 次 | `ab?c` 匹配 `ac`、`abc` |
| `^` | 匹配字符串开头 | `^api` 匹配 `api.example.com` |
| `$` | 匹配字符串结尾 | `.com$` 匹配 `example.com` |
| `[abc]` | 匹配 a、b 或 c 中的任意一个 | `[Pp]ost` 匹配 `Post`、`post` |
| `[a-z]` | 匹配 a 到 z 的任意字符 | `id_[a-z]+` |
| `[0-9]` | 匹配任意数字 | `port[0-9]+` |
| `\d` | 匹配数字（同 `[0-9]`）| `id_\d+` |
| `\w` | 匹配单词字符 | `\w+` |
| `\s` | 匹配空白字符 | `hello\s+world` |
| `(a\|b)` | 匹配 a 或 b | `(login\|signin)` |
| `\\.` | 匹配字面量点号 | `\\.com$` |

#### 步骤 6.4：正则过滤实战

```bash
# 场景 1：检测 SQL 注入尝试（URI 中包含 SQL 关键字）
http.request.uri matches "(select|union|insert|delete|drop|update).*"

# 场景 2：检测 XSS 攻击尝试（URI 中包含 script 标签）
http.request.uri matches "(<script|javascript:|onerror=)"

# 场景 3：检测目录遍历攻击
http.request.uri matches "\\.\\./|\\.\\.\\\\"

# 场景 4：查找包含 Base64 编码的 Cookie（可能是恶意载荷）
http.cookie matches "^[A-Za-z0-9+/]+={0,2}$" and tcp.len > 200

# 场景 5：检测使用 Python requests 库的流量
http.user_agent matches "python-requests"

# 场景 6：查找访问 .exe 文件下载的流量
http.request.uri matches "\\.exe$"

# 场景 7：查找包含 IP 地址的 HTTP Host 头（非正常域名访问）
http.host matches "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$"

# 场景 8：检测 User-Agent 为空或异常的请求
http.user_agent == "" or http.user_agent matches "^$"
```

#### 步骤 6.5：正则性能注意事项

| 建议 | 说明 |
|------|------|
| 🟢 优先使用 `contains` | 比 `matches` 更快，适合简单子串匹配 |
| 🟢 先缩小范围再正则 | 用 `ip.addr`、`tcp.port` 等先过滤，避免全量扫描 |
| 🟡 避免复杂回溯 | 如 `(a+)+b` 会导致灾难性回溯 |
| 🟡 使用 `^` 和 `$` 锚定 | 提高匹配精度，减少误报 |
| 🔴 避免在大字段上使用 | 如对 `data` 或 `tcp.payload` 做正则匹配 |

---

## 💡 解题技巧

### 技巧 1：利用右键"作为过滤器应用"

这是 Wireshark 最便捷的功能之一，无需手动输入表达式。

**操作方法**：

1. 在数据包详情面板中，**右键点击**你感兴趣的字段
2. 选择以下菜单之一：
   - **作为过滤器应用（Apply as Filter）** > **选中（...and Selected）**：仅显示匹配当前值的数据包
   - **作为过滤器应用** > **非选中（...and not Selected）**：排除匹配当前值的数据包
   - **准备作为过滤器（Prepare as Filter）**：生成表达式但不立即应用

**示例**：

```
右键点击某个包的 ip.src = 192.168.1.100
→ "作为过滤器应用" → "选中"
→ 过滤栏自动填入：ip.src == 192.168.1.100
```

### 技巧 2：使用过滤器按钮保存常用表达式

如果你经常使用某个过滤器，可以保存为**书签**：

1. 输入表达式并按回车应用
2. 点击过滤工具栏右侧的 **书签（Bookmark）** 按钮
3. 选择 **保存此过滤器（Save this filter）**
4. 输入名称（如"内网出站 HTTP"）
5. 后续可通过书签下拉菜单快速调用

**推荐保存的常用过滤器**：

| 书签名 | 表达式 |
|--------|--------|
| 排除 ARP+STP+LLDP | `not arp and not stp and not lldp` |
| HTTP 错误 | `http.response.code >= 400` |
| TCP 异常包 | `tcp.analysis.flags` |
| 非标准端口通信 | `!(tcp.port in {80,443,22,53,25,110,143,3389,3306})` |
| 大流量传输 | `frame.len > 1400` |

### 技巧 3：利用"会话（Conversations）"功能辅助过滤

Wireshark 的 **统计（Statistics）** > **会话（Conversations）** 功能可以直观展示通信对，并支持"追踪流"：

1. 点击菜单 `Statistics` → `Conversations`
2. 在会话列表中，找到感兴趣的通信对（按字节数或包数量排序）
3. 右键 → **作为过滤器应用（Apply as Filter）** → **选中（Selected）** → **A ↔ B**
4. 过滤栏将显示类似 `(ip.addr eq A and ip.addr eq B)` 的表达式

> 💡 这是发现"谁在大量传输数据"的最快方式！

### 技巧 4：善用过滤器逻辑运算符快速切换视角

```bash
# 基本视角：看到目标地址的流量
ip.addr == 192.168.1.100

# 只需修改 ! 就能切换到排除视角
!(ip.addr == 192.168.1.100)

# 用 or 扩大范围（添加第二个 IP）
ip.addr == 192.168.1.100 or ip.addr == 192.168.1.200

# 用 and 缩小范围（指定协议）
ip.addr == 192.168.1.100 and tcp
```

> 💡 修改已输入的表达式比从头输入快得多。善用方向键和退格键快速调整！

### 技巧 5：使用 `find` 功能在包内容中搜索（Ctrl+F）

过滤器和搜索是互补工具：

| 功能 | 快捷键 | 用途 |
|------|--------|------|
| 显示过滤器 | 过滤工具栏 | 按协议字段筛选数据包 |
| 查找数据包 | `Ctrl+F` | 在已显示的数据包中搜索字符串 |
| 查找下一个 | `Ctrl+G` | 跳转到下一个匹配项 |
| 查找上一个 | `Ctrl+Shift+G` | 跳转到上一个匹配项 |

**搜索模式切换**：

1. 按 `Ctrl+F` 打开搜索栏
2. 在搜索栏左侧下拉选择搜索类型：
   - **显示过滤器（Display filter）**：使用过滤表达式搜索
   - **十六进制值（Hex value）**：按字节搜索
   - **字符串（String）**：按文本搜索（支持大小写区分）
   - **正则表达式（Regular Expression）**：按正则匹配搜索

### 技巧 6：理解 "frame contains" vs "protocol.field contains"

```bash
# frame contains 搜索整个帧的原始字节（包含所有协议层）
frame contains "password"

# ip contains 搜索 IP 负载部分
# http.host contains 精确搜索 HTTP Host 头字段
http.host contains "google"

# 对比：前者可能匹配更多（如 IP 头中碰巧有相同字节）
# 后者只匹配 HTTP Host 头这个字段
```

> 💡 能用具体字段（如 `http.host`）时绝不使用 `frame contains`，精度更高、性能更好。

### 技巧 7：用 Tshark 批量测试过滤器

在大量 pcap 文件上测试过滤器时，命令行比 GUI 高效得多：

```bash
# 对单个文件应用过滤器
tshark -r capture.pcapng -Y "http.request.method == POST"

# 统计匹配数量而非显示所有包
tshark -r capture.pcapng -Y "dns.qry.name contains google" | wc -l

# 提取特定字段
tshark -r capture.pcapng -Y "http.request" -T fields -e http.host -e http.request.uri

# 批量测试：在多个文件中搜索特定模式
for f in *.pcapng; do
    echo "=== $f ==="
    tshark -r "$f" -Y "ip.addr == 192.168.1.100" 2>/dev/null | head -5
done
```

### 技巧 8：使用 `slice` 操作符精确匹配字节范围

Wireshark 支持对字节序列进行切片操作，这在分析自定义协议或非标准格式时非常有用：

```bash
# 检查 IP 地址的前两个字节（10.0.x.x 网段）
ip.src[0:2] == 0a:00

# 检查 TCP 数据的前 4 个字节
tcp.payload[0:4] == 47:45:54:20   # "GET " 的十六进制

# 检查 MAC 地址的前三个字节（OUI 厂商标识）
eth.src[0:3] == 00:50:56          # VMware OUI

# 检查 HTTP 方法（从 TCP payload 开始位置）
tcp.payload[0:4] == 50:4f:53:54   # "POST" 的十六进制
```

---

## 🛡️ 防御措施

Wireshark 作为强大的网络分析工具，在使用过程中需要特别注意以下安全和合规事项：

### 1. 合法授权原则

```
⚠️ 核心原则：永远不要分析未经明确授权的网络流量！
```

| 场景 | 是否合法 | 说明 |
|------|---------|------|
| 分析自己设备的流量 | ✅ 合法 | 你有权监控自己的设备 |
| 分析你管理的网络 | ✅ 合法 | 需有书面授权和告示 |
| 分析公司网络（有授权） | ✅ 合法 | 有安全部门的书面许可 |
| 分析公共 Wi-Fi 的他人流量 | ❌ 违法 | 涉嫌侵犯他人隐私 |
| 未授权抓取公司网络 | ❌ 违法 | 违反计算机安全法规 |

### 2. 数据安全防护

```bash
# 过滤敏感信息泄露检查（如明文密码在 HTTP 中传输）
http.request.method == "POST" and http contains "password"

# 检查是否以明文方式传输认证信息
http.authorization

# 检查 HTTP Basic Auth（Base64 编码但仍可解码）
http.authorization contains "Basic"

# 检查是否有敏感文件通过 HTTP 传输
http.request.uri contains ".conf" or http.request.uri contains ".pem"
```

### 3. 实验环境隔离

建议在隔离的实验环境中练习，避免影响生产网络：

```bash
# 在实验前用过滤器确认仅捕获实验网段
ip.addr == 192.168.1.0/24

# 排除非实验主机的流量
!(ip.addr == 10.0.0.0/8)
```

### 4. 抓包文件安全

| 风险 | 防护措施 |
|------|---------|
| pcap 文件包含敏感信息（密码、Cookie） | 分享前务必清理，使用 `tracewrangler` 等工具匿名化 |
| 文件体积过大 | 分享前裁剪，仅保留关键部分 |
| 文件名泄露信息 | 使用通用文件名，避免含IP/域名 |

### 5. 审计与合规建议

- 📝 记录每次抓包的目的、时间范围和授权依据
- 🔐 对包含敏感数据的 pcap 文件进行加密存储
- 🗑️ 分析完成后及时删除不再需要的抓包文件
- 📋 制定组织的网络抓包政策和审批流程
- 🏷️ 对保存的 pcap 添加元数据标签（时间、目的、操作人）

---

## 📝 课后练习

### 练习 1：基础过滤（必做）

**场景**：你抓取了一个包含以下流量的 pcap 文件：ARP 广播、DNS 查询、HTTP 访问、SSH 连接、ICMP ping。

**要求**：写出过滤表达式完成以下任务：

1. 仅显示 HTTP 流量
2. 排除 ARP 和 ICMP 流量
3. 仅显示目标为 192.168.1.100 的流量
4. 仅显示 DNS 查询请求

<details>
<summary>点击查看参考答案</summary>

```bash
# 1. 仅显示 HTTP 流量
http

# 2. 排除 ARP 和 ICMP 流量
not arp and not icmp

# 3. 仅显示目标为 192.168.1.100 的流量
ip.dst == 192.168.1.100

# 4. 仅显示 DNS 查询请求
dns.flags.response == 0
```
</details>

### 练习 2：组合过滤（必做）

**场景**：内网用户（192.168.1.0/24）正在访问外部网站。

**要求**：写出过滤表达式完成以下任务：

1. 查看所有从内网发往 80 端口的出站 HTTPS？等一下——写出正确的表达式
2. 查看内网访问 `www.example.com` 的完整 TCP 流
3. 查看内网 GET 请求中带有 `?search=` 参数的流量

<details>
<summary>点击查看参考答案</summary>

```bash
# 1. 内网发往外部 Web 的流量（HTTP + HTTPS）
ip.src == 192.168.1.0/24 and !(ip.dst == 192.168.1.0/24) and tcp.port in {80, 443}

# 2. 访问特定网站的流量（先用 DNS 确认 IP，然后过滤）
ip.addr == 192.168.1.0/24 and (dns.qry.name == "www.example.com" or http.host == "www.example.com")

# 3. 带有搜索参数的 GET 请求
http.request.method == "GET" and http.request.uri contains "?search="
```
</details>

### 练习 3：正则过滤（选做）

**要求**：写出正则表达式过滤以下场景：

1. HTTP Host 为任意 `.com` 域名的请求
2. User-Agent 中包含 `curl` 或 `wget` 的请求
3. DNS 查询以 `cdn` 开头的子域名

<details>
<summary>点击查看参考答案</summary>

```bash
# 1. HTTP Host 为任意 .com 域名
http.host matches "\\.com$"

# 2. User-Agent 包含 curl 或 wget
http.user_agent matches "(curl|wget|Wget)"

# 3. DNS 查询以 cdn 开头的子域名
dns.qry.name matches "^cdn\\."
```
</details>

### 练习 4：分析挑战（选做）

**场景**：安全团队怀疑内网主机 192.168.1.50 正在对外发起端口扫描。你拿到了一段抓包文件。

**要求**：

1. 写出过滤 SYN 扫描的表达式（SYN 包无 ACK）
2. 统计该主机访问了多少个不同目标端口
3. 是否有返回 RST 包？写出过滤 RST 包的表达式

<details>
<summary>点击查看参考答案</summary>

```bash
# 1. 过滤 SYN 扫描（仅 SYN 无 ACK）
ip.src == 192.168.1.50 and tcp.flags.syn == 1 and tcp.flags.ack == 0

# 2. 统计目标端口数量（使用 Tshark）
tshark -r capture.pcapng -Y "ip.src == 192.168.1.50" -T fields -e tcp.dstport | sort -u | wc -l

# 3. 过滤 RST 包
ip.addr == 192.168.1.50 and tcp.flags.reset == 1
```
</details>

---

## ❓ 常见问题 FAQ

### Q1：过滤器输入框是红色，但我觉得我的表达式是对的？

A：红色背景表示 Wireshark 无法解析你的表达式，常见原因依次是：

1. **拼写错误**：检查协议名和字段名（如 `tcp.port` 不要写成 `tcp-port`）
2. **使用了等号而非双等号**：`tcp.port = 80` 是错误的，必须是 `tcp.port == 80`
3. **不存在的字段**：不同协议版本支持的字段不同，使用自动补全确认字段是否存在
4. **缺少引号**：字符串值需要引号（`http.host == example.com` 错误，应写作 `http.host == "example.com"`）

> 💡 如果确认表达式正确但仍然红色，尝试重新启动 Wireshark。

### Q2：显示过滤器和捕获过滤器可以同时使用吗？

A：可以，而且这是推荐的实践方式。典型的工作流程是：

1. **捕获阶段**：用捕获过滤器限定范围（如 `host 192.168.1.100 and port 80`），避免产生过于庞大的 pcap 文件
2. **分析阶段**：用显示过滤器深度筛选（如 `http.request.method == "POST" and http.request.uri contains "login"`），精准定位目标数据包

这样两个过滤器互不干扰，各司其职。

### Q3：如何快速清除当前过滤器？

A：有三种方法：

| 方法 | 操作 |
|------|------|
| 快捷键 | `Ctrl+/`（最推荐） |
| 鼠标 | 点击过滤输入框右侧的清除按钮（✕） |
| 删除 | 直接清空过滤输入框并按 Enter |

### Q4：我想过滤"所有 TCP 但非 HTTP"的流量，表达式对吗？

A：如果你的表达式是 `tcp and not http`，这是正确的。

需要理解的是，`tcp` 匹配所有包含 TCP 头的数据包，`http` 匹配被 Wireshark 识别为 HTTP 协议的数据包。两者不在同一维度，因此 `tcp and not http` 确实表示"所有 TCP 数据包中不是 HTTP 协议的那部分"。

类似的用法：

```bash
# 所有非 Web 的 TCP 流量
tcp and !(tcp.port in {80, 443, 8080})

# 所有 DNS 以外的 UDP 流量
udp and !dns

# 排除 ICMP 的 IP 流量
ip and !icmp
```

### Q5：`ip.addr` 和 `ip.src`/`ip.dst` 有什么区别？

A：

| 字段 | 含义 | 用例 |
|------|------|------|
| `ip.addr == X` | 源或目标为 X 的**所有**包 | 想看某台主机的全部通信 |
| `ip.src == X` | X 作为**源**发出的包 | 想看 X 发送了什么 |
| `ip.dst == X` | 发给 X 的包 | 想看谁在访问 X |

```bash
# 示例对比
ip.addr == 192.168.1.100    # 包含发出和接收的所有包
ip.src == 192.168.1.100     # 仅包含 192.168.1.100 发出的包
ip.dst == 192.168.1.100     # 仅包含发给 192.168.1.100 的包
```

### Q6：过滤器中有没有"不等于"运算符？

A：有，使用 `!=` 或 `ne`（not equal）：

```bash
# 源 IP 不等于 192.168.1.1
ip.src != 192.168.1.1

# 端口不等于 80 和 443
tcp.port != 80 and tcp.port != 443

# 等价写法
not (tcp.port == 80 or tcp.port == 443)
```

> ⚠️ 注意：`tcp.port != 80` 会匹配**所有**不是 80 的 TCP 数据包，包括那些 Wireshark 无法确定端口的数据包。因此结果可能比预期多。

### Q7：能否在过滤器中引用数据包编号？

A：可以！Wireshark 提供 `frame.number` 字段：

```bash
# 显示第 100 号数据包
frame.number == 100

# 显示第 100 到 200 号之间的数据包
frame.number >= 100 and frame.number <= 200

# 显示前 50 个数据包
frame.number <= 50
```

这在需要定位到特定数据包附近进行上下文分析时非常有用。

### Q8：我的正则表达式为什么不生效？

A：常见问题排查清单：

1. **正则语法**：Wireshark 使用 PCRE 语法，需对特殊字符进行转义（如 `.` 要写成 `\\.`）
2. **双反斜杠**：过滤器本身需要转义反斜杠，所以 `\.` 要写成 `\\.`
3. **大小写**：`matches` 默认区分大小写，如需不区分可用 `(?i)` 前缀
4. **字段类型**：并非所有字段都支持正则匹配，数值型字段不支持 `matches`

```bash
# 正确：匹配 .com 结尾的域名
http.host matches "\\.com$"

# 正确：不区分大小写匹配
http.host matches "(?i)example\\.com"

# 错误：缺少转义
http.host matches ".com$"
```

### Q9：如何查看过滤器的执行性能？

A：可以使用 Wireshark 底部的状态栏：

- 应用过滤器后，状态栏显示 `Packets: X / Displayed: Y`，分别表示总包数和当前显示包数
- 如果过滤器运行很慢，可能是正则表达式或 `contains` 在大字段上运行。优化建议：
  - 先加 `ip.addr` 或 `tcp.port` 缩小范围
  - 用简单条件替代正则

### Q10：能否将一个过滤器的结果"另存为"新的 pcap 文件？

A：可以，这是非常有用的工作流：

1. 应用显示过滤器得到目标数据包
2. 选择 `File` → `Export Specified Packets...`（导出特定数据包）
3. 在弹出的对话框中选择 **Displayed**（仅导出当前显示的数据包）
4. 保存为新的 `.pcapng` 文件

```bash
# 等效的 Tshark 命令
tshark -r input.pcapng -Y "http.request.method == POST" -w output.pcapng
```

---

## 📊 总结

### 本章核心要点

```
┌──────────────────────────────────────────────────────────────────┐
│                     显示过滤器知识体系                             │
├───────────────┬──────────────────────────────────────────────────┤
│  基础语法      │ 协议.字段 运算符 值                                │
│               │ 例：tcp.port == 80                                 │
├───────────────┼──────────────────────────────────────────────────┤
│  比较运算符    │ ==, !=, >, <, >=, <=, contains, matches, in       │
├───────────────┼──────────────────────────────────────────────────┤
│  逻辑运算符    │ and, or, not, ()（括号分组）                       │
├───────────────┼──────────────────────────────────────────────────┤
│  过滤维度      │ 协议过滤 → IP过滤 → 端口过滤 → 内容过滤            │
├───────────────┼──────────────────────────────────────────────────┤
│  高级技巧      │ 正则匹配、字节切片、右键应用、表达式书签             │
├───────────────┼──────────────────────────────────────────────────┤
│  提效工具      │ 自动补全、颜色提示、表达式构建器、会话统计           │
└───────────────┴──────────────────────────────────────────────────┘
```

### 🎓 学习成果

学完本章你应该能够：

- ✅ 理解显示过滤器与捕获过滤器的区别和使用场景
- ✅ 独立编写单条件过滤器（协议、IP、端口）
- ✅ 使用 AND/OR/NOT 构建多条件组合过滤器
- ✅ 使用 `contains` 和 `matches` 进行深度内容匹配
- ✅ 利用快捷操作（右键应用、书签保存）提高效率
- ✅ 理解过滤表达式的语法结构和数据类型

### ✅ 学习检查清单

在进入下一章之前，请逐项确认：

- [ ] 我能说出显示过滤器和捕获过滤器至少 3 点区别
- [ ] 我能正确写出 `ip.addr`、`tcp.port`、`http.request.method` 的过滤表达式
- [ ] 我能用 `and`/`or`/`not` 组合至少两个条件
- [ ] 我能利用右键快捷方式快速生成过滤器
- [ ] 我能用 `contains` 运算符匹配子串
- [ ] 我能写一个简单的 `matches` 正则表达式
- [ ] 我理解过滤输入框颜色（绿/红/黄）的含义
- [ ] 我至少尝试过自动补全功能
- [ ] 我能用 Tshark 的 `-Y` 参数应用显示过滤器
- [ ] 我在实验环境中完成了至少 3 个课后练习
- [ ] 我知道捕获他人流量是违法的
- [ ] 我理解分享 pcap 文件之前需要清理敏感信息
- [ ] 我至少保存了一个常用过滤器书签

---

### 🚀 延伸阅读

如果你希望进一步深入学习显示过滤器，推荐以下资源：

1. **Wireshark 官方用户手册**：[Display Filter Reference](https://www.wireshark.org/docs/dfref/) — 可搜索的过滤字段参考
2. **Wireshark Display Filters Wiki**：社区维护的过滤器技巧合集
3. **Burp Suite 流量过滤对比**：了解不同工具的过滤逻辑异同
4. **BPF 论文原文**：McCanne & Jacobson, "The BSD Packet Filter: A New Architecture for User-level Packet Capture" (1992)
5. **PCRE 正则语法速查**：[PCRE Documentation](https://www.pcre.org/)

### 📖 下一章预告

> **第07章：使用 Wireshark 安装、配置和分析网络流量** —— 从安装 Wireshark 到完整流量分析的全流程实战，涵盖配置文件、颜色规则、自定义协议解析等进阶主题。

---

*本章由 QClaw 制作，基于 LabEx Wireshark 技能树课程设计。*
