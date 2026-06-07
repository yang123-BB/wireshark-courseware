# 第03章 自定义 Wireshark 列显示 :hammer_and_wrench:

> **课程系列**：Wireshark 网络分析入门指南  
> **章节编号**：第03章  
> **建议课时**：4 学时（理论 1.5 学时 + 实验 2.5 学时）  
> **难度等级**：:star::star:（初级偏中级）  
> **前置知识**：第01章 Wireshark 安装与界面概览、第02章 抓包基础操作

---

## :bookmark_tabs: 目录

1. [引言：为什么列显示如此重要](#1-引言为什么列显示如此重要)
2. [学习目标](#2-学习目标)
3. [背景知识](#3-背景知识)
   - [3.1 数据包列表视图概述](#31-数据包列表视图概述)
   - [3.2 默认列类型详解](#32-默认列类型详解)
   - [3.3 列类型的底层原理](#33-列类型的底层原理)
4. [实验环境准备](#4-实验环境准备)
5. [实验步骤](#5-实验步骤)
   - [5.1 实验一：添加与删除列](#51-实验一添加与删除列)
   - [5.2 实验二：调整列顺序](#52-实验二调整列顺序)
   - [5.3 实验三：自定义列字段](#53-实验三自定义列字段)
   - [5.4 实验四：时间列配置](#54-实验四时间列配置)
   - [5.5 实验五：协议列优化](#55-实验五协议列优化)
   - [5.6 实验六：导出列配置](#56-实验六导出列配置)
   - [5.7 实验七：导入他人配置](#57-实验七导入他人配置)
6. [解题技巧与最佳实践](#6-解题技巧与最佳实践)
7. [防御措施：从列显示的视角看安全](#7-防御措施从列显示的视角看安全)
8. [课后练习](#8-课后练习)
9. [常见问题与解答（FAQ）](#9-常见问题与解答faq)
10. [本章总结](#10-本章总结)
11. [检查清单](#11-检查清单)

---

## 1. 引言：为什么列显示如此重要

在日常网络分析工作中，分析师面对的第一个界面就是 Wireshark 的数据包列表视图。这个看似简单的表格界面，实际上是整个分析工作流的"驾驶舱仪表盘"——每一列都承载着特定维度的关键信息，列的组织方式直接影响分析效率和准确性。

考虑以下真实场景：

| 场景 | 默认列视图的痛点 | 自定义列后的收益 |
|------|-----------------|-----------------|
| HTTP 性能分析 | 无法一眼看到 HTTP 响应状态码 | 新增 `http.response.code` 列，直接定位 4xx/5xx 错误 |
| TCP 重传诊断 | 需要在 Info 列中逐条展开查看 | 新增 `tcp.analysis.retransmission` 列，重传包高亮一目了然 |
| DNS 故障排查 | 看不到 DNS 查询的具体域名 | 新增 `dns.qry.name` 列，域名直接显示 |
| VLAN 流量审计 | 无法区分不同 VLAN 的流量 | 新增 `vlan.id` 列，按 VLAN 快速过滤 |
| 安全事件响应 | 攻击特征隐藏在 Info 字段中 | 定制多列组合视图，攻击模式立即呈现 |

**核心认知**：Wireshark 的列显示系统不仅仅是一个"美化工具"，它是数据分析的**效率倍增器**。一个经过精心配置的列布局，可以让分析师在数千个数据包中瞬间定位异常，而不需要逐一展开每个数据包的详细信息。本章将系统讲解从基础列操作到高级自定义列配置的完整技能体系。

---

## 2. 学习目标

完成本章学习后，学员应具备以下能力：

### :dart: 知识目标

- [x] 理解 Wireshark 数据包列表视图中每一列的数据来源和显示机制
- [x] 掌握 Number、Time、Source、Destination、Protocol、Length、Info 七种默认列类型的含义与适用场景
- [x] 理解 Custom 列类型的工作方式，包括显示过滤器字段与列数据之间的映射关系
- [x] 了解列配置文件（`preferences` 文件）的存储位置与格式
- [x] 掌握时间戳的多种显示格式及其对分析的影响

### :wrench: 技能目标

- [x] 能够独立完成列的添加、删除、重命名操作
- [x] 能够根据分析需求灵活调整列的显示顺序
- [x] 能够创建基于任意显示过滤器字段的自定义列
- [x] 能够配置时间列的显示格式（绝对时间、相对时间、Delta 时间等）
- [x] 能够导出当前列配置为 Profile 文件，并导入他人共享的配置
- [x] 能够针对特定协议（HTTP、DNS、TCP、TLS 等）设计最优列布局

### :bulb: 素养目标

- [x] 培养"以列驱动分析"的工作习惯，在抓包前预先规划列布局
- [x] 理解列配置在团队协作中的价值，学会共享和标准化分析视图
- [x] 能够从安全分析的角度利用列配置快速识别威胁

---

## 3. 背景知识

### 3.1 数据包列表视图概述

#### 3.1.1 界面的三层架构

Wireshark 的主界面采用经典的三面板布局，数据包列表视图（Packet List）位于最上方：

```
┌──────────────────────────────────────────────────┐
│               菜单栏 & 工具栏                       │
├──────────────────────────────────────────────────┤
│  显示过滤器栏                                       │
├──────┬────┬──────────────┬────────────┬────┬──────┤
│ No.  │Time│ Source       │Destination │Prot│ Info │  ← 数据包列表视图
├──────┼────┼──────────────┼────────────┼────┼──────┤
│  1   │0.00│192.168.1.1   │10.0.0.1    │TCP │SYN   │
│  2   │0.05│10.0.0.1     │192.168.1.1 │TCP │SYN,ACK│
│ ...  │... │...          │...         │... │...   │
├──────┴────┴──────────────┴────────────┴────┴──────┤
│               数据包详情视图                         │
├──────────────────────────────────────────────────┤
│               数据包字节视图                         │
└──────────────────────────────────────────────────┘
```

**各个面板的职责分工：**

| 面板 | 英文名称 | 职责 | 快捷键 |
|------|---------|------|--------|
| 数据包列表 | Packet List | 以表格行形式展示所有捕获的数据包摘要信息 | `Alt+1` |
| 数据包详情 | Packet Details | 以协议树形式展示选中数据包的完整解析结果 | `Alt+2` |
| 数据包字节 | Packet Bytes | 以十六进制和 ASCII 形式展示原始字节数据 | `Alt+3` |

#### 3.1.2 列在分析流程中的角色

数据包列表视图的每一列本质上是一个**数据提取器**——它从每个数据包的协议解析结果中提取特定字段的值并显示在表格单元格中。这一机制的工作原理如下：

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────┐
│  原始数据包   │ ──> │  协议解析引擎      │ ──> │  列显示引擎  │
│  (字节流)    │     │  (Dissector)     │     │  (Column)   │
└─────────────┘     └──────────────────┘     └─────────────┘
                           │                        │
                    提取字段值                  格式化为字符串
                    如: ip.src                显示在表格单元格
                        tcp.port               支持排序/对齐
                        http.host
```

**关键概念**：列显示的内容来源于 Wireshark 的显示过滤器字段（Display Filter Fields）。任何在"数据包详情"视图中可见的字段，理论上都可以作为列显示内容。

#### 3.1.3 列配置的存储机制

Wireshark 的列配置存储在用户偏好设置文件中。理解这些存储细节对于配置迁移和团队协作至关重要：

| 存储位置 | 文件 | 说明 |
|---------|------|------|
| Windows | `%APPDATA%\Wireshark\preferences` | 用户级全局配置 |
| Windows | `%APPDATA%\Wireshark\profiles\<名称>\preferences` | Profile 级别配置 |
| Linux/macOS | `~/.config/wireshark/preferences` | 用户级全局配置 |
| Linux/macOS | `~/.config/wireshark/profiles/<名称>/preferences` | Profile 级别配置 |

列配置在 `preferences` 文件中的存储格式如下：

```
# 列定义示例
column.format:
    "No.", "%m",
    "Time", "%t",
    "Source", "%s",
    "Destination", "%d",
    "Protocol", "%p",
    "Length", "%L",
    "HTTP Status", "%Cus:http.response.code:0:U",
    "Info", "%i"
```

**格式说明**：
- 每行定义一个列，格式为 `"列标题", "格式字符串"`
- `%m`、`%t`、`%s` 等是内置列类型的格式代码
- `%Cus:字段名:0:U` 是自定义列格式
- Custom 列以 `%Cus:` 开头

---

### 3.2 默认列类型详解

Wireshark 提供了七种内置列类型，每一种都有特定的数据来源和显示行为。深入理解每种类型的机制，是高效定制列显示的前提。

#### 3.2.1 Number 列（编号列）—— `%m`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%m` |
| **默认标题** | `No.` |
| **数据来源** | Wireshark 内部计数器 |
| **是否可排序** | 是（数字排序） |
| **是否可隐藏** | 否（Wireshark 强制保留） |

**详细说明**：

Number 列显示数据包在捕获文件中的顺序编号，从 1 开始递增。这是数据包列表视图中唯一不可删除的列，因为它是其他所有分析操作的锚点——你通过编号来引用和定位具体的数据包。

**技术细节**：
- 编号反映的是数据包在 pcap/pcapng 文件中的物理存储顺序
- 当应用显示过滤器后，编号保持不变，这是区分"捕获顺序"和"显示顺序"的关键
- 可以通过 `Go → Go to Packet...`（快捷键 `Ctrl+G`）直接跳转到指定编号的数据包

**实际应用场景**：

```
场景 1：团队协作中的引用
分析师 A："请查看第 1542 号数据包中的 TLS Client Hello"
分析师 B：使用 Ctrl+G → 输入 1542 → 立即定位

场景 2：按范围分析
"检查第 100-200 号数据包中的所有 DNS 查询"
使用过滤器：frame.number >= 100 && frame.number <= 200 && dns
```

> :bulb: **技巧**：在大型捕获文件中（10 万+ 数据包），可以通过 frame.number 过滤器快速定位范围，配合列的右键菜单"Mark Packet (toggle)"标记关键数据包。

#### 3.2.2 Time 列（时间列）—— `%t`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%t` |
| **默认标题** | `Time` |
| **数据来源** | 数据包捕获时间戳（pcap 文件头部记录的秒 + 微秒/纳秒） |
| **是否可排序** | 是（时间排序） |
| **默认显示格式** | 自捕获开始的秒数（Seconds Since Beginning of Capture） |

**详细说明**：

Time 列是网络时序分析的基石。Wireshark 的时间戳来源于 libpcap/WinPcap/Npcap 驱动在内核层记录的数据包到达时间，精度取决于操作系统和捕获驱动：

| 捕获引擎 | 理论精度 | 实际典型精度 |
|---------|---------|------------|
| libpcap (Linux) | 纳秒级 | 微秒级 |
| Npcap (Windows) | 纳秒级 | 微秒级 |
| WinPcap (旧版 Windows) | 微秒级 | 毫秒级 |

**时间显示格式详解**：

Wireshark 提供多种时间显示格式，可通过 `View → Time Display Format` 菜单配置：

| 格式名称 | 示例显示 | 用途 | 快捷键设置 |
|---------|---------|------|-----------|
| **Seconds Since Beginning of Capture** | `0.000000` | 默认格式，观察相对时间差 | 默认 |
| **Seconds Since Previous Captured Packet** | `0.000523` | 观察数据包间间隔（Delta Time） | `View → Time Display Format → Seconds Since Previous Captured Packet` |
| **Seconds Since Previous Displayed Packet** | `0.000312` | 过滤后观察间隔 | 同上，勾选显示包 |
| **Absolute Date and Time (UTC)** | `2026-06-07 14:23:15.123456` | 关联实际事件时间线 | `View → Time Display Format → Date and Time of Day` |
| **Absolute Time (本地时间)** | `2026-06-07 22:23:15.123456` | 本地时区关联 | 同上，选择本地时区 |
| **Epoch Time** | `1759297395.123456` | 编程/脚本处理 | 选择 Epoch 格式 |

**Delta Time（增量时间）深度解析**：

Delta Time 是网络性能分析中最重要的时间概念之一。它回答了"上一个数据包与当前数据包之间间隔了多久"这个核心问题。

```
数据包序列示例：
No.  Time (abs)       Delta (prev captured)   分析解读
1    14:23:15.000000   0.000000                TCP SYN，连接发起
2    14:23:15.000523   0.000523               SYN-ACK，0.5ms 响应（正常）
3    14:23:15.001034   0.000511               ACK，三次握手完成
4    14:23:20.501234   5.500200               ← Delta 突增至 5.5 秒！
                                              可能是服务器处理延迟或网络问题
```

> :warning: **注意**：Seconds Since Previous Captured Packet 与 Seconds Since Previous Displayed Packet 的区别至关重要。当你使用显示过滤器后，后者计算的间隔是基于过滤后可见的数据包，而前者始终基于所有捕获的数据包。错误的 Delta Time 选择可能导致误判延迟问题。

#### 3.2.3 Source 列（源地址列）—— `%s`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%s` |
| **默认标题** | `Source` |
| **数据来源** | 网络层源地址（IPv4/IPv6）或链路层源地址 |
| **是否可排序** | 是（字典序排序） |
| **解析级联** | 链路层 → 网络层 → 传输层（自动选择最顶层） |

**详细说明**：

Source 列的智能之处在于它会根据数据包的实际协议栈自动选择合适的源地址字段。这种"级联回退"机制使得同一列可以适配不同协议类型的数据包：

```
数据包类型           Source 列显示内容        实际使用的字段
─────────────────────────────────────────────────────────
以太网 IPv4 TCP     192.168.1.100           ip.src
以太网 IPv6 TCP     fe80::1                ipv6.src
以太网 ARP          192.168.1.1            arp.src.proto_ipv4
纯以太网帧          00:11:22:33:44:55       eth.src
环回接口 IPv4       127.0.0.1              ip.src
```

**级联回退算法**：
1. 首先检查传输层（TCP/UDP/SCTP），但传输层没有"地址"概念，跳过
2. 检查网络层：IPv4 (`ip.src`) 或 IPv6 (`ipv6.src`)
3. 如果网络层不存在，回退到链路层 (`eth.src`)
4. 如果都不存在，显示空值

**IP 地址名称解析**：

Source 列可以通过名称解析功能将 IP 地址转换为可读名称。Wireshark 支持三种解析方式：

| 解析类型 | 配置位置 | 示例 |
|---------|---------|------|
| MAC 地址解析 | `Edit → Preferences → Name Resolution → Resolve MAC addresses` | `00:11:22:33:44:55` → `Apple_33:44:55` |
| 网络名称解析 | `Edit → Preferences → Name Resolution → Resolve network (IP) addresses` | `142.250.80.46` → `google.com` |
| 传输名称解析 | `Edit → Preferences → Name Resolution → Resolve transport names` | `443` → `https` |

> :warning: **性能警告**：开启网络名称解析（DNS 反向查询）会显著降低 Wireshark 的显示性能，尤其在处理大文件时。建议在需要时通过右键"Resolve Network Address"按需解析，而不是全局开启。

#### 3.2.4 Destination 列（目标地址列）—— `%d`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%d` |
| **默认标题** | `Destination` |
| **数据来源** | 网络层目标地址 |
| **解析机制** | 与 Source 列使用相同的级联回退算法 |

**详细说明**：

Destination 列的工作机制与 Source 列完全对称。它同样使用级联回退算法从 `ip.dst`→`ipv6.dst`→`eth.dst` 逐级解析。在分析客户端-服务器架构的流量时，Source 和 Destination 列的组合是判断通信方向的基础。

**方向性分析技巧**：

```
典型的客户端-服务器通信模式：
┌──────────────────┬──────────────────┬──────────────────────┐
│   Source          │  Destination      │  解读                  │
├──────────────────┼──────────────────┼──────────────────────┤
│ 192.168.1.100    │ 10.0.0.1:443     │ 客户端 → 服务器 (请求)  │
│ 10.0.0.1:443     │ 192.168.1.100    │ 服务器 → 客户端 (响应)  │
└──────────────────┴──────────────────┴──────────────────────┘

通过观察 Source 和 Destination 的变化，可以：
- 识别扫描行为（单一源 → 多个目标端口）
- 识别 DDoS 攻击（多个源 → 单一目标）
- 识别数据外传（内部源 → 外部目标，大 Length）
```

#### 3.2.5 Protocol 列（协议列）—— `%p`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%p` |
| **默认标题** | `Protocol` |
| **数据来源** | 数据包中最上层已解析的协议名称 |
| **是否可排序** | 是（字典序排序） |
| **显示内容** | 协议简称（如 TCP、HTTP、DNS、TLSv1.2） |

**详细说明**：

Protocol 列显示的是 Wireshark 协议解析引擎（Dissector）对数据包解析后识别出的最上层协议。这里的"最上层"是指在 OSI 模型中位置最高且被成功解析的协议。

**协议解析层次示例**：

```
数据包原始内容                  Protocol 列显示          解析路径
─────────────────────────────────────────────────────────────────
Ethernet / IP / TCP / HTTP     HTTP                    eth→ip→tcp→http
Ethernet / IP / TCP / TLS      TLSv1.2                 eth→ip→tcp→tls
Ethernet / IP / UDP / DNS      DNS                     eth→ip→udp→dns
Ethernet / IP / TCP (无上层)    TCP                     eth→ip→tcp
Ethernet / ARP                 ARP                     eth→arp
Ethernet / IP / ICMP           ICMP                    eth→ip→icmp
Ethernet / IP / UDP / QUIC     QUIC                    eth→ip→udp→quic
```

**协议识别的局限性**：

Protocol 列只能显示 **已被成功解析** 的协议。以下情况会导致协议识别不准确：

1. **非标准端口**：HTTP 运行在 8080 端口时，Wireshark 默认不会自动识别为 HTTP。需要手动启用 "Decode As..."（右键 → Decode As）
2. **自定义/私有协议**：Wireshark 没有对应 Dissector 的协议会显示为上一层已知协议
3. **加密流量**：TLS 加密后无法识别内层 HTTP/gRPC 等协议
4. **协议启发式检测失败**：部分协议依赖启发式检测（Heuristic Dissection），可能误判

> :bulb: **技巧**：如果 Protocol 列显示不正确，可以右键点击数据包 → `Decode As...` → 选择正确的协议解析器。也可以修改 Wireshark 的 `Enabled Protocols` 设置来启用/禁用特定协议的解析器。

#### 3.2.6 Length 列（长度列）—— `%L`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%L` |
| **默认标题** | `Length` |
| **数据来源** | 数据包在物理链路上的总字节数（包含所有协议头部） |
| **是否可排序** | 是（数字排序） |
| **单位** | 字节（Bytes） |

**详细说明**：

Length 列显示的是从链路层帧头开始到帧尾结束的完整数据包长度。这是在网络线缆上传输的实际字节数。

**长度相关字段对照**：

```
字段名称                         含义                    示例值    备注
─────────────────────────────────────────────────────────────────────────
frame.len                       完整帧长度（线缆上）      1514      含 FCS
frame.cap_len                   实际捕获长度              1514      可能被截断
ip.len                          IP 总长度                1500      IP 头 + 数据
ip.hdr_len                      IP 头长度                20        仅头部
tcp.len                         TCP 段数据长度           1460      TCP 负载
udp.length                      UDP 数据报长度           123       UDP 头 + 数据
```

**Length 列在分析中的应用**：

1. **MTU 问题诊断**：如果大量数据包的 Length 接近 1500（以太网 MTU），说明链路利用率高，但也可能存在分片问题
2. **异常流量检测**：
   - Length 极小的数据包（40-64 字节）大量出现 → 可能是 SYN Flood 攻击或端口扫描
   - Length 极大的数据包（>9000 字节）→ 可能是 Jumbo Frame 或异常构造的数据包
   - 大量 Length=0 的 TCP 数据包 → 可能是 TCP Keep-Alive 或异常

```
数据包大小分布分析（正常网页浏览流量）：
大小范围          占比      典型内容
─────────────────────────────────────────
64-127 字节       40%       TCP ACK、SYN、DNS 查询
128-511 字节      20%       HTTP 请求头、DNS 响应
512-1023 字节     15%       小文件传输（图片缩略图）
1024-1514 字节    25%       大文件传输（HTML、图片、JS）
> 1514 字节       <1%       Jumbo Frame 或异常
```

#### 3.2.7 Info 列（信息列）—— `%i`

| 属性 | 说明 |
|------|------|
| **格式代码** | `%i` |
| **默认标题** | `Info` |
| **数据来源** | 协议解析器生成的摘要信息（Protocol Summary） |
| **是否可排序** | 否 |
| **内容特点** | 人类可读的协议行为描述 |

**详细说明**：

Info 列是最复杂、信息密度最高的列。它显示的内容由各协议解析器（Dissector）动态生成，旨在提供一个人类可读的协议行为摘要。不同于其他列从单一字段提取数据，Info 列整合了多个字段信息。

**Info 列的内容生成示例**：

| 协议 | 数据包类型 | Info 列显示内容 |
|------|-----------|---------------|
| TCP | SYN | `50123 → 80 [SYN] Seq=0 Win=65535 Len=0 MSS=1460` |
| TCP | SYN-ACK | `80 → 50123 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0 MSS=1460` |
| TCP | RST | `80 → 50123 [RST] Seq=1 Win=0 Len=0` |
| TCP | 重传 | `[TCP Retransmission] 50123 → 80 [PSH, ACK] Seq=1 Ack=1 Win=65535 Len=100` |
| HTTP | GET 请求 | `GET /index.html HTTP/1.1` |
| HTTP | 200 响应 | `HTTP/1.1 200 OK (text/html)` |
| DNS | 标准查询 | `Standard query 0x1a2b A www.example.com` |
| DNS | 标准响应 | `Standard query response 0x1a2b A www.example.com A 93.184.216.34` |
| TLS | Client Hello | `Client Hello (SNI=www.example.com)` |
| TLS | Server Hello | `Server Hello, Certificate, Server Key Exchange, Server Hello Done` |
| ICMP | Echo Request | `Echo (ping) request id=0x0001, seq=1/256, ttl=64` |
| ARP | 请求 | `Who has 192.168.1.1? Tell 192.168.1.100` |

**Info 列的局限性**：

1. **不可排序**：由于内容格式不统一，Info 列无法进行有意义的排序（Wireshark 不支持）
2. **内容动态变化**：同一字段可能因协议状态不同而显示不同格式
3. **信息过载**：在 Info 列中寻找特定信息如同"大海捞针"

这就是为什么我们需要自定义列——将关键信息从 Info 列中提取出来，放入独立的、可排序、可过滤的专用列中。

> :bulb: **核心原则**：Info 列适合"浏览式阅读"，自定义列适合"搜索式分析"。永远不要只依赖 Info 列进行深度分析！

---

### 3.3 列类型的底层原理

#### 3.3.1 列格式字符串语法

Wireshark 使用一套简洁的格式字符串语法来定义列的显示行为：

```
内置列格式：
  %m  —— Number（编号）
  %t  —— Time（时间）
  %s  —— Source（源地址）
  %d  —— Destination（目标地址）
  %p  —— Protocol（协议）
  %L  —— Length（长度）
  %i  —— Info（信息）
  %Y  —— 自定义列（带自定义字段和发生方式）

自定义列格式：
  %Cus:<显示过滤器字段>:<发生方式>
  
发生方式（Occurrence）：
  0 —— 第一个匹配到的值
  1 —— 第二个匹配到的值
  2 —— 第三个匹配到的值
  ... 以此类推
```

#### 3.3.2 字段发生方式（Occurrence）详解

同一个显示过滤器字段（如 `ip.addr`）在一个数据包中可能出现多次。发生方式参数控制显示第几次出现的值。

```
示例：一个数据包中 ip.addr 的多次出现
数据包内容：
  IP 层：ip.src = 192.168.1.1, ip.dst = 10.0.0.1
  ICMP 层：icmp 负载中包含原始 IP 包 ip.src = 172.16.0.1

使用 ip.addr 自定义列的结果：
  发生方式 0：显示 "192.168.1.1"     ← 第一个匹配
  发生方式 1：显示 "10.0.0.1"        ← 第二个匹配
  发生方式 2：显示 "172.16.0.1"      ← 第三个匹配（ICMP 嵌入层）
```

#### 3.3.3 列的排序机制

| 列类型 | 排序方式 | 排序依据 |
|--------|---------|---------|
| Number `%m` | 数字排序 | frame.number |
| Time `%t` | 时间排序 | frame.time_epoch |
| Source/Destination `%s`/`%d` | 字典序 | 显示的字符串 |
| Protocol `%p` | 字典序 | 协议简称 |
| Length `%L` | 数字排序 | frame.len |
| Custom `%Cus` | 取决于字段类型 | 字段值 |
| Info `%i` | 不支持排序 | N/A |

> :warning: 点击列标题可以切换升序/降序排列。按住 Shift 点击第二个列标题可以进行多级排序（先按第一个列排序，相同值再按第二个列排序）。

---

## 4. 实验环境准备

### 4.1 软件要求

| 软件 | 最低版本 | 推荐版本 | 备注 |
|------|---------|---------|------|
| Wireshark | 3.0.0 | 4.2.x（最新稳定版） | 低版本缺少部分列管理功能 |
| Npcap（Windows） | 0.99 | 1.79 | 包捕获驱动 |
| 操作系统 | Windows 10 / macOS 11 / Ubuntu 20.04 | 最新稳定版 | — |

### 4.2 实验材料准备

在开始实验前，需要准备以下文件：

**（1）Wireshark 官方示例捕获文件**

从 Wireshark Wiki 下载实验用 pcap 文件：

| 文件名 | 用途 | 数据包数量 |
|--------|------|-----------|
| `http.cap` | HTTP 协议列优化实验 | ~50 |
| `dns.cap` | DNS 自定义列实验 | ~30 |
| `tls.pcap` | TLS 协议分析列实验 | ~100 |
| `tcp-retransmission.pcap` | TCP 重传分析实验 | ~200 |

**（2）自建实验数据包**

如果没有网络捕获权限，可以使用以下方法生成测试数据包：

```bash
# 在 Linux/macOS 上使用 tshark 生成测试数据
# 先抓取 30 秒的浏览器流量
tshark -i eth0 -a duration:30 -w test_traffic.pcapng

# 或者使用 curl 生成特定的 HTTP 流量再抓取
# 终端 1：开始抓包
tshark -i eth0 -f "tcp port 80" -w http_traffic.pcapng
# 终端 2：生成流量
curl -I http://example.com
curl http://httpbin.org/get
curl -X POST http://httpbin.org/post -d "test=data"
curl http://httpbin.org/status/404
# 完成后停止抓包
```

### 4.3 实验环境验证

在正式开始实验前，请完成以下验证步骤：

```
□ Wireshark 启动正常，无报错
□ 能够打开 pcap/pcapng 文件
□ 数据包列表视图显示完整（7 列默认可见）
□ 右键点击列标题，确认弹出菜单可用
□ "Edit → Preferences → Columns" 菜单可正常打开
□ 确认已知 Wireshark Profile 的存储路径
```

---

## 5. 实验步骤

### 5.1 实验一：添加与删除列

#### 5.1.1 实验目标

- 掌握列的添加操作（两种方法）
- 掌握列的删除与恢复操作
- 理解列隐藏与删除的区别
- 学会重命名列标题

#### 5.1.2 实验场景

假设你正在分析 HTTP 流量，需要快速识别每个 HTTP 响应中的状态码（200、404、500 等）和响应时间。默认的列布局无法直接显示这些信息，你需要添加新的列。

#### 5.1.3 实验步骤

**步骤 1：打开实验文件**

```
1. 启动 Wireshark
2. File → Open → 选择测试 pcap 文件（如 http.cap）
3. 确认数据包列表视图显示正常
```

**步骤 2：通过右键菜单添加列（方法一）**

这是最快捷的添加列方式，适用于已知字段路径的场景：

```
1. 在数据包列表中，选择一个 HTTP 响应数据包
2. 在中间的"数据包详情"面板中，展开以下路径：
   Hypertext Transfer Protocol → 找到 "Response Code" 或类似字段
3. 右键点击该字段 → 选择 "Apply as Column"
4. 观察列列表右侧新增了一列，标题为字段名
```

> :bulb: **操作提示**：如果找不到 HTTP 响应数据包，使用显示过滤器 `http.response` 即可只显示 HTTP 响应包。

```
5. 重复上述操作，添加以下字段为列：
   - http.request.method（HTTP 请求方法）
   - http.host（HTTP 主机名）
   - http.request.uri（HTTP 请求 URI）
   - http.response.code（HTTP 响应状态码）
   - dns.qry.name（DNS 查询域名）
```

**步骤 3：通过偏好设置添加列（方法二）**

此方法支持更精细的列配置：

```
1. 菜单栏选择 Edit → Preferences（或快捷键 Ctrl+Shift+P）
2. 在左侧导航树中选择 "Appearance" → "Columns"
3. 你将看到如下界面：

   ┌─────────────────────────────────────────────────┐
   │  Columns                                         │
   │  ┌──────────────────────────────────────────────┐ │
   │  │ ☑ No.         Number      %m               │ │
   │  │ ☑ Time        Time        %t               │ │
   │  │ ☑ Source      Source      %s               │ │
   │  │ ☑ Destination Destination %d               │ │
   │  │ ☑ Protocol    Protocol    %p               │ │
   │  │ ☑ Length      Length      %L               │ │
   │  │ ☑ Info        Info        %i               │ │
   │  └──────────────────────────────────────────────┘ │
   │                                                   │
   │  [+ Add]  [- Remove]  [▲ Up]  [▼ Down]          │
   └─────────────────────────────────────────────────┘

4. 点击左下角的 [+] (Add) 按钮
5. 在弹出的对话框中设置：
   - Title: HTTP Status Code
   - Type: Custom
   - Fields: http.response.code
   - Field Occurrence: 0
6. 点击 OK 确认
7. 观察列列表中新出现的 "HTTP Status Code" 行
8. 点击右下角 OK 保存所有更改
```

**步骤 4：列的显示/隐藏操作**

```
1. 右键点击任意列标题 → 弹出菜单
2. 观察菜单中的选项：
   - "Displayed Columns" 部分：勾选/取消勾选控制显示/隐藏
   - "Hide This Column"：隐藏当前列
   - "Column Preferences..."：打开列偏好设置

3. 取消勾选 Protocol 列 → 观察 Protocol 列从视图中消失
4. 右键再次打开菜单 → 重新勾选 Protocol 列 → 列重新出现
```

> :information_source: **重要概念区分**：
> - **隐藏（Hide）**：列定义仍然保留在配置中，随时可以重新显示
> - **删除（Remove）**：列定义从配置中永久移除，需重新添加
> - 在偏好设置界面中，隐藏通过取消勾选列的复选框实现，而删除通过选中列后点击 [-] 按钮实现

**步骤 5：列的重命名**

```
方法一：偏好设置
1. Edit → Preferences → Appearance → Columns
2. 双击 "HTTP Status Code" 列的 Title 单元格
3. 修改为 "状态码"
4. 点击 OK

方法二：右键菜单（部分版本支持）
1. 右键点击列标题 → Edit Column Title
2. 输入新的列标题 → 回车确认
```

**步骤 6：删除自定义列**

```
1. Edit → Preferences → Appearance → Columns
2. 在列表中选中要删除的列（如 "HTTP Status Code"）
3. 点击左下角的 [-] (Remove) 按钮
4. 确认删除
5. 点击 OK 保存
```

#### 5.1.4 实验结果验证

完成本实验后，请验证以下内容：

```
□ 成功添加了至少 3 个自定义列（HTTP 方法、主机名、请求 URI 等）
□ 自定义列中正确显示了对应的字段值
□ 成功隐藏并恢复了 Protocol 列
□ 成功重命名了至少一个列标题
□ 成功删除了一个测试用的自定义列
□ 理解隐藏与删除的操作差异
```

---

### 5.2 实验二：调整列顺序

#### 5.2.1 实验目标

- 掌握列的拖拽排序操作
- 掌握通过偏好设置调整列顺序
- 理解列顺序对分析效率的影响
- 设计针对特定分析场景的最优列顺序

#### 5.2.2 实验场景

不同分析场景需要不同的列顺序：

| 分析场景 | 推荐列顺序 | 逻辑 |
|---------|-----------|------|
| 流量概览 | No. → Time → Source → Destination → Protocol → Length → Info | 默认顺序，通用性最强 |
| 安全分析 | No. → Time → Source → Length → Destination → Protocol → Info | 关注"谁在发大量数据" |
| HTTP 调试 | No. → Time → Source → HTTP Host → HTTP Method → HTTP URI → HTTP Status → Info | 关注 Web 请求全链路 |
| DNS 排查 | No. → Time → Source → DNS Query Name → DNS Response IP → Info | 关注域名解析结果 |

#### 5.2.3 实验步骤

**步骤 1：拖拽排序（方法一）**

```
1. 确保 Wireshark 中已打开测试 pcap 文件
2. 鼠标左键点击列标题（如 "Protocol" 列）
3. 按住左键不放，拖动该列到目标位置
   - 向左拖动：列移动到更前面的位置
   - 向右拖动：列移动到更后面的位置
4. 拖动过程中会看到蓝色竖线指示插入位置
5. 在目标位置释放鼠标左键
6. 列顺序已更新
```

> :bulb: **技巧**：拖拽时按住 `Ctrl` 键可以复制列而不是移动列（部分版本支持）。

**步骤 2：通过偏好设置调整顺序（方法二）**

```
1. Edit → Preferences → Appearance → Columns
2. 在列列表中，选中要移动的列
3. 使用右侧的箭头按钮调整顺序：
   - [▲ Up]：将选中列上移一位
   - [▼ Down]：将选中列下移一位
4. 多次点击直到列到达目标位置
5. 点击 OK 保存
```

**步骤 3：设计并创建 HTTP 调试列布局**

现在，设计一个专门针对 HTTP 调试的列布局：

```
1. 通过偏好设置，调整列顺序为：
   ☑ No.              → %m
   ☑ Time             → %t
   ☑ Source           → %s
   ☑ HTTP Host        → Custom: http.host
   ☑ HTTP Method      → Custom: http.request.method
   ☑ HTTP URI         → Custom: http.request.uri
   ☑ HTTP Status      → Custom: http.response.code
   ☑ Protocol         → %p
   ☑ Length           → %L
   ☑ Info             → %i

2. 保存顺序后，观察数据包列表：
   
   ┌────┬────────┬──────────────┬──────────┬────────┬──────────┬──────────┬────┬────┬────────────────┐
   │No. │Time    │Source        │HTTP Host │Method  │URI       │Status    │Prot│Len │Info            │
   ├────┼────────┼──────────────┼──────────┼────────┼──────────┼──────────┼────┼────┼────────────────┤
   │ 15 │2.345   │192.168.1.100 │example…  │GET     │/index.ht…│          │HTTP│520 │GET /index.html │
   │ 16 │2.398   │93.184.216.34 │          │        │          │200       │TCP │1434│HTTP/1.1 200 OK │
   │ 23 │3.102   │192.168.1.100 │httpbin…  │POST    │/post     │          │HTTP│650 │POST /post      │
   │ 24 │3.456   │54.236.1.100  │          │        │          │200       │TCP │1200│HTTP/1.1 200 OK │
   └────┴────────┴──────────────┴──────────┴────────┴──────────┴──────────┴────┴────┴────────────────┘

3. 观察分析效果：
   - 在 HTTP 请求行中，Host/Method/URI 列有值，Status 列为空
   - 在 HTTP 响应行中，Host/Method/URI 列为空，Status 列有值
   - 这是正常现象——请求和响应包含不同的字段
```

> :information_source: **解释**：HTTP 请求和响应包含不同的字段。请求包含 `http.request.method` 和 `http.request.uri`，响应包含 `http.response.code`。对于 TCP 级别的 ACK 包，这些 HTTP 字段全部为空。这恰恰是自定义列的一个特点——它们只显示"适用"的字段。

**步骤 4：设计安全分析列布局**

```
1. 创建针对安全分析场景的列布局：
   ☑ No.              → %m
   ☑ Time             → %t
   ☑ Source           → %s
   ☑ Source Port      → Custom: tcp.srcport (或 udp.srcport)
   ☑ Destination      → %d
   ☑ Destination Port → Custom: tcp.dstport (或 udp.dstport)
   ☑ Protocol         → %p
   ☑ Length           → %L
   ☑ TCP Flags        → Custom: tcp.flags.str
   ☑ Info             → %i

2. 使用该布局分析流量，观察能否快速识别以下模式：
   - 端口扫描（单一 Source，多个 Destination Port）
   - SYN Flood（大量 Source，小 Length，SYN 标志）
   - 数据外传（内部 Source → 外部 Destination，大 Length）
```

#### 5.2.4 实验结果验证

```
□ 成功拖拽移动了至少 2 列的显示位置
□ 成功通过偏好设置调整了列顺序
□ 创建了 HTTP 调试列布局，并能解释每列的作用
□ 创建了安全分析列布局，并能识别至少一种攻击模式
□ 理解不同分析场景需要不同的列顺序
```

---

### 5.3 实验三：自定义列字段

#### 5.3.1 实验目标

- 深入理解自定义列的创建机制
- 掌握显示过滤器字段的查找方法
- 学习字段发生方式（Occurrence）的使用
- 创建复合信息列（同时满足多种分析需求）

#### 5.3.2 实验场景

在实际分析中，你可能需要显示 Wireshark 默认列不支持的信息，例如：

- TCP 窗口大小（用于性能分析）
- IP TTL 值（用于路由分析）
- VLAN ID（用于网络分段分析）
- HTTP User-Agent（用于客户端识别）
- DNS 响应 IP 地址（用于域名解析验证）

#### 5.3.3 实验步骤

**步骤 1：查找显示过滤器字段**

在创建自定义列之前，需要知道目标字段的准确名称。

```
方法一：通过数据包详情面板查找
1. 选择一个目标协议的数据包（如 HTTP 请求包）
2. 在数据包详情面板中逐层展开协议树
3. 右键点击目标字段（如 User-Agent）
4. 选择 "Copy → Field Name"
5. 粘贴到文本编辑器查看完整字段名：http.user_agent

方法二：通过显示过滤器表达式构建器查找
1. 点击显示过滤器输入框右侧的 "Expression..." 按钮
2. 在搜索框中输入关键词（如 "ttl"）
3. 浏览搜索结果，查看匹配的字段名和描述
4. 记录需要的字段全名：ip.ttl

方法三：通过 Wireshark 官网文档查找
1. 访问：https://www.wireshark.org/docs/dfref/
2. 按协议分类浏览所有可用的显示过滤器字段
3. 搜索特定字段的完整名称和说明
```

**步骤 2：创建各类自定义列**

逐一创建以下自定义列，观察每种字段的显示效果：

```
列 1：IP TTL 列
  字段：ip.ttl
  用途：分析数据包经过的路由跳数
  操作：
  1. Edit → Preferences → Appearance → Columns → [+]
  2. Title: TTL
  3. Type: Custom
  4. Fields: ip.ttl
  5. Field Occurrence: 0
  
  预期显示效果：
  ┌────┬────────┬─────┬─────────────────────────────────────────┐
  │No. │Time    │TTL  │Info                                     │
  ├────┼────────┼─────┼─────────────────────────────────────────┤
  │  1 │0.000   │64   │Standard query A www.example.com         │
  │  3 │0.045   │128  │Standard query response A 93.184.216.34  │
  └────┴────────┴─────┴─────────────────────────────────────────┘

列 2：TCP 窗口大小列
  字段：tcp.window_size
  用途：TCP 性能分析，窗口过小说明接收方处理慢
  操作：
  1. 添加列，Title: TCP Window
  2. Fields: tcp.window_size
  
  分析要点：
  - 窗口大小逐渐缩小 → 接收方缓冲区不足
  - 窗口大小突变为 0 → TCP Zero Window 告警
  - 窗口大小稳定在大值 → 连接健康

列 3：HTTP User-Agent 列
  字段：http.user_agent
  用途：识别客户端浏览器/工具类型
  
  预期显示：
  ┌────────────────────────────────────────────────────────────┐
  │HTTP User-Agent                                            │
  ├────────────────────────────────────────────────────────────┤
  │Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0.0.0│
  │curl/8.4.0                                                 │
  │python-requests/2.31.0                                     │
  └────────────────────────────────────────────────────────────┘

列 4：VLAN ID 列
  字段：vlan.id
  用途：区分不同 VLAN 的流量
  
列 5：TCP 分析标志列
  字段：tcp.analysis.flags
  用途：显示 TCP 异常分析标签（重传、重复 ACK、零窗口等）
  
  预期显示：
  ┌────────────────────────────────────────┐
  │TCP Analysis                            │
  ├────────────────────────────────────────┤
  │（空）← 正常包                          │
  │Retransmission                          │
  │Duplicate ACK                           │
  │Zero Window                             │
  │Keep Alive                              │
  └────────────────────────────────────────┘
```

**步骤 3：理解 Field Occurrence（字段发生方式）**

此步骤演示同一字段多次出现时的处理：

```
1. 使用显示过滤器 icmp 只显示 ICMP 数据包

2. 创建三个自定义列，使用相同的字段但不同的 Occurrence：
   
   列 A：IP Addr (Occurrence 0)
   字段：ip.addr
   发生方式：0
   标题：IP Addr [0]
   
   列 B：IP Addr (Occurrence 1)
   字段：ip.addr
   发生方式：1
   标题：IP Addr [1]

3. 观察 ICMP Echo Request/Reply 数据包：
   
   ICMP Echo Request（出站）：
   - IP Addr [0]：显示 192.168.1.100（本机 IP）
   - IP Addr [1]：显示 10.0.0.1（目标 IP）
   
   ICMP Echo Reply（入站）：
   - IP Addr [0]：显示 10.0.0.1（源 IP）
   - IP Addr [1]：显示 192.168.1.100（目标 IP）

4. 如果设置 Occurrence 为 2，而数据包中只有 2 个 IP 地址出现：
   - ICMP 简单包：ip.addr[2] 为空（仅出现 2 次）
   - ICMP 错误包（含嵌入原始 IP 包）：ip.addr[2] 可能显示嵌入包中的地址
```

> :warning: **重要提示**：设置 Occurrence 值过大而数据包中该字段出现次数不足时，该列将显示为空。如果你不确定字段出现次数，建议先使用 Occurrence=0，然后根据需要调整。

**步骤 4：创建组合分析列布局**

现在，创建一个综合性的分析列布局：

```
完成后的列布局：
┌────┬────────┬──────────┬──────┬───────┬──────┬──────────────┬──────────┬────────────┬──────┬────────────────────┐
│No. │Time    │Source    │S.Port│Dest   │D.Port│Protocol      │Length    │HTTP Status │TTL   │Info                │
├────┼────────┼──────────┼──────┼───────┼──────┼──────────────┼──────────┼────────────┼──────┼────────────────────┤
│  1 │0.000000│10.0.0.1  │52341 │1.1.1.1│53    │DNS           │74        │            │64    │Standard query A... │
│  2 │0.012345│1.1.1.1   │53    │10.0.0.1│52341 │DNS           │142       │            │128   │Standard query res..│
│  3 │0.100234│10.0.0.1  │52342 │93.184…│80    │TCP           │74        │            │64    │52342→80 [SYN]...   │
│  4 │0.150567│93.184.…  │80    │10.0.0.1│52342 │TCP           │74        │            │52    │80→52342 [SYN,ACK].│
│  5 │0.150890│10.0.0.1  │52342 │93.184…│80    │HTTP          │356       │            │64    │GET /index.html ... │
│  6 │0.200123│93.184.…  │80    │10.0.0.1│52342 │HTTP          │1520      │200         │52    │HTTP/1.1 200 OK ... │
└────┴────────┴──────────┴──────┴───────┴──────┴──────────────┴──────────┴────────────┴──────┴────────────────────┘

分析要点：
- Source/S.Port 和 Dest/D.Port 组合可以快速定位通信双方
- HTTP Status 列只在 HTTP 响应中显示，便于定位错误响应
- TTL 列帮助判断数据包的来源网络距离
- Length 列标记响应数据包的大小
```

#### 5.3.4 实验结果验证

```
□ 成功创建了至少 5 个自定义列
□ 理解 Field Occurrence 的含义并能正确设置
□ 能够通过数据包详情面板查找任意字段名称
□ 创建的列显示正确（无空列或错误值）
□ 能够解释每个自定义列的分析价值
```

---

### 5.4 实验四：时间列配置

#### 5.4.1 实验目标

- 掌握 Wireshark 时间显示格式的配置方法
- 理解不同时间格式的分析用途
- 学会配置多时间列（同时显示多种时间格式）
- 掌握时间参考点的设置与应用

#### 5.4.2 实验场景

时间分析是网络故障排查的核心。不同场景需要不同的时间视角：

| 场景 | 推荐时间格式 | 原因 |
|------|-------------|------|
| 应用响应时间分析 | Delta Time（上一包间隔） | 观察每步操作耗时 |
| 网络延迟分析 | Absolute Time (UTC) | 关联服务器日志时间戳 |
| TCP 握手机制分析 | Seconds Since Beginning of Capture | 观察整体时序 |
| 事件关联分析 | Absolute Date and Time | 与系统日志交叉比对 |
| 批量包分析 | Epoch Time | 便于导入 Excel/Python 处理 |

#### 5.4.3 实验步骤

**步骤 1：切换全局时间显示格式**

```
方法一：通过菜单切换
1. 菜单栏选择 View → Time Display Format
2. 查看子菜单中的所有选项：
   
   ┌─────────────────────────────────────────────┐
   │ Time Display Format                         │
   │  ○ Date and Time of Day: 2026-06-07 14:30   │
   │  ○ Time of Day: 14:30:25.123456             │
   │  ○ Seconds Since Beginning of Capture       │
   │  ● Seconds Since Previous Captured Packet   │
   │  ○ Seconds Since Previous Displayed Packet  │
   │  ○ Seconds Since Epoch (1970-01-01)         │
   │  ─────────────────────────────────────────  │
   │  ☐ Automatic (File Format Detection)        │
   │  ☐ Show as Time of Day                      │
   │  ☑ Show as Date and Time of Day             │
   │  ☐ Display Seconds with Hours and Minutes   │
   └─────────────────────────────────────────────┘

3. 逐一选择每种格式，观察 Time 列的变化

方法二：通过工具栏快速切换
1. 找到工具栏上的时间格式下拉菜单（通常在右上角）
2. 直接在列表中切换时间格式
```

**步骤 2：添加多时间列（高级）**

有时需要同时查看多种时间格式。Wireshark 支持添加多个时间列：

```
1. Edit → Preferences → Appearance → Columns → [+]

2. 添加第一个时间列（绝对时间）：
   Title: Absolute Time
   Type: Time (或 Custom: frame.time)
   
3. 添加第二个时间列（Delta Time）：
   Title: Delta
   Type: Custom
   Fields: frame.time_delta
   
4. 添加第三个时间列（相对时间）：
   Title: Relative Time
   Type: Custom
   Fields: frame.time_relative

5. 调整这三个时间列的排列顺序：
   No. → Absolute Time → Delta → Relative Time → Source → ...

结果示例：
┌────┬────────────────────────────┬──────────┬──────────┬──────────────┬─────┐
│No. │Absolute Time               │Delta     │Relative  │Source        │Info │
├────┼────────────────────────────┼──────────┼──────────┼──────────────┼─────┤
│  1 │2026-06-07 14:30:00.000000  │0.000000  │0.000000  │192.168.1.1   │SYN  │
│  2 │2026-06-07 14:30:00.000523  │0.000523  │0.000523  │10.0.0.1      │SYN..│
│  3 │2026-06-07 14:30:00.001034  │0.000511  │0.001034  │192.168.1.1   │ACK  │
│  4 │2026-06-07 14:30:05.501234  │5.500200  │5.501234  │192.168.1.1   │GET..│
└────┴────────────────────────────┴──────────┴──────────┴──────────────┴─────┘

解读：
- 数据包 2 的 Delta 仅为 0.5ms，连接建立迅速
- 数据包 4 的 Delta 突增至 5.5 秒，可能存在处理延迟
- Relative Time 显示累计时间，5.5 秒后才有 HTTP 请求
```

**步骤 3：设置时间参考点（Time Reference）**

时间参考点允许你将某个数据包设为"零点"，所有时间相对于该点计算：

```
1. 选择一个关键数据包（如 TCP 三次握手的第一个 SYN 包）
2. 右键点击该数据包 → Set Time Reference (Toggle)
3. 观察该数据包所在行会高亮显示（通常变为浅绿色背景）
4. 在 Time 列中，该数据包的时间变为 *REF*
5. 后续所有数据包的时间相对于该参考点重新计算：
   
   ┌────┬────────┬──────────────────────────────────────┐
   │No. │Time    │描述                                   │
   ├────┼────────┼──────────────────────────────────────┤
   │100 │*REF*   │← 设为参考点的包（TCP SYN）            │
   │101 │0.000523│← 相对于参考点 0.5ms（SYN-ACK 到达）  │
   │102 │0.001034│← 相对于参考点 1.0ms（ACK 发送）      │
   │103 │0.500000│← 相对于参考点 500ms（HTTP 请求发送）  │
   │104 │1.200000│← 相对于参考点 1.2s（HTTP 响应到达）  │
   └────┴────────┴──────────────────────────────────────┘

其他时间参考操作：
  - Set Time Reference (Toggle)：切换当前包的时间参考
  - Unset All Time References：清除所有时间参考
  - Find Next Reference：跳转到下一个参考点
  - Find Previous Reference：跳转到上一个参考点
```

**步骤 4：配置时间精度**

```
1. View → Time Display Format → 勾选所需精度选项
   
   精度选项说明：
   - Automatic：根据捕获文件自动选择精度
   - Seconds：0.000000（微秒精度）
   - Tenths of a Second：0.0
   - Hundredths of a Second：0.00
   - Milliseconds：0.000
   - Microseconds：0.000000
   - Nanoseconds：0.000000000（需要捕获引擎支持）

2. 对比不同精度下的显示效果：
   
   精度          时间显示          适用场景
   ─────────────────────────────────────────────────
   秒            14:30:05          粗粒度时间线
   十分之一秒    14:30:05.5        低频事件分析
   百分之一秒    14:30:05.50       中等精度需求
   毫秒          14:30:05.501      网络延迟分析（推荐）
   微秒          14:30:05.501234   高性能网络分析
   纳秒          14:30:05.501234567 数据中心/高频交易
```

#### 5.4.4 实验结果验证

```
□ 能熟练切换显示格式
□ 能同时显示绝对时间和 Delta Time 两列
□ 成功设置并理解时间参考点的工作方式
□ 能根据分析场景选择合适的时间精度
□ 理解时间参考点与相对时间的区别
```

---

### 5.5 实验五：协议列优化

#### 5.5.1 实验目标

- 掌握针对特定协议的列布局优化方法
- 学会为 TCP、HTTP、DNS、TLS 协议创建专项分析列
- 能够根据分析目标选择性显示列
- 理解"隐藏非必要信息"对分析效率的提升

#### 5.5.2 实验场景

不同的协议分析场景需要关注不同的字段。本节将针对三种最常见协议设计最优列布局。

#### 5.5.3 实验步骤

**步骤 1：TCP 性能分析列布局**

TCP 分析中最关键的指标包括：连接状态、序列号变化、重传检测、窗口变化。

```
推荐的 TCP 分析列布局：

☑ No.             → %m
☑ Time            → %t（设置为 Delta Time 格式）
☑ Source          → %s
☑ Src Port        → Custom: tcp.srcport
☑ Destination     → %d
☑ Dst Port        → Custom: tcp.dstport
☑ TCP Stream      → Custom: tcp.stream
☑ Seq             → Custom: tcp.seq（相对序列号）
☑ Ack             → Custom: tcp.ack
☑ TCP Len         → Custom: tcp.len
☑ Window          → Custom: tcp.window_size
☑ TCP Analysis    → Custom: tcp.analysis.flags
☑ Info            → %i

添加步骤：
for each column in [TCP Stream, Seq, Ack, TCP Len, Window, TCP Analysis]:
    1. Edit → Preferences → Appearance → Columns → [+]
    2. Title: 填写对应列名
    3. Type: Custom
    4. Fields: 填写对应显示过滤字段
    5. Field Occurrence: 0

结果示例：
┌────┬────────┬──────────┬──────┬───────┬──────┬───────┬──────────┬──────────┬────────┬────────┬──────────────┬────────────────────┐
│No. │Delta   │Source    │S.Port│Dest   │D.Port│Stream │Seq       │Ack       │TCP Len │Window  │TCP Analysis  │Info                │
├────┼────────┼──────────┼──────┼───────┼──────┼───────┼──────────┼──────────┼────────┼────────┼──────────────┼────────────────────┤
│ 45 │0.000   │10.0.0.1  │52341 │1.1.1.1│80    │5      │1         │1         │0       │65535   │              │52341→80 [ACK]      │
│ 46 │0.001   │10.0.0.1  │52341 │1.1.1.1│80    │5      │1         │1         │1460    │65535   │              │[TCP segment data]  │
│ 47 │0.012   │1.1.1.1   │80    │10.0.0.1│52341 │5      │1         │1461      │0       │65535   │              │80→52341 [ACK]      │
│ 48 │0.100   │10.0.0.1  │52341 │1.1.1.1│80    │5      │1461      │1         │0       │65535   │              │[TCP Keep-Alive]    │
│ 49 │1.000   │10.0.0.1  │52341 │1.1.1.1│80    │5      │1461      │1         │1460    │65535   │Retransmission│[TCP Retrans...]    │
└────┴────────┴──────────┴──────┴───────┴──────┴───────┴──────────┴──────────┴────────┴────────┴──────────────┴────────────────────┘

分析要点：
- TCP Stream 列：标记数据包属于哪个 TCP 流，便于跟踪单个连接
- TCP Len 列：显示 TCP 负载长度，0 表示纯控制包（SYN/ACK/FIN/RST）
- Window 列：窗口大小变化反映了接收方的处理能力
- TCP Analysis 列：一目了然地显示 TCP 异常（重传、重复 ACK、零窗口等）
```

**步骤 2：HTTP 详细分析列布局**

```
推荐的 HTTP 分析列布局：

☑ No.             → %m
☑ Time            → %t
☑ Source          → %s
☑ Destination     → %d
☑ HTTP Host       → Custom: http.host
☑ HTTP Method     → Custom: http.request.method
☑ HTTP URI        → Custom: http.request.uri
☑ HTTP Status     → Custom: http.response.code
☑ HTTP Content    → Custom: http.content_type
☑ HTTP Server     → Custom: http.server
☑ Length          → %L
☑ Info            → %i

添加后的显示效果：
┌────┬──────────┬──────────┬──────────┬──────────┬────────┬──────┬───────────┬──────────┬──────────────┐
│No. │HTTP Host │Method    │URI       │Status    │Content │Server│Length     │Info      │              │
├────┼──────────┼──────────┼──────────┼──────────┼────────┼──────┼───────────┼──────────┼──────────────┤
│100 │example…  │GET       │/         │          │        │      │520        │GET / HTTP…   │
│101 │          │          │          │200       │text/ht…│nginx │1520       │HTTP/1.1 200  │
│102 │example…  │GET       │/style.css│          │        │      │480        │GET /style.css│
│103 │          │          │          │304       │        │      │320        │HTTP/1.1 304  │
│104 │api.examp…│POST      │/api/login│          │app/json│      │650        │POST /api/log…│
│105 │          │          │          │401       │app/json│nginx │890        │HTTP/1.1 401  │
└────┴──────────┴──────────┴──────────┴──────────┴────────┴──────┴───────────┴──────────┴──────────────┘

快速分析洞察：
- 第 103 行：304 Not Modified → 浏览器使用了缓存，无需重新下载
- 第 105 行：401 Unauthorized → 登录失败，需要检查认证逻辑
- HTTP Server 列：识别使用的 Web 服务器软件（nginx/Apache/IIS）
```

**步骤 3：DNS 专项分析列布局**

```
推荐的 DNS 分析列布局：

☑ No.             → %m
☑ Time            → %t
☑ Source          → %s
☑ Destination     → %d
☑ DNS Query       → Custom: dns.qry.name
☑ DNS Type        → Custom: dns.qry.type
☑ DNS Response    → Custom: dns.resp.name（或 dns.a / dns.aaaa）
☑ DNS TTL         → Custom: dns.resp.ttl
☑ DNS Flags       → Custom: dns.flags
☑ Length          → %L
☑ Info            → %i

结果示例：
┌────┬──────────────────┬────────┬──────────────────────┬────────┬───────────────┬──────┐
│No. │DNS Query         │Type    │DNS Response          │TTL     │DNS Flags      │Length│
├────┼──────────────────┼────────┼──────────────────────┼────────┼───────────────┼──────┤
│ 10 │www.example.com   │A       │                      │        │0x0100 (Query) │74    │
│ 11 │                  │        │93.184.216.34         │300     │0x8180 (Resp)  │142   │
│ 12 │api.example.com   │AAAA    │                      │        │0x0100 (Query) │86    │
│ 13 │                  │        │2606:2800:220:1:...   │300     │0x8180 (Resp)  │178   │
│ 14 │_http._tcp.local  │PTR     │                      │        │0x0100 (Query) │68    │
│ 15 │                  │        │                      │        │0x8183 (NXDom) │68    │
└────┴──────────────────┴────────┴──────────────────────┴────────┴───────────────┴──────┘

分析亮点：
- 第 11 行：DNS 查询成功响应，TTL=300 秒
- 第 15 行：NXDomain（域名不存在），可能是拼写错误或恶意软件尝试解析 C2 域名
- DNS Type 列：区分 A 记录（IPv4）与 AAAA 记录（IPv6）查询
```

**步骤 4：使用 Profile 管理多个列布局**

Wireshark 的 Profile 系统允许你为不同分析场景保存独立的列配置：

```
1. 菜单栏 Edit → Configuration Profiles...
   或直接点击右下角状态栏的 Profile 名称

2. 在弹出的对话框中：
   ┌─────────────────────────────────────────────────┐
   │ Configuration Profiles                          │
   │ ┌─────────────────────────────────────────────┐ │
   │ │ Default                  (当前)              │ │
   │ │ Bluetooth                                     │ │
   │ │ Classic                                       │ │
   │ └─────────────────────────────────────────────┘ │
   │ [+ New]  [Copy]  [Delete]  [Import]  [Export]  │
   └─────────────────────────────────────────────────┘

3. 点击 [+ New] 创建新 Profile：
   - Profile Name: TCP Analysis
   - 勾选 "Create from Default"
   - 点击 OK

4. 在当前 Profile 中配置 TCP 分析列布局（步骤 1 的配置）

5. 再次创建新 Profile：
   - Profile Name: HTTP Debug
   - 配置 HTTP 分析列布局（步骤 2 的配置）

6. 再次创建新 Profile：
   - Profile Name: DNS Analysis
   - 配置 DNS 分析列布局（步骤 3 的配置）

7. 通过右下角的下拉菜单，在不同 Profile 之间切换：
   Default → TCP Analysis → HTTP Debug → DNS Analysis
```

> :bulb: **最佳实践**：为每个常见的分析场景创建独立的 Profile。切换 Profile 比每次手动调整列布局效率高得多。

#### 5.5.4 实验结果验证

```
□ 创建了 TCP 性能分析列布局，包含 TCP Stream、Seq、Ack、Window 等关键列
□ 创建了 HTTP 详细分析列布局，包含 Host、Method、URI、Status 等关键列
□ 创建了 DNS 专项分析列布局，包含 Query Name、Type、Response、TTL 等关键列
□ 使用 Profile 系统保存了多个列布局配置
□ 能够在不同 Profile 之间快速切换
□ 每种布局都能有效提升对应协议的分析效率
```

---

### 5.6 实验六：导出列配置

#### 5.6.1 实验目标

- 掌握 Profile 的导出操作
- 理解导出的文件结构
- 学会将列配置分享给团队成员
- 理解导出格式的兼容性

#### 5.6.2 实验场景

你的团队需要对 HTTP API 流量进行标准化分析。你已经设计了一套优化的列布局方案，现在需要将这个配置分享给团队中的其他成员，以确保所有人都使用相同的分析视图。

#### 5.6.3 实验步骤

**步骤 1：导出 Profile**

```
方法一：通过 Wireshark GUI 导出

1. Edit → Configuration Profiles...
2. 选择要导出的 Profile（如 "HTTP Debug"）
3. 点击右下角的 [Export] 按钮
4. 在文件选择器中选择导出位置：
   - 文件名：HTTP_Debug_Profile.zip
   - 保存类型：Profile Archive (*.zip)
5. 选中 "All personal settings" 确保导出完整配置
6. 点击 Save

方法二：手动打包配置文件

Profile 目录位于：
  Windows: %APPDATA%\Wireshark\profiles\HTTP Debug\
  Linux:   ~/.config/wireshark/profiles/HTTP Debug/
  macOS:   ~/.config/wireshark/profiles/HTTP Debug/

手动打包：
  # Linux/macOS
  cd ~/.config/wireshark/profiles/
  zip -r HTTP_Debug_Profile.zip "HTTP Debug"
  
  # Windows (PowerShell)
  cd $env:APPDATA\Wireshark\profiles
  Compress-Archive -Path "HTTP Debug" -DestinationPath HTTP_Debug_Profile.zip
```

**步骤 2：查看导出文件内容**

```
解压导出的 Profile ZIP 文件，查看其结构：

HTTP_Debug_Profile.zip
├── preferences          ← 包含列定义的主配置文件
├── recent              ← 最近打开的文件记录
├── recent_common       ← 通用最近记录
├── disabled_protos     ← 禁用的协议列表
├── decode_as_entries   ← "Decode As" 规则
├── colorfilters        ← 颜色规则配置
├── dfilter_buttons     ← 显示过滤按钮
└── ...其他配置文件

打开 preferences 文件，找到列配置部分：
  # 列格式定义示例
  column.format:
      "No.", "%m",
      "Time", "%t",
      "Source", "%s",
      "Destination", "%d",
      "HTTP Host", "%Cus:http.host:0:U",
      "HTTP Method", "%Cus:http.request.method:0:U",
      "HTTP URI", "%Cus:http.request.uri:0:U",
      "HTTP Status", "%Cus:http.response.code:0:U",
      "Protocol", "%p",
      "Length", "%L",
      "Info", "%i"
```

**步骤 3：从 preferences 文件中提取列配置**

如果需要将列配置合并到另一个已有 Profile 中：

```
提取步骤：
1. 打开源 Profile 的 preferences 文件
2. 查找以 "column.format:" 开头的行
3. 复制从 "column.format:" 到下一个空行之间的所有内容
4. 打开目标 Profile 的 preferences 文件
5. 找到 "column.format:" 部分
6. 替换或合并列定义
7. 保存文件
8. 重启 Wireshark 使配置生效
```

#### 5.6.4 实验结果验证

```
□ 成功导出了一个包含列配置的 Profile ZIP 文件
□ 理解导出的 ZIP 文件结构（特别是 preferences 文件）
□ 能够从 preferences 文件中识别列配置段落
□ 理解列配置格式：`"Title", "%Cus:field:occurrence:U"`
□ 能够在不同 Wireshark 安装之间迁移 Profile
```

---

### 5.7 实验七：导入他人配置

#### 5.7.1 实验目标

- 掌握从 ZIP 文件导入 Profile 的完整流程
- 学会导入社区共享的列配置
- 能够处理导入过程中的常见问题
- 掌握列配置的版本兼容性检查

#### 5.7.2 实验场景

网络安全团队负责人发放了一套标准化的"安全事件响应（IR）列配置"。你需要将其导入到你的 Wireshark 环境中，确保你的分析视图与团队标准一致。

#### 5.7.3 实验步骤

**步骤 1：通过 GUI 导入 Profile ZIP 文件**

```
1. 接收团队共享的 IR_Profile.zip 文件

2. 在 Wireshark 中：
   Edit → Configuration Profiles...
   或点击右下角状态栏的 Profile 名称
   
3. 在 Configuration Profiles 对话框中：
   点击 [Import] 按钮
   
4. 选择导入方式：
   ┌──────────────────────────────────────────────┐
   │ Import Profile                               │
   │  ○ From zip file                             │
   │  ○ From directory                            │
   └──────────────────────────────────────────────┘
   选择 "From zip file"

5. 浏览文件系统，选择 IR_Profile.zip

6. 在确认对话框中：
   - Profile Name: IR Analysis（可修改）
   - 查看预览的导入内容

7. 点击 OK/Import 完成导入

8. 在 Profile 下拉菜单中切换到 "IR Analysis"
9. 观察列布局是否已更新为团队标准配置
```

**步骤 2：处理手动配置导入**

如果收到的不是完整 Profile ZIP 文件，而只是列配置的文本描述：

```
团队分享的列配置文本示例：
  "No.", "%m"
  "Time", "%t"
  "Source", "%s"
  "Src Port", "%Cus:tcp.srcport:0:U"
  "Destination", "%d"
  "Dst Port", "%Cus:tcp.dstport:0:U"
  "Protocol", "%p"
  "Length", "%L"
  "TCP Flags", "%Cus:tcp.flags.str:0:U"
  "Info", "%i"

手动导入步骤：
1. Edit → Preferences → Appearance → Columns
2. 首先删除所有非默认列（选中后点 [-]）
3. 使用 [+] 逐一添加每列：
   - 对于内置列（%m, %t, %s, %d, %p, %L, %i）：Type 选对应类型
   - 对于自定义列（%Cus:字段名:0:U）：
     Title: 列标题
     Type: Custom
     Fields: 提取 %Cus: 和 :0:U 之间的字段名
     Field Occurrence: 提取第二个冒号后的数字
4. 调整列顺序与收到的配置一致
5. 点击 OK 保存
```

**步骤 3：导入后的验证与调整**

```
1. 打开测试 pcap 文件，验证每列是否正常显示

2. 检查清单：
   □ 所有列都有明确的列标题
   □ 自定义列中非空数据包的值正确
   □ 列宽度合适（不出现 "..." 截断）
   □ Timeline 列的时间格式符合预期
   □ 排序功能正常（点击列标题测试）
   □ 列顺序符合分析需求

3. 如有列宽问题：
   - 双击列标题右侧边界的分隔线 → 自动调整列宽到内容
   - 或右键列标题 → "Resize All Columns to Content"
   - 手动拖拽列边界调整精确宽度

4. 如有数据显示问题：
   - 检查自定义字段名是否正确（查找显示过滤器表达式）
   - 检查 Field Occurrence 是否合适
   - 确认该字段在当前 pcap 文件中确实存在
```

**步骤 4：跨版本兼容性注意事项**

| 场景 | 问题 | 解决方案 |
|------|------|---------|
| 配置来自 Wireshark 2.x 版本 | preferences 格式可能不兼容 | 手动提取 column.format 段落后导入 |
| 自定义字段在新版本中更名 | 列显示为空 | 查询新版本的字段名（dfref 文档） |
| 旧版本不支持某些列类型 | 导入后列显示异常 | 升级 Wireshark 版本至 3.0+ |
| macOS 与 Windows 之间的迁移 | 路径分隔符差异 | 使用 GUI 的 Import/Export 功能而非手动复制文件 |

#### 5.7.4 实验结果验证

```
□ 成功从 ZIP 文件导入了外部 Profile
□ 导入后的列布局正确显示
□ 能够根据文本描述的列配置手动重建列布局
□ 理解跨版本导入的兼容性问题
□ 能够在团队环境中实现列配置的标准化分发
```

---

## 6. 解题技巧与最佳实践

### 6.1 列配置设计原则

在完成以上七个实验后，总结列配置设计的核心原则：

#### 6.1.1 最少必要信息原则

> 只显示当前分析任务必需的信息，隐藏其余所有列。

```
反例（信息过载）：
┌────┬────────┬────┬────────┬──────┬───────┬──────┬────────┬──────────┬──────────┬────┬────┬────┬────┬──────────────┐
│No. │Time    │TTL │Source  │S.Port│Dest   │D.Port│Protocol│HTTP Host │HTTP Meth…│URI │Stat│Len │Win │Info          │
└────┴────────┴────┴────────┴──────┴───────┴──────┴────────┴──────────┴──────────┴────┴────┴────┴────┴──────────────┘
14 列！信息过载，难以快速聚焦。

正例（精简专注）：
DNS 分析场景：
┌────┬────────┬──────────┬──────────────────┬────────┬──────┬────────────────────┐
│No. │Time    │Source    │DNS Query         │DNS Typ│Length│Info                │
└────┴────────┴──────────┴──────────────────┴────────┴──────┴────────────────────┘
6 列，聚焦 DNS 核心信息。
```

#### 6.1.2 左重右轻原则

> 最重要的信息放在最左侧的列，因为人的阅读习惯从左到右。

```
推荐的通用列优先级顺序：
位置    列内容           重要性说明
────────────────────────────────────────
第1列   No.              锚点，不可移动
第2列   Time             时序分析的首要维度
第3列   Source           通信发起方
第4列   Destination      通信目标方
第5列   协议专用列1       场景相关的核心字段
第6列   协议专用列2       场景相关的次要字段
第7列   Protocol         协议类型快速分类
第8列   Length           数据量快速判断
第n列   Info             详细信息（最后）
```

#### 6.1.3 同类聚合原则

> 相关字段的列应放在相邻位置，形成"信息簇"。

```
信息簇示例：
源信息簇：    Source → Src Port
目标信息簇：  Destination → Dst Port
HTTP 信息簇： HTTP Host → HTTP Method → HTTP URI → HTTP Status
TCP 信息簇：  TCP Stream → Seq → Ack → Window → TCP Analysis
```

### 6.2 常用自定义列速查表

| 分析场景 | 列标题 | 字段名 | 说明 |
|---------|--------|--------|------|
| TCP 连接 | TCP Stream | `tcp.stream` | TCP 流编号 |
| TCP 性能 | TCP Window | `tcp.window_size` | 接收窗口大小 |
| TCP 异常 | TCP Analysis | `tcp.analysis.flags` | 分析告警标志 |
| TCP 负载 | TCP Len | `tcp.len` | TCP 段数据长度 |
| TCP RTT | TCP RTT | `tcp.analysis.ack_rtt` | 确认往返时间 |
| HTTP 请求 | HTTP Method | `http.request.method` | GET/POST/PUT 等 |
| HTTP 目标 | HTTP Host | `http.host` | 请求目标主机 |
| HTTP 路径 | HTTP URI | `http.request.uri` | 请求 URI 路径 |
| HTTP 状态 | HTTP Status | `http.response.code` | 响应状态码 |
| HTTP 内容 | Content-Type | `http.content_type` | 响应内容类型 |
| HTTP 服务 | HTTP Server | `http.server` | 服务器软件 |
| HTTP 响应时间 | HTTP Time | `http.time` | 请求-响应耗时 |
| DNS 查询 | DNS Query | `dns.qry.name` | 查询域名 |
| DNS 类型 | DNS Type | `dns.qry.type` | A/AAAA/MX 等 |
| DNS 响应 | DNS A | `dns.a` | 响应 IPv4 地址 |
| DNS TTL | DNS TTL | `dns.resp.ttl` | 记录生存时间 |
| DNS 标志 | DNS Flags | `dns.flags` | 查询/响应标志 |
| TLS 版本 | TLS Version | `tls.handshake.version` | TLS 协议版本 |
| TLS SNI | TLS SNI | `tls.handshake.extensions_server_name` | 服务器名称指示 |
| TLS 加密 | TLS Cipher | `tls.handshake.ciphersuite` | 加密套件 |
| IP 层 | TTL | `ip.ttl` | 生存时间 |
| IP 层 | IP ID | `ip.id` | IP 标识符 |
| IP 层 | DSCP | `ip.dsfield.dscp` | 差异化服务代码点 |
| 链路层 | VLAN ID | `vlan.id` | VLAN 标识符 |
| 链路层 | MAC Src | `eth.src` | 源 MAC 地址 |
| 链路层 | MAC Dst | `eth.dst` | 目标 MAC 地址 |
| ICMP | ICMP Type | `icmp.type` | ICMP 消息类型 |
| ICMP | ICMP Code | `icmp.code` | ICMP 消息代码 |
| 通用 | Frame Len | `frame.len` | 帧总长度 |
| 通用 | Cap Len | `frame.cap_len` | 实际捕获长度 |
| 通用 | Frame Comment | `frame.comment` | 数据包注释（手动添加） |

### 6.3 高效工作技巧

**技巧 1：列宽自适应**

```
双击列标题右侧的分隔线 → 自动调整该列宽度
快捷键：Ctrl+Shift+F → 调整所有列宽度到最适合内容
右键列标题 → Resize All Columns to Content
```

**技巧 2：快速切换时间格式**

```
Ctrl+Alt+1 → 绝对时间
Ctrl+Alt+2 → 相对时间（距捕获开始）
Ctrl+Alt+3 → Delta 时间（距上一捕获包）
Ctrl+Alt+4 → Delta 时间（距上一显示包）
```

**技巧 3：使用列进行快速排序过滤**

```
点击 Length 列 → 按大小排序 → 直接定位异常大数据包
Shift+点击 Source 列 → 在相同 Length 下按源地址多级排序
点击列标题两次 → 切换升序/降序
```

**技巧 4：列的右键菜单快捷键**

```
右键列标题 → Displayed Columns → 勾选/取消勾选显示列
右键列标题 → Hide This Column → 快速隐藏
右键列标题 → Column Preferences → 打开偏好设置
右键列标题 → Align Left/Center/Right → 调整列对齐方式
```

**技巧 5：利用列进行数据导出**

```
1. 配置好目标列布局（只保留需要导出的列）
2. File → Export Packet Dissections → As CSV...
3. 在导出对话框中：
   - Packet Range: All packets / Displayed
   - Packet Format: 勾选 "Packet summary line"
   - 取消勾选 "Packet details"（不需要详情）
4. 导出的 CSV 文件将只包含列视图中的信息
5. 可直接在 Excel 中打开进行进一步分析
```

---

## 7. 防御措施：从列显示的视角看安全

### 7.1 列配置作为安全检测工具

精心设计的列布局可以加速安全威胁的识别：

#### 7.1.1 端口扫描检测列配置

```
关键列：
☑ Source          → 识别扫描源
☑ Destination     → 识别被扫描目标
☑ Dst Port        → Custom: tcp.dstport
☑ TCP Flags       → Custom: tcp.flags.str
☑ TCP Analysis    → Custom: tcp.analysis.flags
☑ Length          → 扫描包通常较小（40-60 字节）

扫描特征在列视图中的呈现：
┌────┬──────────┬────────────┬──────┬───────────┬──────────────┬────────┐
│No. │Source    │Destination │D.Port│TCP Flags  │TCP Analysis  │Length  │
├────┼──────────┼────────────┼──────┼───────────┼──────────────┼────────┤
│100 │10.0.0.50 │192.168.1.1 │22    │SYN        │              │58      │
│101 │10.0.0.50 │192.168.1.1 │22    │RST,ACK    │              │54      │
│102 │10.0.0.50 │192.168.1.1 │80    │SYN        │              │58      │
│103 │10.0.0.50 │192.168.1.1 │80    │RST,ACK    │              │54      │
│104 │10.0.0.50 │192.168.1.1 │443   │SYN        │              │58      │
│105 │10.0.0.50 │192.168.1.1 │443   │RST,ACK    │              │54      │
│... │...       │...         │...   │...        │...           │...     │
└────┴──────────┴────────────┴──────┴───────────┴──────────────┴────────┘

检测指标（通过列视图直接观察）：
✓ 单一 Source 对同一 Destination 的多个 Port
✓ 每个目标端口的 Length 相似（~58 字节）
✓ 大量 SYN 后跟 RST,ACK
✓ 间隔时间很短（Delta < 0.01 秒）
```

#### 7.1.2 数据外传检测列配置

```
关键列：
☑ Source          → 内部主机
☑ Destination     → 外部 IP
☑ Protocol        → 非标准协议可疑
☑ Length          → 外传数据通常 Length 较大
☑ Info            → 异常信息描述

检测模式：
- 内部 Source → 外部 Destination，Length > 1000 字节
- 非工作时间有大量出站流量
- 目的端口为 53 (DNS) 但 Length 异常大（DNS 隧道）
- 目的端口为 443 (HTTPS) 但 Protocol 列为非 TLS
```

#### 7.1.3 ARP 欺骗检测列配置

```
关键列：
☑ Time            → 观察 ARP 广播频率
☑ Source          → ARP 发送方 IP
☑ Source MAC      → Custom: arp.src.hw_mac
☑ Info            → ARP 请求/响应描述

ARP 欺骗特征：
- 同一 IP 对应多个不同的 MAC 地址
- ARP 响应出现在没有对应 ARP 请求的情况下（免费 ARP 攻击）
- 高频率的 ARP 广播（正常 ARP 广播间隔数秒）
```

### 7.2 列配置的安全注意事项

| 安全考量 | 说明 | 建议 |
|---------|------|------|
| 配置文件的隐私性 | preferences 文件可能包含敏感的过滤器规则或 IP 地址 | 分享 Profile 前审查 preferences 文件内容 |
| 导入配置的风险 | 恶意配置可能包含有害的显示过滤器或脚本 | 仅从可信来源导入 Profile |
| 名称解析泄露 | 开启网络名称解析会向外部 DNS 服务器发送查询 | 在安全分析场景中关闭自动名称解析 |

---

## 8. 课后练习

### 8.1 基础练习

**练习 8.1.1：列的基本操作**（预计 10 分钟）

```
使用任意 pcap 文件完成以下操作：
1. 隐藏 Length 列和 Protocol 列
2. 将 Source 列拖拽到 Destination 列后面
3. 重新显示 Protocol 列
4. 双击每个列分隔线调整所有列宽
5. 将列布局恢复为默认设置

提示：使用 Edit → Preferences → Appearance → Columns
```

**练习 8.1.2：创建第一个自定义列**（预计 15 分钟）

```
使用包含 HTTP 流量的 pcap 文件：
1. 添加 http.request.method 为自定义列
2. 添加 http.response.code 为自定义列
3. 尝试寻找至少 3 个不同的 HTTP 方法（GET/POST/HEAD/PUT 等）
4. 找出所有返回 404 和 500 状态码的请求

提示：可以使用显示过滤器辅助查找
```

### 8.2 进阶练习

**练习 8.2.1：设计 TCP 性能分析 Profile**（预计 20 分钟）

```
任务：
1. 下载一个包含 TCP 重传的测试 pcap 文件
   （可从 Wireshark 官方 Wiki 的 SampleCaptures 获取）
2. 创建名为 "TCP Performance" 的新 Profile
3. 设计包含以下列的自定义布局：
   - TCP Stream 编号
   - 序列号 (tcp.seq)
   - 确认号 (tcp.ack)
   - TCP 负载长度 (tcp.len)
   - 接收窗口大小 (tcp.window_size)
   - TCP 分析标志 (tcp.analysis.flags)
4. 使用该布局找出所有 TCP 重传数据包
5. 写下 3 条关于该 TCP 连接性能的观察结论
```

**练习 8.2.2：团队配置标准化**（预计 25 分钟）

```
场景：你的安全团队需要标准化的安全事件响应列配置

任务：
1. 设计一套"安全事件响应（IR）"列布局，包含：
   - 基本地址信息
   - 端口信息
   - TCP 标志位
   - 数据包长度
   - 至少 3 个安全相关的自定义列
   
2. 创建 Profile 并导出为 IR_Profile.zip

3. 撰写一份简短的配置说明文档（README.txt），说明：
   - 每列的用途
   - 适用场景
   - 关键检测指标

4. 模拟"团队成员"：删除该 Profile，然后重新导入 IR_Profile.zip
5. 验证导入后的配置与导出前完全一致
```

### 8.3 综合挑战

**练习 8.3.1：多场景 Profile 切换实战**（预计 30 分钟）

```
准备：一组包含 HTTP、DNS、TLS、TCP 混合流量的 pcap 文件

任务流程：
1. 使用 Default Profile 打开文件，尝试找出以下信息：
   - 访问了哪些网站？（记录完成时间：____分钟）
   
2. 切换到 HTTP Debug Profile，重新查找：
   - 访问了哪些网站？（记录完成时间：____分钟）
   - HTTP 请求方法分布
   - 404/500 错误请求列表
   
3. 切换到 DNS Analysis Profile，查找：
   - 解析了哪些域名？
   - 哪个域名解析次数最多？
   - 是否有 NXDOMAIN 响应？
   
4. 切换到 TCP Performance Profile，查找：
   - 重传次数最多的 TCP 流是哪个？
   - 计算每个流的平均窗口大小
   
5. 对比 Default Profile 和专项 Profile 的分析效率：
   | 分析任务             | Default 用时 | 专项 Profile 用时 | 效率提升 |
   |---------------------|-------------|------------------|---------|
   | 找出访问的网站       | ____分钟     | ____分钟          | ____%   |
   | 找出 HTTP 错误       | ____分钟     | ____分钟          | ____%   |
   | DNS 解析统计         | ____分钟     | ____分钟          | ____%   |
   | TCP 性能分析         | ____分钟     | ____分钟          | ____%   |
   
6. 撰写一份简短分析报告，总结列配置对分析效率的影响
```

---

## 9. 常见问题与解答（FAQ）

### Q1：添加自定义列后显示为空，怎么办？

**A**：可能的原因及解决方案：

| 原因 | 表现 | 解决方案 |
|------|------|---------|
| 字段名拼写错误 | 所有数据包都为空 | 通过数据包详情面板右键 → Copy → Field Name 获取正确字段名 |
| Field Occurrence 设置错误 | 部分数据包有值，部分为空 | 调整 Occurrence 值，或设为 0 显示第一个匹配 |
| 当前 pcap 文件中不含该协议 | 所有数据包都为空 | 检查是否加载了正确类型的流量文件 |
| 字段在当前数据包中不存在 | 非目标协议的数据包为空 | 这是正常现象，使用显示过滤器筛选目标协议 |
| Wireshark 版本不包含该字段 | 即使在目标协议中也为空 | 升级 Wireshark 或使用替代字段 |

### Q2：拖拽列时不小心把列拖"消失"了？

**A**：列并没有被删除，只是被移到了视野之外。解决步骤：
1. 检查水平滚动条是否出现（列可能在右侧）
2. 右键任意列标题 → Column Preferences
3. 在列表中找到该列，确认其复选框是勾选状态
4. 使用 ▲/▼ 按钮将其移回可见范围

### Q3：为什么我无法删除 No. 列？

**A**：No. 列是 Wireshark 强制保留的列，不可删除。这是数据包的锚点标识，所有分析操作（跳转到包、过滤范围等）都依赖它。你可以通过调整列宽将其缩到最小，但不能删除。

### Q4：如何一次性重置所有列的宽度？

**A**：
- 快捷键：`Ctrl+Shift+F` → 自动调整所有列到最适合内容
- 右键任意列标题 → Resize All Columns to Content
- Preferences → Appearance → Columns → 修改完关闭即可应用

### Q5：自定义列的 Field Occurrence 设为多少合适？

**A**：一般规则：
- **设为 0**：适用于大多数场景，显示字段的第一次出现
- **设为 1**：当需要显示字段的第二次出现时（如内嵌数据包中的地址）
- **设为 2+**：极少数场景需要，如多层隧道/封装
- **不确定时**：先设为 0，观察是否需要调整

### Q6：如何将列配置迁移到另一台电脑？

**A**：三种方法：
1. **Profile 导出**：`Edit → Configuration Profiles → Export` → 在目标电脑 Import
2. **手动复制**：复制 `%APPDATA%\Wireshark\profiles\<名称>\` 目录
3. **复制 preferences 文件**：只复制 `preferences` 文件中的 `column.format:` 段落

### Q7：导入 Profile 后时间格式变回了默认？

**A**：Wireshark 的时间显示格式是全局设置，不随 Profile 导出。需要在目标机器上单独设置：
`View → Time Display Format → 选择所需格式`

### Q8：列配置能否在 tshark（命令行版）中使用？

**A**：可以。tshark 使用 `-o` 参数覆盖配置：
```bash
# 查看当前列的配置
tshark -G column-formats

# 使用自定义列导出 CSV
tshark -r capture.pcap \
  -o 'column.format:"No.","%m","Time","%t","TCP Stream","%Cus:tcp.stream:0:U"' \
  -T fields \
  -e frame.number \
  -e frame.time \
  -e tcp.stream
```

### Q9：列多了之后性能会变差吗？

**A**：通常情况下影响很小。但如果添加了大量基于复杂协议解析的列（如 HTTP 负载深度分析、TLS 证书字段等），每滚动/刷新一屏都需要解析所有协议字段，可能会有轻微延迟。建议：
- 按需添加列，不需要的及时隐藏
- 使用 Profile 隔离不同场景的列配置
- 在分析超大型文件（>1GB）时保持列数在 15 个以内

### Q10：能否为不同的显示过滤器自动切换列配置？

**A**：Wireshark 原生不支持此功能。但可以通过以下变通方案：
- 为不同场景创建不同 Profile，手动切换
- 使用 Lua 脚本实现自动切换（高级用法）
- Wireshark 4.2+ 支持通过命令行参数加载指定 Profile：
  ```bash
  wireshark -C "HTTP Debug" -r capture.pcap
  ```

---

## 10. 本章总结

### 10.1 核心知识回顾

本章系统讲解了 Wireshark 自定义列显示的全部核心知识，从默认列类型的基础原理，到高级自定义列的创建，再到团队配置的导入导出。以下是核心知识点总结：

```
┌─────────────────────────────────────────────────────────────────────┐
│                    自定义 Wireshark 列显示知识体系                     │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐              │
│  │ 默认列类型   │    │ 自定义列    │    │ 列管理      │              │
│  ├─────────────┤    ├─────────────┤    ├─────────────┤              │
│  │ Number (%m) │    │ 字段查找    │    │ 添加/删除   │              │
│  │ Time (%t)   │    │ Occurrence  │    │ 拖拽排序    │              │
│  │ Source (%s) │    │ 格式语法    │    │ 隐藏/显示   │              │
│  │ Dest (%d)   │    │ 协议专用列  │    │ 重命名      │              │
│  │ Proto (%p)  │    │ 多时间列    │    │ 列宽调整    │              │
│  │ Length (%L) │    │             │    │ 多级排序    │              │
│  │ Info (%i)   │    │             │    │             │              │
│  └─────────────┘    └─────────────┘    └─────────────┘              │
│         │                  │                  │                      │
│         └──────────────────┼──────────────────┘                      │
│                            ▼                                         │
│              ┌─────────────────────────┐                             │
│              │  Profile 配置管理        │                             │
│              ├─────────────────────────┤                             │
│              │ 创建场景专属 Profile     │                             │
│              │ 导出 → ZIP 分享         │                             │
│              │ 导入 → 加载他人配置      │                             │
│              │ preferences 文件编辑     │                             │
│              └─────────────────────────┘                             │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

### 10.2 关键技能树

```
自定义 Wireshark 列显示技能树
│
├── 基础操作
│   ├── 添加列（右键/偏好设置）
│   ├── 删除列（偏好设置）
│   ├── 显示/隐藏列
│   └── 调整列宽
│
├── 列布局
│   ├── 拖拽排序
│   ├── 偏好设置排序
│   ├── 信息簇设计
│   └── 左重右轻原则
│
├── 自定义列
│   ├── 字段查找（dfref/详情面板）
│   ├── Field Occurrence 设置
│   ├── 单协议专用列
│   └── 多协议通用列
│
├── 时间配置
│   ├── 时间显示格式切换
│   ├── 多时间列并行
│   ├── 时间参考点设置
│   └── 时间精度调整
│
├── Profile 管理
│   ├── 创建新 Profile
│   ├── 导出 Profile (ZIP)
│   ├── 导入 Profile
│   ├── 复制/删除 Profile
│   └── 跨版本兼容性
│
└── 实战应用
    ├── TCP 性能分析列布局
    ├── HTTP 调试列布局
    ├── DNS 排查列布局
    ├── 安全事件响应列布局
    └── 通用分析列布局
```

### 10.3 进阶方向

掌握本章内容后，可以进一步探索以下进阶主题：

1. **Lua 列脚本**：使用 Lua 编写自定义列解析逻辑，处理 Wireshark 原生不支持的协议
2. **tshark 自动化**：结合列配置和 tshark 命令行工具，实现批量流量自动化分析
3. **Wireshark Profile 与版本控制**：将 Profile 纳入 Git 版本管理，实现团队配置的持续集成
4. **列配置与显示过滤器的协同**：设计列布局与显示过滤器配合使用的标准化分析流程
5. **自定义协议 Dissector**：为私有协议编写解析器，使自定义列能够显示私有协议字段

---

## 11. 检查清单

请对照以下清单，逐项确认你的掌握程度：

### :white_check_mark: 基础操作检查清单

```
□ 能够通过右键菜单和偏好设置两种方式添加列
□ 能够删除不需要的自定义列
□ 能够区分列的"隐藏"与"删除"操作
□ 能够重命名列标题（中文/英文）
□ 能够双击分隔线调整列宽
□ 能够使用 Ctrl+Shift+F 调整所有列宽

通过标准：6/6 项全部完成
```

### :white_check_mark: 列布局检查清单

```
□ 能够通过拖拽方式调整列顺序
□ 能够通过偏好设置调整列顺序
□ 理解"左重右轻"原则并能在布局中应用
□ 能够将相关列组织为"信息簇"
□ 能够根据分析场景设计最优列顺序

通过标准：5/5 项全部完成
```

### :white_check_mark: 自定义列检查清单

```
□ 能够通过数据包详情面板找到字段名
□ 能够创建基于任意显示过滤器字段的自定义列
□ 理解 Field Occurrence 的含义并能正确设置
□ 能够创建 HTTP 相关自定义列（Host/Method/URI/Status）
□ 能够创建 TCP 相关自定义列（Stream/Seq/Ack/Window/Flags）
□ 能够创建 DNS 相关自定义列（Query/Type/Response/TTL）
□ 能够创建安全分析相关列（TCP Flags/Analysis/Ports）
□ 能够处理自定义列显示为空的情况

通过标准：7/8 项完成
```

### :white_check_mark: 时间配置检查清单

```
□ 能够切换时间显示格式（绝对/相对/Delta）
□ 理解 6 种时间格式的适用场景
□ 能够设置时间参考点
□ 能够同时显示多种时间格式（多时间列）
□ 能够根据需要调整时间精度

通过标准：5/5 项全部完成
```

### :white_check_mark: Profile 管理检查清单

```
□ 能够创建新的 Profile
□ 能够为不同分析场景创建专属 Profile（TCP/HTTP/DNS/Security）
□ 能够导出 Profile 为 ZIP 文件
□ 能够从 ZIP 文件导入 Profile
□ 能够理解 preferences 文件中的列配置段
□ 理解 Profile 导入导出的跨版本兼容性问题
□ 能够在 Profile 之间快速切换

通过标准：6/7 项完成
```

### :white_check_mark: 实战应用检查清单

```
□ 能够使用专用列布局提升 TCP 性能分析效率
□ 能够使用专用列布局提升 HTTP 调试效率
□ 能够使用专用列布局提升 DNS 故障排查效率
□ 能够通过列视图识别端口扫描模式
□ 能够设计并导出团队标准化列配置
□ 能够导入并验证他人分享的列配置
□ 能够撰写 Profile 配置说明文档供团队使用

通过标准：6/7 项完成
```

---

> :books: **延伸阅读**：
> - Wireshark 官方文档：[Column Preferences](https://www.wireshark.org/docs/wsug_html_chunked/ChCustPreferencesSection.html#ChCustColumnsSection)
> - Wireshark 显示过滤器字段参考：[Display Filter Reference](https://www.wireshark.org/docs/dfref/)
> - Wireshark Wiki：[Profile 说明](https://gitlab.com/wireshark/wireshark/-/wikis/Configuration/Profiles)
> - 下一章预告：第04章「显示过滤器高级技巧」——你将学习如何编写复杂的显示过滤器表达式来精确定位数据包

---

> :memo: **文档信息**：
> - 编写日期：2026-06-07
> - 适用版本：Wireshark 3.0.x / 4.x
> - 总字数：约 11,000+ 字
> - 下一章节：第04章「显示过滤器高级技巧」
