# 第12章 在 Tshark 中读取数据包数据

> 📡 **课程系列**：Wireshark 网络分析入门指南  
> 📖 **章节编号**：第12章  
> 🎯 **难度等级**：中级  
> ⏱️ **建议学时**：4-6 小时  
> 📅 **最后更新**：2026年6月  

---

## 目录

1. [学习目标](#1-学习目标)
2. [背景知识](#2-背景知识)
   - [2.1 pcap 文件结构](#21-pcap-文件结构)
   - [2.2 数据包层级模型](#22-数据包层级模型)
   - [2.3 Tshark 与 Wireshark 的关系](#23-tshark-与-wireshark-的关系)
3. [实验环境](#3-实验环境)
4. [实验步骤](#4-实验步骤)
   - [4.1 读取 pcap 文件（-r 参数）](#41-读取-pcap-文件-r-参数)
   - [4.2 详细输出模式（-V）](#42-详细输出模式-v)
   - [4.3 字段提取核心（-T fields -e）](#43-字段提取核心-t-fields--e)
   - [4.4 输出格式控制（-E 参数家族）](#44-输出格式控制-e-参数家族)
   - [4.5 Wireshark 字段名体系](#45-wireshark-字段名体系)
   - [4.6 JSON 输出](#46-json-输出)
   - [4.7 统计信息提取](#47-统计信息提取)
   - [4.8 协议层级统计](#48-协议层级统计)
5. [综合实战案例](#5-综合实战案例)
6. [解题技巧](#6-解题技巧)
7. [防御措施](#7-防御措施)
8. [课后练习](#8-课后练习)
9. [常见问题（FAQ）](#9-常见问题faq)
10. [总结与检查清单](#10-总结与检查清单)

---

## 1. 学习目标

完成本章学习后，你将能够：

| 序号 | 能力目标 | 掌握程度 |
|------|----------|----------|
| 1 | 理解 pcap 文件的二进制结构与数据包封装层级模型 | 理解 |
| 2 | 使用 `-r` 参数读取本地 pcap 文件并解析数据包 | 熟练 |
| 3 | 使用 `-V` 参数输出数据包完整解析树 | 熟练 |
| 4 | 掌握 `-T fields -e` 字段提取的核心语法与逻辑 | **精通** |
| 5 | 使用 `-E` 参数控制字段输出格式（制表符/CSV/管道分隔） | 熟练 |
| 6 | 掌握 Wireshark 字段名的查找方法与命名规则 | 熟练 |
| 7 | 使用 `-T json` / `-T jsonraw` 输出结构化 JSON 数据 | 熟练 |
| 8 | 使用 `-z` 参数提取协议层级统计等汇总信息 | 理解 |
| 9 | 能够编写 Tshark 命令行自动化流量分析脚本 | 应用 |
| 10 | 理解 Tshark 在安全分析中的定位与防御思路 | 应用 |

---

## 2. 背景知识

### 2.1 pcap 文件结构

pcap（Packet Capture）文件是网络数据包捕获的标准存储格式，广泛应用于 tcpdump、Wireshark、Tshark、Snort 等工具。理解其内部结构有助于在低层级精确操作数据包。

#### 2.1.1 pcap 全局文件头（Global Header）

pcap 文件以一个固定的全局文件头开始，占据 24 字节：

```
┌─────────────────────────────────────────────────────────────────┐
│                     pcap 全局文件头（24 字节）                      │
├──────────┬──────────┬───────────────────────────────────────────┤
│  偏移量   │  长度     │  字段说明                                  │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x00    │  4 字节   │  Magic Number（魔数）                       │
│          │          │  0xa1b2c3d4 = 正常字节序                     │
│          │          │  0xd4c3b2a1 = 反转字节序（swapped）           │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x04    │  2 字节   │  主版本号（Major Version）                   │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x06    │  2 字节   │  次版本号（Minor Version）                   │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x08    │  4 字节   │  时区偏移（通常为 0，表示 GMT）               │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x0C    │  4 字节   │  时间戳精度（通常为 0）                      │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x10    │  4 字节   │  最大捕获长度（SnapLen，典型值 65535）       │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x14    │  4 字节   │  链路层类型（LinkType）                      │
│          │          │  1 = 以太网（Ethernet）                      │
│          │          │  113 = Linux cooked-mode capture             │
└──────────┴──────────┴───────────────────────────────────────────┘
```

**关键字段深度解析：**

- **Magic Number**：用于判断字节序（大端/小端）。如果读取到 `0xa1b2c3d4`，说明该文件字节序与当前系统一致；如果读取到 `0xd4c3b2a1`，说明需要反转字节序。这也决定了后续所有多字节字段的读取方式。
- **SnapLen**：捕获时设置的最大快照长度。如果为 65535，表示捕获完整数据包；如果较小值（如 96），则只捕获每个数据包的头部部分。
- **LinkType**：告诉解析器如何解析链路层头部。对于标准以太网，值为 1。

#### 2.1.2 pcap 数据包记录头（Packet Record Header）

每个捕获的数据包前都有一个 16 字节的记录头：

```
┌─────────────────────────────────────────────────────────────────┐
│                  pcap 数据包记录头（16 字节）                       │
├──────────┬──────────┬───────────────────────────────────────────┤
│  偏移量   │  长度     │  字段说明                                  │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x00    │  4 字节   │  时间戳秒数（Timestamp Seconds）             │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x04    │  4 字节   │  时间戳微秒/纳秒（Timestamp Micro/Nano）     │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x08    │  4 字节   │  捕获长度（Captured Length，Caplen）        │
├──────────┼──────────┼───────────────────────────────────────────┤
│  0x0C    │  4 字节   │  原始长度（Original Length，Len）           │
└──────────┴──────────┴───────────────────────────────────────────┘
```

**重要概念区分：**

- **Caplen（捕获长度）**：实际写入文件的字节数。如果 SnapLen < 数据包大小，Caplen 将小于 Len。
- **Len（原始长度）**：线路上真实的数据包大小。当 Caplen < Len 时，说明数据包被截断了。

```
┌──────────────────────────────────────────────────────────────────┐
│                    pcap 文件完整结构示意                            │
├──────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────┐                                         │
│  │    Global Header    │ ← 24 字节，全文件仅一个                     │
│  │    (24 bytes)       │                                         │
│  ├─────────────────────┤                                         │
│  │  Packet Record 1    │ ← 16 字节记录头                           │
│  │    Header           │                                         │
│  ├─────────────────────┤                                         │
│  │  Packet Data 1      │ ← 原始数据包（以太网帧 + IP头 + TCP头 + 负载）│
│  ├─────────────────────┤                                         │
│  │  Packet Record 2    │                                         │
│  │    Header           │                                         │
│  ├─────────────────────┤                                         │
│  │  Packet Data 2      │                                         │
│  ├─────────────────────┤                                         │
│  │        ...          │ ← 重复 N 次                              │
│  └─────────────────────┘                                         │
└──────────────────────────────────────────────────────────────────┘
```

#### 2.1.3 pcapng 文件格式简介

pcapng（pcap Next Generation）是 pcap 的改进版本，也是 Wireshark 的默认保存格式。它比传统 pcap 更灵活：

| 特性 | 传统 pcap | pcapng |
|------|----------|--------|
| 单文件多接口支持 | 否 | 是 |
| 元数据/注释 | 否 | 是 |
| DNS 解析记录 | 否 | 是 |
| 数据包丢弃统计 | 否 | 是 |
| 扩展性 | 差 | 强（通过 Section Header Block） |

**Tshark 与 pcapng 的兼容性：** Tshark 完全支持 pcapng，所有 `-r` 相关命令对两种格式通用。在读取时，Tshark 会自动检测格式并适配解析逻辑。

### 2.2 数据包层级模型

数据包在网络协议栈中遵循严格的封装模型，理解层级关系是字段提取的基础。

#### 2.2.1 TCP/IP 四层 vs OSI 七层模型

```
┌─────────────────────────────────────────────────────────────────┐
│   OSI 七层模型                TCP/IP 四层模型                       │
├──────┬──────────────────┬───────────────────────────────────────┤
│  7   │  应用层           │                                       │
│  6   │  表示层           │      应用层（Application）               │
│  5   │  会话层           │      HTTP, DNS, FTP, SMTP, SSH         │
├──────┼──────────────────┼───────────────────────────────────────┤
│  4   │  传输层           │      传输层（Transport）                 │
│      │                  │      TCP, UDP, SCTP                    │
├──────┼──────────────────┼───────────────────────────────────────┤
│  3   │  网络层           │      网络层（Internet）                  │
│      │                  │      IP, ICMP, ARP, OSPF               │
├──────┼──────────────────┼───────────────────────────────────────┤
│  2   │  数据链路层        │      网络接口层（Network Access）        │
│  1   │  物理层           │      Ethernet, Wi-Fi, PPP              │
└──────┴──────────────────┴───────────────────────────────────────┘
```

#### 2.2.2 数据包封装过程（以 HTTP 请求为例）

数据从应用层向下逐层封装：

```
应用层：    [ HTTP Request Data ]
                ↓ 添加 HTTP 头
            [ HTTP Header | HTTP Payload ]
                ↓ 添加 TCP 头
传输层：    [ TCP Header | HTTP Header | HTTP Payload ]
                ↓ 添加 IP 头
网络层：    [ IP Header | TCP Header | HTTP Header | HTTP Payload ]
                ↓ 添加以太网头 + 尾部
链路层：    [ Eth Header | IP Header | TCP Header | HTTP Header | HTTP Payload | FCS ]
```

**在 Tshark 中的对应字段名前缀：**

| 层级 | 协议 | 字段名前缀示例 | 说明 |
|------|------|--------------|------|
| 链路层 | Ethernet | `eth.src`, `eth.dst`, `eth.type` | MAC 地址与帧类型 |
| 网络层 | IP | `ip.src`, `ip.dst`, `ip.proto`, `ip.ttl` | IP 地址与路由信息 |
| 传输层 | TCP | `tcp.srcport`, `tcp.dstport`, `tcp.flags` | 端口与连接状态 |
| 传输层 | UDP | `udp.srcport`, `udp.dstport`, `udp.length` | 无连接传输 |
| 应用层 | HTTP | `http.request.method`, `http.host` | HTTP 请求/响应 |
| 应用层 | DNS | `dns.qry.name`, `dns.resp.name`, `dns.a` | DNS 查询/应答 |
| 应用层 | TLS | `tls.handshake.type`, `tls.handshake.extensions_server_name` | TLS 握手信息 |

### 2.3 Tshark 与 Wireshark 的关系

Tshark 是 Wireshark 的命令行版本，共享同一解析引擎和字段名体系：

```
┌──────────────────────────────────────────────────────────────────┐
│                   Wireshark 共享核心架构                            │
├──────────────────────────────────────────────────────────────────┤
│                                                                   │
│    ┌──────────────┐         ┌──────────────┐                       │
│    │   Wireshark   │         │    Tshark    │                       │
│    │  (GUI 界面)    │         │  (CLI 终端)   │                       │
│    └──────┬───────┘         └──────┬───────┘                       │
│           │                        │                               │
│           └────────┬───────────────┘                               │
│                    │                                               │
│          ┌─────────┴─────────┐                                     │
│          │  共享解析引擎核心  │                                     │
│          │  • Dissector 协议 │                                     │
│          │  • 字段名数据库    │                                     │
│          │  • 显示过滤器引擎  │                                     │
│          │  • 捕获过滤器引擎  │                                     │
│          └──────────────────┘                                     │
│                                                                   │
└──────────────────────────────────────────────────────────────────┘
```

两者共享完全相同的数据包解析器（Dissector），这意味着：
- Wireshark 中能找到的字段名，Tshark 中 100% 可用
- 显示过滤器语法完全一致
- 统计信息计算结果一致

---

## 3. 实验环境

### 3.1 软件要求

| 组件 | 版本要求 | 说明 |
|------|---------|------|
| Tshark | TShark 4.0.0+ | Wireshark 自带的命令行工具 |
| tcpdump | 4.99+ | 用于现场抓包生成 pcap 文件 |
| Python 3 | 3.8+ | 可选，用于自动化脚本处理 Tshark 输出 |
| jq | 1.6+ | 可选，用于命令行 JSON 数据处理 |
| xxd | 任意版本 | 可选，用于十六进制查看二进制结构 |

### 3.2 安装验证

```bash
# 检查 Tshark 版本
tshark --version

# 预期输出示例：
# TShark (Wireshark) 4.0.6 (Git v4.0.6 packaged as 4.0.6-1)
# 
# Compiled (64-bit) using GCC 12.2.0, with GLib 2.72.4, with libpcap...
```

```bash
# 列出可用接口（需要管理员/root 权限）
tshark -D
```

```bash
# 生成实验用模板 pcap 文件（使用 tcpdump）
# 抓取 100 个数据包用于后续实验
sudo tcpdump -i any -c 100 -w /tmp/lab12_sample.pcap
```

> ⚠️ **注意**：如果无法在实验环境中直接抓包，可以从公开数据集下载样例 pcap 文件。推荐使用 Wireshark 官方 Wiki 提供的示例文件：
> 
> - `https://wiki.wireshark.org/SampleCaptures`

### 3.3 实验目录结构

```
/tmp/wireshark-lab12/
├── captures/                # 存放实验用 pcap 文件
│   ├── lab12_sample.pcap    # 实验用捕获文件
│   └── http_traffic.pcap    # HTTP 流量样例
├── output/                  # 存放 Tshark 输出文件
│   ├── packet_summary.txt
│   ├── fields_output.csv
│   └── statistics.json
└── scripts/                 # 存放自动化脚本
    └── analyze_flow.py
```

创建实验环境：

```bash
mkdir -p /tmp/wireshark-lab12/{captures,output,scripts}
```

---

## 4. 实验步骤

### 4.1 读取 pcap 文件（-r 参数）

`-r` 是 Tshark 最基础的参数，用于指定要读取的输入文件。如果不使用 `-r`，Tshark 会尝试从网络接口实时捕获。

#### 实验 4.1.1：基本文件读取

```bash
# 读取 pcap 文件，输出每行一个数据包的摘要
tshark -r /tmp/lab12_sample.pcap
```

**输出格式解读：**

```
  1   0.000000   192.168.1.100 → 192.168.1.1    TCP  74  49234 → 80 [SYN] Seq=0 Win=65535 Len=0 MSS=1460
  │      │            │              │           │    │       │
  │      │            │              │           │    │       └─ TCP 标志/序列号/选项
  │      │            │              │           │    └─ 源端口→目的端口
  │      │            │              │           └─ 协议名
  │      │            │              └─ 目的地址
  │      │            └─ 源地址
  │      └─ 时间戳（相对第一帧的秒数）
  └─ 帧编号
```

#### 实验 4.1.2：限制读取数据包数量

```bash
# 只读取前 10 个数据包
tshark -r /tmp/lab12_sample.pcap -c 10
```

```bash
# 从第 50 帧开始读取（组合用法）
tshark -r /tmp/lab12_sample.pcap -c 20 | head -20
```

> 💡 **技巧**：`-c` 参数在分析大型 pcap 文件时特别有用。先读取少量数据包快速预览，再决定如何深入分析。

#### 实验 4.1.3：应用显示过滤器

```bash
# 只显示 HTTP 流量
tshark -r /tmp/lab12_sample.pcap -Y "http"
```

```bash
# 只显示特定 IP 的流量
tshark -r /tmp/lab12_sample.pcap -Y "ip.addr == 192.168.1.100"
```

```bash
# 只显示 TCP SYN 包
tshark -r /tmp/lab12_sample.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0"
```

```bash
# 多重过滤：特定 IP + 特定端口
tshark -r /tmp/lab12_sample.pcap -Y "ip.src == 192.168.1.100 && tcp.dstport == 443"
```

> ⚠️ **重要区分**：`-Y` 是显示过滤器（Display Filter）在读取阶段生效；`-R` 也是显示过滤器，但在 2 遍分析（`-2` 模式）中与 `-Y` 有细微差别。日常使用推荐 `-Y`。

#### 实验 4.1.4：查看数据包解码协议信息

```bash
# 在摘要行中显示协议栈
tshark -r /tmp/lab12_sample.pcap -Y "http" | head -5
```

### 4.2 详细输出模式（-V）

`-V` 参数将每个数据包的完整协议解析树逐字输出，相当于 Wireshark GUI 中的"Packet Details"面板。

#### 实验 4.2.1：单帧详细输出

```bash
# 读取并详细解析第一个数据包
tshark -r /tmp/lab12_sample.pcap -c 1 -V
```

**输出示例及解读：**

```text
Frame 1: 74 bytes on wire (592 bits), 74 bytes captured (592 bits)
    Interface id: 0
    Encapsulation type: Ethernet (1)
    Arrival Time: Jan  1, 2024 00:00:00.000000000 CST
    [Time shift for this packet: 0.000000000 seconds]
    Epoch Time: 1704067200.000000000 seconds
    [Time delta from previous captured frame: 0.000000000 seconds]
    [Time delta from previous displayed frame: 0.000000000 seconds]
    [Time since reference or first frame: 0.000000000 seconds]
    Frame Number: 1
    Frame Length: 74 bytes (592 bits)
    Capture Length: 74 bytes (592 bits)

Ethernet II, Src: 00:11:22:33:44:55, Dst: aa:bb:cc:dd:ee:ff
    Destination: aa:bb:cc:dd:ee:ff
    Source: 00:11:22:33:44:55
    Type: IPv4 (0x0800)

Internet Protocol Version 4, Src: 192.168.1.100, Dst: 192.168.1.1
    0100 .... = Version: 4
    .... 0101 = Header Length: 20 bytes (5)
    Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)
    Total Length: 60
    Identification: 0x1234 (4660)
    Flags: 0x4000, Don't fragment
    Time to live: 64
    Protocol: TCP (6)
    Header checksum: 0xabcd
    Source: 192.168.1.100
    Destination: 192.168.1.1

Transmission Control Protocol, Src Port: 49234, Dst Port: 80, Seq: 0, Len: 0
    Source Port: 49234
    Destination Port: 80
    [Stream index: 0]
    Sequence number: 0
    Flags: 0x002 (SYN)
    Window size value: 65535
    Checksum: 0xabcd
    Options: (4 bytes), Maximum segment size
```

> 💡 **关键观察**：`-V` 输出中括号内的字段（如 `[Stream index: 0]`）是 Tshark/Wireshark 的**计算字段**（Generated Fields），不是从数据包直接解析出来的，而是由解析引擎推导的。

#### 实验 4.2.2：提取特定协议层信息

```bash
# 只显示 IP 层的详细信息（通过 grep 过滤）
tshark -r /tmp/lab12_sample.pcap -c 1 -V | grep -A 20 "Internet Protocol"
```

```bash
# 查看 TCP 选项字段
tshark -r /tmp/lab12_sample.pcap -c 1 -V | grep -A 15 "Transmission Control"
```

### 4.3 字段提取核心（-T fields -e）

> 🔥 **本节是本章核心重点。** `-T fields -e` 组合是 Tshark 进行自动化流量分析最强大的功能入口。

#### 4.3.1 基础字段提取语法

```bash
# 语法格式
# tshark -r <pcap文件> -T fields -e <字段名1> [-e <字段名2> ...]

# 基础示例：提取 IP 源地址和目的地址
tshark -r /tmp/lab12_sample.pcap -T fields -e ip.src -e ip.dst
```

**输出示例：**

```
192.168.1.100	142.250.80.46
142.250.80.46	192.168.1.100
192.168.1.100	142.250.80.46
192.168.1.100	8.8.8.8
```

> 📌 **观察**：默认字段分隔符是制表符 `\t`。如果某个数据包中不存在指定字段，该位置输出空字符串。

#### 实验 4.3.2：多字段组合提取

```bash
# 提取完整的五元组信息（源IP、目的IP、源端口、目的端口、协议）+ 时间戳
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e frame.time_relative \
  -e ip.src \
  -e ip.dst \
  -e ip.proto \
  -e tcp.srcport \
  -e tcp.dstport \
  -e udp.srcport \
  -e udp.dstport
```

> 💡 **技巧**：可以同时使用 TCP 和 UDP 的字段名。Tshark 只会对有对应协议层的数据包填充字段值，其他数据包对应列为空。

#### 实验 4.3.3：HTTPS/HTTP 流量分析实战

```bash
# 提取 HTTP 请求的关键信息
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e frame.time_relative \
  -e http.request.method \
  -e http.request.uri \
  -e http.host \
  -e http.user_agent \
  -e http.response.code \
  -e ip.src \
  -e ip.dst
```

**输出示例（制表符分隔）：**

```
5	0.120000	GET	/index.html	www.example.com	Mozilla/5.0		192.168.1.100	93.184.216.34
7	0.230000						200	93.184.216.34	192.168.1.100
12	0.450000	POST	/api/login	www.example.com	python-requests/2.28		192.168.1.100	93.184.216.34
```

> 📌 **观察**：
> - 第 5 行是 HTTP 请求（有 method、uri、host、user_agent，无 response code）
> - 第 7 行是 HTTP 响应（有 response code 200，无 method）
> - 同一流量的请求和响应可以通过 `ip.src`/`ip.dst` 关系关联

#### 实验 4.3.4：DNS 查询分析

```bash
# 提取 DNS 查询信息
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e frame.time_relative \
  -e dns.qry.name \
  -e dns.qry.type \
  -e dns.resp.name \
  -e dns.a \
  -e dns.aaaa
```

**dns.qry.type 常见值：**

| 类型值 | 含义 | 对应字段 |
|--------|------|---------|
| 1 | A 记录（IPv4） | `dns.a` |
| 28 | AAAA 记录（IPv6） | `dns.aaaa` |
| 5 | CNAME 记录 | `dns.cname` |
| 15 | MX 记录 | `dns.mx.mail_exchange` |
| 16 | TXT 记录 | `dns.txt` |
| 2 | NS 记录 | `dns.ns` |

#### 实验 4.3.5：TLS/SSL 握手信息提取

```bash
# 提取 TLS Client Hello 中的 SNI（Server Name Indication）
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e tcp.dstport \
  -e tls.handshake.type \
  -e tls.handshake.extensions_server_name
```

> 🛡️ **安全分析价值**：通过 SNI 字段可以识别加密流量中访问的目标域名，这在恶意软件追踪和威胁情报分析中非常重要。

#### 实验 4.3.6：数据包长度和会话统计

```bash
# 提取每个数据包的长度信息
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e frame.len \
  -e ip.len \
  -e tcp.len \
  -e udp.length
```

> 💡 **分析技巧**：对比 `frame.len`（链路层帧长）与 `ip.len`（IP 层载荷长度），差值约为 14（以太网头）。对比 `ip.len` 与 `tcp.len`，差值约为 40（IP头20 + TCP头20）。异常差值可能暗示隧道封装或异常载荷。

### 4.4 输出格式控制（-E 参数家族）

`-E` 参数控制 `-T fields` 模式下的输出格式，准确的值获取分隔是天差地别的效率。

#### 实验 4.4.1：输出格式选项概览

| `-E` 子参数 | 功能说明 | 示例值 |
|------------|---------|--------|
| `header=y/n` | 是否输出列标题（字段名） | `-E header=y` |
| `separator=<char>` | 字段分隔符（默认 `\t`） | `-E separator=,` |
| `occurrence=<mode>` | 多值字段处理策略 | `-E occurrence=f` |
| `aggregator=<char>` | 多值聚合连接字符 | `-E aggregator=;` |
| `quote=<mode>` | 字段引用模式 | `-E quote=d` |

#### 实验 4.4.2：CSV 格式输出

```bash
# 输出带标题行的 CSV 格式
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e tcp.srcport \
  -e tcp.dstport \
  -E header=y \
  -E separator=,
```

**输出示例：**

```csv
frame.number,ip.src,ip.dst,tcp.srcport,tcp.dstport
1,192.168.1.100,142.250.80.46,49234,80
2,142.250.80.46,192.168.1.100,80,49234
3,192.168.1.100,142.250.80.46,49235,443
```

```bash
# 保存 CSV 到文件
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport \
  -E header=y -E separator=, \
  > /tmp/wireshark-lab12/output/fields_output.csv
```

```bash
# 验证 CSV 输出
cat /tmp/wireshark-lab12/output/fields_output.csv
```

#### 实验 4.4.3：管道符号分隔（便于 awk 处理）

```bash
# 使用管道符分隔
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number -e ip.src -e ip.dst -e ip.len \
  -E header=y -E separator=\|
```

```bash
# 配合 awk 计算平均数据包大小
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e ip.len -E separator=\| | awk '{sum+=$1; count++} END {print "平均IP载荷:", sum/count, "bytes"}'
```

#### 实验 4.4.4：引用模式

```bash
# 双引号引用（quote=d），适合处理字段值含分隔符的情况
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number -e http.host -e http.request.uri \
  -E header=y -E separator=, -E quote=d
```

**输出示例：**

```csv
frame.number,http.host,http.request.uri
5,"www.example.com","/index.html"
12,"www.example.com","/api/login?user=admin&pass=secret"
```

> ⚠️ **重要**：当字段值本身可能包含你选择的分隔符时（如 HTTP URI 中的逗号），必须使用 `-E quote=d` 来防止导入到数据分析工具时出现字段对齐错误。

#### 实验 4.4.5：occurrence 参数处理多值字段

有些字段在一个数据包中可能出现多次（如 DNS 回答中的多个 IP 地址）：

```bash
# occurrence=a: 显示所有出现（用 aggregator 连接）
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e dns.qry.name -e dns.a \
  -E occurrence=a -E aggregator="; "
```

```bash
# occurrence=f: 只显示第一次出现
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e dns.qry.name -e dns.a \
  -E occurrence=f
```

```bash
# occurrence=l: 只显示最后一次出现
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e dns.qry.name -e dns.a \
  -E occurrence=l
```

### 4.5 Wireshark 字段名体系

掌握 Wireshark 字段名的查找方法，能大幅提升 Tshark 使用效率。

#### 实验 4.5.1：使用 `-G` 导出字段名清单

```bash
# 导出所有可用字段到文件
tshark -G fields > /tmp/wireshark-lab12/output/all_fields.txt
```

```bash
# 查看字段总数和格式
head -20 /tmp/wireshark-lab12/output/all_fields.txt
```

**输出格式说明：**

```
F	Field名称	字段缩写	类型	协议族	简要描述
```

```text
F	frame.number	_ws.col.Number	FT_FRAMENUM	frame	-	-	Frame number, displayed
F	frame.time	_ws.col.Time	FT_RELATIVE_TIME	frame	-	-	Epoch Time
F	ip.src	ip.src	FT_IPv4	IPv4	-	-	Source Address
F	ip.dst	ip.dst	FT_IPv4	IPv4	-	-	Destination Address
F	tcp.port	tcp.port	FT_UINT16	TCP	-	-	Source Port or Destination Port
```

#### 实验 4.5.2：搜索特定协议字段

```bash
# 搜索 HTTP 相关字段
grep -i "http\." /tmp/wireshark-lab12/output/all_fields.txt | head -30
```

```bash
# 搜索 DNS 相关字段
grep -i "dns\." /tmp/wireshark-lab12/output/all_fields.txt | head -30
```

```bash
# 搜索 TLS 相关字段
grep -i "tls\." /tmp/wireshark-lab12/output/all_fields.txt | head -30
```

#### 实验 4.5.3：字段名命名规则

```
协议族.子层.具体字段

示例：
  frame.number              ← frame 协议，number 字段
  ip.src                    ← ip 协议，src 字段
  tcp.flags.syn             ← tcp 协议 → flags 子层 → syn 字段
  http.request.method       ← http 协议 → request 子层 → method 字段
  dns.qry.name              ← dns 协议 → qry（查询）子层 → name 字段
  tls.handshake.extensions_server_name  ← tls 协议 → handshake 子层 → 扩展字段
```

#### 实验 4.5.4：快速查找字段名方法总结

| 方法 | 命令 | 适用场景 |
|------|------|---------|
| 全局字段导出 | `tshark -G fields` | 需要浏览完整字段列表 |
| grep 搜索 | `tshark -G fields \| grep "http"` | 已知协议，搜索特定字段 |
| `-V` 输出查找 | `tshark -V -r file.pcap -c 1` | 从实际数据包中发现字段名 |
| Wireshark GUI | 右键字段 → Copy → Field Name | 可视化交互式查找 |

### 4.6 JSON 输出

Tshark 支持多种 JSON 输出模式，便于程序化处理和自动化分析。

#### 实验 4.6.1：-T json 输出

```bash
# 读取前 3 个数据包，输出 JSON 格式
tshark -r /tmp/lab12_sample.pcap -c 3 -T json
```

**JSON 结构解读：**

```json
[
  {
    "_index": "packets-2024-01-01",
    "_type": "doc",
    "_score": null,
    "_source": {
      "layers": {
        "frame": {
          "frame.number": "1",
          "frame.time_epoch": "1704067200.000000000",
          "frame.len": "74",
          "frame.cap_len": "74"
        },
        "eth": {
          "eth.src": "00:11:22:33:44:55",
          "eth.dst": "aa:bb:cc:dd:ee:ff",
          "eth.type": "0x00000800"
        },
        "ip": {
          "ip.src": "192.168.1.100",
          "ip.dst": "192.168.1.1",
          "ip.proto": "6",
          "ip.ttl": "64",
          "ip.len": "60"
        },
        "tcp": {
          "tcp.srcport": "49234",
          "tcp.dstport": "80",
          "tcp.flags": "0x00000002",
          "tcp.flags.syn": "1"
        }
      }
    }
  }
]
```

#### 实验 4.6.2：-T jsonraw 输出

`-T jsonraw` 与 `-T json` 的区别在于不进行语义转换，所有值保持原始形式：

```bash
# JSON raw 模式
tshark -r /tmp/lab12_sample.pcap -c 1 -T jsonraw
```

**对比差异：**

| 字段 | `-T json` | `-T jsonraw` |
|------|----------|-------------|
| `ip.src` | `"192.168.1.100"` | `"192.168.1.100"` （原始相同）|
| `eth.type` | `"0x00000800"` (IPv4) | `"0x0800"` （原始值） |
| 布尔字段 | `"True"/"False"` | `"1"/"0"` |

> 💡 **选择建议**：人类阅读和快速分析使用 `-T json`；自动化程序解析使用 `-T jsonraw`（避免类型推断歧义）。

#### 实验 4.6.3：-T ek 模式（Elasticsearch Bulk）

```bash
# 输出 Elastisearch Bulk 格式
tshark -r /tmp/lab12_sample.pcap -c 3 -T ek > /tmp/wireshark-lab12/output/packets.ndjson
```

#### 实验 4.6.4：-T pdml 模式（XML）

```bash
# 输出 PDML（Packet Details Markup Language）XML 格式
tshark -r /tmp/lab12_sample.pcap -c 1 -T pdml | head -50
```

> 📌 PDML 格式遵循严格的 XML Schema，适合需要完整数据包描述树但不想手动解析 JSON 的场景。该格式保留了协议层级关系。

#### 实验 4.6.5：用 Python 解析 Tshark JSON 输出

```python
#!/usr/bin/env python3
# 文件：/tmp/wireshark-lab12/scripts/analyze_flow.py

import subprocess
import json
import sys

def load_pcap_json(pcap_path, packet_limit=100):
    """使用 Tshark 将 pcap 文件解析为 JSON"""
    cmd = [
        "tshark",
        "-r", pcap_path,
        "-c", str(packet_limit),
        "-T", "json"
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Tshark 错误: {result.stderr}", file=sys.stderr)
        return None
    return json.loads(result.stdout)

def analyze_flow(pcap_path):
    """分析流量统计数据"""
    packets = load_pcap_json(pcap_path)
    if not packets:
        return

    src_ips = {}
    protocols = {}
    total_len = 0

    for pkt in packets:
        layers = pkt["_source"]["layers"]

        # 统计源 IP
        if "ip" in layers:
            src_ip = layers["ip"]["ip.src"]
            src_ips[src_ip] = src_ips.get(src_ip, 0) + 1
            total_len += int(layers["ip"]["ip.len"])

        # 统计协议
        for layer_name in layers:
            if layer_name not in ("frame", "eth", "ip", "tcp", "udp"):
                protocols[layer_name] = protocols.get(layer_name, 0) + 1

    print(f"\n{'='*50}")
    print(f"流量分析报告")
    print(f"{'='*50}")
    print(f"\n总数据包数: {len(packets)}")
    print(f"总数据量: {total_len} bytes ({total_len/1024:.2f} KB)")
    print(f"\n--- 源 IP 统计 ---")
    for ip, count in sorted(src_ips.items(), key=lambda x: x[1], reverse=True):
        print(f"  {ip}: {count} ({count/len(packets)*100:.1f}%)")
    print(f"\n--- 协议分布 ---")
    for proto, count in sorted(protocols.items(), key=lambda x: x[1], reverse=True):
        print(f"  {proto}: {count} ({count/len(packets)*100:.1f}%)")
    print(f"\n{'='*50}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python3 analyze_flow.py <pcap文件路径>")
        sys.exit(1)
    analyze_flow(sys.argv[1])
```

```bash
# 运行 Python 分析脚本
python3 /tmp/wireshark-lab12/scripts/analyze_flow.py /tmp/wireshark-lab12/captures/lab12_sample.pcap
```

### 4.7 统计信息提取

Tshark 的 `-z` 参数提供丰富的内置统计功能，无需自行编写统计逻辑。

#### 实验 4.7.1：-z io,stat（I/O 统计）

```bash
# 基础的 I/O 统计，每秒间隔
tshark -r /tmp/lab12_sample.pcap -z io,stat,1
```

**输出示例：**

```
=========================================================
| IO Statistics                                           |
|                                                         |
| Duration: 12.3 secs                                     |
| Interval:  1 secs                                       |
|                                                         |
| Col 1: Frames and bytes                                 |
|---------------------------------------------------------|
|         |   Frames  |    Bytes    |     Frames/s|Bytes/s |
|---------------------------------------------------------|
|   0-1   |    15     |     1200    |     15.00   | 1200   |
|   1-2   |    23     |     1840    |     23.00   | 1840   |
|   2-3   |    18     |     1440    |     18.00   | 1440   |
|   3-4   |    12     |      960    |     12.00   |  960   |
|   ...   |          |             |             |        |
```

```bash
# 加入显示过滤器的 I/O 统计
tshark -r /tmp/lab12_sample.pcap -z io,stat,1,"tcp.port==80"
```

```bash
# 多列对比 I/O 统计
tshark -r /tmp/lab12_sample.pcap \
  -z "io,stat,1,tcp.port==80,tcp.port==443,tcp.port==53"
```

#### 实验 4.7.2：-z conv,tcp（TCP 会话统计）

```bash
# TCP 会话统计
tshark -r /tmp/lab12_sample.pcap -z conv,tcp
```

**输出示例：**

```
================================================================================
TCP Conversations
Filter:<No Filter>
                                                      |       <-      | |       ->      | |     Total     |
                                                      | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |
192.168.1.100:49234   <-> 142.250.80.46:80            5      3200       7      8900      12     12100
192.168.1.100:49235   <-> 142.250.80.46:443           8      1350      12     15420      20     16770
192.168.1.100:49236   <-> 8.8.8.8:53                  2       150       2      450        4       600
================================================================================
```

```bash
# UDP 会话统计
tshark -r /tmp/lab12_sample.pcap -z conv,udp
```

#### 实验 4.7.3：-z endpoints,ip（IP 端点统计）

```bash
# IP 端点统计
tshark -r /tmp/lab12_sample.pcap -z endpoints,ip
```

```bash
# TCP 端点统计
tshark -r /tmp/lab12_sample.pcap -z endpoints,tcp
```

### 4.8 协议层级统计

协议层级统计是快速了解 pcap 文件整体协议构成的利器。

#### 实验 4.8.1：-z io,phs（协议层级统计）

```bash
# 协议层级统计（Protocol Hierarchy Statistics）
tshark -r /tmp/lab12_sample.pcap -z io,phs
```

**输出示例及解读：**

```
===================================================================
Protocol Hierarchy Statistics
Filter: frame

eth                                      frames:500 bytes:125000
  ip                                     frames:480 bytes:120000
    tcp                                  frames:350 bytes:87500
      http                               frames:120 bytes:30000
      tls                                frames:180 bytes:45000
        tls.segment                      frames:80  bytes:20000
      dns                                frames:30  bytes:7500
    udp                                  frames:130 bytes:32500
      dns                                frames:100 bytes:25000
      quic                               frames:30  bytes:7500
  arp                                    frames:20  bytes:5000
===================================================================
```

**解读层级树：**
- 最外层是 `eth`（以太网），包含 500 帧
- `eth` 下有 `ip`（IP 协议），480 帧
- `ip` 下又分为 `tcp`（350帧）和 `udp`（130帧）
- `tcp` 下进一步包含 `http`（120帧）、`tls`（180帧）、`dns`（30帧）
- 20 帧是 ARP 协议，直接在以太网上层，不经 IP 封装

> 💡 **分析价值**：协议层级统计能快速发现异常流量——例如一个正常 HTTP 服务器环境中不应该出现大量 SSH 或 Telnet 流量。如果看到不熟悉的协议占比过高，应立即深入调查。

```bash
# 带显示过滤器的协议层级统计
tshark -r /tmp/lab12_sample.pcap -z "io,phs,ip.src==192.168.1.100"
```

#### 实验 4.8.2：-z expert（专家信息）

```bash
# 提取专家信息（警告、错误、注意等）
tshark -r /tmp/lab12_sample.pcap -z expert
```

**输出示例：**

```
===================================================================
Expert Info
===================================================================
   Severity      Group                        Count
-------------------------------------------------------------------
     Note       TCP: TCP Out-Of-Order             5
     Note       TCP: TCP Retransmission           3
     Warn       TCP: TCP Previous segment not captured  2
     Chat       HTTP: GET request                 8
     Note       HTTP: HTTP/1.1 200 OK             8
===================================================================
```

> 🛡️ **安全分析场景**：
> - 大量 TCP Out-Of-Order 可能暗示网络攻击或 MITM
> - 频繁的 TCP Retransmission 可能暗示 SYN Flood 攻击
> - 大量 HTTP 404/500 错误可能暗示目录扫描或漏洞探测

---

## 5. 综合实战案例

### 5.1 案例一：自动化 HTTP 请求-响应配对分析

目标：从 pcap 文件中提取完整的 HTTP 请求-响应对，输出为结构化 CSV。

```bash
# 步骤 1：提取请求侧数据
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e frame.time_relative \
  -e ip.src \
  -e ip.dst \
  -e tcp.stream \
  -e http.request.method \
  -e http.request.uri \
  -e http.host \
  -e http.user_agent \
  -e http.request.full_uri \
  -E header=y \
  -E separator=, \
  -Y "http.request" \
  > /tmp/wireshark-lab12/output/http_requests.csv

# 步骤 2：提取响应侧数据
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e frame.time_relative \
  -e ip.src \
  -e ip.dst \
  -e tcp.stream \
  -e http.response.code \
  -e http.response.phrase \
  -e http.content_length \
  -e http.content_type \
  -E header=y \
  -E separator=, \
  -Y "http.response" \
  > /tmp/wireshark-lab12/output/http_responses.csv
```

```bash
# 步骤 3：通过 tcp.stream 关联请求和响应
# 以下 Python 脚本完成配对
cat > /tmp/wireshark-lab12/scripts/pair_http.py << 'PYEOF'
#!/usr/bin/env python3
"""将 HTTP 请求和响应通过 tcp.stream 配对"""
import csv
import sys

def load_csv(path):
    with open(path, 'r') as f:
        return list(csv.DictReader(f))

def pair_http(requests_csv, responses_csv, output_csv):
    requests = load_csv(requests_csv)
    responses = load_csv(responses_csv)

    # 按 tcp.stream 分组响应
    resp_by_stream = {}
    for resp in responses:
        stream = resp.get('tcp.stream', '')
        if stream not in resp_by_stream:
            resp_by_stream[stream] = []
        resp_by_stream[stream].append(resp)

    with open(output_csv, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            'req_frame', 'method', 'uri', 'host',
            'resp_frame', 'status_code',
            'content_type', 'content_length'
        ])
        for req in requests:
            stream = req.get('tcp.stream', '')
            if stream in resp_by_stream and resp_by_stream[stream]:
                resp = resp_by_stream[stream].pop(0)
                writer.writerow([
                    req['frame.number'], req['http.request.method'],
                    req['http.request.uri'], req['http.host'],
                    resp['frame.number'], resp['http.response.code'],
                    resp['http.content_type'], resp['http.content_length']
                ])

    print(f"配对完成，输出文件: {output_csv}")

if __name__ == '__main__':
    pair_http(
        '/tmp/wireshark-lab12/output/http_requests.csv',
        '/tmp/wireshark-lab12/output/http_responses.csv',
        '/tmp/wireshark-lab12/output/http_paired.csv'
    )
PYEOF

python3 /tmp/wireshark-lab12/scripts/pair_http.py
```

### 5.2 案例二：DNS 查询异常检测

```bash
# 提取所有 DNS 查询，按查询域名字段统计频率
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e dns.qry.name \
  -Y "dns.flags.response == 0" \
  -E header=y -E separator=, > /tmp/wireshark-lab12/output/dns_queries.csv
```

```bash
# 统计每个域名被查询的次数
cat /tmp/wireshark-lab12/output/dns_queries.csv | tail -n +2 | sort | uniq -c | sort -rn | head -10
```

> 🛡️ **安全解读**：如果发现对 `.xyz`、`.top` 等非主流 TLD 的高频查询，或对长随机子域名（如 `a1b2c3d4.example.com`）的查询，极可能是 DNS 隧道（DNS Tunneling）或 C2 通信。

### 5.3 案例三：TLS 握手 SNI 提取与证书透明度关联

```bash
# 提取 TLS Client Hello 中的 SNI
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e tcp.dstport \
  -e tls.handshake.extensions_server_name \
  -e tls.handshake.ciphersuite \
  -e tls.handshake.version \
  -Y "tls.handshake.type == 1" \
  -E header=y -E separator=,
```

**输出示例：**

```csv
frame.number,ip.src,ip.dst,tcp.dstport,tls.handshake.extensions_server_name,tls.handshake.ciphersuite,tls.handshake.version
15,192.168.1.100,142.250.80.46,443,www.google.com,0x1301,0x0303
27,192.168.1.100,151.101.1.140,443,www.example.com,0x1302,0x0303
35,192.168.1.100,104.16.132.229,443,api.malware-c2.xyz,0x1301,0x0303
```

> 🛡️ **威胁情报关联**：提取所有 SNI 后，可批量查询威胁情报数据库（如 VirusTotal、AlienVault OTX），快速识别已知恶意域名。

---

## 6. 解题技巧

### 6.1 CTF 流量分析题常用 Tshark 命令模板

```bash
# 模板 1：快速查看全部 HTTP 请求
tshark -r <file.pcap> -Y "http.request" -T fields \
  -e frame.number -e http.request.method -e http.request.full_uri

# 模板 2：提取所有传输的文件（HTTP 导出）
tshark -r <file.pcap> --export-objects "http,/tmp/http_export"

# 模板 3：追踪 TCP 流全文
tshark -r <file.pcap> -z "follow,tcp,ascii,0"

# 模板 4：搜索数据包负载中的关键字
tshark -r <file.pcap> -Y "frame contains \"flag\""

# 模板 5：搜索特定十六进制模式
tshark -r <file.pcap> -Y "frame contains 3a:2f:2f"  # 搜索 "://"

# 模板 6：提取 USB 键盘击键信息
tshark -r <file.pcap> -T fields -e usb.capdata -Y "usb.capdata"
```

### 6.2 从 Wireshark GUI 反向学习字段名

1. 在 Wireshark GUI 中打开 pcap 文件
2. 展开目标协议层，找到目标字段
3. 右键点击 → **Copy** → **Field Name**
4. 将复制的字段名直接用于 Tshark 命令

### 6.3 性能优化建议

```bash
# ❌ 不推荐：一次处理超大 pcap
tshark -r huge_10GB.pcap -T fields -e ip.src

# ✅ 推荐：先过滤再处理
tshark -r huge_10GB.pcap -Y "http" -w http_only.pcap
tshark -r http_only.pcap -T fields -e ip.src -e http.request.uri
```

```bash
# ✅ 使用 -c 限制数据包数量进行快速探索
tshark -r huge.pcap -Y "dns" -c 100 -T fields -e dns.qry.name
```

### 6.4 常见错误排查

| 错误信息 | 原因 | 解决方案 |
|---------|------|---------|
| `tshark: The file "x.pcap" doesn't exist` | 路径错误 | 检查文件路径，使用绝对路径 |
| `tshark: Some fields aren't valid` | 字段名拼写错误 | 使用 `tshark -G fields \| grep` 确认正确字段名 |
| 输出列为空 | 该数据包中不存在该协议层 | 先确认 pcap 中包含该协议流量 |
| JSON 输出过大 | pcap 文件太大 | 使用 `-c` 限制数量或用 `-Y` 过滤 |

---

## 7. 防御措施

### 7.1 Tshark 作为安全分析工具的能力边界

Tshark 是强大的**被动分析**工具，但需注意：

- Tshark 不能实时阻断流量（需要配合防火墙/IDS）
- Tshark 分析离线 pcap，不能防御 0day 攻击
- Tshark 依赖准确的协议解析器，新型协议或加密流量可能解析不完整

### 7.2 防御性流量监控框架

```
┌───────────────────────────────────────────────────────────┐
│                 防御性流量监控流程                           │
├───────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌───────┐ │
│  │ 数据捕获  │───→│ Tshark   │───→│ 数据存储  │───→│ 告警   │ │
│  │ tcpdump   │    │ 字段提取  │    │ Elastic  │    │ SIEM  │ │
│  │ 镜像端口   │    │ 统计计算  │    │ /Prometheus│   │ 集成  │ │
│  └──────────┘    └──────────┘    └──────────┘    └───────┘ │
│                                                             │
└───────────────────────────────────────────────────────────┘
```

### 7.3 基于 Tshark 的检测规则示例

```bash
#!/bin/bash
# 简单入侵检测脚本：检测常见攻击特征

PCAP_FILE=$1
ALERT_LOG="/tmp/wireshark-lab12/output/alerts.log"

echo "[*] 开始扫描: $PCAP_FILE" > $ALERT_LOG

# 规则 1: 检测端口扫描（短时间内来自同一源IP的大量SYN包到不同端口）
echo "[*] 检测端口扫描..." >> $ALERT_LOG
tshark -r "$PCAP_FILE" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" \
  -T fields -e ip.src -e tcp.dstport | \
  awk '{count[$1]++; if(++seen[$1,$2]==1) ports[$1]=ports[$1]" "$2} \
  END{for(ip in count) if(count[ip]>=20) \
  print "  [ALERT] 可能的端口扫描: "ip" → 扫描端口数:"count[ip]}' >> $ALERT_LOG

# 规则 2: 检测 DNS 隧道（异常长的 DNS 查询）
echo "[*] 检测 DNS 隧道..." >> $ALERT_LOG
tshark -r "$PCAP_FILE" -Y "dns" -T fields -e dns.qry.name | \
  awk 'length($0)>52 {print "  [ALERT] 异常DNS查询长度: "length($0)" 字节 - "$0}' >> $ALERT_LOG

# 规则 3: 检测 HTTP 目录遍历
echo "[*] 检测 HTTP 目录遍历..." >> $ALERT_LOG
tshark -r "$PCAP_FILE" -Y "http.request.uri contains \"../\"" \
  -T fields -e ip.src -e http.request.uri | \
  awk '{print "  [ALERT] 目录遍历尝试: " $1 " → " $2}' >> $ALERT_LOG

# 规则 4: 检测明文密码传输（HTTP POST 中含 password=）
echo "[*] 检测明文密码传输..." >> $ALERT_LOG
tshark -r "$PCAP_FILE" -Y "http.request.method == POST" \
  -T fields -e ip.src -e ip.dst -e http.request.uri \
  -E occurrence=a 2>/dev/null | \
  grep -i "password\|passwd\|pwd\|login" | \
  awk '{print "  [WARN] 可能的明文密码传输: " $1 " → " $2 " URI: " $3}' >> $ALERT_LOG

echo "[*] 扫描完成。结果保存在: $ALERT_LOG"
cat $ALERT_LOG
```

```bash
# 运行检测脚本
bash /tmp/wireshark-lab12/scripts/ids_check.sh /tmp/lab12_sample.pcap
```

### 7.4 数据包捕获与隐私保护

- **最小化原则**：只捕获必要的流量，设置合适的 SnapLen
- **脱敏处理**：分析前对敏感 IP/MAC 地址进行哈希匿名化
- **安全存储**：pcap 文件应加密存储，分析完毕后及时删除
- **合规要求**：在企业环境中进行数据包分析需遵循相关法律和政策

---

## 8. 课后练习

### 练习 8.1：基础题（必做）

**题目 1：文件读取基础**

使用 tshark 读取实验室提供的 `lab12_sample.pcap` 文件，完成以下操作：

```
a) 输出前 20 个数据包的摘要
b) 只显示 TCP 协议的数据包
c) 只显示源 IP 为 192.168.1.100 且目标端口为 80 的数据包
d) 输出第 42 号帧的完整解析树（-V）
```

<details>
<summary>点击查看参考答案</summary>

```bash
# a) 前 20 个数据包
tshark -r /tmp/lab12_sample.pcap -c 20

# b) 只显示 TCP
tshark -r /tmp/lab12_sample.pcap -Y "tcp"

# c) 特定过滤条件
tshark -r /tmp/lab12_sample.pcap -Y "ip.src == 192.168.1.100 && tcp.dstport == 80"

# d) 第 42 号帧完整解析
tshark -r /tmp/lab12_sample.pcap -Y "frame.number == 42" -V
```

</details>

---

**题目 2：字段提取入门**

从 pcap 文件中提取以下信息，使用 `-T fields` 模式：

```
a) 所有数据包的帧编号、时间戳和 IP 源地址（制表符分隔）
b) 添加标题行和 IP 目的地址，以 CSV 格式输出并保存到文件
c) 只提取 HTTP 请求的方法、主机和 URI
d) 提取 TLS 握手中的 SNI 字段
```

<details>
<summary>点击查看参考答案</summary>

```bash
# a) 帧编号、时间戳、IP源地址
tshark -r /tmp/lab12_sample.pcap -T fields -e frame.number -e frame.time_relative -e ip.src

# b) 添加标题行、IP目的地址、CSV保存
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst \
  -E header=y -E separator=, > /tmp/wireshark-lab12/output/exercise_2b.csv

# c) HTTP 请求信息
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e http.request.method -e http.host -e http.request.uri \
  -Y "http.request"

# d) TLS SNI
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e tls.handshake.extensions_server_name \
  -Y "tls.handshake.type == 1"
```

</details>

---

### 练习 8.2：进阶题（选做）

**题目 3：JSON 统计编程**

编写一个 Python 脚本，使用 `subprocess` 调用 Tshark 输出 JSON，统计以下信息：

```
a) 源 IP 地址的 TOP 10 排名
b) 每个协议的数据包数量和字节数
c) TCP 和 UDP 流量的比例
d) DNS 查询量最大的 5 个域名
```

<details>
<summary>点击查看参考答案</summary>

```python
#!/usr/bin/env python3
"""综合流量统计脚本"""
import subprocess
import json
import sys
from collections import defaultdict, Counter

def load_packets_json(pcap_path, limit=500):
    cmd = ["tshark", "-r", pcap_path, "-c", str(limit), "-T", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"错误: {result.stderr}", file=sys.stderr)
        sys.exit(1)
    return json.loads(result.stdout)

def comprehensive_stats(pcap_path):
    packets = load_packets_json(pcap_path)

    src_ips = Counter()
    protocol_counts = Counter()
    protocol_bytes = defaultdict(int)
    tcp_count = udp_count = 0
    dns_queries = Counter()

    for pkt in packets:
        layers = pkt["_source"]["layers"]

        # a) 源 IP 统计
        if "ip" in layers:
            src_ips[layers["ip"]["ip.src"]] += 1

        # b) 协议统计
        for layer_name in layers:
            if layer_name in ("frame", "eth"):
                continue
            protocol_counts[layer_name] += 1
            if "len" in layers.get("ip", {}):
                protocol_bytes[layer_name] += int(layers["ip"]["ip.len"])

        # c) TCP/UDP 比例
        if "tcp" in layers:
            tcp_count += 1
        if "udp" in layers:
            udp_count += 1

        # d) DNS 查询域名
        if "dns" in layers and "dns.qry.name" in layers["dns"]:
            dns_queries[layers["dns"]["dns.qry.name"]] += 1

    total = tcp_count + udp_count
    print("\n" + "="*50)
    print("综合流量统计报告")
    print("="*50)

    print(f"\n📊 源 IP TOP 10:")
    for ip, count in src_ips.most_common(10):
        print(f"  {ip}: {count} 个数据包")

    print(f"\n📊 协议分布:")
    for proto, count in protocol_counts.most_common():
        print(f"  {proto}: {count} ({protocol_bytes[proto]} bytes)")

    print(f"\n📊 TCP/UDP 比例 (共 {total} 个传输层包):")
    if total > 0:
        print(f"  TCP: {tcp_count} ({tcp_count/total*100:.1f}%)")
        print(f"  UDP: {udp_count} ({udp_count/total*100:.1f}%)")

    print(f"\n📊 DNS 查询 TOP 5:")
    for domain, count in dns_queries.most_common(5):
        print(f"  {domain}: {count} 次")

    print("="*50 + "\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python3 stats.py <pcap文件>")
        sys.exit(1)
    comprehensive_stats(sys.argv[1])
```

</details>

---

**题目 4：流量取证场景**

你是安全分析师，收到一份可疑 pcap 文件。请使用 Tshark 回答以下问题：

```
a) pcap 文件中共有多少个数据包？捕获时间跨度多长？
b) 识别出所有通信的 IP 地址和端口
c) 是否存在 DNS 查询到已知恶意域名（如 .xyz, .top 等非主流 TLD）？
d) HTTP 流量中是否包含可疑的 User-Agent？
e) 是否有异常大的数据包（> 10000 字节）？
```

<details>
<summary>点击查看参考答案</summary>

```bash
# a) 数据包总数和时间跨度
tshark -r /tmp/lab12_sample.pcap -q -z io,stat,0

# b) 通信 IP 和端口
tshark -r /tmp/lab12_sample.pcap -z conv,tcp
tshark -r /tmp/lab12_sample.pcap -z conv,udp

# c) 检查非主流 TLD 的 DNS 查询
tshark -r /tmp/lab12_sample.pcap -T fields -e dns.qry.name \
  -Y "dns.flags.response == 0" | grep -E "\.(xyz|top|tk|ml|ga|cf)$"

# d) 检查 User-Agent
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e http.user_agent -Y "http.request" | sort -u

# e) 异常大数据包
tshark -r /tmp/lab12_sample.pcap -T fields \
  -e frame.number -e frame.len -e ip.src -e ip.dst \
  -Y "frame.len > 10000"
```

</details>

---

### 练习 8.3：挑战题

**题目 5：构建流分析管道**

编写一个 Bash + Tshark 管道脚本，实现：

```
a) 从 pcap 文件中提取所有 TCP 会话（五元组）
b) 计算每个会话的数据包数、字节数、持续时间
c) 输出 TOP 10 流量最大的会话和对应的应用层协议
d) 生成一份 Markdown 格式的分析报告
```

---

## 9. 常见问题（FAQ）

### Q1：Tshark 和 tcpdump 有什么区别？何时用哪个？

| 对比维度 | Tshark | tcpdump |
|---------|--------|---------|
| 协议解析深度 | 深度解析（2000+ 协议） | 基础解析（~50 协议） |
| 字段提取 | -T fields -e 精确提取 | 无直接字段提取 |
| JSON 输出 | 原生支持 -T json | 不支持 |
| 显示过滤器 | 支持 -Y / -R | 不支持 |
| 实时抓包 | 可以（-i interface） | 可以（-i interface） |
| 资源占用 | 较高 | 较低 |
| 适用场景 | 离线深度分析、自动化 | 实时抓包、快速诊断 |

**选择建议**：实时抓包用 tcpdump（输出 pcap），离线深度分析用 Tshark。

### Q2：为什么 `-T fields -e` 输出的某些列为空？

这是**正常现象**。Tshark 只会对包含该协议层的数据包填充对应字段。例如：

- 如果一个数据包是 ARP 而不是 IP，那么所有 `ip.` 前缀的字段都为空
- 如果一个 HTTP 流中的 TCP ACK 包不包含 HTTP 数据，`http.` 字段也为空

解决方案：使用 `-Y` 显示过滤器预先过滤出目标协议的数据包。

### Q3：如何提取数据包的原始十六进制内容？

```bash
# 使用 -x 参数输出十六进制和 ASCII 转储
tshark -r /tmp/lab12_sample.pcap -c 1 -x

# 或者使用 -T fields 提取原始字节
tshark -r /tmp/lab12_sample.pcap -c 1 -T fields -e data
```

### Q4：Tshark 能直接读取加密的 TLS 流量吗？

可以，但需要提供密钥。方法同 Wireshark：

```bash
# 设置 SSLKEYLOGFILE 环境变量
export SSLKEYLOGFILE=/path/to/sslkeys.log
tshark -r encrypted.pcap -o tls.keylog_file:/path/to/sslkeys.log
```

### Q5：如何处理超大的 pcap 文件（> 10GB）？

策略按优先级排列：

1. **先过滤再分析**：`tshark -r huge.pcap -Y "filter" -w filtered.pcap`
2. **限制数量**：`-c 1000`
3. **使用 ring buffer 分片**：用 `editcap` 将大文件切分
4. **增量处理**：使用 Python 管道流式读取 Tshark 输出

```bash
# 使用 editcap 按数据包数量切分 10GB 文件
editcap -c 10000 huge.pcap split_part.pcap
```

### Q6：`-T fields` 模式能输出字段的类型而不只是值吗？

不能直接输出类型信息。但可以通过以下方式间接获取：

```bash
# 查看字段定义（包含类型）
tshark -G fields | grep "^F.*ip\.src"

# 输出：
# F  ip.src  ip.src  FT_IPv4  5  IPv4  1.0.0.0 to 255.255.255.255  Source Address
#                                                                    ↑
#                                                               FT_IPv4 为字段类型
```

常见的 `FT_` 类型前缀：

| 类型标识 | 说明 |
|---------|------|
| `FT_IPv4` | IPv4 地址 |
| `FT_IPv6` | IPv6 地址 |
| `FT_ETHER` | MAC 地址 |
| `FT_UINT8/16/32/64` | 无符号整数 |
| `FT_STRING` | 字符串 |
| `FT_BOOLEAN` | 布尔值 |
| `FT_BYTES` | 原始字节 |
| `FT_RELATIVE_TIME` | 相对时间 |
| `FT_ABSOLUTE_TIME` | 绝对时间 |

### Q7：Tshark 的 `-R` 和 `-Y` 到底有什么区别？

| 参数 | 行为 | 典型用法 |
|------|------|---------|
| `-Y` | 单遍过滤，在读入时就过滤 | 日常使用，推荐首选 |
| `-R` | 两遍分析模式（需配合 `-2`） | 需要先计算再过滤（如 `-R "tcp.analysis.retransmission"`） |

`-R` 可以引用计算字段（如 TCP 分析字段），但需要两遍处理，性能较低。

---

## 10. 总结与检查清单

### 10.1 核心知识回顾

```
┌─────────────────────────────────────────────────────────────────┐
│                    Tshark 命令体系核心框架                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│   tshark [输入选项] [处理选项] [输出选项]                           │
│                                                                   │
│   输入选项：                                                       │
│     -r <file>     读取 pcap 文件                                   │
│     -i <iface>    实时抓包接口                                      │
│     -c <count>    限制数据包数量                                    │
│                                                                   │
│   处理选项：                                                       │
│     -Y <filter>   显示过滤器                                       │
│     -R <filter>   两遍分析过滤器                                    │
│                                                                   │
│   输出选项：                                                       │
│     -V            详细解析树                                        │
│     -T fields     字段提取模式   ← 核心！                          │
│     -e <field>    指定提取字段    ← 核心！                          │
│     -E <option>   输出格式控制                                      │
│     -T json       结构化 JSON                                      │
│     -T ek         Elasticsearch 格式                               │
│     -z <stat>     统计信息                                          │
│     -w <file>     保存为 pcap                                       │
│                                                                   │
└─────────────────────────────────────────────────────────────────┘
```

### 10.2 字段提取速查表

```bash
# ─── 基础信息 ───
tshark -r file.pcap -T fields -e frame.number -e frame.time_relative -e frame.len

# ─── 以太网层 ───
tshark -r file.pcap -T fields -e eth.src -e eth.dst -e eth.type

# ─── IP 层 ───
tshark -r file.pcap -T fields -e ip.src -e ip.dst -e ip.proto -e ip.ttl -e ip.len

# ─── TCP 层 ───
tshark -r file.pcap -T fields -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.stream

# ─── UDP 层 ───
tshark -r file.pcap -T fields -e udp.srcport -e udp.dstport -e udp.length

# ─── HTTP ───
tshark -r file.pcap -T fields -e http.request.method -e http.request.uri -e http.host -e http.user_agent -e http.response.code

# ─── DNS ───
tshark -r file.pcap -T fields -e dns.qry.name -e dns.qry.type -e dns.a -e dns.aaaa -e dns.resp.name

# ─── TLS ───
tshark -r file.pcap -T fields -e tls.handshake.type -e tls.handshake.version -e tls.handshake.extensions_server_name

# ─── 输出格式 ───
tshark -r file.pcap -T fields -e ip.src -e ip.dst -E header=y -E separator=, -E quote=d
```

### 10.3 学习检查清单

在进入下一章之前，请确认你已完成以下所有项目：

- [ ] 能够解释 pcap 文件的二进制结构（全局头 + 记录头 + 数据）
- [ ] 能够解释 TCP/IP 四层模型与数据包封装过程
- [ ] 熟练使用 `-r` 读取 pcap 文件并应用 `-Y` 过滤条件
- [ ] 使用 `-V` 查看任意数据包的完整协议解析树
- [ ] 掌握 `-T fields -e` 的字段提取语法，能提取至少 5 种不同协议的字段
- [ ] 使用 `-E header=y -E separator=,` 输出 CSV 格式数据
- [ ] 使用 `tshark -G fields | grep` 查找所需的 Wireshark 字段名
- [ ] 使用 `-T json` 输出 JSON 格式数据并编写 Python 脚本进行分析
- [ ] 使用 `-z io,stat` 和 `-z conv,tcp` 提取统计信息
- [ ] 使用 `-z io,phs` 查看协议层级分布
- [ ] 完成至少 3 道课后练习
- [ ] 能够解释 Tshark 在安全分析中的定位和防御措施
- [ ] 能够独立编写基于 Tshark 的流量分析 Bash/Python 脚本

### 10.4 进阶学习路径

完成本章后，建议的学习方向：

1. **下一章方向**：Wireshark 显示过滤器高级语法
2. **自动化方向**：使用 Scapy + Tshark 构建自动化威胁狩猎平台
3. **工具链方向**：将 Tshark 输出集成到 ELK (Elasticsearch + Logstash + Kibana) 进行可视化
4. **取证方向**：研究 Tshark 在数字取证中的高级应用（USB 协议分析、VoIP 通话还原）
5. **协议深化**：学习自定义 Lua Dissector，扩展 Tshark 的协议解析能力

---

> 📝 **本章总结**：`-T fields -e` 字段提取是 Tshark 从"查看工具"升级为"分析平台"的关键能力。通过精确的字段选取和格式控制，你能够将 pcap 文件中的网络数据高效转化为结构化数据，支撑自动化分析、威胁检测和数字取证工作。掌握这一技能，意味着你能够在不打开 Wireshark GUI 的情况下，完成 90% 以上的流量分析任务。

---

*本章编写：网络安全教学部 | 最后修订：2026年6月 | 适用版本：TShark 4.0+*
