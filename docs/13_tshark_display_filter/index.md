# 第 13 章：使用 Tshark 显示过滤器 🔍

> **课程系列**：Wireshark 网络分析入门指南  
> **章节编号**：第 13 章  
> **难度等级**：⭐⭐⭐ 中级  
> **预计学习时长**：4-6 学时  
> **前置知识**：第 1-12 章（Wireshark 基础操作、抓包技术、协议分析基础、Tshark 命令行基础）

---

## 📋 目录

1. [📖 学习目标](#-学习目标)
2. [🧠 背景知识](#-背景知识)
3. [🖥️ 实验环境](#️-实验环境)
4. [🔬 实验步骤](#-实验步骤)
5. [🕵️ 解题技巧](#️-解题技巧)
6. [🛡️ 防御措施](#️-防御措施)
7. [📝 课后练习](#-课后练习)
8. [❓ FAQ](#-faq)
9. [📊 总结与检查清单](#-总结与检查清单)

---

## 📖 学习目标

完成本章学习后，你将能够：

| 序号 | 目标 | 能力描述 |
|------|------|----------|
| 1 | 🎯 **理解核心概念** | 深入理解 Tshark 显示过滤器与捕获过滤器的本质区别，掌握 Wireshark Display Filter 语法规则 |
| 2 | 🎯 **掌握基础过滤** | 熟练使用 `-Y` 参数对 HTTP、TCP、IP、DNS 协议进行精准过滤 |
| 3 | 🎯 **运用高级语法** | 掌握 contains、matches（正则）、比较运算符、逻辑运算符的实际应用 |
| 4 | 🎯 **二层与时间过滤** | 能够基于 MAC 地址、VLAN、帧时间戳进行复杂数据筛选 |
| 5 | 🎯 **GUI vs CLI 对比** | 理解 GUI 显示过滤与 CLI 命令行的优劣场景，灵活切换使用 |
| 6 | 🎯 **实战分析能力** | 能够将 Tshark 过滤器应用于安全事件调查、故障排查和网络取证 |

---

## 🧠 背景知识

### 1. 显示过滤器 vs 捕获过滤器 🔄

在 Wireshark 生态系统中，存在两种截然不同的过滤机制。很多初学者容易混淆，我们通过一张表格直观对比：

| 对比维度 | 🟢 显示过滤器 (Display Filter) | 🔴 捕获过滤器 (Capture Filter) |
|----------|-------------------------------|--------------------------------|
| **作用阶段** | 抓包完成之后，对已捕获数据进行筛选 | 抓包进行之中，决定哪些数据包被网卡接收 |
| **底层引擎** | Wireshark Display Filter Engine (dfilter) | libpcap / WinPcap / Npcap BPF 引擎 |
| **语法风格** | 类 C 表达式语法 | Berkeley Packet Filter (BPF) 语法 |
| **典型命令** | `tshark -Y "http" -r file.pcap` | `tshark -f "tcp port 80" -i eth0` |
| **是否修改原始数据** | ❌ 不修改原始 pcap 文件 | ❌ 不修改原始 pcap 文件 |
| **灵活度** | ⭐⭐⭐⭐⭐ 极高（支持 3000+ 协议字段） | ⭐⭐⭐ 中等（受限于 BPF 语法） |
| **性能开销** | 读取阶段进行匹配，处理全量数据 | 内核级过滤，仅接收匹配的数据 |
| **可用字段** | 所有已解析协议字段（如 http.request.method） | 仅网络层/传输层基础字段（host/port/proto） |
| **GUI 中使用** | 顶部过滤器工具栏输入 | 捕获选项 → 捕获过滤器 |
| **Tshark 参数** | `-Y` 或 `-R`（旧版） | `-f` |

**关键理解**：显示过滤器是在"事后"对已经完整捕获的数据进行搜索和筛选，因此它可以访问任何已解析的协议字段，语法也远比 BPF 丰富。而捕获过滤器是在"事前"决定哪些包进入缓存，在内核层面工作，语法限制较大但性能更高。在实际安全分析工作中，通常的策略是：**用宽松的捕获过滤器先保证数据完整，再使用显示过滤器做精细化分析。**

#### 为什么需要 Tshark 显示过滤器？

设想以下典型场景：

- **场景一** 🌐：你在生产服务器上用 `tcpdump` 抓了一个 2GB 的 pcap 文件，需要从中提取所有 POST 请求中的 JSON 载荷——Wireshark GUI 打开 2GB 文件直接卡死，而 Tshark 配合显示过滤器可以在命令行秒级完成。
- **场景二** 🔬：你需要分析 100 个 pcap 文件中的 DNS 隧道流量，用脚本批量处理——Tshark 是唯一的选择。
- **场景三** 🚨：安全事件响应中，你需要在无 GUI 的 Linux 应急响应机器上快速定位可疑 IP 的所有通信——Tshark 显示过滤器是你的利器。

### 2. Wireshark Display Filter 语法全解 📐

Wireshark Display Filter 是一种功能强大的包筛选语言，其核心语法遵循 "协议.字段 运算符 值" 的结构。

#### 2.1 基本语法结构

```
协议层级.字段名称 比较运算符 值
```

例如：
```
ip.src == 192.168.1.1
tcp.port == 80
http.request.method == "GET"
```

#### 2.2 协议层级体系

Wireshark 将网络协议栈解析为层级化的字段树，核心层级如下：

```
frame （帧层——最外层）
  ├── eth （以太网层）
  │     ├── eth.src （源 MAC 地址）
  │     ├── eth.dst （目的 MAC 地址）
  │     └── eth.type （以太网类型: 0x0800=IPv4, 0x0806=ARP, 0x86DD=IPv6）
  ├── ip / ipv6 （网络层）
  │     ├── ip.src （源 IP 地址）
  │     ├── ip.dst （目的 IP 地址）
  │     ├── ip.proto （协议号: 1=ICMP, 6=TCP, 17=UDP）
  │     ├── ip.ttl （生存时间）
  │     └── ip.len （IP 包总长度）
  ├── tcp / udp （传输层）
  │     ├── tcp.srcport （源端口）
  │     ├── tcp.dstport （目的端口）
  │     ├── tcp.flags.syn （SYN 标志位）
  │     ├── tcp.flags.ack （ACK 标志位）
  │     ├── tcp.flags.fin （FIN 标志位）
  │     ├── tcp.flags.reset （RST 标志位）
  │     ├── tcp.len （TCP 段长度——有效载荷大小）
  │     └── tcp.window_size （窗口大小）
  └── 应用层协议
        ├── http （HTTP）
        ├── dns （DNS）
        ├── tls （TLS/SSL）
        ├── ssh （SSH）
        ├── ftp （FTP）
        ├── smtp （SMTP）
        └── ...
```

#### 2.3 数据类型

Wireshark Display Filter 中的字段有以下常见数据类型：

| 数据类型 | 说明 | 示例 |
|----------|------|------|
| **无符号整数** (Unsigned integer) | 8/16/24/32/64 位 | `tcp.port == 80` |
| **有符号整数** (Signed integer) | 8/16/24/32/64 位 | `frame.time_delta > 0` |
| **布尔值** (Boolean) | true/false | `tcp.flags.syn == 1` |
| **以太网地址** (Ethernet address) | MAC 地址 | `eth.src == 00:11:22:33:44:55` |
| **IPv4 地址** (IPv4 address) | 点分十进制 | `ip.src == 192.168.1.0/24` |
| **IPv6 地址** (IPv6 address) | 冒号十六进制 | `ipv6.src == ::1` |
| **字符串** (String) | 文本 | `http.host contains "example"` |
| **字节序列** (Byte sequence) | 十六进制 | `tcp.seq == 00:11:22:33` |
| **浮点数** (Float/Double) | 双精度浮点 | `frame.time_relative > 1.5` |
| **日期时间** (Date and time) | 绝对/相对时间 | `frame.time >= "2024-06-01 12:00:00"` |

#### 2.4 运算符全集

```
比较运算符：
  ==  （等于）           ip.src == 10.0.0.1
  !=  （不等于）         ip.src != 10.0.0.1
  >   （大于）           tcp.port > 1024
  <   （小于）           ip.ttl < 64
  >=  （大于等于）       frame.len >= 1500
  <=  （小于等于）       tcp.window_size <= 65535

逻辑运算符：
  && 或 and  （逻辑与）  ip.src==10.0.0.1 && tcp.port==80
  || 或 or   （逻辑或）  tcp.port==80 || tcp.port==443
  !  或 not  （逻辑非）  !arp  （排除 ARP 包）

成员运算符：
  in  （属于）          ip.addr in {192.168.1.1, 192.168.1.2}
  contains  （包含）     http.user_agent contains "Chrome"
  matches  （正则匹配）  http.host matches ".*\.google\.com"

算术运算符：
  +  -  *  /  %  （加减乘除取模）

位运算符：
  &  |  ^  ~  <<  >>  （按位与/或/异或/取反/左移/右移）

函数：
  upper()  转为大写       upper(http.server) contains "APACHE"
  lower()  转为小写       lower(dns.qry.name) contains "google"
  len()    获取长度       len(http.request.uri) > 100
  count()  计数字段       count(tcp.port) > 10
  string() 转字符串       string(tcp.port) == "80"
```

#### 2.5 特殊语法：切片操作

```
字段名[偏移量:长度]

示例：
  ip.src[0:2] == c0:a8    — 匹配 IP 前两个字节（192.168 开头的网络）
  eth.dst[0:3] == 00:11:22 — 匹配 MAC 地址前三个字节（特定厂商 OUI）
  tcp.flags[0:1] & 0x02   — 检查 TCP 标志字节的第二位（SYN 位）
```

#### 2.6 过滤器的性能考量 ⚡

了解过滤器的性能特征对于处理大型 pcap 文件至关重要。以下是各运算符的性能排名（从快到慢）：

| 性能等级 | 运算符 | 典型速度 | 说明 |
|----------|--------|----------|------|
| ⚡⚡⚡ 最快 | 协议名过滤（http, dns, tcp） | 100% | 直接匹配协议注册表，O(1) 判断 |
| ⚡⚡ 较快 | 整数比较（==, !=, >, <） | 90% | 数值比较无字符串解析开销 |
| ⚡ 中等 | IP 比较、MAC 比较 | 80% | 需解析结构化数据，但有优化 |
| 🔶 较慢 | `contains` 子串匹配 | 40% | 需要遍历字段值字符串 |
| 🔴 最慢 | `matches` 正则匹配 | 10% | PCRE 编译 + 匹配，开销最大 |
| 🔴 最慢 | `frame contains` 全包搜索 | 5% | 扫描每个包的每个字节 |

**性能建议**：在大型文件（超过 500MB）的分析中，优先使用协议过滤和数值比较缩小范围，再用字符串函数做精筛。

#### 2.7 过滤器字段名的规律 📐

理解 Wireshark 字段名的命名规律，可以帮助你猜测未知协议的字段名：

```
规律 1：网络层用缩写 → ip.src, ip.dst, ip.ttl, tcp.port, udp.port, arp.opcode
规律 2：应用层用全称 → http.request.method, dns.qry.name, tls.handshake.type
规律 3：标志位路径 → 协议.flags.标志名（如 tcp.flags.syn, ip.flags.df）
规律 4：分析字段 → 协议.analysis.特征（如 tcp.analysis.retransmission）
规律 5：数据字段 → 协议.payload（如 tcp.payload, udp.payload）
规律 6：请求/响应 → 协议.request.字段 或 协议.response.字段
```

掌握这些规律后，即使面对未接触过的协议，也可以通过 `tshark -G fields` 快速找到需要的字段名。

---

## 🖥️ 实验环境

### 硬件要求

| 组件 | 最低配置 | 推荐配置 |
|------|----------|----------|
| CPU | 双核 2.0 GHz | 四核 3.0 GHz 以上 |
| 内存 | 4 GB | 8 GB 以上 |
| 磁盘 | 20 GB 可用空间 | SSD 50 GB 可用空间 |
| 网卡 | 支持混杂模式 | 支持混杂模式 |

### 软件环境

| 软件 | 版本要求 | 用途 |
|------|----------|------|
| **操作系统** | Ubuntu 22.04 LTS / Windows 11 / macOS 13+ | 实验主机 OS |
| **Wireshark** | 4.0.0 及以上（含 Tshark） | GUI 抓包分析 + CLI 工具 |
| **Tshark** | 与 Wireshark 版本一致 | 命令行分析核心工具 |
| **tcpdump** | 4.99 及以上 | 生成测试捕获文件 |
| **curl** | 7.80+ | 生成 HTTP/HTTPS 测试流量 |
| **dig / nslookup** | 最新版 | 生成 DNS 测试流量 |
| **Python 3** | 3.8+ | 辅助脚本编写 |

### 软件安装指南

#### Ubuntu / Debian 系统

```bash
# 更新软件源
sudo apt update

# 安装 Wireshark（含 Tshark）
sudo apt install -y wireshark tshark

# 安装辅助工具
sudo apt install -y curl dnsutils python3

# 验证安装
tshark --version
```

#### Windows 系统

```powershell
# 方式一：官网下载安装
# 访问 https://www.wireshark.org/download.html
# 安装时勾选 "TShark" 组件

# 方式二：使用 winget
winget install --id=WiresharkFoundation.Wireshark  -e

# 验证安装
tshark --version
```

#### macOS 系统

```bash
# 使用 Homebrew 安装
brew install --cask wireshark

# 验证安装
tshark --version
```

### 实验样本数据准备

本章所有实验命令均使用以下方式准备样本数据：

```bash
# 方法一：现场抓取 60 秒流量并保存
sudo tshark -i eth0 -a duration:60 -w /tmp/lab_capture.pcapng

# 方法二：从公开数据集下载
# 下载 Wireshark 官方示例文件
wget https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/http.cap -O /tmp/http_sample.pcap

# 方法三：使用 tcpdump 生成
sudo tcpdump -i eth0 -c 1000 -w /tmp/tcpdump_output.pcap
```

> ⚠️ **注意**：后续实验步骤中的 `/tmp/lab_capture.pcapng` 请替换为你实际使用的 pcap 文件路径。

### 环境验证

在正式开始实验前，请运行以下命令检查环境是否就绪：

```bash
# 检查 Tshark 版本（应 >= 4.0.0）
tshark --version

# 列出可用网卡
tshark -D

# 检查能否读取 pcap 文件（替换为实际文件路径）
tshark -r /tmp/http_sample.pcap -c 5

# 预期输出：看到 5 个数据包的摘要信息
```

---

## 🔬 实验步骤

### 🧪 实验 1：`-Y` 参数基本过滤入门

#### 实验目标
掌握 Tshark 显示过滤的核心参数 `-Y` 的基本用法，理解默认模式与过滤模式的输出差异。

#### 背景说明
`-Y` 参数（Y 是 "displaY" 的缩写）是 Tshark v1.12.0 引入的显示过滤器参数，用于替代旧版的 `-R` 参数。**如果不使用 `-Y`，Tshark 会输出所有数据包；使用 `-Y` 后，只输出满足过滤条件的数据包**。

#### 命令语法

```bash
tshark -r <pcap文件> -Y "<过滤表达式>"
```

#### 操作步骤

**步骤 1：观察未过滤的完整数据**

```bash
# 先看看完整的数据有多少行
tshark -r /tmp/http_sample.pcap | wc -l

# 浏览前 20 个包的摘要
tshark -r /tmp/http_sample.pcap -c 20
```

**步骤 2：应用基础过滤器**

```bash
# 只显示 HTTP 数据包
tshark -r /tmp/http_sample.pcap -Y "http"

# 可选：显示前 10 个 HTTP 包
tshark -r /tmp/http_sample.pcap -Y "http" -c 10
```

**步骤 3：自定义输出字段**

```bash
# 配合 -T fields 和 -e 参数，提取指定字段
tshark -r /tmp/http_sample.pcap -Y "http" \
  -T fields \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e http.request.method \
  -e http.request.uri
```

**步骤 4：统计匹配数据包数量**

```bash
# 使用 -z 参数进行统计
tshark -r /tmp/http_sample.pcap -Y "http" -z io,stat,0
```

#### 预期结果

- 步骤 1：显示完整 pcap 文件的包总数和部分摘要
- 步骤 2：仅显示 HTTP 协议相关数据包的摘要
- 步骤 3：以表格形式输出源 IP、目的 IP、HTTP 方法和 URI
- 步骤 4：显示 HTTP 数据包的 I/O 统计信息，包括时间分布和包数量

---

### 🧪 实验 2：HTTP 流量过滤 🌐

#### 实验目标
掌握 HTTP 协议的精细过滤技巧，能够快速定位特定请求方法、URI、状态码和主机信息。

#### 背景说明
HTTP 流量分析是 Web 安全审计和渗透测试的基础技能。Tshark 提供了几乎完整的 HTTP 协议字段支持，可以按方法、状态码、请求头、响应头等多维度进行筛选。

#### 操作步骤

**步骤 1：按 HTTP 方法过滤**

```bash
# 筛选所有 GET 请求
tshark -r /tmp/http_sample.pcap -Y "http.request.method == \"GET\""

# 筛选所有 POST 请求
tshark -r /tmp/http_sample.pcap -Y "http.request.method == \"POST\""

# 筛选所有 PUT/DELETE 请求（组合过滤）
tshark -r /tmp/http_sample.pcap \
  -Y "http.request.method == \"PUT\" || http.request.method == \"DELETE\""

# 排除 OPTIONS 请求
tshark -r /tmp/http_sample.pcap \
  -Y "http && http.request.method != \"OPTIONS\""
```

**步骤 2：按 HTTP 状态码过滤**

```bash
# 筛选所有 200 OK 响应
tshark -r /tmp/http_sample.pcap -Y "http.response.code == 200"

# 筛选所有 4xx 客户端错误
tshark -r /tmp/http_sample.pcap -Y "http.response.code >= 400 && http.response.code < 500"

# 筛选所有 5xx 服务端错误
tshark -r /tmp/http_sample.pcap -Y "http.response.code >= 500 && http.response.code < 600"

# 筛选 404 或 500 的响应
tshark -r /tmp/http_sample.pcap \
  -Y "http.response.code == 404 || http.response.code == 500"
```

**步骤 3：按请求头/响应头过滤**

```bash
# 筛选包含特定 User-Agent 的请求
tshark -r /tmp/http_sample.pcap \
  -Y "http.user_agent contains \"Chrome\""

# 筛选特定 Host 头的请求
tshark -r /tmp/http_sample.pcap \
  -Y "http.host == \"www.example.com\""

# 筛选 Content-Type 为 JSON 的响应
tshark -r /tmp/http_sample.pcap \
  -Y "http.content_type contains \"application/json\""

# 筛选 Referer 头包含特定域名的请求
tshark -r /tmp/http_sample.pcap \
  -Y "http.referer contains \"google.com\""
```

**步骤 4：HTTP 综合过滤实战**

```bash
# 筛选特定主机上 POST 请求，输出源 IP 和请求 URI
tshark -r /tmp/http_sample.pcap \
  -Y "http.request.method == \"POST\" && http.host == \"api.example.com\"" \
  -T fields \
  -e frame.number \
  -e ip.src \
  -e http.request.uri

# 筛选带有 Cookie 的请求
tshark -r /tmp/http_sample.pcap -Y "http.cookie"

# 筛选响应时长超过 1 秒的 HTTP 请求（需要字段支持）
tshark -r /tmp/http_sample.pcap -Y "http.time > 1.0"
```

#### 输出示例

```
Frame Src_IP          Request_URI
12    192.168.1.100   /api/v1/user/login
45    192.168.1.100   /api/v1/data/sync
78    192.168.1.105   /api/v1/admin/config
```

---

### 🧪 实验 3：TCP 流量过滤 🔗

#### 实验目标
掌握 TCP 协议层面的精细化过滤，能够识别 TCP 握手、挥手、重传、窗口异常等关键事件。

#### 背景说明
TCP 协议是互联网的基石，也是网络故障排查和攻击溯源的核心所在。攻击者常利用 TCP 标志位异常（如 SYN Flood、RST 攻击）、异常重传、窗口探测等手段进行攻击。

#### 操作步骤

**步骤 1：TCP 连接状态过滤**

```bash
# 筛选所有 SYN 包（连接建立请求）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0"

# 筛选 SYN+ACK 包（连接接受确认）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1"

# 筛选所有 RST 包（连接重置——常见于扫描和攻击）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.flags.reset == 1"

# 筛选 FIN 包（连接正常关闭）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.flags.fin == 1"

# 筛选 PSH 包（数据推送）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.flags.push == 1"
```

**步骤 2：TCP 端口过滤**

```bash
# 筛选目的端口为 80 的流量
tshark -r /tmp/lab_capture.pcapng -Y "tcp.dstport == 80"

# 筛选源或目的端口为 443 的流量
tshark -r /tmp/lab_capture.pcapng -Y "tcp.port == 443"

# 筛选端口范围（1024-65535 是临时端口范围）
tshark -r /tmp/lab_capture.pcapng \
  -Y "tcp.port >= 1024 && tcp.port <= 65535"

# 筛选多个端口
tshark -r /tmp/lab_capture.pcapng \
  -Y "tcp.port in {80, 443, 8080, 8443}"
```

**步骤 3：TCP 窗口和重传分析**

```bash
# 筛选窗口大小异常的包（可能表示拥塞或慢速攻击）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.window_size < 100"

# 筛选窗口为 0 的包（Window Zero，接收方忙）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.window_size == 0"

# 筛选 TCP 重传包
tshark -r /tmp/lab_capture.pcapng -Y "tcp.analysis.retransmission"

# 筛选 TCP 快速重传
tshark -r /tmp/lab_capture.pcapng -Y "tcp.analysis.fast_retransmission"

# 筛选 TCP 重复 ACK
tshark -r /tmp/lab_capture.pcapng -Y "tcp.analysis.duplicate_ack"

# 筛选 TCP Keep-Alive 包
tshark -r /tmp/lab_capture.pcapng -Y "tcp.analysis.keep_alive"
```

**步骤 4：TCP 连接追踪综合命令**

```bash
# 追踪特定源 IP 与目的端口的 TCP 交互
tshark -r /tmp/lab_capture.pcapng \
  -Y "ip.src == 192.168.1.100 && tcp.dstport == 443" \
  -T fields \
  -e frame.number \
  -e tcp.flags.syn \
  -e tcp.flags.ack \
  -e tcp.flags.fin \
  -e tcp.flags.reset \
  -e tcp.seq \
  -e tcp.ack

# 用专用参数 "tcp.stream eq N" 追踪某条 TCP 流
tshark -r /tmp/lab_capture.pcapng -Y "tcp.stream eq 0"
```

---

### 🧪 实验 4：IP 层过滤 🌍

#### 实验目标
掌握 IP 层的各种过滤技巧，能够按源/目的 IP、子网、TTL、协议类型等维度进行精准筛选。

#### 背景说明
IP 地址追踪是网络威胁分析的第一步。Tshark 支持 IPv4 和 IPv6 的完整字段过滤，并支持子网、CIDR 表示法。

#### 操作步骤

**步骤 1：源/目的 IP 过滤**

```bash
# 筛选特定源 IP 的流量
tshark -r /tmp/lab_capture.pcapng -Y "ip.src == 10.0.0.1"

# 筛选特定目的 IP 的流量
tshark -r /tmp/lab_capture.pcapng -Y "ip.dst == 192.168.1.1"

# 筛选源或目的为某 IP 的流量（用 ip.addr 简化）
tshark -r /tmp/lab_capture.pcapng -Y "ip.addr == 172.16.0.1"

# 排除广播地址
tshark -r /tmp/lab_capture.pcapng \
  -Y "ip.dst != 255.255.255.255 && ip.dst != 224.0.0.0/4"
```

**步骤 2：子网过滤**

```bash
# 筛选属于 192.168.1.0/24 子网的流量
tshark -r /tmp/lab_capture.pcapng -Y "ip.src == 192.168.1.0/24"

# 筛选 10.0.0.0/8 子网内的所有通信
tshark -r /tmp/lab_capture.pcapng -Y "ip.addr == 10.0.0.0/8"

# 筛选 172.16.0.0/12 子网作为源
tshark -r /tmp/lab_capture.pcapng -Y "ip.src == 172.16.0.0/12"
```

**步骤 3：TTL 和分片分析**

```bash
# 筛选 TTL 值较小的包（可能经过多次路由跳转）
tshark -r /tmp/lab_capture.pcapng -Y "ip.ttl < 30"

# 筛选 TTL 值为 64（Linux 默认）的包
tshark -r /tmp/lab_capture.pcapng -Y "ip.ttl == 64"

# 筛选 TTL 值为 128（Windows 默认）的包
tshark -r /tmp/lab_capture.pcapng -Y "ip.ttl == 128"

# 筛选 IP 分片
tshark -r /tmp/lab_capture.pcapng -Y "ip.flags.mf == 1 || ip.frag_offset > 0"

# 筛选不分片标志（DF flag）为 1 的包——通常用于 PMTUD
tshark -r /tmp/lab_capture.pcapng -Y "ip.flags.df == 1"
```

**步骤 4：协议类型过滤**

```bash
# 按 IP 协议号过滤（1=ICMP, 6=TCP, 17=UDP）
tshark -r /tmp/lab_capture.pcapng -Y "ip.proto == 1"

# 排除 IPv6 和 ARP，只看 IPv4
tshark -r /tmp/lab_capture.pcapng -Y "ip && !ipv6"
```

---

### 🧪 实验 5：DNS 流量过滤 🔤

#### 实验目标
熟练使用 Tshark 对 DNS 查询和响应进行精准过滤，识别 DNS 隧道、DNS 投毒等安全威胁。

#### 背景说明
DNS 是攻击者常用的 C2 通信信道和渗透跳板。DNS 隧道（DNS Tunneling）、DNS Exfiltration（数据窃取）、DNS 投毒 等都是常见的高级攻击手段。

#### 操作步骤

**步骤 1：基础 DNS 过滤**

```bash
# 筛选所有 DNS 流量
tshark -r /tmp/lab_capture.pcapng -Y "dns"

# 筛选 DNS 查询
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.response == 0"

# 筛选 DNS 响应
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.response == 1"

# 筛选标准查询（opcode 0）
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.opcode == 0"
```

**步骤 2：按查询类型过滤**

```bash
# 筛选 A 记录查询（IPv4 地址解析）
tshark -r /tmp/lab_capture.pcapng -Y "dns.qry.type == 1"

# 筛选 AAAA 记录查询（IPv6 地址解析）
tshark -r /tmp/lab_capture.pcapng -Y "dns.qry.type == 28"

# 筛选 MX 记录查询（邮件服务器）
tshark -r /tmp/lab_capture.pcapng -Y "dns.qry.type == 15"

# 筛选 TXT 记录查询（常用于 DNS 隧道）
tshark -r /tmp/lab_capture.pcapng -Y "dns.qry.type == 16"

# 筛选 CNAME 记录查询
tshark -r /tmp/lab_capture.pcapng -Y "dns.qry.type == 5"
```

**步骤 3：按域名和响应码过滤**

```bash
# 筛选查询特定域名的 DNS 包
tshark -r /tmp/lab_capture.pcapng \
  -Y "dns.qry.name contains \"google.com\""

# 筛选响应码为 NXDOMAIN 的响应（域名不存在）
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.rcode == 3"

# 筛选响应码为 SERVFAIL 的响应（服务器失败）
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.rcode == 2"

# 筛选 DNS 查询长度异常的包（可能是 DNS 隧道）
tshark -r /tmp/lab_capture.pcapng \
  -Y "dns && dns.qry.name && len(dns.qry.name) > 50"
```

**步骤 4：DNS 综合分析**

```bash
# 提取所有 DNS 查询的详细信息
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.response == 0" \
  -T fields \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e dns.qry.name \
  -e dns.qry.type

# 统计各查询域名出现次数（需配合 sort/uniq）
tshark -r /tmp/lab_capture.pcapng -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -D 20
```

---

### 🧪 实验 6：字段过滤 —— TFields 高级用法 📋

#### 实验目标
掌握 `-T fields` + `-e` 参数的组合用法，实现自定义字段的精确提取，为后续数据处理自动化打下基础。

#### 背景说明
在自动化分析场景中，通常需要将 Tshark 的输出作为其他工具（如 Python 脚本、ELK Stack、Splunk）的输入。`-T fields` 输出格式正是为此设计——它输出纯文本/CSV 格式的字段值，便于解析。

#### 操作步骤

**步骤 1：基础字段提取**

```bash
# 提取 HTTP 请求的基本字段
tshark -r /tmp/http_sample.pcap -Y "http.request" \
  -T fields \
  -e frame.number \
  -e frame.time_relative \
  -e ip.src \
  -e ip.dst \
  -e http.request.method \
  -e http.request.uri \
  -e http.host

# 输出为 tab 分隔格式（默认）
tshark -r /tmp/http_sample.pcap -Y "http.request" \
  -T fields \
  -e frame.number -e ip.src -e http.request.uri
```

**步骤 2：设置字段分隔符**

```bash
# 使用逗号分隔（适合 CSV 导入）
tshark -r /tmp/http_sample.pcap -Y "http.request" \
  -T fields -E separator=, \
  -e frame.number -e ip.src -e http.request.uri > http_analysis.csv

# 使用竖线分隔
tshark -r /tmp/http_sample.pcap -Y "http.request" \
  -T fields -E separator=\| \
  -e frame.number -e ip.src -e http.request.uri

# 使用空格分隔
tshark -r /tmp/http_sample.pcap -Y "http.request" \
  -T fields -E separator=" " \
  -e frame.number -e ip.src -e http.request.uri
```

**步骤 3：设置字段引号和转义**

```bash
# 添加字段引号（处理字段值中的分隔符）
tshark -r /tmp/http_sample.pcap -Y "http.request" \
  -T fields -E separator=, -E quote=d \
  -e frame.number -e ip.src -e http.request.uri -e http.user_agent
```

**步骤 4：提取 TCP 连接四元组**

```bash
# TCP 四元组：源IP、源端口、目的IP、目的端口 + 包大小
tshark -r /tmp/lab_capture.pcapng -Y "tcp" \
  -T fields -E separator=, \
  -e frame.number \
  -e ip.src -e tcp.srcport \
  -e ip.dst -e tcp.dstport \
  -e frame.len \
  -e tcp.stream
```

**步骤 5：提取并导出 TLS 握手信息**

```bash
# 提取 TLS Client Hello 中的 SNI（Server Name Indication）
tshark -r /tmp/lab_capture.pcapng -Y "tls.handshake.type == 1" \
  -T fields -E separator=, \
  -e frame.time \
  -e ip.src \
  -e tls.handshake.extensions_server_name
```

#### 常用 -E 参数速查

| 参数 | 说明 | 示例 |
|------|------|------|
| `-E separator=,` | 设置字段分隔符 | `-E separator=,` |
| `-E quote=d` | 双引号包围字段 | `-E quote=d` |
| `-E quote=s` | 单引号包围字段 | `-E quote=s` |
| `-E header=y` | 输出字段名表头 | `-E header=y` |
| `-E occurrence=f` | 多值字段只取第一个 | `-E occurrence=f` |

---

### 🧪 实验 7：比较运算符深入 ⚖️

#### 实验目标
深入掌握各种比较运算符在实际网络分析场景中的语法和用法。

#### 背景说明
比较运算符是 Wireshark Display Filter 的骨架，几乎所有复杂的过滤表达式都是由比较运算组合而成的。理解数据类型与运算符的对应关系是关键。

#### 操作步骤

**步骤 1：数值比较**

```bash
# 筛选大于 1500 字节的包（巨型帧或分片）
tshark -r /tmp/lab_capture.pcapng -Y "frame.len > 1500"

# 筛选数据包长度在 64-128 字节之间（通常为控制包或 ACK）
tshark -r /tmp/lab_capture.pcapng -Y "frame.len >= 64 && frame.len <= 128"

# 筛选 TCP 段有有效载荷的包
tshark -r /tmp/lab_capture.pcapng -Y "tcp.len > 0"

# 筛选空 TCP 段的包（如纯 ACK）
tshark -r /tmp/lab_capture.pcapng -Y "tcp.len == 0"
```

**步骤 2：IP 地址比较（支持子网）**

```bash
# 使用 != 排除特定 IP
tshark -r /tmp/lab_capture.pcapng -Y "ip.src != 10.0.0.1"

# 子网 CIDR 比较
tshark -r /tmp/lab_capture.pcapng -Y "ip.src == 192.168.0.0/16"

# in 运算符：匹配多个 IP
tshark -r /tmp/lab_capture.pcapng \
  -Y "ip.src in {10.0.0.1, 10.0.0.2, 10.0.0.254}"
```

**步骤 3：时间和序列号比较**

```bash
# 相对时间（从第一个包开始计时，单位秒）
tshark -r /tmp/lab_capture.pcapng -Y "frame.time_relative > 5.0"

# 连续包的时间间隔（微秒）
tshark -r /tmp/lab_capture.pcapng -Y "frame.time_delta > 0.5"

# TCP 序列号范围
tshark -r /tmp/lab_capture.pcapng \
  -Y "tcp.seq >= 1000000 && tcp.seq <= 2000000"
```

---

### 🧪 实验 8：逻辑运算符组合过滤 🔗

#### 实验目标
掌握 `&&`（与）、`||`（或）、`!`（非）三种逻辑运算符的组合用法，构建复杂的分析查询。

#### 操作步骤

**步骤 1：逻辑与 && 组合**

```bash
# 来自特定 IP 的 HTTP POST 请求
tshark -r /tmp/lab_capture.pcapng \
  -Y "ip.src == 192.168.1.100 && http.request.method == \"POST\""

# 特定子网到特定端口的 SYN 包
tshark -r /tmp/lab_capture.pcapng \
  -Y "ip.src == 10.0.0.0/8 && tcp.dstport == 445 && tcp.flags.syn == 1"
```

**步骤 2：逻辑或 || 组合**

```bash
# HTTP 或 HTTPS 流量
tshark -r /tmp/lab_capture.pcapng -Y "http || tls"

# 多个目的端口（等同于 in 运算符的另一种写法）
tshark -r /tmp/lab_capture.pcapng \
  -Y "tcp.dstport == 80 || tcp.dstport == 443 || tcp.dstport == 8080"

# 多个特定 IP
tshark -r /tmp/lab_capture.pcapng \
  -Y "ip.src == 10.0.0.1 || ip.src == 10.0.0.2 || ip.src == 10.0.0.3"
```

**步骤 3：逻辑非 ! 排除**

```bash
# 排除 ARP 和 STP 等管理协议
tshark -r /tmp/lab_capture.pcapng -Y "!arp && !stp && !lldp"

# 排除 DNS 和 MDNS
tshark -r /tmp/lab_capture.pcapng -Y "!dns && !mdns"

# 排除广播和组播 IP
tshark -r /tmp/lab_capture.pcapng \
  -Y "!(ip.dst == 255.255.255.255 || ip.dst == 224.0.0.0/4)"
```

**步骤 4：复杂组合——括号优先级**

```bash
# 括号明确运算优先级：排除 DNS 的同时，只看 TCP 或 UDP
tshark -r /tmp/lab_capture.pcapng \
  -Y "!dns && (tcp || udp)"

# 筛选 HTTP 或 HTTPS，但排除特定主机的流量
tshark -r /tmp/lab_capture.pcapng \
  -Y "(http || tls) && !(ip.addr == 10.0.0.99)"

# 复杂条件：特定时间窗口内的非广播 HTTP 流量
tshark -r /tmp/lab_capture.pcapng \
  -Y "http && frame.time_relative > 10.0 && frame.time_relative < 30.0 \
      && !(ip.dst == 255.255.255.255)"
```

---

### 🧪 实验 9：`contains` 字符串包含过滤 🔎

#### 实验目标
掌握 `contains` 运算符的使用方法，用于在协议字段中进行子字符串匹配，快速定位敏感数据。

#### 背景说明
`contains` 运算符是 Wireshark Display Filter 中处理字符串和字节序列匹配的核心工具。语法为 `字段 contains "子串"` 或 `字段 contains 字节序列`。

#### 操作步骤

**步骤 1：HTTP 字段的 contains 过滤**

```bash
# 筛选 User-Agent 包含 "python" 的请求（可能是爬虫/扫描器）
tshark -r /tmp/lab_capture.pcapng \
  -Y "http.user_agent contains \"python\""

# 筛选 User-Agent 包含 "curl" 的请求
tshark -r /tmp/lab_capture.pcapng \
  -Y "http.user_agent contains \"curl\""

# 筛选 Host 头包含 "admin" 的请求
tshark -r /tmp/lab_capture.pcapng \
  -Y "http.host contains \"admin\""

# 筛选 URI 包含 "login" 的请求
tshark -r /tmp/lab_capture.pcapng \
  -Y "http.request.uri contains \"login\""

# 筛选 URI 包含敏感路径的请求
tshark -r /tmp/lab_capture.pcapng \
  -Y "http.request.uri contains \"/etc/passwd\" || \
      http.request.uri contains \"/cmd.exe\""
```

**步骤 2：DNS 字段的 contains 过滤**

```bash
# 筛选查询域名包含 "malware" 的 DNS 包
tshark -r /tmp/lab_capture.pcapng \
  -Y "dns.qry.name contains \"malware\""

# 筛选 CNAME 响应包含 CDN 域名的记录
tshark -r /tmp/lab_capture.pcapng \
  -Y "dns.cname contains \"cloudfront.net\""
```

**步骤 3：通用字段的 contains 过滤**

```bash
# 在包的所有信息中搜索字符串（慢但全面）
tshark -r /tmp/lab_capture.pcapng \
  -Y "frame contains \"password\""

# 搜索特定字节序列（十六进制）
tshark -r /tmp/lab_capture.pcapng \
  -Y "tcp.payload contains 48:54:54:50"  # 包含 "HTTP" 的 ASCII

# 使用 upper/lower 函数进行大小写不敏感匹配
tshark -r /tmp/lab_capture.pcapng \
  -Y "upper(http.user_agent) contains \"PYTHON\""
```

---

### 🧪 实验 10：`matches` 正则表达式匹配 🎯

#### 实验目标
掌握 `matches` 运算符的高级用法，使用正则表达式对协议字段进行模式匹配和条件筛选。

#### 背景说明
`matches` 运算符支持 PCRE（Perl-Compatible Regular Expressions）语法，为 Wireshark Display Filter 提供了强大的模式匹配能力。**注意**：`matches` 使用 PCRE 语法，不同 Wireshark 版本可能存在细微差异。

#### 操作步骤

**步骤 1：基础正则匹配**

```bash
# 匹配以 "10." 开头的源 IP 地址
tshark -r /tmp/lab_capture.pcapng \
  -Y 'ip.src matches "^10\\."'

# 匹配包含数字的 User-Agent
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.user_agent matches "[0-9]+"'

# 匹配以 ".com" 结尾的 Host 头
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.host matches "\\.com$"'
```

**步骤 2：正则提取特定模式**

```bash
# 匹配 URI 中的路径穿越尝试
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.request.uri matches "\\.\\./"'

# 匹配 SQL 注入尝试（单引号模式）
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.request.uri matches "'"'"'  # 匹配单引号字符

# 匹配 XSS 攻击特征
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.request.uri matches "<script.*>"'

# 匹配 Base64 编码字符串（常用于数据传输）
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.request.uri matches "^[A-Za-z0-9+/]{20,}=*$"'
```

**步骤 3：正则在 DNS 分析中的应用**

```bash
# 匹配 DNS 查询域名中的随机字符（可能是 DGA 域名）
tshark -r /tmp/lab_capture.pcapng \
  -Y 'dns.qry.name matches "^[a-z0-9]{20,}\\.[a-z]{2,6}$"'

# 匹配特定顶级域名
tshark -r /tmp/lab_capture.pcapng \
  -Y 'dns.qry.name matches "\\.(ru|cn|tk)$"'
```

**步骤 4：正则 VS contains 对比总结**

| 场景 | 推荐使用 | 原因 |
|------|----------|------|
| 简单子串匹配 | `contains` | 语法更简洁，性能更好 |
| 开头/结尾匹配 | `matches` | 需要 `^` 和 `$` 锚点 |
| 字符类匹配 | `matches` | 需要 `[0-9]` `\d` `\w` 等 |
| 重复次数匹配 | `matches` | 需要 `+` `*` `{n,m}` 量词 |
| 大小写不敏感 | `matches` + `(?i)` | PCRE 标志支持 |

---

### 🧪 实验 11：二层（数据链路层）过滤 🔌

#### 实验目标
掌握以太网帧级别的过滤能力，包括 MAC 地址过滤、VLAN 过滤、以太网类型过滤。

#### 背景说明
二层过滤对于 ARP 欺骗检测、MAC 地址伪造识别、VLAN 隔离验证等网络安全场景至关重要。

#### 操作步骤

**步骤 1：MAC 地址过滤**

```bash
# 筛选特定源 MAC 的帧
tshark -r /tmp/lab_capture.pcapng \
  -Y "eth.src == 00:11:22:33:44:55"

# 筛选特定目的 MAC 的帧
tshark -r /tmp/lab_capture.pcapng \
  -Y "eth.dst == ff:ff:ff:ff:ff:ff"

# 筛选广播 MAC 地址
tshark -r /tmp/lab_capture.pcapng \
  -Y "eth.dst == ff:ff:ff:ff:ff:ff"

# 筛选组播 MAC 地址
tshark -r /tmp/lab_capture.pcapng \
  -Y "eth.dst[0:1] & 0x01"

# 按 MAC 地址前缀过滤（前三个字节为厂商 OUI）
tshark -r /tmp/lab_capture.pcapng \
  -Y "eth.src[0:3] == 00:50:56"  # VMware 虚拟网卡的 OUI
```

**步骤 2：以太网类型过滤**

```bash
# 筛选 IPv4 帧（以太网类型 0x0800）
tshark -r /tmp/lab_capture.pcapng -Y "eth.type == 0x0800"

# 筛选 ARP 帧（以太网类型 0x0806）
tshark -r /tmp/lab_capture.pcapng -Y "eth.type == 0x0806"

# 筛选 IPv6 帧（以太网类型 0x86DD）
tshark -r /tmp/lab_capture.pcapng -Y "eth.type == 0x86DD"

# 筛选 VLAN 标签帧（以太网类型 0x8100）
tshark -r /tmp/lab_capture.pcapng -Y "eth.type == 0x8100"
```

**步骤 3：VLAN 过滤**

```bash
# 筛选 VLAN ID 为 100 的帧
tshark -r /tmp/lab_capture.pcapng -Y "vlan.id == 100"

# 筛选带有 VLAN 标签的所有帧
tshark -r /tmp/lab_capture.pcapng -Y "vlan"

# 筛选 VLAN 优先级（802.1p CoS）
tshark -r /tmp/lab_capture.pcapng -Y "vlan.priority == 5"
```

**步骤 4：ARP 协议过滤**

```bash
# 筛选 ARP 请求
tshark -r /tmp/lab_capture.pcapng -Y "arp.opcode == 1"

# 筛选 ARP 应答
tshark -r /tmp/lab_capture.pcapng -Y "arp.opcode == 2"

# 筛选免费 ARP（Gratuitous ARP）
tshark -r /tmp/lab_capture.pcapng \
  -Y "arp.src.proto_ipv4 == arp.dst.proto_ipv4 && arp.opcode == 1"
```

---

### 🧪 实验 12：时间过滤 ⏱️

#### 实验目标
掌握基于时间戳的过滤技巧，能够按绝对时间、相对时间、包间隔时间筛选数据。

#### 背景说明
在安全事件调查中，精确的时间范围过滤至关重要。Wireshark/Tshark 提供多种时间维度：绝对时间（frame.time）、相对时间（frame.time_relative）、包间隔（frame.time_delta）、距上一捕获包的时间（frame.time_delta_displayed）。

#### 操作步骤

**步骤 1：绝对时间过滤**

```bash
# 筛选特定日期的数据包（ISO 8601 格式，UTC 时间）
tshark -r /tmp/lab_capture.pcapng \
  -Y 'frame.time >= "2024-06-01 12:00:00"'

# 筛选时间范围内的数据包
tshark -r /tmp/lab_capture.pcapng \
  -Y 'frame.time >= "2024-06-01 12:00:00" && frame.time <= "2024-06-01 13:00:00"'

# 按日期筛选（使用 frame.time 的日期组件）
tshark -r /tmp/lab_capture.pcapng \
  -Y 'frame.time >= "2024-06-01" && frame.time < "2024-06-02"'

# 筛选特定小时内的流量
tshark -r /tmp/lab_capture.pcapng \
  -Y 'frame.time >= "2024-06-01 14:00:00" && frame.time < "2024-06-01 15:00:00"'
```

**步骤 2：相对时间过滤**

```bash
# 筛选抓包开始后 10 秒内的流量
tshark -r /tmp/lab_capture.pcapng -Y "frame.time_relative < 10.0"

# 筛选抓包开始后 30-60 秒之间的流量
tshark -r /tmp/lab_capture.pcapng \
  -Y "frame.time_relative >= 30.0 && frame.time_relative <= 60.0"

# 只保留抓包开始后 5 秒之后的流量
tshark -r /tmp/lab_capture.pcapng -Y "frame.time_relative > 5.0"
```

**步骤 3：包间隔时间过滤**

```bash
# 筛选与前一包间隔超过 1 秒的包（可能是间歇性连接）
tshark -r /tmp/lab_capture.pcapng -Y "frame.time_delta > 1.0"

# 筛选间隔小于 0.001 秒的包（突发流量/DoS 攻击特征）
tshark -r /tmp/lab_capture.pcapng -Y "frame.time_delta < 0.001"

# 筛选间隔在 0.1-0.5 秒之间的包
tshark -r /tmp/lab_capture.pcapng \
  -Y "frame.time_delta >= 0.1 && frame.time_delta <= 0.5"
```

**步骤 4：时间过滤综合实战**

```bash
# 结合时间和协议：查询某时间段内的 HTTP 请求
tshark -r /tmp/lab_capture.pcapng \
  -Y 'http.request && frame.time >= "2024-06-01 12:00:00" \
      && frame.time <= "2024-06-01 13:00:00"' \
  -T fields -e frame.time -e ip.src -e http.request.uri

# 查询慢速攻击特征：SYN 包间隔小于 0.01 秒
tshark -r /tmp/lab_capture.pcapng \
  -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0 && frame.time_delta < 0.01"
```

#### 时间字段速查

| 字段 | 说明 | 类型 |
|------|------|------|
| `frame.time` | 绝对时间戳（UTC） | Date and time |
| `frame.time_relative` | 从第一个捕获包开始的秒数 | Float |
| `frame.time_delta` | 与本流上一个捕获包的间隔秒数 | Float |
| `frame.time_delta_displayed` | 与上一个显示的包的间隔秒数 | Float |
| `frame.time_epoch` | Unix 时间戳（从 1970-01-01 起的秒数） | Float |

---

## 🖥️ GUI vs CLI 显示过滤对比

### 一、对比总览

| 维度 | 🖥️ Wireshark GUI | ⌨️ Tshark CLI |
|------|-------------------|---------------|
| **操作方式** | 图形界面输入框，实时预览 | 命令行参数 `-Y`，一次性输出 |
| **语法提示** | ✅ 自动补全、语法高亮、错误提示 | ❌ 无补全，需熟记语法 |
| **可视化** | ✅ 即时图表、协议树、字节视图 | ❌ 纯文本输出，需借助其他工具 |
| **批处理能力** | ❌ 需逐个文件操作 | ✅ 支持脚本批量处理 |
| **远程操作** | 需要 X11 转发或 RDP | ✅ SSH 即可 |
| **内存占用** | 1 GB+ 对于大文件 | 500 MB 以内 |
| **大文件处理** | 打开 1GB+ 文件可能卡死 | 可处理 10GB+ pcap |
| **管道集成** | ❌ 不直接支持 | ✅ `tshark ... | grep ... | sort` |
| **自动化** | ❌ 需要编写 Lua 脚本 | ✅ Shell/Python 脚本直接调用 |
| **学习曲线** | 较平缓 | 较陡峭 |
| **适用场景** | 交互式分析、展示汇报 | 批量处理、自动化、应急响应 |

### 二、同一过滤器在 GUI 和 CLI 中的实战对比

#### 场景：筛选来自 10.0.0.0/24 子网的所有 HTTP POST 请求，并提取源 IP 和 URI

**GUI 方式：**
```
1. 在顶部显示过滤器工具栏输入：
   ip.src == 10.0.0.0/24 && http.request.method == "POST"
2. 按 Enter 键
3. 手动浏览结果，点击感兴趣的包查看详情
4. 如需导出：文件 → 导出特定分组 → 导出为 CSV
```

**CLI 方式（一行命令完成）：**
```bash
# 直接将过滤结果导出为 CSV
tshark -r capture.pcapng \
  -Y 'ip.src == 10.0.0.0/24 && http.request.method == "POST"' \
  -T fields -E separator=, -E header=y \
  -e frame.number -e ip.src -e http.request.uri \
  > post_requests.csv

# 一行命令完成过滤+统计
tshark -r capture.pcapng \
  -Y 'ip.src == 10.0.0.0/24 && http.request.method == "POST"' \
  -T fields -e ip.src | sort | uniq -c | sort -rn
```

#### 场景：批量处理 100 个 pcap 文件

**GUI 方式：**
```
逐个打开、应用过滤器、手动导出 —— 几乎不可行
```

**CLI 方式（Shell 脚本一条龙）：**
```bash
#!/bin/bash
# 批量分析 100 个 pcap 文件，提取所有 POST 请求的目的 IP

for file in /data/pcaps/*.pcapng; do
  echo "=== Processing: $(basename $file) ==="
  tshark -r "$file" \
    -Y 'http.request.method == "POST"' \
    -T fields -e ip.dst \
    2>/dev/null | sort -u
done > all_post_targets.txt
```

### 三、选择指南

```
┌──────────────────────────────────────────────────────┐
│                选择 Tshark CLI 的场景                  │
│  • 处理大文件（1GB+）或大批量文件                      │
│  • 在无 GUI 的服务器上操作                             │
│  • 需要脚本自动化处理                                   │
│  • 嵌入到数据处理管道中                                 │
│  • 应急响应中的快速取证                                 │
└──────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────┐
│               选择 Wireshark GUI 的场景                 │
│  • 交互式探索未知流量                                   │
│  • 需要可视化展示给他人                                 │
│  • 深度分析单个数据包的字节内容                          │
│  • 学习新协议时的字段探索                               │
│  • 实时抓包并即时查看                                   │
└──────────────────────────────────────────────────────┘
```

---

## 🕵️ 解题技巧

### 技巧 1：善用字段自动发现 🔦

如果不确定某个协议有哪些可用字段：

```bash
# 列出指定协议的所有可用字段
tshark -G protocols | grep -i http

# 列出所有带 "http" 的字段名和描述
tshark -G fields | grep -i "http.request"

# 交互式浏览字段（无 pcap 文件也可以）
tshark -G fields | grep -E "^(F|P)\t" | head -50
```

### 技巧 2：分步过滤法 🪜

面对复杂问题，不要试图写出一个"万能"过滤器，建议分步筛选：

```bash
# 步骤 1：粗筛——只看 HTTP 相关流量
tshark -r capture.pcapng -Y "http" -w /tmp/step1.pcapng

# 步骤 2：中筛——只看 POST 请求
tshark -r /tmp/step1.pcapng -Y "http.request.method == \"POST\"" -w /tmp/step2.pcapng

# 步骤 3：精筛——只提取感兴趣字段
tshark -r /tmp/step2.pcapng \
  -T fields -e ip.src -e http.request.uri -e http.host
```

### 技巧 3：使用 `-Y` 配合 `-w` 保存过滤结果 💾

```bash
# 将过滤后的数据包保存为新文件
tshark -r original.pcapng -Y "ip.src == 10.0.0.0/8" -w filtered.pcapng

# 后续可直接打开 filtered.pcapng 进行分析，节省大量时间
```

### 技巧 4：巧用统计参数 `-z` 📊

```bash
# 按协议层级统计
tshark -r capture.pcapng -Y "ip" -z io,phs

# 统计 HTTP 请求方法和状态码分布
tshark -r capture.pcapng -Y "http" -z http,stat

# 统计各 IP 会话通信量
tshark -r capture.pcapng -Y "tcp" -z conv,tcp
```

### 技巧 5：管道链式处理 ⛓️

```bash
# 组合多个 Tshark 调用 + 标准 Unix 工具
tshark -r capture.pcapng -Y "dns && dns.flags.response == 0" \
  -T fields -e dns.qry.name \
  | sed 's/\..$//' \       # 去掉末尾的点
  | tr '[:upper:]' '[:lower:]' \
  | sort | uniq -c | sort -rn | head -20  # Top 20 查询域名
```

### 技巧 6：使用帧编号精确跳转 🔢

```bash
# 先用过滤器找到感兴趣的包，获取帧编号
tshark -r capture.pcapng -Y "http.request.method == \"POST\"" \
  -T fields -e frame.number -e ip.src -e http.request.uri

# 然后通过帧范围精确回溯上下文
tshark -r capture.pcapng -Y "frame.number >= 1500 && frame.number <= 1550" \
  -V  # -V 输出详细信息
```

### 技巧 7：处理特殊字符的引号策略 💬

```bash
# Windows CMD 中：外层用双引号，内层正则用单引号
tshark -r capture.pcapng -Y "http.user_agent matches 'Chrome.*'"

# Linux/macOS Bash 中：外层用单引号，内层用双引号
tshark -r capture.pcapng -Y 'http.user_agent matches "Chrome.*"'

# 需要同时使用单引号和双引号时：替换单引号为 \x27
tshark -r capture.pcapng -Y 'http.request.uri matches "\x27"'
```

---

## 🛡️ 防御措施

### 1. 流量加密防御 🔐

Tshark 对加密流量的分析能力有限。作为防御方，你应该：

```bash
# 检查网络中是否存在未加密的敏感流量
tshark -r capture.pcapng \
  -Y "http.request.method == \"POST\" && http.request.uri contains \"login\"" \
  -T fields -e ip.src -e http.request.uri

# ➡️ 如果发现有明文的登录请求，应立即迁移到 HTTPS
```

**防御建议**：强制使用 TLS 1.3，禁用 HTTP 明文传输，部署 HSTS。

### 2. 异常流量基线 📏

建立正常流量的基线，快速发现异常：

```bash
# 统计每小时的 HTTP 请求数（建立正常基线）
tshark -r capture.pcapng \
  -Y 'http.request' \
  -T fields -e frame.time 2>/dev/null \
  | awk -F' ' '{print $2}' \
  | awk -F: '{print $1}' | sort | uniq -c > hourly_baseline.txt

# 统计每个源 IP 的 DNS 查询数（检测 DNS 隧道）
tshark -r capture.pcapng \
  -Y "dns.flags.response == 0" \
  -T fields -e ip.src | sort | uniq -c | sort -rn > dns_query_baseline.txt
```

### 3. 攻击模式特征库 🛡️

建立常见攻击的特征过滤器：

```bash
# ── SQL 注入检测 ──
tshark -r capture.pcapng \
  -Y 'http.request.uri matches "(\x27|union|select|drop|insert|--).*"' \
  -T fields -e ip.src -e http.request.uri > sql_injection_hits.txt

# ── 端口扫描检测 ──
tshark -r capture.pcapng \
  -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" \
  -T fields -e ip.src -e tcp.dstport \
  | awk '{print $1}' | sort | uniq -c | sort -rn > port_scan_hits.txt

# ── DNS 隧道检测（大域名查询） ──
tshark -r capture.pcapng \
  -Y "dns && dns.qry.name && len(dns.qry.name) > 60" \
  -T fields -e ip.src -e dns.qry.name > dns_tunnel_hits.txt
```

### 4. 监控自动化脚本 💻

```bash
#!/bin/bash
# 实时监控脚本：每 30 秒检查最新的抓包文件

PCAP_DIR="/data/captures"
ALERT_LOG="/var/log/tshark_alerts.log"

while true; do
  LATEST_PCAP=$(ls -t "$PCAP_DIR"/*.pcapng 2>/dev/null | head -1)
  
  if [ -n "$LATEST_PCAP" ]; then
    # 检查 SYN Flood
    SYN_COUNT=$(tshark -r "$LATEST_PCAP" \
      -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" 2>/dev/null | wc -l)
    
    if [ "$SYN_COUNT" -gt 1000 ]; then
      echo "[$(date)] SYN Flood detected: $SYN_COUNT SYN packets" >> "$ALERT_LOG"
    fi
    
    # 检查 DNS 大查询
    DNS_BIG=$(tshark -r "$LATEST_PCAP" \
      -Y "dns && dns.qry.name && len(dns.qry.name) > 60" 2>/dev/null | wc -l)
    
    if [ "$DNS_BIG" -gt 10 ]; then
      echo "[$(date)] Potential DNS Tunneling: $DNS_BIG large queries" >> "$ALERT_LOG"
    fi
  fi
  
  sleep 30
done
```

---

## 🔬 实战案例分析

### 案例 1：Linux 服务器被植入挖矿木马 🪙

**场景描述**：运维人员发现一台 Linux Web 服务器的 CPU 使用率持续 100%，但 top 命令中看不到高 CPU 进程（进程名被隐藏）。由于服务器未安装 GUI，只能通过命令行排查。

**分析步骤**：

```bash
# 第 1 步：在服务器上抓 2 分钟流量
sudo tshark -i eth0 -a duration:120 -w /tmp/investigation.pcapng

# 第 2 步：查看出站流量，寻找异常通信
# 排除正常的 Web 和 DNS 流量
tshark -r /tmp/investigation.pcapng \
  -Y "ip.dst != 10.0.0.0/8 && !(tcp.dstport in {80,443,53})" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport

# 第 3 步：发现服务器向 45.xxx.xxx.xxx:4444 发送持续连接
# 深入分析该连接的通信内容
tshark -r /tmp/investigation.pcapng \
  -Y "ip.addr == 45.xxx.xxx.xxx" \
  -T fields -e frame.time -e tcp.payload

# 第 4 步：提取该连接的全部数据包，导出为独立文件供后续分析
tshark -r /tmp/investigation.pcapng \
  -Y "ip.addr == 45.xxx.xxx.xxx && tcp.port == 4444" \
  -w /tmp/mining_traffic.pcapng

# 第 5 步：统计通信频率（怀疑是 C2 心跳）
tshark -r /tmp/mining_traffic.pcapng \
  -T fields -e frame.time_delta \
  | sort -n | uniq -c | sort -rn
```

**分析结论**：服务器与外部 IP 的 4444 端口维持周期性加密通信，配合 CPU 持续高位，判定为挖矿木马的矿池通信。Tshark 过滤器的价值在于：在无法安装其他诊断工具的受限环境中，快速完成流量侧摸底。

### 案例 2：内网 ARP 欺骗攻击检测 🕵️

**场景描述**：公司内网用户反映网页浏览被劫持，怀疑存在 ARP 欺骗攻击。

**分析步骤**：

```bash
# 第 1 步：筛选所有 ARP 包，查找异常
tshark -r arp_capture.pcapng -Y "arp.opcode == 2" \
  -T fields -e frame.time -e arp.src.hw_mac -e arp.src.proto_ipv4

# 第 2 步：检测免费 ARP（Gratuitous ARP）攻击
# 免费 ARP 特征：发送者 IP == 目标 IP
tshark -r arp_capture.pcapng \
  -Y "arp.src.proto_ipv4 == arp.dst.proto_ipv4 && arp.opcode == 1" \
  -T fields -e frame.time -e arp.src.hw_mac -e arp.src.proto_ipv4

# 第 3 步：检测 IP-MAC 映射冲突
# 同一个 IP 对应多个 MAC 地址 → 高度疑似欺骗
tshark -r arp_capture.pcapng \
  -Y "arp.opcode == 2" \
  -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac \
  | sort -u | awk '{ips[$1] = ips[$1] " " $2} END {for(ip in ips) print ip, ips[ip]}'
```

### 案例 3：Web 应用异常流量溯源 💻

**场景描述**：安全运营团队发现某 Web 应用接口出现大量异常请求，需要快速定位攻击来源和攻击类型。

**分析步骤**：

```bash
# 第 1 步：提取所有到目标 Web 服务器的请求（按 IP 统计）
tshark -r web_attack.pcapng \
  -Y "ip.dst == 10.0.0.100 && http.request" \
  -T fields -e ip.src | sort | uniq -c | sort -rn | head -20

# 第 2 步：识别高频请求的源 IP（可能是 DoS 攻击）
# 计算每个源 IP 在每分钟内的请求数
tshark -r web_attack.pcapng \
  -Y "ip.dst == 10.0.0.100 && http.request" \
  -T fields -e ip.src -e frame.time

# 第 3 步：检查可疑 IP 的请求模式
tshark -r web_attack.pcapng \
  -Y "ip.src == 192.168.99.99 && http.request" \
  -T fields -e frame.time -e http.request.method \
  -e http.request.uri -e http.user_agent

# 第 4 步：检测攻击载荷特征
# SQL 注入特征
tshark -r web_attack.pcapng \
  -Y 'http.request.uri matches "(select|union|drop|insert|--|%27|\\x27)"' \
  -T fields -e ip.src -e http.request.uri -e frame.time

# 路径遍历特征
tshark -r web_attack.pcapng \
  -Y 'http.request.uri matches "\\.\\./|\\.\\.\\\\" ' \
  -T fields -e ip.src -e http.request.uri
```

---

## 📝 课后练习

### 基础练习（100% 必做）

**练习 1：HTTP 基本过滤**
```
题目：从 http_sample.pcap 中提取所有 POST 请求的源 IP 和请求 URI，
     输出为 CSV 格式，包含表头。

要求：
- 输出文件：post_requests.csv
- 字段顺序：frame.number, ip.src, ip.dst, http.request.uri, http.host
- 分隔符：逗号
```

**练习 2：TCP 异常分析**
```
题目：分析 lab_capture.pcapng 中的 TCP 异常，
     统计重传包、RST 包的来源 IP Top 10。

提示：使用 tcp.analysis.retransmission 和 tcp.flags.reset
```

**练习 3：DNS 查询统计**
```
题目：统计所有 DNS A 记录查询的域名分布，
     输出每个域名的查询次数，从高到低排列（Top 20）。

提示：dns.qry.type == 1
```

### 进阶练习（挑战自己）

**练习 4：复杂条件过滤**
```
题目：查找来自 192.168.0.0/16 子网、在抓包开始后 5-30 秒内、
     目标端口为 80 或 443、且包含有效载荷（tcp.len > 0）的所有数据包。
     输出源 IP、目的 IP、目的端口和数据包长度。

要求：单条命令完成，使用逻辑运算符组合。
```

**练习 5：用户代理分析**
```
题目：从 HTTP 流量中识别出所有非浏览器 User-Agent 的请求
     （排除 Chrome、Firefox、Safari、Edge），
     输出源 IP 和 User-Agent 字符串。

提示：使用 contains 配合逻辑非
```

**练习 6：安全事件探测**
```
题目：编写一条 Tshark 过滤器，能够同时检测以下三种攻击特征：
     (1) URI 包含 "../" （目录穿越）
     (2) URI 包含 "union select" （SQL 注入）
     (3) URI 包含 "<script>" （XSS）

要求：使用 matches 正则匹配，一条命令完成三种检测。
```

### 综合项目

**项目：Tshark 自动化分析脚本**

```
题目：编写一个 Shell 脚本 analyze.sh，接受一个 pcap 文件路径作为参数，
     自动完成以下分析任务并输出报告：

(1) 文件基本信息：总包数、捕获时长、文件大小
(2) 协议分布统计（Top 5 协议）
(3) Top 10 通信 IP（按包数量排序）
(4) HTTP 请求方法统计（GET/POST/PUT/DELETE 各有多少）
(5) DNS 查询域名 Top 10
(6) TCP 异常统计（重传数、RST 数、SYN 数）
(7) 潜在安全风险检测（SQL 注入、XSS、路径穿越特征）

输出：将结果写入 analysis_report.txt
```

### 💡 练习参考答案

此处提供基础练习和进阶练习的参考命令，建议先独立思考完成后再来对照。

**练习 1 参考答案**：

```bash
tshark -r http_sample.pcap -Y "http.request.method == \"POST\"" \
  -T fields -E separator=, -E header=y \
  -e frame.number -e ip.src -e ip.dst \
  -e http.request.uri -e http.host > post_requests.csv
```

**练习 2 参考答案**：

```bash
# 统计重传的来源 IP
echo "=== 重传包来源分析 ==="
tshark -r lab_capture.pcapng -Y "tcp.analysis.retransmission" \
  -T fields -e ip.src | sort | uniq -c | sort -rn | head -10

# 统计 RST 的来源 IP
echo "=== RST 包来源分析 ==="
tshark -r lab_capture.pcapng -Y "tcp.flags.reset == 1" \
  -T fields -e ip.src | sort | uniq -c | sort -rn | head -10
```

**练习 3 参考答案**：

```bash
tshark -r lab_capture.pcapng \
  -Y "dns.qry.type == 1 && dns.flags.response == 0" \
  -T fields -e dns.qry.name \
  | sort | uniq -c | sort -rn | head -20
```

**练习 4 参考答案**：

```bash
tshark -r lab_capture.pcapng \
  -Y "ip.src == 192.168.0.0/16 && frame.time_relative >= 5.0 && frame.time_relative <= 30.0 && (tcp.dstport == 80 || tcp.dstport == 443) && tcp.len > 0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport -e frame.len
```

**练习 5 参考答案**：

```bash
tshark -r lab_capture.pcapng \
  -Y "http.user_agent && !(http.user_agent contains \"Chrome\") && !(http.user_agent contains \"Firefox\") && !(http.user_agent contains \"Safari\") && !(http.user_agent contains \"Edge\")" \
  -T fields -e ip.src -e http.user_agent
```

**练习 6 参考答案**：

```bash
tshark -r lab_capture.pcapng \
  -Y 'http.request.uri matches "(\\.\\./|union.*select|<script.*>)"' \
  -T fields -e ip.src -e http.request.uri -e http.host
```

---

## ❓ FAQ

### Q1：`-Y` 和 `-R` 有什么区别？应该用哪个？

**A**：`-R` 是旧版 Tshark（1.12.0 之前）的显示过滤器参数，`-Y` 是引入两阶段处理后的替代品。从 Wireshark 2.x 开始，**官方推荐使用 `-Y`**，因为它在两阶段处理模式下表现更好。`-R` 在较新版本中已被废弃，但仍保留兼容性。

```bash
# ✅ 推荐写法
tshark -r capture.pcapng -Y "http"

# ❌ 旧式写法（避免使用）
tshark -r capture.pcapng -R "http"
```

### Q2：为什么我的 Tshark 过滤结果为空，但 GUI 中明明有这个包？

**A**：可能原因及排查步骤：

1. **字段名拼写错误**：使用 `tshark -G fields | grep <关键词>` 确认正确的字段名
2. **引号问题**：在 Windows CMD 和 Linux Bash 中，引号的处理不同
   - Windows CMD：`-Y "http.host == \"example.com\""`
   - Linux Bash：`-Y 'http.host == "example.com"'`
3. **字段类型不匹配**：确保比较的值与字段类型一致（数字不加引号，字符串加引号）
4. **协议解析限制**：某些自定义协议可能未被 Wireshark 正确解析

### Q3：如何处理 10GB 以上的大 pcap 文件？

**A**：组合使用以下策略：

```bash
# 策略1：分批处理（每批 10000 个包）
tshark -r huge.pcapng -Y "http" -c 10000 -w part1.pcapng
tshark -r huge.pcapng -Y "http" -c 10000 -w part2.pcapng
# ... 重复

# 策略2：两阶段处理（先粗筛再精筛）
tshark -r huge.pcapng -Y "ip" -w ip_only.pcapng
tshark -r ip_only.pcapng -Y "http" -w http_only.pcapng

# 策略3：使用 editcap 预分割文件
editcap -c 50000 huge.pcapng output_chunk.pcapng
# 然后逐块用 Tshark 分析
```

### Q4：`contains` 和 `matches` 性能差异大吗？

**A**：有显著差异。`contains` 是简单的子串匹配（类似 C 语言中的 `strstr()`），性能好。`matches` 需要编译和运行 PCRE 正则引擎，性能开销大 5-10 倍。在大型 pcap 文件上，优先使用 `contains`，仅当确实需要正则能力时才使用 `matches`。

### Q5：如何获取 Tshark 支持的完整过滤字段列表？

**A**：

```bash
# 列出所有支持的字段（巨量输出，建议 grep 过滤）
tshark -G fields

# 查看特定协议的字段
tshark -G fields | grep "^F\thttp"

# 也可以查看 Wireshark 官方 Display Filter Reference
# https://www.wireshark.org/docs/dfref/
```

### Q6：GUI 中保存的过滤器配置能在 Tshark 中复用吗？

**A**：可以直接复制！Wireshark GUI 中的显示过滤器和 Tshark 的 `-Y` 参数使用完全相同的语法，你可以在 GUI 中调试好过滤器，确认正确后直接复制到 Tshark 命令中使用。

### Q7：如何在 Tshark 中查看过滤后的包的完整细节？

**A**：使用 `-V` 参数输出完整协议树详情，或使用 `-x` 输出十六进制和 ASCII dump：

```bash
# 查看完整协议树详情
tshark -r capture.pcapng -Y "http.request.method == \"POST\"" -V -c 3

# 查看包的十六进制 dump
tshark -r capture.pcapng -Y "tcp.flags.reset == 1" -x -c 5

# 结合两者：详情 + 原始字节
tshark -r capture.pcapng -Y "ip.src == 10.0.0.1" -V -x -c 1
```

### Q8：为什么使用 `matches` 时正则表达式总是报错？

**A**：常见原因有以下几点：

1. **PCRE 语法差异**：Wireshark 使用的是 PCRE 正则引擎，某些 Perl 特有的高级特性可能不支持
2. **转义字符层级**：在 Shell 中，反斜杠需要在引号中正确转义。比如 `\d` 在 Shell 中可能要写成 `\\d`
3. **大小写敏感**：默认大小写敏感。如需忽略大小写，使用 `(?i)` 前缀：`matches "(?i)admin"`
4. **锚点行为**：`matches` 默认不是完全匹配，`^` 和 `$` 用于首尾锚定

```bash
# 错误示例（Bash 中反斜杠转义不正确）
tshark -r capture.pcapng -Y 'http.host matches "\.com$"'

# 正确示例（在需要转义的地方使用双反斜杠）
tshark -r capture.pcapng -Y 'http.host matches "\\.com$"'
```

### Q9：Tshark 显示过滤器是否支持多文件输入？

**A**：不支持直接的多文件输入，但可以通过 Shell 循环处理：

```bash
# 方式一：Shell 循环逐个处理
for f in /data/pcaps/*.pcapng; do
    echo "=== $(basename $f) ==="
    tshark -r "$f" -Y "http.request.method == \"POST\"" -T fields -e ip.src
done

# 方式二：先用 mergecap 合并，再统一过滤
mergecap -w merged.pcapng /data/pcaps/*.pcapng
tshark -r merged.pcapng -Y "http.request.method == \"POST\"" -T fields -e ip.src
```

### Q10：在实战中如何快速定位数据泄露的流量出口？

**A**：以下是安全事件响应中快速定位数据泄露出口的标准 Tshark 操作流程：

```bash
# 第一步：查找出站流量 Top 10（按字节总量）
tshark -r incident.pcapng -Y "ip.src == 10.0.0.0/8 && ip.dst != 10.0.0.0/8" \
  -T fields -e ip.dst -e frame.len 2>/dev/null \
  | awk '{sum[$1] += $2} END {for(ip in sum) print sum[ip], ip}' \
  | sort -rn | head -10

# 第二步：检查非标准端口的 TCP 连接
tshark -r incident.pcapng -Y "ip.src == 10.0.0.0/8 && !(tcp.dstport in {80,443,22,53})" \
  -T fields -e ip.dst -e tcp.dstport -e frame.len \
  | sort | uniq -c | sort -rn | head -20

# 第三步：检查 DNS 异常查询（数据泄露常见手段）
tshark -r incident.pcapng -Y "dns && dns.qry.name && len(dns.qry.name) > 50" \
  -T fields -e ip.src -e ip.dst -e dns.qry.name

# 第四步：检查 HTTP POST 到未知目的地的请求
tshark -r incident.pcapng -Y "http.request.method == \"POST\"" \
  -T fields -e ip.src -e ip.dst -e http.host -e http.request.uri \
  -e http.content_length 2>/dev/null
```

---

## 🧪 常见错误与排查指南

### 错误 1：引号嵌套混乱

```
现象：tshark: "xxx" is not a valid display filter.

原因：在 Windows CMD 中，字符串值需要用转义引号表示。

修复：
  Windows CMD: -Y "http.host == \"\"example.com\"\""
  Linux Bash:  -Y 'http.host == "example.com"'
```

### 错误 2：字段名不存在

```
现象：tshark: "http.method" is not a valid field.

原因：字段名写错了，正确是 http.request.method。

排查：使用 tshark -G fields | grep -i "method" 查询正确字段名。
```

### 错误 3：数值比较用引号

```
现象：tshark -Y "tcp.port == \"80\"" 虽然不报错但可能行为异常。

原因：端口号是整数类型，不应加引号。

正确：tshark -Y "tcp.port == 80"
```

### 错误 4：contains 对大小写敏感

```
现象：contains "Chrome" 匹配不到 "chrome" 的 User-Agent。

修复：使用 upper() 或 lower() 函数统一大小写。
  -Y 'upper(http.user_agent) contains "CHROME"'
```

---

## 📊 总结与检查清单

### 核心知识点回顾

```
                         Tshark 显示过滤器核心体系
    ┌─────────────────────────────────────────────────────────┐
    │                                                         │
    │    ┌──────────┐    ┌──────────┐    ┌──────────┐         │
    │    │  -Y 核心  │    │  -T 输出  │    │  -z 统计  │         │
    │    │  过滤引擎  │◄───│  格式控制  │───►│  分析视图  │         │
    │    └────┬─────┘    └──────────┘    └──────────┘         │
    │         │                                                │
    │    ┌────┴─────────────────────────────────┐             │
    │    │        Wireshark Display Filter       │             │
    │    │  协议.字段 比较运算符 值               │             │
    │    │  ┌─────┬─────┬──────┬──────┬──────┐  │             │
    │    │  │HTTP  │ TCP │  IP  │ DNS  │ ETH  │  │             │
    │    │  │过滤  │过滤 │ 过滤 │过滤  │过滤  │  │             │
    │    │  └─────┴─────┴──────┴──────┴──────┘  │             │
    │    └──────────────────────────────────────┘             │
    │                                                         │
    │    ┌──────────────────────────────────────┐             │
    │    │  高级运算符                             │             │
    │    │  contains  |  matches  |  in  |  []   │             │
    │    │  && || !   |  比较运算 | 切片操作       │             │
    │    └──────────────────────────────────────┘             │
    │                                                         │
    └─────────────────────────────────────────────────────────┘
```

### ✅ 本章学习检查清单

在进入下一章之前，请逐一确认以下能力：

- [ ] 🔲 能清晰解释显示过滤器和捕获过滤器的区别
- [ ] 🔲 能熟练使用 `tshark -Y` 进行 HTTP 请求方法、状态码、请求头过滤
- [ ] 🔲 能通过 TCP 标志位过滤识别 SYN/RST/FIN 等特定状态的包
- [ ] 🔲 能根据 IP 子网、TTL、分片标志进行网络层过滤
- [ ] 🔲 能使用 DNS 字段过滤识别异常域名查询
- [ ] 🔲 能使用 `-T fields -e` 提取自定义字段并导出为 CSV
- [ ] 🔲 能正确使用 `&&`、`||`、`!` 构建复杂逻辑表达式
- [ ] 🔲 能区分 `contains` 和 `matches` 的适用场景
- [ ] 🔲 能使用正则表达式对 HTTP URI 和 DNS 域名进行模式匹配
- [ ] 🔲 能通过 MAC 地址和 VLAN ID 进行二层过滤
- [ ] 🔲 能使用绝对时间和相对时间进行时间范围过滤
- [ ] 🔲 能理解 GUI 和 CLI 过滤方式各自的优势场景
- [ ] 🔲 完成所有课后练习并理解每道题的思路

### 🔗 延伸阅读

| 资源 | 链接 |
|------|------|
| Wireshark Display Filter 官方参考 | https://www.wireshark.org/docs/dfref/ |
| Tshark 官方手册 | https://www.wireshark.org/docs/man-pages/tshark.html |
| Wireshark Display Filter 语法指南 | https://wiki.wireshark.org/DisplayFilters |
| Wireshark 示例捕获文件 | https://wiki.wireshark.org/SampleCaptures |
| PCRE 正则语法参考 | https://www.pcre.org/original/doc/html/pcrepattern.html |

### 下一步

> 🎉 恭喜完成第 13 章！你已经掌握了使用 Tshark 显示过滤器进行高效网络分析的核心能力。
>
> 在下一章中，我们将学习 **第 14 章：Tshark 统计与报告功能**，进一步将你的命令行分析能力提升到专业级水平。
>
> 📌 **记住**：显示过滤器是 Tshark 的核心能力，熟练掌握它意味着你可以在任何无 GUI 的环境中，像使用数据库查询语言一样精准地从海量网络数据中提取关键信息。

---

> **文档版本**：v1.0  
> **最后更新**：2024年 6月  
> **作者**：网络安全教学课件编写组  
> **许可协议**：仅供教育和学习使用
