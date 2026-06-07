# 第11章 Tshark 限制捕获大小 📏

> **课程系列**：Wireshark 网络分析入门指南  
> **章节编号**：第11章  
> **难度等级**：中级 🟡  
> **预计课时**：90 分钟（理论 30 分钟 + 实验 60 分钟）  
> **前置知识**：第6章 Tshark 基础命令行操作、第7章 捕获过滤器与显示过滤器

---

## 📋 目录

1. [学习目标](#1-学习目标)
2. [背景知识](#2-背景知识)
   - [2.1 为什么需要限制捕获大小](#21-为什么需要限制捕获大小)
   - [2.2 文件格式对比：pcap vs pcapng](#22-文件格式对比pcap-vs-pcapng)
   - [2.3 Ring Buffer 核心概念](#23-ring-buffer-核心概念)
3. [实验环境](#3-实验环境)
4. [实验步骤](#4-实验步骤)
   - [4.1 实验一：`-b filesize` —— 按文件大小切割](#41-实验一-b-filesize--按文件大小切割)
   - [4.2 实验二：`-b files` —— 多文件轮转策略](#42-实验二-b-files--多文件轮转策略)
   - [4.3 实验三：`-b duration` —— 按时间间隔切割](#43-实验三-b-duration--按时间间隔切割)
   - [4.4 实验四：`-a` 自动停止条件详解](#44-实验四-a-自动停止条件详解)
   - [4.5 实验五：Ring Buffer 综合实战](#45-实验五ring-buffer-综合实战)
   - [4.6 实验六：文件命名规则深度解析](#46-实验六文件命名规则深度解析)
5. [解题技巧与常见错误排查](#5-解题技巧与常见错误排查)
6. [防御措施与最佳实践](#6-防御措施与最佳实践)
7. [课后练习](#7-课后练习)
8. [常见问题 FAQ](#8-常见问题-faq)
9. [本章总结](#9-本章总结)
10. [检查清单](#10-检查清单)

---

## 1. 学习目标 🎯

完成本章学习后，你应当能够：

| 序号 | 目标 | 考核方式 |
|------|------|----------|
| 1 | **理解** 为什么需要在生产环境中限制 Tshark 捕获文件的大小 | 课堂问答 |
| 2 | **区分** pcap 与 pcapng 两种文件格式的特性与应用场景 | 选择题 |
| 3 | **掌握** `-b filesize` 参数按文件大小自动切割抓包文件 | 实操验证 |
| 4 | **掌握** `-b files` 参数设置最大文件数量实现轮转覆盖 | 实操验证 |
| 5 | **掌握** `-b duration` 参数按时间间隔自动切割 | 实操验证 |
| 6 | **掌握** `-a` 自动停止条件的全部用法及组合策略 | 实操验证 |
| 7 | **理解** Ring Buffer（环形缓冲区）的核心机制与内在工作原理 | 画图说明 |
| 8 | **配置** 一个完整的长时间运行抓包方案，兼顾容量与数据完整性 | 综合实验 |
| 9 | **应用** 自定义文件命名规则，使抓包文件易于管理 | 实操验证 |
| 10 | **排查** 常见的大小限制相关错误并给出解决方案 | 故障模拟 |

---

## 2. 背景知识 📚

### 2.1 为什么需要限制捕获大小

在实际网络分析工作中，无限制地捕获数据包是一种极其危险的操作。以下是几个典型的灾难场景：

#### 场景一：磁盘写满导致系统崩溃 💥

```bash
# 危险操作！永远不要在生产环境这样做！
tshark -i eth0 -w capture.pcap
```

在高流量网络（如数据中心 10Gbps 链路）上，如果不加任何限制，几分钟内就可能产生数 GB 的抓包文件。当磁盘空间被写满后，不仅抓包停止，还可能导致以下连锁反应：

- 操作系统无法写入日志文件
- 数据库因无法写入而崩溃
- 其他依赖磁盘 I/O 的服务全部中断
- SSH 远程管理因无法创建临时文件而无法登录

#### 场景二：单个文件过大导致分析困难 📁

Wireshark GUI 在加载超大文件时会出现以下问题：
- **内存耗尽**：Wireshark 需要将文件的索引结构加载到内存中
- **加载时间过长**：一个 10GB 的 pcap 文件可能需要 5-10 分钟才能打开
- **搜索性能下降**：每次使用过滤器都需要扫描更多数据
- **分析效率降低**：难以定位特定时间段的数据包

| 文件大小 | 加载时间（SSD） | 加载时间（HDD） | 内存占用 | 可用性 |
|----------|-----------------|-----------------|----------|--------|
| 100 MB   | ~2 秒           | ~5 秒           | ~200 MB  | ✅ 流畅 |
| 500 MB   | ~8 秒           | ~25 秒          | ~800 MB  | ✅ 可用 |
| 1 GB     | ~20 秒          | ~60 秒          | ~1.5 GB  | ⚠️ 尚可 |
| 5 GB     | ~2 分钟         | ~6 分钟         | ~6 GB    | ❌ 卡顿 |
| 10 GB    | ~5 分钟         | ~15 分钟        | ~10 GB   | ❌ 几乎不可用 |

#### 场景三：长期监控需要自动轮转 🔄

在以下长期监控场景中，必须使用文件轮转：

- **7×24 小时安全监控**：持续捕获入侵检测数据
- **网络性能基线采集**：连续一周采集流量数据
- **偶发问题排查**：可能需要抓包数天才能捕获到故障时刻
- **合规审计要求**：某些行业要求保留特定时间段的网络流量记录

#### 场景四：分布式抓包的存储管理 🌐

在大规模分布式抓包环境中，多个抓包节点同时工作，如果不做大小限制：

```
节点数 × 流量速率 × 时间 = 存储需求

10 个节点 × 100 MB/分钟 × 60 分钟 × 24 小时 = 14.4 TB/天
```

这显然是不可持续的。通过合理的限制策略，可以将存储需求控制在可预测的范围内。

---

### 2.2 文件格式对比：pcap vs pcapng

理解文件格式是正确使用 Tshark 大小限制功能的基础。

#### pcap 格式（传统格式）

pcap（Packet Capture）是最早的抓包文件格式，由 tcpdump 项目引入。

**文件结构**：

```
┌─────────────────────────────────┐
│       Global Header (24 bytes)  │
├─────────────────────────────────┤
│  Packet Header (16 bytes)       │  ← 每条数据包
│  Packet Data   (variable)       │
├─────────────────────────────────┤
│  Packet Header (16 bytes)       │
│  Packet Data   (variable)       │
├─────────────────────────────────┤
│            ...                  │
└─────────────────────────────────┘
```

**pcap 全局头部结构**：

| 字段 | 大小 | 说明 |
|------|------|------|
| Magic Number | 4 bytes | 0xa1b2c3d4（大端）或 0xd4c3b2a1（小端） |
| Version Major | 2 bytes | 主版本号（2） |
| Version Minor | 2 bytes | 次版本号（4） |
| Timezone | 4 bytes | 时区偏移（通常为 0） |
| Sigfigs | 4 bytes | 时间戳精度 |
| Snaplen | 4 bytes | 快照长度（最大捕获字节数） |
| Link Type | 4 bytes | 链路层类型（1=以太网） |

**pcap 的局限性**：
- ❌ 不支持多接口信息（一个文件只能是一种链路层类型）
- ❌ 不支持存储注释和元数据
- ❌ 时间戳精度仅为微秒级
- ❌ 最大文件大小 4GB（32 位限制）
- ❌ 不支持丢包统计信息

#### pcapng 格式（新一代格式）

pcapng（PCAP Next Generation）是 Wireshark 的默认格式，解决了 pcap 的诸多限制。

**文件结构（Section Header Block）**：

```
┌──────────────────────────────────────────────────┐
│         Section Header Block (SHB)               │
│  - Byte Order Magic                              │
│  - Version (1.0)                                 │
│  - Section Length (支持 > 4GB)                   │
│  - Options (注释、OS 信息、应用程序信息)           │
├──────────────────────────────────────────────────┤
│         Interface Description Block (IDB)         │  ← 可多个
│  - Link Type                                     │
│  - SnapLen                                       │
│  - Interface Name ("eth0")                       │
│  - Options (接口描述、MAC 地址、速度等)            │
├──────────────────────────────────────────────────┤
│         Enhanced Packet Block (EPB)               │
│  - Interface ID                                  │  ← 关联到 IDB
│  - Timestamp (纳秒精度)                           │
│  - Captured Length                               │
│  - Original Length                               │
│  - Packet Data                                   │
│  - Options (丢包计数、注释、哈希值)                │
├──────────────────────────────────────────────────┤
│         Enhanced Packet Block (EPB)               │
│  - ...                                           │
├──────────────────────────────────────────────────┤
│         Name Resolution Block (NRB)               │  ← 可选
│  - DNS 解析记录                                  │
└──────────────────────────────────────────────────┘
```

**pcapng 的优势**：

| 特性 | pcap | pcapng |
|------|------|--------|
| 多接口支持 | ❌ 不支持 | ✅ 支持 |
| 文件大小上限 | 4 GB（32位） | 理论上无限制（64位） |
| 时间戳精度 | 微秒 | 纳秒 |
| 注释/元数据 | ❌ 不支持 | ✅ 支持 |
| 数据包注释 | ❌ 不支持 | ✅ 每条数据包可加注释 |
| 丢包统计 | ❌ 不支持 | ✅ 每条数据包可记录 |
| 名称解析 | ❌ 不支持 | ✅ 内嵌 DNS 解析 |
| 加密/解密 | ❌ 不支持 | ✅ 支持保存解密密钥 |
| 压缩 | ❌ 不支持 | ✅ 支持块级压缩（实验性） |

#### 在 Tshark 中选择格式

```bash
# 使用传统 pcap 格式（兼容性优先）
tshark -i eth0 -F pcap -w capture.pcap

# 使用默认 pcapng 格式（推荐）
tshark -i eth0 -w capture.pcapng
# 或等价写法
tshark -i eth0 -F pcapng -w capture.pcapng

# 查看支持的输出格式
tshark -F
```

> ⚠️ **重要提示**：当使用 Ring Buffer 或多文件功能时，强烈建议使用 pcapng 格式，因为它能保存更多元数据，便于后续分析定位问题。

---

### 2.3 Ring Buffer 核心概念

Ring Buffer（环形缓冲区）是 Tshark 多文件捕获功能的核心机制。理解它的工作原理对于正确配置长时间的抓包任务至关重要。

#### 什么是 Ring Buffer？

Ring Buffer 是一种固定容量的循环数据结构。当缓冲区写满后，新的数据会从最旧的位置开始覆盖写入。

在 Tshark 的上下文中：

```
初始状态（files=5, filesize=1000KB）：
┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐
│ 空槽0 │ │ 空槽1 │ │ 空槽2 │ │ 空槽3 │ │ 空槽4 │
└──────┘ └──────┘ └──────┘ └──────┘ └──────┘

写入文件 1 → 文件 2 → 文件 3 → 文件 4 → 文件 5：
┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐
│ file_0 │ │ file_1 │ │ file_2 │ │ file_3 │ │ file_4 │
│ (写满)  │ │ (写满)  │ │ (写满)  │ │ (写满)  │ │ (写满)  │
└────────┘ └────────┘ └────────┘ └────────┘ └────────┘

文件 6：覆盖最旧的文件 0（环形覆盖）：
┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐
│ file_0 │ │ file_1 │ │ file_2 │ │ file_3 │ │ file_4 │
│ (覆盖!) │ │ (写满)  │ │ (写满)  │ │ (写满)  │ │ (写满)  │
└────────┘ └────────┘ └────────┘ └────────┘ └────────┘
         ↑ 最旧                       ↑ 最新
```

#### Ring Buffer 的关键参数

```
┌─────────────────────────────────────────────────────────┐
│                    Ring Buffer 参数                       │
├──────────────┬──────────────────────────────────────────┤
│ -b files:N   │ 环形缓冲区大小（最多保留 N 个文件）         │
│ -b filesize:X│ 单个文件大小阈值（触发文件轮转）            │
│ -b duration:X│ 时间间隔阈值（触发文件轮转）               │
│ -a filesize:X│ 总捕获大小自动停止条件                     │
│ -a files:N   │ 总文件数量自动停止条件                     │
│ -a duration:X│ 总时长自动停止条件                         │
└──────────────┴──────────────────────────────────────────┘
```

#### Ring Buffer 与数据安全

Ring Buffer 的一个关键特性是**旧数据会被自动覆盖**。这意味着：

- ✅ **优势**：确保磁盘不会写满，永远只占用固定大小的空间
- ⚠️ **风险**：如果不及时拷贝，重要数据可能会永久丢失
- 💡 **最佳实践**：配合外部监控脚本，在文件轮转时将已完成文件自动备份到远程存储

---

## 3. 实验环境 🖥️

### 3.1 软件要求

| 组件 | 最低版本 | 推荐版本 | 说明 |
|------|----------|----------|------|
| Tshark | 3.0.0 | 4.0.0+ | Wireshark 命令行版本 |
| Wireshark | 3.0.0 | 4.0.0+ | GUI 版本（用于查看结果） |
| 操作系统 | Windows 10 / Linux kernel 4.x / macOS 10.15 | - | - |
| 磁盘空间 | 2 GB 可用 | 10 GB 可用 | 用于存储实验抓包文件 |
| Python 3 | 3.6+ | 3.10+ | 用于生成测试流量（可选） |

### 3.2 环境准备

在开始实验之前，请完成以下准备工作：

#### Step 1: 验证 Tshark 安装

```bash
# 检查 Tshark 是否安装及版本
tshark --version

# 预期输出示例：
# TShark (Wireshark) 4.0.6 (Git v4.0.6 packaged as 4.0.6-1)
```

#### Step 2: 列出可用网络接口

```bash
# Windows
tshark -D

# Linux/macOS
tshark -D
```

请记录下你将要使用的接口编号或名称，例如 `eth0`、`Wi-Fi`、`1` 等。

> 🧪 **实验建议**：如果无法在实际网络接口上抓包，可以使用 Wireshark 自带的示例文件或使用 `dumpcap` 在回环接口上生成测试流量。

#### Step 3: 创建实验工作目录

```bash
# Windows (PowerShell)
mkdir C:\labs\tshark_limit_size
cd C:\labs\tshark_limit_size

# Linux/macOS
mkdir -p ~/labs/tshark_limit_size
cd ~/labs/tshark_limit_size
```

#### Step 4: 生成测试流量脚本（可选）

如果你没有足够的真实网络流量进行测试，可以创建一个简单的 Python 脚本来生成 UDP 流量：

```python
# generate_traffic.py
import socket
import time
import sys

def generate_udp_traffic(target_ip, target_port, duration_seconds, packet_size=1024):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    data = b'X' * packet_size
    
    start_time = time.time()
    packets_sent = 0
    
    while time.time() - start_time < duration_seconds:
        sock.sendto(data, (target_ip, target_port))
        packets_sent += 1
        time.sleep(0.001)  # 约 1000 packets/sec ≈ 1 MB/sec
    
    sock.close()
    print(f"发送完成: {packets_sent} 个数据包")

if __name__ == "__main__":
    generate_udp_traffic("127.0.0.1", 9999, int(sys.argv[1]) if len(sys.argv) > 1 else 30)
```

```bash
# 运行流量生成器（30 秒）
python generate_traffic.py 30
```

> ⚠️ **注意**：生成本地回环流量需要 Tshark 监听回环接口。在 Windows 上回环接口为 `\Device\NPF_Loopback`，在 Linux 上为 `lo`。

---

## 4. 实验步骤 🔬

### 4.1 实验一：`-b filesize` —— 按文件大小切割

#### 实验目标

掌握使用 `-b filesize` 参数按文件大小自动切割抓包文件。

#### 核心语法

```bash
tshark -i <接口> -b filesize:<大小> -w <输出文件名>
```

大小单位支持：

| 单位 | 含义 | 示例 |
|------|------|------|
| `kilobytes` / `kB` | 千字节（1000 字节） | `filesize:1000` |
| `kibibytes` / `KiB` | 千字节（1024 字节） | `filesize:1024` |
| `megabytes` / `MB` | 兆字节（1,000,000 字节） | `filesize:1000` → 1 MB |
| `mebibytes` / `MiB` | 兆字节（1,048,576 字节） | `filesize:1024` → 1 MiB |
| `gigabytes` / `GB` | 吉字节 | `filesize:1000` → 1 GB |

> 📝 **Tshark 4.0 起**，单位区分更精细。如果不指定单位，默认数字单位为 kilobytes（1000 字节）。

#### Step 1: 基础单文件大小限制

按 1 MB 切割文件（在当前工作目录执行）：

```bash
# 抓包，每个文件达到约 1 MB 时自动切换
tshark -i eth0 -b filesize:1024 -w capture.pcapng

# 如果你不知道接口名称，使用 -D 查看：
# tshark -D

# 在 Windows 上使用接口编号（例如第 1 个接口）：
# tshark -i 1 -b filesize:1024 -w capture.pcapng
```

**预期行为**：
- 第 1 个文件：`capture_00001_20250607143000.pcapng`
- 当文件大小接近 1024 KB 时，自动创建第 2 个文件
- 第 2 个文件：`capture_00002_20250607143115.pcapng`
- 以此类推...

> ⚠️ **注意事项**：Tshark 会在**数据包写入后**检查文件大小。如果当前数据包写入前文件小于阈值、写入后大于阈值，则此数据包会留在当前文件中，下一个数据包才开始写入新文件。因此实际文件大小可能略大于设定值。

#### Step 2: 观察文件生成过程

在另一个终端窗口实时监控文件变化：

```bash
# Linux/macOS
watch -n 2 'ls -lh capture_*.pcapng'

# Windows PowerShell
while ($true) { Get-ChildItem capture_*.pcapng | Select-Object Name, Length; Start-Sleep -Seconds 2 }
```

#### Step 3: 精确控制文件大小——使用 KiB/MiB/GiB

```bash
# 精确控制：每个文件 10 MiB（10 × 1024 × 1024 = 10,485,760 字节）
tshark -i eth0 -b filesize:10240 -w precise_capture.pcapng

# 使用 KiB 单位（等价写法）
tshark -i eth0 -b filesize:10240KiB -w precise_capture.pcapng

# 使用 MiB 单位（更直观）
tshark -i eth0 -b filesize:10MiB -w precise_capture.pcapng
```

#### Step 4: 验证文件大小

```bash
# 检查生成的文件大小
ls -lh capture_*.pcapng

# 预期输出示例：
# -rw-r--r-- 1 user user 1.0M Jun  7 14:30 capture_00001_20250607143000.pcapng
# -rw-r--r-- 1 user user 1.0M Jun  7 14:31 capture_00002_20250607143115.pcapng
# -rw-r--r-- 1 user user 856K Jun  7 14:32 capture_00003_20250607143220.pcapng  ← 最后一个文件可能未满
```

#### 实验结果记录表

| 参数 | 设定值 | 实际文件大小 | 生成文件数 | 说明 |
|------|--------|-------------|-----------|------|
| `filesize:1024` | 1 MB | ~1.0 MB | __ | 文件大小略大于设定值 |
| `filesize:10240` | 10 MB | ~10.0 MB | __ | 按预期工作 |
| `filesize:1MiB` | 1 MiB | ~1.0 MiB | __ | 精确二进制单位 |

---

### 4.2 实验二：`-b files` —— 多文件轮转策略

#### 实验目标

掌握 `-b files` 参数限制最大文件数量，实现 Ring Buffer（环形缓冲区）轮转。

#### 核心语法

```bash
tshark -i <接口> -b filesize:<大小> -b files:<数量> -w <输出文件名>
```

此处的 `-b files:` 就像给 Ring Buffer 设定容量上限。

#### Step 1: 基础多文件轮转（保留最近的 N 个文件）

```bash
# 创建最多 5 个文件，每个约 1 MB，总空间约 5 MB
tshark -i eth0 -b filesize:1024 -b files:5 -w ring_capture.pcapng
```

**运行逻辑图解**：

```
时间线 ────────────────────────────────────────────────►

文件1写满 ──► 文件2写满 ──► 文件3写满 ──► 文件4写满 ──► 文件5写满
(保留)        (保留)        (保留)        (保留)        (保留)

文件6开始写入 ──► 删除文件1，创建新文件1' ──► 文件1'写满
(缓冲区已满!)    (覆盖最旧文件)               (5个文件保持)

文件7开始写入 ──► 删除文件2，创建新文件2' ──► ...
(覆盖最旧文件)
```

#### Step 2: 观察 Ring Buffer 覆盖行为

在长时间抓包过程中，查看文件列表的变化：

```bash
# 实时查看文件列表（Linux/macOS）
watch -n 2 'ls -lt ring_capture_*.pcapng | head -10'

# 实时查看文件列表（Windows PowerShell）
while ($true) { Get-ChildItem ring_capture_*.pcapng | Sort-Object LastWriteTime -Descending | Select-Object -First 10 Name, Length, LastWriteTime; Start-Sleep -Seconds 2; Write-Host "---" }
```

你会观察到：
1. 文件数量始终 ≤ 5 个
2. 旧文件被删除，新文件被创建
3. 文件名中的序号会循环复用（在 Tshark 4.0+ 中）

#### Step 3: 不同缓冲区大小的对比实验

分别运行以下命令并观察差异：

```bash
# 方案 A：小缓冲（2 个文件 × 1 MB = 2 MB 缓存）
tshark -i eth0 -b filesize:1024 -b files:2 -w small_ring.pcapng

# 方案 B：中缓冲（10 个文件 × 1 MB = 10 MB 缓存）
tshark -i eth0 -b filesize:1024 -b files:10 -w medium_ring.pcapng

# 方案 C：大缓冲（100 个文件 × 10 MB = 1 GB 缓存）
tshark -i eth0 -b filesize:10240 -b files:100 -w large_ring.pcapng
```

| 方案 | 文件数 | 单文件大小 | 总占用 | 适用场景 |
|------|--------|-----------|--------|----------|
| 小缓冲 | 2 | 1 MB | 2 MB | 内存极其有限、仅需最近几秒数据 |
| 中缓冲 | 10 | 1 MB | 10 MB | 一般调试、短期问题排查 |
| 大缓冲 | 100 | 10 MB | 1 GB | 长期监控、偶发故障捕获 |

#### Step 4: 验证 Ring Buffer 不会写满磁盘

```bash
# 长期运行测试（运行 5 分钟后检查磁盘使用）
tshark -i eth0 -b filesize:1024 -b files:5 -w verify_ring.pcapng &
TSHARK_PID=$!

# 等待 5 分钟
sleep 300

# 检查磁盘使用
du -sh verify_ring_*.pcapng

# 停止抓包
kill $TSHARK_PID
```

**预期结果**：总磁盘使用量始终 ≤ 5 MB（5 个文件 × 1 MB）。

---

### 4.3 实验三：`-b duration` —— 按时间间隔切割

#### 实验目标

掌握使用 `-b duration` 参数按时间间隔自动切割抓包文件。

#### 核心语法

```bash
tshark -i <接口> -b duration:<秒数> -w <输出文件名>
```

> 📝 **注意**：`-b duration` 的值单位是**秒**，不是分钟或小时。

#### Step 1: 基础按时间切割

```bash
# 每 60 秒（1 分钟）自动切换一个新文件
tshark -i eth0 -b duration:60 -w time_based.pcapng
```

#### Step 2: 常用时间间隔配置

```bash
# 每 30 秒一个文件（适合短期密集抓包）
tshark -i eth0 -b duration:30 -w dense_30s.pcapng

# 每 5 分钟一个文件（适合一般监控）
tshark -i eth0 -b duration:300 -w interval_5min.pcapng

# 每 10 分钟一个文件（适合流量平稳的环境）
tshark -i eth0 -b duration:600 -w interval_10min.pcapng

# 每 1 小时一个文件（适合长期监控）
tshark -i eth0 -b duration:3600 -w hourly.pcapng
```

#### Step 3: 时间与大小双条件结合

**条件逻辑**：二者是 **OR（或）** 关系——只要满足任一条件，就触发文件切换。

```bash
# 每 5 分钟 OR 文件达到 50 MB 时切换（以先到者为准）
tshark -i eth0 -b duration:300 -b filesize:51200 -w time_or_size.pcapng
```

```
时间线 ──────────────────────────────────────────────────►

条件 1：duration:300（每 5 分钟切换）
条件 2：filesize:51200（满 50 MB 切换）

低流量场景：     |── 5 分钟 ──|── 5 分钟 ──|── 5 分钟 ──|
                 切换         切换         切换
                 (时间触发)

高流量场景：   |── 25 MB ──|── 50 MB ──|── 30 MB ──|── 50 MB ──|
               时间触发(早)  大小触发     时间触发     大小触发
```

#### Step 4: 完整的三条件轮转

```bash
# 时间 + 大小 + 文件数量：三者结合
tshark -i eth0 \
  -b duration:300 \
  -b filesize:10240 \
  -b files:20 \
  -w full_ring.pcapng
```

组合效果：
- 每 5 分钟 OR 每 10 MB 切换文件
- 最多保留 20 个文件
- 总占用 ≤ 20 × 10 MB = 200 MB

#### 实验数据记录

| 时间间隔 | 实际文件数 | 平均文件大小 | 时间偏差 | 说明 |
|----------|-----------|-------------|---------|------|
| 30 秒 | __ | __ | __ | |
| 60 秒 | __ | __ | __ | |
| 300 秒 | __ | __ | __ | |
| 3600 秒 | __ | __ | __ | |

---

### 4.4 实验四：`-a` 自动停止条件详解

#### 实验目标

全面掌握 `-a`（autostop）参数的各类自动停止条件。

#### 核心概念

`-a` 和 `-b` 虽然都有 `filesize` 和 `duration` 子参数，但含义完全不同：

| 参数 | 含义 | 触发行为 |
|------|------|----------|
| `-b filesize:X` | 单个文件达到 X 大小 | **切换**到下一个文件继续抓包 |
| `-a filesize:X` | 总捕获量达到 X | **停止**抓包 |
| `-b duration:X` | 单个文件持续 X 秒 | **切换**到下一个文件继续抓包 |
| `-a duration:X` | 总持续时间 X 秒 | **停止**抓包 |

> 🔑 **关键记忆点**：`-b` = **b**uffer 轮转（继续），`-a` = **a**utostop 自动停止

#### `-a` 参数完整列表

```bash
tshark -i eth0 -a help  # 查看所有支持的自动停止条件
```

| 条件 | 语法 | 说明 | 示例 |
|------|------|------|------|
| 持续时间 | `-a duration:秒数` | 抓包 N 秒后停止 | `-a duration:3600` |
| 文件大小 | `-a filesize:KB数` | 总大小达到后停止 | `-a filesize:1024000` |
| 文件数量 | `-a files:数量` | 创建 N 个文件后停止 | `-a files:100` |
| 数据包数量 | `-a packets:数量` | 捕获 N 个数据包后停止 | `-a packets:10000` |

#### Step 1: `-a duration` —— 按总时长停止

```bash
# 抓包 60 秒后自动停止
tshark -i eth0 -a duration:60 -w auto_stop_duration.pcapng

# 验证：命令应该在约 60 秒后自动退出
echo "开始时间: $(date)"
tshark -i eth0 -a duration:30 -w test_30s.pcapng
echo "结束时间: $(date)"
```

#### Step 2: `-a filesize` —— 按总捕获大小停止

```bash
# 总捕获量达到 50 MB 后自动停止
tshark -i eth0 -a filesize:51200 -w auto_stop_size.pcapng

# 检查最终文件总大小
ls -lh auto_stop_size*.pcapng
```

> ⚠️ **注意**：`-a filesize` 计算的是**所有输出文件的总和**，而不仅是单个文件。

#### Step 3: `-a files` —— 按总文件数停止

```bash
# 生成 5 个文件后自动停止
tshark -i eth0 \
  -b filesize:1024 \
  -a files:5 \
  -w auto_stop_files.pcapng

# 验证文件数量
ls auto_stop_files_*.pcapng | wc -l
# 应为 5
```

#### Step 4: `-a packets` —— 按数据包数量停止

```bash
# 捕获 1000 个数据包后自动停止
tshark -i eth0 -a packets:1000 -w auto_stop_packets.pcapng

# 验证数据包数量
tshark -r auto_stop_packets.pcapng -q -z io,stat,0
```

#### Step 5: 多条件组合——OR 关系

与 `-b` 一样，多个 `-a` 条件是 **OR（或）** 关系：

```bash
# 60 秒 OR 捕获 10000 个包 OR 总大小 100 MB 后停止（以先到者为准）
tshark -i eth0 \
  -a duration:60 \
  -a packets:10000 \
  -a filesize:102400 \
  -w multi_stop.pcapng
```

以最先达到的条件为准停止抓包。

#### Step 6: `-a` 与 `-b` 联合使用

```bash
# 每 10 MB 切一个文件，总共最多抓 50 MB（即最多 5 个文件）后停止
tshark -i eth0 \
  -b filesize:10240 \
  -a filesize:51200 \
  -w combine_test.pcapng

# 每 5 分钟切文件，最多抓 20 个文件后停止
tshark -i eth0 \
  -b duration:300 \
  -a files:20 \
  -w combine_time_files.pcapng

# 每 30 秒切文件，持续抓包 10 分钟后停止
tshark -i eth0 \
  -b duration:30 \
  -a duration:600 \
  -w combine_time_duration.pcapng
```

---

### 4.5 实验五：Ring Buffer 综合实战

#### 实验目标

综合运用本章所有参数，设计并执行一个生产级别的长时间抓包方案。

#### 场景设定

你是一名安全运维工程师，需要在公司核心交换机镜像端口上部署一个长期流量采集方案。要求如下：

1. **数据保留窗口**：至少保留最近 2 小时的流量数据
2. **磁盘限制**：总磁盘占用不得超过 500 MB
3. **分析便利性**：单个文件不超过 25 MB，便于快速加载分析
4. **时间定位**：每个文件最长 10 分钟，便于按时间定位事件
5. **自动管理**：无需人工干预，自动轮转旧文件

#### 方案设计

```
已知条件：
- 平均流量速率：约 1 MB/分钟（根据实际环境可能不同）
- 磁盘配额：500 MB

计算过程：
- 单个文件最大 25 MB，约可存储 25 分钟的数据
- 但考虑到时间定位，每 10 分钟（600 秒）切一次
- 10 分钟 × 1 MB/分钟 = 10 MB/文件（小于 25 MB 上限）
- 2 小时 = 120 分钟 ÷ 10 分钟 = 12 个文件
- 12 个文件 × 10 MB = 120 MB（远在 500 MB 配额内）

优化方案：
- filesize:25600（25 MB 上限，防止突发流量）
- duration:600（10 分钟）
- files:12（保留最近 2 小时 = 12 × 10 分钟）
- 实际最大占用：12 × 25 MB = 300 MB（安全余量 200 MB）
```

#### Step 1: 部署生产级抓包方案

```bash
# 完整的生产级 Ring Buffer 配置
tshark -i eth0 \
  -b duration:600 \
  -b filesize:25600 \
  -b files:12 \
  -w /var/captures/prod_ring.pcapng \
  -F pcapng \
  -q
```

参数说明：

| 参数 | 值 | 说明 |
|------|-----|------|
| `-i eth0` | 接口名 | 根据实际环境替换 |
| `-b duration:600` | 600 秒 = 10 分钟 | 每个文件最长持续 10 分钟 |
| `-b filesize:25600` | 25,600 KB = 25 MB | 单个文件上限 25 MB |
| `-b files:12` | 12 个文件 | Ring Buffer 容量 12 个槽位 |
| `-w /var/captures/prod_ring.pcapng` | 输出路径 | 基础文件名 |
| `-F pcapng` | pcapng 格式 | 推荐格式 |
| `-q` | 安静模式 | 减少控制台输出 |

#### Step 2: 验证运行状态

```bash
# 检查进程是否正常运行
ps aux | grep tshark

# 检查文件生成情况
ls -lh /var/captures/prod_ring_*.pcapng

# 持续监控文件变化
watch -n 10 'ls -lht /var/captures/prod_ring_*.pcapng | head -15'

# 检查磁盘使用
du -sh /var/captures/
```

#### Step 3: 添加自动备份脚本

由于 Ring Buffer 会覆盖旧数据，在重要场景下应配合备份：

```bash
#!/bin/bash
# backup_captures.sh —— 自动备份已完成的抓包文件

WATCH_DIR="/var/captures"
BACKUP_DIR="/backup/captures/$(date +%Y%m%d)"
PROCESSED_DIR="/var/captures/processed"

mkdir -p "$BACKUP_DIR" "$PROCESSED_DIR"

# 使用 inotifywait 监听文件关闭事件（文件完成写入）
inotifywait -m -e close_write --format '%f' "$WATCH_DIR" | while read FILENAME
do
    if [[ "$FILENAME" == prod_ring_*.pcapng ]]; then
        # 等待文件不再变化（避免复制正在写入的文件）
        sleep 2
        
        FILEPATH="$WATCH_DIR/$FILENAME"
        if [ -f "$FILEPATH" ]; then
            echo "[$(date)] 备份: $FILENAME"
            cp "$FILEPATH" "$BACKUP_DIR/"
        fi
    fi
done
```

> 🐧 **注意**：`inotifywait` 需要安装 `inotify-tools` 包。Debian/Ubuntu 上运行 `sudo apt install inotify-tools`。

#### Step 4: 模拟高压环境测试

```bash
# 使用 Python 生成高压流量（在另一终端执行）
python3 -c "
import socket, time
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
data = b'STRESS_TEST' * 1400  # 约 15 KB 每包
for i in range(100000):
    sock.sendto(data, ('127.0.0.1', 9999))
    time.sleep(0.001)
print('高压测试完成')
"
```

同时运行抓包命令，观察文件切换是否符合预期。

#### Step 5: 分析 Ring Buffer 覆盖模式

在 Tshark 4.0 及以上版本中，监控 Ring Buffer 的覆盖日志：

```bash
# 使用 --log-level 查看详细日志（Tshark 4.0+）
tshark -i eth0 \
  -b duration:60 \
  -b filesize:1024 \
  -b files:3 \
  -w debug_ring.pcapng \
  --log-level debug \
  2>&1 | grep -i "ring\|buffer\|file\|rotate\|switch" | tee ring_debug.log
```

观察日志中的关键事件：
- `"Switching to next file"` — 文件切换
- `"Removing old file"` — 删除旧文件
- `"Ring buffer full"` — 环形缓冲区写满

---

### 4.6 实验六：文件命名规则深度解析

#### 实验目标

理解并掌握 Tshark 自动生成文件名的规则，学会通过文件名快速定位数据。

#### 默认命名规则

当使用 `-b` 参数启用多文件时，Tshark 会自动为每个文件生成带序号和时间戳的文件名。

**命名格式**：

```
<基础文件名>_<序号>_<时间戳>.<扩展名>
```

例如，基础文件名为 `capture.pcapng` 时：
- 第 1 个文件：`capture_00001_20250607143000.pcapng`
- 第 2 个文件：`capture_00002_20250607143100.pcapng`
- 第 15 个文件：`capture_00015_20250607145000.pcapng`

**各部分含义**：

```
capture_00015_20250607145000.pcapng
│       │     │                    │
│       │     │                    └── 扩展名（文件格式）
│       │     └── 创建时间戳（YYYYMMDDHHmmss）
│       └── 序号（5 位数字，左侧补零）
└── 基础文件名
```

#### 手动指定输出文件完全控制

在某些场景下，你可能需要完全控制输出文件名。Tshark 不直接支持自定义模板，但可以通过以下方式绕行：

**方法一：使用 `-o` 覆盖输出文件名（高级用法）**

Tshark 4.0+ 支持通过输出选项来控制一些命名行为：

```bash
# 查看当前输出相关的配置选项
tshark -G currentprefs | grep -i "capture.output"
```

**方法二：使用外部脚本包装**

```bash
#!/bin/bash
# managed_capture.sh - 带自定义命名规则的抓包包装脚本

PREFIX="prod"
NODE="node01"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_DIR="/var/captures/${PREFIX}_${NODE}_${TIMESTAMP}"

mkdir -p "$OUTPUT_DIR"

tshark -i eth0 \
  -b duration:3600 \
  -b files:24 \
  -w "${OUTPUT_DIR}/${PREFIX}_${NODE}" \
  -F pcapng \
  -q &

echo "抓包已启动，PID: $!"
echo "输出目录: $OUTPUT_DIR"
```

**方法三：后处理重命名**

```bash
# 抓包结束后按时间顺序批量重命名
ls capture_*.pcapng | sort | awk -F'[_.]' '{printf "mv %s hour_%s.pcapng\n", $0, substr($3,9,6)}' | sh

# 示例：
# capture_00001_20250607143000.pcapng → hour_143000.pcapng
```

#### Ring Buffer 序号循环规则

在 Ring Buffer 模式下，当文件数量达到 `-b files:N` 的限制时：

**Tshark 4.0+ 行为**：序号继续递增，物理删除旧文件
```
文件 1, 2, 3, 4, 5 生成后（files=5）
文件 6 生成 → 删除文件 1，文件名为 capture_00006_...
文件 7 生成 → 删除文件 2，文件名为 capture_00007_...
```

**早期版本行为**：序号可能从头循环
```
文件 1, 2, 3, 4, 5 生成后
文件 6 生成 → 覆盖文件 1
```

> ✅ 建议始终使用 **Tshark 4.0+**，以获得更好的 Ring Buffer 行为。

#### 通过文件名快速定位事件

```bash
# 假设于 14:35:22 发生可疑事件，找到包含该时间段的文件：
ls capture_*.pcapng | while read f; do
    FILE_TIME=$(echo $f | grep -oP '\d{14}')
    echo "文件: $f → 创建于: $(echo $FILE_TIME | sed 's/\(....\)\(..\)\(..\)\(..\)\(..\)\(..\)/\1-\2-\3 \4:\5:\6/')"
done

# 快速找到 14:30 ~ 14:40 之间的文件
ls capture_*.pcapng | grep -E '20250607(143|144)'
```

---

## 5. 解题技巧与常见错误排查 🔧

### 5.1 常见错误及解决方案

#### 错误 1：文件不切换

**现象**：设置了 `-b filesize:1024`，但文件一直不切换。

**原因分析**：
- 文件大小未到阈值
- 流量太小，长时间未达到设定大小
- 对 `filesize` 的单位理解错误

**解决方案**：
```bash
# 排查步骤
# 1. 检查当前文件大小
ls -lh capture_*.pcapng

# 2. 确认流量是否产生（查看实时数据包数）
tshark -i eth0 -c 100

# 3. 使用更小的 filesize 测试（如 100 KB）
tshark -i eth0 -b filesize:100 -w test_small.pcapng

# 4. 同时添加 duration 作为备用切换条件
tshark -i eth0 -b filesize:1024 -b duration:60 -w test_combo.pcapng
```

#### 错误 2："Ring buffer requested, but no maximum file count, size, or duration given"

**现象**：
```
tshark: Ring buffer requested, but no maximum file count, size, or duration given.
```

**原因**：只使用了 `-b` 但未提供子参数。

**错误命令**：
```bash
tshark -i eth0 -b -w capture.pcapng  # ❌ 缺少 files/filesize/duration
```

**正确命令**：
```bash
tshark -i eth0 -b filesize:1024 -w capture.pcapng  # ✅
tshark -i eth0 -b duration:300 -w capture.pcapng    # ✅
tshark -i eth0 -b files:10 -w capture.pcapng        # ✅
```

#### 错误 3：权限不足

**现象**：
```
tshark: The capture session could not be initiated on interface 'eth0' 
(You don't have permission to capture on that interface).
```

**Linux 解决方案**：
```bash
# 方法 1：使用 sudo
sudo tshark -i eth0 -b filesize:1024 -w capture.pcapng

# 方法 2：将用户加入 wireshark 组
sudo usermod -a -G wireshark $USER
# 重新登录后生效

# 方法 3：使用 dumpcap（Wireshark 专用抓包工具）
sudo dumpcap -i eth0 -b filesize:1024 -w capture.pcapng
```

**Windows 解决方案**：
- 以管理员身份运行命令提示符或 PowerShell
- 安装 Npcap 时选择 "Support raw 802.11 traffic"

#### 错误 4：磁盘空间不足

**现象**：
```
tshark: The file to which the capture would be saved ("capture_00003_...") 
could not be opened: No space left on device.
```

**排查与解决**：
```bash
# 检查磁盘空间
df -h

# 检查是否被 Ring Buffer 以外的方式写满
du -sh /var/captures/*

# 紧急处理：使用更严格的限制重新启动
tshark -i eth0 -b filesize:1024 -b files:3 -a duration:600 -w emergency.pcapng
```

#### 错误 5：文件名冲突

**现象**：看到类似 `capture_00001_20250607_00001_20250607...` 的异常文件名。

**原因**：基础文件名中包含了时间戳占位符或数字后缀。

**解决**：
```bash
# ❌ 错误：基础文件名中含数字
tshark -i eth0 -b filesize:1024 -w capture_001.pcapng
# 生成: capture_001_00001_20250607.pcapng（混淆）

# ✅ 正确：基础文件名不含数字后缀
tshark -i eth0 -b filesize:1024 -w capture.pcapng
# 生成: capture_00001_20250607.pcapng（清晰）
```

### 5.2 参数组合速查表

```bash
# ┌─────────────────────────────────────────────────────────┐
# │              常用参数组合速查表                           │
# ├─────────────────────────────────┬───────────────────────┤
# │ 场景                            │ 命令模板               │
# ├─────────────────────────────────┼───────────────────────┤
# │ 按大小切，不限数量                │ -b filesize:10240     │
# │ 按大小切，最多 N 个文件           │ -b filesize:10240 -b files:N │
# │ 按时间切，不限数量                │ -b duration:300       │
# │ 按时间切，最多 N 个文件           │ -b duration:300 -b files:N │
# │ 大小和时间双重条件                │ -b filesize:X -b duration:Y │
# │ 三项全齐（生产推荐）              │ -b filesize:X -b duration:Y -b files:N │
# │ 固定时长后停止                    │ -a duration:3600      │
# │ 固定大小后停止                    │ -a filesize:102400    │
# │ 固定文件数后停止                  │ -a files:100          │
# │ 固定包数后停止                    │ -a packets:100000     │
# │ 多条件停止                        │ -a duration:X -a filesize:Y │
# │ 轮转 + 自动停止                   │ -b filesize:X -b files:N -a duration:Y │
# └─────────────────────────────────┴───────────────────────┘
```

### 5.3 快速诊断脚本

```bash
#!/bin/bash
# diagnose_capture.sh —— 快速诊断抓包状态

echo "====== Tshark 抓包诊断 ======"
echo ""

echo "[1] 运行中的 Tshark 进程："
ps aux | grep -E '[t]shark|[d]umpcap' | head -5
echo ""

echo "[2] 最近生成的抓包文件（按时间排序，最新 10 个）："
find /var/captures -name "*.pcapng" -o -name "*.pcap" 2>/dev/null | \
  xargs ls -lt 2>/dev/null | head -10
echo ""

echo "[3] 抓包目录磁盘使用："
du -sh /var/captures/ 2>/dev/null
echo ""

echo "[4] 磁盘剩余空间："
df -h /var/captures/ 2>/dev/null | tail -1
echo ""

echo "[5] 最近文件变化（inotify，5 秒观察）："
inotifywait -t 5 -r /var/captures/ 2>/dev/null || echo "  inotify-tools 未安装"
echo ""

echo "====== 诊断完成 ======"
```

---

## 6. 防御措施与最佳实践 🛡️

### 6.1 生产环境部署清单

在生产环境中部署 Tshark 长期抓包任务时，请遵循以下清单：

#### ✅ 部署前检查

- [ ] 评估网络流量速率（Mbps / pps），计算预计存储需求
- [ ] 确认磁盘配额充足（至少保留 30% 余量）
- [ ] 规划 Ring Buffer 参数（`filesize`、`duration`、`files`）
- [ ] 确定文件格式（推荐 pcapng）
- [ ] 规划文件输出目录（建议使用专用分区或磁盘）
- [ ] 确认抓包权限（sudo 或 wireshark 组）
- [ ] 设计文件命名规则便于后续查找
- [ ] 准备备份策略（如需长期保留数据）

#### ✅ 生产推荐配置模板

```bash
#!/bin/bash
# production_capture.sh —— 生产级 Tshark 抓包启动脚本

set -euo pipefail

# ========== 配置区 ==========
INTERFACE="eth0"                    # 抓包接口
OUTPUT_DIR="/data/captures"         # 输出目录
FILE_PREFIX="prod"                  # 文件前缀
FILE_SIZE_KB=25600                  # 单文件最大 25 MB
FILE_DURATION_SEC=600               # 单文件最长 10 分钟
MAX_FILES=48                        # 最多保留 48 个文件（8 小时）
CAPTURE_FORMAT="pcapng"             # 文件格式
SNAPLEN=65535                       # 快照长度（默认 = 完整包）
AUTOSTOP_DURATION=0                 # 0 = 不自动停止，> 0 = N 秒后停止
# =============================

# 创建输出目录
mkdir -p "$OUTPUT_DIR"

# 构建命令
TSHARK_CMD=(
    tshark
    -i "$INTERFACE"
    -w "${OUTPUT_DIR}/${FILE_PREFIX}.pcapng"
    -F "$CAPTURE_FORMAT"
    -b "filesize:${FILE_SIZE_KB}"
    -b "duration:${FILE_DURATION_SEC}"
    -b "files:${MAX_FILES}"
    -s "$SNAPLEN"
    -q
)

# 可选：添加自动停止条件
if [ "$AUTOSTOP_DURATION" -gt 0 ]; then
    TSHARK_CMD+=(-a "duration:${AUTOSTOP_DURATION}")
fi

# 记录启动日志
echo "[$(date)] 启动抓包: ${TSHARK_CMD[*]}" >> "${OUTPUT_DIR}/capture.log"

# 启动抓包
"${TSHARK_CMD[@]}" &

TSHARK_PID=$!
echo "[$(date)] Tshark PID: $TSHARK_PID" >> "${OUTPUT_DIR}/capture.log"

# 保存 PID 以便后续管理
echo "$TSHARK_PID" > "${OUTPUT_DIR}/tshark.pid"

echo "抓包已启动："
echo "  PID: $TSHARK_PID"
echo "  输出目录: $OUTPUT_DIR"
echo "  参数: 单文件 ${FILE_SIZE_KB}KB / ${FILE_DURATION_SEC}秒 / 保留 ${MAX_FILES} 个文件"
```

### 6.2 监控脚本

```bash
#!/bin/bash
# monitor_capture.sh —— 持续监控抓包健康状态

PID_FILE="/data/captures/tshark.pid"
ALERT_THRESHOLD_PCT=80  # 磁盘使用超过 80% 告警

while true; do
    # 检查进程是否存活
    if [ -f "$PID_FILE" ]; then
        PID=$(cat "$PID_FILE")
        if ! kill -0 "$PID" 2>/dev/null; then
            echo "[ALERT] Tshark 进程已停止！"
            # 可在此添加告警逻辑（发送邮件/企业微信等）
        fi
    fi
    
    # 检查磁盘使用率
    DISK_USAGE=$(df /data/captures/ | tail -1 | awk '{print $5}' | tr -d '%')
    if [ "$DISK_USAGE" -gt "$ALERT_THRESHOLD_PCT" ]; then
        echo "[ALERT] 磁盘使用率: ${DISK_USAGE}%"
    fi
    
    # 报告当前文件状态
    FILE_COUNT=$(find /data/captures/ -name "*.pcapng" | wc -l)
    DIR_SIZE=$(du -sh /data/captures/ | awk '{print $1}')
    echo "[$(date)] 状态: 文件数=$FILE_COUNT, 目录大小=$DIR_SIZE, 磁盘=${DISK_USAGE}%"
    
    sleep 60
done
```

### 6.3 安全注意事项

| 风险 | 缓解措施 |
|------|----------|
| 捕获敏感数据（密码、Token） | 使用 `tshark -i eth0 -f "not port 22 and not port 443"` 过滤敏感端口 |
| 磁盘写满导致系统崩溃 | **始终使用** `-b files:N` 限制最大文件数 |
| 进程意外退出 | 使用 systemd/upstart 守护进程，配置自动重启 |
| 旧数据被覆盖丢失 | 配置 inotify 脚本自动备份已完成文件 |
| 权限提升攻击 | 以专用低权限用户运行 Tshark，仅授予抓包所需的最小权限 |
| 日志注入 | 确保输出目录和日志文件权限正确设置（如 `chmod 750`） |

### 6.4 使用 Systemd 守护（Linux）

```ini
# /etc/systemd/system/tshark-capture.service
[Unit]
Description=Tshark Network Capture Service
After=network.target
Wants=network.target

[Service]
Type=simple
User=capture
Group=capture
ExecStart=/usr/local/bin/production_capture.sh
ExecStop=/bin/kill -SIGTERM $MAINPID
Restart=always
RestartSec=10
StandardOutput=append:/var/log/tshark-capture.log
StandardError=append:/var/log/tshark-capture.log

# 安全加固
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/data/captures

[Install]
WantedBy=multi-user.target
```

```bash
# 启用服务
sudo systemctl daemon-reload
sudo systemctl enable tshark-capture
sudo systemctl start tshark-capture
sudo systemctl status tshark-capture
```

---

## 7. 课后练习 📝

### 练习一：基础概念（选择题）

1. `-b filesize:1024` 中的 `1024` 默认单位是什么？
   - A. 字节 (Bytes)
   - B. 千字节 (Kilobytes, 1000 bytes)
   - C. 千字节 (Kibibytes, 1024 bytes)
   - D. 兆字节 (Megabytes)

2. 关于 `-b` 和 `-a` 的说法，以下哪项是正确的？
   - A. `-b filesize` 和 `-a filesize` 含义完全相同
   - B. `-b` 控制文件轮转，`-a` 控制自动停止
   - C. `-a` 可以用于文件轮转
   - D. `-b` 和 `-a` 不能同时使用

3. Ring Buffer 覆盖策略会优先覆盖哪个文件？
   - A. 最新的文件
   - B. 最旧的文件
   - C. 最大的文件
   - D. 最小的文件

<details>
<summary>答案（点击展开）</summary>

1. **B** —— 默认单位为 kilobytes（1000 字节）。如需 1024 字节，请使用 `KiB` 或 `kibibytes`。
2. **B** —— `-b` = buffer 轮转（继续抓包），`-a` = autostop 自动停止。
3. **B** —— Ring Buffer 覆盖最旧的文件，保持缓冲区大小恒定。

</details>

### 练习二：参数组合（实操题）

**题目**：设计一个抓包方案，要求满足以下条件：
- 在接口 `eth0` 上抓包
- 单个文件不超过 20 MB
- 每个文件最长不超过 15 分钟
- 最多保留 30 个文件
- 输出到 `/home/student/capture_lab/` 目录
- 使用 pcapng 格式
- 文件前缀为 `lab_exercise`
- 持续 2 小时后自动停止

请写出完整的 Tshark 命令，并在实验环境中验证。

<details>
<summary>参考答案</summary>

```bash
mkdir -p /home/student/capture_lab
cd /home/student/capture_lab

tshark -i eth0 \
  -b filesize:20480 \
  -b duration:900 \
  -b files:30 \
  -a duration:7200 \
  -F pcapng \
  -w lab_exercise.pcapng
```

验证方法：
```bash
# 1. 检查文件数量
ls lab_exercise_*.pcapng | wc -l

# 2. 检查单文件大小
ls -lh lab_exercise_*.pcapng

# 3. 检查组总大小
du -sh .
```

</details>

### 练习三：故障排查（场景题）

**场景**：某学员在 Windows 系统上执行了以下命令，但发现抓包文件只有一个，且非常大（2 GB）：

```bash
tshark -i 1 -b filesize:102400 -b files:10 -w C:\captures\test.pcapng
```

请分析可能的原因，并给出修正方案。

<details>
<summary>分析思路</summary>

**可能原因**：
1. **接口流量过大**：如果接口流量超过 100 MB/s，`filesize:102400`（100 MB）的文件可能在几秒内写满，切换后的新文件快速覆盖，最终只留下 10 个文件
2. **Tshark 版本问题**：旧版本 Tshark 在 Ring Buffer 模式下可能有 Bug
3. **权限问题**：Tshark 可能无法删除旧文件（Windows 文件锁定），导致不进行轮转

**修正方案**：
```bash
# 1. 以管理员身份运行
# 2. 减小 filesize，增加 files 数量
tshark -i 1 -b filesize:10240 -b files:50 -w C:\captures\test.pcapng

# 3. 检查 Tshark 版本
tshark --version
# 如果版本 < 4.0，建议升级

# 4. 确认输出目录权限
icacls C:\captures

# 5. 添加 duration 作为备用切换条件
tshark -i 1 -b filesize:10240 -b duration:60 -b files:50 -w C:\captures\test.pcapng
```

</details>

### 练习四：综合方案设计（设计题）

**题目**：你负责一家中型企业的网络监控系统。环境参数如下：

- 核心交换机镜像端口流量：约 50 Mbps
- 需要实时抓包分析异常流量
- 磁盘配额：5 GB
- 要求至少保留最近 4 小时的数据
- 希望按小时切分文件，便于按时间段分析
- 单个文件不超过 200 MB

请设计完整的抓包方案，包含：
1. 参数计算过程
2. 最终命令
3. 配套监控脚本

<details>
<summary>参考方案</summary>

**1. 参数计算**：

```
流量速率：50 Mbps ÷ 8 = 6.25 MB/s
每小时流量：6.25 × 3600 = 22,500 MB = 22.5 GB
每文件限制 200 MB：每小时需 22,500 ÷ 200 ≈ 113 个文件

❌ 如果每小时生成 113 个文件，4 小时需要 452 个文件
❌ 452 × 200 MB = 90.4 GB，远超 5 GB 配额！

重新计算：
5 GB ÷ 4 小时 = 1.25 GB/小时
实际可用的单个文件大小：1.25 GB ÷ 每小时文件数

采用小批量采样策略：
- filesize: 50,000 KB (50 MB) / 文件
- duration: 600 秒 (10 分钟) / 文件
- 每小时产生 6 个文件 × 50 MB = 300 MB/小时
- 4 小时 = 1,200 MB = 1.17 GB ✅ 在 5 GB 配额内
- files: 24 个文件（4 小时 × 6 文件/小时）
```

**2. 最终命令**：

```bash
tshark -i eth0 \
  -b duration:600 \
  -b filesize:51200 \
  -b files:24 \
  -F pcapng \
  -w /data/monitor/enterprise_capture.pcapng \
  -q
```

**3. 配套监控脚本**：

```bash
#!/bin/bash
# enterprise_monitor.sh

CAPTURE_DIR="/data/monitor"
ALERT_EMAIL="admin@company.com"

# 检查抓包进程
check_process() {
    if ! pgrep -f "tshark.*enterprise_capture" > /dev/null; then
        echo "[CRITICAL] 抓包进程已停止！" | \
            mail -s "抓包告警" "$ALERT_EMAIL"
    fi
}

# 报告统计
report_stats() {
    FILE_COUNT=$(find "$CAPTURE_DIR" -name "enterprise_capture_*.pcapng" | wc -l)
    TOTAL_SIZE=$(du -sh "$CAPTURE_DIR" | awk '{print $1}')
    echo "$(date): 文件数=$FILE_COUNT, 总大小=$TOTAL_SIZE"
}

while true; do
    check_process
    report_stats
    sleep 300  # 每 5 分钟检查一次
done
```

</details>

---

## 8. 常见问题 FAQ ❓

### Q1: `-b filesize` 不使用 `-b files` 会怎样？

**A**: 如果不指定 `-b files:N`，Tshark 会**无限制地创建新文件**，直到磁盘空间耗尽或达到 `-a` 自动停止条件。因此**强烈建议**始终配合 `-b files:N` 使用。

```bash
# ⚠️ 危险：无限制创建文件
tshark -i eth0 -b filesize:1024 -w dangerous.pcapng

# ✅ 安全：限制最多 10 个文件
tshark -i eth0 -b filesize:1024 -b files:10 -w safe.pcapng
```

### Q2: 文件实际大小为什么略大于设定值？

**A**: Tshark 在数据包写入后检查文件大小。如果某个数据包写入前文件未达阈值、写入后超过阈值，这个数据包仍会留在当前文件中。因此实际文件大小可能比设定值多一个数据包的大小。

```bash
# 示例：设定 filesize:10240（10 MB）
# 文件当前 9.8 MB → 写入 500 KB 数据包 → 文件 10.3 MB → 触发切换
# 最终文件大小：10.3 MB（略大于 10 MB）
```

### Q3: 能否在抓包过程中动态修改 Ring Buffer 参数？

**A**: 不能。Tshark 运行后无法动态修改参数。如果确实需要调整，必须先停止当前进程，然后使用新参数重新启动。

### Q4: Tshark 的 Ring Buffer 与 Wireshark GUI 的 Ring Buffer 有何区别？

**A**: 核心机制完全相同（都是基于 libpcap/WinPcap/Npcap）。主要区别在于：
- **Tshark**：命令行配置，适合服务器/无人值守环境
- **Wireshark GUI**：图形界面配置，适合临时调试和交互式使用

两者生成的 pcapng 文件完全兼容，可以相互打开。

### Q5: `-b duration` 的时间是从何时开始计算的？

**A**: 从**每个文件开始写入的时刻**开始计算，而不是从 Tshark 启动时刻。每个文件有独立的计时器。

```bash
# 例：duration:300（5 分钟）
# 文件 1：14:30:00 开始 → 14:35:00 切换
# 文件 2：14:35:00 开始 → 14:40:00 切换
# （每个文件独立计时）
```

### Q6: 多个 `-b` 条件是 AND 还是 OR 关系？

**A**: **OR（或）关系**。只要满足任何一个条件，就触发文件切换。

### Q7: 抓包中途异常退出（如断电），文件会损坏吗？

**A**: pcapng 格式具有更好的容错性。如果使用 pcapng：
- 大部分已写入数据可恢复
- 可以使用 `capinfos` 检查文件完整性：

```bash
# 检查 pcapng 文件
capinfos -M capture.pcapng

# 检查所有文件
for f in capture_*.pcapng; do
    echo "=== $f ==="
    capinfos "$f" | grep -E "File name|Number of packets|File size|Data size"
done
```

### Q8: 如何查看正在写入的当前文件？

**A**:
```bash
# 方法 1：查看最后修改的文件
ls -lt /data/captures/*.pcapng | head -1

# 方法 2：使用 lsof 查看 Tshark 打开的文件描述符
lsof -p $(pgrep tshark) | grep pcapng

# 方法 3：查看文件是否有持续的写入操作
stat /data/captures/capture_*.pcapng | grep -E "File:|Modify:"
```

### Q9: 如何限制只捕获特定大小的数据包（Snaplen）？

**A**: 使用 `-s`（snapshot length / snaplen）参数：

```bash
# 只捕获每个数据包的前 96 字节（通常包含所有协议头）
tshark -i eth0 -s 96 -w headers_only.pcapng

# 默认 snaplen = 65535（262144 in Tshark 4.0+），即完整数据包
# 减小 snaplen 可以显著降低文件大小
tshark -i eth0 -s 128 -b filesize:1024 -b files:10 -w small_snaplen.pcapng
```

> ⚠️ **注意**：减小 snaplen 会丢失数据包负载内容。仅当你只关心协议头信息时使用。

### Q10: Ring Buffer 和 logrotate 有什么区别？

**A**: 关键区别在于**管理层次不同**：

| 特性 | Tshark Ring Buffer | logrotate |
|------|-------------------|-----------|
| 管理层次 | 应用层（Tshark 内置） | 系统层（外部工具） |
| 触发方式 | 实时（数据写入时） | 定时（cron 触发） |
| 文件覆盖 | 自动覆盖旧文件 | 通常压缩+保留 |
| 对运行中进程的影响 | 无（内置机制） | 需发送信号通知重载 |
| 适用场景 | 需要严格控制磁盘使用 | 定期归档管理 |

---

## 9. 本章总结 📌

### 核心知识回顾

```
┌─────────────────────────────────────────────────────────────────┐
│                    第11章 核心知识体系                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  限制捕获大小的两种策略：                                          │
│                                                                 │
│   ① -b (ring buffer)             ② -a (autostop)               │
│   ┌─────────────────────┐       ┌─────────────────────┐        │
│   │ 控制文件轮转行为      │       │ 控制自动停止条件      │        │
│   │ · filesize → 按大小  │       │ · duration → 按时长  │        │
│   │ · duration → 按时长  │       │ · filesize → 按大小  │        │
│   │ · files    → 文件数  │       │ · files    → 按文件数│        │
│   │                      │       │ · packets  → 按包数  │        │
│   │ 内部 OR 关系          │       │ 内部 OR 关系          │        │
│   │ 切换 → 继续抓包       │       │ 满足 → 停止抓包       │        │
│   └─────────────────────┘       └─────────────────────┘        │
│                                                                 │
│  Ring Buffer 工作原理：                                          │
│   ┌──────────────────────────────────────────────────┐         │
│   │ 固定 N 个槽位 → 循环写入 → 覆盖最旧数据            │         │
│   │ 总磁盘占用 ≤ N × 单文件最大大小（可预测）           │         │
│   │ 适合长期无人值守抓包                                │         │
│   └──────────────────────────────────────────────────┘         │
│                                                                 │
│  文件格式选择：                                                   │
│   pcap  → 兼容性好，上限 4GB，功能有限                            │
│   pcapng → 推荐使用，纳秒精度、多接口、注释、无大小上限            │
│                                                                 │
│  黄金法则：                                                        │
│   永远不要在生产环境不加限制地抓包！                                │
│   始终使用 -b files:N 配合 -b filesize:X 或 -b duration:Y        │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### 本章关键命令速记

```bash
# 🔑 记住这些，应对 90% 的抓包场景

# 1️⃣ 临时调试（10 分钟自动停止，不限制文件）
tshark -i eth0 -a duration:600 -w debug.pcapng

# 2️⃣ 按大小轮转（50 MB/文件，最多 5 个）
tshark -i eth0 -b filesize:51200 -b files:5 -w capture.pcapng

# 3️⃣ 按时长轮转（10 分钟/文件，最多 24 个 = 4 小时）
tshark -i eth0 -b duration:600 -b files:24 -w capture.pcapng

# 4️⃣ 综合方案（大小 + 时长 + 文件数 + 自动停止）
tshark -i eth0 \
  -b filesize:25600 -b duration:600 -b files:12 \
  -a duration:3600 \
  -w production.pcapng
```

### 下一步学习建议

- **第12章**：Tshark 显示过滤器高级用法
- **第13章**：Tshark 统计功能与报表生成
- **第14章**：自动化抓包脚本编写
- **实战项目**：搭建一套完整的 7×24 小时网络监控系统

---

## 10. 检查清单 ✅

在完成本章学习后，请逐项自查：

### 理论知识

- [ ] 能够解释为什么需要限制抓包文件大小（至少 3 个原因）
- [ ] 能够区分 pcap 和 pcapng 格式的至少 5 个差异点
- [ ] 能够画出 Ring Buffer 的工作流程图
- [ ] 理解 `-b` 和 `-a` 的本质区别
- [ ] 理解多个 `-b` 条件之间是 OR 关系
- [ ] 理解多个 `-a` 条件之间是 OR 关系
- [ ] 知道 `-b filesize` 的默认单位是 kilobytes
- [ ] 知道 `-b duration` 的单位是秒

### 动手能力

- [ ] 成功执行按文件大小切割的抓包命令
- [ ] 成功执行按时长切割的抓包命令
- [ ] 成功配置并验证 Ring Buffer 的覆盖行为
- [ ] 成功使用 `-a duration` 控制抓包自动停止
- [ ] 成功使用 `-a filesize` 控制总大小自动停止
- [ ] 成功组合使用 `-b` 和 `-a` 参数
- [ ] 能够通过文件名快速定位特定时间段的抓包文件
- [ ] 能够排查文件不切换的常见问题

### 综合应用

- [ ] 能够根据实际需求计算合理的 Ring Buffer 参数
- [ ] 能够编写简单的监控脚本来守护抓包进程
- [ ] 能够为给定的业务场景设计完整的抓包方案
- [ ] 理解生产环境中抓包的权限和安全考量
- [ ] 能够写出一个生产级别的抓包启动脚本

---

> 📧 **反馈与建议**：如果你在学习过程中遇到任何问题或有改进建议，请通过企业学习平台提交反馈。你的意见对我们持续改进课件非常重要！

> 📅 **最后更新**：2025 年 6 月 7 日 | **版本**：v1.0 | **作者**：网络安全教学课件编写组
