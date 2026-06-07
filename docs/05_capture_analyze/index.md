# 第05章：使用 Wireshark 捕获和分析网络流量

> **课程系列**：Wireshark 网络分析入门指南  
> **章节编号**：第05章  
> **建议学时**：4 学时（理论 1 学时 + 实验 3 学时）  
> **难度等级**：⭐⭐⭐ 中级  
> **前置知识**：已完成第 01-04 章学习，理解 TCP/IP 协议栈基础

---

## 📋 目录

1. [🎯 学习目标](#-学习目标)
2. [📚 背景知识](#-背景知识)
3. [🧪 实验环境](#-实验环境)
4. [🔬 实验步骤](#-实验步骤)
5. [💡 解题技巧](#-解题技巧)
6. [🛡️ 防御措施](#️-防御措施)
7. [📝 课后练习](#-课后练习)
8. [❓ FAQ 常见问题](#-faq-常见问题)
9. [📊 总结与检查清单](#-总结与检查清单)

---

## 🎯 学习目标

完成本章学习后，你将能够：

| 编号 | 能力目标 | 掌握程度 |
|------|----------|----------|
| L01 | 理解混杂模式与捕获引擎的工作原理 | 理解原理 |
| L02 | 熟练配置 Wireshark 捕获选项并启动/停止抓包 | 熟练操作 |
| L03 | 掌握数据包文件的保存、导出与管理方法 | 熟练操作 |
| L04 | 独立完成 TCP 三次握手过程分析 | 独立分析 |
| L05 | 独立完成 HTTP 请求与响应全流程分析 | 独立分析 |
| L06 | 独立完成 DNS 查询与响应分析 | 独立分析 |
| L07 | 独立完成 ARP 请求与应答分析 | 独立分析 |
| L08 | 能够识别常见网络问题并给出诊断建议 | 综合应用 |
| L09 | 了解流量分析中的安全防护措施 | 理解原理 |

---

## 📚 背景知识

### 2.1 什么是网络数据包捕获？

网络数据包捕获（Packet Capture，简称 PCAP）是指将流经网络接口的所有数据帧完整地"抓取"下来并保存为可分析格式的过程。这是网络故障排查、安全分析和协议学习的基础技术。

在正常的网络通信中，网卡只会接收和处理目标 MAC 地址与自己匹配的数据帧，以及广播帧。这种工作模式称为**非混杂模式（Non-Promiscuous Mode）**。而要在 Wireshark 中捕获流经网卡的"所有"流量，就必须理解下面两个关键概念。

### 2.2 🔍 混杂模式（Promiscuous Mode）

**定义**：混杂模式是网卡的一种特殊工作模式。开启后，网卡会接收所有经过它的数据帧，无论目标 MAC 地址是否与自身匹配。

**工作对比表**：

```
┌─────────────────┬──────────────────────┬──────────────────────┐
│     特性        │    非混杂模式         │     混杂模式          │
├─────────────────┼──────────────────────┼──────────────────────┤
│ 接收目标匹配帧  │         ✅           │         ✅           │
│ 接收广播帧      │         ✅           │         ✅           │
│ 接收组播帧      │         ✅           │         ✅           │
│ 接收非目标单播  │         ❌           │         ✅           │
│ CPU 负载        │        低            │         中~高         │
│ 捕获范围        │   仅本机相关流量      │   所有可见流量        │
│ 典型场景        │   日常使用            │   网络分析/安全审计    │
└─────────────────┴──────────────────────┴──────────────────────┘
```

**重要说明**：

> ⚠️ 在交换式网络中（即使用交换机而非集线器），开启混杂模式并不能让你看到其他端口之间的通信。交换机只会将数据帧发送到目标端口。要捕获交换机上其他端口的流量，需要使用**端口镜像（Port Mirroring / SPAN）**技术。

**在 Wireshark 中检查混杂模式设置**：

打开 Wireshark，点击菜单栏 `捕获(Capture)` → `选项(Options)`，在每个网卡右侧可以看到"混杂模式"复选框。默认情况下 Wireshark 会开启混杂模式。

```
Wireshark 菜单路径：
  捕获(Capture) → 选项(Options) → 选择网卡 → ☑ 在所有接口上使用混杂模式
```

**在 Linux 中通过命令行开启混杂模式**：

```bash
# 查看网卡当前模式
ip link show eth0

# 开启混杂模式
sudo ip link set eth0 promisc on

# 关闭混杂模式
sudo ip link set eth0 promisc off

# 验证混杂模式是否开启（输出中包含 PROMISC 表示已开启）
ip link show eth0 | grep PROMISC
```

**在 Windows 中检查混杂模式**：

```powershell
# 使用 PowerShell 查看网卡高级属性
Get-NetAdapterAdvancedProperty -Name "以太网" | Where-Object {$_.DisplayName -like "*混杂*"}
```

### 2.3 ⚙️ 捕获引擎：Npcap / WinPcap / libpcap

Wireshark 本身是一个图形化的分析工具，并不直接与网卡硬件交互。它依赖底层的**捕获引擎**来完成数据包的抓取工作。

**三大捕获引擎对比**：

| 引擎 | 平台 | 当前状态 | 说明 |
|------|------|----------|------|
| **Npcap** | Windows | ✅ 活跃维护 | WinPcap 的现代替代品，支持 Windows 10/11，使用 NDIS 6 |
| **WinPcap** | Windows | ❌ 已停更 | 经典 Windows 捕获引擎，不支持 Windows 10+ 新特性 |
| **libpcap** | Linux/macOS | ✅ 活跃维护 | Unix/Linux 系统的标准捕获库，tcpdump 也基于此库 |

**架构层次图**：

```
┌──────────────────────────────────────────┐
│              Wireshark GUI               │  ← 用户界面层
├──────────────────────────────────────────┤
│           Wireshark 核心分析引擎          │  ← 协议解析层
├──────────────────────────────────────────┤
│   Npcap / WinPcap / libpcap (捕获引擎)    │  ← 数据捕获层
├──────────────────────────────────────────┤
│        操作系统网络协议栈 (NDIS/BPF)       │  ← 内核接口层
├──────────────────────────────────────────┤
│              网卡硬件 (NIC)               │  ← 物理层
└──────────────────────────────────────────┘
```

**Npcap 的关键特性**：

1. **NDIS 6 支持**：兼容现代 Windows 网络驱动模型
2. **原始 802.11 数据包捕获**：支持 Wi-Fi 帧捕获（需要兼容的无线网卡）
3. **环回接口捕获**：可以捕获本机回环流量（127.0.0.1），这是 WinPcap 无法做到的
4. **数据包注入**：支持发送自定义数据包

**验证 Npcap 安装状态**：

```bash
# 在命令行中检查 Npcap 是否安装
"C:\Program Files\Npcap\NPFInstall.exe" -status

# 或检查服务状态
sc query npcap
```

**在 Linux 上安装 libpcap**：

```bash
# Debian/Ubuntu
sudo apt update && sudo apt install libpcap-dev -y

# CentOS/RHEL/Fedora
sudo dnf install libpcap-devel -y

# 验证安装
dpkg -l | grep libpcap    # Debian/Ubuntu
rpm -qa | grep libpcap    # RHEL/Fedora
```

### 2.4 捕获过滤器 vs 显示过滤器

这是初学者最容易混淆的概念，必须从一开始就分清楚：

| 特性 | 捕获过滤器（Capture Filter） | 显示过滤器（Display Filter） |
|------|---------------------------|---------------------------|
| **作用时机** | 抓包时生效 | 抓包后分析时生效 |
| **语法标准** | BPF（Berkeley Packet Filter） | Wireshark 自有语法 |
| **丢弃数据** | ✅ 不满足条件的包直接丢弃 | ❌ 不丢弃，只是不显示 |
| **性能影响** | 减轻系统负载 | 不影响捕获性能 |
| **语法示例** | `tcp port 80` | `tcp.port == 80` |
| **使用场景** | 高频流量环境，长时间抓包 | 交互式分析，精准过滤 |
| **设置位置** | 捕获选项中的过滤器栏 | 主界面上方的过滤器栏 |

**BPF 捕获过滤器常用语法**：

```bash
# 按协议类型过滤
tcp                     # 仅捕获 TCP 数据包
udp                     # 仅捕获 UDP 数据包
icmp                    # 仅捕获 ICMP 数据包
arp                     # 仅捕获 ARP 数据包

# 按端口过滤
port 80                 # 捕获源或目标端口为 80 的流量
tcp port 443            # 仅捕获 TCP 且端口为 443 的流量
portrange 8000-9000     # 捕获端口范围 8000-9000

# 按主机过滤
host 192.168.1.100      # 捕获与该 IP 相关的所有流量
src host 10.0.0.1       # 仅捕获源 IP 为该地址的流量
dst host 10.0.0.2       # 仅捕获目标 IP 为该地址的流量

# 按网络过滤
net 192.168.1.0/24      # 捕获该网段的所有流量

# 组合过滤器
host 192.168.1.100 and tcp port 80     # 逻辑与
host 192.168.1.100 or host 192.168.1.200  # 逻辑或
not arp                                 # 逻辑非（排除 ARP）
tcp and not port 22                     # 捕获 TCP 但排除 SSH
```

**Wireshark 显示过滤器常用语法**：

```bash
# IP 地址过滤
ip.addr == 192.168.1.100           # 源或目标 IP
ip.src == 10.0.0.1                 # 仅源 IP
ip.dst == 10.0.0.2                 # 仅目标 IP

# 端口过滤
tcp.port == 80                     # TCP 端口 80
tcp.dstport == 443                 # TCP 目标端口 443
tcp.srcport == 12345               # TCP 源端口 12345
udp.port == 53                     # UDP 端口 53 (DNS)

# HTTP 过滤
http                              # 所有 HTTP 流量
http.request                      # 仅 HTTP 请求
http.response                     # 仅 HTTP 响应
http.host contains "example"      # Host 头包含 example
http.request.method == "POST"     # POST 请求
http.response.code == 200         # 200 响应
http.response.code >= 400         # 4xx/5xx 错误响应

# DNS 过滤
dns                               # 所有 DNS 流量
dns.flags.response == 0           # DNS 查询
dns.flags.response == 1           # DNS 响应
dns.qry.name contains "google"    # 查询包含 google

# ARP 过滤
arp                               # 所有 ARP 数据包
arp.opcode == 1                   # ARP 请求
arp.opcode == 2                   # ARP 应答

# TCP 标志位过滤
tcp.flags.syn == 1 && tcp.flags.ack == 0    # 仅 SYN (连接发起)
tcp.flags.syn == 1 && tcp.flags.ack == 1    # SYN-ACK (连接确认)
tcp.flags.fin == 1                           # FIN (连接终止)
tcp.flags.reset == 1                         # RST (连接重置)

# 组合过滤（逻辑运算符）
http && ip.src == 10.0.0.5       # 来自该 IP 的 HTTP 流量
dns || http                       # DNS 或 HTTP 流量
!(arp || dns)                     # 排除 ARP 和 DNS
```

> 💡 **记忆要点**：捕获过滤器用简短的关键词和 `and/or/not`；显示过滤器用 `==`、`&&`、`||`、`!` 等符号，且字段名带有协议前缀加点号分隔。

---

## 🧪 实验环境

### 3.1 软件要求

| 软件 | 版本要求 | 下载地址 | 用途 |
|------|----------|----------|------|
| Wireshark | 4.0+ | https://www.wireshark.org/download.html | 数据包捕获与协议分析 |
| Npcap | 1.75+ | https://npcap.com | Windows 捕获引擎（安装 Wireshark 时自动提示安装） |

### 3.2 硬件要求

| 项目 | 最低要求 | 推荐配置 |
|------|----------|----------|
| CPU | 双核 2.0 GHz | 四核 2.5 GHz+ |
| 内存 | 4 GB | 8 GB+ |
| 磁盘空间 | 2 GB 可用 | 10 GB+（用于长时间捕获） |
| 网卡 | 以太网 / Wi-Fi | 支持监控模式的 Wi-Fi 网卡 |

### 3.3 实验拓扑

本次实验使用单机环境，通过本机发起网络请求并同时使用 Wireshark 捕获：

```
┌─────────────────────────────────────────┐
│              实验主机 (Windows/Linux)     │
│  ┌───────────┐      ┌────────────────┐  │
│  │  Wireshark │ ←──→ │  浏览器 / curl  │  │
│  │  (抓包分析) │      │  (发起请求)     │  │
│  └─────┬─────┘      └───────┬────────┘  │
│        │                    │           │
│  ┌─────┴────────────────────┴────────┐  │
│  │         操作系统网络协议栈          │  │
│  └─────────────────┬─────────────────┘  │
│                    │                    │
│  ┌─────────────────┴─────────────────┐  │
│  │             物理网卡 (NIC)         │  │
│  └─────────────────┬─────────────────┘  │
└────────────────────┼────────────────────┘
                     │
         ┌───────────┴───────────┐
         │     互联网 / 局域网     │
         └───────────────────────┘
```

### 3.4 实验准备检查清单

在开始实验之前，请确认以下事项：

- [ ] Wireshark 已正确安装并可以正常启动
- [ ] Npcap（Windows）或 libpcap（Linux）已安装
- [ ] 以管理员/root 权限运行 Wireshark（否则无法捕获数据包）
- [ ] 关闭不必要的网络应用程序以减少干扰流量
- [ ] 确认有可用的网络连接
- [ ] 准备一个测试用网站地址（如 `http://httpbin.org` 或 `http://example.com`）

---

## 🔬 实验步骤

### 步骤一：选择网卡并配置捕获接口 🖥️

**目标**：识别并选择正确的网络接口用于数据包捕获。

**操作流程**：

1. **启动 Wireshark（以管理员身份）**

   Windows 用户：右键点击 Wireshark 图标 → `以管理员身份运行`

   Linux 用户：
   ```bash
   sudo wireshark
   ```

2. **查看可用接口列表**

   启动后，Wireshark 主界面会显示所有可用的网络接口。每个接口旁边有一个实时流量波形图，便于识别正在活动的接口。

   ```
   Wireshark 主界面接口示例：
   ┌─────────────────────────────────────────────────┐
   │ 接口名称           │ IP 地址          │ 流量波形 │
   ├─────────────────────────────────────────────────┤
   │ 以太网 (eth0)      │ 192.168.1.100   │ ▁▃▇█▆▃▁ │
   │ Wi-Fi (wlan0)      │ 192.168.1.101   │ ▁▁▁▂▁▁▁ │
   │ 本地连接* 1         │ 127.0.0.1       │ ▁▁▁▁▁▁▁ │
   │ Npcap Loopback     │ 0.0.0.0         │ ▁▁▁▁▁▁▁ │
   └─────────────────────────────────────────────────┘
   ```

   > 💡 **提示**：波形图波动最大的接口通常是你当前正在使用的活跃网络接口。

3. **确认正确的接口**

   ```bash
   # Windows (PowerShell)：查看本机 IP 配置
   ipconfig /all

   # Linux/macOS：查看本机 IP 配置
   ip addr show
   # 或
   ifconfig
   ```

   记录下你的 IP 地址，选择对应的网络接口。

4. **双击选择接口开始快速捕获**

   直接双击接口名称即可使用默认设置开始捕获。或者通过菜单路径：

   `捕获(Capture)` → `选项(Options)` → 勾选目标接口 → 点击 `开始(Start)`

### 步骤二：设置捕获选项 ⚙️

**目标**：配置捕获选项以优化捕获效果。

**详细操作**：

1. **打开捕获选项对话框**

   菜单路径：`捕获(Capture)` → `选项(Options)`

2. **关键配置项说明**

   在捕获选项对话框中，可以配置以下重要参数：

   | 配置项 | 推荐设置 | 说明 |
   |--------|----------|------|
   | ☑ 混杂模式 | 开启 | 捕获所有经过网卡的数据帧 |
   | 捕获过滤器 | 按需设置 | 如 `tcp port 80` 仅捕获 HTTP |
   | 自动停止条件 | 按需设置 | 可设定包数量/时间/文件大小上限 |
   | 名称解析 | 仅MAC层 | 避免DNS解析产生的额外流量干扰 |
   | 输出文件 | 多文件模式 | 长时间捕获建议按大小或时间分割 |

3. **常用捕获过滤器配置示例**

   ```
   # 仅捕获 HTTP 和 HTTPS 流量
   tcp port 80 or tcp port 443

   # 捕获特定主机的流量
   host 192.168.1.100

   # 排除广播流量以减少噪音
   not broadcast and not multicast

   # 捕获所有 TCP 流量但排除 SSL/TLS
   tcp and not port 443

   # 捕获指定端口的 DNS 流量
   udp port 53
   ```

4. **输出选项配置**

   对于长时间捕获，建议配置输出文件选项：

   ```
   ┌──────────────────────────────────────────┐
   │ ☑ 使用多文件捕获                          │
   │   每 10 MB 创建新文件                      │
   │   文件名模板: capture_YYYYMMDD_HHMMSS     │
   │                                          │
   │ ☑ 当捕获文件达到 100 MB 时停止             │
   │ ☑ 当捕获时间达到 300 秒时停止              │
   └──────────────────────────────────────────┘
   ```

5. **点击"开始"按钮启动捕获**

### 步骤三：启动与停止抓包 ▶️⏹️

**目标**：掌握捕获的启动、监控和停止操作。

**操作流程**：

1. **启动捕获**

   点击工具栏上的蓝色鲨鱼鳍图标 🦈 或使用快捷键 `Ctrl + E`。

2. **监控捕获状态**

   捕获过程中，可以观察以下实时信息：

   ```
   ┌────────────────────────────────────────────────────┐
   │ 捕获状态栏                                           │
   ├────────────────────────────────────────────────────┤
   │  数据包总数: 1,245  │  显示数据包: 1,245             │
   │  捕获时间: 00:02:35  │  捕获速率: 8.2 pps           │
   │  接口: 以太网        │  捕获过滤器: tcp port 80      │
   └────────────────────────────────────────────────────┘
   ```

   - **数据包总数**：自捕获开始以来捕获的所有数据包数量
   - **捕获速率**：每秒捕获的数据包数 (packets per second)
   - **接口**：当前正在捕获的网络接口名称

3. **停止捕获**

   点击工具栏上的红色停止按钮 ⏹️ 或使用快捷键 `Ctrl + E`。

   > ⚠️ **注意**：在分析之前务必停止捕获！Wireshark 在捕获过程中也可以分析，但性能会受到影响，而且持续捕获会占用大量内存。

4. **命令行替代方案：使用 tshark**

   ```bash
   # 命令行捕获 100 个数据包并输出到文件
   tshark -i eth0 -c 100 -w capture_output.pcapng

   # 使用捕获过滤器，捕获 1000 个包后停止
   tshark -i eth0 -f "tcp port 80" -c 1000 -w http_capture.pcapng

   # 实时捕获并显示在终端（不保存文件）
   tshark -i eth0 -f "icmp"
   ```

   tshark 参数说明：
   - `-i`：指定网络接口
   - `-c`：指定捕获数据包数量
   - `-f`：捕获过滤器（BPF 语法）
   - `-w`：写入输出文件
   - `-r`：读取已有的捕获文件

### 步骤四：保存捕获文件 💾

**目标**：正确保存数据包捕获文件，理解不同文件格式的区别。

**操作流程**：

1. **停止捕获后保存**

   菜单路径：`文件(File)` → `保存(Save)` 或 `另存为(Save As…)`

   快捷键：`Ctrl + S`

2. **选择文件格式**

   Wireshark 支持多种文件格式，但最推荐的是 pcapng：

   | 格式 | 扩展名 | 特性 | 推荐 |
   |------|--------|------|------|
   | **pcapng** | `.pcapng` | 支持多接口、注释、名称解析信息 | ⭐ 推荐 |
   | **pcap** | `.pcap` | 传统格式，兼容性好 | 兼容场景 |
   | **pcap (nanosecond)** | `.pcap` | 纳秒精度时间戳 | 高精度需求 |

3. **保存选项说明**

   ```
   ┌──────────────────────────────────────────┐
   │ 保存选项                                   │
   ├──────────────────────────────────────────┤
   │ ☑ 仅保存显示的数据包 (Displayed only)      │
   │   仅保存当前通过显示过滤器的数据包          │
   │                                          │
   │ ☑ 仅保存标记的数据包 (Marked only)         │
   │   仅保存手动标记的数据包                    │
   │                                          │
   │ ☑ 保存后压缩 (Compress with gzip)          │
   │   减少文件大小但增加读写时间                │
   └──────────────────────────────────────────┘
   ```

4. **将指定范围的数据包导出为单独文件**

   菜单路径：`文件(File)` → `导出特定分组(Export Specified Packets)`

   ```bash
   # 使用 editcap 命令行工具从已有文件中提取包
   # 提取第 100 到 200 号数据包
   editcap -r capture.pcapng subset.pcapng 100-200

   # 根据显示过滤器提取
   editcap -r capture.pcapng http_only.pcapng -Y "http"
   ```

5. **文件命名最佳实践**

   建议使用包含以下信息的文件名：
   - 日期和时间戳
   - 捕获目的
   - 网络接口

   **推荐命名格式**：`YYYYMMDD_HHMMSS_接口_目的.pcapng`

   **示例**：
   ```
   20260607_143000_eth0_http_troubleshooting.pcapng
   20260607_150000_wlan0_dns_analysis.pcapng
   ```

### 步骤五：TCP 三次握手分析 🤝

**目标**：深入理解 TCP 三次握手过程，能够识别和解读每个数据包的详细字段。

**理论知识回顾**：

TCP 三次握手是 TCP 协议建立可靠连接的核心机制，过程如下：

```
      客户端 (Client)                    服务器 (Server)
           │                                  │
   CLOSED  │                                  │  LISTEN
           │                                  │
           │──── SYN (seq=x) ────────────────→│  (第一步)
   SYN_SENT│                                  │  SYN_RCVD
           │                                  │
           │←─── SYN+ACK (seq=y, ack=x+1) ────│  (第二步)
ESTABLISHED│                                  │
           │                                  │
           │──── ACK (seq=x+1, ack=y+1) ────→│  (第三步)
ESTABLISHED│                                  │  ESTABLISHED
           │                                  │
           │←══════ 数据传输阶段 ════════════→│
           │                                  │
```

**实验操作步骤**：

1. **准备阶段：清理浏览器缓存和 DNS 缓存**

   ```bash
   # Windows：刷新 DNS 缓存
   ipconfig /flushdns

   # Linux：取决于使用的 DNS 服务
   sudo systemd-resolve --flush-caches
   # 或
   sudo systemctl restart systemd-resolved

   # macOS
   sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
   ```

2. **启动 Wireshark 捕获**

   设置捕获过滤器为 `tcp port 80` 以减少无关流量：

   ```
   捕获过滤器：tcp port 80
   ```

   点击 🦈 开始捕获。

3. **发起 HTTP 请求**

   ```bash
   # Windows PowerShell：使用 curl 发起 HTTP 请求
   curl http://httpbin.org/get -UseBasicParsing

   # Linux/macOS：使用 curl 发起 HTTP 请求
   curl -v http://httpbin.org/get
   ```

   也可以直接在浏览器中访问 `http://httpbin.org`。

4. **停止捕获并过滤分析**

   停止捕获后，在显示过滤器中输入：

   ```
   tcp
   ```

5. **定位三次握手的数据包**

   在数据包列表中，三次握手表现为连续三个 TCP 数据包：

   ```
   ┌──────┬────────────────┬────────────────┬──────────────────────────┐
   │ 编号 │      源 IP      │    目标 IP     │          信息            │
   ├──────┼────────────────┼────────────────┼──────────────────────────┤
   │  1   │ 192.168.1.100  │ 54.x.x.x       │ SYN (握手第一步)          │
   │  2   │ 54.x.x.x       │ 192.168.1.100  │ SYN, ACK (握手第二步)    │
   │  3   │ 192.168.1.100  │ 54.x.x.x       │ ACK (握手第三步)         │
   └──────┴────────────────┴────────────────┴──────────────────────────┘
   ```

   > 💡 可以通过 `tcp.flags.syn == 1 && tcp.flags.ack == 0` 快速定位 SYN 包。

6. **详细分析 - 第一步：SYN（同步序列号）**

   选中第一个数据包（SYN），详细分析各层内容。

   **帧层（Frame）**：
   ```
   Frame 1: 74 bytes on wire (592 bits), 74 bytes captured
   Arrival Time: Jun 7, 2026 14:30:15.123456000 CST
   Frame Length: 74 bytes
   ```

   **以太网层（Ethernet II）**：
   ```
   Destination: 网关MAC地址 (xx:xx:xx:xx:xx:xx)
   Source: 本机MAC地址 (xx:xx:xx:xx:xx:xx)
   Type: IPv4 (0x0800)
   ```

   **IP 层（Internet Protocol Version 4）**：
   ```
   Source Address: 192.168.1.100 (本机IP)
   Destination Address: 54.x.x.x (httpbin.org IP)
   Protocol: TCP (6)
   Time to Live: 128
   Total Length: 60
   ```

   **TCP 层核心字段**：
   ```
   Source Port: 54321          ← 客户端随机端口 (临时端口 49152-65535)
   Destination Port: 80        ← HTTP 服务端口
   Sequence Number: 0          ← 初始序列号 ISN (相对显示为 0)
   Acknowledgment Number: 0    ← 此时无确认号
   Header Length: 40 bytes     ← TCP 头长度 (含选项)
   Flags: 0x002 (SYN)          ← 仅 SYN 标志位置 1
       000. .... .... = Reserved
       ...0 .... .... = Nonce
       .... 0... .... = CWR
       .... .0.. .... = ECN-Echo
       .... ..0. .... = Urgent
       .... ...0 .... = Acknowledgment
       .... .... 0... = Push
       .... .... .0.. = Reset
       .... .... ..1. = Syn    ← SYN 标志位: 1
       .... .... ...0 = Fin
   Window: 65535               ← 接收窗口大小
   Checksum: 0x1234
   Options:                    ← TCP 选项
       Maximum Segment Size: 1460 bytes    ← MSS 值
       Window Scale: 8                     ← 窗口缩放因子
       SACK Permitted: True                ← 支持选择性确认
       Timestamps
   ```

   **关键分析点**：
   - **Seq=0（ISN）**：客户端随机选择初始序列号。Wireshark 默认以相对序列号显示，实际原始值是一个 32 位随机数。
   - **Flags=SYN**：仅同步标志位被设置，确认位未设置，这是握手第一步的标志。
   - **MSS=1460**：最大分段大小 = MTU(1500) - IP头(20) - TCP头(20) = 1460 字节。
   - **Window=65535**：客户端通告的接收窗口大小。

7. **详细分析 - 第二步：SYN+ACK（同步确认）**

   选中第二个数据包（SYN+ACK），这是服务器返回的响应。

   **TCP 层核心字段**：
   ```
   Source Port: 80             ← 服务器 HTTP 端口
   Destination Port: 54321     ← 目标为客户端临时端口
   Sequence Number: 0          ← 服务器 ISN (相对显示)
   Acknowledgment Number: 1    ← 确认客户端 Seq+1
   Flags: 0x012 (SYN, ACK)     ← SYN 和 ACK 标志位均设置
       .... .... ...0 = Fin
       .... .... ..1. = Syn    ← SYN = 1
       .... .... .0.. = Reset
       .... .... 0... = Push
       .... ...1 .... = Acknowledgment  ← ACK = 1
   Window: 29200
   Options:
       Maximum Segment Size: 1460 bytes
       Window Scale: 7
       SACK Permitted: True
   ```

   **关键分析点**：
   - **Seq=服务器 ISN**：服务器也选择自己的初始序列号。
   - **Ack=客户端 Seq+1**：确认收到客户端的 SYN 包，期望下一个字节是 Seq+1。
   - **Flags=SYN+ACK**：同时设置 SYN 和 ACK 标志位。
   - **注意端口反转**：源端口和目标端口与第一个包互换。

8. **详细分析 - 第三步：ACK（确认）**

   选中第三个数据包（ACK），完成握手。

   **TCP 层核心字段**：
   ```
   Source Port: 54321
   Destination Port: 80
   Sequence Number: 1          ← 客户端确认号 = 之前 SYN 的 Seq+1
   Acknowledgment Number: 1    ← 确认服务器 ISN+1
   Flags: 0x010 (ACK)          ← 仅 ACK 标志位设置
       .... .... ...0 = Fin
       .... .... ..0. = Syn
       .... .... .0.. = Reset
       .... .... 0... = Push
       .... ...1 .... = Acknowledgment  ← ACK = 1
   Window: 262656
   ```

   **关键分析点**：
   - **Seq=1**：客户端 Seq 增加到 1（因为第一步的 SYN 消耗了 1 个序列号）。
   - **Ack=服务器 ISN+1**：确认收到服务器的 SYN 包。
   - **Flags=ACK**：只有 ACK 位置位，这是一个纯确认包。
   - 此时连接建立完成，双方进入 ESTABLISHED 状态。

9. **三次握手完整验证表**

   正常的三次握手应满足以下条件：

   | 验证项目 | 预期值 | 检查方法 |
   |----------|--------|----------|
   | 第一步仅 SYN 标志 | SYN=1, ACK=0 | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
   | 第二步 SYN+ACK | SYN=1, ACK=1 | `tcp.flags.syn == 1 && tcp.flags.ack == 1` |
   | 第三步仅 ACK | SYN=0, ACK=1 | `tcp.flags.syn == 0 && tcp.flags.ack == 1` |
   | 第二步确认号 | = 第一步 Seq+1 | 检查 Acknowledgment Number 字段 |
   | 第三步确认号 | = 第二步 Seq+1 | 检查 Acknowledgment Number 字段 |
   | 握手完成 | 三包完整 | 连续三个包满足上述条件 |

10. **常见异常握手分析**

    | 异常类型 | Wireshark 表现 | 可能原因 |
    |----------|---------------|----------|
    | SYN 无响应 | 只有 [SYN]，无后续 | 目标端口未开放/防火墙拦截 |
    | RST 响应 | [SYN] → [RST, ACK] | 端口关闭/防火墙主动拒绝 |
    | SYN 重传 | 多个重复 [SYN] | 网络延迟/丢包/目标不可达 |
    | 握手不完整 | [SYN] → [SYN,ACK] → 无[ACK] | 客户端放弃连接/中间设备干扰 |

### 步骤六：HTTP 请求与响应分析 🌐

**目标**：捕获并完整分析一次 HTTP 请求-响应交互，理解各 HTTP 头字段的含义。

**实验操作步骤**：

1. **启动捕获并设置过滤器**

   ```
   捕获过滤器：tcp port 80
   ```

2. **发起 HTTP 请求**

   ```bash
   # 使用 curl 发起详细的 HTTP 请求（推荐）
   curl -v http://httpbin.org/get

   # 或者发送一个带数据的 POST 请求
   curl -v -X POST http://httpbin.org/post -d "name=wireshark&type=lab" -H "Content-Type: application/x-www-form-urlencoded"

   # 发送带自定义 User-Agent 的请求
   curl -v http://httpbin.org/user-agent -H "User-Agent: Wireshark-Lab-Experiment/1.0"
   ```

3. **停止捕获并过滤 HTTP 流量**

   在显示过滤器中输入：
   ```
   http
   ```

4. **还原 HTTP 请求的完整流程**

   在数据包列表中，右键点击 HTTP 请求包 → `追踪流(Follow)` → `TCP 流(TCP Stream)`。

   这会弹出一个窗口，以可读方式展示完整的 HTTP 请求和响应内容。

   **TCP 流中显示的完整 HTTP 请求**：
   ```
   GET /get HTTP/1.1
   Host: httpbin.org
   User-Agent: curl/8.0.1
   Accept: */*

   ```

   **TCP 流中显示的完整 HTTP 响应**：
   ```
   HTTP/1.1 200 OK
   Date: Sun, 07 Jun 2026 06:30:15 GMT
   Content-Type: application/json
   Content-Length: 350
   Connection: keep-alive
   Server: gunicorn/19.9.0
   Access-Control-Allow-Origin: *
   Access-Control-Allow-Credentials: true

   {
     "args": {},
     "headers": {
       "Accept": "*/*",
       "Host": "httpbin.org",
       "User-Agent": "curl/8.0.1",
       "X-Amzn-Trace-Id": "Root=1-xxxxxx-xxxxxxxx"
     },
     "origin": "x.x.x.x",
     "url": "http://httpbin.org/get"
   }
   ```

5. **HTTP 请求包逐层分析**

   在数据包详情面板中展开 HTTP 层：

   ```
   Hypertext Transfer Protocol
     GET /get HTTP/1.1\r\n                    ← 请求方法、路径、协议版本
     Host: httpbin.org\r\n                    ← 目标主机
     User-Agent: curl/8.0.1\r\n               ← 客户端标识
     Accept: */*\r\n                           ← 接受的 MIME 类型
     \r\n
     [Full request URI: http://httpbin.org/get]
     [HTTP request 1/1]
   ```

   **关键请求头字段说明**：

   | HTTP 头字段 | 说明 | 示例值 |
   |-------------|------|--------|
   | `Request Method` | 请求方法 | GET, POST, PUT, DELETE |
   | `Request URI` | 请求的资源路径 | /get, /api/users |
   | `Host` | 目标主机名（HTTP/1.1 必需） | httpbin.org |
   | `User-Agent` | 客户端软件标识 | curl/8.0.1 |
   | `Accept` | 客户端可接受的响应类型 | text/html, application/json |
   | `Content-Type` | 请求体的数据类型 | application/json |
   | `Content-Length` | 请求体长度（字节） | 348 |
   | `Connection` | 连接管理方式 | keep-alive, close |

6. **HTTP 响应包逐层分析**

   ```
   Hypertext Transfer Protocol
     HTTP/1.1 200 OK\r\n                          ← 协议版本、状态码、原因短语
     Date: Sun, 07 Jun 2026 06:30:15 GMT\r\n      ← 服务器时间
     Content-Type: application/json\r\n            ← 响应体类型
     Content-Length: 350\r\n                       ← 响应体长度
     Connection: keep-alive\r\n                    ← 连接保持
     Server: gunicorn/19.9.0\r\n                   ← 服务器软件
     Access-Control-Allow-Origin: *\r\n            ← CORS 头
     Access-Control-Allow-Credentials: true\r\n
     \r\n
     [HTTP response 1/1]
     [Time since request: 0.123456 seconds]        ← 响应时间
     [Request in frame: 42]
     [Next request in frame: xx]
     [Next response in frame: xx]

   JavaScript Object Notation: application/json   ← 响应体
     Object
       Member Key: args
         Object
       Member Key: headers
         Object
           Member Key: Accept
             String value: */*
           Member Key: Host
             String value: httpbin.org
           Member Key: User-Agent
             String value: curl/8.0.1
        ...
   ```

   **HTTP 状态码分类**：

   | 状态码范围 | 类型 | 常见示例 | 说明 |
   |-----------|------|----------|------|
   | 1xx | 信息响应 | 100 Continue | 请求已接收，继续处理 |
   | 2xx | 成功 | 200 OK, 201 Created | 请求成功处理 |
   | 3xx | 重定向 | 301 Moved Permanently, 302 Found | 需要进一步操作 |
   | 4xx | 客户端错误 | 400 Bad Request, 404 Not Found, 403 Forbidden | 客户端请求有误 |
   | 5xx | 服务器错误 | 500 Internal Server Error, 502 Bad Gateway, 503 Service Unavailable | 服务器处理失败 |

7. **使用"追踪 HTTP 流"功能**

   这是分析 HTTP 交互最便捷的方式：

   - 右键点击任意 HTTP 数据包
   - 选择 `追踪流(Follow)` → `HTTP 流(HTTP Stream)`
   - 新窗口中以红色字体显示请求，蓝色字体显示响应

   ```bash
   # 也可以使用 tshark 导出 HTTP 数据
   tshark -r http_capture.pcapng -Y "http" -T fields \
     -e frame.number \
     -e ip.src \
     -e ip.dst \
     -e http.request.method \
     -e http.request.uri \
     -e http.response.code
   ```

8. **HTTP 数据分段与 TCP 重组**

   HTTP 响应体可能被分割为多个 TCP 段传输。Wireshark 会自动进行 TCP 重组，但如果遇到问题：

   - 检查 `编辑(Edit)` → `首选项(Preferences)` → `Protocols` → `TCP` → ☑ `Allow subdissector to reassemble TCP streams`
   - 检查 `编辑(Edit)` → `首选项(Preferences)` → `Protocols` → `HTTP` → ☑ `Reassemble HTTP headers spanning multiple TCP segments`

9. **HTTPS/TLS 加密流量分析**

   对于 HTTPS（端口 443），Wireshark 默认只能看到加密后的数据。可以看到 TLS 握手过程：

   ```
   显示过滤器：tcp.port == 443

   TLS 握手关键包：
   1. Client Hello     ← 客户端发送支持的加密套件
   2. Server Hello     ← 服务器选择加密套件
   3. Certificate      ← 服务器发送证书
   4. Server Key Exchange (可选)
   5. Server Hello Done
   6. Client Key Exchange
   7. Change Cipher Spec
   8. Finished (Encrypted)
   ```

   要解密 HTTPS 流量，需要配置 SSLKEYLOGFILE 环境变量：

   ```bash
   # Linux/macOS
   export SSLKEYLOGFILE=~/sslkeylog.txt

   # Windows PowerShell
   $env:SSLKEYLOGFILE = "C:\Users\用户名\sslkeylog.txt"

   # 然后重启浏览器，在 Wireshark 中配置
   # 编辑(Edit) → 首选项(Preferences) → Protocols → TLS
   # → (Pre)-Master-Secret log filename → 选择 sslkeylog.txt 文件
   ```

### 步骤七：DNS 查询与响应分析 🔍

**目标**：分析 DNS 协议的工作原理，能够解读 DNS 查询和响应的详细字段。

**理论知识回顾**：

DNS（Domain Name System）是互联网的"电话簿"，负责将人类可读的域名转换为计算机可路由的 IP 地址。DNS 使用 UDP 协议（端口 53），但对于超过 512 字节的响应或区域传输场景，也会使用 TCP。

**实验操作步骤**：

1. **清空 DNS 缓存**

   ```bash
   # Windows
   ipconfig /flushdns

   # Linux
   sudo systemd-resolve --flush-caches

   # macOS
   sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
   ```

2. **启动捕获并设置过滤器**

   ```
   捕获过滤器：udp port 53
   ```

3. **发起 DNS 查询**

   ```bash
   # Windows PowerShell：使用 nslookup
   nslookup www.baidu.com

   # Linux/macOS：使用 dig（更详细）
   dig www.baidu.com

   # 或使用 nslookup
   nslookup www.baidu.com

   # 查询不同类型的 DNS 记录
   dig www.baidu.com A        # IPv4 地址记录
   dig www.baidu.com AAAA     # IPv6 地址记录
   dig baidu.com MX           # 邮件交换记录
   dig baidu.com NS           # 域名服务器记录
   dig baidu.com TXT          # 文本记录 (SPF/DKIM等)
   ```

4. **停止捕获并过滤**

   ```
   显示过滤器：dns
   ```

5. **DNS 查询包分析**

   选中一个 DNS 查询数据包，展开 DNS 层：

   ```
   User Datagram Protocol
     Source Port: 54322           ← 客户端随机端口
     Destination Port: 53         ← DNS 服务端口

   Domain Name System (query)
     Transaction ID: 0x1234       ← 事务 ID，用于匹配查询和响应
     Flags: 0x0100 Standard query ← 查询标志
         0... .... .... .... = Response: Message is a query   ← 0=查询
         .000 0... .... .... = Opcode: Standard query (0)
         .... ..0. .... .... = Truncated: Message is not truncated
         .... ...1 .... .... = Recursion desired: Do query recursively  ← 期望递归
         .... .... 0... .... = Z: reserved (0)
         .... .... .... 0... = Non-authenticated data: Unacceptable
     Questions: 1                 ← 问题数量
     Answer RRs: 0                ← 回答记录数（查询包中为0）
     Authority RRs: 0
     Additional RRs: 0
     Queries
       www.baidu.com: type A, class IN    ← 查询内容
         Name: www.baidu.com              ← 查询的域名
         Type: A (Host Address) (1)       ← 查询类型为 A 记录
         Class: IN (0x0001)               ← 查询类为 Internet
   ```

6. **DNS 响应包分析**

   对应的 DNS 响应包：

   ```
   Domain Name System (response)
     Transaction ID: 0x1234       ← 与查询一致的事务 ID
     Flags: 0x8180 Standard query response, No error
         1... .... .... .... = Response: Message is a response  ← 1=响应
         .000 0... .... .... = Opcode: Standard query (0)
         .... .0.. .... .... = Authoritative: Server is not an authority
         .... ..0. .... .... = Truncated: Message is not truncated
         .... ...1 .... .... = Recursion desired: Do query recursively
         .... .... 1... .... = Recursion available: Server can do recursive ← 支持递归
         .... .... .0.. .... = Z: reserved (0)
         .... .... ..0. .... = Answer authenticated
         .... .... ...0 .... = Non-authenticated data: Unacceptable
         .... .... .... 0000 = Reply code: No error (0)         ← 无错误
     Questions: 1
     Answer RRs: 3                ← 3 条回答记录
     Authority RRs: 0
     Additional RRs: 0
     Queries
       www.baidu.com: type A, class IN
     Answers
       www.baidu.com: type CNAME, class IN, cname www.a.shifen.com
         Name: www.baidu.com
         Type: CNAME (Canonical NAME for an alias) (5)   ← CNAME 别名
         Class: IN
         Time to live: 720 (12 minutes)                   ← TTL 值
         Data length: 15
         CNAME: www.a.shifen.com                          ← 规范名称

       www.a.shifen.com: type A, class IN, addr 110.242.68.66
         Name: www.a.shifen.com
         Type: A (Host Address) (1)
         Class: IN
         Time to live: 600 (10 minutes)
         Data length: 4
         Address: 110.242.68.66                           ← 最终 IP 地址

       www.a.shifen.com: type A, class IN, addr 110.242.68.67
         Address: 110.242.68.67                           ← 第二个 IP 地址
   ```

7. **DNS 关键字段分析**

   | 字段 | 查询包值 | 响应包值 | 说明 |
   |------|----------|----------|------|
   | Transaction ID | 随机值 | 与查询一致 | 匹配查询和响应 |
   | Flags.Response | 0 | 1 | 区分查询/响应 |
   | Flags.Recursion desired | 1 | 1 | 请求/支持递归查询 |
   | Questions | ≥1 | ≥1 | 查询的问题数量 |
   | Answer RRs | 0 | ≥1 | 回答记录数量 |
   | Queries | 包含查询内容 | 原样返回 | 域名、类型、类 |
   | Answers | 无 | 包含解析结果 | IP 地址/CNAME 等 |
   | TTL | 无 | 包含 | 结果缓存时间（秒） |

8. **DNS 记录类型汇总**

   | 类型 | 全称 | 用途 |
   |------|------|------|
   | A | Address | IPv4 地址记录 |
   | AAAA | IPv6 Address | IPv6 地址记录 |
   | CNAME | Canonical Name | 别名/规范名称 |
   | MX | Mail Exchange | 邮件服务器记录 |
   | NS | Name Server | 域名服务器记录 |
   | PTR | Pointer | 反向解析（IP→域名） |
   | SOA | Start of Authority | 区域授权起始 |
   | TXT | Text | 文本记录（SPF、DKIM 等） |
   | SRV | Service | 服务定位记录 |

9. **使用 tshark 批量分析 DNS**

   ```bash
   # 从 pcap 文件中提取所有 DNS 查询的域名
   tshark -r capture.pcapng -Y "dns.flags.response == 0" \
     -T fields -e dns.qry.name

   # 提取查询和对应的响应 IP
   tshark -r capture.pcapng -Y "dns.flags.response == 1" \
     -T fields -e dns.qry.name -e dns.a -e dns.aaaa

   # 统计 DNS 查询类型分布
   tshark -r capture.pcapng -Y "dns" \
     -T fields -e dns.qry.type | sort | uniq -c | sort -rn
   ```

### 步骤八：ARP 请求与应答分析 📡

**目标**：理解 ARP 协议在局域网通信中的作用，能够分析 ARP 请求和应答。

**理论知识回顾**：

ARP（Address Resolution Protocol，地址解析协议）用于将 IP 地址解析为 MAC 地址。在同一局域网内，两台设备通信前必须先获取对方的 MAC 地址。

**ARP 工作流程**：

```
   主机 A (192.168.1.100)              主机 B (192.168.1.1)
    MAC: AA:AA:AA:AA:AA:AA            MAC: BB:BB:BB:BB:BB:BB
          │                                   │
          │── ARP Request (广播) ────────────→│
          │   "谁是 192.168.1.1？             │
          │    告诉 192.168.1.100"           │
          │                                   │
          │←── ARP Reply (单播) ─────────────│
          │   "192.168.1.1 的 MAC 是          │
          │    BB:BB:BB:BB:BB:BB"             │
          │                                   │
```

**实验操作步骤**：

1. **查看当前 ARP 缓存表**

   ```bash
   # Windows
   arp -a

   # Linux/macOS
   arp -a
   ```

2. **清除 ARP 缓存**

   ```bash
   # Windows（以管理员身份运行）
   netsh interface ip delete arpcache

   # Linux
   sudo ip neigh flush all

   # macOS
   sudo arp -d -a
   ```

3. **启动 Wireshark 捕获**

   ```
   捕获过滤器：arp
   ```

4. **触发 ARP 请求**

   ```bash
   # ping 网关或其他局域网主机，触发 ARP 过程
   ping -n 1 192.168.1.1

   # 或在浏览器中访问局域网内设备的 Web 管理页面
   ```

5. **停止捕获并分析**

   ```
   显示过滤器：arp
   ```

6. **ARP 请求包分析**

   ```
   Address Resolution Protocol (request)
     Hardware type: Ethernet (1)              ← 硬件类型
     Protocol type: IPv4 (0x0800)             ← 协议类型
     Hardware size: 6                         ← MAC 地址长度
     Protocol size: 4                         ← IP 地址长度
     Opcode: request (1)                      ← 操作码：1=请求
     Sender MAC address: AA:AA:AA:AA:AA:AA    ← 发送方 MAC（本机）
     Sender IP address: 192.168.1.100         ← 发送方 IP（本机）
     Target MAC address: 00:00:00:00:00:00    ← 目标 MAC：全零（未知）
     Target IP address: 192.168.1.1           ← 目标 IP：想查询的 IP
   ```

   **帧层 - 以太网头**：
   ```
   Destination: ff:ff:ff:ff:ff:ff             ← 广播 MAC 地址
   Source: AA:AA:AA:AA:AA:AA                  ← 发送方 MAC
   Type: ARP (0x0806)                         ← 帧类型为 ARP
   ```

   **关键分析点**：
   - 以太网目标地址为 `ff:ff:ff:ff:ff:ff`（广播），ARP 请求通过广播发送。
   - ARP 目标 MAC 为全零（`00:00:00:00:00:00`），表示该值未知，正在查询。
   - Opcode=1 表示这是 ARP 请求。

7. **ARP 应答包分析**

   ```
   Address Resolution Protocol (reply)
     Hardware type: Ethernet (1)
     Protocol type: IPv4 (0x0800)
     Hardware size: 6
     Protocol size: 4
     Opcode: reply (2)                         ← 操作码：2=应答
     Sender MAC address: BB:BB:BB:BB:BB:BB    ← 发送方 MAC（目标主机）
     Sender IP address: 192.168.1.1            ← 发送方 IP
     Target MAC address: AA:AA:AA:AA:AA:AA    ← 目标 MAC（请求方）
     Target IP address: 192.168.1.100          ← 目标 IP
   ```

   **帧层 - 以太网头**：
   ```
   Destination: AA:AA:AA:AA:AA:AA             ← 单播到请求方
   Source: BB:BB:BB:BB:BB:BB                  ← 应答方 MAC
   Type: ARP (0x0806)
   ```

   **关键分析点**：
   - 以太网目标地址为请求方的 MAC（单播回复），不再广播。
   - ARP 中发送方和目标方的 MAC/IP 互换位置。
   - Opcode=2 表示这是 ARP 应答。

8. **Gratuitous ARP（免费 ARP）分析**

   免费 ARP 是一种特殊的 ARP 报文，用于：
   - 检测 IP 地址冲突
   - 网络接口启用后通告自身 MAC
   - 虚拟 IP 的 MAC 更新（如 VRRP/HSRP）

   ```
   显示过滤器：arp.opcode == 2 && arp.src.proto_ipv4 == arp.dst.proto_ipv4

   免费 ARP 特征：
   - Opcode: reply (2)，但并非由任何请求触发
   - Sender IP == Target IP
   - 目标 MAC 为 00:00:00:00:00:00 或广播
   ```

9. **ARP 欺骗检测线索**

   | 异常特征 | 可能含义 |
   |----------|----------|
   | 同一 IP 对应多个不同 MAC | ARP 欺骗/中间人攻击 |
   | 网关 IP 的 MAC 突然变化 | 可能的 ARP 欺骗 |
   | 大量 ARP 请求泛洪 | ARP 扫描或网络问题 |
   | 免费 ARP 频繁出现 | 可能的欺骗或高可用切换 |

   ```bash
   # 使用 tshark 检测 ARP 异常
   # 查找网关 IP 对应的 MAC 变化
   tshark -r capture.pcapng -Y "arp" -T fields \
     -e frame.time -e arp.src.proto_ipv4 -e arp.src.hw_mac \
     | sort | uniq

   # 统计每个 IP 发送的 ARP 包数量（检测扫描）
   tshark -r capture.pcapng -Y "arp.opcode == 1" -T fields \
     -e arp.src.proto_ipv4 | sort | uniq -c | sort -rn | head -20
   ```

---

## 💡 解题技巧

### 5.1 高效定位问题数据包

| 场景 | 推荐方法 |
|------|----------|
| 快速定位 TCP 连接问题 | `tcp.analysis.flags` 查看 Wireshark 自动标记 |
| 找到特定文件下载的数据包 | `http.content_type contains "application"` |
| 定位慢速页面加载 | 统计(Statistics) → HTTP → 请求(Request) |
| 查找重传 | `tcp.analysis.retransmission` |
| 查找零窗口 | `tcp.analysis.zero_window` |
| 查找 RST 包 | `tcp.flags.reset == 1` |

### 5.2 常用分析快捷方式

```bash
# 1. 快速查看当前连接统计
# 菜单：统计(Statistics) → 会话(Conversations)

# 2. 快速查看协议分层
# 菜单：统计(Statistics) → 协议分层(Protocol Hierarchy)

# 3. 时间序列图表（TCP 吞吐量）
# 菜单：统计(Statistics) → TCP 流图(TCP Stream Graph) → 吞吐量(Throughput)

# 4. IO 图表
# 菜单：统计(Statistics) → IO 图表(IO Graph)

# 5. 查看端点信息
# 菜单：统计(Statistics) → 端点(Endpoints)
```

### 5.3 故障排查决策树

```
网络问题
├── 应用层问题 (HTTP/DNS)
│   ├── HTTP 状态码 4xx → 客户端请求问题
│   ├── HTTP 状态码 5xx → 服务器端问题
│   ├── DNS 无响应 → DNS 服务器故障/网络不通
│   └── DNS 返回 NXDOMAIN → 域名不存在
├── 传输层问题 (TCP/UDP)
│   ├── SYN 无响应 → 端口未开放/防火墙
│   ├── 大量重传 → 网络质量差/丢包严重
│   ├── RST 响应 → 端口关闭或连接被拒绝
│   └── 零窗口通告 → 接收方缓冲区满
├── 网络层问题 (IP)
│   ├── TTL 超时 → 路由环路/TTL 值过小
│   └── 分片 → MTU 不匹配
└── 链路层问题 (ARP/Ethernet)
    ├── ARP 无响应 → 目标不在线/MAC 错误
    ├── 广播风暴 → 环路或配置错误
    └── ARP 欺骗 → 攻击或配置错误
```

### 5.4 tshark 高效分析命令速查

```bash
# 1. 统计 HTTP 状态码分布
tshark -r capture.pcapng -Y "http.response" \
  -T fields -e http.response.code | sort | uniq -c | sort -rn

# 2. 查看最活跃的 TCP 连接（按数据包数量）
tshark -r capture.pcapng -Y "tcp" \
  -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport \
  | sort | uniq -c | sort -rn | head -10

# 3. 提取所有 HTTP Host 头
tshark -r capture.pcapng -Y "http.host" \
  -T fields -e http.host | sort | uniq -c | sort -rn

# 4. 查找 TCP 重传比例
tshark -r capture.pcapng -Y "tcp.analysis.retransmission" \
  -T fields -e frame.number -e ip.src -e ip.dst

# 5. 导出 HTTP 请求-响应时间分析
tshark -r capture.pcapng -Y "http.time" \
  -T fields -e frame.number -e http.time -e http.request.uri

# 6. 按协议统计包数量（类似 Protocol Hierarchy）
tshark -r capture.pcapng -q -z io,phs

# 7. 统计会话信息
tshark -r capture.pcapng -q -z conv,tcp
```

---

## 🛡️ 防御措施

### 6.1 流量分析中的安全风险

网络流量分析工具（如 Wireshark）本身是合法的网络诊断工具，但也可能被用于恶意目的：

| 风险类型 | 描述 | 典型场景 |
|----------|------|----------|
| 被动嗅探 | 窃听未加密流量获取敏感信息 | 明文密码、Cookie 窃取 |
| 主动嗅探 | ARP 欺骗后进行中间人攻击 | 修改通信内容、注入恶意代码 |
| 流量分析 | 通过流量模式推断行为 | 分析用户访问习惯 |
| 重放攻击 | 捕获并重放认证凭据 | 利用已捕获的 Token |

### 6.2 防护措施与最佳实践

**1. 使用加密协议（核心措施）**

```
┌─────────────────────────────────────────────────┐
│ 协议             │ 加密版本        │ 默认端口    │
├─────────────────────────────────────────────────┤
│ HTTP            │ HTTPS (TLS)     │ 443         │
│ FTP             │ SFTP/FTPS       │ 22/990      │
│ Telnet          │ SSH             │ 22          │
│ SMTP            │ SMTPS           │ 465/587     │
│ DNS             │ DoH/DoT         │ 443/853     │
│ IMAP/POP3       │ IMAPS/POP3S     │ 993/995     │
└─────────────────────────────────────────────────┘
```

**2. 网络分段与访问控制**

```bash
# 示例：使用 VLAN 隔离敏感网段
# 将财务系统和普通办公网络分隔在不同 VLAN
# 即使同一交换机上发生 ARP 欺骗，也无法跨 VLAN 窃听

# Linux 防火墙规则：限制 Wireshark 类工具的权限
# 只有特定组成员才能执行抓包
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap

# 检查当前有权抓包的用户组
ls -la $(which dumpcap)
getcap $(which dumpcap)
```

**3. 检测网络嗅探行为**

```bash
# 检测网卡是否处于混杂模式（Linux）
ip link show | grep PROMISC

# 检测同一网段的混杂模式设备（通过 ARP 探测）
# 发送特定构造的 ARP 请求，混杂模式的设备可能会响应
sudo arping -I eth0 192.168.1.255

# 使用 tshark 检测异常的 ARP 活动
tshark -i eth0 -Y "arp.opcode == 2" -T fields \
  -e ip.src -e eth.src -e arp.src.proto_ipv4 -e arp.src.hw_mac
```

**4. 使用 MAC 地址绑定（端口安全）**

```bash
# Cisco 交换机端口安全配置示例
# interface GigabitEthernet0/1
#   switchport port-security
#   switchport port-security maximum 1
#   switchport port-security mac-address sticky
#   switchport port-security violation shutdown

# Linux：使用 iptables 限制 MAC
sudo iptables -A INPUT -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT
sudo iptables -A INPUT -j DROP
```

**5. 启用 DHCP Snooping 和 Dynamic ARP Inspection**

这些交换机的安全特性可以有效防止 ARP 欺骗：

```bash
# 概念配置（Cisco 风格）
# ip dhcp snooping
# ip dhcp snooping vlan 10,20
# ip arp inspection vlan 10,20
# 仅在可信端口上信任 ARP 应答
```

**6. 安全的抓包实践**

```bash
# 抓包时使用严格的捕获过滤器，避免收集无关敏感数据
# 推荐做法
tshark -i eth0 -f "tcp port 80" -w diagnosis.pcapng

# 抓包文件中可能包含敏感信息（cookie、密码、内部IP）
# 使用 TraceWrangler 或类似工具匿名化处理
# 或手动清理
editcap -r original.pcapng sanitized.pcapng \
  -I 100  # 截断每个包到 100 字节

# 删除应用层数据（保留包头用于分析）
editcap -C 64 -r original.pcapng headers_only.pcapng
```

---

## 📝 课后练习

### 7.1 基础练习

**练习 1：TCP 三次握手识别** 📍

从以下 Wireshark 捕获输出中识别三次握手的三个数据包，并回答问题：

```
你的任务：
1. 启动 Wireshark，使用过滤器 tcp port 80 捕获
2. 用 curl 访问 http://example.com
3. 找出三次握手的数据包并记录以下信息：
   - 客户端使用的源端口：_________
   - 服务器端口：_________
   - SYN 包的 Seq（相对值）：_________
   - SYN+ACK 包的 Ack（相对值）：_________
   - 第三次 ACK 包的 Seq（相对值）：_________
```

**练习 2：HTTP 请求方法识别** 📍

```
任务：
1. 对 httpbin.org 分别发送 GET 和 POST 请求
2. 在 Wireshark 中找到这两个请求的数据包
3. 记录以下信息：

GET 请求：
  - Host 头值：_________
  - User-Agent 值：_________
  - 请求 URI：_________

POST 请求：
  - Content-Type 值：_________
  - Content-Length 值：_________
  - 请求体内容：_________
```

**练习 3：DNS 查询类型识别** 📍

```
任务：
1. 清除 DNS 缓存
2. 执行 dig www.github.com A 或 nslookup www.github.com
3. 在 Wireshark 中分析 DNS 查询和响应

问题：
  - DNS 使用的是什么传输层协议？_________
  - 查询的目标端口是多少？_________
  - 响应中包含几条 Answer Record？_________
  - CNAME 记录指向了哪个域名？_________
  - 最终的 A 记录 IP 地址是什么？_________
  - TTL 值是多少秒？_________
```

### 7.2 进阶练习

**练习 4：模拟网络故障诊断** 📍📍📍

```
场景描述：用户报告无法访问某个内部 Web 应用 http://internal-app.local:8080。
使用 Wireshark 捕获流量并诊断问题。

任务步骤：
1. 启动 Wireshark 捕获（过滤器: host <目标IP>）
2. 模拟访问（curl http://internal-app.local:8080）
3. 分析捕获结果并回答：

  问题 A：如果只看到 [SYN] 包，没有后续，最可能的原因是什么？
  答：_________________________________________

  问题 B：如果收到 [RST, ACK] 响应，说明什么？
  答：_________________________________________

  问题 C：如果 [SYN] → [SYN,ACK] → [ACK] 完成，但之后没有 HTTP 响应，
          可能是什么原因？
  答：_________________________________________
```

**练习 5：TCP 窗口分析** 📍📍📍

```
场景：解译TCP流量控制机制

任务：
1. 下载一个大文件（如 Ubuntu ISO 或大型视频文件）
2. 同时使用 Wireshark 捕获（使用过滤器：tcp）
3. 使用 Wireshark 的 IO Graph 功能绘制吞吐量图
4. 分析 TCP 窗口大小的变化

问题：
  - 初始窗口大小是多少？_________
  - 窗口大小如何随传输过程变化？描述趋势_________
  - 是否观察到零窗口通告（Zero Window）？在数据包编号：_________
  - 是否观察到窗口缩放因子（Window Scale）的使用？值是多少？_________
  - 使用 Statistics → TCP Stream Graph → Window Scaling 可视化窗口变化
```

**练习 6：ARP 欺骗模拟与检测** 📍📍📍📍

```
场景：在实验环境中模拟 ARP 攻击并学习检测方法

⚠️ 警告：本实验仅限在隔离的实验网络中进行！不得在生产网络中操作！

任务（使用虚拟机完成）：
1. 搭建两个虚拟机的内部网络
2. 在 VM1 上使用 arpspoof 工具进行 ARP 欺骗
   sudo arpspoof -i eth0 -t 目标IP 伪装IP
3. 在 VM2 上使用 Wireshark 捕获 ARP 流量
4. 观察并记录 ARP 缓存的变化
   arp -a  # 欺骗前后各执行一次
5. 在 Wireshark 中识别 ARP 欺骗的特征数据包
6. 撰写 200 字以上的分析报告
```

### 7.3 综合项目

**项目：完整网络会话分析报告** 📍📍📍📍📍

```
任务描述：
在一次完整的网络浏览会话中（访问 3 个不同网站），使用 Wireshark 捕获所有流量，
然后撰写一份包含以下内容的分析报告：

报告结构：
1. 概述（100 字）：实验目的和方法
2. 协议分布统计：使用 Protocol Hierarchy 统计各协议占比
3. TCP 连接分析：
   - 列出所有 TCP 连接（源IP、目标IP、端口、持续时间）
   - 分析一个完整的三次握手过程（截图标出关键字段）
   - 是否存在 TCP 重传或异常情况？
4. HTTP 分析：
   - 列出所有 HTTP 请求（方法、URL、响应码）
   - 请求-响应时间最长的资源是哪个？
   - 是否使用了 HTTP/2 或 HTTP/3？
5. DNS 分析：
   - 共查询了哪些域名？
   - DNS 查询的平均响应时间是多少？
6. 安全观察：
   - 是否有明文传输的敏感信息？
   - 是否有异常的 ARP 活动？
7. 总结与发现的网络问题

提交格式：PDF 或 Markdown，包含截图和数据分析
```

---

## ❓ FAQ 常见问题

<details>
<summary><b>Q1：为什么我启动 Wireshark 后看不到任何网卡？</b></summary>

**常见原因及解决方案**：

1. **权限不足**：必须以管理员权限运行 Wireshark
   - Windows：右键 Wireshark → 以管理员身份运行
   - Linux：`sudo wireshark`

2. **Npcap/WinPcap 未安装或损坏**
   ```bash
   # 重新安装 Npcap（以管理员身份）
   # 安装时勾选 "Support raw 802.11 traffic" 和 
   # "Install Npcap in WinPcap API-compatible Mode"
   ```

3. **安全软件拦截**：某些杀毒软件/防火墙可能阻止 Npcap 驱动
   - 暂时禁用安全软件测试
   - 将 Npcap 加入白名单
</details>

<details>
<summary><b>Q2：混杂模式下为什么看不到其他设备之间的流量？</b></summary>

这与网络拓扑有关：

- **集线器（Hub）网络**：所有端口共享同一冲突域，混杂模式可以看到所有流量
- **交换机（Switch）网络**：交换机会学习 MAC 地址表，只将数据帧发送到目标端口

要捕获交换机其他端口的流量，需要使用端口镜像：
```
交换机配置示例（Cisco）：
monitor session 1 source interface GigabitEthernet0/1 both
monitor session 1 destination interface GigabitEthernet0/24
```

现代网络几乎全部使用交换机，所以正常情况下混杂模式只能看到：
- 本机收发的单播帧
- 广播帧
- 组播帧
</details>

<details>
<summary><b>Q3：怎样减少捕获数据包的数量来提高分析效率？</b></summary>

三种策略：

1. **捕获前**：使用捕获过滤器（BPF 语法）
   ```
   tcp port 80 or tcp port 443
   ```

2. **捕获中**：启用自动停止条件
   - 按包数量：捕获 10000 个包后自动停止
   - 按时间：捕获 60 秒后自动停止
   - 按文件大小：文件达到 100MB 自动停止

3. **捕获后**：使用显示过滤器
   ```
   http.request.method == "GET"
   ```
   然后导出过滤后的数据：文件 → 导出特定分组 → 仅显示的数据包
</details>

<details>
<summary><b>Q4：Wireshark 显示的 TCP Seq/Ack 数字为什么从 0 开始？</b></summary>

Wireshark 默认使用**相对序列号（Relative Sequence Numbers）**以提高可读性。

- **相对序列号**：从 0 开始编号，方便阅读
- **绝对序列号**：TCP 实际的随机初始序列号（ISN），32 位数字

你可以切换显示模式：
```
编辑(Edit) → 首选项(Preferences) → Protocols → TCP
  → ☐ 相对序列号 (Relative sequence numbers)
    取消勾选即可显示绝对序列号
```

这个选项取消后，你将看到类似 `Sequence Number: 2876451231` 的真实值。
</details>

<details>
<summary><b>Q5：抓到的数据包文件太大怎么办？</b></summary>

使用 editcap 和 tshark 工具进行后处理：

```bash
# 1. 提取前 10000 个包
editcap -r large.pcapng first10k.pcapng 1-10000

# 2. 按时间范围提取（YYYY-MM-DD HH:MM:SS 格式）
editcap -A "2026-06-07 14:30:00" -B "2026-06-07 14:35:00" \
  -r large.pcapng subset.pcapng

# 3. 只保留包头（删除 payload）
editcap -C 64 -r large.pcapng headers_only.pcapng

# 4. 按显示过滤器提取
tshark -r large.pcapng -Y "http" -w http_only.pcapng

# 5. 分割为大文件（每 100MB 一个）
editcap -c 100000 large.pcapng split_output.pcapng
```

> ⚠️ 注意：pcapng 格式的文件包含更多元数据，如果需要兼容旧版工具，可以导出为 pcap 格式：
> ```bash
> editcap -F pcap -r input.pcapng output.pcap
> ```
</details>

<details>
<summary><b>Q6：为什么有些 TCP 包旁边有黑色/红色标记？</b></summary>

Wireshark 使用颜色标记来帮助快速识别异常数据包：

| 颜色 | 含义 | 示例 |
|------|------|------|
| 🔴 红底黑字 | RST 包（连接重置） | 连接被拒绝 |
| ⚫ 黑底红字 | TCP 重传 | 网络丢包 |
| ⚫ 黑底黄字 | TCP 乱序包 | 包到达顺序错乱 |
| ⚫ 黑底绿字 | TCP Keep-Alive | 连接保活 |

可以在 `视图(View)` → `着色规则(Coloring Rules)` 中查看和自定义规则。
</details>

<details>
<summary><b>Q7：网络延迟高，如何使用 Wireshark 定位问题？</b></summary>

**分析步骤**：

1. **计算初始 RTT**
   - 查看三次握手时间差 → `tcp.analysis.initial_rtt` 显示过滤器
   - 或手动计算 SYN 到 SYN+ACK 的时间差

2. **使用 TCP 流图**
   - `统计(Statistics)` → `TCP 流图(TCP Stream Graph)` → `往返时间(Round Trip Time)`
   - 观察 RTT 的趋势和峰值

3. **检查应用层延迟**
   - HTTP：显示过滤器 `http.time > 1` 查找响应时间大于 1 秒的请求
   - 使用 `统计(Statistics)` → `HTTP` → `请求(Request)` 批量查看

4. **检查重传率**
   ```bash
   # 计算重传率
   tshark -r capture.pcapng -Y "tcp.analysis.retransmission" | wc -l
   # 除以总 TCP 包数量，得到重传率
   tshark -r capture.pcapng -Y "tcp" | wc -l
   ```

5. **时间分析**
   - 设置 `Time Display Format` 为 `Seconds Since Previous Displayed Packet`
   - 快速定位间隔异常大的数据包
</details>

<details>
<summary><b>Q8：HTTPS 流量能否在 Wireshark 中解密查看？</b></summary>

可以，但需要满足以下条件之一：

**方法一：使用 SSLKEYLOGFILE（推荐）**

```bash
# Linux/macOS
export SSLKEYLOGFILE=~/sslkeylog.txt

# Windows PowerShell
$env:SSLKEYLOGFILE = "C:\Users\用户名\sslkeylog.txt"

# 重启浏览器后，在 Wireshark 中导入
# 编辑(Edit) → 首选项(Preferences) → Protocols → TLS
# → (Pre)-Master-Secret log filename → 选择 sslkeylog.txt
```

**方法二：使用服务器私钥（限 RSA 密钥交换）**

- 仅适用于使用 RSA 密钥交换的 TLS 连接（现代 TLS 1.3 已废弃此方式）
- 需要在 Wireshark 中配置 RSA 私钥文件路径

**方法三：中间人代理**

- 使用 Fiddler、mitmproxy、Burp Suite 等工具
- 注意：这在技术上等同于中间人攻击，仅限授权测试使用

> ⚠️ 重要提醒：解密网络流量必须符合法律法规和公司政策。未经授权解密他人流量属于违法行为。
</details>

---

## 📊 总结与检查清单

### 本章核心要点回顾

1. **混杂模式**使网卡能接收所有经过的数据帧，但在交换式网络中需要通过 SPAN 才能捕获其他设备的流量。

2. **捕获引擎**（Npcap/WinPcap/libpcap）是 Wireshark 与网卡硬件之间的桥梁，负责底层数据包的抓取。

3. **捕获过滤器 vs 显示过滤器**：
   - 捕获过滤器在抓包时过滤（BPF 语法），不可恢复被丢弃的数据。
   - 显示过滤器在分析时过滤，不影响捕获数据完整性。

4. **TCP 三次握手**是连接建立的基础：
   - SYN (Seq=x) → SYN+ACK (Seq=y, Ack=x+1) → ACK (Seq=x+1, Ack=y+1)
   - 通过分析标志位、序列号和确认号可诊断连接建立问题。

5. **HTTP 分析**重点关注请求方法、状态码、请求/响应头和响应时间。

6. **DNS 分析**关注查询类型、响应记录和 TTL 值，DNS 使用 UDP 53 端口。

7. **ARP 分析**用于诊断局域网连通性问题，注意广播请求和单播应答的特征。

### 技能掌握自检清单

在进入下一章之前，请逐项检查：

**基础操作**
- [ ] 能够以管理员权限启动 Wireshark
- [ ] 能够正确选择网络接口并启动/停止捕获
- [ ] 能够设置捕获过滤器和显示过滤器
- [ ] 能够保存和导出捕获文件（pcapng/pcap 格式）
- [ ] 能够使用"追踪流"功能查看完整会话

**TCP 分析**
- [ ] 能够从数据包列表中识别三次握手的三个包
- [ ] 能够说出 SYN、SYN+ACK、ACK 包的特征（标志位、序列号关系）
- [ ] 能够识别 TCP RST、重传、零窗口等异常情况
- [ ] 能够使用 Wireshark 内置的 TCP 分析功能

**HTTP 分析**
- [ ] 能够识别 HTTP 请求和响应的基本结构
- [ ] 能够解释常见 HTTP 状态码（200/301/404/500 等）的含义
- [ ] 能够使用 HTTP 流追踪功能查看完整交互
- [ ] 能够分析请求-响应时间

**DNS 分析**
- [ ] 能够区分 DNS 查询和响应数据包
- [ ] 能够识别 A、AAAA、CNAME、MX 等常见记录类型
- [ ] 能够理解 DNS 事务 ID 的匹配机制
- [ ] 能够解释 TTL 的含义

**ARP 分析**
- [ ] 能够区分 ARP 请求（opcode=1）和应答（opcode=2）
- [ ] 能够描述 ARP 广播请求和单播应答的过程
- [ ] 能够识别免费 ARP 的特征
- [ ] 了解 ARP 欺骗的基本原理

**命令行工具**
- [ ] 能够使用 tshark 进行命令行抓包
- [ ] 能够使用 editcap 处理后处理捕获文件
- [ ] 能够使用 capinfos 查看捕获文件信息

```bash
# 快速自测：使用 capinfos 查看刚才的捕获文件
capinfos your_capture.pcapng
```

---

### 📖 延伸阅读

| 资源 | 类型 | 说明 |
|------|------|------|
| [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html_chunked/) | 📄 官方文档 | 最权威的使用手册 |
| [Wireshark Display Filters Reference](https://www.wireshark.org/docs/dfref/) | 📄 参考 | 显示过滤器完整参考 |
| [TCP/IP Illustrated, Volume 1](https://en.wikipedia.org/wiki/TCP/IP_Illustrated) | 📚 书籍 | TCP/IP 协议圣经 |
| [RFC 793 - TCP](https://tools.ietf.org/html/rfc793) | 📄 RFC | TCP 协议规范 |
| [RFC 1035 - DNS](https://tools.ietf.org/html/rfc1035) | 📄 RFC | DNS 协议规范 |
| [RFC 826 - ARP](https://tools.ietf.org/html/rfc826) | 📄 RFC | ARP 协议规范 |
| [PacketLife.net](https://packetlife.net/) | 🌐 网站 | 优秀的数据包分析社区 |
| [Chris Greer's YouTube](https://www.youtube.com/@ChrisGreer) | 🎥 视频 | Wireshark 专家教程 |

---

> **下一章预告**：第06章将学习 Wireshark 的高级显示过滤器、统计功能和专家系统，以及如何使用 Wireshark 进行网络性能分析。

---

*文档版本：v1.0 | 最后更新：2026年6月7日 | 适用 Wireshark 版本：4.0+*
