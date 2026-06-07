# 第07章 使用 Wireshark 安装、配置和分析网络流量

> **课程系列**：Wireshark 网络分析入门指南  
> **章节编号**：第07章  
> **难度等级**：入门 / 初级  
> **建议课时**：4 学时（180 分钟）  
> **实验类型**：动手实操  
> **适用对象**：网络安全初学者、网络运维工程师、计算机专业学生

---

## 目录

1. [学习目标](#1-学习目标)
2. [背景知识](#2-背景知识)
   - [2.1 Wireshark 简介与发展历程](#21-wireshark-简介与发展历程)
   - [2.2 Wireshark 架构概览](#22-wireshark-架构概览)
   - [2.3 各平台安装差异综述](#23-各平台安装差异综述)
   - [2.4 抓包原理与 libpcap / Npcap / WinPcap](#24-抓包原理与-libpcap--npcap--winpcap)
   - [2.5 数据包分析的基本概念](#25-数据包分析的基本概念)
3. [实验环境](#3-实验环境)
4. [实验步骤](#4-实验步骤)
   - [4.1 Linux 平台安装详解](#41-linux-平台安装详解)
   - [4.2 Windows 平台安装详解](#42-windows-平台安装详解)
   - [4.3 权限配置与用户组管理](#43-权限配置与用户组管理)
   - [4.4 网络接口选择与配置](#44-网络接口选择与配置)
   - [4.5 首次抓包实操](#45-首次抓包实操)
   - [4.6 基本流量分析入门](#46-基本流量分析入门)
   - [4.7 高级功能初探](#47-高级功能初探)
5. [解题技巧](#5-解题技巧)
6. [防御措施](#6-防御措施)
7. [课后练习](#7-课后练习)
8. [常见问题 FAQ](#8-常见问题-faq)
9. [本章总结与检查清单](#9-本章总结与检查清单)

---

## 1. 学习目标

通过本章的学习与实验，你应该能够：

| 序号 | 能力目标 | 掌握程度 |
|:----:|---------|:------:|
| 1 | 理解 Wireshark 的架构设计、核心组件及工作流程 | ⭐⭐⭐ |
| 2 | 掌握在 **Linux（Debian/Ubuntu、RHEL/CentOS）** 上通过 `apt` / `yum` 安装 Wireshark 的完整流程 | ⭐⭐⭐ |
| 3 | 掌握在 **Windows 10/11** 上安装 Wireshark 及 Npcap 驱动的完整流程 | ⭐⭐⭐ |
| 4 | 理解各平台间的安装差异，能独立排查安装过程中的常见问题 | ⭐⭐ |
| 5 | 掌握非 root 用户抓包权限配置方法（`dumpcap` + 用户组） | ⭐⭐⭐ |
| 6 | 能够正确选择网络接口，设置抓包过滤器，完成首次抓包 | ⭐⭐⭐ |
| 7 | 能够对流经目标接口的流量进行基本分析（协议层次、IP 会话、HTTP/DNS 请求） | ⭐⭐ |
| 8 | 理解流量分析中的伦理边界与防御措施 | ⭐⭐ |

---

## 2. 背景知识

### 2.1 Wireshark 简介与发展历程

**Wireshark** 是当今世界上最著名、最广泛使用的开源网络协议分析器。它的前身叫 **Ethereal**，由 Gerald Combs 于 1998 年首次发布。2006 年 5 月，由于商标原因，项目正式更名为 Wireshark。经过二十多年的持续发展，Wireshark 已成为网络工程师、安全分析师和系统管理员的"瑞士军刀"。

> 📌 **关键里程碑**：
> - **1998 年**：Gerald Combs 发布 Ethereal 0.2.0
> - **2006 年**：项目更名为 Wireshark，发布 Wireshark 1.0
> - **2015 年**：Wireshark 2.0 发布，引入全新的 Qt UI
> - **2022 年**：Wireshark 发布 4.0 版本，性能与界面大幅优化
> - **至今**：Wireshark 基金会持续推动项目维护，已有超过 3000 种协议解析支持

Wireshark 的核心价值在于：

- **开源免费**：基于 GPLv2 许可证发布，任何人都可以免费下载、使用甚至修改源码
- **跨平台**：支持 Windows、Linux、macOS、FreeBSD 等主流操作系统
- **协议覆盖极广**：内置超过 3000 种网络协议的解析器
- **社区活跃**：拥有庞大的用户社区和丰富的学习资源
- **可扩展性强**：支持 Lua 脚本编写自定义解析器

### 2.2 Wireshark 架构概览

理解 Wireshark 的架构对于后续安装配置和问题排查至关重要。Wireshark 采用**分层模块化**的设计理念，其逻辑架构可分为以下几个层次：

```
┌──────────────────────────────────────────────────┐
│                   图形用户界面 (GUI)                 │
│         Qt Framework  /  TShark (命令行)            │
├──────────────────────────────────────────────────┤
│              核心引擎 (Core Engine)                 │
│  ┌──────────────┐  ┌──────────────┐               │
│  │  协议解析器    │  │  过滤器引擎   │               │
│  │  (Dissectors) │  │  (Display /   │               │
│  │   3000+ 协议   │  │   Capture)   │               │
│  └──────────────┘  └──────────────┘               │
├──────────────────────────────────────────────────┤
│             文件 I/O (pcap / pcapng)               │
│           读取/写入抓包文件、合并、导出               │
├──────────────────────────────────────────────────┤
│          捕获引擎 (Capture Engine)                  │
│          dumpcap  ──── 实际抓包进程                  │
├──────────────────────────────────────────────────┤
│          底层抓包库 (Packet Capture Library)        │
│    libpcap (Linux/macOS) / Npcap (Windows)        │
├──────────────────────────────────────────────────┤
│              操作系统内核 / 网卡驱动                  │
│     Berkeley Packet Filter (BPF) / RAW Socket     │
└──────────────────────────────────────────────────┘
```

**各组件功能说明**：

| 组件 | 功能描述 |
|------|---------|
| **Qt GUI / TShark** | 提供图形化操作界面；TShark 是命令行终端版本，适用于服务器环境或自动化脚本 |
| **Core Engine** | 核心调度引擎，协调协议解析、过滤匹配、数据展示等逻辑 |
| **Dissectors** | 协议解析器集合，每种协议对应一个解析器，负责将原始字节解析为人类可读的结构化信息 |
| **Display Filter Engine** | 显示过滤器，使用 `display filter` 语法对已捕获的数据包进行筛选 |
| **Capture Filter Engine** | 抓包过滤器，使用 BPF（Berkeley Packet Filter）语法在抓包阶段过滤数据，减少资源占用 |
| **dumpcap** | 实际执行抓包工作的独立进程，可以以 root 权限运行而 GUI 以普通用户运行，实现权限分离 |
| **libpcap / Npcap / WinPcap** | 平台相关的底层抓包库，提供统一的 API 接口，屏蔽操作系统差异 |
| **pcap / pcapng** | 抓包文件格式。`pcapng`（pcap Next Generation）是新一代格式，支持多接口、注释、统计信息等高级特性 |

> 🔑 **关键理解**：Wireshark GUI 本身并不直接抓包——真正的抓包工作由 `dumpcap` 进程完成。这种**权限分离**的设计使得 GUI 不需要 root 权限，大幅提升了安全性。

### 2.3 各平台安装差异综述

Wireshark 在不同操作系统上的安装方式存在较大差异，主要体现在以下几个方面：

| 对比维度 | Linux (Debian/Ubuntu) | Linux (RHEL/CentOS) | Windows 10/11 |
|---------|----------------------|---------------------|---------------|
| **安装工具** | `apt` / `apt-get` | `yum` / `dnf` | 图形化安装程序 (.exe) |
| **抓包库** | libpcap（系统自带或依赖安装） | libpcap（通常预装） | Npcap（必须单独安装） |
| **包名** | `wireshark` | `wireshark` | `Wireshark-x.x.x-x64.exe` |
| **权限管理** | `wireshark` 用户组 + `dumpcap` | `wireshark` 用户组 + `dumpcap` | Npcap 驱动 + 管理员权限 |
| **UI 框架** | Qt（自动安装依赖） | Qt（自动安装依赖） | Qt（内置在安装包中） |
| **命令行工具** | `tshark`、`dumpcap`、`capinfos`、`editcap`、`mergecap` 等 | 同左 | 同左（安装时可选） |
| **USB 抓包** | 需要 `usbmon` 内核模块 | 需要 `usbmon` 内核模块 | 需要 `USBPcap` 组件 |
| **更新方式** | `apt upgrade` / `yum update` | `dnf update` | 手动下载新版本或自动更新 |

**核心差异解析**：

1. **抓包库差异**：Linux 使用 libpcap，这是 tcpdump 项目的一部分，与内核 BPF 虚拟机紧密集成；Windows 使用 Npcap（WinPcap 的继任者），它是一个 NDIS 6.x 网络驱动，以内核级服务形式运行。

2. **权限模型差异**：Linux 通过将用户加入 `wireshark` 组并设置 `dumpcap` 的 capabilities 来实现细粒度的权限控制；Windows 需要安装 Npcap 驱动并以管理员权限运行 Wireshark 或 Npcap 服务。

3. **安装灵活性差异**：Linux 通过包管理器自动处理所有依赖关系，一条命令即可完成安装；Windows 安装程序提供交互式向导，用户需要手动选择需要安装的组件。

> ⚠️ **注意事项**：
> - Windows 上不要同时安装 WinPcap 和 Npcap，会产生冲突。推荐使用 Npcap（WinPcap 自 2013 年后已停止更新）
> - Linux 上安装 Wireshark 时，包管理器的交互式配置界面会询问"是否允许非 root 用户抓包"，建议选择**"是"**

### 2.4 抓包原理与 libpcap / Npcap / WinPcap

要深入理解 Wireshark 的工作方式，必须先了解底层抓包库的运作原理。

#### libpcap（Linux / macOS / Unix）

`libpcap`（Packet Capture Library）由 Lawrence Berkeley National Laboratory 开发，提供了一套统一的 API 用于网络数据包捕获。其核心工作流程如下：

```
应用程序 (Wireshark / tcpdump)
        │
        │  pcap_open_live()、pcap_loop()、pcap_dispatch()
        ▼
    libpcap 库
        │
        │  BPF 字节码注入内核
        ▼
    Linux 内核
        ├── AF_PACKET socket (packet socket)
        ├── BPF (Berkeley Packet Filter) 虚拟机
        └── 网卡驱动 (NIC Driver)
                │
                │  混杂模式 (Promiscuous Mode)
                ▼
            物理网络
```

**关键机制**：

- **AF_PACKET Socket**：Linux 从 2.2 内核版本引入的套接字类型，允许应用程序在数据链路层直接收发原始数据包
- **BPF 虚拟机**：内核中的字节码解释器，在数据包到达内核的早期阶段就执行过滤逻辑，有效减少不必要的上下文切换和内存拷贝
- **混杂模式（Promiscuous Mode）**：网卡默认只接收目的 MAC 地址为自己的帧；开启混杂模式后，网卡会将所有收到的帧（包括发给其他主机的）都交给操作系统处理

#### Npcap（Windows）

`Npcap` 是 Nmap 项目开发的新一代 Windows 数据包捕获库，完全取代了已停止维护的 WinPcap。其架构如下：

```
应用程序 (Wireshark)
        │
        │  Packet.dll (用户态 API)
        ▼
    Npcap 用户态 DLL
        │
        │  IOCTL 接口
        ▼
    Windows 内核
        ├── Npcap NDIS 6.x Lightweight Filter (LWF) Driver
        ├── NPF (NetGroup Packet Filter) 驱动
        └── NDIS (Network Driver Interface Specification)
                │
                ▼
            网卡驱动
```

**Npcap 相对于 WinPcap 的改进**：

| 特性 | WinPcap | Npcap |
|------|:------:|:-----:|
| Windows 10/11 支持 | 部分兼容 | 完全兼容 |
| NDIS 6.x 驱动 | 不支持 | 支持 |
| 环回接口抓包 | 不支持 | 支持 |
| 原始 802.11 抓包 | 受限 | 支持（需兼容网卡） |
| 定期安全更新 | 无 | 有 |
| 静默安装支持 | 不支持 | 支持 |

### 2.5 数据包分析的基本概念

在正式开始实验之前，我们先梳理几个关键概念：

#### 数据包（Packet）的层次结构

在 TCP/IP 协议栈中，数据以分层封装的方式传输。以一次 HTTP 请求为例：

```
┌─────────────────────────────────────────┐
│  Ethernet 头部 (14 字节)                   │  ← 链路层
│  源 MAC / 目的 MAC / EtherType           │
├─────────────────────────────────────────┤
│  IP 头部 (20-60 字节)                      │  ← 网络层
│  源 IP / 目的 IP / 协议类型 / TTL          │
├─────────────────────────────────────────┤
│  TCP 头部 (20-60 字节)                     │  ← 传输层
│  源端口 / 目的端口 / SEQ / ACK / Flags     │
├─────────────────────────────────────────┤
│  HTTP 头部 + 载荷                          │  ← 应用层
│  GET /index.html HTTP/1.1               │
│  Host: www.example.com                  │
└─────────────────────────────────────────┘
```

Wireshark 的工作就是**逐层剥离这些封装**，将原始二进制数据解析为人类可读的信息。

#### 两种过滤器

| 过滤器类型 | 作用阶段 | 语法 | 典型场景 |
|-----------|---------|------|---------|
| **Capture Filter**（抓包过滤器） | 抓包阶段，在数据包到达 `dumpcap` 时就过滤 | BPF 语法 | 需要长时间抓包但只关心特定流量 |
| **Display Filter**（显示过滤器） | 显示阶段，对所有已抓取的数据进行筛选 | Wireshark 专有语法 | 在大量数据中快速定位感兴趣的包 |

**Capture Filter 示例**（BPF 语法）：
```
host 192.168.1.100                    # 只抓取特定主机的流量
port 80                               # 只抓取 HTTP 流量
tcp and not port 22                   # 抓取 TCP 但排除 SSH
net 192.168.1.0/24                    # 只抓取特定子网
```

**Display Filter 示例**（Wireshark 语法）：
```
ip.addr == 192.168.1.100              # 显示与特定 IP 相关的所有包
tcp.port == 443                       # 显示特定端口的包
http.request.method == "GET"          # 只显示 HTTP GET 请求
dns.qry.name contains "example"       # DNS 查询中包含特定域名
tcp.flags.syn == 1 and tcp.flags.ack == 0   # 只显示 TCP SYN 包
frame contains "password"             # 在包内容中搜索关键字
```

---

## 3. 实验环境

### 3.1 环境规划

本章实验需要准备以下环境：

| 环境项 | 要求 | 备注 |
|-------|-----|------|
| **物理机 OS** | Windows 10/11 或 Linux | 作为 Wireshark 安装主机 |
| **虚拟机软件** | VirtualBox / VMware | 可选，用于搭建 Linux 实验环境 |
| **虚拟机 OS** | Ubuntu 22.04 / CentOS Stream 9 | 至少一台 Linux 虚拟机用于 Linux 安装实验 |
| **Wireshark 版本** | 4.0 或更高版本 | 推荐使用最新稳定版 |
| **Npcap 版本** | 1.70 或更高版本 | Windows 平台必需 |
| **网络连接** | 可访问互联网 | 用于下载安装包和触发真实的网络流量 |
| **额外工具** | `curl`、`ping`、`nslookup`、`traceroute` | 系统通常已预装 |

### 3.2 推荐实验拓扑

```
┌────────────────────────────────────────────────┐
│                互联网 (Internet)                  │
│                     │                            │
│               [路由器/网关]                        │
│                     │                            │
│          ┌──────────┴──────────┐                │
│          │                     │                │
│     ┌────▼────┐          ┌─────▼────┐           │
│     │  Linux  │          │ Windows  │           │
│     │  VM     │          │  主机     │           │
│     │ ens33   │          │ Ethernet │           │
│     └─────────┘          └──────────┘           │
│          │                                      │
│    Wireshark (Linux)    Wireshark (Windows)     │
│    抓包目标接口: ens33   抓包目标接口: Ethernet    │
└────────────────────────────────────────────────┘

最简单的实验拓扑：仅需一台主机即可开始实验！
```

> 💡 **提示**：如果你只有一台物理机，完全可以直接在该机器上安装 Wireshark 进行实验。本章同时提供 Linux 和 Windows 两种安装指南，你可以根据自己的操作系统选择对应的小节进行学习。

### 3.3 环境检查脚本

在开始安装前，建议先运行以下命令检查当前系统状态：

**Linux 环境检查**：

```bash
# 检查操作系统版本
echo "=== 操作系统信息 ==="
cat /etc/os-release | head -5

# 检查内核版本
echo "=== 内核版本 ==="
uname -r

# 检查网卡信息
echo "=== 网络接口列表 ==="
ip addr show
# 或使用旧命令
# ifconfig -a

# 检查是否已安装 libpcap
echo "=== libpcap 检查 ==="
dpkg -l | grep libpcap 2>/dev/null || rpm -qa | grep libpcap 2>/dev/null || echo "未检测到 libpcap（安装 Wireshark 时将自动安装）"

# 检查当前用户及其组
echo "=== 当前用户信息 ==="
whoami
id
```

**Windows 环境检查**（在 PowerShell 中运行）：

```powershell
# 操作系统版本
Write-Host "=== 操作系统信息 ===" -ForegroundColor Cyan
Get-ComputerInfo | Select-Object WindowsVersion, OsName, OsArchitecture | Format-List

# 网卡信息
Write-Host "=== 网络适配器列表 ===" -ForegroundColor Cyan
Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed | Format-Table -AutoSize

# 检查是否已安装 Npcap 或 WinPcap
Write-Host "=== 抓包驱动检查 ===" -ForegroundColor Cyan
Get-WmiObject Win32_Product | Where-Object { $_.Name -like "*pcap*" -or $_.Name -like "*Npcap*" } | Select-Object Name, Version
```

---

## 4. 实验步骤

### 4.1 Linux 平台安装详解

#### 4.1.1 Debian / Ubuntu 系列（使用 apt）

**第一步：更新软件包列表**

```bash
sudo apt update
```

**第二步：安装 Wireshark**

```bash
sudo apt install -y wireshark
```

在执行上述命令的过程中，系统会自动解决所有依赖关系，包括安装 `libpcap`、`Qt` 库等。安装过程中会弹出一个**交互式配置界面**：

```
┌───────────────────────────┤ Configuring wireshark-common ├───────────────────────────┐
│                                                                                      │
│ Should non-superusers be able to capture packets?                                     │
│                                                                                      │
│ Dumpcap can be installed in a way that allows members of the "wireshark" system      │
│ group to capture packets. This is recommended over the alternative of running        │
│ Wireshark/TShark directly as root, because less of the code will run with elevated   │
│ privileges.                                                                          │
│                                                                                      │
│ Enabling this feature can be a security risk, so it is disabled by default. If in    │
│ doubt, it is suggested to leave it disabled.                                         │
│                                                                                      │
│                         <Yes>                        <No>                             │
│                                                                                      │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

**🔑 关键选择**：请使用 **Tab 键**选择 `<Yes>`，然后按 **Enter** 确认。这将创建 `wireshark` 系统组，允许该组的成员进行抓包操作而不需要 root 权限。

**第三步：将当前用户加入 wireshark 组**

```bash
sudo usermod -a -G wireshark $USER
```

**⚠️ 重要**：添加用户组后**必须重新登录**（logout 再 login）才能生效，或者执行以下命令立即生效：

```bash
# 在当前 shell 会话中临时生效（重新登录后永久生效）
newgrp wireshark
```

**第四步：验证安装**

```bash
# 检查 Wireshark 版本
wireshark --version

# 检查 tshark 版本
tshark --version

# 检查 dumpcap 权限
ls -la $(which dumpcap)
# 预期输出类似：-rwxr-xr-- 1 root wireshark ... /usr/bin/dumpcap
```

**第五步：检查 capabilities**

```bash
# 确认 dumpcap 具有正确的 capabilities
getcap /usr/bin/dumpcap
# 预期输出：/usr/bin/dumpcap cap_net_raw,cap_net_admin+eip
```

如果上述命令没有输出，说明 capabilities 未正确设置。手动设置：

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap
```

**第六步：启动 Wireshark GUI**

```bash
# 从终端启动 Wireshark GUI
wireshark &

# 或者使用命令行版本
tshark -D    # 列出所有可用的网络接口
```

#### 4.1.2 RHEL / CentOS / Fedora 系列（使用 yum / dnf）

**第一步：启用 EPEL 仓库（仅 CentOS / RHEL 需要）**

Wireshark 位于 EPEL（Extra Packages for Enterprise Linux）仓库中，需要先启用：

```bash
# CentOS 7 / RHEL 7
sudo yum install -y epel-release

# CentOS Stream 8/9 / RHEL 8/9
sudo dnf install -y epel-release

# Fedora（默认已包含 Wireshark，无需 EPEL）
# sudo dnf install -y wireshark
```

**第二步：安装 Wireshark**

```bash
# CentOS 7 / RHEL 7
sudo yum install -y wireshark wireshark-gnome

# CentOS Stream 8+ / RHEL 8+ / Fedora
sudo dnf install -y wireshark
```

> 📝 **说明**：`wireshark-gnome` 包提供 GUI 界面。如果你只在服务器环境使用命令行，可以只安装 `wireshark` 包。

**第三步：将用户加入 wireshark 组**

```bash
sudo usermod -a -G wireshark $USER

# 或手动添加 pcap 组（部分发行版使用此组）
sudo groupadd pcap 2>/dev/null
sudo usermod -a -G pcap $USER
```

**第四步：配置 dumpcap 权限**

```bash
sudo chgrp wireshark /usr/sbin/dumpcap
sudo chmod 750 /usr/sbin/dumpcap
sudo setcap cap_net_raw,cap_net_admin+eip /usr/sbin/dumpcap
```

**第五步：验证安装**

```bash
wireshark --version
tshark --version
getcap /usr/sbin/dumpcap
# 预期输出：/usr/sbin/dumpcap cap_net_raw,cap_net_admin+eip
```

#### 4.1.3 Linux 安装常见故障排查

| 问题现象 | 原因分析 | 解决方案 |
|---------|---------|---------|
| `E: Unable to locate package wireshark` | 软件源未更新或未启用 universe 仓库 | `sudo apt update && sudo apt install software-properties-common && sudo add-apt-repository universe && sudo apt update` |
| 安装后无法启动 GUI | 缺少 X11 显示环境 | SSH 连接时使用 `ssh -X` 或 `ssh -Y`；检查 `echo $DISPLAY` |
| `There are no interfaces on which a capture can be done` | 未加入 wireshark 组或未重新登录 | 重新登录或执行 `newgrp wireshark` |
| dumpcap 报错 `Permission denied` | capabilities 未正确设置 | `sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap` |
| `dpkg` 配置中断 | 之前在交互界面选择了 "No" | `sudo dpkg-reconfigure wireshark-common` 重新配置 |

### 4.2 Windows 平台安装详解

#### 4.2.1 下载安装包

**方式一：官网下载（推荐）**

1. 打开浏览器访问 Wireshark 官方网站：`https://www.wireshark.org/download.html`
2. 选择 **Windows Installer (64-bit)**，下载最新稳定版本
3. 下载文件的命名格式：`Wireshark-x.x.x-x64.exe`

**方式二：使用 winget（Windows 11 / Windows 10 1809+）**

```powershell
# 搜索 Wireshark
winget search wireshark

# 安装 Wireshark（自动安装 Npcap 依赖）
winget install --id WiresharkFoundation.Wireshark -e --accept-source-agreements
```

**方式三：使用 Chocolatey**

```powershell
# 如果已安装 Chocolatey
choco install wireshark -y
```

#### 4.2.2 图形化安装步骤

**步骤 1：启动安装程序**

双击下载的 `Wireshark-x.x.x-x64.exe`，如有 UAC 提示，点击**"是"**允许运行。

**步骤 2：欢迎页面**

点击 **Next**。

**步骤 3：许可协议**

阅读 GNU General Public License v2，点击 **I Agree**。

**步骤 4：选择组件**

```
┌─────────────────────────────────────────────────────┐
│ Choose Components                                    │
│                                                     │
│ ☑ Wireshark              - 主程序（必需）             │
│ ☑ TShark                 - 命令行抓包工具（推荐）      │
│ ☑ Wireshark 1 Plugin     - 传统插件（可选）            │
│ ☑ Tools                  - 辅助工具集                │
│   ☑ editcap              - 编辑抓包文件               │
│   ☑ mergecap             - 合并抓包文件               │
│   ☑ capinfos             - 查看抓包文件信息            │
│   ☑ rawshark             - 原始数据包处理             │
│   ☑ text2pcap            - 文本转 pcap               │
│   ☑ reordercap           - 重排抓包文件               │
│ ☑ Androiddump            - Android 日志抓包（可选）    │
│ ☑ SSHdump + Ciscodump    - 远程抓包（可选）            │
│ ☑ USBPcap                - USB 抓包（可选）            │
└─────────────────────────────────────────────────────┘
```

**推荐选择**：保持默认（全部选中），点击 **Next**。

**步骤 5：选择安装位置**

```
默认路径：C:\Program Files\Wireshark\
```

建议使用默认路径，点击 **Next**。

**步骤 6：Npcap 安装设置**

这是 Windows 安装中**最关键的步骤**之一：

```
┌─────────────────────────────────────────────────────┐
│ Install Npcap x.x                                     │
│                                                     │
│ ☑ Install Npcap x.x                                 │
│                                                     │
│ Npcap is a library for packet capture and sending   │
│ on Windows. It's required for capturing live        │
│ network traffic.                                    │
└─────────────────────────────────────────────────────┘
```

**必须勾选**，然后点击 **Next**。

Npcap 会启动自己的安装程序，需要单独配置：

```
┌─────────────────────────────────────────────────────────┐
│ Npcap x.x Setup                                          │
│                                                         │
│ Installation Options                                     │
│                                                         │
│ ☑ Support raw 802.11 traffic (and monitor mode)         │
│     for wireless adapters                                │
│                                                         │
│ ☑ Install Npcap in WinPcap API-compatible Mode          │
│     (Legacy loopback support disabled)                   │
│                                                         │
│ ☑ Restrict Npcap driver's access to Administrators only │
│     (Recommended for increased security)                 │
└─────────────────────────────────────────────────────────┘
```

**各选项说明与建议**：

| 选项 | 说明 | 建议 |
|------|-----|------|
| **Support raw 802.11 traffic** | 允许抓取 Wi-Fi 原始帧和开启监听模式 | 如涉及无线安全分析，建议勾选 |
| **Install Npcap in WinPcap API-compatible Mode** | 兼容旧版 WinPcap 程序（包括环回接口支持） | **建议勾选**，保证兼容性 |
| **Restrict access to Administrators only** | 仅管理员组可以抓包 | **生产环境建议勾选**；实验环境可取消以方便使用 |

**步骤 7：USBPcap 安装**

如果前面勾选了 USBPcap，安装程序会提示安装。根据需要选择是否安装。

**步骤 8：完成安装**

勾选 **Run Wireshark x.x.x**，点击 **Finish** 启动 Wireshark。

**步骤 9：首次启动验证**

Wireshark 启动后，主界面会出现网络接口列表。如果能正确显示接口信息，说明安装成功。

#### 4.2.3 Windows 安装常见故障排查

| 问题现象 | 原因分析 | 解决方案 |
|---------|---------|---------|
| 启动后看不到任何网络接口 | Npcap 未安装或安装失败 | 重新安装 Npcap：下载最新版 `npcap-x.x.exe` 单独安装 |
| 提示 `Npcap is not installed` | Npcap 服务未运行 | 以管理员身份运行 `sc start npcap` 或 `net start npcap` |
| 环回接口（Loopback）不可见 | Npcap 未以 WinPcap 兼容模式安装 | 重新安装 Npcap，勾选 **WinPcap API-compatible Mode** |
| Wi-Fi 接口无法抓包 | Npcap 未安装无线抓包支持 | 重新安装 Npcap，勾选 **Support raw 802.11 traffic** |
| Wireshark 运行缓慢 | 之前安装过 WinPcap 且未卸载 | 先卸载 WinPcap，再重新安装 Npcap |
| 安装过程中被杀毒软件拦截 | 安全软件误报 | 临时禁用杀毒软件，或添加安装程序到白名单 |

### 4.3 权限配置与用户组管理

#### 4.3.1 为什么需要权限分离

Wireshark 采用**最小权限原则**进行权限管理：

- **dumpcap**：以 `root`（Linux）或 `SYSTEM`（Windows）权限运行，负责直接与网卡交互
- **Wireshark GUI**：以普通用户权限运行，负责数据解析和展示

这种设计的优势：
1. 如果 GUI 出现安全漏洞，攻击者无法获得系统级权限
2. 减少了需要提权运行的代码数量，降低攻击面
3. 符合安全最佳实践（PoLP - Principle of Least Privilege）

#### 4.3.2 Linux 权限配置详解

**架构图解**：

```
┌────────────────────────────────────────────────────────┐
│                    普通用户 (student)                    │
│                   组：student, wireshark                 │
│                         │                               │
│                   启动 Wireshark GUI                     │
│                         │                               │
│              ┌──────────▼──────────┐                    │
│              │    Wireshark GUI    │                    │
│              │   (普通用户权限)      │                    │
│              └──────────┬──────────┘                    │
│                         │ IPC (进程间通信)                │
│              ┌──────────▼──────────┐                    │
│              │      dumpcap        │                    │
│              │  cap_net_raw+eip    │ ← capabilities     │
│              │  组: wireshark       │                    │
│              └──────────┬──────────┘                    │
│                         │ AF_PACKET socket               │
│              ┌──────────▼──────────┐                    │
│              │     Linux Kernel    │                    │
│              │    (网卡驱动/BPF)    │                    │
│              └─────────────────────┘                    │
└────────────────────────────────────────────────────────┘
```

**完整权限配置脚本**：

```bash
#!/bin/bash
# Wireshark 权限配置脚本
# 适用于 Debian / Ubuntu / CentOS / RHEL

echo "=== Wireshark 权限配置 ==="

# 1. 确认 dumpcap 位置
DUMPCAP_PATH=""
if command -v dumpcap &>/dev/null; then
    DUMPCAP_PATH=$(command -v dumpcap)
elif [ -f /usr/bin/dumpcap ]; then
    DUMPCAP_PATH="/usr/bin/dumpcap"
elif [ -f /usr/sbin/dumpcap ]; then
    DUMPCAP_PATH="/usr/sbin/dumpcap"
else
    echo "错误：未找到 dumpcap，请先安装 Wireshark"
    exit 1
fi

echo "[1] dumpcap 路径: $DUMPCAP_PATH"

# 2. 创建 wireshark 组（如果不存在）
if ! getent group wireshark > /dev/null 2>&1; then
    sudo groupadd wireshark
    echo "[2] wireshark 组已创建"
else
    echo "[2] wireshark 组已存在"
fi

# 3. 将当前用户加入 wireshark 组
sudo usermod -a -G wireshark $USER
echo "[3] 用户 $USER 已加入 wireshark 组"

# 4. 设置 dumpcap 的文件权限
sudo chgrp wireshark "$DUMPCAP_PATH"
sudo chmod 750 "$DUMPCAP_PATH"
echo "[4] dumpcap 文件权限已设置"

# 5. 设置 capabilities
sudo setcap cap_net_raw,cap_net_admin+eip "$DUMPCAP_PATH"
echo "[5] capabilities 已设置"

# 6. 验证
echo ""
echo "=== 验证结果 ==="
echo "dumpcap 文件信息："
ls -la "$DUMPCAP_PATH"
echo ""
echo "dumpcap capabilities："
getcap "$DUMPCAP_PATH"
echo ""
echo "用户组成员："
groups $USER
echo ""
echo "✅ 配置完成！请重新登录以使组更改生效。"
echo "   或者执行：newgrp wireshark"
```

将上述脚本保存为 `wireshark-setup.sh`，执行：

```bash
chmod +x wireshark-setup.sh
./wireshark-setup.sh
```

#### 4.3.3 Windows 权限配置详解

Windows 上的权限模型与 Linux 不同，主要有两种方案：

**方案一：以管理员身份运行 Wireshark（简单但不推荐）**

- 右键点击 Wireshark 快捷方式 → **以管理员身份运行**
- 优点：简单直接，无需额外配置
- 缺点：Wireshark 进程拥有完整系统权限，存在安全隐患

**方案二：Npcap 服务模式（推荐）**

Npcap 可以安装为 Windows 服务，后台以 SYSTEM 权限运行抓包，GUI 以普通用户运行。

```powershell
# 以管理员身份在 PowerShell 中运行
# 1. 检查 Npcap 服务状态
Get-Service npcap

# 2. 启动 Npcap 服务（通常在安装时已自动启动）
Start-Service npcap

# 3. 设置服务为自动启动
Set-Service npcap -StartupType Automatic

# 4. 验证服务正在运行
Get-Service npcap | Select-Object Name, Status, StartType
```

**方案三：在 Npcap 安装时取消访问限制**

在 Npcap 安装过程中，取消勾选 **Restrict Npcap driver's access to Administrators only**，这样所有用户都可以抓包。但**不推荐在生产环境使用此方案**。

> ⚠️ **安全提示**：无论哪种方案，请确保在可信的物理环境中操作，不要在公共或不受控的系统上使用降低安全配置的方法。

### 4.4 网络接口选择与配置

#### 4.4.1 接口列表界面介绍

启动 Wireshark 后的主界面如图所示：

```
┌─────────────────────────────────────────────────────────┐
│  Welcome to Wireshark                                    │
│                                                         │
│  Capture                                                 │
│  ...using this filter: [________________] Enter a capture│
│                              filter                      │
│                                                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │ ▲ Ethernet 2          ───────  📶      ╱╲        │   │
│  │   192.168.1.100         ═══════        ╱  ╲       │   │
│  │                         ═══════       ╱    ╲      │   │
│  ├──────────────────────────────────────────────────┤   │
│  │ ▼ Wi-Fi                 ───         ─────        │   │
│  │   10.0.0.5                                        │   │
│  ├──────────────────────────────────────────────────┤   │
│  │ ▼ Local Area Connection* 1                        │   │
│  │   (No description available)                      │   │
│  ├──────────────────────────────────────────────────┤   │
│  │ ▼ Adapter for loopback traffic capture            │   │
│  │   Loopback: lo0                                   │   │
│  ├──────────────────────────────────────────────────┤   │
│  │ ▼ USBPcap1                                        │   │
│  │   (USB capture interface)                         │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

**界面元素说明**：

| 元素 | 说明 |
|------|------|
| **波形图** | 实时显示网络流量波动曲线，波动越大表示当前流量越多 |
| **接口名称** | 操作系统中识别的网络接口名称 |
| **IP 地址** | 该接口当前配置的 IPv4 地址 |
| **横线图** | 直观展示最近的流量波动趋势 |

#### 4.4.2 使用命令行列出可用接口

在实际运维场景中，你可能需要在无 GUI 的服务器上查看可用接口：

**Linux**：

```bash
# tshark 列出接口
tshark -D

# 输出示例：
# 1. ens33
# 2. lo (Loopback)
# 3. any (Pseudo-device that captures on all interfaces)
# 4. bluetooth-monitor
# 5. nflog (Linux netfilter log)
# 6. usbmon1
```

**Windows（PowerShell）**：

```powershell
# 进入 Wireshark 安装目录
cd "C:\Program Files\Wireshark"

# tshark 列出接口
.\tshark.exe -D

# 输出示例：
# 1. \Device\NPF_{12345678-ABCD-EFGH-IJKL-1234567890AB} (Ethernet)
# 2. \Device\NPF_{87654321-DCBA-HGFE-LKJI-BA0987654321} (Wi-Fi)
# 3. \Device\NPF_Loopback (Adapter for loopback traffic capture)
```

#### 4.4.3 选择正确的接口

选择接口时的决策流程：

```
开始
  │
  ├─ 你想抓取本地应用程序间通信？
  │   └─ 是 → 选择 Loopback (lo / Adapter for loopback)
  │
  ├─ 你想抓取浏览器访问网站的流量？
  │   └─ 是 → 选择当前连接互联网的接口
  │          （通常是有 IP 地址的活动接口）
  │
  ├─ 你想抓取虚拟机的流量？
  │   └─ 是 → 选择 VirtualBox Host-Only / VMware Network Adapter
  │
  ├─ 你想抓取所有接口？
  │   └─ 是 → Linux 选择 "any"（仅限 tshark）
  │          Windows 无法抓取全部，需逐个选择
  │
  └─ 你不确定？
      └─ 观察接口列表中的流量波形图
         流量最多的接口通常就是你要找的
```

#### 4.4.4 配置抓包选项

在开始抓包之前，建议检查和配置以下选项：

```
Capture → Options（或双击接口名称）

┌──────────────────────────────────────────────────────────┐
│ Wireshark · Capture Options                               │
│                                                          │
│ Input  Output  Options                                    │
│                                                          │
│ Interface: [Ethernet 2                        ▼]          │
│                                                          │
│ ☐ Use promiscuous mode on all interfaces                │
│                                                          │
│ Capture Filter for selected interfaces:                  │
│ [                                                    ]   │
│                                                          │
│ □ Compile selected BPFs                                  │
│                                                          │
│ ─── Statistics ─────────────────────────────────────     │
│ □ Update list of packets in real-time                    │
│ □ Automatic scrolling in live capture                    │
│ □ Show extra capture info dialog                         │
│                                                          │
│ ─── Name Resolution ────────────────────────────────     │
│ ☑ Resolve MAC addresses                                  │
│ ☑ Resolve network (IP) addresses                        │
│ ☑ Resolve transport (port) names                        │
│                                                          │
│ ─── Buttons ───────────────────────────────────────      │
│            [ Start ]    [ Close ]    [ Help ]             │
└──────────────────────────────────────────────────────────┘
```

**重要选项说明**：

| 选项 | 说明 | 建议 |
|------|-----|------|
| **Promiscuous mode（混杂模式）** | 网卡接收所有经过的数据帧，即使目标 MAC 不是自己 | 通常开启；交换机环境下可能只能看到广播/组播和自己相关的单播 |
| **Capture Filter（抓包过滤器）** | 使用 BPF 语法，在抓包阶段就过滤不需要的数据 | 长时间抓包时必须设置，否则会消耗大量磁盘空间 |
| **Update list of packets in real-time** | 实时更新数据包列表显示 | 建议开启，便于观察流量 |
| **Automatic scrolling** | 自动滚动到最新数据包 | 实时分析时开启 |
| **Resolve MAC/IP/Port names** | 将 MAC 地址、IP 地址、端口号解析为名称 | 便于阅读但会增加 DNS 查询流量 |

### 4.5 首次抓包实操

#### 4.5.1 实验一：捕获 HTTP 请求（最简单场景）

**目标**：使用 Wireshark 捕获一次完整的 HTTP 请求，观察 TCP 三次握手和 HTTP 数据传输。

> 📌 **注意**：由于 HTTPS 已普及，HTTP 网站越来越少。本节使用 `httpbin.org` 作为测试目标，它支持 HTTP 明文访问。如果你的实验环境无法访问外部 HTTP 网站，可以选择内网测试。

**操作步骤**：

**步骤 1：启动抓包**

1. 打开 Wireshark
2. 在主界面选择你正在使用的网络接口（例如 `Ethernet 2` 或 `ens33`）
3. 在抓包过滤器输入框中输入（可选，但推荐）：

```
host httpbin.org or host httpbin.org
```

> 如果无法访问 httpbin.org，可以捕获所有流量后再过滤。

4. 双击接口名称或点击左上角的 **鲨鱼鳍按钮** 开始抓包

**步骤 2：产生网络流量**

在抓包进行的同时，打开终端（Linux）或 PowerShell（Windows），执行以下命令：

```bash
# Linux
curl -v http://httpbin.org/get

# Windows PowerShell
curl.exe -v http://httpbin.org/get
# 或
Invoke-WebRequest -Uri http://httpbin.org/get
```

**步骤 3：停止抓包并过滤**

1. 点击 **红色方块按钮** 停止抓包
2. 在显示过滤器输入框中输入：

```
http
```

3. 按 Enter 键，Wireshark 将只显示 HTTP 协议相关的数据包

**步骤 4：观察 TCP 三次握手**

在显示过滤器中输入：

```
tcp.stream eq 0
```

你将看到类似以下内容的三个数据包（三次握手）：

```
No.  Time        Source          Destination     Protocol  Info
1    0.000000    192.168.1.100   54.x.x.x        TCP       57432 → 80 [SYN]
2    0.032500    54.x.x.x        192.168.1.100   TCP       80 → 57432 [SYN, ACK]
3    0.032700    192.168.1.100   54.x.x.x        TCP       57432 → 80 [ACK]
```

**三次握手详解**：

| 数据包 | 方向 | 标志位 | 含义 |
|:----:|------|--------|------|
| 1 | 客户端 → 服务器 | SYN | "你好，我想建立连接，我的初始序列号是 X" |
| 2 | 服务器 → 客户端 | SYN+ACK | "收到，我同意建立连接，我的初始序列号是 Y，确认收到你的 X+1" |
| 3 | 客户端 → 服务器 | ACK | "确认收到，连接已建立，开始传输数据" |

**步骤 5：查看 HTTP 请求和响应**

在任意 HTTP 数据包上右键 → **Follow** → **HTTP Stream**，你将看到一个完整的 HTTP 会话：

```
GET /get HTTP/1.1
Host: httpbin.org
User-Agent: curl/7.68.0
Accept: */*

HTTP/1.1 200 OK
Date: Sun, 07 Jun 2026 12:00:00 GMT
Content-Type: application/json
Content-Length: 256
Connection: keep-alive
Server: gunicorn/19.9.0
Access-Control-Allow-Origin: *

{
  "args": {},
  "headers": {
    "Accept": "*/*",
    "Host": "httpbin.org",
    "User-Agent": "curl/7.68.0"
  },
  "origin": "x.x.x.x",
  "url": "http://httpbin.org/get"
}
```

#### 4.5.2 实验二：捕获 DNS 查询

**目标**：使用 Wireshark 捕获 DNS 域名解析过程，理解 DNS 查询和响应数据包的结构。

**操作步骤**：

```bash
# 在抓包的同时，执行 DNS 查询
# Linux
nslookup www.baidu.com
# 或
host www.baidu.com

# Windows
nslookup www.baidu.com
```

在显示过滤器中输入：

```
dns
```

观察 DNS 查询和响应的数据包，重点关注以下字段：

```
DNS 查询包：
├── Transaction ID: 0x1234       # 标识本次查询
├── Flags: 0x0100 Standard query  # 查询标志
├── Questions: 1                  # 问题数
└── Queries
    └── www.baidu.com: type A, class IN   # 查询类型为 A 记录（IPv4）

DNS 响应包：
├── Transaction ID: 0x1234       # 与查询包相同的 ID
├── Flags: 0x8180 Standard query response  # 响应标志
├── Questions: 1                  # 问题数
├── Answer RRs: 2                 # 回答数
└── Answers
    ├── www.baidu.com: type CNAME # 别名记录
    │   → www.a.shifen.com
    └── www.a.shifen.com: type A  # A 记录（IPv4 地址）
        → 110.242.68.66
```

> 💡 **知识点**：DNS 使用 **Transaction ID** 来匹配查询和响应。Wireshark 自动帮你完成了这个匹配。

#### 4.5.3 实验三：使用 TShark 命令行抓包

对于无 GUI 的服务器环境，`tshark` 是不可替代的工具。以下是一些常用命令：

```bash
# 列出所有可用接口
tshark -D

# 在指定接口上抓包，输出到终端
tshark -i ens33

# 抓包并保存到文件
tshark -i ens33 -w capture.pcapng

# 带抓包过滤器的抓包
tshark -i ens33 -f "port 80 or port 443" -w http_capture.pcapng

# 抓包并在终端显示摘要
tshark -i ens33 -f "host 192.168.1.1" 

# 抓取指定数量的数据包后自动停止
tshark -i ens33 -c 100 -w 100_packets.pcapng

# 读取 pcap 文件并以协议统计输出
tshark -r capture.pcapng -z io,phs

# 读取 pcap 文件并应用显示过滤器
tshark -r capture.pcapng -Y "http.request.method == GET"

# 读取 pcap 文件并输出特定字段
tshark -r capture.pcapng -T fields -e ip.src -e ip.dst -e tcp.port
```

**TShark 常用参数速查**：

| 参数 | 说明 | 示例 |
|------|------|------|
| `-i` | 指定抓包接口 | `-i eth0` |
| `-f` | 抓包过滤器（BPF 语法） | `-f "port 80"` |
| `-w` | 写入文件 | `-w capture.pcapng` |
| `-r` | 读取文件 | `-r capture.pcapng` |
| `-c` | 抓取 N 个包后停止 | `-c 100` |
| `-Y` | 显示过滤器 | `-Y "http"` |
| `-T fields` | 输出指定字段 | `-T fields -e ip.src` |
| `-z` | 显示统计信息 | `-z io,phs` |
| `-V` | 详细模式（显示每个包的完整解析） | `-V` |
| `-D` | 列出可用接口 | `-D` |

### 4.6 基本流量分析入门

#### 4.6.1 认识 Wireshark 的三窗格界面

```
┌─────────────────────────────────────────────────────────────────┐
│  #   Time          Source          Destination     Protocol Info │  ← 数据包列表窗格
│  1   0.000000     192.168.1.100   54.x.x.x        TCP      57432│
│  2   0.032500     54.x.x.x        192.168.1.100   TCP      80   │
│  3   0.032700     192.168.1.100   54.x.x.x        HTTP     GET  │
├─────────────────────────────────────────────────────────────────┤
│ Frame 1: 66 bytes on wire (528 bits), 66 bytes captured ...     │  ← 数据包详情窗格
│ Ethernet II, Src: IntelCor_xx:xx:xx, Dst: Tp-Link_xx:xx:xx     │
│ Internet Protocol Version 4, Src: 192.168.1.100, Dst: 54.x.x.x│
│ Transmission Control Protocol, Src Port: 57432, Dst Port: 80   │
├─────────────────────────────────────────────────────────────────┤
│ 0000  00 11 22 33 44 55 00 aa bb cc dd ee 08 00 45 00          │  ← 数据包字节窗格
│ 0010  00 34 12 34 40 00 40 06 ab cd c0 a8 01 64 36 01          │
│ 0020  01 01 e0 58 00 50 00 00 00 00 00 00 00 00 50 02          │
└─────────────────────────────────────────────────────────────────┘
```

**三窗格功能详解**：

| 窗格 | 功能 | 操作方法 |
|------|------|---------|
| **数据包列表窗格** | 展示所有捕获的数据包摘要信息，支持排序、着色 | 点击列标题排序；右键设置着色规则 |
| **数据包详情窗格** | 显示选中包的完整协议解析，树形结构可展开/折叠 | 点击 `+` 展开；右键选择特定字段添加为过滤条件 |
| **数据包字节窗格** | 显示选中包的原始十六进制和 ASCII 数据 | 选中详情窗格中的字段时，对应字节会高亮 |

#### 4.6.2 常用分析技巧

**技巧一：Follow TCP/UDP/TLS Stream（追踪流）**

这是 Wireshark 最强大的功能之一。在任意 TCP 数据包上右键 → **Follow** → **TCP Stream**，可以查看整个 TCP 会话的完整通信内容，包括请求和响应。

```
支持追踪的流类型：
├── TCP Stream       —— 重组 TCP 会话
├── UDP Stream       —— 重组 UDP 会话
├── TLS Stream       —— 如果提供了密钥，可解密查看 TLS 内容
├── HTTP Stream      —— 提取 HTTP 请求/响应
└── HTTP/2 Stream    —— 提取 HTTP/2 流
```

**技巧二：Expert Info（专家信息）**

菜单栏：**Analyze** → **Expert Info**

专家信息会按严重程度分类展示数据包中的异常或值得注意的事件：

| 级别 | 图标 | 含义 | 示例 |
|------|:---:|------|------|
| Error | 🔴 | 严重的协议错误 | 校验和错误、格式错误的包 |
| Warning | 🟡 | 应用程序响应异常 | 连接重置、重传 |
| Note | 🔵 | 值得注意的事件 | TCP 保活、重复 ACK |
| Chat | ⚪ | 常规协议流程信息 | TCP 三次握手、HTTP 请求 |

**技巧三：Statistics（统计功能）**

```
Statistics 菜单常用功能：
├── Summary                    —— 抓包总体统计
├── Protocol Hierarchy         —— 协议层次分布统计
├── Conversations              —— 会话统计（IP 对之间的通信）
├── Endpoints                  —— 端点统计（每个 IP 的流量汇总）
├── IO Graph                   —— 流量随时间变化的图表
├── Flow Graph                 —— 数据包流向图
├── HTTP → Requests            —— HTTP 请求统计
├── HTTP → Load Distribution   —— HTTP 负载分布
└── DNS                        —— DNS 查询统计
```

**协议层次统计示例**：

```
Protocol Hierarchy Statistics
═══════════════════════════════════════════════════════
Protocol          % Packets     Packets    Bytes
───────────────────────────────────────────────────────
Frame             100.00%       1523       1567890
  Ethernet        100.00%       1523       1567890
    Internet Protocol Version 4  98.56%    1501     1554320
      Transmission Control Protocol  85.23%  1298    1456780
        Hypertext Transfer Protocol  35.67%   543     890230
        Transport Layer Security     28.45%   433     321450
        Secure Sockets Layer         21.11%   322     245100
      User Datagram Protocol         13.33%   203      98740
        Domain Name System            8.89%   135      65430
    Address Resolution Protocol      1.44%     22      11456
═══════════════════════════════════════════════════════
```

这个视图让你一目了然：抓包中各种协议的占比情况。

**技巧四：使用 Coloring Rules（着色规则）**

Wireshark 默认使用不同的颜色来区分不同的协议和包类型：

| 颜色 | 含义 |
|------|------|
| 🟢 浅绿色 | TCP 流量 |
| 🔵 浅蓝色 | UDP 流量 |
| 🟡 浅黄色 | HTTP 流量 |
| 🔴 红底黑字 | 包含错误的包 |
| ⬛ 深灰底 | TCP SYN/FIN 包 |
| 🟣 紫色 | ICMP 流量 |

菜单栏 → **View** → **Coloring Rules** 可以查看和自定义着色规则。

**技巧五：使用快捷过滤**

在数据包详情窗格中：
1. 选中任意字段（如 `http.request.method`）
2. 右键 → **Apply as Filter** → **Selected**

或者直接右键 → **Prepare as Filter**，然后在过滤栏中手动调整。

### 4.7 高级功能初探

#### 4.7.1 使用 Time Shift 分析网络延迟

在 TCP 流中，可以测量客户端发送请求到服务器返回响应之间的时间差（RTT - Round Trip Time）。

**操作**：
1. 在数据包列表中找到 TCP SYN 包
2. 右键 → **Set/Unset Time Reference**（设置时间参考点）
3. 找到对应的 SYN-ACK 包
4. 查看 Time 列中相对于参考点的时间差

#### 4.7.2 导出对象

Wireshark 可以从 HTTP 流量中提取传输的文件：

菜单栏 → **File** → **Export Objects** → **HTTP...**

这会列出所有在 HTTP 流量中发现的传输文件（图片、JS、CSS、HTML 等），你可以选择需要的内容单独导出。

> ⚠️ **安全提醒**：在实际工作中不要随意导出和打开未知来源的文件，存在安全风险。

#### 4.7.3 命令行批量分析

使用 `tshark` 进行批量文件分析：

```bash
# 统计 pcap 文件中各协议的数据包数量
tshark -r capture.pcapng -z io,phs

# 统计所有 IP 会话
tshark -r capture.pcapng -z conv,tcp

# 统计各端点的流量
tshark -r capture.pcapng -z endpoints,ip

# 提取所有 DNS 查询的域名
tshark -r capture.pcapng -Y "dns.flags.response == 0" -T fields -e dns.qry.name | sort -u

# 提取所有 HTTP Host 头
tshark -r capture.pcapng -Y "http.host" -T fields -e http.host | sort -u

# 查找包含特定关键字的包
tshark -r capture.pcapng -Y 'frame contains "password"'
```

---

## 5. 解题技巧

> 📚 本节总结在 CTF（Capture The Flag）竞赛或实际安全分析中，使用 Wireshark 解题的常见思路和技巧。

### 5.1 流量分析类题目的通用解题流程

```
收到题目（pcap/pcapng 文件）
        │
        ▼
┌───────────────────────────┐
│ 1. 快速浏览（Overview）      │
│ Statistics → Summary         │
│ 了解文件大小、包数量、时长      │
└───────────┬───────────────┘
            ▼
┌───────────────────────────┐
│ 2. 协议层次分析               │
│ Statistics → Protocol        │
│ Hierarchy                    │
│ 判断主要通信协议              │
└───────────┬───────────────┘
            ▼
┌───────────────────────────┐
│ 3. 会话分析                  │
│ Statistics → Conversations   │
│ 找出通信双方的 IP 和端口       │
└───────────┬───────────────┘
            ▼
┌───────────────────────────┐
│ 4. 关键字搜索                │
│ 使用 contains 过滤器          │
│ 搜索 flag、key、password      │
└───────────┬───────────────┘
            ▼
┌───────────────────────────┐
│ 5. 追踪关键流（Follow Stream）│
│ 重组可疑的 TCP/UDP/HTTP 会话  │
│ 提取传输的文件/数据           │
└───────────┬───────────────┘
            ▼
┌───────────────────────────┐
│ 6. 导出对象                  │
│ File → Export Objects        │
│ 提取通过 HTTP/SMB/FTP 传输的   │
│ 文件                          │
└───────────┬───────────────┘
            ▼
┌───────────────────────────┐
│ 7. 深度分析                  │
│ 使用 strings 命令提取字符串    │
│ 分析自定义协议/加密数据        │
└───────────────────────────┘
```

### 5.2 常用搜索与过滤技巧

**寻找 Flag / Key / Password**：

```
# 在包内容中搜索 flag
frame contains "flag"

# 搜索 "CTF{" 模式的 flag
frame contains "CTF{"

# 搜索 password / passwd / pwd
frame contains "password" or frame contains "passwd"

# 搜索 base64 编码的特征（结尾常有 = 或 ==）
frame contains "=="

# 搜索 key
frame contains "key"
```

**从 HTTP 流量中提取信息**：

```
# 只显示 HTTP POST 请求（通常包含提交的表单数据）
http.request.method == "POST"

# 显示包含 Authorization 头的请求
http.authorization

# 显示带有 Cookie 的请求
http.cookie

# 显示 200 OK 响应
http.response.code == 200
```

**从 DNS 流量中提取信息**：

```
# 显示包含特定域名的 DNS 查询
dns.qry.name contains "ctf"

# 只显示 DNS 查询（不包括响应）
dns.flags.response == 0

# 只显示 DNS 响应（包括查询结果）
dns.flags.response == 1
```

### 5.3 实用脚本

**使用 tshark 提取 HTTP 请求中的用户名密码**：

```bash
#!/bin/bash
# extract_http_auth.sh - 从 pcap 中提取 HTTP 认证信息

PCAP=$1

if [ -z "$PCAP" ]; then
    echo "用法：$0 <pcap文件>"
    exit 1
fi

echo "=== HTTP Authorization 头 ==="
tshark -r "$PCAP" -Y "http.authorization" -T fields \
    -e frame.number -e ip.src -e ip.dst -e http.authorization 2>/dev/null

echo ""
echo "=== HTTP POST 请求体（可能包含表单数据） ==="
tshark -r "$PCAP" -Y "http.request.method == POST" -T fields \
    -e frame.number -e ip.src -e http.request.uri -e http.file_data 2>/dev/null

echo ""
echo "=== HTTP 基本认证（Base64 编码） ==="
tshark -r "$PCAP" -Y 'http.authorization contains "Basic"' -T fields \
    -e http.authorization 2>/dev/null | while read auth; do
    # 提取 Base64 编码部分并解码
    encoded=$(echo "$auth" | sed 's/Basic //')
    echo "$encoded" | base64 -d 2>/dev/null
    echo ""
done
```

**使用 Python 批量处理 pcap 文件**：

```python
#!/usr/bin/env python3
# pcap_extractor.py - 使用 pyshark 批量提取信息

import pyshark
import sys

def extract_dns_queries(pcap_file):
    """提取 pcap 中的所有 DNS 查询域名"""
    cap = pyshark.FileCapture(pcap_file, display_filter='dns')
    queries = set()
    
    for pkt in cap:
        try:
            if hasattr(pkt.dns, 'qry_name'):
                queries.add(pkt.dns.qry_name)
        except AttributeError:
            continue
    
    cap.close()
    return sorted(queries)

def extract_http_hosts(pcap_file):
    """提取 pcap 中的所有 HTTP Host 头"""
    cap = pyshark.FileCapture(pcap_file, display_filter='http.host')
    hosts = set()
    
    for pkt in cap:
        try:
            if hasattr(pkt.http, 'host'):
                hosts.add(pkt.http.host)
        except AttributeError:
            continue
    
    cap.close()
    return sorted(hosts)

def extract_ip_conversations(pcap_file):
    """提取 pcap 中的 IP 会话对"""
    cap = pyshark.FileCapture(pcap_file)
    convs = set()
    
    for pkt in cap:
        try:
            src = pkt.ip.src
            dst = pkt.ip.dst
            convs.add((src, dst))
        except AttributeError:
            continue
    
    cap.close()
    return sorted(convs)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"用法：{sys.argv[0]} <pcap文件>")
        sys.exit(1)
    
    pcap = sys.argv[1]
    
    print("=== DNS 查询域名 ===")
    for q in extract_dns_queries(pcap):
        print(f"  {q}")
    
    print("\n=== HTTP Host 头 ===")
    for h in extract_http_hosts(pcap):
        print(f"  {h}")
    
    print("\n=== IP 会话对 ===")
    for src, dst in extract_ip_conversations(pcap):
        print(f"  {src} → {dst}")
```

> 📦 需要安装 `pyshark`：`pip install pyshark`

---

## 6. 防御措施

> ⚠️ **重要声明**：本节内容仅用于合法的网络安全教学和防御目的。任何未经授权的网络监听行为都可能违反法律法规。学员应始终在获得明确授权的前提下进行实验操作。

### 6.1 网络流量监听的风险

Wireshark 既可以用于网络运维和安全分析，也可能被恶意利用。理解这些风险有助于我们更好地保护自己的网络：

| 攻击场景 | 描述 | 威胁等级 |
|---------|------|:------:|
| **密码嗅探** | 在未加密的协议（HTTP、FTP、Telnet、POP3）中捕获明文凭据 | 🔴 高 |
| **会话劫持** | 捕获 Cookie 或会话 Token，伪装成合法用户 | 🔴 高 |
| **信息泄露** | 从 DNS 查询、HTTP 请求中收集敏感信息 | 🟡 中 |
| **ARP 欺骗辅助** | 结合 ARP 欺骗将流量引至攻击者主机进行中间人攻击 | 🔴 高 |
| **网络侦察** | 通过流量分析了解网络拓扑、主机数量、服务类型 | 🟡 中 |

### 6.2 防御策略

#### 6.2.1 使用加密协议

**这是最基本也是最有效的防御措施**。所有关键网络通信都应使用加密协议：

| 明文协议 | 替代的加密协议 | 说明 |
|---------|-------------|------|
| HTTP | **HTTPS** (TLS 1.3) | Web 浏览、API 调用 |
| FTP | **SFTP** / **FTPS** / **SCP** | 文件传输 |
| Telnet | **SSH** (SSHv2) | 远程终端管理 |
| SMTP (明文) | **SMTPS** / **STARTTLS** | 邮件发送 |
| POP3 (明文) | **POP3S** | 邮件接收 |
| IMAP (明文) | **IMAPS** | 邮件接收 |
| DNS (明文) | **DoH** (DNS over HTTPS) / **DoT** (DNS over TLS) | 域名解析 |
| SNMP v1/v2c | **SNMPv3** | 网络管理 |

#### 6.2.2 网络层面的防护

```bash
# Linux: 配置 iptables 限制非授权流量
# 示例：只允许特定 IP 访问 SSH（允许段内主机访问 SSH 20 端口，这里用 22 为例）
sudo iptables -A INPUT -p tcp --dport 22 -s 192.168.1.0/24 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -j DROP

# 开启反向路径过滤（防 IP 欺骗）
sudo sysctl -w net.ipv4.conf.all.rp_filter=1
sudo sysctl -w net.ipv4.conf.default.rp_filter=1

# 禁用 ICMP 重定向（防止 ICMP 重定向攻击）
sudo sysctl -w net.ipv4.conf.all.accept_redirects=0
sudo sysctl -w net.ipv4.conf.default.accept_redirects=0

# 配置 SSH 只使用安全的加密算法
# 编辑 /etc/ssh/sshd_config，添加或修改：
# Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
# KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256
# MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
sudo systemctl restart sshd
```

#### 6.2.3 检测非授权抓包

**在 Linux 上检测混杂模式**：

```bash
# 方法一：检查网卡是否处于混杂模式
ip link show | grep -i promisc
# 或
ifconfig | grep -i promisc

# 方法二：使用 netstat 检查可疑进程
sudo netstat -tunlp | grep -E ':(80|443|22|21|23)'

# 方法三：检查是否存在非预期的 packet socket
ss -f link -p

# 方法四：检查 /proc/net/packet
cat /proc/net/packet

# 方法五：使用专门的检测工具
sudo apt install snort    # 入侵检测系统
sudo apt install chkrootkit   # 检测 rootkit
```

**在 Windows 上检测网络嗅探**：

```powershell
# 检查网卡是否处于混杂模式
Get-NetAdapter | Select-Object Name, PromiscuousMode

# 检查 Npcap 驱动是否被非授权程序使用
Get-Service npcap

# 查看当前正在监听的端口和进程
netstat -anb

# 使用 Windows 内置防火墙日志
Get-NetFirewallProfile | Select-Object Name, LogFileName, LogAllowed, LogBlocked
```

#### 6.2.4 企业级防御措施

| 措施 | 实现方式 | 效果 |
|------|---------|------|
| **802.1X 网络准入** | 使用 RADIUS 服务器进行端口级别的认证 | 防止未授权设备接入网络 |
| **网络分段 (VLAN)** | 将敏感系统隔离到独立 VLAN | 限制监听的影响范围 |
| **ARP 防护** | 启用 DAI (Dynamic ARP Inspection) | 防止 ARP 欺骗，阻断中间人攻击 |
| **端口安全** | 交换机配置 Port Security | 限制每个端口允许的 MAC 地址数量 |
| **DHCP Snooping** | 交换机启用 DHCP Snooping | 防止非法 DHCP 服务器 |
| **IDS/IPS** | 部署 Snort / Suricata | 检测和阻断可疑的网络行为 |
| **加密 DNS** | 部署 DoH/DoT 代理 | 保护 DNS 查询的隐私性 |
| **NAC (网络准入控制)** | 结合端点安全评估 | 确保只有合规设备可以接入网络 |

---

## 7. 课后练习

### 7.1 基础练习

**练习 1：环境搭建**

1. 在 Linux 虚拟机或 Windows 物理机上安装 Wireshark
2. 确认非 root / 非管理员用户可以正常抓包
3. 验证 `dumpcap` 的 capabilities 配置正确
4. 提交以下截图：
   - 安装过程中选择组件的界面
   - `wireshark --version` 或 `getcap /usr/bin/dumpcap` 的输出
   - Wireshark 主界面（显示网络接口列表）

**练习 2：第一次抓包**

1. 使用 Wireshark 抓取 50 个数据包
2. 在抓包过程中访问任意 HTTP 网站或执行 `curl` 请求
3. 使用 `Follow TCP Stream` 查看完整的 HTTP 会话
4. 回答以下问题：
   - 你看到了几个 TCP 连接？
   - 每个 TCP 连接经过了几次握手？
   - HTTP 请求和响应中各有哪些关键头部字段？

**练习 3：DNS 分析**

1. 抓取 DNS 流量（访问 5 个不同的网站产生查询）
2. 在显示过滤器中输入 `dns` 查看所有 DNS 包
3. 统计这次抓包中共有多少个 DNS 查询？多少个响应？
4. 找出响应时间最长的一个 DNS 查询

### 7.2 进阶练习

**练习 4：协议识别与统计**

1. 持续抓包 5 分钟（在日常使用电脑的过程中）
2. 使用 Statistics → Protocol Hierarchy 分析协议分布
3. 使用 Statistics → Endpoints 找出流量最多的前 3 个 IP 地址
4. 使用 Statistics → Conversations 找出通信最频繁的 IP 对
5. 撰写一份简要的流量分析报告

**练习 5：命令行抓包**

1. 使用 `tshark` 在命令行完成一次抓包，保存到文件
2. 使用 `tshark` 读取保存的文件并统计协议分布
3. 使用 `capinfos` 查看 pcap 文件的元数据信息
4. 使用 `editcap` 将一个 pcap 文件按时间拆分为多个小文件

**练习 6：使用过滤器**

1. 编写并测试以下 Capture Filter：
   - 只抓取特定主机的流量
   - 只抓取 HTTP 和 DNS 流量
   - 排除 SSH 和 ICMP 流量
2. 编写并测试以下 Display Filter：
   - 显示所有 TCP 重传包
   - 显示所有包含 404 状态码的 HTTP 响应
   - 显示所有 DNS 查询响应中包含 CNAME 记录的包

### 7.3 CTF 挑战练习

**挑战 1**：给定一个 pcap 文件（`challenge1.pcapng`），找出其中的 flag 字符串和隐藏在流量中的秘密信息。

**提示**：
- 使用 `frame contains "flag"` 搜索
- 查看 HTTP 对象导出
- 检查 DNS 查询中的异常域名

**挑战 2**：给定一个 pcap 文件（`challenge2.pcapng`），分析一次 TCP 会话，还原传输的文件内容。

**提示**：
- 使用 Follow TCP Stream
- 观察数据传输的方向和内容
- 导出并检查传输的文件

---

## 8. 常见问题 FAQ

### 安装与启动

<details>
<summary><b>Q1: 安装 Wireshark 后启动报错 "The Npcap driver is not running" 怎么办？</b></summary>

**解答**：这是 Windows 平台最常见的问题之一。解决方法：

```powershell
# 以管理员身份运行 PowerShell
sc start npcap
# 或
net start npcap

# 查看 Npcap 服务状态
sc query npcap
```

如果服务不存在，说明 Npcap 安装不完整，需要重新安装 Npcap。下载地址：`https://npcap.com`

</details>

<details>
<summary><b>Q2: Linux 上安装后看不到任何网络接口，提示 "There are no interfaces on which a capture can be done"</b></summary>

**解答**：权限问题。依次检查：

```bash
# 1. 确认已在 wireshark 组中
groups $USER

# 2. 如果不在组中，添加并重新登录
sudo usermod -a -G wireshark $USER
# 然后 logout 重新登录

# 3. 检查 dumpcap 配置
getcap /usr/bin/dumpcap
# 如果没有输出，执行：
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap

# 4. 也可以在当前会话临时生效
newgrp wireshark
```

</details>

<details>
<summary><b>Q3: Ubuntu 安装后无法启动 GUI</b></summary>

**解答**：可能缺少 Qt 依赖或 X11 显示未配置。

```bash
# 检查 DISPLAY 变量
echo $DISPLAY

# 如果是 SSH 远程连接，使用 -X 参数
ssh -X user@host

# 如果仍然无法启动，尝试重新安装 GUI 组件
sudo apt install --reinstall wireshark-qt

# 或者使用命令行版本
tshark -i eth0
```

</details>

<details>
<summary><b>Q4: CentOS/RHEL 提示 "Package wireshark not found"</b></summary>

**解答**：需要启用 EPEL 仓库。

```bash
# RHEL 7 / CentOS 7
sudo yum install -y epel-release
sudo yum install -y wireshark wireshark-gnome

# RHEL 8+ / CentOS Stream 8+/Rocky Linux/AlmaLinux
sudo dnf install -y epel-release
sudo dnf install -y wireshark
```

</details>

### 抓包与过滤

<details>
<summary><b>Q5: 为什么只能看到自己的流量，看不到同一网段其他主机的流量？</b></summary>

**解答**：现代网络大多使用**交换机**而不是集线器，交换机只会将数据帧发送到目的端口，不会广播到所有端口。即使开启了混杂模式，在交换网络中通常也只能看到：

1. 发给自己 MAC 地址的单播帧
2. 广播帧（如 ARP 请求）
3. 组播帧

要看到其他主机的流量，需要：
- 使用 **ARP 欺骗**（仅限合法实验环境）
- 在交换机上配置 **端口镜像（SPAN/Mirror Port）**
- 使用**网络分路器（TAP）**

</details>

<details>
<summary><b>Q6: Capture Filter 和 Display Filter 有什么区别？什么时候用哪个？</b></summary>

**解答**：

| 特性 | Capture Filter | Display Filter |
|------|:---:|:---:|
| 过滤时机 | 抓包时 | 显示时 |
| 语法 | BPF 语法（简单） | Wireshark 语法（强大） |
| 是否可修改 | 抓包开始后不可更改 | 随时可修改 |
| 性能影响 | 减少捕获的数据量 | 不减少存储的数据量 |
| 典型场景 | 长时间抓包 | 分析已捕获的数据 |

**建议**：
- 长时间抓包或磁盘空间有限时，使用 Capture Filter 减少存储量
- 分析数据时，使用 Display Filter 灵活探索

</details>

<details>
<summary><b>Q7: 为什么过滤 HTTPS 流量时看不到具体内容？</b></summary>

**解答**：HTTPS 使用 TLS/SSL 加密，Wireshark 无法直接解密。你看到的是加密后的密文。

**查看 HTTPS 内容的合法方式**：

1. **使用浏览器开发者工具**（F12 → Network 标签）查看解密后的 HTTPS 内容
2. **配置 SSLKEYLOGFILE** 环境变量（仅限你自己的客户端）：

```bash
# Linux / macOS
export SSLKEYLOGFILE="$HOME/.sslkeylog.log"

# Windows PowerShell
$env:SSLKEYLOGFILE = "$env:USERPROFILE\sslkeylog.log"
```

然后在 Wireshark 中配置：Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename，指向上述文件。

</details>

### 性能与优化

<details>
<summary><b>Q8: 长时间抓包导致磁盘空间不足怎么办？</b></summary>

**解答**：有以下几种策略：

1. **使用 Capture Filter 减少数据量**：
```
host 192.168.1.100 and port 80
```

2. **使用 ring buffer 自动分割文件**：
```bash
tshark -i eth0 -b filesize:102400 -b files:10 -w capture.pcapng
# 每个文件 100MB，保留最多 10 个文件
```

3. **定期清理旧的抓包文件**：
```bash
find /var/tmp -name "*.pcapng" -mtime +7 -delete
```

4. **使用 Wireshark GUI 的 ring buffer 设置**：
   Capture → Options → Output → Create a new file automatically

</details>

<details>
<summary><b>Q9: Wireshark 运行非常慢，CPU 占用高怎么办？</b></summary>

**解答**：

1. 关闭**名称解析**（Name Resolution）：
   Capture → Options → 取消勾选 Resolve network (IP) addresses

2. 使用**显示过滤器**减少需要解析的数据包数量

3. 关闭**实时更新**功能：
   Capture → Options → 取消勾选 Update list of packets in real-time

4. 增加 Wireshark 的**内存缓冲区**：
   Edit → Preferences → Advanced → 搜索 `tcp.reassemble_out_of_order`

5. 对于大文件，考虑使用 `tshark` 命令行工具

</details>

---

## 9. 本章总结与检查清单

### 9.1 知识要点回顾

本章从零开始，带领你完成了 Wireshark 的安装、配置和基本流量分析。核心知识点总结如下：

| 知识模块 | 关键要点 |
|---------|---------|
| **Wireshark 架构** | GUI + Core Engine + Dissectors + dumpcap + libpcap/Npcap 五层架构；权限分离设计 |
| **Linux 安装** | Debian/Ubuntu 用 `apt install wireshark`；RHEL/CentOS 需先启用 EPEL 再用 `yum/dnf install`；安装时选择允许非 root 用户抓包 |
| **Windows 安装** | 下载 exe 安装包或使用 `winget`；Npcap 是必需组件；建议勾选 WinPcap 兼容模式 |
| **权限配置** | Linux 通过 `wireshark` 组 + `dumpcap` capabilities；Windows 通过 Npcap 服务/管理员权限 |
| **接口选择** | 活跃的接口通常有最多流量和波动曲线；Loopback 用于本地通信分析 |
| **过滤器** | Capture Filter 在抓包时过滤（BPF 语法）；Display Filter 在显示时过滤（Wireshark 语法） |
| **基本分析** | 三窗格界面 + Follow Stream + Expert Info + Statistics 四大分析工具 |
| **安全防御** | 使用加密协议（HTTPS/SSH/SFTP/DoH）+ 端口安全 + IDS/IPS + 网络准入控制 |

### 9.2 技能检查清单

请逐项检查你是否已经掌握以下技能：

**安装与配置**：
- [ ] 能够在 Linux（Debian/Ubuntu 或 RHEL/CentOS）上完成 Wireshark 的完整安装
- [ ] 能够配置非 root 用户的抓包权限（`wireshark` 组 + `dumpcap` capabilities）
- [ ] 能够在 Windows 上安装 Wireshark 和 Npcap
- [ ] 能够排查安装过程中的常见错误

**抓包操作**：
- [ ] 能够正确选择网络接口并开始抓包
- [ ] 能够使用 Capture Filter 在抓包阶段过滤数据
- [ ] 能够在无 GUI 环境中使用 `tshark` 命令行抓包
- [ ] 能够将抓包数据保存为 pcap/pcapng 文件

**流量分析**：
- [ ] 能够使用 Display Filter 筛选目标流量
- [ ] 能够使用 Follow TCP/HTTP Stream 查看完整会话
- [ ] 能够使用 Statistics 分析协议分布和会话统计
- [ ] 能够识别 TCP 三次握手和四次挥手
- [ ] 能够分析 DNS 查询和 HTTP 请求/响应

**安全防御**：
- [ ] 理解网络监听的威胁模型
- [ ] 知道如何配置加密协议来保护网络通信
- [ ] 能够检测主机是否处于混杂模式
- [ ] 理解企业网络中的防御措施（802.1X、DAI、Port Security）

> 🎉 **恭喜你完成本章学习！**  
> 现在你已经掌握了 Wireshark 的安装、配置和基本分析能力。下一章我们将深入学习高级过滤技术和自定义协议分析，进一步拓展你的流量分析技能。

---

> **版权声明**  
> 本课件仅用于网络安全教育教学目的。所有实验应在合法授权范围内进行。严禁将所学技术用于任何未经授权的网络监听、数据窃取或恶意攻击行为。网络安全从业人员应始终恪守职业道德和法律法规。

---

*文档版本：v1.0 | 最后更新：2026-06-07 | 作者：网络安全教学课件编写组*
