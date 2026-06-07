# 第09章 使用 Tshark 捕获实时流量

> **课程系列**：Wireshark 网络分析入门指南  
> **章节编号**：第09章  
> **难度等级**：中级 :yellow_circle:  
> **预计学习时间**：120 分钟（含实验）  
> **前置知识**：Linux 命令行基础、TCP/IP 协议基础、Wireshark 基本操作

---

## 目录

1. [学习目标](#1-学习目标)
2. [背景知识](#2-背景知识)
   - 2.1 [什么是 Tshark](#21-什么是-tshark)
   - 2.2 [Tshark 的核心能力](#22-tshark-的核心能力)
   - 2.3 [Wireshark vs Tshark 对比分析](#23-wireshark-vs-tshark-对比分析)
   - 2.4 [Tshark 架构原理](#24-tshark-架构原理)
   - 2.5 [Tshark 的典型应用场景](#25-tshark-的典型应用场景)
3. [实验环境](#3-实验环境)
   - 3.1 [环境要求](#31-环境要求)
   - 3.2 [环境搭建步骤](#32-环境搭建步骤)
   - 3.3 [验证安装](#33-验证安装)
4. [实验步骤](#4-实验步骤)
   - 4.1 [列出可用网卡](#41-列出可用网卡)
   - 4.2 [选择并测试网卡接口](#42-选择并测试网卡接口)
   - 4.3 [基本流量捕获](#43-基本流量捕获)
   - 4.4 [指定接口捕获](#44-指定接口捕获)
   - 4.5 [限制捕获数量](#45-限制捕获数量)
   - 4.6 [输出到文件](#46-输出到文件)
   - 4.7 [实时查看流量](#47-实时查看流量)
   - 4.8 [统计模式](#48-统计模式)
   - 4.9 [多种输出格式](#49-多种输出格式)
   - 4.10 [高级过滤与捕获技巧](#410-高级过滤与捕获技巧)
5. [解题技巧](#5-解题技巧)
6. [防御措施](#6-防御措施)
7. [课后练习](#7-课后练习)
8. [常见问题 FAQ](#8-常见问题-faq)
9. [总结与检查清单](#9-总结与检查清单)

---

## 1. 学习目标

完成本章学习后，你将能够：

| 序号 | 能力目标 | 程度要求 |
|:---:|------|:------:|
| 1 | 理解 Tshark 与 Wireshark 的架构差异及适用场景 | 掌握 |
| 2 | 独立在命令行环境中安装并配置 Tshark | 掌握 |
| 3 | 使用 Tshark 列出、选择并测试网络接口 | 掌握 |
| 4 | 执行基本的实时流量捕获操作 | 掌握 |
| 5 | 使用捕获过滤器（Capture Filter）精确控制数据范围 | 掌握 |
| 6 | 使用显示过滤器（Display Filter）筛选分析数据 | 熟悉 |
| 7 | 将捕获数据输出为 `.pcap`、`.pcapng` 等多种格式 | 掌握 |
| 8 | 使用 `-z` 参数进行流量统计分析 | 掌握 |
| 9 | 将 Tshark 输出格式化为 JSON、PDML、Tabs 等结构化数据 | 熟悉 |
| 10 | 在实际排障和安全分析场景中灵活运用 Tshark | 了解 |

---

## 2. 背景知识

### 2.1 什么是 Tshark

**Tshark** 是 Wireshark 网络协议分析器的命令行版本。它基于相同的底层引擎——**libpcap**（Linux/macOS）或 **WinPcap/Npcap**（Windows）——提供了与 Wireshark 几乎完全一致的协议解析能力，但以纯终端界面运行。

Tshark 的设计初衷是服务于以下三类用户：

- **系统管理员**：在没有图形界面的服务器上分析网络问题
- **安全分析师**：通过脚本自动化批量处理网络流量数据
- **开发运维工程师**：将网络分析能力集成到 CI/CD 流水线中

从 Wireshark 1.10 版本开始，Tshark 正式作为 Wireshark 核心组件的一部分发布，用户安装 Wireshark 时会自动获得 Tshark。在 Linux 系统中，你也可以通过包管理器单独安装：

```bash
# Ubuntu/Debian
sudo apt-get update && sudo apt-get install tshark -y

# CentOS/RHEL/Fedora
sudo dnf install wireshark-cli -y

# macOS (Homebrew)
brew install wireshark
```

安装过程中，系统可能会询问"是否允许非 root 用户捕获数据包"。这实际上是在配置 `dumpcap` 的权限和 capabilities：

```bash
# 允许普通用户捕获数据包（推荐配置）
sudo dpkg-reconfigure wireshark-common
# 在弹出的对话框中选择 <Yes>

# 将当前用户加入 wireshark 用户组
sudo usermod -a -G wireshark $USER

# 重新登录或运行以下命令使组变更生效
newgrp wireshark
```

### 2.2 Tshark 的核心能力

Tshark 继承了 Wireshark 几乎全部的协议解析能力，支持超过 3000 种协议的深度解码。其核心能力包括：

#### 2.2.1 实时流量捕获

```bash
# 在指定接口上实时捕获流量
tshark -i eth0
```

Tshark 使用 `libpcap` 库直接从网卡驱动层面抓取数据帧。与 GUI 版本不同的是，默认情况下它不会将数据包写入临时文件再读取，而是通过管道直接将解码结果输出到标准输出，这大幅降低了磁盘 I/O 压力。

#### 2.2.2 离线文件分析

```bash
# 读取已保存的 pcap 文件进行分析
tshark -r capture.pcapng
```

Tshark 支持读取 Wireshark 支持的所有捕获文件格式，包括但不限于：

| 格式 | 扩展名 | 说明 |
|------|--------|------|
| pcap | `.pcap` | 经典格式，向后兼容性强 |
| pcapng | `.pcapng` | 新一代格式，Wireshark 默认 |
| snoop | `.snoop` | Solaris 系统格式 |
| NetMon 2.x | `.cap` | Microsoft 网络监视器格式 |
| ERF | `.erf` | Endace 高速捕获卡格式 |

#### 2.2.3 显示过滤器

```bash
# 只显示 HTTP 流量
tshark -r capture.pcap -Y "http"

# 只显示特定 IP 的流量
tshark -r capture.pcap -Y "ip.addr == 192.168.1.100"

# 组合过滤条件
tshark -r capture.pcap -Y "tcp.port == 443 and ip.src == 10.0.0.1"
```

显示过滤器（`-Y` 参数）在数据包被解码之后应用，因此可以使用所有协议字段。这与捕获过滤器（`-f` 参数）有本质区别——捕获过滤器使用 BPF 语法，在数据包进入内核缓冲区之前就进行过滤，效率更高但表达能力有限。

#### 2.2.4 字段提取与格式化输出

```bash
# 提取特定字段
tshark -r capture.pcap -T fields -e frame.time -e ip.src -e ip.dst -e tcp.port

# 输出为 JSON 格式
tshark -r capture.pcap -T json

# 输出为 PDML 格式
tshark -r capture.pcap -T pdml
```

这是 Tshark 相对于 Wireshark GUI 最显著的优势之一。Tshark 可以将数据包解析结果输出为结构化的机器可读格式，便于其他程序（如 Python、jq、awk）进行二次处理。这一特性使其成为网络自动化分析流水线的核心组件。

#### 2.2.5 统计分析

```bash
# 显示协议层次统计
tshark -r capture.pcap -z io,phs

# 显示会话列表
tshark -r capture.pcap -z conv,tcp

# 显示 HTTP 请求统计
tshark -r capture.pcap -z http,stat

# 显示专家信息（警告和错误）
tshark -r capture.pcap -z expert
```

`-z` 参数调用的是 Tshark 内置的统计引擎，该引擎会对内存中的数据进行聚合计算，生成各类统计视图。这些统计功能与 Wireshark GUI 中 `Statistics` 菜单下的功能一一对应。

#### 2.2.6 远程捕获

```bash
# 通过 SSH 管道进行远程捕获
ssh user@remote-host "tshark -i eth0 -w -" | tshark -r -
```

Tshark 本身不内置远程捕获协议（Wireshark 支持的 `rpcap://` 协议在 Tshark 中不可用），但可以通过 SSH 管道或 `nc`（netcat）实现远程实时分析，这是服务器端网络排查的常用技巧。

### 2.3 Wireshark vs Tshark 对比分析

理解 Wireshark 和 Tshark 的差异，是正确选择工具的前提。以下从多个维度进行对比：

| 对比维度 | Wireshark（GUI） | Tshark（CLI） |
|:---------|:----------------|:-------------|
| **用户界面** | 图形化，多窗格布局 | 纯命令行，标准输出 |
| **资源占用** | 较高（~200MB+ 内存） | 极低（~20MB 内存） |
| **运行环境** | 需要图形桌面环境 | 任意终端，支持 SSH 远程 |
| **实时交互** | 点击过滤、彩色高亮、流图 | 文本输出，无交互 |
| **脚本集成** | 不支持原生脚本调用 | 完美支持 Shell/Python 集成 |
| **批量处理** | 需手动操作，效率低 | 一行命令批量处理 |
| **自动化** | 基本不支持 | 天然支持 Cron/scheduled tasks |
| **协议支持** | 3000+ 协议 | 3000+ 协议（完全一致） |
| **过滤能力** | Capture Filter + Display Filter | Capture Filter + Display Filter |
| **统计功能** | 可视化图表 | 文本统计（`-z` 参数） |
| **文件格式** | 完整支持所有格式 | 完整支持所有格式 |
| **学习曲线** | 平缓，适合初学者 | 较陡，需要命令行基础 |

#### 选择建议 :bulb:

| 场景 | 推荐工具 | 原因 |
|------|:--------:|------|
| 第一次学习网络分析 | Wireshark | 图形界面直观，降低学习门槛 |
| 生产服务器排障 | Tshark | 无需图形界面，资源占用低 |
| 深度流量分析 | Wireshark | 流图、时序图等可视化工具强大 |
| 自动化日志收集 | Tshark | 可脚本化，易于集成 |
| 演示汇报 | Wireshark | 图表直观，展示效果好 |
| 数据提取与处理 | Tshark | 多种结构化输出格式 |
| 远程机房排查 | Tshark | SSH 远程连接即可 |

### 2.4 Tshark 架构原理

理解 Tshark 的内部架构有助于更高效地使用它。Tshark 的数据处理流水线分为以下几个阶段：

```
   网络数据包
      │
      ▼
┌──────────────┐
│  libpcap/Npcap │  ◄── 内核级数据捕获
│  (捕获引擎)    │      支持 BPF 捕获过滤器
└──────┬───────┘
       │ 原始字节流
       ▼
┌──────────────┐
│  Wiretap      │  ◄── 文件格式抽象层
│  (文件读取)   │      统一 pcap/pcapng/snoop 等格式
└──────┬───────┘
       │ 数据帧
       ▼
┌──────────────┐
│  Protocol     │  ◄── 协议解析引擎
│  Dissectors   │      逐层解码 3000+ 种协议
└──────┬───────┘
       │ 协议树
       ▼
┌──────────────┐
│  Display      │  ◄── 显示过滤器
│  Filter       │      -Y 参数在此应用
└──────┬───────┘
       │ 过滤后的数据
       ▼
┌──────────────┐
│  Output       │  ◄── 输出格式化
│  Formatter    │      -T 参数决定输出格式
└──────┬───────┘
       │
       ▼
   标准输出 / 文件
```

**关键阶段说明**：

1. **捕获阶段（libpcap）**：使用 `-f` 参数指定的 BPF 过滤器在**内核空间**就完成过滤，被丢弃的数据包不会复制到用户空间。这是最高效的过滤方式。

2. **文件读取阶段（Wiretap）**：`-r` 参数让 Tshark 从文件中读取数据包，而非实时捕获。Wiretap 库统一了不同捕获文件格式的差异。

3. **协议解析阶段**：Tshark 会根据数据包的链路层类型（Ethernet、IEEE 802.11、PPP 等）自动选择正确的协议解析器链，逐层解码。

4. **显示过滤阶段**：`-Y` 参数在此阶段执行，对整个协议树进行条件匹配。显示过滤器支持复杂的逻辑运算和协议字段深度匹配。

5. **输出格式化阶段**：`-T` 参数决定最终输出的格式。不同格式适用于不同的下游处理场景。

### 2.5 Tshark 的典型应用场景

#### 场景一：服务器间歇性网络故障排查

```bash
# 持续捕获并只保留最近 100MB 数据（环形缓冲区）
tshark -i eth0 -b filesize:102400 -b files:5 -w ring_buffer.pcap

# 当故障复现时，最近的流量已被保存
# 然后离线分析
tshark -r ring_buffer_00001_20260101.pcap -z io,stat,1
```

#### 场景二：实时 DDoS 攻击检测

```bash
# 每分钟统计 SYN 包数量
tshark -i eth0 -f "tcp[tcpflags] & (tcp-syn) != 0" -a duration:60 -z io,stat,1

# 如果 SYN 包数量异常，触发告警
# 可以集成到监控脚本中
```

#### 场景三：HTTP API 响应时间监控

```bash
# 提取 HTTP 请求和响应时间
tshark -r api_traffic.pcap -Y "http.request or http.response" \
  -T fields -e frame.time_relative -e http.request.method \
  -e http.request.uri -e http.response.code -e tcp.stream
```

#### 场景四：网络取证与证据保存

```bash
# 精确记录时间戳和接口信息
tshark -i eth0 -w forensic_$(date +%Y%m%d_%H%M%S).pcapng \
  --capture-comment "Incident Response - Suspicious outbound traffic - Analyst: Zhang San"
```

---

## 3. 实验环境

### 3.1 环境要求

| 组件 | 最低要求 | 推荐配置 |
|:-----|:--------|:--------|
| 操作系统 | Ubuntu 20.04 / CentOS 7 / macOS 10.15 / Windows 10 | Ubuntu 22.04 LTS |
| 内存 | 2 GB | 4 GB+ |
| 磁盘空间 | 1 GB 可用空间 | 5 GB+（大量捕获时） |
| Tshark 版本 | 3.0+ | 4.2+（最新稳定版） |
| 网络权限 | root 或 sudo | 配置 wireshark 用户组 |
| 网卡 | 至少 1 块物理或虚拟网卡 | 2 块以上（可做对比实验） |

### 3.2 环境搭建步骤

#### 步骤一：检查系统版本

```bash
# 查看操作系统版本
cat /etc/os-release

# 查看内核版本
uname -r

# 查看当前用户
whoami
```

#### 步骤二：安装 Tshark

```bash
# === Ubuntu/Debian 系统 ===

# 更新软件源
sudo apt-get update

# 安装 Tshark
sudo apt-get install tshark -y

# 安装过程中会弹出对话框询问：
# "Should non-superusers be able to capture packets?"
# 选择 <Yes>，然后按 Enter 确认


# === CentOS/RHEL/Fedora 系统 ===

# 安装 EPEL 仓库（CentOS 7）
sudo yum install epel-release -y

# 安装 Tshark
sudo yum install wireshark-cli -y


# === macOS 系统 ===

# 安装 Homebrew（如尚未安装）
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# 安装 Wireshark（包含 Tshark）
brew install wireshark


# === Windows 系统 ===

# 1. 下载 Wireshark 安装程序：https://www.wireshark.org/download.html
# 2. 安装时勾选 "TShark" 组件
# 3. 将 Tshark 添加到系统 PATH：
#    默认路径为 C:\Program Files\Wireshark\tshark.exe
# 4. 在 CMD 或 PowerShell 中验证：
#    tshark -v
```

#### 步骤三：配置用户权限

```bash
# 将当前用户添加到 wireshark 组
sudo usermod -a -G wireshark $USER

# 查看 dumpcap 的 capabilities
sudo getcap /usr/bin/dumpcap

# 如果没有设置 capabilities，手动配置
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap

# 重新登录或刷新组权限
newgrp wireshark

# 验证当前用户是否属于 wireshark 组
groups | grep wireshark
```

### 3.3 验证安装

```bash
# 1. 检查 Tshark 版本
tshark --version

# 预期输出示例：
# TShark (Wireshark) 4.2.0 (Git v4.2.0 packaged as 4.2.0-1)
# ...
# Running on Linux 5.15.0-91-generic, with ...

# 2. 列出可用的网络接口
tshark -D

# 预期输出示例：
# 1. eth0
# 2. wlan0
# 3. lo (Loopback)
# 4. any (Pseudo-device that captures on all interfaces)
# 5. bluetooth-monitor
# 6. nflog (Linux netfilter log)

# 3. 测试基本捕获（需要合适的网络接口权限）
tshark -i lo -c 5

# 预期输出：5 个回环接口数据包的解析结果

# 4. 检查协议支持数量
tshark -G protocols | wc -l

# 预期输出：一个大于 2500 的数字（表示支持的协议数）
```

**:white_check_mark: 环境验证通过标准**：

- [ ] `tshark --version` 成功输出版本信息，版本号 >= 3.0
- [ ] `tshark -D` 列出至少 2 个网络接口
- [ ] `tshark -i lo -c 5` 成功捕获并输出 5 个数据包
- [ ] 当前用户已在 `wireshark` 组中，或具有 `cap_net_raw` capability

---

## 4. 实验步骤

> **:warning: 实验注意事项**
>
> 1. 所有实验命令均假设你已正确配置 Tshark 和用户权限
> 2. 涉及物理网卡的捕获操作需要管理员权限
> 3. 建议先在回环接口（`lo`）上练习，避免干扰生产网络
> 4. 在生产环境中捕获流量前，务必获得书面授权
> 5. 捕获的流量可能包含敏感信息（密码、Token 等），请妥善保管

---

### 4.1 列出可用网卡

#### 实验目标

查看系统中所有可供 Tshark 捕获流量的网络接口，理解每个接口的含义。

#### 核心命令

```bash
# 列出所有可用的捕获接口
tshark -D
```

#### 输出解读

```bash
# 典型输出示例（Linux 系统）
1. eth0                     # 第一块有线网卡
2. wlan0                    # 无线网卡
3. lo (Loopback)            # 回环接口（127.0.0.1）
4. any (Pseudo-device that captures on all interfaces)  # 所有接口
5. virbr0                   # 虚拟网桥（KVM 虚拟机）
6. docker0                  # Docker 桥接网络
7. bluetooth-monitor        # 蓝牙监视器
8. nflog                    # netfilter 日志接口
9. usbmon1                  # USB 总线监视器
```

#### 接口说明

| 接口标识 | 名称 | 说明 |
|:---------|:-----|:-----|
| `eth0`, `ens33` | 物理以太网卡 | 服务器主网卡，命名规则因系统而异 |
| `wlan0`, `wlp2s0` | 无线网卡 | Wi-Fi 网卡，捕获无线帧 |
| `lo` | 回环接口 | 127.0.0.1 的流量，适合本地测试 |
| `any` | 虚拟捕获设备 | 同时捕获所有接口的流量（Linux 特有） |
| `docker0`, `virbr0` | 虚拟网桥 | 容器/虚拟机使用的虚拟网络 |
| `usbmon` | USB 监视器 | 捕获 USB 总线数据 |

#### 进阶：获取接口详细信息

```bash
# 使用详细模式列出接口（包含接口描述和地址信息）
tshark -D -L

# 查看特定接口的链路层类型
tshark -i eth0 -L

# 使用 ip 命令查看接口的详细配置
ip addr show

# 查看接口的统计信息
ip -s link show eth0
```

#### :bulb: 关键知识点

> **关于 `any` 接口**：`any` 是 Linux 上的特殊伪设备，能同时捕获所有接口的流量。但它有两个限制：1) 只能捕获到数据包一次（即使经过多个接口）；2) 不能使用捕获过滤器。在需要全局监控时使用 `any`，在需要精确过滤时选择具体接口。

---

### 4.2 选择并测试网卡接口

#### 实验目标

验证选定接口是否可以正常捕获流量，了解接口的基本状态。

#### 核心命令

```bash
# 测试在 eth0 上捕获 3 个数据包，确认接口可用
tshark -i eth0 -c 3
```

#### 如果遇到权限错误

```bash
# 方案一：使用 sudo
sudo tshark -i eth0 -c 3

# 方案二：检查并修复权限
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
sudo usermod -a -G wireshark $USER

# 检查 Tshark 实际调用的 dumpcap 路径
which dumpcap

# 确认 capabilities 已正确设置
getcap /usr/bin/dumpcap
```

#### 用回环接口做安全测试

```bash
# 终端 1：启动一个简单的 HTTP 服务用于测试
python3 -m http.server 8888

# 终端 2：在回环接口上捕获
tshark -i lo -c 10

# 终端 3：产生一些测试流量
curl http://127.0.0.1:8888/
curl http://127.0.0.1:8888/test
```

#### 理解接口状态

```bash
# 查看接口是否 UP（启用状态）
ip link show eth0 | grep state

# 查看接口速率
ethtool eth0 2>/dev/null | grep Speed

# 查看接口的实时流量（需要 iftop 工具）
# sudo apt-get install iftop -y
# sudo iftop -i eth0
```

#### :white_check_mark: 检查点

- [ ] 能够成功列出所有网络接口
- [ ] 能够在 `lo` 接口上成功捕获数据包
- [ ] 理解 `any` 接口与物理接口的区别
- [ ] 已解决权限问题（无需 `sudo` 即可运行 `tshark`）

---

### 4.3 基本流量捕获

#### 实验目标

掌握 Tshark 最基本的流量捕获语法，理解默认输出格式的每个字段。

#### 核心命令

```bash
# 最简捕获：在默认接口上持续捕获，Ctrl+C 停止
tshark

# 指定接口捕获
tshark -i eth0

# 捕获固定数量的数据包后自动停止
tshark -i eth0 -c 100

# 捕获指定时长的流量后自动停止
tshark -i eth0 -a duration:30
```

#### 理解默认输出格式

```
    1 0.000000000 192.168.1.100 → 93.184.216.34 TCP 74 49156 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=123456789 TSecr=0 WS=128
    2 0.000215000 93.184.216.34 → 192.168.1.100 TCP 74 80 → 49156 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0 MSS=1460
    3 0.000289000 192.168.1.100 → 93.184.216.34 TCP 66 49156 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
```

| 列 | 字段名称 | 说明 |
|:--:|:--------|:-----|
| 1 | 数据包编号 | Tshark 自动分配的序号 |
| 2 | 相对时间戳 | 距第一个数据包的秒数 |
| 3 | 源地址 | 数据包的源 IP 地址 |
| 4 | 目的地址 | 数据包的目的 IP 地址 |
| 5 | 协议 | 最高层协议名称 |
| 6 | 长度 | 数据包的总字节数 |
| 7 | 信息摘要 | 协议相关的关键信息 |

#### 产生测试流量

为了有数据可捕获，我们先制造一些测试流量：

```bash
# 方法一：使用 curl 产生 HTTP 流量
curl http://www.example.com

# 方法二：使用 ping 产生 ICMP 流量
ping -c 5 8.8.8.8

# 方法三：使用 dig 产生 DNS 流量
dig www.example.com

# 方法四：使用 wget 产生 HTTPS 流量
wget -O /dev/null https://www.example.com
```

#### 捕获并观察

```bash
# 开启捕获（在终端 1 中运行）
tshark -i eth0 -c 20

# 同时在终端 2 中产生流量
curl http://httpbin.org/get
```

#### 常用自动停止条件

```bash
# 捕获 500 个数据包后停止
tshark -i eth0 -c 500

# 捕获 60 秒后停止
tshark -i eth0 -a duration:60

# 捕获文件达到 10MB 后停止
tshark -i eth0 -a filesize:10240

# 组合条件：抓 100 个包或 30 秒后停止（满足任一即停）
tshark -i eth0 -c 100 -a duration:30

# 捕获 30 秒或 50MB，取先到达的条件
tshark -i eth0 -a duration:30 -a filesize:51200
```

#### :white_check_mark: 检查点

- [ ] 能够执行基本的数据包捕获
- [ ] 理解默认输出每列的含义
- [ ] 能使用 `-c` 和 `-a` 控制捕获的停止条件
- [ ] 能够解释每个数据包行中的 `[SYN]`、`[ACK]` 等标志

---

### 4.4 指定接口捕获

#### 实验目标

学习使用 `-i` 参数指定具体的网络接口，以及在不同接口间切换和对比。

#### 核心命令

```bash
# 指定单个接口
tshark -i eth0

# 指定回环接口
tshark -i lo

# 捕获所有接口（Linux 特有）
tshark -i any

# 使用接口编号（从 tshark -D 获取）
tshark -i 1
```

#### 多接口对比实验

```bash
# 步骤 1：列出所有接口及其编号
tshark -D

# 步骤 2：在回环接口上捕获 5 个包
tshark -i lo -c 5

# 步骤 3：在有线网卡上捕获 5 个包
tshark -i eth0 -c 5
# 或用编号
tshark -i 1 -c 5

# 步骤 4：使用 any 接口捕获 10 个包
tshark -i any -c 10

# 观察输出中"接口"列的区别
```

#### 查看接口支持的链路层类型

```bash
# 查看 eth0 接口支持的所有链路层类型
tshark -i eth0 -L

# 典型输出：
# Data link types for interface eth0 (use option -y to set):
#   EN10MB (Ethernet)
```

不同的物理介质使用不同的链路层封装：

| 链路层类型 | 缩写 | 典型场景 |
|:----------|:-----|:---------|
| EN10MB | Ethernet | 有线以太网 |
| IEEE802_11 | Wi-Fi | 无线网络 |
| RAW | Raw IP | PPP/隧道 |
| LINUX_SLL | Linux cooked | `any` 接口伪头 |

```bash
# 使用 -y 参数指定链路层类型（高级用法，通常不需要）
tshark -i any -y LINUX_SLL -c 5
```

#### 查看接口的实时统计信息

```bash
# 使用 -q（安静模式）配合 -z 查看接口实时统计
tshark -i eth0 -q -z io,stat,1,eth0

# 持续输出每秒统计
tshark -i eth0 -q -z io,stat,1,,,eth0
```

#### :white_check_mark: 检查点

- [ ] 能够熟练使用 `-i` 参数指定不同接口
- [ ] 理解 `any` 接口的应用场景和限制
- [ ] 能够查看接口支持的链路层类型
- [ ] 能够在不同接口上对比捕获结果

---

### 4.5 限制捕获数量

#### 实验目标

精确控制捕获的数据包数量和大小，避免在生产环境中产生过大的捕获文件。

#### 核心命令

```bash
# === 按数据包数量限制 ===

# 捕获恰好 100 个数据包后停止
tshark -i eth0 -c 100

# 结合过滤器，只捕获 50 个 HTTP 包
tshark -i eth0 -f "tcp port 80" -c 50


# === 按时间限制 ===

# 捕获 60 秒后停止
tshark -i eth0 -a duration:60

# 捕获 5 分钟后停止
tshark -i eth0 -a duration:300

# 按自然时间到达特定时刻停止
tshark -i eth0 -a duration:3600   # 1 小时后停止


# === 按文件大小限制 ===

# 单个文件达到 10MB 后停止（单位：KB）
tshark -i eth0 -a filesize:10240

# 组合：捕获最多 1000 个包，每个文件最多 5MB
tshark -i eth0 -c 1000 -a filesize:5120 -w capture.pcap


# === 环形缓冲区（高级） ===

# 最多保留 5 个文件，每个文件最大 10MB，滚动覆盖
tshark -i eth0 -b filesize:10240 -b files:5 -w ring_capture.pcap
# 产生的文件：ring_capture_00001_20260101.pcap,
#             ring_capture_00002_20260101.pcap, ...
# 当产生第 6 个文件时，最旧的文件会被删除（_00001 被覆盖）

# 按时间轮转：每小时产生一个新文件，保留最近 24 个
tshark -i eth0 -b duration:3600 -b files:24 -w hourly_capture.pcap
```

#### 环形缓冲区的完整示例

```bash
# 场景：持续监控服务器流量，只保留最近的 500MB 数据
# 每个文件 100MB，保留最近 5 个文件
tshark -i eth0 \
  -b filesize:102400 \
  -b files:5 \
  -w /var/log/network/capture.pcap

# 查看生成的环形缓冲区文件
ls -lh /var/log/network/
# 输出示例：
# -rw-r--r-- 1 root root 100M Jan 1 10:00 capture_00001_20260101.pcap
# -rw-r--r-- 1 root root 100M Jan 1 10:05 capture_00002_20260101.pcap
# -rw-r--r-- 1 root root 100M Jan 1 10:10 capture_00003_20260101.pcap
# -rw-r--r-- 1 root root 100M Jan 1 10:15 capture_00004_20260101.pcap
# -rw-r--r-- 1 root root  50M Jan 1 10:18 capture_00005_20260101.pcap
```

#### 使用 autostop 条件组合

```bash
# 条件一满足即停止
tshark -i eth0 \
  -c 1000 \
  -a duration:300 \
  -a filesize:51200 \
  -w auto_stop.pcap
# 说明：捕获到 1000 包、300 秒 或 50MB 三个条件任意一个满足时停止

# 按已捕获的数据包总大小限制
tshark -i eth0 -a files:3 -w multi_file.pcap
# 说明：不限制单个文件大小，但总共只产生 3 个文件
```

#### :white_check_mark: 检查点

- [ ] 能使用 `-c` 精确控制数据包数量
- [ ] 能使用 `-a duration` 按时间自动停止
- [ ] 能使用 `-a filesize` 按文件大小自动停止
- [ ] 理解环形缓冲区的工作原理
- [ ] 能配置环形缓冲区并按需保留历史数据

---

### 4.6 输出到文件

#### 实验目标

掌握将捕获的流量保存为文件的各种方式和选项。

#### 基本文件写入

```bash
# 将捕获的流量保存到 pcap 文件
tshark -i eth0 -c 100 -w basic_capture.pcap

# 保存为 pcapng 格式（Wireshark 默认格式，支持更多元数据）
tshark -i eth0 -c 100 -w capture.pcapng

# 在文件名中使用时间戳
tshark -i eth0 -c 100 -w "capture_$(date +%Y%m%d_%H%M%S).pcapng"
```

#### 文件写入模式选项

Tshark 支持两种文件写入模式，由 `-b` 参数的 `duration` 或 `filesize` 条件自动激活：

```bash
# === 单文件模式（默认） ===
# -w 后直接指定文件名，所有数据写入一个文件
tshark -i eth0 -c 500 -w single_file.pcapng


# === 多文件模式 ===
# 按文件大小分割
tshark -i eth0 -b filesize:5120 -w multi_size.pcap
# 产生 multi_size_00001_20260101.pcap, multi_size_00002_20260101.pcap, ...

# 按时间间隔分割
tshark -i eth0 -b duration:60 -w multi_time.pcap
# 每 60 秒产生一个新文件

# 环形缓冲区（滚动覆盖旧文件）
tshark -i eth0 -b filesize:10240 -b files:3 -w ring.pcap
# 最多保留 3 个文件，当第 4 个文件产生时，最旧的文件被覆盖
```

#### 添加捕获注释

pcapng 格式支持附加元数据，Tshark 可以在捕获文件中嵌入注释：

```bash
# 添加捕获注释（记录操作目的、操作人等信息）
tshark -i eth0 -c 100 \
  --capture-comment "Troubleshooting slow database query on 192.168.1.50 - Analyst: Zhang San" \
  -w commented_capture.pcapng
```

#### 验证捕获文件

```bash
# 查看 pcap 文件基本信息
capinfos basic_capture.pcap

# 输出示例：
# File name:           basic_capture.pcap
# File type:           Wireshark/tcpdump/... - pcap
# File encapsulation:  Ethernet
# Packet size limit:   file hdr: 65535 bytes
# Number of packets:   100
# File size:           85 KB
# Data size:           78 KB
# Capture duration:    15.234567 seconds
# Start time:          Sun Jan  1 10:00:00 2026
# End time:            Sun Jan  1 10:00:15 2026
# Data byte rate:      5.1 KB/s
# Data bit rate:       41 kbps
# Average packet size: 798.00 bytes
# Average packet rate: 6.5 packets/s

# 使用 Tshark 读取并验证
tshark -r basic_capture.pcap -q -z io,stat,0 | head -20

# 检查文件是否有损坏
capinfos -c basic_capture.pcap
```

#### 文件格式转换

```bash
# pcapng → pcap 格式转换
tshark -r input.pcapng -w output.pcap -F pcap

# 支持的输出格式列表
tshark -F

# 常见格式：
# pcap       - 经典 libpcap 格式（兼容性最好）
# pcapng     - 新一代格式（支持注释、多接口等）
# nseclibpcap - nanosecond pcap 格式
# 5views     - InfoVista 5View 格式
```

#### :white_check_mark: 检查点

- [ ] 能使用 `-w` 将捕获写入文件
- [ ] 理解 pcap 和 pcapng 格式的区别
- [ ] 能使用 `-b` 参数实现多文件输出
- [ ] 能使用 `capinfos` 验证捕获文件
- [ ] 能在多文件模式中使用环形缓冲区

---

### 4.7 实时查看流量

#### 实验目标

掌握在捕获过程中实时查看和解码数据包内容的方法。

#### 实时输出技巧

```bash
# 默认模式：数据包摘要行实时输出
tshark -i eth0

# 添加详细协议解码（等效于 Wireshark 的 "Packet Details" 窗格）
tshark -i eth0 -V

# 组合：捕获 10 个包并显示详细信息
tshark -i eth0 -V -c 10

# 在详细模式中只显示特定协议层
tshark -i eth0 -V -c 5 2>&1 | grep -A 20 "Internet Protocol"
```

#### 常用实时查看命令组合

```bash
# 1. 实时查看 DNS 查询
tshark -i eth0 -Y "dns" -T fields -e frame.time -e dns.qry.name -e dns.qry.type -e dns.resp.addr

# 2. 实时查看 HTTP 请求
tshark -i eth0 -Y "http.request" -T fields -e frame.time -e http.host -e http.request.uri -e http.request.method

# 3. 实时查看 TLS 握手信息
tshark -i eth0 -Y "tls.handshake.type == 1" -T fields -e frame.time -e ip.dst -e tls.handshake.extensions_server_name

# 4. 实时查看 TCP 重传（网络问题信号）
tshark -i eth0 -Y "tcp.analysis.retransmission" -T fields -e frame.number -e ip.src -e ip.dst -e tcp.analysis.ack_rtt

# 5. 实时颜色标记输出（使用 pygmentize 等工具）
# tshark -i eth0 | grep --color=always "HTTP\|DNS\|TCP Retrans"
```

#### 使用管道进行实时处理

```bash
# 实时统计 HTTP 请求的 Host 分布
tshark -i eth0 -Y "http.host" -T fields -e http.host | \
  awk '{count[$1]++} END {for (host in count) print count[host], host}' | \
  sort -rn

# 实时检测可疑的端口扫描行为
# 短时间内在多个端口出现 SYN 包来自同一源 IP
tshark -i eth0 -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" -T fields -e ip.src -e tcp.dstport | \
  awk '{src[$1]++; ports[$1]=ports[$1]" "$2} END {for (s in src) if (src[s] > 10) print s, src[s], "ports:", ports[s]}'

# 实时带宽使用监控
tshark -i eth0 -q -z io,stat,1 2>&1 | grep -v "^="
```

#### 输出格式控制

```bash
# 带绝对时间戳的输出
tshark -i eth0 -t ad

# 带相对时间戳的输出（距第一个数据包的秒数，默认）
tshark -i eth0 -t r

# 带相对时间戳（距上一个数据包的秒数）
tshark -i eth0 -t dd

# 不带时间戳
tshark -i eth0 -t e

# 带 UTC 绝对日期时间
tshark -i eth0 -t ud
```

#### 在详细模式（-V）下搜索

```bash
# 捕获数据包并以详细模式显示，然后使用 grep 搜索特定内容
tshark -i eth0 -V -c 50 2>&1 | grep -i "user-agent\|host:"

# 搜索特定 IP 地址的详细信息
tshark -i eth0 -V -c 20 2>&1 | grep -B 2 -A 5 "192.168.1.100"
```

#### :white_check_mark: 检查点

- [ ] 能够使用默认模式和详细模式实时查看流量
- [ ] 能够使用 `-Y` 过滤器实时筛选特定流量
- [ ] 掌握多种时间戳格式的使用场景
- [ ] 能够通过管道将 Tshark 输出交给其他工具处理

---

### 4.8 统计模式

#### 实验目标

使用 `-z` 参数生成各类流量统计报告，这是 Tshark 最强大的功能之一。

#### 协议层次统计

```bash
# 查看协议分布统计
tshark -r capture.pcap -z io,phs

# 实时捕获并查看协议分布
tshark -i eth0 -a duration:30 -z io,phs

# 输出示例：
# ===================================================================
# Protocol Hierarchy Statistics
# Filter: 
# 
# eth                                      frames:100 bytes:80000
#   ip                                     frames:95 bytes:76000
#     tcp                                  frames:60 bytes:45000
#       http                               frames:20 bytes:12000
#       tls                                frames:30 bytes:25000
#     udp                                  frames:35 bytes:31000
#       dns                                frames:15 bytes:3000
#       quic                               frames:10 bytes:18000
#     icmp                                 frames:0 bytes:0
#   arp                                    frames:5 bytes:300
# ===================================================================
```

#### 端点与会话统计

```bash
# TCP 会话统计
tshark -r capture.pcap -z conv,tcp

# 输出示例（每行一个 TCP 会话）：
# IPv4 Conversations
# Filter: tcp
#                                                |       <-      | |       ->      | |     Total     |
# A                           B                           Frames  Bytes     Frames  Bytes     Frames  Bytes
# 192.168.1.100:54321         93.184.216.34:80              15     12000      12      9500      27     21500

# 查看所有协议类型的会话
tshark -r capture.pcap -z conv,all

# 按 IP 地址统计端点流量
tshark -r capture.pcap -z endpoints,tcp

# 按 IP 地址统计所有端点流量
tshark -r capture.pcap -z endpoints,ip
```

#### I/O 图表统计

```bash
# 每秒间隔的 I/O 统计
tshark -r capture.pcap -z io,stat,1

# 输出示例：
# | Time          | frames |  bytes |
# | 0.000-1.000   |    45  |  24000 |
# | 1.000-2.000   |    32  |  18500 |
# | 2.000-3.000   |    78  |  52000 |
# ...

# 每 5 秒间隔
tshark -r capture.pcap -z io,stat,5

# 每秒间隔，仅统计 TCP 流量
tshark -r capture.pcap -z io,stat,1,"tcp"

# 同时统计 ICMP 和 DNS 流量（用两个过滤器）
tshark -r capture.pcap -z io,stat,5,"icmp","dns"

# 每秒统计，显示帧数和字节数
tshark -r capture.pcap -z io,stat,1,"","FRAMES()()()","BYTES()()()"
```

#### HTTP 统计

```bash
# HTTP 请求统计（请求方法、次数等）
tshark -r capture.pcap -z http,stat

# HTTP 请求树状图
tshark -r capture.pcap -z http,tree

# HTTP 按服务器地址统计
tshark -r capture.pcap -z http_srv,stat

# HTTP/2 统计
tshark -r capture.pcap -z http2,stat
```

#### DNS 统计

```bash
# DNS 查询统计
tshark -r capture.pcap -z dns,tree

# 输出示例：
# DNS:
# Queries
# www.example.com
#   A:            5
#   AAAA:         2
# www.google.com
#   A:            15
#   AAAA:         8
# ...
```

#### 专家信息统计

```bash
# 查看专家信息（网络异常的自动诊断）
tshark -r capture.pcap -z expert

# 输出示例：
# Notes (5)
#   1 0.000000 TCP Window Update
#   2 0.000215 TCP Previous segment not captured
# Chats (23)
#   3 0.000100 TCP connection establish request (SYN): server port 80
# Warnings (3)
#   15 2.345678 TCP Retransmission
# Errors (1)
#   42 5.678901 Malformed Packet
```

专家信息的严重级别从低到高：

| 级别 | 标签 | 含义 |
|:----:|:-----|:-----|
| Note | :information_source: | 一般信息，通常不影响通信 |
| Chat | :speech_balloon: | TCP 握手、重置等正常协议交互 |
| Warn | :warning: | 可能存在问题，需关注 |
| Error | :x: | 明确的协议错误，需要处理 |

#### SMB/SMB2 统计

```bash
# SMB 协议统计（Windows 文件共享）
tshark -r capture.pcap -z smb,srt
```

#### DHCP/Bootp 统计

```bash
# DHCP 消息统计
tshark -r capture.pcap -z bootp,stat
```

#### 综合统计报告生成

```bash
# 生成一份完整的流量分析报告
tshark -r capture.pcap -q \
  -z io,phs \
  -z conv,tcp \
  -z conv,udp \
  -z endpoints,ip \
  -z http,stat \
  -z dns,tree \
  -z expert \
  > comprehensive_report.txt

# 查看生成的报告
cat comprehensive_report.txt
```

#### :white_check_mark: 检查点

- [ ] 能使用 `-z io,phs` 查看协议分布
- [ ] 能使用 `-z conv,tcp` 查看 TCP 会话
- [ ] 能使用 `-z io,stat` 生成 I/O 统计
- [ ] 能使用 `-z expert` 诊断网络异常
- [ ] 能组合多种统计生成综合报告

---

### 4.9 多种输出格式

#### 实验目标

掌握 Tshark 的 `-T` 参数，将数据包解析结果输出为不同格式，便于下游工具处理。

#### 输出格式总览

```bash
# 查看所有支持的输出格式
tshark -T  # 不指定格式会列出所有选项

# 常用输出格式说明：
# text  - 默认文本格式（人类可读的摘要行）
# fields - 用户自定义字段提取（最常用）
# json  - JSON 格式（程序处理首选）
# jsonraw - 包含原始字节的 JSON 格式
# ek    - Elasticsearch 批量索引格式
# pdml  - Packet Details Markup Language（XML）
# ps    - PostScript 格式
# psml  - Packet Summary Markup Language（XML）
# tabs  - 制表符分隔（适合导入 Excel）
```

#### 格式一：Fields 模式（`-T fields`）

这是最灵活的输出方式，你可以精确选择需要提取的字段：

```bash
# 基本用法：指定要显示的字段
tshark -r capture.pcap -T fields \
  -e frame.number \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e tcp.srcport \
  -e tcp.dstport

# 添加列标题
tshark -r capture.pcap -T fields \
  -E header=y \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e tcp.port

# 使用制表符分隔（适合拷贝到 Excel）
tshark -r capture.pcap -T fields \
  -E separator=/t \
  -E header=y \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e frame.len

# 使用逗号分隔（CSV 格式）
tshark -r capture.pcap -T fields \
  -E separator=, \
  -E header=y \
  -E quote=d \
  -e frame.number \
  -e ip.src \
  -e ip.dst \
  -e _ws.col.Protocol \
  -e _ws.col.Info

# 如果字段不存在，使用占位符
tshark -r capture.pcap -T fields \
  -E occurrence=f \
  -e frame.number \
  -e http.host \
  -e dns.qry.name
# occurrence=f 表示：若字段不存在，使用字段名的第一个匹配
```

#### 常用字段速查表

| 字段表达式 | 说明 | 示例值 |
|:----------|:-----|:------|
| `frame.number` | 帧序号 | `1` |
| `frame.time` | 绝对时间 | `Jan 1, 2026 10:00:00.123456 CST` |
| `frame.time_relative` | 相对时间（秒） | `0.000000` |
| `frame.len` | 帧长度（字节） | `1514` |
| `eth.src` | 源 MAC 地址 | `00:11:22:33:44:55` |
| `eth.dst` | 目的 MAC 地址 | `aa:bb:cc:dd:ee:ff` |
| `ip.src` | 源 IP 地址 | `192.168.1.100` |
| `ip.dst` | 目的 IP 地址 | `8.8.8.8` |
| `ip.proto` | IP 协议号 | `6`（TCP）、`17`（UDP） |
| `tcp.srcport` | 源端口 | `54321` |
| `tcp.dstport` | 目的端口 | `80` |
| `tcp.stream` | TCP 流编号 | `0` |
| `udp.srcport` | UDP 源端口 | `53` |
| `http.host` | HTTP Host 头 | `www.example.com` |
| `http.request.uri` | 请求 URI | `/index.html` |
| `http.request.method` | 请求方法 | `GET` |
| `http.response.code` | 响应状态码 | `200` |
| `dns.qry.name` | DNS 查询名称 | `www.example.com` |
| `dns.resp.addr` | DNS 响应地址 | `93.184.216.34` |
| `tls.handshake.type` | TLS 握手类型 | `1`（Client Hello） |
| `tls.handshake.extensions_server_name` | SNI 域名 | `www.example.com` |
| `_ws.col.Protocol` | Wireshark 协议列 | `HTTP` |
| `_ws.col.Info` | Wireshark 信息列 | `GET /index.html HTTP/1.1` |

#### 格式二：JSON 模式（`-T json`）

```bash
# 基本 JSON 输出
tshark -r capture.pcap -c 3 -T json

# JSON 输出（含原始字节，文件会大很多）
tshark -r capture.pcap -c 3 -T jsonraw

# JSON 输出 + 过滤
tshark -r capture.pcap -c 5 -Y "http" -T json

# 用 jq 处理 JSON 输出
tshark -r capture.pcap -c 10 -T json | jq '.[]._source.layers.ip'

# 提取所有源 IP 地址
tshark -r capture.pcap -c 10 -T json | jq -r '.[]._source.layers."ip.src"'

# 提取 HTTP 请求统计
tshark -r capture.pcap -T json | \
  jq -r '.[]._source.layers | select(."http.request.method") | 
  [."http.request.method", ."http.host", ."http.request.uri"] | @tsv'
```

#### 格式三：PDML/PSML 模式（XML）

```bash
# PDML（Packet Details Markup Language）：每个字段都有独立标签
tshark -r capture.pcap -c 3 -T pdml

# PSML（Packet Summary Markup Language）：摘要结构
tshark -r capture.pcap -c 3 -T psml

# PDML 的基本结构：
# <?xml version="1.0"?>
# <pdml version="0" ...>
#   <packet>
#     <proto name="frame" ...>
#       <field name="frame.number" ... show="1"/>
#       ...
#     </proto>
#   </packet>
# </pdml>
```

#### 格式四：EK 模式（Elasticsearch）

```bash
# 输出为 Elasticsearch 批量索引格式
tshark -r capture.pcap -c 10 -T ek

# 可直接导入 Elasticsearch/Logstash
tshark -r capture.pcap -c 10 -T ek | curl -X POST "localhost:9200/_bulk" \
  -H "Content-Type: application/json" --data-binary @-
```

#### 格式五：Tabs 模式

```bash
# 制表符分隔（可直接粘贴到 Excel/Google Sheets）
tshark -r capture.pcap -c 20 -T tabs

# 结合特定字段输出
tshark -r capture.pcap -T fields \
  -E separator=/t \
  -E header=y \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e tcp.srcport \
  -e tcp.dstport \
  -e http.host \
  -e http.request.uri > traffic_export.tsv
```

#### 格式对比

| 格式 | 参数 | 适用场景 | 可读性 | 文件大小 |
|:-----|:-----|:---------|:------:|:--------:|
| text | `-T text`（默认） | 终端查看 | :star::star::star::star::star: | 中 |
| fields | `-T fields` | 数据分析、CSV 导出 | :star::star::star: | 最小 |
| json | `-T json` | 程序处理（Python/Node.js） | :star::star::star: | 大 |
| jsonraw | `-T jsonraw` | 需要原始字节的程序 | :star::star: | 最大 |
| pdml | `-T pdml` | XML 工具链处理 | :star::star: | 大 |
| psml | `-T psml` | 摘要级 XML 处理 | :star::star::star: | 小 |
| ek | `-T ek` | ELK/Elasticsearch 集成 | :star: | 大 |
| tabs | `-T tabs` | 表格导入 | :star::star::star::star: | 小 |

#### :white_check_mark: 检查点

- [ ] 能使用 `-T fields` 精确提取指定字段
- [ ] 能使用 `-T json` 输出 JSON 格式
- [ ] 理解 Fields、JSON、PDML、EK 等格式的适用场景
- [ ] 能使用 `-E header=y` 和 `-E separator` 定制字段输出
- [ ] 能使用 `jq` 处理 JSON 输出

---

### 4.10 高级过滤与捕获技巧

#### 捕获过滤器（BPF 语法）

捕获过滤器使用 Berkeley Packet Filter 语法，在内核层面过滤，效率极高：

```bash
# 仅捕获特定主机的流量
tshark -i eth0 -f "host 192.168.1.100"

# 仅捕获特定网段的流量
tshark -i eth0 -f "net 192.168.1.0/24"

# 仅捕获特定端口的流量
tshark -i eth0 -f "port 80"
tshark -i eth0 -f "port 443"

# 仅捕获特定协议
tshark -i eth0 -f "tcp"
tshark -i eth0 -f "udp"
tshark -i eth0 -f "icmp"
tshark -i eth0 -f "arp"

# 仅捕获特定 MAC 地址
tshark -i eth0 -f "ether host 00:11:22:33:44:55"

# 排除特定流量（not 操作符）
tshark -i eth0 -f "not port 22"           # 排除 SSH 流量
tshark -i eth0 -f "not arp"               # 排除 ARP 流量

# 组合过滤条件
tshark -i eth0 -f "host 192.168.1.100 and port 80"
tshark -i eth0 -f "host 192.168.1.100 or host 192.168.1.101"
tshark -i eth0 -f "tcp and (port 80 or port 443)"
tshark -i eth0 -f "src host 192.168.1.100 and dst port 443"

# 按包大小过滤
tshark -i eth0 -f "greater 500"           # 只捕获大于 500 字节的包
tshark -i eth0 -f "less 100"              # 只捕获小于 100 字节的包
```

#### 显示过滤器（Wireshark Display Filter）

显示过滤器在数据包被完全解析后应用，可以使用所有协议字段：

```bash
# 使用显示过滤器处理已有文件
tshark -r capture.pcap -Y "http"

# 捕获过程中实时过滤（注意：仍会捕获所有数据包，但仅显示匹配的）
tshark -i eth0 -Y "dns"

# HTTP 相关过滤
tshark -r capture.pcap -Y "http.request.method == GET"
tshark -r capture.pcap -Y "http.response.code == 404"
tshark -r capture.pcap -Y "http.host contains google"

# DNS 相关过滤
tshark -r capture.pcap -Y "dns.flags.response == 0"      # 查询包
tshark -r capture.pcap -Y "dns.flags.response == 1"      # 响应包
tshark -r capture.pcap -Y "dns.qry.name matches example"

# TCP 分析过滤
tshark -r capture.pcap -Y "tcp.analysis.retransmission"   # 重传包
tshark -r capture.pcap -Y "tcp.analysis.duplicate_ack"    # 重复 ACK
tshark -r capture.pcap -Y "tcp.analysis.lost_segment"     # 丢失段
tshark -r capture.pcap -Y "tcp.analysis.zero_window"      # 零窗口
tshark -r capture.pcap -Y "tcp.flags.reset == 1"          # RST 包

# 组合过滤
tshark -r capture.pcap -Y "ip.src==192.168.1.100 and tcp.port==443"
tshark -r capture.pcap -Y "http.request or http.response"
tshark -r capture.pcap -Y "!(arp or icmp or dns)"          # 排除噪音协议
```

#### 读写分离的高级工作流

```bash
# 最佳实践：捕获时使用 BPF 过滤器（高效）
# 然后用显示过滤器分析（灵活）

# 步骤 1：先用捕获过滤器粗筛，减小文件体积
tshark -i eth0 -f "tcp" -w tcp_only.pcap

# 步骤 2：读文件时用显示过滤器精确查找
tshark -r tcp_only.pcap -Y "http.request.method == POST" -T fields -e ip.dst -e http.request.uri

# 步骤 3：结合统计功能
tshark -r tcp_only.pcap -Y "http" -z http,stat
```

---

## 5. 解题技巧

### 技巧一：快速定位网络延迟根源

```bash
# 三步定位法

# 第一步：查看专家信息，发现 TCP 重传和重设
tshark -r problem.pcap -z expert

# 第二步：查看 TCP 往返时间
tshark -r problem.pcap -Y "tcp.analysis.ack_rtt" \
  -T fields -e frame.number -e tcp.analysis.ack_rtt | \
  sort -t$'\t' -k2 -rn | head -20

# 第三步：查看特定 TCP 流的详细交互
tshark -r problem.pcap -Y "tcp.stream eq 5" \
  -T fields -e frame.number -e frame.time_relative \
  -e ip.src -e tcp.srcport -e tcp.seq -e tcp.ack -e tcp.len
```

### 技巧二：HTTP 慢请求定位

```bash
# 提取 HTTP 请求并计算时间间隔
tshark -r capture.pcap -Y "http.request" \
  -T fields -e frame.number -e frame.time_relative \
  -e http.request.method -e http.request.uri -e http.host

# 在同一流中查找对应的响应
tshark -r capture.pcap -Y "http.request or http.response" \
  -T fields -e frame.number -e frame.time_relative \
  -e http.request.method -e http.request.uri \
  -e http.response.code -e http.response.phrase
```

### 技巧三：SQL 注入检测流量分析

```bash
# 查找 HTTP 请求中包含 SQL 关键字的流量
tshark -r capture.pcap -Y "http.request.uri contains \"union\" or \
  http.request.uri contains \"select\" or \
  http.request.uri contains \"drop\" or \
  http.request.uri contains \"--\""

# 提取可疑请求的详细信息
tshark -r capture.pcap -Y "http.request.uri matches \"(?i)(union|select|drop|insert|delete|update)\"" \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri -e http.request.method
```

### 技巧四：DNS 隧道检测

```bash
# 查找异常长度的 DNS 查询（DNS 隧道特征）
tshark -r capture.pcap -Y "dns and dns.qry.name.len > 50" \
  -T fields -e frame.time -e ip.src -e dns.qry.name -e dns.qry.name.len

# 统计每个域名的查询频率（高频异常查询可能是 C2 通信）
tshark -r capture.pcap -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head -20
```

### 技巧五：SSL/TLS 证书信息提取

```bash
# 提取 TLS 服务器证书的 Subject 和 Issuer
tshark -r capture.pcap -Y "tls.handshake.certificate" \
  -T fields -e ip.dst -e tls.handshake.certificate

# 提取 SNI 信息（TLS 握手中指示的域名）
tshark -r capture.pcap -Y "tls.handshake.extensions_server_name" \
  -T fields -e frame.time -e ip.src -e ip.dst -e tls.handshake.extensions_server_name
```

---

## 6. 防御措施

> **:shield: 学习 Tshark 是为了更好的防御，而非攻击。请始终遵守法律法规和道德规范。**

### 6.1 识别 Tshark 痕迹

恶意行为者可能使用 Tshark 进行非法流量嗅探，以下是检测方法：

```bash
# 检查系统中是否有 Tshark 或 dumpcap 进程在运行
ps aux | grep -E "tshark|dumpcap|tcpdump"

# 检查可疑的长期运行的抓包进程
ps aux --sort=-%time | grep -E "tshark|dumpcap" | head -10

# 检查系统中是否安装了 Wireshark/Tshark
which tshark
which dumpcap
which tcpdump

# 检查最近的安装记录
# Debian/Ubuntu
grep -E "tshark|wireshark" /var/log/dpkg.log

# CentOS/RHEL
grep -E "tshark|wireshark" /var/log/yum.log
```

### 6.2 网络层防御

#### 网络隔离（Network Segmentation）

```bash
# 使用 VLAN 隔离不同安全级别的流量
# 关键服务器应放在独立的子网中

# 示例：配置 Cisco 交换机 VLAN
# interface GigabitEthernet0/1
#  switchport mode access
#  switchport access vlan 100   # 敏感网段
```

#### 端口安全（Port Security）

```bash
# 限制交换机端口可学习的 MAC 地址数量
# Cisco 配置示例：
# interface GigabitEthernet0/1
#  switchport port-security
#  switchport port-security maximum 1
#  switchport port-security violation shutdown
```

### 6.3 主机层防御

#### 限制抓包工具的使用

```bash
# 移除非授权用户的抓包权限
sudo gpasswd -d unauthorized_user wireshark

# 移除 dumpcap 的 capabilities
sudo setcap -r /usr/bin/dumpcap

# 仅允许 root 用户抓包（严格模式）
sudo chmod 750 /usr/bin/dumpcap
sudo chown root:root /usr/bin/dumpcap

# 使用 AppArmor/SELinux 限制进程能力
# SELinux 策略示例（创建自定义策略模块）
# semanage fcontext -a -t bin_t /usr/bin/dumpcap
```

#### 审计日志配置

```bash
# 配置 auditd 监控抓包工具的执行
# /etc/audit/rules.d/network-capture.rules

# 监控 tshark 执行
-w /usr/bin/tshark -p x -k network_capture

# 监控 dumpcap 执行
-w /usr/bin/dumpcap -p x -k network_capture

# 监控 tcpdump 执行
-w /usr/bin/tcpdump -p x -k network_capture

# 重启 auditd
sudo service auditd restart

# 查看审计日志
sudo ausearch -k network_capture --start recent
```

### 6.4 加密保护

#### 使用加密协议

```bash
# 强制使用 HTTPS（而非 HTTP）
# Nginx 配置强制 HTTPS 重定向：
# server {
#     listen 80;
#     server_name example.com;
#     return 301 https://$server_name$request_uri;
# }

# 使用 SSH 代替 Telnet
# 使用 SFTP/SCP 代替 FTP
# 使用 DoH/DoT 加密 DNS 查询
```

#### 网络层加密

```bash
# 使用 IPsec 加密敏感网络流量
# 使用 WireGuard 建立加密隧道

# WireGuard 客户端配置示例（/etc/wireguard/wg0.conf）：
# [Interface]
# PrivateKey = <client-private-key>
# Address = 10.0.0.2/24
# DNS = 1.1.1.1
# 
# [Peer]
# PublicKey = <server-public-key>
# Endpoint = server.example.com:51820
# AllowedIPs = 0.0.0.0/0
```

### 6.5 安全监控方案

```bash
# 使用 Zeek（原 Bro）作为网络入侵检测系统
# 安装 Zeek
# sudo apt-get install zeek

# 使用 Snort/Suricata 作为 IDS/IPS
# sudo apt-get install snort
# sudo apt-get install suricata

# 将 Tshark 的统计功能集成到监控脚本中
# 示例：检测异常流量模式
#!/bin/bash
# 每分钟检查 SYN 包比率
RATE=$(tshark -i eth0 -a duration:10 -f "tcp[tcpflags] & (tcp-syn) != 0" \
  -q -z io,stat,10 2>&1 | tail -1 | awk '{print $3}')
if [ "$RATE" -gt 1000 ]; then
    echo "[ALERT] High SYN rate detected: $RATE packets/10s" | \
    logger -t network-monitor -p local0.warn
fi
```

### 6.6 法律与合规提示

| 要求 | 说明 |
|:-----|:-----|
| 合法授权 | 仅在被授权网络上使用 Tshark，未经许可的流量捕获可能触犯《网络安全法》 |
| 数据保护 | 捕获的数据可能包含个人信息（PII），需遵守《个人信息保护法》 |
| 最小权限 | 仅在必要的时间和范围内捕获流量，遵循最小化原则 |
| 日志管理 | 捕获文件应加密存储，设置访问控制，定期清理 |
| 教育培训 | 所有使用 Tshark 的人员需接受合规培训并签署责任声明 |

---

## 7. 课后练习

### 基础练习（必做）

**练习 1：环境与接口探索**

1. 在你的实验环境中列出所有可用的网络接口
2. 确定每个接口的用途（有线/无线/回环/虚拟）
3. 在回环接口上成功捕获 10 个数据包
4. 截图保存 `tshark -D` 的输出

**练习 2：基本捕获操作**

1. 在回环接口上启动 HTTP 服务：`python3 -m http.server 8888`
2. 在另一个终端用 Tshark 捕获 20 个数据包：`tshark -i lo -c 20`
3. 在第三个终端发几个请求：`curl http://127.0.0.1:8888/`
4. 解释每个输出行各列的含义
5. 将捕获结果保存为 `lab2_basic.pcapng`

**练习 3：捕获过滤器的使用**

1. 使用捕获过滤器只捕获端口 8888 的流量：`tshark -i lo -f "port 8888" -c 20`
2. 使用捕获过滤器排除 SSH 流量（如果存在）：`tshark -i eth0 -f "not port 22" -c 20`
3. 对比有无过滤器时捕获数据包的数量差异
4. 记录你的观察结果

**练习 4：输出格式实验**

1. 使用 `-T fields` 提取 IP 地址、端口和协议信息
2. 使用 `-T json` 输出 JSON 格式，并用 `jq` 提取其中的 IP 地址
3. 使用 `-T tabs` 输出制表符格式
4. 比较三种格式的优缺点，写出你的结论

### 进阶练习（选做）

**练习 5：流量统计与分析**

1. 捕获 2 分钟的日常网络流量：`tshark -i eth0 -a duration:120 -w lab5_full.pcap`
2. 使用 `-z io,phs` 生成协议分布报告
3. 使用 `-z conv,tcp` 查看 TCP 会话
4. 使用 `-z expert` 检查是否有网络异常
5. 编写一份简短的流量分析报告

**练习 6：HTTP 流量分析**

1. 捕获包含 HTTP 请求的流量
2. 提取所有 HTTP GET 请求的 Host 和 URI
3. 统计访问最多的前 5 个域名
4. 找出返回 404 状态码的请求

**练习 7：环形缓冲区配置**

1. 配置环形缓冲区：5 个文件，每个 10MB
2. 模拟产生大量流量（如大文件下载）
3. 验证旧文件被自动覆盖的行为
4. 编写一个监控脚本，在缓冲区满时发送告警

**练习 8：远程流量分析**

1. 在两台机器之间配置 SSH 免密登录
2. 使用 SSH 管道实现远程实时分析：
   ```bash
   ssh remote-host "tshark -i eth0 -c 100 -w -" | tshark -r - -Y "http"
   ```
3. 记录远程分析相比本地分析的差异点

### 挑战练习（综合）

**练习 9：构建自动化网络监控脚本**

编写一个 Bash 脚本 `network_monitor.sh`，实现以下功能：

```bash
#!/bin/bash
# network_monitor.sh - 自动化网络流量监控脚本

INTERFACE="${1:-eth0}"
DURATION="${2:-60}"
OUTPUT_DIR="/var/log/network_monitor"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

mkdir -p "$OUTPUT_DIR"

echo "=== 网络监控开始: $(date) ==="
echo "接口: $INTERFACE, 持续时间: ${DURATION}s"

# 1. 捕获流量
tshark -i "$INTERFACE" -a duration:"$DURATION" \
  -w "$OUTPUT_DIR/capture_$TIMESTAMP.pcapng" \
  --capture-comment "Automated monitoring - Duration: ${DURATION}s"

# 2. 生成协议分布报告
tshark -r "$OUTPUT_DIR/capture_$TIMESTAMP.pcapng" \
  -q -z io,phs > "$OUTPUT_DIR/protocol_stats_$TIMESTAMP.txt"

# 3. 生成异常检测报告
tshark -r "$OUTPUT_DIR/capture_$TIMESTAMP.pcapng" \
  -q -z expert > "$OUTPUT_DIR/expert_info_$TIMESTAMP.txt"

# 4. 统计 Top Talkers
tshark -r "$OUTPUT_DIR/capture_$TIMESTAMP.pcapng" \
  -q -z endpoints,ip > "$OUTPUT_DIR/top_talkers_$TIMESTAMP.txt"

# 5. 检查关键告警
ALERT_COUNT=$(grep -c "Warn\|Error" "$OUTPUT_DIR/expert_info_$TIMESTAMP.txt" 2>/dev/null || echo 0)
if [ "$ALERT_COUNT" -gt 10 ]; then
    echo "[WARNING] 检测到 $ALERT_COUNT 个异常事件!" | \
    logger -t network_monitor -p local0.warn
fi

echo "=== 网络监控完成: $(date) ==="
echo "报告保存在: $OUTPUT_DIR/capture_$TIMESTAMP.pcapng"
```

要求：
1. 完善脚本，添加错误处理和日志功能
2. 将脚本部署到 crontab 中，每小时执行一次
3. 添加邮件告警功能
4. 提交脚本和运行结果截图

---

## 8. 常见问题 FAQ

### Q1：运行 `tshark -i eth0` 时报 "Permission denied"

**A**：这是因为当前用户没有抓包权限。解决方法：

```bash
# 方法 1：使用 sudo（临时方案）
sudo tshark -i eth0 -c 10

# 方法 2：将用户加入 wireshark 组（推荐，需重新登录）
sudo usermod -a -G wireshark $USER
# 重新登录后生效

# 方法 3：设置 dumpcap 的 capabilities
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
```

### Q2：`tshark -D` 没有列出任何接口

**A**：可能的原因和解决方法：

```bash
# 1. 检查 dumpcap 是否有问题
sudo dumpcap -D

# 2. 检查网络接口是否存在
ip link show

# 3. 如果没有任何网络接口，检查网卡驱动
lspci | grep -i network
lsusb | grep -i network

# 4. 对于虚拟机，确保网络适配器已启用
```

### Q3：捕获文件太大，占用磁盘空间

**A**：使用以下策略控制文件大小：

```bash
# 使用捕获过滤器缩小范围
tshark -i eth0 -f "tcp port 80" -w filtered.pcap

# 使用环形缓冲区限制总空间
tshark -i eth0 -b filesize:102400 -b files:5 -w ring.pcap

# 设置自动停止条件
tshark -i eth0 -a filesize:102400 -w size_limit.pcap

# 实时截断（只保存最近的 N MB）
tshark -i eth0 -b filesize:51200 -b files:3 -w limited.pcap
```

### Q4：如何只查看数据包的摘要而不是全部解码？

**A**：

```bash
# Tshark 默认输出就是摘要（一行一个包）
tshark -r capture.pcap

# 如果需要更简洁（安静模式 + 统计）
tshark -r capture.pcap -q -z io,stat,1

# 如果需要更详细（-V 显示每层字段）
tshark -r capture.pcap -V -c 5
```

### Q5：Tshark 和 tcpdump 有什么区别？

**A**：

| 特性 | Tshark | tcpdump |
|:-----|:------|:-------|
| 协议解析深度 | 3000+ 协议完整解析 | 基本 TCP/IP 解析 |
| 输出格式 | JSON/PDML/Fields 等 | 文本/原始格式 |
| 显示过滤器 | 支持（-Y 参数） | 不支持 |
| 统计功能 | 丰富的 `-z` 统计 | 基本统计 |
| 依赖 | Wireshark 生态 | 独立工具 |
| 资源占用 | 稍高 | 极低 |

建议：日常快速抓包用 tcpdump，深度分析用 Tshark。

### Q6：如何在 Windows 上使用 Tshark？

**A**：

```powershell
# 在 PowerShell 中使用 Tshark
& "C:\Program Files\Wireshark\tshark.exe" -D

# 或添加到 PATH 后直接使用
tshark -D

# 管理员权限运行（PowerShell 以管理员身份）
tshark -i "Ethernet" -c 10
```

### Q7：捕获的数据包中看到乱码或不可读字符？

**A**：这是正常的二进制协议数据。解决方法：

```bash
# 使用 -x 参数显示十六进制和 ASCII 转储
tshark -r capture.pcap -x -c 5

# 对于 HTTP 等文本协议，查看特定字段
tshark -r capture.pcap -Y "http" -T fields -e http.file_data

# 对于 TLS 等加密协议，内容不可读是正常的
# 这也是 HTTPS 设计的目标——保护数据机密性
```

### Q8：如何捕获 VLAN 标签的流量？

**A**：

```bash
# 检查接口是否支持 VLAN 标签
tshark -i eth0 -L | grep -i vlan

# 捕获时使用 -e 参数查看 VLAN 字段
tshark -i eth0 -c 10 -T fields -e vlan.id -e vlan.priority -e ip.src

# 使用显示过滤器筛选特定 VLAN
tshark -i eth0 -Y "vlan.id == 100"
```

---

## 9. 总结与检查清单

### 9.1 本章核心要点

通过本章的学习，你已经掌握了以下核心能力：

1. **Tshark 基础**：理解了 Tshark 在 Wireshark 生态系统中的定位，以及它与 GUI 版本的互补关系。

2. **环境配置**：能够在 Linux、macOS 和 Windows 上正确安装和配置 Tshark，解决权限问题。

3. **捕获操作**：掌握了使用 `-i`、`-c`、`-a`、`-b`、`-w`、`-f` 等参数进行灵活的流量捕获。

4. **实时分析**：能够在捕获过程中实时查看、过滤和统计网络流量。

5. **数据输出**：能够将分析结果输出为 Fields、JSON、PDML、EK 等多种格式，实现与下游工具的集成。

6. **统计诊断**：能够使用 `-z` 参数生成协议分布、会话统计、I/O 图表、专家诊断等报告。

7. **安全合规**：理解了使用网络分析工具的合法边界和道德责任。

### 9.2 命令速查表

| 目标 | 命令 |
|:-----|:-----|
| 列出接口 | `tshark -D` |
| 基本捕获 | `tshark -i eth0` |
| 限制数量 | `tshark -i eth0 -c 100` |
| 限制时间 | `tshark -i eth0 -a duration:60` |
| 捕获过滤器 | `tshark -i eth0 -f "port 80"` |
| 保存文件 | `tshark -i eth0 -w capture.pcapng` |
| 读取文件 | `tshark -r capture.pcapng` |
| 显示过滤器 | `tshark -r capture.pcapng -Y "http"` |
| 详细模式 | `tshark -i eth0 -V -c 5` |
| 十六进制输出 | `tshark -i eth0 -x -c 5` |
| 提取字段 | `tshark -r capture.pcapng -T fields -e ip.src -e ip.dst` |
| JSON 输出 | `tshark -r capture.pcapng -T json` |
| 协议统计 | `tshark -r capture.pcapng -z io,phs` |
| 会话统计 | `tshark -r capture.pcapng -z conv,tcp` |
| I/O 统计 | `tshark -r capture.pcapng -z io,stat,1` |
| 专家诊断 | `tshark -r capture.pcapng -z expert` |
| 环形缓冲区 | `tshark -i eth0 -b filesize:10240 -b files:5 -w ring.pcap` |
| 添加注释 | `tshark -i eth0 -w capture.pcapng --capture-comment "描述"` |
| 远程捕获 | `ssh host "tshark -i eth0 -w -" \| tshark -r -` |
| 文件格式转换 | `tshark -r input.pcap -w output.pcapng` |
| 查看文件信息 | `capinfos capture.pcap` |
| 安静模式+统计 | `tshark -r capture.pcapng -q -z io,phs` |

### 9.3 学习检查清单

请在完成本章学习后逐项核对：

**理论知识** :books:

- [ ] 能够解释 Tshark 与 Wireshark 的 5 个以上主要区别
- [ ] 理解 Tshark 的 5 个数据处理阶段（libpcap → Wiretap → Dissectors → Display Filter → Output）
- [ ] 能够区分捕获过滤器（BPF 语法）和显示过滤器（Wireshark Display Filter）的差异和适用场景
- [ ] 理解 pcap 和 pcapng 两种文件格式的区别
- [ ] 了解至少 3 种输出格式的适用场景

**实践操作** :hammer_and_wrench:

- [ ] 成功在实验环境中安装并配置 Tshark（含权限设置）
- [ ] 能够使用 `-D` 列出网络接口并使用 `-L` 查看详细信息
- [ ] 能够使用 `-i` 在不同接口上捕获流量
- [ ] 能够使用 `-c`、`-a duration`、`-a filesize` 精确控制捕获范围
- [ ] 能够使用 `-w` 保存捕获文件，使用 `-r` 读取分析
- [ ] 能够使用 `-f` 捕获过滤器和 `-Y` 显示过滤器
- [ ] 能够使用 `-T fields` 提取自定义字段
- [ ] 能够使用 `-T json` 输出并配合 `jq` 处理
- [ ] 能够使用 `-z` 参数进行至少 3 种统计分析
- [ ] 能够配置环形缓冲区并在满时自动覆盖旧文件

**场景应用** :bricks:

- [ ] 能够在服务器无 GUI 环境中独立排查网络问题
- [ ] 能够编写简单的 Shell 脚本自动化流量监控
- [ ] 能够将 Tshark 输出集成到 ELK/数据分析流水线中
- [ ] 理解使用 Tshark 的合法边界和道德规范

### 9.4 延伸学习资源

- :link: **Wireshark 官方文档**：https://www.wireshark.org/docs/
- :link: **Tshark 手册页**：`man tshark`
- :link: **Wireshark Display Filter Reference**：https://www.wireshark.org/docs/dfref/
- :link: **BPF 过滤器语法参考**：`man pcap-filter`
- :link: **Wireshark 官方 Wiki**：https://wiki.wireshark.org/
- :book: 《Practical Packet Analysis》（Chris Sanders 著）
- :book: 《Wireshark Network Analysis》（Laura Chappell 著）

---

> **:mortar_board: 恭喜你完成第09章的学习！**
>
> Tshark 是将网络分析能力融入自动化和脚本化工作流的关键工具。掌握 Tshark 后，你将不再受限于图形界面，可以在任何环境中灵活地进行网络流量分析。
>
> 下一章我们将学习如何使用 Wireshark 进行**应用层协议深度分析**，敬请期待！

---

*文档版本：v1.0 | 最后更新：2026年6月 | 适用 Tshark 版本：3.0 - 4.2+*
