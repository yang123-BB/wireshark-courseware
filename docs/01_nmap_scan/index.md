# 🔍 第04章：使用 Nmap 扫描和记录网络服务

> **难度**：⭐⭐ 初级  
> **预计时间**：90 分钟  
> **核心技能**：Nmap 端口扫描、服务版本探测、OS 指纹识别、Wireshark 联动抓包分析  
> **前置知识**：TCP/IP 协议基础、网络通信模型、Wireshark 基本操作

---

## 📋 目录

- [🎯 学习目标](#-学习目标)
- [📚 背景知识](#-背景知识)
- [🛠️ 实验环境](#️-实验环境)
- [🔬 实验步骤](#-实验步骤)
- [💡 解题技巧](#-解题技巧)
- [🛡️ 防御措施](#️-防御措施)
- [📝 课后练习](#-课后练习)
- [❓ 常见问题 FAQ](#-常见问题-faq)
- [📊 实验总结](#-实验总结)
- [✅ 检查清单](#-检查清单)

---

## 🎯 学习目标

完成本章学习后，您将能够：

1. **独立执行 Nmap 基础扫描**：掌握 TCP SYN 扫描、TCP Connect 扫描、UDP 扫描等核心扫描方式，理解每种扫描类型的适用场景和底层原理
2. **精准识别网络服务**：使用服务版本探测（`-sV`）准确识别目标主机上运行的服务名称、版本号及配置信息，并理解 Banner 抓取的机制
3. **推断目标操作系统**：通过 OS 指纹检测（`-O`）结合 TCP/IP 协议栈特征，推断目标主机的操作系统类型和版本
4. **联动 Wireshark 深度分析**：在扫描过程中使用 Wireshark 抓包，逐包分析 Nmap 扫描流量的特征，理解扫描行为在网络层的具体表现
5. **运用 NSE 脚本引擎**：使用 Nmap Scripting Engine（NSE）执行漏洞检测、弱口令爆破等高级扫描任务

---

## 📚 背景知识

### 1. Nmap 是什么？

Nmap（Network Mapper）是 Gordon Lyon（化名 Fyodor）于 1997 年发布的开源网络发现和安全审计工具。它被誉为「网络安全领域的瑞士军刀」，在全球范围内被安全工程师、渗透测试人员和网络管理员广泛使用。

Nmap 的核心功能包括：

| 功能类别 | 具体能力 | 典型场景 |
|---------|---------|---------|
| 主机发现 | 检测网络中哪些主机在线 | 资产盘点、网络拓扑绘制 |
| 端口扫描 | 探测主机开放的 TCP/UDP 端口 | 服务发现、攻击面分析 |
| 版本探测 | 识别端口上运行的服务及版本 | 漏洞评估、合规检查 |
| OS 检测 | 推断目标主机的操作系统 | 信息收集、漏洞匹配 |
| NSE 脚本 | 执行自动化安全检测脚本 | 漏洞扫描、弱口令检测 |

### 2. TCP/IP 三次握手与扫描原理

要理解 Nmap 的扫描机制，首先需要回顾 TCP 协议的三次握手过程：

```
┌──────┐                    ┌──────┐
│ 客户端│                    │ 服务器│
└──┬───┘                    └──┬───┘
   │     ① SYN (seq=x)        │
   │─────────────────────────>│
   │                          │
   │   ② SYN-ACK (seq=y,      │
   │      ack=x+1)            │
   │<─────────────────────────│
   │                          │
   │     ③ ACK (ack=y+1)      │
   │─────────────────────────>│
   │                          │
```

- **第一步（SYN）**：客户端发送 SYN 报文，请求建立连接
- **第二步（SYN-ACK）**：如果端口开放，服务器回复 SYN-ACK 确认
- **第三步（ACK）**：客户端发送 ACK，连接建立完成（ESTABLISHED 状态）

Nmap 正是利用 TCP 协议栈对不同端口状态的响应差异来推断端口状态：

| 端口状态 | SYN 扫描（-sS） | TCP Connect 扫描（-sT） |
|---------|----------------|----------------------|
| 开放（Open） | 收到 SYN-ACK → 发送 RST | 完成三次握手 → 立即断开 |
| 关闭（Closed） | 收到 RST | 收到 RST |
| 过滤（Filtered） | 无响应或收到 ICMP 不可达 | 无响应或收到 ICMP 不可达 |

### 3. Nmap 扫描类型详解

Nmap 提供了丰富的扫描技术，每种都有其独特的优缺点和适用场景：

#### 3.1 TCP SYN 扫描（`-sS`）

SYN 扫描是 Nmap 的**默认扫描方式**（需要 root 权限）。它的核心特点是 **半开连接**——只发送 SYN 包，收到 SYN-ACK 后不回 ACK，而是发送 RST 复位连接。

**优点**：
- 速度快，效率高
- 不建立完整连接，不易被应用层日志记录
- 可以区分端口是开放、关闭还是被过滤

**缺点**：
- 需要 root/Administrator 权限（构造原始报文）
- 容易被 IDS/IPS 检测

**底层流程**：

```
开放端口：
  发送方 → [SYN] → 目标端口
  目标端口 → [SYN-ACK] → 发送方
  发送方 → [RST] → 目标端口   ← 不发ACK，直接复位
  
关闭端口：
  发送方 → [SYN] → 目标端口
  目标端口 → [RST] → 发送方
  
过滤端口：
  发送方 → [SYN] → 目标端口
  无响应（防火墙丢弃）或 ICMP 不可达
```

#### 3.2 TCP Connect 扫描（`-sT`）

当用户没有 raw socket 权限时，Nmap 默认使用 TCP Connect 扫描。它通过系统调用 `connect()` 来完成完整的 TCP 三次握手。

**优点**：
- 不需要特殊权限（普通用户即可使用）
- 兼容性好（使用系统 API）

**缺点**：
- 建立完整连接，会在目标应用日志中留下记录
- 比 SYN 扫描慢
- 无法区分「被过滤」和「关闭」状态

#### 3.3 UDP 扫描（`-sU`）

UDP 是无连接协议，扫描原理与 TCP 完全不同：

```
开放端口（罕见情况）：
  发送方 → [UDP数据包] → 目标端口
  目标端口 → [UDP响应] → 发送方
  
关闭端口（大多数情况）：
  发送方 → [UDP数据包] → 目标端口
  目标端口 → [ICMP Port Unreachable] → 发送方
  
过滤端口：
  发送方 → [UDP数据包] → 目标端口
  无响应（超时）
```

UDP 扫描通常非常耗时，因为：
- UDP 无确认机制，必须依赖超时判断
- ICMP 不可达报文可能被限速或过滤

### 4. 服务版本探测原理

Nmap 的服务版本探测（`-sV`）不仅判断端口开放，还会尝试识别运行在该端口上的具体服务及其版本。

**探测过程**：

```
阶段1：端口扫描
  → 确定哪些端口是开放的

阶段2：发送探针（Probe）
  → 向开放端口发送特定格式的探测数据包

阶段3：收集响应
  → 接收服务返回的 Banner 信息

阶段4：匹配签名
  → 将响应与 nmap-service-probes 数据库中的签名进行匹配

阶段5：输出结果
  → 显示服务名称、版本号、额外信息
```

**常见的服务 Banner 示例**：

```
# SSH 服务
SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3

# HTTP 服务
HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)

# FTP 服务
220 ProFTPD 1.3.6 Server ready.

# MySQL 服务
5.7.34-0ubuntu0.18.04.1
```

### 5. OS 指纹检测原理

Nmap 通过分析目标的 TCP/IP 协议栈特征来推断操作系统，这些特征称为「指纹」。主要包括：

| 检测维度 | 具体指标 | 示例差异 |
|---------|---------|---------|
| IP 层 | 初始 TTL 值 | Linux: 64, Windows: 128 |
| IP 层 | IP ID 生成方式 | Linux: 递增, Windows: 随机 |
| IP 层 | 不分片位（DF） | 各操作系统设置不同 |
| TCP 层 | TCP 初始窗口大小 | Linux 2.6: 5840, Windows: 65535 |
| TCP 层 | TCP 选项顺序 | MSS, NOP, WS, NOP, NOP, SACK |
| TCP 层 | 时间戳增量 | 各系统频率不同 |
| 上层协议 | ICMP 响应特征 | 引用原数据长度不同 |

Nmap 会向目标发送**多达16个**精心构造的探测包（TCP、UDP、ICMP），然后通过匹配 `nmap-os-db` 数据库中的 2600+ 个已知操作系统指纹来完成识别。

### 6. Nmap Scripting Engine (NSE)

NSE 是 Nmap 最强大的功能之一，允许用户编写 Lua 脚本来扩展 Nmap 的功能。脚本按类别组织：

```
auth       - 认证绕过
broadcast  - 广播探测
brute      - 暴力破解
default    - 默认执行的脚本
discovery  - 服务发现
dos        - 拒绝服务测试
exploit    - 漏洞利用
external   - 依赖外部服务
fuzzer     - 模糊测试
intrusive  - 入侵性脚本
malware    - 恶意软件检测
safe       - 安全脚本
version    - 版本检测增强
vuln       - 漏洞检测
```

---

## 🛠️ 实验环境

### 环境要求

| 组件 | 最低要求 | 推荐配置 |
|------|---------|---------|
| 操作系统 | Linux / Windows / macOS | Kali Linux 2024.1+ |
| Nmap | 7.80+ | 7.94+ |
| Wireshark | 3.0+ | 4.2+ |
| 内存 | 4 GB | 8 GB+ |
| 磁盘空间 | 1 GB | 10 GB+ |
| 网络 | 可访问扫描目标 | 独立实验网段 |

### 环境拓扑

```
┌──────────────────┐        ┌──────────────────┐
│   攻击机（Kali）   │───────>│   靶机（Metasploitable）│
│   192.168.1.100   │  扫描   │   192.168.1.200       │
│   Nmap + Wireshark │<───────│   各种开放服务          │
└──────────────────┘  响应   └──────────────────┘
```

### 快速搭建靶场

**方案一：使用 Metasploitable 2**

```bash
# 1. 下载 Metasploitable 2 虚拟机
wget https://sourceforge.net/projects/metasploitable/files/Metasploitable2/metasploitable-linux-2.0.0.zip

# 2. 解压并导入 VirtualBox/VMware
unzip metasploitable-linux-2.0.0.zip

# 3. 启动虚拟机，默认账号密码
# 用户名：msfadmin
# 密码：msfadmin
```

**方案二：使用 Docker 快速搭建**

```bash
# 拉取一个包含多种服务的测试容器
docker run -d --name scan-target \
    -p 22:22 -p 80:80 -p 3306:3306 -p 8080:8080 \
    vulnerables/web-dvwa

# 查看靶机 IP
docker inspect scan-target | grep IPAddress
```

**方案三：使用本地服务测试**

```bash
# 在本地启动一些服务用于练习
sudo systemctl start apache2
sudo systemctl start mysql
sudo systemctl start ssh
```

### 环境验证

```bash
# 检查 Nmap 版本
nmap --version

# 预期输出：
# Nmap version 7.94 ( https://nmap.org )

# 检查 Wireshark 版本
wireshark --version

# 检查目标主机连通性
ping -c 3 <目标IP>
```

---

## 🔬 实验步骤

### 实验前准备：确认实验环境

在开始实验之前，请确认以下事项：

```bash
# 1. 查看本机 IP 地址
ip addr show
# 或
ifconfig

# 2. 确认目标主机可达
ping -c 4 192.168.1.200

# 3. 创建实验工作目录
mkdir -p ~/nmap-lab/outputs
cd ~/nmap-lab
```

---

### 任务 1：Nmap 基础端口扫描（20 分钟）

> **目标**：掌握 Nmap 的基本扫描命令，理解不同扫描方式的区别和适用场景

#### 步骤 1.1：执行首次 TCP SYN 扫描

SYN 扫描是 Nmap 的默认扫描方式，也是最常用的端口扫描技术。

```bash
# 对目标执行 SYN 扫描（需要 root 权限）
sudo nmap -sS 192.168.1.200
```

**输出示例**：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:30 CST
Nmap scan report for 192.168.1.200
Host is up (0.0015s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
23/tcp   open  telnet
25/tcp   open  smtp
53/tcp   open  domain
80/tcp   open  http
111/tcp  open  rpcbind
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds
512/tcp  open  exec
513/tcp  open  login
514/tcp  open  shell
1099/tcp open  rmiregistry
1524/tcp open  ingreslock
2049/tcp open  nfs
2121/tcp open  ccproxy-ftp
3306/tcp open  mysql
5432/tcp open  postgresql
5900/tcp open  vnc
6000/tcp open  X11
6667/tcp open  irc
8009/tcp open  ajp13
8180/tcp open  unknown

Nmap done: 1 IP address (1 host up) scanned in 1.89 seconds
```

**解读**：

- `Host is up (0.0015s latency)`：主机在线，延迟仅 1.5ms，说明在同一局域网内
- `Not shown: 977 closed tcp ports (reset)`：977个端口返回 RST，说明这些端口关闭
- `PORT`：扫描到的开放端口号
- `STATE`：端口当前状态（open=开放，closed=关闭，filtered=被过滤）
- `SERVICE`：基于端口号推断的默认服务名称（未经实际验证）

#### 步骤 1.2：指定端口范围扫描

默认情况下 Nmap 只扫描最常见的 1000 个端口。您可以通过 `-p` 参数精确控制扫描范围：

```bash
# 扫描单个端口
sudo nmap -sS -p 80 192.168.1.200

# 扫描多个端口（逗号分隔）
sudo nmap -sS -p 22,80,443,3306,8080 192.168.1.200

# 扫描端口范围
sudo nmap -sS -p 1-1024 192.168.1.200

# 扫描所有 65535 个端口
sudo nmap -sS -p- 192.168.1.200

# 扫描常见端口（Top 100）
sudo nmap -sS --top-ports 100 192.168.1.200
```

**输出示例**（扫描所有端口）：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:35 CST
Nmap scan report for 192.168.1.200
Host is up (0.0012s latency).
Not shown: 65512 closed tcp ports (reset)
PORT      STATE SERVICE
21/tcp    open  ftp
22/tcp    open  ssh
23/tcp    open  telnet
25/tcp    open  smtp
53/tcp    open  domain
80/tcp    open  http
111/tcp   open  rpcbind
139/tcp   open  netbios-ssn
445/tcp   open  microsoft-ds
512/tcp   open  exec
513/tcp   open  login
514/tcp   open  shell
1099/tcp  open  rmiregistry
1524/tcp  open  ingreslock
2049/tcp  open  nfs
2121/tcp  open  ccproxy-ftp
3306/tcp  open  mysql
3632/tcp  open  distccd
5432/tcp  open  postgresql
5900/tcp  open  vnc
6000/tcp  open  X11
6667/tcp  open  irc
8009/tcp  open  ajp13
8180/tcp  open  unknown
8787/tcp  open  msgsrvr

Nmap done: 1 IP address (1 host up) scanned in 12.34 seconds
```

#### 步骤 1.3：TCP Connect 扫描

当没有 root 权限时，使用 TCP Connect 扫描（通过系统 `connect()` 系统调用）：

```bash
# 普通用户执行 TCP Connect 扫描
nmap -sT 192.168.1.200
```

**输出示例**：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:38 CST
Nmap scan report for 192.168.1.200
Host is up (0.00098s latency).
Not shown: 977 closed tcp ports (conn-refused)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
23/tcp   open  telnet
...
```

**解读**：注意区别——关闭端口的状态显示为 `(conn-refused)` 而非 `(reset)`，因为 TCP Connect 扫描通过系统调用返回的 `ECONNREFUSED` 错误来判断。

#### 步骤 1.4：UDP 端口扫描

UDP 扫描速度较慢，建议限制端口范围：

```bash
# 扫描常见 UDP 端口
sudo nmap -sU --top-ports 50 192.168.1.200

# 扫描指定 UDP 端口范围
sudo nmap -sU -p 53,67,68,69,123,161,162 192.168.1.200

# 快速 UDP 扫描（减少超时等待）
sudo nmap -sU -F 192.168.1.200
```

**输出示例**：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:40 CST
Nmap scan report for 192.168.1.200
Host is up (0.0014s latency).
Not shown: 37 open|filtered udp ports (no-response), 11 closed udp ports (port-unreach)
PORT    STATE         SERVICE
53/udp  open          domain
69/udp  open|filtered tftp
111/udp open          rpcbind
137/udp open          netbios-ns
2049/udp open          nfs

Nmap done: 1 IP address (1 host up) scanned in 65.23 seconds
```

**解读**：UDP 端口的三种状态：
- `open`：收到 UDP 响应
- `open|filtered`：无响应，无法确定端口状态
- `closed`：收到 ICMP Port Unreachable

#### 步骤 1.5：扫描速度控制

Nmap 提供 6 个时间模板（0-5），控制扫描的激进程度：

```bash
# T0 - 偏执模式（最慢，最隐蔽）：每 5 分钟发一个包
# 用于 IDS 逃逸测试
sudo nmap -sS -T0 192.168.1.200

# T1 - 鬼祟模式
# 用于 IDS 逃逸
sudo nmap -sS -T1 192.168.1.200

# T2 - 礼貌模式（较慢）：每 0.4 秒一个包
# 占用带宽少
sudo nmap -sS -T2 192.168.1.200

# T3 - 正常模式（默认）：动态调整
# 日常使用推荐
sudo nmap -sS -T3 192.168.1.200

# T4 - 快速模式：假设网络较好
# 速度与隐蔽性的平衡
sudo nmap -sS -T4 192.168.1.200

# T5 - 疯狂模式（最快，最不隐蔽）：每 5ms 一个包
# 仅适用于高速局域网
sudo nmap -sS -T5 192.168.1.200
```

---

### 任务 2：服务版本探测（20 分钟）

> **目标**：掌握 Nmap 的服务版本探测功能，准确识别目标主机上运行的服务和版本信息

#### 步骤 2.1：基本服务版本探测

`-sV` 参数启用服务版本探测：

```bash
# 对开放端口进行服务版本探测
sudo nmap -sV 192.168.1.200
```

**输出示例**：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:45 CST
Nmap scan report for 192.168.1.200
Host is up (0.0011s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 2.3.4
22/tcp   open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
23/tcp   open  telnet      Linux telnetd
25/tcp   open  smtp        Postfix smtpd
53/tcp   open  domain      ISC BIND 9.4.2
80/tcp   open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
111/tcp  open  rpcbind     2 (RPC #100000)
139/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp  open  netbios-ssn Samba smbd 3.0.20-Debian (workgroup: WORKGROUP)
3306/tcp open  mysql       MySQL 5.0.51a-3ubuntu5
5432/tcp open  postgresql  PostgreSQL DB 8.3.0 - 8.3.7
5900/tcp open  vnc         VNC (protocol 3.3)
6667/tcp open  irc         UnrealIRCd
8009/tcp open  ajp13       Apache Jserv (Protocol v1.3)
8180/tcp open  http        Apache Tomcat/Coyote JSP engine 1.1

Service Info: Hosts:  metasploitable.localdomain, irc.Metasploitable.LAN;
              OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel

Service detection performed. Please report any incorrect results
at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 12.56 seconds
```

**解读**：

- `VERSION` 列：显示具体的服务名称和版本号，而非基于端口号的猜测
- `vsftpd 2.3.4`：这是一个有名的漏洞版本，存在后门（CVE-2011-2523）
- `Apache httpd 2.2.8 ((Ubuntu) DAV/2)`：Web 服务器具体版本，包含额外模块信息
- `CPE: cpe:/o:linux:linux_kernel`：通用平台枚举，便于漏洞库匹配

#### 步骤 2.2：调整版本探测强度

```bash
# --version-intensity 控制探测强度，范围 0-9
# 0：轻量级，只做 Banner 抓取
sudo nmap -sV --version-intensity 0 192.168.1.200

# 9：最详细，发送大量探针（可能触发告警）
sudo nmap -sV --version-intensity 9 192.168.1.200

# --version-light 等同于 --version-intensity 2
sudo nmap -sV --version-light 192.168.1.200

# --version-all 等同于 --version-intensity 9
sudo nmap -sV --version-all 192.168.1.200
```

#### 步骤 2.3：对特定端口进行版本探测

```bash
# 仅对 Web 相关端口进行版本探测
sudo nmap -sV -p 80,443,8080,8443 192.168.1.200

# 先扫描再探测（两步法）
sudo nmap -sS -p- 192.168.1.200 -oN open_ports.txt
sudo nmap -sV -p $(grep open open_ports.txt | cut -d'/' -f1 | tr '\n' ',') 192.168.1.200
```

---

### 任务 3：操作系统检测（15 分钟）

> **目标**：使用 Nmap 的 OS 指纹检测功能，推断目标主机的操作系统

#### 步骤 3.1：基本 OS 检测

```bash
# 启用 OS 检测（需要 root 权限）
sudo nmap -O 192.168.1.200
```

**输出示例**：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:50 CST
Nmap scan report for 192.168.1.200
Host is up (0.0013s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
23/tcp   open  telnet
...
3306/tcp open  mysql
5432/tcp open  postgresql

Device type: general purpose
Running: Linux 2.6.X
OS CPE: cpe:/o:linux:linux_kernel:2.6
OS details: Linux 2.6.9 - 2.6.33
Network Distance: 1 hop

OS detection performed. Please report any incorrect results
at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 12.11 seconds
```

**解读**：

- `Device type: general purpose`：设备类型
- `Running: Linux 2.6.X`：猜测的内核版本
- `OS CPE`：标准化的操作系统标识符
- `OS details`：更详细的操作系统版本范围
- `Network Distance: 1 hop`：距离目标 1 跳（同一网段）

#### 步骤 3.2：激进式 OS 检测

```bash
# --osscan-guess 在匹配不确定时仍然给出猜测结果
sudo nmap -O --osscan-guess 192.168.1.200
```

**输出示例**（激进模式）：

```
Aggressive OS guesses:
  Linux 2.6.9 - 2.6.33 (96%),
  Linux 2.6.15 - 2.6.26 (95%),
  DD-WRT v24-sp2 (Linux 2.6.24) (94%),
  Linux 2.6.22 - 2.6.27 (94%),
  Linux 2.6.32 (94%),
  Linux 2.6.24 - 2.6.31 (93%)
```

#### 步骤 3.3：组合扫描（端口 + 版本 + OS）

```bash
# 一条命令完成全面扫描
sudo nmap -sS -sV -O -T4 192.168.1.200

# 或使用 -A 参数（等同于 -sV -O -sC --traceroute）
sudo nmap -A 192.168.1.200
```

**输出示例**（`-A` 扫描）：

```
Starting Nmap 7.94 ( https://nmap.org ) at 2026-06-07 14:55 CST
Nmap scan report for 192.168.1.200
Host is up (0.0015s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 2.3.4
|_ftp-anon: Anonymous FTP login allowed (FTP code 230)
22/tcp   open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
| ssh-hostkey: 
|   1024 60:0f:cf:e1:c0:5f:6a:74:d6:90:24:fa:c4:d5:6c:cd (DSA)
|_  2048 56:56:24:0f:21:1d:de:a7:2b:ae:61:b1:24:3d:e8:f3 (RSA)
80/tcp   open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
|_http-title: Metasploitable2 - Linux
|_http-server-header: Apache/2.2.8 (Ubuntu) DAV/2
3306/tcp open  mysql       MySQL 5.0.51a-3ubuntu5
| mysql-info: 
|   Protocol: 10
|   Version: 5.0.51a-3ubuntu5
|   Thread ID: 9
|   Capabilities flags: 43564
|   Some Capabilities: ConnectWithDatabase, LongColumnFlag, SupportsTransactions, Support41Auth
|   Status: Autocommit
|_  Salt: nyN:L(w*R4G3YBX#luBKNzjW

TRACEROUTE
HOP RTT     ADDRESS
1   1.50 ms 192.168.1.200

Nmap done: 1 IP address (1 host up) scanned in 18.87 seconds
```

---

### 任务 4：Nmap 与 Wireshark 联动抓包分析（25 分钟）

> **目标**：在扫描过程中使用 Wireshark 捕获流量，深入理解 Nmap 扫描的底层网络行为

#### 步骤 4.1：准备抓包环境

```bash
# 1. 启动 Wireshark（建议同时开启两个终端窗口）
# 终端1：启动 Wireshark
sudo wireshark &

# 终端2：准备执行 Nmap 扫描
cd ~/nmap-lab
```

#### 步骤 4.2：配置 Wireshark 捕获

1. **选择网卡**：在 Wireshark 主界面选择活动网卡（如 `eth0`）

2. **设置捕获过滤器**：在捕获选项中输入以下过滤器，只捕获与目标相关的流量：

```
host 192.168.1.200 and not port 22
```

> 此过滤器排除 SSH 流量（如果您通过 SSH 连接到实验环境），避免干扰分析。

3. **开始捕获**：点击「Start」按钮（鲨鱼鳍图标）

#### 步骤 4.3：执行扫描并观察流量

在另一个终端中执行以下扫描命令：

```bash
# 执行一次简单的 SYN 扫描（仅扫描 5 个关键端口以获得清晰的流量）
sudo nmap -sS -p 21,22,23,80,3306 192.168.1.200
```

#### 步骤 4.4：在 Wireshark 中分析扫描流量

停止捕获后，在 Wireshark 的显示过滤器中使用以下过滤规则：

**过滤 Nmap SYN 扫描流量**：

```
tcp.flags.syn == 1 and tcp.flags.ack == 0
```

这显示所有 SYN 包（扫描探头）。

**分析关键字段**：

```
Frame 1: 74 bytes on wire
    Ethernet II, Src: 08:00:27:ab:cd:ef, Dst: 08:00:27:12:34:56
    Internet Protocol Version 4, Src: 192.168.1.100, Dst: 192.168.1.200
    Transmission Control Protocol, Src Port: 49236, Dst Port: 21
        Source Port: 49236
        Destination Port: 21
        [Stream index: 0]
        Sequence Number: 0
        Flags: 0x002 (SYN)
            .... ...0 = Acknowledgment: Not set
            .... ..1. = Syn: Set
        Window: 1024
        Options: (4 bytes), Maximum segment size (MSS)
```

**解读**：
- `Src Port: 49236`：Nmap 使用随机高端口号作为源端口
- `Flags: 0x002 (SYN)`：仅设置了 SYN 标志位
- `Window: 1024`：Nmap 默认窗口大小
- `Options: ... MSS`：简单的 TCP 选项，只有 MSS

#### 步骤 4.5：编写 Wireshark 显示过滤器

以下过滤器帮助您快速定位 Nmap 扫描流量中的特定行为：

```bash
# 显示扫描产生的 RST 包（Nmap 收到 SYN-ACK 后发送的复位包）
tcp.flags.reset == 1 and ip.src == 192.168.1.100

# 显示目标返回的 SYN-ACK（开放端口响应）
tcp.flags.syn == 1 and tcp.flags.ack == 1 and ip.src == 192.168.1.200

# 显示目标返回的 RST（关闭端口响应）
tcp.flags.reset == 1 and ip.src == 192.168.1.200

# 查看完整的扫描对话
tcp.port == 21 or tcp.port == 80

# 显示 ICMP 不可达报文（UDP 扫描相关）
icmp.type == 3 and icmp.code == 3
```

#### 步骤 4.6：分析完整扫描对话

在 Wireshark 中右键点击某个数据包 → Follow → TCP Stream，查看单个端口的完整交互过程：

**开放端口（如 TCP 80）的交互**：

```
客户端 → 目标 [SYN]            Seq=0, Ack=0
目标   → 客户端 [SYN, ACK]     Seq=0, Ack=1
客户端 → 目标 [RST]            Seq=1         ← Nmap 发送 RST 终止
```

**关闭端口（如 TCP 81）的交互**：

```
客户端 → 目标 [SYN]            Seq=0, Ack=0
目标   → 客户端 [RST, ACK]     Seq=0, Ack=1  ← 目标直接拒绝
```

#### 步骤 4.7：保存抓包结果

```bash
# 在 Wireshark 中：File → Save As → 选择路径
# 保存为 .pcapng 格式，便于后续分析

# 也可以使用 tshark 命令行抓包
sudo tshark -i eth0 -f "host 192.168.1.200" -w nmap_scan.pcapng &
# 执行扫描...
sudo nmap -sS 192.168.1.200
# 停止 tshark
sudo pkill tshark

# 分析 pcap 文件
tshark -r nmap_scan.pcapng -Y "tcp.flags.syn==1 and tcp.flags.ack==0"
```

#### 步骤 4.8：Wireshark 统计视图分析

在 Wireshark 中使用内置统计功能：

1. **Statistics → Conversations**：查看所有 TCP 对话
2. **Statistics → Protocol Hierarchy**：查看协议分布
3. **Statistics → IO Graph**：绘制流量时间图

在 IO Graph 中可以看到 Nmap 扫描流量呈「脉冲」状分布——短时间内大量 SYN 包集中发送。

---

### 任务 5：NSE 脚本引擎实战（10 分钟）

> **目标**：学会使用 NSE 脚本进行自动化安全检测

#### 步骤 5.1：查看可用脚本

```bash
# 列出所有 NSE 脚本
ls /usr/share/nmap/scripts/

# 搜索特定类别的脚本
ls /usr/share/nmap/scripts/ | grep http
ls /usr/share/nmap/scripts/ | grep vuln
ls /usr/share/nmap/scripts/ | grep brute

# 查看脚本帮助
nmap --script-help http-enum
```

#### 步骤 5.2：执行默认安全脚本

```bash
# 使用 -sC 执行默认脚本集
sudo nmap -sC 192.168.1.200

# 或使用 --script=default
sudo nmap --script=default 192.168.1.200
```

#### 步骤 5.3：针对性漏洞检测

```bash
# 执行漏洞检测类脚本
sudo nmap --script=vuln 192.168.1.200

# 执行特定的漏洞检测脚本
sudo nmap --script=http-vuln-cve2017-5638 -p 8080 192.168.1.200

# 执行 SMB 漏洞检测
sudo nmap --script=smb-vuln-ms17-010 -p 445 192.168.1.200
```

**输出示例**（漏洞检测）：

```
Host script results:
| smb-vuln-ms17-010: 
|   VULNERABLE:
|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (MS17-010)
|     State: VULNERABLE
|     IDs:  CVE:CVE-2017-0143
|     Risk factor: HIGH
|     Description: ...
```

#### 步骤 5.4：HTTP 服务枚举

```bash
# 枚举 Web 目录和文件
sudo nmap --script=http-enum -p 80 192.168.1.200

# 检测 HTTP 方法支持
sudo nmap --script=http-methods -p 80 192.168.1.200
```

---

## 💡 解题技巧

### 技巧 1：输出格式选择与结果保存

Nmap 支持多种输出格式，组合使用可以兼顾人类可读性和机器可解析性：

```bash
# -oN：标准格式（人类可读）
# -oX：XML 格式（便于工具解析和生成报告）
# -oG：Grepable 格式（便于 grep/awk 提取）
# -oA：同时输出以上三种格式

# 推荐：三合一保存
sudo nmap -sS -sV -O -T4 192.168.1.200 -oA ~/nmap-lab/scan_result

# 生成的文件：
# scan_result.nmap  - 标准格式
# scan_result.xml   - XML 格式
# scan_result.gnmap - Grepable 格式
```

**从 Grepable 格式快速提取信息**：

```bash
# 提取所有开放的端口
grep "open" scan_result.gnmap | awk -F'[/ ]' '{for(i=1;i<=NF;i++) if($i=="Ports:") print $(i+1)}'

# 统计开放端口数量
grep -oP '\d+/open' scan_result.gnmap | wc -l
```

### 技巧 2：利用 --reason 获取端口状态原因

```bash
# --reason 显示每个端口状态的判断依据
sudo nmap -sS --reason 192.168.1.200
```

**输出示例**：

```
PORT     STATE SERVICE    REASON
22/tcp   open  ssh        syn-ack
80/tcp   open  http       syn-ack
443/tcp  closed https     reset
8080/tcp filtered http-proxy no-response
```

**解读**：
- `syn-ack`：收到 SYN-ACK，端口开放
- `reset`：收到 RST，端口关闭
- `no-response`：无响应或超过重传次数，端口被过滤

### 技巧 3：分阶段扫描策略

不要一次性执行全功能扫描，分为多个阶段逐步深入：

```bash
# 阶段1：快速主机发现 → 确定存活主机
sudo nmap -sn 192.168.1.0/24 -oA phase1_hosts

# 阶段2：快速端口扫描 → 确定开放端口
sudo nmap -sS -T4 --top-ports 100 -iL alive_hosts.txt -oA phase2_ports

# 阶段3：服务版本探测 → 仅针对开放端口
sudo nmap -sV -T3 -oA phase3_services -iL alive_hosts.txt

# 阶段4：OS检测 + 脚本扫描 → 深度分析
sudo nmap -O -sC -T3 -oA phase4_deep -iL alive_hosts.txt
```

### 技巧 4：使用 --packet-trace 调试扫描行为

当扫描行为异常时，使用 `--packet-trace` 查看每个发送和接收的数据包：

```bash
# 详细显示每个包的收发过程
sudo nmap -sS -p 80 --packet-trace 192.168.1.200
```

**输出示例**：

```
SENT (0.0010s) TCP 192.168.1.100:51934 > 192.168.1.200:80 S ttl=49 id=53987 iplen=44
seq=3322964796 win=1024 <mss 1460>
RCVD (0.0014s) TCP 192.168.1.200:80 > 192.168.1.100:51934 SA ttl=64 id=0 iplen=44
seq=1488701013 win=5840 <mss 1460>
SENT (0.0014s) TCP 192.168.1.100:51934 > 192.168.1.200:80 R ttl=46 id=54379 iplen=40
seq=3322964797
```

### 技巧 5：Wireshark 协议层级分析

在 Wireshark 中分析 Nmap 扫描时，关注以下关键特征：

```bash
# Nmap SYN 扫描的特征（Wireshark 显示过滤器）
# 1. 大量 SYN 包发往不同端口（源 IP 相同，目标端口递增）
tcp.flags==0x002 and ip.src==192.168.1.100

# 2. SYN 包使用相同的 TCP Window 大小（典型值 1024, 2048, 4096, 8192）
tcp.flags.syn==1 and tcp.flags.ack==0 and tcp.window_size==1024

# 3. 时间戳特征：扫描包发送间隔极短（毫秒级）
frame.time_delta_displayed < 0.001

# 4. 目标返回的 RST 包特征
tcp.flags.reset==1 and tcp.seq==0 and tcp.ack==1
```

### 技巧 6：端口扫描结果的可视化对比

```bash
# 创建简单的结果对比脚本
echo '#!/bin/bash
echo "=== 端口扫描变化对比 ==="
diff <(grep "open" scan_old.gnmap | sort) <(grep "open" scan_new.gnmap | sort)
echo "=== 服务版本变化 ==="
diff <(grep "Ports:" scan_old.gnmap | sort) <(grep "Ports:" scan_new.gnmap | sort)
' > compare_scans.sh
chmod +x compare_scans.sh
./compare_scans.sh
```

### 技巧 7：绕过防火墙和 IDS 的扫描技巧

```bash
# 1. 分片扫描（-f）：将 TCP 头分片发送，绕过包过滤
sudo nmap -sS -f 192.168.1.200

# 2. MTU 指定：自定义分片大小
sudo nmap -sS --mtu 24 192.168.1.200

# 3. 诱饵扫描（-D）：混入诱饵 IP，隐藏真实扫描源
sudo nmap -sS -D 192.168.1.50,192.168.1.60,ME 192.168.1.200

# 4. 源端口欺骗：使用常见服务端口作为源端口
sudo nmap -sS --source-port 53 192.168.1.200
sudo nmap -sS --source-port 80 192.168.1.200

# 5. 空闲扫描（-sI）：使用僵尸主机进行隐蔽扫描
sudo nmap -sI 192.168.1.50:80 192.168.1.200

# 6. 随机延迟扫描：随机化扫描时间间隔
sudo nmap -sS --scan-delay 5s 192.168.1.200

# 7. 随机数据长度：填充随机数据到探测包
sudo nmap -sS --data-length 128 192.168.1.200
```

### 技巧 8：结果生成 HTML 报告

```bash
# 使用 xsltproc 将 XML 转换为 HTML
xsltproc /usr/share/nmap/nmap.xsl scan_result.xml > scan_report.html

# 或使用 Python 第三方工具
pip install python-nmap
python3 -c "
import nmap
nm = nmap.PortScanner()
nm.scan('192.168.1.200', '1-1000')
print(nm.csv())
" > scan_result.csv
```

---

## 🛡️ 防御措施

### 措施 1：防火墙规则限制扫描行为

**iptables 规则**：

```bash
# ❌ 不做任何限制（默认允许所有连接）
# 系统默认状态

# ✅ 限制 SYN 包速率，防止快速扫描
sudo iptables -A INPUT -p tcp --syn -m limit --limit 10/second --limit-burst 20 -j ACCEPT
sudo iptables -A INPUT -p tcp --syn -j DROP

# ✅ 阻止来自特定来源的扫描
sudo iptables -A INPUT -s 192.168.1.100 -j DROP

# ✅ 限制 ICMP（防止 Ping 扫描和 UDP 扫描反馈）
sudo iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/second -j ACCEPT
sudo iptables -A INPUT -p icmp --icmp-type echo-request -j DROP

# ✅ 限制 UDP 扫描（限制 ICMP Port Unreachable 响应速率）
sudo iptables -A INPUT -p udp -m limit --limit 10/second -j ACCEPT
sudo iptables -A OUTPUT -p icmp --icmp-type port-unreachable -m limit --limit 1/second -j ACCEPT
```

### 措施 2：最小化服务暴露面

```bash
# ✅ 仅开放必要端口（最小权限原则）
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 80/tcp    # HTTP
sudo ufw allow 443/tcp   # HTTPS
sudo ufw enable

# ✅ 禁用不需要的服务
sudo systemctl disable telnet
sudo systemctl disable ftp
sudo systemctl stop rpcbind
sudo systemctl disable rpcbind
```

### 措施 3：隐藏服务版本信息

**Apache 配置**（`/etc/apache2/conf-available/security.conf`）：

```apache
# ✅ 隐藏 Apache 版本信息
ServerTokens Prod
ServerSignature Off
```

**OpenSSH 配置**（`/etc/ssh/sshd_config`）：

```
# ✅ 隐藏 OpenSSH 版本 Banner
DebianBanner no
# 或完全自定义 Banner（但可能引起兼容性问题）
# Banner /etc/issue.net
```

**Nginx 配置**（`/etc/nginx/nginx.conf`）：

```nginx
http {
    # ✅ 隐藏 Nginx 版本号
    server_tokens off;
}
```

### 措施 4：部署入侵检测系统（IDS）

```bash
# ✅ 安装和配置 Snort（轻量级 IDS）
sudo apt install snort
# 配置 Snort 规则检测 Nmap 扫描
# /etc/snort/rules/local.rules
# alert tcp any any -> $HOME_NET any (msg:"Nmap SYN Scan Detected"; 
#       flags:S; threshold:type threshold, track by_src, count 20, seconds 5; 
#       sid:1000001;)

# ✅ 安装 Suricata（高性能 IDS/IPS）
sudo apt install suricata
sudo systemctl enable suricata
sudo systemctl start suricata
```

### 措施 5：使用 Port Knocking 隐藏服务

```bash
# ✅ 使用 knockd 实现端口敲门
sudo apt install knockd

# /etc/knockd.conf 配置示例：
# [openSSH]
#     sequence    = 7000,8000,9000
#     seq_timeout = 5
#     command     = /sbin/iptables -A INPUT -s %IP% -p tcp --dport 22 -j ACCEPT
#     tcpflags    = syn
# [closeSSH]
#     sequence    = 9000,8000,7000
#     seq_timeout = 5
#     command     = /sbin/iptables -D INPUT -s %IP% -p tcp --dport 22 -j ACCEPT
#     tcpflags    = syn

sudo systemctl enable knockd
sudo systemctl start knockd
```

### 措施 6：网络分段与访问控制

```bash
# ✅ 使用 VLAN 隔离不同安全等级的系统
# 管理网段：VLAN 100 (192.168.100.0/24)
# 服务器网段：VLAN 200 (192.168.200.0/24)
# DMZ网段：VLAN 300 (192.168.300.0/24)

# 仅允许管理网段访问 SSH
sudo iptables -A INPUT -p tcp --dport 22 -s 192.168.100.0/24 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -j DROP
```

### 措施 7：日志监控与告警

```bash
# ✅ 启用 iptables 日志记录
sudo iptables -A INPUT -p tcp --syn -m limit --limit 1/second -j LOG \
    --log-prefix "PORT SCAN: " --log-level 4

# ✅ 配置 fail2ban 自动封禁扫描 IP
sudo apt install fail2ban
# 创建 /etc/fail2ban/jail.local：
# [nmap-scan]
# enabled = true
# port = all
# filter = nmap-scan
# logpath = /var/log/syslog
# maxretry = 5
# bantime = 3600

sudo systemctl enable fail2ban
sudo systemctl start fail2ban
```

---

## 📝 课后练习

### 练习 1：基础端口扫描 ⭐

**任务**：对同一网段内的主机执行 TCP SYN 扫描，记录所有开放端口及其服务名称。

**要求**：
1. 使用 SYN 扫描（`-sS`）
2. 扫描 Top 1000 端口
3. 将结果保存为三种格式（.nmap, .xml, .gnmap）
4. 统计开放 TCP 端口总数

**命令提示**：

```bash
sudo nmap -sS 192.168.1.200 -oA exercise1_result
```

---

### 练习 2：UDP 服务发现 ⭐⭐

**任务**：扫描目标主机的 UDP 服务，重点关注 DNS、NTP、SNMP 和 TFTP。

**要求**：
1. 使用 `-sU` 扫描指定 UDP 端口
2. 扫描 53, 69, 123, 161, 162, 514, 2049 端口
3. 为开放的 UDP 端口执行服务版本探测
4. 解释为什么某些端口显示 `open|filtered`

**命令提示**：

```bash
sudo nmap -sU -p 53,69,123,161,162,514,2049 -sV --reason 192.168.1.200
```

---

### 练习 3：服务指纹识别 ⭐⭐

**任务**：识别目标主机上所有 Web 相关服务的具体版本。

**要求**：
1. 首先执行端口扫描，找到所有与 Web 相关的开放端口
2. 对这些端口执行服务版本探測（使用最高强度）
3. 使用 `http-headers` NSE 脚本查看 HTTP 响应头
4. 完成以下信息表格：

| 端口 | 服务 | 版本 | 额外信息 |
|-----|------|------|---------|
| 80  | ？   | ？   | ？       |
| ？  | ？   | ？   | ？       |

**命令提示**：

```bash
sudo nmap -sV --version-all --script=http-headers -p 80,443,8080,8180,8443 192.168.1.200
```

---

### 练习 4：OS 指纹识别对比 ⭐⭐⭐

**任务**：扫描两台不同的目标主机，对比它们的 OS 检测结果。

**要求**：
1. 对两台主机执行 OS 检测（`-O`）
2. 对比 TCP/IP 协议栈指纹差异（初始 TTL、窗口大小、TCP 选项）
3. 通过 Wireshark 抓包验证 TTL 差异
4. 分析 Nmap 的置信度（百分比）并说明原因

---

### 练习 5：Wireshark 深度流量分析 ⭐⭐⭐

**任务**：使用 Wireshark 对比分析 TCP SYN 扫描和 TCP Connect 扫描的流量差异。

**要求**：
1. 分别执行 `-sS` 和 `-sT` 扫描
2. 使用 Wireshark 同时抓包（使用 `tshark` 命令行或 GUI）
3. 对比两种扫描方式的数据包数量和交互流程
4. 分析 SYN 扫描的「半开连接」特征（SYN → SYN-ACK → RST）
5. 分析 TCP Connect 扫描的「完整连接」特征（SYN → SYN-ACK → ACK → RST/FIN）
6. 撰写 200 字以上的分析报告

**命令提示**：

```bash
# 并行启动抓包
sudo tshark -i eth0 -f "host 192.168.1.200 and tcp" -w scan_compare.pcapng &
# 执行 SYN 扫描
sudo nmap -sS -p 80 192.168.1.200
# 执行 Connect 扫描
nmap -sT -p 80 192.168.1.200
# 停止抓包
sudo pkill tshark
```

---

### 练习 6：综合渗透测试仿真 ⭐⭐⭐

**任务**：模拟一次完整的渗透测试信息收集阶段。

**要求**：
1. 主机发现：发现网段内所有存活主机（`-sn`）
2. 全端口扫描：对目标执行 1-65535 全端口扫描（`-p-`）
3. 服务版本探测：对所有开放端口执行版本探测（`-sV`）
4. OS 检测：识别目标操作系统（`-O`）
5. 漏洞检测：使用 NSE vuln 类别脚本检测已知漏洞
6. 报告生成：将结果整理为一份全面的扫描报告

**命令提示**：

```bash
# 完整扫描流程
sudo nmap -sn 192.168.1.0/24        # 1. 主机发现
sudo nmap -sS -p- -T4 目标IP -oA p2  # 2. 全端口扫描
sudo nmap -sV -sC -O -T4 目标IP -oA p3  # 3-4. 版本+OS+默认脚本
sudo nmap --script=vuln 目标IP -oA p4    # 5. 漏洞检测
```

---

## ❓ 常见问题 FAQ

### Q1：为什么 `nmap -sS` 提示需要 root 权限？

**A**：SYN 扫描需要构造原始（raw）socket 报文，这是操作系统层面的限制。解决方法：
- 使用 `sudo` 执行命令
- 或使用 `-sT`（TCP Connect 扫描）替代，不需要 root 权限
- 或在 Kali Linux 中默认以 root 身份登录

### Q2：扫描显示端口为 `filtered` 是什么意思？

**A**：`filtered` 表示 Nmap 无法确定端口是否开放，因为探测包被防火墙、路由器 ACL 或 IDS/IPS 过滤拦截。常见原因：
- 目标防火墙丢弃了探测包（无响应）
- 中间设备阻断了流量
- 网络拥塞导致响应超时

### Q3：UDP 扫描为什么那么慢？

**A**：UDP 协议本身没有确认机制，Nmap 必须通过超时和重传来判断端口状态。具体原因：
- Linux 内核对 ICMP 错误报文有速率限制（默认 1 秒 1 个）
- 开放端口通常不响应 UDP 探测，必须等待超时
- `open|filtered` 状态需要多次重试才能确认

优化方法：
- 使用 `--top-ports` 限制扫描范围
- 增加并行度（`--min-parallelism 100`）
- 减少超时时间（`--host-timeout 5m`）

### Q4：什么情况用 `-sS`，什么情况用 `-sT`？

**A**：

| 场景 | 推荐方式 | 原因 |
|------|---------|------|
| 有 root 权限的内网扫描 | `-sS` | 速度快，不易被发现 |
| 无 root 权限的普通用户 | `-sT` | 不需要特殊权限 |
| 穿透代理扫描 | `-sT` | SYN 扫描无法通过 SOCKS 代理 |
| IPv6 扫描 | `-sS` | 默认扫描方式 |
| 躲避应用日志记录 | `-sS` | 不建立完整连接 |

### Q5：`-A` 参数和分别使用 `-sV -O -sC` 有什么区别？

**A**：`-A`（Aggressive scan）相当于以下参数的组合：
```
-sV        # 服务版本探测
-O         # 操作系统检测
-sC        # 默认 NSE 脚本
--traceroute  # 路由追踪
```

唯一的区别是 `-A` 会额外执行 traceroute，其余功能完全相同。

### Q6：扫描结果中的 `Not shown: 977 closed ports` 和 `977 filtered ports` 有什么区别？

**A**：
- `Not shown: 977 closed tcp ports (reset)`：Nmap 收到了 RST 响应，明确这些端口是关闭的
- `Not shown: 977 filtered ports (no-response)`：Nmap 没有收到任何响应（可能被防火墙拦截），无法确定端口状态

### Q7：如何只扫描特定 IP 范围而不扫描广播和网络地址？

**A**：Nmap 会自动跳过网络地址和广播地址。手动指定时：
```bash
# 扫描 192.168.1.1 到 192.168.1.254（排除 .0 和 .255）
sudo nmap -sS 192.168.1.1-254

# 使用 CIDR 表示法扫描整个 /24 子网
sudo nmap -sS 192.168.1.0/24

# 从文件读取目标列表
echo "192.168.1.50
192.168.1.100
192.168.1.150" > targets.txt
sudo nmap -sS -iL targets.txt
```

### Q8：扫描过程中如何中断并查看已完成的结果？

**A**：
- 按 `Space` 键：显示当前进度
- 按 `v` 键：增加/减少详细程度
- 按 `d` 键：增加/减少调试信息
- 按 `Ctrl+C` 一次：查看到目前为止的结果摘要
- 按 `Ctrl+C` 两次：立即退出（不显示摘要）

### Q9：为什么版本探测结果中有些服务显示为 `unknown`？

**A**：可能的原因：
1. 该端口上运行的自定义或非标准服务
2. 服务使用了非标准协议或加密通信（如 TLS 未协商）
3. Nmap 的 `nmap-service-probes` 数据库中没有该服务的签名
4. 探测强度太低，没有发送匹配的探针

解决方法：
- 提高探测强度：`--version-intensity 9` 或 `--version-all`
- 使用 `--script=banner` 获取原始 Banner
- 报告未知服务到 Nmap 官方数据库

### Q10：执行扫描时出现 `dnet: Failed to open device eth0` 错误怎么办？

**A**：这通常是因为网卡名称不匹配。解决方法：
1. 使用 `ip addr show` 或 `ifconfig` 查看正确的网卡名称
2. 使用 `-e` 参数指定网卡：`nmap -e eth1 目标IP`
3. 如果使用虚拟机，确保网卡设置为桥接模式（Bridged Adapter）

---

## 📊 实验总结

### 知识要点

通过本章学习，您已经掌握了以下核心技能：

✅ **Nmap 基础扫描**：理解 TCP SYN 扫描、TCP Connect 扫描、UDP 扫描的原理和区别，能够根据场景选择合适的扫描方式

✅ **服务版本探测**：使用 `-sV` 精确识别端口上运行的服务名称和版本号，理解 Banner 抓取和签名匹配的工作机制

✅ **操作系统检测**：通过 OS 指纹识别推断目标主机的操作系统类型和版本，理解 TCP/IP 协议栈特征的检测原理

✅ **Wireshark 联动分析**：在扫描过程中使用 Wireshark 抓包分析，理解 Nmap 扫描流量在网络层的具体表现，掌握扫描特征识别方法

✅ **NSE 脚本引擎**：使用 NSE 脚本进行漏洞检测、服务枚举等高级安全测试

✅ **输出管理**：使用多种输出格式保存扫描结果，掌握结果提取和分析技巧

### 核心命令速查

| 任务 | 命令 | 权限要求 |
|------|------|---------|
| 基础端口扫描 | `nmap -sS 目标IP` | root |
| 无 root 扫描 | `nmap -sT 目标IP` | 普通用户 |
| UDP 扫描 | `nmap -sU 目标IP` | root |
| 服务版本探测 | `nmap -sV 目标IP` | - |
| OS 检测 | `nmap -O 目标IP` | root |
| 全面扫描 | `nmap -A 目标IP` | root |
| 指定端口扫描 | `nmap -p 80,443 目标IP` | - |
| 全端口扫描 | `nmap -p- 目标IP` | root |
| 默认脚本 | `nmap -sC 目标IP` | - |
| 输出保存 | `nmap -oA 文件名 目标IP` | - |
| 速度控制 | `nmap -T4 目标IP` | - |

### 下一步学习

继续下一章 **「Wireshark 流量分析与取证」**，学习如何使用 Wireshark 进行深度流量分析、协议解析和网络取证，将本章的扫描结果与流量分析能力相结合，构建完整的网络安全分析技能体系。

---

## ✅ 检查清单

完成以下检查项，确保您已掌握本章所有关键知识点：

- [ ] 能够使用 `-sS` 执行 TCP SYN 扫描并解读结果
- [ ] 能够使用 `-sT` 在无 root 权限环境下执行扫描
- [ ] 理解 SYN 扫描半开连接与 Connect 扫描完整连接的区别
- [ ] 能够使用 `-sU` 扫描 UDP 端口并解释 `open|filtered` 状态
- [ ] 掌握 `-sV` 服务版本探测，能够识别具体服务及版本
- [ ] 使用 `--version-intensity` 调整探测深度
- [ ] 能够使用 `-O` 进行 OS 指纹检测
- [ ] 理解 `-A` 参数的作用和包含的子参数
- [ ] 能够在 Wireshark 中过滤和分析 Nmap 扫描流量
- [ ] 能够识别 SYN 扫描的「半开连接」特征（SYN → SYN-ACK → RST）
- [ ] 掌握 `-oA`、`-oN`、`-oX`、`-oG` 输出格式的用法
- [ ] 了解 NSE 脚本的分类和使用方法
- [ ] 理解防火墙规则如何防御端口扫描
- [ ] 掌握至少 3 种躲避 IDS/防火墙的扫描技巧
- [ ] 能够使用 `--packet-trace` 调试扫描行为
- [ ] 完成所有课后练习

---

> 📖 **学习建议**：建议在实际环境中多次练习本章命令。您可以搭建 Metasploitable 2 虚拟机作为靶场，或在本地启动 Docker 容器进行测试。理论与实践相结合是掌握安全技能的最佳途径。

---

*本课件由 Wireshark 网络分析课程编写组制作 | 第04章 | 版本 1.0 | 2026年6月*
