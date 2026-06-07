# 第08章 过滤加密的 Web 流量

> 📡 **Wireshark 网络分析入门指南**
>
> 在现代网络中，超过 95% 的 Web 流量都采用 TLS/SSL 加密传输。本章将带你深入理解 HTTPS 加密流量的工作原理，掌握在 Wireshark 中识别、过滤和分析加密流量的核心技能，并学会使用 SSLKEYLOGFILE 技术解密 TLS 流量进行深度分析。

---

## 📋 目录

1. [学习目标](#1-学习目标)
2. [背景知识](#2-背景知识)
   - [2.1 为什么需要加密 Web 流量](#21-为什么需要加密-web-流量)
   - [2.2 HTTP vs HTTPS 对比](#22-http-vs-https-对比)
   - [2.3 TLS/SSL 协议演进史](#23-tlsssl-协议演进史)
   - [2.4 TLS 握手过程深度解析](#24-tls-握手过程深度解析)
   - [2.5 HTTPS 工作原理全景图](#25-https-工作原理全景图)
   - [2.6 加密算法基础](#26-加密算法基础)
3. [实验环境](#3-实验环境)
4. [实验步骤](#4-实验步骤)
   - [4.1 实验一：HTTPS 流量快速识别](#41-实验一https-流量快速识别)
   - [4.2 实验二：TLS 握手全过程分析](#42-实验二tls-握手全过程分析)
   - [4.3 实验三：Client Hello 深度解析](#43-实验三client-hello-深度解析)
   - [4.4 实验四：Server Hello 与证书交换分析](#44-实验四server-hello-与证书交换分析)
   - [4.5 实验五：过滤加密 vs 非加密流量](#45-实验五过滤加密-vs-非加密流量)
   - [4.6 实验六：使用 SSLKEYLOGFILE 解密 TLS 流量](#46-实验六使用-sslkeylogfile-解密-tls-流量)
5. [解题技巧](#5-解题技巧)
6. [防御措施](#6-防御措施)
7. [课后练习](#7-课后练习)
8. [常见问题 FAQ](#8-常见问题-faq)
9. [总结与检查清单](#9-总结与检查清单)

---

## 1. 学习目标

通过本章的学习，你将能够：

| 编号 | 目标 | 预期掌握程度 |
|:---:|---|:---:|
| 🎯 **01** | 理解 TLS/SSL 协议的基本原理和握手过程 | 熟练叙述 |
| 🎯 **02** | 掌握 HTTPS 流量与 HTTP 流量的核心区别 | 熟练辨别 |
| 🎯 **03** | 在 Wireshark 中快速识别 TLS 加密流量 | 独立操作 |
| 🎯 **04** | 使用 Display Filter 精确过滤加密与非加密流量 | 独立编写 |
| 🎯 **05** | 分析 Client Hello 和 Server Hello 的关键字段 | 熟练解读 |
| 🎯 **06** | 理解证书交换的过程并提取证书信息 | 独立操作 |
| 🎯 **07** | 掌握 SSLKEYLOGFILE 解密 TLS 流量的方法 | 独立配置 |
| 🎯 **08** | 能够分析加密流量的元数据（SNI、加密套件等） | 熟练操作 |
| 🎯 **09** | 了解加密流量的安全防御与检测思路 | 理解阐述 |

---

## 2. 背景知识

### 2.1 为什么需要加密 Web 流量

在早期的互联网中，HTTP 协议以明文形式传输所有数据。这意味着任何位于通信路径中间的网络设备（路由器、交换机、代理服务器）或恶意攻击者都可以轻易地：

- 🔓 **查看**你正在浏览的网页内容
- 🔓 **窃取**你提交的用户名和密码
- 🔓 **读取**你的电子邮件和即时消息
- 🔓 **篡改**传输的内容（中间人攻击）
- 🔓 **追踪**你的在线行为

随着电子商务、在线银行和社会化网络的普及，保护用户隐私和数据安全变得至关重要。加密 Web 流量的核心目的可以归纳为三个维度：

```
┌─────────────────────────────────────────────────────────┐
│                   TLS/SSL 加密的三大目标                    │
├───────────────┬───────────────────┬─────────────────────┤
│   机密性 🛡️    │     完整性 ✅      │     认证性 🔐       │
│  Confidentiality │    Integrity     │   Authentication   │
├───────────────┼───────────────────┼─────────────────────┤
│ 数据在传输过程  │ 数据不会被中途    │ 确保你正在与真正   │
│ 中无法被第三方  │ 篡改，任何修改    │ 的服务器通信，而   │
│ 读取明文内容    │ 都会被检测到      │ 非假冒的站点       │
└───────────────┴───────────────────┴─────────────────────┘
```

根据 **Google 透明度报告**和 **Mozilla 遥测数据**，截至 2024 年，全球超过 **96%** 的 Web 页面加载通过 HTTPS 完成，Chrome 浏览器中超过 **99%** 的浏览时间都花在 HTTPS 网站上。加密已经成为 Web 的默认状态。

### 2.2 HTTP vs HTTPS 对比

| 特性 | HTTP | HTTPS |
|:---|:---|:---|
| 🔒 **数据加密** | 明文传输，无加密 | TLS/SSL 加密传输 |
| 🔑 **默认端口** | **80** | **443** |
| 🎫 **证书要求** | 不需要 | 需要服务器端 SSL/TLS 证书 |
| ⚡ **连接建立** | 直接 TCP 三次握手 | TCP 握手 + TLS 握手 |
| 🔗 **URL 前缀** | `http://` | `https://` |
| 📊 **性能开销** | 较低 | 略高（TLS 握手额外开销） |
| 🛡️ **安全级别** | 低，易被窃听 | 高，端到端加密 |
| 🔍 **流量可分析性** | 完全可分析 | 仅元数据可分析（SNI、证书等） |

> 💡 **关键认知**：从 Wireshark 分析的角度来看，HTTP 流量的应用层数据完全可见，而 HTTPS 流量的应用层数据（HTTP 请求/响应体）是加密的，但**握手阶段的元数据是不加密的**，这为流量分析提供了重要线索。

### 2.3 TLS/SSL 协议演进史

了解 TLS 协议的发展历程，有助于理解你在抓包中可能遇到的各种版本：

| 版本 | 发布时间 | 状态 | 关键特性 |
|:---|:---|:---|:---|
| **SSL 1.0** | 未公开发布 | ❌ 废弃 | Netscape 内部开发，存在严重安全问题 |
| **SSL 2.0** | 1995年 | ❌ 2011年禁用 | 首次公开发布，但存在多个安全缺陷 |
| **SSL 3.0** | 1996年 | ❌ 2015年禁用 | 修复 SSL 2.0 问题，但受 POODLE 攻击影响 |
| **TLS 1.0** | 1999年 | ⚠️ 2021年淘汰 | 基于 SSL 3.0 的升级，IETF 标准化 |
| **TLS 1.1** | 2006年 | ⚠️ 2021年淘汰 | 改进 CBC 实现，增加 IV 保护 |
| **TLS 1.2** | 2008年 | ✅ 广泛使用 | 支持 AEAD 加密，SHA-256 哈希，灵活加密套件 |
| **TLS 1.3** | 2018年 | ✅ 推荐使用 | 简化握手（1-RTT），移除不安全算法，前向安全性 |

> 📌 **当前实践**：2024 年的主流配置是 TLS 1.2 和 TLS 1.3。如果你的抓包中看到 TLS 1.0 或 1.1 流量，应将其标记为安全风险。

### 2.4 TLS 握手过程深度解析

TLS 握手是建立加密连接的关键阶段，也是 Wireshark 分析中最有价值的环节。下面我们详细拆解 TLS 1.2 和 TLS 1.3 的握手过程。

#### TLS 1.2 完整握手（2-RTT）

TLS 1.2 的完整握手需要 **两次往返时间（2-RTT）**，共涉及 10 个步骤：

```
客户端 (Client)                              服务器 (Server)
    │                                              │
    │  ────  ① Client Hello  ──────────────────▶  │
    │                                              │
    │  ◀──  ② Server Hello                       │
    │  ◀──  ③ Certificate                        │
    │  ◀──  ④ Server Key Exchange                 │
    │  ◀──  ⑤ Certificate Request (可选)         │
    │  ◀──  ⑥ Server Hello Done  ────────────────  │
    │                                              │
    │  ────  ⑦ Client Certificate (可选)  ──────▶  │
    │  ────  ⑧ Client Key Exchange  ───────────▶  │
    │  ────  ⑨ Certificate Verify (可选)  ─────▶  │
    │  ────  ⑩ Change Cipher Spec  ────────────▶  │
    │  ────  ⑪ Finished (Encrypted)  ──────────▶  │
    │                                              │
    │  ◀──  ⑫ Change Cipher Spec                  │
    │  ◀──  ⑬ Finished (Encrypted)  ─────────────  │
    │                                              │
    │  ════════  🔒 加密通信开始  ════════════════ │
    │                                              │
```

**各步骤详解**：

1. **Client Hello**：客户端发送支持的 TLS 版本、加密套件列表、随机数、Session ID（会话恢复用）、支持的压缩算法列表。在 TLS 1.2 中还包含扩展字段，最重要的就是 **SNI（Server Name Indication）**，它告诉服务器客户端要访问的域名。

2. **Server Hello**：服务器从客户端提议的加密套件中选择一个最优的，返回自己的随机数、Session ID 和选定的 TLS 版本。

3. **Certificate**：服务器发送自己的 X.509 证书链。证书包含服务器的公钥、域名信息、颁发机构签名等。这是验证服务器身份的关键步骤。

4. **Server Key Exchange**：当证书中的密钥不足以支持密钥交换时（如使用 DHE/ECDHE），服务器发送临时的密钥交换参数并签名。

5. **Server Hello Done**：服务器表示握手第一阶段的结束。

6. **Client Key Exchange**：客户端生成 **Pre-Master Secret**，使用服务器公钥加密后发送。如果是 ECDHE 密钥交换，则发送客户端的椭圆曲线公钥。

7. **Change Cipher Spec**：双方通知对方，后续通信将使用协商好的加密参数。

8. **Finished**：第一条使用协商密钥加密的消息，包含整个握手过程的哈希值，用于验证握手完整性。

#### TLS 1.3 简化握手（1-RTT）

TLS 1.3 对握手过程进行了大幅简化，只需 **1-RTT**：

```
客户端 (Client)                              服务器 (Server)
    │                                              │
    │  ────  ① Client Hello                       │
    │        (含密钥共享参数)  ─────────────────▶  │
    │                                              │
    │  ◀──  ② Server Hello                       │
    │  ◀──  ③ Encrypted Extensions                │
    │  ◀──  ④ Certificate                        │
    │  ◀──  ⑤ Certificate Verify                 │
    │  ◀──  ⑥ Finished  ────────────────────────  │
    │                                              │
    │  ────  ⑦ Finished  ─────────────────────▶  │
    │                                              │
    │  ════════  🔒 加密通信开始  ════════════════ │
    │                                              │
```

TLS 1.3 的关键改进：
- 移除所有不安全算法（RSA 密钥交换、CBC 模式、MD5、SHA-1、RC4、3DES 等）
- 所有握手后的消息（Certificate、Certificate Verify 等）都经过加密
- 支持 **0-RTT** 会话恢复（PSK 模式），使重连几乎没有延迟
- 密钥交换强制使用拥有前向安全性的算法（ECDHE）

> ⚠️ **Wireshark 分析提示**：在 TLS 1.3 中，证书信息和 Server Name 在 Server Hello 之后都被加密，这使得被动分析变得更加困难。但在 TLS 1.2 中，证书链是明文传输的。

### 2.5 HTTPS 工作原理全景图

将 TCP 连接、TLS 握手和数据传输组合在一起，HTTPS 的完整工作流程如下：

```
时间轴
  │
  │  ① DNS 解析: example.com → 1.2.3.4
  │
  │  ② TCP 三次握手 (SYN → SYN-ACK → ACK)
  │     └─ 源端口: 随机高端口, 目标端口: 443
  │
  │  ③ TLS 握手
  │     ├─ Client Hello   → (TLS版本 + 加密套件 + 随机数 + SNI)
  │     ├─ Server Hello   ← (选定加密套件 + 随机数 + 证书链)
  │     ├─ 证书验证      ← (验证证书链、有效期、域名匹配)
  │     ├─ 密钥交换      → (Pre-Master Secret / ECDHE参数)
  │     ├─ 会话密钥生成  (双方独立计算，使用三个随机数)
  │     └─ Change Cipher Spec + Finished (双向)
  │
  │  ④ 加密 HTTP 通信
  │     ├─ HTTP Request  → [加密的 GET/POST 请求]
  │     ├─ HTTP Response ← [加密的 200 OK + 数据]
  │     └─ 后续所有应用层数据均被加密
  │
  │  ⑤ 连接关闭
  │     ├─ TLS Close Notify (加密告警)
  │     └─ TCP FIN/FIN-ACK 四次挥手
  │
  ▼
```

### 2.6 加密算法基础

理解 TLS 中使用的加密算法，有助于正确解读 Wireshark 中的加密套件信息。

#### 对称加密 vs 非对称加密

| 特性 | 对称加密 | 非对称加密 |
|:---|:---|:---|
| 🔑 **密钥** | 同一密钥加密和解密 | 公钥加密，私钥解密 |
| ⚡ **速度** | 快速 | 慢（比对称加密慢 100-1000 倍） |
| 📦 **用途** | 加密大量数据（会话数据） | 密钥交换、数字签名、身份认证 |
| 🎯 **TLS 中的应用** | AES-GCM、ChaCha20-Poly1305 | RSA、ECDHE、ECDSA |
| 🔐 **密钥长度** | 128/256 位 | 2048/3072 位（RSA），256 位（ECC） |

#### TLS 中使用的加密算法层次

```
┌─────────────────────────────────────────────────────────────┐
│                    TLS 加密算法体系                           │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ① 密钥交换算法 (Key Exchange)                                │
│     ├─ ECDHE (椭圆曲线 Diffie-Hellman 临时密钥) ← 推荐        │
│     ├─ DHE (Diffie-Hellman 临时密钥)                          │
│     └─ RSA 密钥交换 ← 已废弃（TLS 1.3 移除）                  │
│                                                             │
│  ② 认证算法 (Authentication)                                  │
│     ├─ RSA 签名                                              │
│     ├─ ECDSA (椭圆曲线数字签名算法)                            │
│     └─ EdDSA (Edwards 曲线数字签名)                           │
│                                                             │
│  ③ 对称加密算法 (Bulk Encryption)                             │
│     ├─ AES-GCM (128/256 位) ← 主流选择                         │
│     ├─ ChaCha20-Poly1305 ← 移动设备首选                       │
│     └─ AES-CBC ← 旧版，不推荐                                │
│                                                             │
│  ④ 哈希/消息认证算法 (MAC/PRF)                                │
│     ├─ SHA-256/384                                           │
│     ├─ HMAC (Hash-based Message Authentication Code)         │
│     └─ AEAD (Authenticated Encryption with Associated Data)  │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

#### 加密套件命名规则（Cipher Suite）

以 TLS 1.2 加密套件 `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` 为例：

```
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
│   │     │       │   │   │    │
│   │     │       │   │   │    └── MAC/PRF: SHA-256 哈希
│   │     │       │   │   └────── 模式: GCM (Galois/Counter Mode)
│   │     │       │   └────────── 强度: 128 位
│   │     │       └────────────── 加密算法: AES
│   │     └────────────────────── 认证算法: RSA
│   └──────────────────────────── 密钥交换: ECDHE
└──────────────────────────────── 协议: TLS
```

> 📖 **TLS 1.3 简化**：在 TLS 1.3 中，加密套件名称被简化为 `TLS_AES_128_GCM_SHA256`，因为密钥交换和认证算法在握手过程中动态协商，不再固定在套件名称中。

---

## 3. 实验环境

### 硬件要求

| 组件 | 最低配置 | 推荐配置 |
|:---|:---|:---|
| 💻 **CPU** | 双核处理器 | 四核及以上 |
| 🧠 **内存** | 4 GB RAM | 8 GB RAM 及以上 |
| 💾 **磁盘** | 500 MB 可用空间 | 2 GB 可用空间（存储抓包文件） |
| 🌐 **网络** | 以太网或 Wi-Fi 连接 | 有线连接（更稳定） |

### 软件要求

| 软件 | 版本要求 | 安装说明 |
|:---|:---|:---|
| 🦈 **Wireshark** | 4.0.0 及以上 | [https://www.wireshark.org/download.html](https://www.wireshark.org/download.html) |
| 🌐 **Chrome/Firefox** | 最新版 | 任何现代浏览器均可 |
| 🔧 **Npcap/WinPcap** | 随 Wireshark 安装 | Wireshark 安装包自带 |
| 📁 **测试网站** | HTTPS 站点 | 建议使用 `https://www.example.com` 或 `https://httpbin.org` |

### 实验文件准备

本章实验将使用以下捕获文件（你可以在线下载或自行捕获）：

```bash
# 创建一个简单的 HTTPS 请求抓包
# 打开浏览器访问 https://www.example.com 之前启动 Wireshark 抓包
# 过滤条件: tcp port 443
```

> 📌 **提示**：建议在实验开始前清空浏览器缓存和 DNS 缓存，以便观察完整的 TLS 握手过程。在 Windows 中可以使用 `ipconfig /flushdns` 清空 DNS 缓存。

---

## 4. 实验步骤

### 4.1 实验一：HTTPS 流量快速识别

#### 实验目的

学会在混杂的网络流量中快速识别 HTTPS/TLS 加密流量。

#### 操作步骤

**步骤 1：启动抓包**

1. 打开 Wireshark，选择你的活跃网络接口（通常是 Wi-Fi 或以太网）
2. 在 Capture Filter 中输入 `tcp port 443`（仅捕获 HTTPS 流量，减少噪音）
3. 点击 🦈 鲨鱼图标开始抓包

**步骤 2：生成 HTTPS 流量**

打开浏览器，依次访问以下站点（每个站点停留 3-5 秒）：
- `https://www.example.com`
- `https://www.google.com`
- `https://httpbin.org/get`

**步骤 3：停止抓包并分析**

停止抓包后，你将看到类似如下的流量记录。使用以下 Display Filter 来识别不同类型的 HTTPS 流量：

```wireshark
# 显示所有 TLS 流量
tls

# 或使用较旧版本兼容的过滤条件
ssl

# 显示所有发往 443 端口的流量
tcp.port == 443

# 显示 TLS 握手消息
tls.handshake

# 显示 Client Hello 消息
tls.handshake.type == 1

# 显示 Server Hello 消息
tls.handshake.type == 2
```

**步骤 4：识别 HTTP vs HTTPS 流量特征**

在 Wireshark 中，可以通过以下特征区分 HTTP 和 HTTPS 流量：

| 识别方法 | HTTP 特征 | HTTPS 特征 |
|:---|:---|:---|
| **端口号** | 目标端口 80 | 目标端口 443 |
| **协议列** | 显示 "HTTP" | 显示 "TLS" 或 "TLSv1.2" / "TLSv1.3" |
| **数据视图** | 明文可见（GET / HTTP/1.1） | 显示 "Encrypted Application Data" |
| **Info 列** | 显示请求方法（GET/POST） | 显示 TLS 版本和消息类型 |
| **Coloring Rules** | 默认绿色高亮 | 默认浅蓝色高亮 |
| **握手特征** | 无加密握手 | 有 TLS Client Hello / Server Hello |

#### 可视化分析

在 Wireshark 的数据包详情面板中，一个典型的 HTTPS 数据包结构如下：

```
Frame
  └─ Ethernet II
      └─ Internet Protocol Version 4
          └─ Transmission Control Protocol
              └─ Transport Layer Security ← 关键层级
                  ├─ TLS Record Layer
                  │   ├─ Content Type: Handshake (22)
                  │   │              或
                  │   │   Content Type: Application Data (23)
                  │   ├─ Version: TLS 1.2 (0x0303)
                  │   └─ Length
                  │
                  └─ TLS Handshake Protocol (如果是握手消息)
                      ├─ Handshake Type: Client Hello (1)
                      │                 Server Hello (2)
                      │                 Certificate (11)
                      │                 Server Hello Done (14)
                      │                 Finished (20)
                      └─ ...
```

#### ✅ 实验一检查点

- [ ] 能够在 Wireshark 中通过端口 443 过滤 HTTPS 流量
- [ ] 能够在协议列中区分 HTTP 和 TLS 标记
- [ ] 能够识别 Application Data 与 Handshake 消息的区别
- [ ] 理解 HTTP 明文和 HTTPS 加密在数据包面板中的显示差异

---

### 4.2 实验二：TLS 握手全过程分析

#### 实验目的

完整捕获并分析一次 TLS 1.2 握手过程，观察每条握手消息的结构。

#### 操作步骤

**步骤 1：清空环境**

```bash
# Windows 清空 DNS 缓存（避免 TLS Session Resumption 干扰）
ipconfig /flushdns

# 关闭所有浏览器窗口（清空 TLS 会话缓存）
```

**步骤 2：设置精确抓包**

为了使分析更清晰，在 Wireshark 中设置：

1. Capture Filter: `host www.example.com and tcp port 443`
2. 或者在 Display Filter 后续添加: `ip.addr == <example.com的IP> && tcp.port == 443`

**步骤 3：开始抓包 → 访问站点 → 停止抓包**

先开始抓包，然后用浏览器访问 `https://www.example.com`，页面加载完成后停止抓包。

**步骤 4：追踪 TLS 流**

右键点击任意 TLS 数据包 → 选择 **"Follow" → "TLS Stream"** 或 **"Follow" → "TCP Stream"**。

> 📌 **注意**：如果未配置密钥解密，"Follow TLS Stream" 将只显示加密数据。本章稍后将介绍如何使用 SSLKEYLOGFILE 进行解密。

**步骤 5：使用过滤条件逐步分析握手**

```wireshark
# 方法一：查看完整的 TLS 会话
# 右键某条 TLS 消息 → Conversation Filter → TLS

# 方法二：手动构建过滤条件（假设客户端端口为 54321）
tcp.stream eq 0

# 方法三：筛选握手阶段的所有消息
tls.handshake

# 方法四：按握手类型分类查看
tls.handshake.type == 1    # Client Hello
tls.handshake.type == 2    # Server Hello
tls.handshake.type == 11   # Certificate
tls.handshake.type == 12   # Server Key Exchange
tls.handshake.type == 14   # Server Hello Done
tls.handshake.type == 16   # Client Key Exchange
tls.handshake.type == 20   # Finished
```

**步骤 6：标记握手阶段时间线**

```
数据包序号    时间        方向   TLS 消息类型
─────────────────────────────────────────────
  45         0.000s       C→S   Client Hello
  47         0.032s       S→C   Server Hello
  48         0.032s       S→C   Certificate
  49         0.032s       S→C   Server Key Exchange
  50         0.032s       S→C   Server Hello Done
  52         0.048s       C→S   Client Key Exchange
  53         0.048s       C→S   Change Cipher Spec
  54         0.048s       C→S   Finished (Encrypted)
  56         0.078s       S→C   Change Cipher Spec
  57         0.078s       S→C   Finished (Encrypted)
  58         0.080s       C→S   Application Data (Encrypted)
  60         0.112s       S→C   Application Data (Encrypted)
  ...        ...          ...   ...
```

**步骤 7：分析 TLS 1.3 握手差异（选做）**

如果你访问支持 TLS 1.3 的站点（如 `https://www.google.com`），握手过程会更简洁：

```wireshark
# 过滤 TLS 1.3 握手
tls.handshake && tls.handshake.version == 0x0304
```

TLS 1.3 握手中的关键观察点：
- Server Hello 后紧接着 **Change Cipher Spec** 和加密数据
- Certificate 和 Certificate Verify 消息被加密（作为 Application Data 显示）
- 握手消息更少，往返延迟更低

#### ✅ 实验二检查点

- [ ] 能够通过 `tcp.stream` 过滤完整的 TLS 会话
- [ ] 能够识别握手过程中的每一条消息类型
- [ ] 能够区分 TLS 1.2 和 TLS 1.3 的握手差异
- [ ] 能够计算 TLS 握手耗时时长

---

### 4.3 实验三：Client Hello 深度解析

#### 实验目的

深入分析 Client Hello 消息中的每个关键字段，理解客户端能力协商的细节。

#### Client Hello 结构

Client Hello 是 TLS 握手的起点，它告知服务器客户端的能力和偏好。以下是完整结构：

```
TLSv1.2 Record Layer: Handshake Protocol: Client Hello
    Content Type: Handshake (22)
    Version: TLS 1.0 (0x0301)    ← 注意：Record Layer 版本
    Length: 512
    Handshake Protocol: Client Hello
        Handshake Type: Client Hello (1)
        Length: 508
        Version: TLS 1.2 (0x0303)  ← 客户端支持的最高 TLS 版本
        Random: [32字节随机数]
            GMT Unix Time: [Unix 时间戳]
            Random Bytes: [28字节随机数据]
        Session ID Length: 0 (或 32)
        Session ID: [用于会话恢复]
        Cipher Suites Length: 34
        Cipher Suites (17 suites)
            Cipher Suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)
            Cipher Suite: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)
            Cipher Suite: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b)
            Cipher Suite: TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xcca8)
            ...更多套件...
        Compression Methods Length: 1
        Compression Methods (1 method)
            Compression Method: null (0)
        Extensions Length: 389
        Extension: server_name (len=25)
            Server Name Indication extension
                Server Name list length: 23
                Server Name Type: host_name (0)
                Server Name length: 20
                Server Name: www.example.com    ← 🎯 关键信息！
        Extension: supported_groups (len=12)
            Supported Groups (Elliptic Curves)
                x25519, secp256r1, secp384r1
        Extension: ec_point_formats (len=2)
        Extension: signature_algorithms (len=48)
            SHA256+RSA, SHA384+ECDSA, SHA256+ECDSA, ...
        Extension: application_layer_protocol_negotiation (ALPN)
            ALPN Next Protocol: h2
            ALPN Next Protocol: http/1.1
        Extension: supported_versions (TLS 1.3)
            Supported Version: TLS 1.3
            Supported Version: TLS 1.2
        Extension: key_share (TLS 1.3)
```

#### 关键字段详解

| 字段 | 含义 | 分析价值 |
|:---|:---|:---|
| **Version** | 客户端支持的最高 TLS 版本 | 判断客户端的安全性配置 |
| **Random** | 32 字节随机数（4字节时间戳 + 28字节随机） | 参与会话密钥生成，无直接分析价值 |
| **Session ID** | 非空表示尝试会话恢复 | 判断是否为首次连接 |
| **Cipher Suites** | 客户端支持的所有加密套件列表 | 判断客户端加密能力，可检测弱加密套件 |
| **Compression** | 压缩算法（通常只有 null） | CRIME 攻击已使压缩变得危险 |
| **SNI (server_name)** | 客户端请求的目标域名 | 🎯 **最重要的分析字段！** 透露访问意图 |
| **supported_groups** | 支持的椭圆曲线 | 判断前向安全性能力 |
| **ALPN** | 应用层协议协商（h2/http1.1） | 判断是否使用 HTTP/2 |
| **key_share** | TLS 1.3 预共享密钥参数 | 用于 1-RTT 握手加速 |

> 🎯 **SNI 的重要性**：Server Name Indication (SNI) 是 Client Hello 中**唯一明示访问目标域名**的字段。在 TLS 1.2 中，即使后续通信加密，SNI 也是明文传输的。这使得网络管理员和安全设备可以在不解密流量的情况下实施域名级别的访问控制和审计。**但在 TLS 1.3 中引入了 ESNI/ECH（Encrypted Server Name Indication），使得即使 SNI 也可以被加密保护。**

#### 使用 Wireshark 提取 SNI 信息

```wireshark
# 显示包含 SNI 的 Client Hello 消息
tls.handshake.extensions_server_name

# 提取特定域名的流量
tls.handshake.extensions_server_name contains "example"

# 更精确的 SNI 过滤
tls.handshake.extensions_server_name == "www.example.com"

# 使用正则匹配
tls.handshake.extensions_server_name matches ".*\\.google\\.com"
```

#### ✅ 实验三检查点

- [ ] 能够在 Client Hello 中找到 SNI 字段并提取目标域名
- [ ] 能够列出客户端支持的加密套件列表
- [ ] 能够判断客户端是否支持 TLS 1.3
- [ ] 能够通过 ALPN 扩展判断 HTTP 协议版本

---

### 4.4 实验四：Server Hello 与证书交换分析

#### 实验目的

分析服务器的响应消息，理解加密参数协商结果和证书认证过程。

#### Server Hello 结构

```
TLSv1.2 Record Layer: Handshake Protocol: Server Hello
    Content Type: Handshake (22)
    Version: TLS 1.2 (0x0303)
    Length: 89
    Handshake Protocol: Server Hello
        Handshake Type: Server Hello (2)
        Length: 85
        Version: TLS 1.2 (0x0303)    ← 服务器选定的 TLS 版本
        Random: [32字节]
            GMT Unix Time: [Unix 时间戳]
            Random Bytes: [28字节随机数据]
        Session ID Length: 32
        Session ID: [32字节的会话标识符]
        Cipher Suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)  ← 🎯 选定的加密套件
        Compression Method: null (0)
        Extensions Length: 21
        Extension: renegotiation_info
        Extension: extended_master_secret
```

#### 证书消息分析

在 Wireshark 中，服务器证书以 X.509 格式传输，包含丰富的身份信息：

```wireshark
# 过滤证书消息
tls.handshake.type == 11

# 提取证书中的通用名称 (CN)
tls.handshake.certificate

# 在 Wireshark 中查看证书详情
# 展开: TLS → TLS Handshake → Certificate → Certificates → Certificate
# → signedCertificate → subject: rdnSequence
```

在 Wireshark 数据包详情面板中展开 Certificate 消息：

```
Handshake Protocol: Certificate
    Handshake Type: Certificate (11)
    Length: 4823
    Certificates Length: 4820
    Certificates (4820 bytes)
        Certificate Length: 1582
        Certificate: [证书DER编码数据] (id-at-commonName=*.example.com, ...)
            signedCertificate
                version: v3 (2)
                serialNumber: 0x0e:0x8d:0x37:...
                signature: sha256WithRSAEncryption
                issuer: rdnSequence
                    rdnSequence: 4 items
                        RDNSequence item: 1 item
                            RelativeDistinguishedName item
                                id-at-countryName: US
                        RDNSequence item: 1 item
                            RelativeDistinguishedName item
                                id-at-organizationName: DigiCert Inc
                        RDNSequence item: 1 item
                            RelativeDistinguishedName item
                                id-at-commonName: DigiCert TLS RSA SHA256 2020 CA1
                validity
                    notBefore: 2024-01-15 00:00:00 (UTC)
                    notAfter:  2025-02-14 23:59:59 (UTC)
                subject: rdnSequence
                    rdnSequence: 3 items
                        RDNSequence item
                            id-at-countryName: US
                        RDNSequence item
                            id-at-organizationName: Internet Corporation for Assigned...
                        RDNSequence item
                            id-at-commonName: www.example.com
                subjectPublicKeyInfo
                    algorithm: rsaEncryption
                    subjectPublicKey: [2048位RSA公钥...]
                extensions: 10 items
                    Extension: subjectAltName
                        DNS Name: www.example.com
                        DNS Name: example.com
                        DNS Name: *.example.org
```

#### 证书信息提取方法

在 Wireshark 中可以这样提取证书信息：

```wireshark
# 查看证书的颁发者组织
tls.handshake.certificate

# 查看证书主体通用名称
x509sat.commonName

# 过滤特定 CA 颁发的证书
x509sat.organizationName contains "DigiCert"

# 检查证书有效期
x509sat.uTF8String
```

#### 证书验证关键检查点

在分析 TLS 证书时，请关注以下关键字段：

| 检查项 | Wireshark 字段 | 说明 |
|:---|:---|:---|
| 📛 **CN 匹配** | `subject: commonName` | 检查是否与访问域名匹配 |
| 📛 **SAN 检查** | `subjectAltName: dNSName` | 现代浏览器优先检查 SAN |
| 📅 **有效期** | `notBefore / notAfter` | 确保证书未过期 |
| 🔐 **签名算法** | `signatureAlgorithm` | 应使用 SHA-256 或更强 |
| 🔑 **公钥算法** | `subjectPublicKeyInfo.algorithm` | RSA 2048+ 或 ECDSA 256+ |
| ⛓️ **证书链** | `issuer: commonName` | 验证信任链完整性 |

#### ✅ 实验四检查点

- [ ] 能够在 Server Hello 中找到服务器选定的加密套件
- [ ] 能够从 Certificate 消息中提取服务器的 CN 和 SAN
- [ ] 能够验证证书的有效期
- [ ] 能够识别证书的颁发机构 (CA)
- [ ] 能够区分自签名证书和 CA 签名证书

---

### 4.5 实验五：过滤加密 vs 非加密流量

#### 实验目的

掌握 Wireshark 中高级过滤技术，能够在混合流量中精确区分加密和非加密流量。

#### Display Filter 语法速查

```wireshark
# === 基础过滤 ===

# HTTP（非加密）流量
http
tcp.port == 80

# HTTPS（加密）流量
tls
ssl
tcp.port == 443

# === TLS 版本过滤 ===

# TLS 1.2 流量
tls.handshake.version == 0x0303
tls.record.version == 0x0303

# TLS 1.3 流量
tls.handshake.version == 0x0304

# === TLS 消息类型过滤 ===

# 所有握手消息
tls.handshake

# 加密应用数据
tls.record.content_type == 23

# 告警消息（如 Close Notify）
tls.record.content_type == 21

# === 基于 SNI 的域名过滤 ===

# 包含特定域名的 TLS 连接
tls.handshake.extensions_server_name contains "google"

# 精确匹配域名
tls.handshake.extensions_server_name == "www.example.com"

# 以 .com 结尾的域名
tls.handshake.extensions_server_name matches "\\.com$"

# === 加密套件过滤 ===

# 使用特定加密套件的连接
tls.handshake.ciphersuite == 0xc02f  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

# 包含弱加密套件的 Client Hello（需检查列表）
tls.handshake.ciphersuites

# === 证书过滤 ===

# 包含特定 CA 签发的证书
x509sat.organizationName contains "Let's Encrypt"

# 证书即将过期
x509af.not_after < "2025-01-01"

# 自签名证书
x509sat.commonName == x509af.issuer.commonName

# === 混合条件过滤 ===

# HTTPS 流量但排除特定域名
tls and not (tls.handshake.extensions_server_name contains "google")

# 使用 TLS 1.2 且加密套件为 ECDHE 的流量
tls.handshake.version == 0x0303 and tls.handshake.ciphersuite in {0xc02f 0xc030 0xc02b 0xc02c}

# 查看加密 vs 非加密流量的分布
http or tls

# === 排除特定流量 ===

# 排除 OCSP 查询流量
tls and not tls.handshake.type == 1
# (OCSP 查询通常在单独连接中发送 Client Hello)

# 只看完成的 TLS 握手（过滤 Session Ticket 和 Alert）
tls.handshake.type in {1 2 11 12 14 15 16 20}
```

#### 实战过滤场景

**场景 1：识别网络中的 HTTPS 用户行为**

```wireshark
# 提取所有访问过的域名 (SNI 去重)
# 在 Wireshark 菜单: Statistics → Endpoints → 选择 TCP 标签 → 勾选 "Limit to display filter"

# 使用 tshark 命令行提取（更加高效）
tshark -r capture.pcapng -Y "tls.handshake.extensions_server_name" \
  -T fields -e tls.handshake.extensions_server_name | sort | uniq -c | sort -rn
```

等效的 Wireshark 操作：
```wireshark
# 查看访问域名统计
# 菜单: Statistics → HTTP → Requests (注意：HTTPS 内容加密，看不到路径)
# 替代方案: 使用 Statistics → Protocol Hierarchy 查看协议分布
```

**场景 2：检测潜在的恶意 HTTPS 流量**

```wireshark
# 检测使用自签名证书的连接
x509sat.commonName == x509af.issuer.commonName

# 检测短生命周期的证书
x509af.not_before and x509af.not_after  # 检查有效期区间

# 检测不常见的 SNI 域名模式
tls.handshake.extensions_server_name matches "^[a-z0-9]{20,}\\."

# 检测到已知恶意域名的 HTTPS 连接
tls.handshake.extensions_server_name contains "malicious-domain"
```

**场景 3：审计加密配置合规性**

```wireshark
# 检测使用过时的 TLS 版本 (低于 1.2)
tls.handshake.version < 0x0303

# 检测使用 RSA 密钥交换（非前向安全）
tls.handshake.ciphersuite in {0x0035 0x002f 0x0005 0x0004 0x000a}
# 上述 hex 对应 TLS_RSA_WITH_AES_* 系列加密套件

# 检测使用 MD5 或 SHA-1 签名的证书
ssl.handshake.certificate
# 展开证书后检查 signature 字段
```

#### ✅ 实验五检查点

- [ ] 能够用一条过滤语句同时显示 HTTP 和 HTTPS 流量
- [ ] 能够按 TLS 版本分类过滤流量
- [ ] 能够通过 SNI 过滤特定域名的加密连接
- [ ] 能够检测使用不安全加密配置的连接
- [ ] 能够使用 tshark 命令行工具批量分析抓包文件

---

### 4.6 实验六：使用 SSLKEYLOGFILE 解密 TLS 流量

#### 实验目的

掌握 SSLKEYLOGFILE 技术，在 Wireshark 中解密 TLS 流量进行深度分析。

#### 原理解析

SSLKEYLOGFILE 是浏览器和应用程序支持的一项调试功能。当设置了 `SSLKEYLOGFILE` 环境变量后，支持的应用程序会将每次 TLS 连接的会话密钥写入指定的文本文件。Wireshark 读取这些密钥后，就能解密对应的 TLS 流量。

```
原理流程:
  ┌─────────┐                          ┌──────────┐
  │ 浏览器   │  ── TLS 握手 ──────────▶  │ Web 服务器│
  └────┬────┘                          └──────────┘
       │
       │ (写入 TLS 会话密钥)
       ▼
  ┌─────────────────┐
  │ SSLKEYLOGFILE   │  ← 文本文件，每行一个密钥
  │ (keylog.txt)    │
  └────────┬────────┘
           │
           │ (Wireshark 读取密钥)
           ▼
  ┌─────────────────┐
  │   Wireshark     │  → 解密后的 HTTP 流量可见！
  └─────────────────┘
```

#### 步骤 1：配置环境变量

**Windows 系统**：

```powershell
# 方法一：PowerShell 临时设置
$env:SSLKEYLOGFILE = "C:\Users\$env:USERNAME\Desktop\tls-keys.log"

# 方法二：系统环境变量（永久设置）
# 系统属性 → 环境变量 → 新建系统变量
# 变量名: SSLKEYLOGFILE
# 变量值: C:\Users\你的用户名\Desktop\tls-keys.log

# 方法三：CMD 命令
set SSLKEYLOGFILE=C:\Users\%USERNAME%\Desktop\tls-keys.log
```

**macOS / Linux 系统**：

```bash
# 临时设置
export SSLKEYLOGFILE="$HOME/Desktop/tls-keys.log"

# 永久设置（添加到 ~/.bashrc 或 ~/.zshrc）
echo 'export SSLKEYLOGFILE="$HOME/Desktop/tls-keys.log"' >> ~/.bashrc
source ~/.bashrc
```

#### 步骤 2：重启浏览器并验证

设置环境变量后，**必须完全关闭并重新启动浏览器**，新启动的浏览器才会读取环境变量并写入密钥。

**验证密钥文件是否生成**：

```bash
# 访问任意 HTTPS 站点后检查密钥文件
# Windows:
type C:\Users\%USERNAME%\Desktop\tls-keys.log

# macOS/Linux:
cat ~/Desktop/tls-keys.log
```

正常的密钥文件内容示例如下：

```
# SSL/TLS secrets log file, generated by NSS
CLIENT_RANDOM 5c5a...  (16进制密钥材料)
CLIENT_RANDOM a3f2...  (16进制密钥材料)
CLIENT_HANDSHAKE_TRAFFIC_SECRET abc123... (TLS 1.3)
SERVER_HANDSHAKE_TRAFFIC_SECRET def456... (TLS 1.3)
CLIENT_TRAFFIC_SECRET_0 ghi789...         (TLS 1.3)
SERVER_TRAFFIC_SECRET_0 jkl012...         (TLS 1.3)
```

**行格式说明**：
- `CLIENT_RANDOM <client_random_hex> <master_secret_hex>` — TLS 1.2 及之前版本
- `CLIENT_HANDSHAKE_TRAFFIC_SECRET <client_random_hex> <secret_hex>` — TLS 1.3
- `SERVER_HANDSHAKE_TRAFFIC_SECRET <client_random_hex> <secret_hex>` — TLS 1.3

#### 步骤 3：在 Wireshark 中配置密钥文件

1. 打开 Wireshark
2. 菜单栏：**Edit → Preferences** (或按 `Ctrl+Shift+P`)
3. 左侧导航：**Protocols → TLS**
4. 在右侧找到 **"(Pre)-Master-Secret log filename"**
5. 点击 **Browse**，选择你的 `tls-keys.log` 文件
6. 点击 **OK** 保存设置

```
┌──────────────────────────────────────────────────┐
│  Wireshark Preferences → Protocols → TLS          │
├──────────────────────────────────────────────────┤
│                                                    │
│  ☑ Reassemble TLS records spanning multiple       │
│    TCP segments                                    │
│                                                    │
│  ☑ Reassemble TLS Application Data spanning       │
│    multiple TLS records                            │
│                                                    │
│  (Pre)-Master-Secret log filename                  │
│  ┌──────────────────────────────────────┐         │
│  │ C:\Users\xxx\Desktop\tls-keys.log    │ Browse  │
│  └──────────────────────────────────────┘         │
│                                                    │
│  ☑ Enable decryption for all TLS ports            │
│                                                    │
└──────────────────────────────────────────────────┘
```

> ⚠️ **重要提示**：如果密钥文件是在开始抓包之后才生成的（比如浏览器在抓包开始后才启动），Wireshark 会自动加载该文件。但如果密钥是在抓包过程中动态添加的，可能需要 **重新加载** 抓包文件（`Ctrl+R`）才能使解密生效。

#### 步骤 4：重新抓包并验证解密

1. 确保浏览器已将密钥写入 `tls-keys.log`
2. 在 Wireshark 中开始新的抓包
3. 访问 `https://httpbin.org/get` 或任意 HTTPS 站点
4. 停止抓包，查看数据包列表

**解密成功的标志**：
- 协议列出现 "HTTP" 或 "HTTP/2"（而非只有 "TLS"）
- 展开数据包后能在解密层看到明文的 HTTP 请求和响应
- "Follow → TLS Stream" 显示明文内容

解密后可以看到的 HTTP 信息：

```
应用数据解密后：
  HTTP/2 Stream: HEADERS
      :method: GET
      :path: /get
      :authority: httpbin.org
      :scheme: https
      User-Agent: Mozilla/5.0 ...
      Accept: text/html,application/xhtml+xml,...
      Accept-Language: zh-CN,zh;q=0.9,en;q=0.8
      ...
  HTTP/2 Stream: DATA
      Response Body (JSON)
  HTTP/2 Stream: HEADERS
      :status: 200
      Content-Type: application/json
      ...
```

#### 步骤 5：使用 tshark 批量解密分析

```bash
# 使用 tshark 解密并导出 HTTP 请求
tshark -r capture.pcapng \
  -o tls.keylog_file:tls-keys.log \
  -Y "http.request" \
  -T fields \
  -e frame.time \
  -e ip.src \
  -e tls.handshake.extensions_server_name \
  -e http.request.method \
  -e http.request.uri \
  -e http.host

# 导出解密后的完整请求
tshark -r capture.pcapng \
  -o tls.keylog_file:tls-keys.log \
  -Y "http" \
  -w decrypted.pcapng
```

#### SSLKEYLOGFILE 支持的应用程序

| 应用程序 | 支持状态 | 备注 |
|:---|:---|:---|
| 🌐 **Firefox** | ✅ 原生支持 | 使用 NSS 库，最稳定 |
| 🌐 **Chrome/Chromium** | ✅ 原生支持 | 使用 BoringSSL |
| 🌐 **Edge** | ✅ 原生支持 | 基于 Chromium |
| 🌐 **Safari** | ⚠️ 部分支持 | 可能需要额外配置 |
| 📡 **curl** | ✅ 支持 | 编译时需要 SSLKEYLOGFILE 支持 |
| 🐍 **Python requests** | ✅ 支持 | 需设置环境变量 |
| 🟢 **Node.js** | ✅ 支持 | 通过 `--tls-keylog` 参数 |
| 🔧 **OpenSSL 应用** | ✅ 支持 | `SSL_CTX_set_keylog_callback` |

#### ⚠️ 安全警告

> 🛑 **风险提示**：SSLKEYLOGFILE 会记录所有 TLS 会话密钥，任何人获取该文件都可以解密你的加密流量。请务必：
> - ✅ 实验完成后删除密钥文件
> - ✅ 不要在共享环境中启用此功能
> - ✅ 实验后取消环境变量设置
> - ✅ 不要将密钥文件上传到公共网络

#### ✅ 实验六检查点

- [ ] 能够正确设置 SSLKEYLOGFILE 环境变量
- [ ] 验证密钥文件正常生成
- [ ] 在 Wireshark 中配置密钥文件路径
- [ ] 成功解密 TLS 流量并查看明文 HTTP 请求/响应
- [ ] 能够使用 tshark 批量解密分析
- [ ] 实验结束后清理密钥文件和环境变量

---

## 5. 解题技巧

### 5.1 CTF / 安全分析场景中的加密流量分析技巧

| 场景 | 技巧 | 关键过滤条件 |
|:---|:---|:---|
| 🔍 **快速定位异常 TLS 连接** | 检查不常见的加密套件 | `tls.handshake.ciphersuite` |
| 🔍 **识别可疑域名** | 提取所有 SNI 并分析域名模式 | `tls.handshake.extensions_server_name` |
| 🔍 **检测证书异常** | 检查自签名证书、过期证书 | `x509sat.commonName == x509af.issuer.commonName` |
| 🔍 **发现 TLS 降级攻击** | 检查 Server Hello 版本低于 Client Hello | 对比两个方向的 `tls.handshake.version` |
| 🔍 **追踪 C2 通信** | 分析连接频率和 Beacon 模式 | 配合 I/O Graph 时间序列分析 |
| 🔍 **提取加密文件** | 过滤特定 Content Type | `tls.record.content_type == 23` |
| 🔍 **JARM/JA3 指纹** | 使用工具计算 TLS 指纹 | tshark + 外部脚本 |

### 5.2 Wireshark 效率技巧

**技巧 1：使用 Conversation Filter 快速隔离会话**

在任意数据包上右键 → **Conversation Filter** → **TLS**，可以自动生成该 TLS 会话的完整过滤条件。

**技巧 2：使用列显示增强分析**

在 Wireshark 中添加自定义列：
- 右键列标题 → **Column Preferences**
- 添加 **TLS SNI** 列：类型 `Custom`，字段 `tls.handshake.extensions_server_name`
- 添加 **TLS Version** 列：类型 `Custom`，字段 `tls.handshake.version`

**技巧 3：使用着色规则高亮关键流量**

```
View → Coloring Rules → 新建规则：

规则名称: "Weak TLS Cipher"
过滤条件: tls.handshake.ciphersuite in {0x0005 0x0004 0x000a}
背景色: 红色
前景色: 白色

规则名称: "TLS 1.0 or 1.1"
过滤条件: tls.handshake.version == 0x0301 or tls.handshake.version == 0x0302
背景色: 黄色
```

**技巧 4：利用 Profile 快速切换工作环境**

```
Edit → Configuration Profiles → 新建 Profile "TLS Analysis"

在 TLS Analysis Profile 中：
- 默认 Display Filter: tls
- 自定义列: TLS Version, SNI, Cipher Suite
- 着色规则: 按 TLS 版本分级着色
```

**技巧 5：使用 Statistics 菜单批量提取信息**

```
Statistics → Protocol Hierarchy → 查看 TLS 占比

Statistics → Conversations → TCP 标签 → 查看加密连接统计

Statistics → Endpoints → 查看 TLS 通信端点
```

### 5.3 命令行高效分析（tshark）

```bash
# 统计所有 SNI 域名的访问次数
tshark -r capture.pcapng -Y "tls.handshake.extensions_server_name" \
  -T fields -e tls.handshake.extensions_server_name \
  | sort | uniq -c | sort -rn | head -20

# 统计使用的 TLS 版本分布
tshark -r capture.pcapng -Y "tls.handshake.type == 2" \
  -T fields -e tls.handshake.version | sort | uniq -c

# 统计加密套件使用情况
tshark -r capture.pcapng -Y "tls.handshake.type == 2" \
  -T fields -e tls.handshake.ciphersuite | sort | uniq -c | sort -rn

# 导出所有证书信息
tshark -r capture.pcapng -Y "tls.handshake.type == 11" \
  -T fields -e x509sat.commonName -e x509sat.organizationName \
  -e x509af.not_before -e x509af.not_after

# 检测 TLS 不安全的版本
tshark -r capture.pcapng -Y "tls.handshake.version <= 0x0303" \
  -T fields -e frame.number -e ip.src -e ip.dst \
  -e tls.handshake.extensions_server_name -e tls.handshake.version
```

---

## 6. 防御措施

### 6.1 作为网络管理员：保护加密流量安全

#### 服务器端安全加固

```
┌─────────────────────────────────────────────────────────┐
│                TLS 服务器安全加固清单                       │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  ☑ 仅启用 TLS 1.2 和 TLS 1.3                             │
│  ☑ 禁用所有基于 RSA 的密钥交换（使用 ECDHE）               │
│  ☑ 仅使用 AEAD 加密套件（AES-GCM、ChaCha20-Poly1305）      │
│  ☑ 启用 HSTS (HTTP Strict Transport Security)           │
│  ☑ 配置正确的证书链（不含过期中间证书）                     │
│  ☑ 定期检查证书有效期                                     │
│  ☑ 启用 OCSP Stapling 优化证书吊销检查                    │
│  ☑ 禁用 TLS 压缩（防止 CRIME 攻击）                       │
│  ☑ 配置安全的 DH 参数（≥ 2048 位）                        │
│  ☑ 定期使用 SSL Labs 进行安全评估                          │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

#### Apache SSL 配置示例

```apache
# /etc/apache2/sites-available/example-ssl.conf

<VirtualHost *:443>
    ServerName www.example.com

    SSLEngine on
    SSLCertificateFile      /etc/ssl/certs/example.crt
    SSLCertificateKeyFile   /etc/ssl/private/example.key
    SSLCertificateChainFile /etc/ssl/certs/chain.crt

    # 仅允许安全协议
    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1

    # 推荐的安全加密套件顺序
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305

    # 优先服务器加密套件顺序
    SSLHonorCipherOrder on

    # 启用 HSTS（有效期一年，包含子域名）
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"

    # 禁用 TLS 会话票据（可选，增强前向安全性）
    SSLSessionTickets off
</VirtualHost>
```

#### Nginx SSL 配置示例

```nginx
# /etc/nginx/sites-available/example

server {
    listen 443 ssl http2;
    server_name www.example.com;

    ssl_certificate     /etc/ssl/certs/example.crt;
    ssl_certificate_key /etc/ssl/private/example.key;

    # 仅支持 TLS 1.2 和 1.3
    ssl_protocols TLSv1.2 TLSv1.3;

    # 推荐安全加密套件
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;

    # 禁用不安全的加密套件
    ssl_prefer_server_ciphers on;

    # 安全参数
    ssl_session_timeout 1d;
    ssl_session_cache shared:SSL:50m;
    ssl_session_tickets off;

    # DH 参数
    ssl_dhparam /etc/ssl/certs/dhparam.pem;

    # HSTS
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;

    # OCSP Stapling
    ssl_stapling on;
    ssl_stapling_verify on;
    ssl_trusted_certificate /etc/ssl/certs/chain.crt;
}
```

### 6.2 作为安全分析师：检测加密流量中的威胁

#### 加密流量威胁检测矩阵

| 威胁类型 | 检测方法 | Wireshark 过滤条件 |
|:---|:---|:---|
| **TLS 降级攻击** | 比较 Client/Server 版本 | 手动对比版本字段 |
| **弱加密套件** | 检查协商的 Cipher Suite | `tls.handshake.ciphersuite` |
| **自签名证书** | 比较 CN 和 Issuer CN | `x509sat.commonName == x509af.issuer.commonName` |
| **证书过期** | 检查 notAfter | `x509af.not_after < current_date` |
| **域名不匹配** | 比较 SNI 和证书 SAN | 手动对比 |
| **异常 SNI 模式** | 分析 SNI 域名合法性 | `tls.handshake.extensions_server_name` |
| **加密 C2 通信** | Beacon 频率分析 | 配合 I/O Graph |
| **数据外泄** | 分析连接持续时间、数据量 | 配合 Statistics |
| **TLS 指纹异常** | JA3/JA4+ 指纹匹配 | 需要外部工具 |
| **证书透明度异常** | 检查 SCT 时间戳 | TLS 扩展字段分析 |

#### 使用 JA3/JA4 指纹进行威胁狩猎

```bash
# 使用 ja3 工具计算 Client Hello 的 JA3 指纹
# 安装: pip install ja3
ja3 capture.pcapng

# 输出格式:
# [目的IP]:[目的端口], JA3_Hash, SNI
# 192.168.1.100:443, 6734f37431670b3ab4292b8f60f29984, www.example.com
```

JA3 指纹的价值在于：不同类型的客户端（浏览器版本、恶意软件）会产生不同的 JA3 指纹，这可以用于：
- 识别网络中使用的浏览器类型和版本
- 检测伪装成合法浏览器的恶意软件
- 追踪不同类型的 TLS 客户端行为

### 6.3 作为终端用户：保护个人网络安全

```
┌─────────────────────────────────────────────────────────┐
│            个人用户 TLS 安全防护建议                        │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  🔒 保持浏览器为最新版本                                   │
│  🔒 注意地址栏的锁形图标（但不要完全依赖它）                 │
│  🔒 检查证书详细信息（点击锁图标查看）                       │
│  🔒 警惕证书警告，不要忽略浏览器安全提示                     │
│  🔒 使用 HTTPS Everywhere 或类似扩展（现代浏览器已内置）     │
│  🔒 避免在公共 Wi-Fi 上访问敏感网站                         │
│  🔒 使用 VPN 提供额外一层加密保护                           │
│  🔒 定期清空浏览器 SSL 状态缓存                             │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

---

## 7. 课后练习

### 基础练习

#### 练习 7-1：HTTPS 流量过滤 (初级)

**任务描述**：给定一个包含 HTTP 和 HTTPS 混合流量的抓包文件 `mixed-web.pcapng`。

1. 写出过滤条件，**仅显示 HTTPS 流量**
2. 写出过滤条件，**仅显示 HTTP 流量**
3. 写出过滤条件，**同时显示两种流量**
4. 统计 HTTPS 和 HTTP 的会话数量

<details>
<summary>💡 参考答案</summary>

```wireshark
# 1. 仅显示 HTTPS 流量
tls
# 或者
tcp.port == 443

# 2. 仅显示 HTTP 流量
http
# 或者
tcp.port == 80

# 3. 同时显示两种流量
http or tls

# 4. 统计会话数量
# Statistics → Conversations → TCP → 查看 80 和 443 端口行数
```
</details>

#### 练习 7-2：SNI 域名提取 (初级)

**任务描述**：使用 Wireshark 过滤条件，从抓包中提取所有访问过的域名。

1. 写出显示所有 Client Hello 消息的过滤条件
2. 写出提取 SNI 包含 `google` 的所有连接
3. 写出精确匹配域名 `www.example.com` 的过滤条件

<details>
<summary>💡 参考答案</summary>

```wireshark
# 1. 所有 Client Hello
tls.handshake.type == 1

# 2. SNI 包含 google
tls.handshake.extensions_server_name contains "google"

# 3. 精确匹配域名
tls.handshake.extensions_server_name == "www.example.com"
```
</details>

#### 练习 7-3：TLS 握手过程分析 (中级)

**任务描述**：捕获一次访问 `https://www.example.com` 的完整过程，分析握手阶段。

1. 识别 Client Hello 包编号和 Server Hello 包编号
2. 记录客户端发送了几个加密套件
3. 记录服务器最终选择了哪个加密套件
4. 计算握手总耗时
5. 判断使用的 TLS 版本
6. 提取证书的 CN 和组织信息

<details>
<summary>💡 参考答案</summary>

```
分析步骤：
1. 使用过滤条件: tls.handshake.type in {1 2}
   记录 Client Hello 和 Server Hello 的数据包编号

2. 展开 Client Hello → Handshake Protocol → Cipher Suites
   数一下列表项目数量

3. 展开 Server Hello → Handshake Protocol → Cipher Suite
   记录选定的加密套件编号

4. 握手耗时 = Server Finished 时间 - Client Hello 时间
   在 Wireshark 左下角状态栏查看或手动相减

5. 查看 Server Hello 中的 Version 字段

6. 查看 Certificate 消息 → Certificates → Certificate
   → signedCertificate → subject → rdnSequence → commonName
   以及 issuer → rdnSequence → organizationName
```
</details>

### 进阶练习

#### 练习 7-4：SSLKEYLOGFILE 解密实战 (中级)

**任务描述**：配置 SSLKEYLOGFILE，解密并分析加密流量。

1. 设置 SSLKEYLOGFILE 环境变量
2. 重启浏览器，访问 `https://httpbin.org/post`
3. 同步抓包
4. 在 Wireshark 中解密流量
5. 查看解密后的 HTTP POST 请求体和 JSON 响应

<details>
<summary>💡 操作指南</summary>

```bash
# 1. 设置环境变量
export SSLKEYLOGFILE="$HOME/Desktop/tls-keys.log"

# 2. 重启浏览器
# 完全关闭浏览器后重新打开

# 3. 验证密钥生成
cat ~/Desktop/tls-keys.log | wc -l
# 应看到非零行数

# 4. Wireshark → Preferences → Protocols → TLS
# 配置 Pre-Master-Secret log filename 路径

# 5. 抓包并访问 https://httpbin.org/post
# 解密后，使用 Follow → HTTP Stream 查看明文
```
</details>

#### 练习 7-5：加密流量安全审计 (高级)

**任务描述**：对一段企业网络流量进行 TLS 安全配置审计。

1. 列出所有使用 TLS 1.0 或 TLS 1.1 的连接
2. 列出所有使用 RSA 密钥交换（非前向安全）的连接
3. 检测是否存在自签名证书
4. 统计各加密套件使用频率

<details>
<summary>💡 参考答案</summary>

```wireshark
# 1. 过时的 TLS 版本
tls.handshake.version == 0x0301 or tls.handshake.version == 0x0302

# 2. RSA 密钥交换（非前向安全）- 检查加密套件
# 常见的 RSA 密钥交换套件代码:
# 0x0035 TLS_RSA_WITH_AES_256_CBC_SHA
# 0x002f TLS_RSA_WITH_AES_128_CBC_SHA
# 0x0005 TLS_RSA_WITH_RC4_128_SHA
# 0x000a TLS_RSA_WITH_3DES_EDE_CBC_SHA
tls.handshake.ciphersuite in {0x0035 0x002f 0x0005 0x0004 0x000a 0x009d 0x009c 0x003d 0x003c}

# 3. 自签名证书检测
x509sat.commonName == x509af.issuer.commonName

# 4. 统计加密套件使用
# 命令行方法:
tshark -r capture.pcapng -Y "tls.handshake.type == 2" \
  -T fields -e tls.handshake.ciphersuite | sort | uniq -c | sort -rn
```
</details>

#### 练习 7-6：CTF 挑战——加密流量中的信息提取 (高级)

**任务描述**：一个 CTF 场景中，攻击者通过 HTTPS 发送了敏感信息。你需要分析一个抓包文件：

1. 识别所有唯一访问的域名
2. 检测是否存在可疑的证书（自签名、过期）
3. 如提供 SSLKEYLOGFILE，解密流量并提取文件传输内容
4. 分析流量中的异常模式（异常端口、心跳信号、数据大小异常）

---

## 8. 常见问题 FAQ

### Q1: 为什么我的 Wireshark 看不到 TLS 协议层，只显示 TCP？

**A**: 可能有以下原因：
1. **端口不是 443**：Wireshark 默认只在 443 端口启用 TLS 解析。如果 HTTPS 使用了非标准端口，需要手动指定：右键数据包 → **Decode As** → 选择 TLS。
2. **Wireshark 版本过旧**：确保使用 4.0 及以上版本。
3. **解密失败导致无法识别**：如果数据看起来不像有效的 TLS 记录，Wireshark 可能不会标记为 TLS。

### Q2: SSLKEYLOGFILE 生成的密钥文件是空的怎么办？

**A**: 
1. 确保设置环境变量后**完全关闭并重新启动**了浏览器（检查任务管理器中是否还有残留进程）。
2. 某些浏览器（如 Firefox）可能需要通过 `about:config` 确认 `security.ssl.enable_ocsp_stapling` 等设置正常。
3. 检查文件路径是否有写入权限。
4. 尝试在终端中先启动浏览器：`SSLKEYLOGFILE=/path/to/log firefox`。

### Q3: 解密后仍然看不到明文 HTTP 内容怎么办？

**A**:
1. 检查密钥文件路径是否正确配置。
2. 尝试 **Reload** 抓包文件（`Ctrl+R`）。
3. 确认流量使用的是标准 TLS 加密（某些自定义加密协议即使有密钥也无法解密）。
4. TLS 1.3 中的 0-RTT 数据需要特定的密钥标签。
5. 确保密钥文件中包含了对应 Client Random 的条目——密钥必须在流量捕获时生成。

### Q4: 如何在不解密的情况下分析加密流量？

**A**: 不解密时可分析的维度包括：
- **元数据分析**：SNI 域名、TLS 版本、加密套件、证书信息
- **流量模式分析**：连接频率、数据包大小分布、时间间隔
- **行为分析**：请求-响应时序、会话持续时间
- **JA3/JA4 指纹**：识别客户端类型和异常行为
- **DNS 关联**：将 DNS 查询与 TLS 连接关联分析

### Q5: Client Hello 中的 SNI 是什么？为什么它这么重要？

**A**: **SNI (Server Name Indication)** 是 TLS 扩展，允许客户端在握手阶段告知服务器它要访问的域名。它的重要性体现在：
- 同一 IP 地址上托管多个 HTTPS 网站时，服务器通过 SNI 选择正确的证书
- 对网络分析来说，SNI 是**明文传输的**（TLS 1.2），可以直接看到访问意图
- 在 TLS 1.3 中引入 **ESNI/ECH (Encrypted Client Hello)** 来解决 SNI 泄露问题

### Q6: 如何区分 TLS 1.2 和 TLS 1.3 的握手？

**A**: 关键区别：
| 特征 | TLS 1.2 | TLS 1.3 |
|:---|:---|:---|
| Version 字段 | 0x0303 | 0x0304 |
| Certificate 可见性 | 明文 | 加密（显示为 Application Data） |
| Server Hello Done | 显式消息 | 不存在 |
| 握手往返次数 | 2-RTT | 1-RTT (首次), 0-RTT (恢复) |
| Change Cipher Spec | 在 Finished 之前 | 在 Server Hello 之后立即发送 |

### Q7: Wireshark 中如何批量导出 HTTPS 访问记录？

**A**: 使用 tshark 命令行工具：

```bash
# 导出所有 HTTPS 连接记录（时间、源IP、域名、TLS版本、加密套件）
tshark -r capture.pcapng \
  -Y "tls.handshake.type == 2" \
  -T fields \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e tls.handshake.extensions_server_name \
  -e tls.handshake.version \
  -e tls.handshake.ciphersuite \
  -E header=y \
  -E separator=, \
  > https_connections.csv
```

### Q8: 加密流量分析在安全领域有哪些实际应用？

**A**: 
- **威胁检测**：识别恶意软件 C2 通信中的 TLS 异常模式
- **数据泄露防护**：检测大量加密数据流出
- **合规审计**：验证 TLS 配置是否符合安全标准
- **网络取证**：分析加密会话的元数据建立攻击时间线
- **入侵检测**：结合 JA3/JA4 指纹检测恶意 TLS 客户端
- **Shadow IT 发现**：通过 SNI 识别未经批准的云服务使用

---

## 9. 总结与检查清单

### 本章核心知识回顾

```
┌─────────────────────────────────────────────────────────┐
│              第08章 核心知识体系                           │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  📚 理论知识                                              │
│  ├── TLS/SSL 协议演进：SSL 3.0 → TLS 1.0 → TLS 1.2 → 1.3 │
│  ├── TLS 握手过程：Client Hello → 密钥协商 → 加密通信      │
│  ├── HTTPS 原理：HTTP + TLS = 机密性 + 完整性 + 认证性    │
│  ├── 对称加密 vs 非对称加密：各自用途和特点                 │
│  └── SNI/ESNI：域名指示及其安全演进                         │
│                                                         │
│  🔧 实践技能                                              │
│  ├── TLS 流量识别：端口、协议标记、数据结构                │
│  ├── Display Filter：tls / tls.handshake / SNI / cert    │
│  ├── 握手分析：Client Hello / Server Hello / Certificate │
│  ├── 过滤加密 vs 非加密：组合条件的灵活运用                 │
│  └── SSLKEYLOGFILE 解密：配置 → 验证 → 分析完整流程        │
│                                                         │
│  🛡️ 安全应用                                              │
│  ├── 服务器安全加固：TLS 配置最佳实践                        │
│  ├── 威胁检测：证书异常 / 弱加密 / 降级攻击检测             │
│  └── JA3/JA4 指纹：客户端行为追踪与威胁狩猎                  │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

### 知识掌握检查清单

请逐项检查你的掌握情况：

#### 理论知识（评分 1-5）

| # | 检查项 | 自评 |
|:---|:---|:---:|
| 1 | 能够解释 HTTP 和 HTTPS 的核心区别 | /5 |
| 2 | 能够正确叙述 TLS 1.2 握手过程的每一步 | /5 |
| 3 | 能够比较 TLS 1.2 和 TLS 1.3 握手差异 | /5 |
| 4 | 理解对称加密和非对称加密在 TLS 中的作用 | /5 |
| 5 | 能够解析加密套件名称各部分的含义 | /5 |
| 6 | 理解 SNI 的工作原理和重要性 | /5 |
| 7 | 理解证书在 TLS 中的认证作用 | /5 |
| 8 | 理解 SSLKEYLOGFILE 的解密原理 | /5 |

#### 实践技能（是/否）

| # | 检查项 | 完成 |
|:---|:---|:---:|
| 1 | 在 Wireshark 中正确过滤 TLS 流量 (`tls`, `tls.handshake`) | ☐ |
| 2 | 通过 SNI 过滤特定域名的加密连接 | ☐ |
| 3 | 在 Client Hello 中找到并提取 SNI 字段 | ☐ |
| 4 | 在 Server Hello 中找到选定的加密套件 | ☐ |
| 5 | 从 Certificate 消息中提取证书持有者信息 | ☐ |
| 6 | 比较 HTTP 和 HTTPS 流量的显示差异 | ☐ |
| 7 | 正确设置 SSLKEYLOGFILE 环境变量 | ☐ |
| 8 | 配置 Wireshark 读取 TLS 密钥文件 | ☐ |
| 9 | 成功解密并查看 HTTPS 通信明文 | ☐ |
| 10 | 使用 tshark 批量分析 TLS 流量 | ☐ |
| 11 | 通过证书字段检测自签名证书 | ☐ |
| 12 | 识别使用不安全 TLS 版本或弱加密套件的连接 | ☐ |

### 下一步学习建议

完成本章学习后，建议按以下路径继续深入：

```
第08章: 过滤加密的 Web 流量
    │
    ├── 📖 纵向深入
    │   ├── TLS 1.3 深度分析（0-RTT、ECH/ESNI）
    │   ├── mTLS（双向 TLS 认证）流量分析
    │   ├── QUIC/HTTP3 协议分析
    │   └── 中间件代理（代理解密）技术分析
    │
    ├── 🛡️ 安全方向
    │   ├── TLS 协议攻击分析（BEAST、CRIME、POODLE、Heartbleed）
    │   ├── JA3/JA4 指纹威胁狩猎实战
    │   ├── 加密恶意流量检测
    │   └── 企业 TLS 安全审计
    │
    └── 🔧 工具方向
        ├── Zeek (Bro) 加密流量分析
        ├── Suricata TLS 检测规则编写
        ├── mitmproxy 流量拦截分析
        └── Wireshark Lua 插件开发（自定义 TLS 分析）
```

---

### 延伸阅读与参考资源

| 资源 | 类型 | 链接 |
|:---|:---|:---|
| **RFC 8446: TLS 1.3** | 标准文档 | IETF 官方规范 |
| **RFC 5246: TLS 1.2** | 标准文档 | IETF 官方规范 |
| **Mozilla SSL Configuration Generator** | 在线工具 | 生成安全的服务器配置 |
| **SSL Labs Server Test** | 在线工具 | 评估服务器 TLS 配置 |
| **Wireshark TLS 官方文档** | 参考文档 | Wireshark Wiki - TLS |
| **The Illustrated TLS Connection** | 教程 | 每字节详解 TLS 1.2/1.3 |
| **JA3/Salesforce** | 开源工具 | TLS 客户端指纹计算 |
| **Cloudflare Blog: TLS** | 技术博客 | TLS 1.3、ESNI、QUIC 等 |

---

> 📝 **学习笔记区**（留白用于记录个人心得）
>
> &nbsp;
>
> &nbsp;
>
> &nbsp;
>
> ---
>
> *本章编写：Wireshark 网络分析入门指南课程组*
>
> *最后更新：2025年6月*
>
> *版本：v1.0*
