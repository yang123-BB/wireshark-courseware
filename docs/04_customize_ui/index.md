# 第 02 章：探索和自定义 Wireshark 界面 :rocket:

> **难度等级**：:green_circle: 入门  
> **预计学习时长**：3 ～ 4 小时  
> **前置知识**：Wireshark 安装完成（参考第 01 章）  
> **适用版本**：Wireshark 4.0+

---

## :dart: 一、学习目标

完成本章学习后，你将能够：

| 序号 | 能力目标 | 验收标准 |
|:---:|---|:---|
| 1 | 识别 Wireshark 主界面的六大功能区域 | 能在一张截图上一一标注各区域名称与作用 |
| 2 | 自定义工具栏布局 | 能根据工作实际需要添加/隐藏/重排工具栏按钮 |
| 3 | 切换和管理时间显示格式 | 能解释 6 种时间格式的含义，并根据分析场景选择合适格式 |
| 4 | 创建和应用着色规则（Coloring Rules） | 能独立编写至少 3 条自定义过滤着色规则，并能导入/导出规则集 |
| 5 | 使用配置 Profile 管理多套分析环境 | 能创建、切换、导出和删除 Profile |
| 6 | 掌握常用快捷键 | 能在 3 秒内完成"抓包→暂停→过滤→跟随流"的快捷键连招 |

---

## :books: 二、背景知识

### 2.1 为什么要深入理解 Wireshark 界面？

Wireshark 是一款功能极其强大的网络协议分析器，但它默认展现在你面前的界面只是"冰山一角"。对于初学者而言，面对密密麻麻的数据包列表、层层嵌套的协议树和十六进制字节流，很容易产生"密集恐惧症"。然而，一旦你理解了界面每一块区域的"设计意图"并掌握了自定义方法，Wireshark 就会从"看不懂的洪水"变成"精准的手术刀"。

**核心认知**——Wireshark 界面遵循"自顶向下、由粗到细"的分析逻辑：

```text
┌─────────────────────────────────────────┐
│  菜单栏 / 工具栏       → 操作入口         │
├─────────────────────────────────────────┤
│  数据包列表（Packet List）→ 宏观概览      │
├─────────────────────────────────────────┤
│  数据包详情（Packet Details）→ 逐层解析    │
├─────────────────────────────────────────┤
│  数据包字节（Packet Bytes）→ 原始数据      │
├─────────────────────────────────────────┤
│  状态栏              → 实时反馈           │
└─────────────────────────────────────────┘
```

### 2.2 Wireshark 界面的设计哲学

Wireshark 的界面设计遵循三条原则：

1. **分层可见性（Layered Visibility）**：从一览表到单包详情再到二进制原始数据，用户可以在任意粒度上切换视角。
2. **视觉编码（Visual Coding）**：通过颜色、字体加粗、缩进等方式，将协议类型、数据方向、异常状态等信息"可视化"到界面上。
3. **可扩展性（Extensibility）**：几乎所有界面元素（工具栏、颜色规则、列显示、快捷键）都可以由用户定制，满足不同场景的分析需求。

### 2.3 关键概念说明

在进入实验之前，先厘清几个容易混淆的概念：

| 概念 | 解释 | 类比 |
|---|---|---|
| **布局（Layout）** | 各面板的整体排列方式 | 房间的户型图 |
| **列（Column）** | 数据包列表中的每一列（No. / Time / Source / Destination / Protocol / Length / Info） | Excel 表格的列 |
| **着色规则（Coloring Rule）** | 根据包的属性自动为其"染上"不同颜色 | Gmail 中给不同标签邮件标记不同颜色 |
| **显示过滤器（Display Filter）** | 在已抓取的数据包中筛选显示符合条件的包 | Excel 的筛选功能 |
| **Profile** | 一组 Wireshark 配置的"快照"，包含列定义、颜色规则、布局、字体等 | 浏览器的"用户配置文件" |

---

## :computer: 三、实验环境

### 3.1 硬件要求

| 项目 | 最低配置 | 推荐配置 |
|---|---|---|
| CPU | 双核 2.0 GHz | 四核 3.0 GHz 及以上 |
| 内存 | 4 GB | 8 GB 及以上 |
| 磁盘 | 1 GB 空闲空间 | 5 GB 空闲空间（用于存放抓包文件） |
| 网卡 | 支持 promiscuous mode 的以太网卡 | 千兆以太网卡 |

### 3.2 软件环境

| 软件 | 版本 | 说明 |
|---|---|---|
| 操作系统 | Windows 10/11（64 位）、macOS 12+、Ubuntu 22.04+ | 本章截图以 Windows 11 为例 |
| Wireshark | 4.0.0 及以上 | 官网 https://www.wireshark.org/ 下载安装 |
| Npcap / WinPcap | 随 Wireshark 安装 | Windows 抓包驱动 |
| 示例 pcap 文件 | Wireshark 官方示例包 | 用于离线分析练习 |

### 3.3 获取实验数据

推荐下载以下公开的 pcap 样本文件用于练习：

- **Wireshark Sample Captures**：`https://wiki.wireshark.org/SampleCaptures`
  - 推荐下载 `http.cap`（HTTP 协议入门分析）
  - 推荐下载 `dns.cap`（DNS 协议分析）
  - 推荐下载 `tls-handshake.pcapng`（TLS 握手分析）

### 3.4 实验准备检查清单

- [ ] Wireshark 4.0+ 已安装并可以正常启动
- [ ] 至少下载了 1 个 pcap 示例文件到本地
- [ ] 已关闭不必要的后台程序（释放内存）
- [ ] 准备好记录学习笔记的编辑器

---

## :microscope: 四、实验步骤

本章实验由六个子实验组成，建议按顺序完成。每个子实验平均需要 20 ~ 30 分钟。

---

### 4.1 实验一：面板布局详解 —— 认识 Wireshark 的"五大功能区"

> :bulb: **实验目标**：能够准确叫出 Wireshark 主窗口中每个面板的名称，并理解其核心功能。

#### 4.1.1 全局视图

打开 Wireshark 并加载一个 pcap 文件（`File` → `Open` → 选择你下载的 `http.cap`），你将看到以下五大功能区：

```text
┌──────────────────────────────────────────────────────────┐
│  ① 菜单栏（Menu Bar）                                       │
│  File  Edit  View  Go  Capture  Analyze  Statistics ...  │
├──────────────────────────────────────────────────────────┤
│  ② 主工具栏（Main Toolbar）                                 │
│  [▶] [■] [⏸] | [鲨鱼鳍] | [🔍 过滤输入框]                   │
├──────────────────────────────────────────────────────────┤
│  ③ 数据包列表面板（Packet List Pane）                       │
│  ┌──────┬──────────┬─────────────┬──────────┬───┐        │
│  │ No.  │ Time     │ Source      │ Dest.    │...│        │
│  ├──────┼──────────┼─────────────┼──────────┼───┤        │
│  │    1 │ 0.000000 │ 192.168.1.1 │ 10.0.0.1 │...│        │
│  │    2 │ 0.001234 │ 10.0.0.1   │ 192.168..│...│        │
│  │  ... │ ...      │ ...         │ ...      │...│        │
│  └──────┴──────────┴─────────────┴──────────┴───┘        │
├──────────────────────────────────────────────────────────┤
│  ④ 数据包详情面板（Packet Details Pane）                    │
│  ▼ Frame 1: 66 bytes on wire ...                         │
│    ▼ Ethernet II, Src: xx:xx:xx                          │
│      ▼ Internet Protocol Version 4                       │
│        ▼ Transmission Control Protocol                   │
│          ▼ Hypertext Transfer Protocol                   │
├──────────────────────────────────────────────────────────┤
│  ⑤ 数据包字节面板（Packet Bytes Pane）                      │
│  0000  00 11 22 33 44 55 00 aa bb cc dd ee 08 00 45 00  │
│  0010  00 34 12 34 40 00 40 06 ab cd c0 a8 01 01 0a 00  │
│  ...                                                     │
├──────────────────────────────────────────────────────────┤
│  ⑥ 状态栏（Status Bar）                                    │
│  Profile: Default | Packets: 1234  Displayed: 567 | ...  │
└──────────────────────────────────────────────────────────┘
```

#### 4.1.2 各区域功能详解

**① 菜单栏（Menu Bar）**：Wireshark 所有功能的"总目录"，包含 11 个一级菜单：

| 菜单 | 主要功能 | 常用操作 |
|---|---|---|
| **File** | 文件操作 | 打开/保存/导出/合并 pcap 文件；导出特定包、导出对象（HTTP 文件、SMB 对象等） |
| **Edit** | 编辑操作 | 查找包（Ctrl+F）、标记/取消标记包、设置时间参考、配置文件、首选项（Preferences） |
| **View** | 视图控制 | 切换面板显示/隐藏、缩放、着色规则、时间格式、名称解析、列设置 |
| **Go** | 导航跳转 | 跳转到指定包号、跳转到上一个/下一个会话、跳转到首包/末包 |
| **Capture** | 抓包控制 | 选择网卡、配置抓包选项、启动/停止抓包、抓包过滤器 |
| **Analyze** | 深度分析 | 显示过滤器、显示过滤器宏、启用/禁用协议解析、追踪流（Follow Stream） |
| **Statistics** | 统计分析 | 流量图、IO 图表、协议层级统计、会话统计、端点统计、HTTP 统计等 |
| **Telephony** | 语音分析 | VoIP 通话分析、SIP 流分析、RTP 流分析 |
| **Wireless** | 无线分析 | WLAN 流量分析、蓝牙分析 |
| **Tools** | 工具箱 | 防火墙 ACL 规则生成、Lua 脚本控制台 |
| **Help** | 帮助资源 | 在线手册、关于、检查更新、示例抓包 |

---

**② 主工具栏（Main Toolbar）**：将最高频的操作做成图标按钮，方便快速点击。

这是初学者需要重点认识的工具栏区域。从左到右依次讲解：

| 图标 | 名称 | 快捷键 | 功能说明 |
|:---:|---|---|---|
| :shark: | 开始抓包 | `Ctrl+E` | 在默认网卡上开始抓包（蓝色鲨鱼鳍图标是 Wireshark 的标志） |
| :stop_sign: | 停止抓包 | `Ctrl+E` | 停止正在进行的抓包 |
| :restart: | 重启抓包 | 无默认 | 停止当前抓包并立即重新开始 |
| :floppy_disk: | 保存 | `Ctrl+S` | 将抓到的包保存为 pcap/pcapng 文件 |
| :mag: | 查找包 | `Ctrl+F` | 在包列表、包详情或包字节中查找内容 |
| :leftwards_arrow_with_hook: | 返回上一个包 | `Ctrl+↑` | 跳转到历史记录中的上一个包 |
| :arrow_right: | 下一个包 | `Ctrl+↓` | 跳转到历史记录中的下一个包 |
| :arrow_heading_up: | 首包 | `Ctrl+Home` | 跳转到第一个数据包 |
| :arrow_heading_down: | 末包 | `Ctrl+End` | 跳转到最后一个数据包 |
| :art: | 着色规则 | - | 打开着色规则配置对话框 |
| :wrench: | 首选项 | `Ctrl+Shift+P` | 打开 Wireshark 首选项配置 |

> :warning: **常见误区**：很多初学者点击鲨鱼鳍图标后看到刷屏的数据包就慌了。记住：抓包前一定要先设置**抓包过滤器（Capture Filter）**，否则你会在几秒内抓到成千上万个不相关的包！

---

**③ 数据包列表面板（Packet List Pane）**：以表格形式展示所有数据包。

默认包含 7 列：

| 列名 | 含义 | 示例值 | 小技巧 |
|---|---|---|---|
| **No.** | 数据包序号 | `1` | 可以右键选择不显示，节省空间 |
| **Time** | 距第一个包的相对时间（秒） | `0.000000` | 可在 `View → Time Display Format` 中切换格式 |
| **Source** | 源地址（IP/MAC） | `192.168.1.1` | 结合名称解析可显示为主机名 |
| **Destination** | 目的地址 | `10.0.0.1` | 同上 |
| **Protocol** | 协议类型 | `TCP` / `HTTP` / `DNS` | 显示最高层可识别协议 |
| **Length** | 数据包字节长度 | `66` | 不含 FCS（Frame Check Sequence） |
| **Info** | 数据包摘要信息 | `GET /index.html HTTP/1.1` | 由各协议解析器自动生成 |

**操作技巧**：

- **排序**：点击列标题可按该列升序/降序排列
- **拖动列**：按住列标题拖动可调整列的顺序
- **调整列宽**：将鼠标移到两个列标题之间，出现双箭头时拖动
- **右键菜单**：在列标题上右键 → `Column Preferences…` → 可添加/删除/编辑列定义
- **快速过滤**：在某个包的某个字段上右键 → `Apply as Filter` → `Selected`，可快速创建显示过滤器

---

**④ 数据包详情面板（Packet Details Pane）**：以"可折叠树"的形式逐层展示单个数据包的协议解码。

这个面板是你进行协议分析的**核心工作区**。数据包被从底向上逐层拆解：

```text
Frame 1: 66 bytes on wire (528 bits), 66 bytes captured (528 bits)
  └── 物理层帧信息

Ethernet II, Src: 00:11:22:33:44:55, Dst: aa:bb:cc:dd:ee:ff
  └── 数据链路层（以太网帧头）

Internet Protocol Version 4, Src: 192.168.1.1, Dst: 10.0.0.1
  └── 网络层（IP 包头）

Transmission Control Protocol, Src Port: 54321, Dst Port: 80
  └── 传输层（TCP 段头）

Hypertext Transfer Protocol
  └── 应用层（HTTP 请求/响应）
```

**操作技巧**：

| 操作 | 方法 | 用途 |
|---|---|---|
| 展开/折叠 | 点击 `▶` 或 `▼` 图标；键盘 `→` / `←` | 逐层查看协议字段 |
| 全部展开 | 右键 → `Expand Subtrees` 或 `Ctrl+→` | 一次性展开所有子层 |
| 全部折叠 | 右键 → `Collapse Subtrees` 或 `Ctrl+←` | 一次性折叠所有子层 |
| 选中字段作为过滤器 | 右键某字段 → `Apply as Filter` → `Selected` | 快速过滤包含此字段值的包 |
| 添加为列 | 右键某字段 → `Apply as Column` | 将某协议字段添加为包列表的新列 |
| 复制字段值 | 右键某字段 → `Copy` → `Value` | 复制字段值（如 IP 地址）到剪贴板 |
| 查看字段文档 | 右键某字段 → `Wiki Protocol Page` | 打开 Wireshark Wiki 中该协议的说明页面 |

> :bulb: **进阶提示**：在包详情面板中双击某个字段，Wireshark 会自动高亮该字段在"包字节面板"中对应的十六进制数据——这是理解协议编码的最佳方式！

---

**⑤ 数据包字节面板（Packet Bytes Pane）**：以十六进制和 ASCII 码的形式展示数据包的"裸数据"。

这个面板分为三列：

```text
Offset    Hexadecimal                          ASCII
──────    ──────────────────────────────────   ────────────────
00000000  00 11 22 33 44 55 00 aa bb cc dd    .."3DU...¼I¦¦
00000010  ee 08 00 45 00 00 34 12 34 40 00    Ñ..E..4.4@.
00000020  40 06 ab cd c0 a8 01 01 0a 00 00    @.«ÍÀ¨.....
```

- **左侧**：十六进制偏移量（Offset），每一行显示 16 字节
- **中间**：十六进制数据，每两个字符代表一个字节
- **右侧**：ASCII 表示，可打印字符正常显示，不可打印字符显示为 `.`

**操作技巧**：

| 操作 | 方法 |
|---|---|
| 切换显示格式 | 右键 → 选择 1/2/4/8 字节分组 |
| 切换进制 | 右键 → `bits view`（二进制视图） |
| 高亮对应字段 | 在包详情面板中点击某个字段，此处自动高亮 |
| 跟随选中字节 | 选中一段十六进制数据，包详情面板中对应字段也会高亮 |

---

**⑥ 状态栏（Status Bar）**：位于窗口底部，提供实时状态信息。

从左到右依次是：

| 区域 | 说明 | 示例 |
|---|---|---|
| 当前 Profile | 显示当前使用的配置名称 | `Profile: Default` |
| 包数量统计 | 总包数 / 当前显示包数 | `Packets: 5000 · Displayed: 342 · Marked: 0 · Dropped: 0` |
| 文件路径 | 当前打开的 pcap 文件路径 | `/home/user/captures/http.pcap` |
| 专家信息指示器 | 绿/黄/红圆点表示专家信息的严重级别 | :green_circle: 0 :yellow_circle: 3 :red_circle: 1 |

> :warning: `Dropped` 字段如果显示非零值，说明你的网卡/系统性能跟不上抓包速率，有数据包被丢弃了！

---

#### 4.1.3 面板的显示/隐藏控制

你不会永远需要看到所有面板。通过以下方式控制面板的可见性：

- **菜单**：`View` → 勾选/取消勾选 `Packet List` / `Packet Details` / `Packet Bytes`
- **快捷键**：`Alt+F11` 切换 `Packet List` 的显示
- **底部按钮**：状态栏右侧有一排快捷切换按钮

> :pencil: **动手练习 4.1**：
> 1. 加载 `http.cap`，逐一收起/展开每个面板
> 2. 在 Packet Details 中找到一个 HTTP 请求包，展开所有层，找出 `User-Agent` 字段
> 3. 在 Packet Bytes 面板中找到 `User-Agent` 字段对应的十六进制数据
> 4. 尝试在状态栏中找到 Expert Info 指示器并点击，查看有哪些"专家提示"

---

### 4.2 实验二：工具栏自定义 —— 让常用功能触手可及

> :bulb: **实验目标**：掌握工具栏按钮的添加、删除和重排方法，打造符合个人习惯的"工作台"。

#### 4.2.1 认识 Wireshark 的工具栏体系

Wireshark 4.x 有三组工具栏：

| 工具栏 | 默认位置 | 内容 |
|---|---|---|
| **Main Toolbar** | 菜单栏下方，顶部 | 抓包控制、保存、查找等核心操作 |
| **Filter Toolbar** | Main Toolbar 下方 | 显示过滤器输入框、过滤器书签 |
| **Status Bar** | 窗口底部 | 不是传统意义的工具栏，但包含快捷操作按钮 |

#### 4.2.2 自定义主工具栏

**方法 1**：通过"首选项"进行自定义

1. 打开 `Edit` → `Preferences…`（或按 `Ctrl+Shift+P`）
2. 在左侧导航树中选择 `Appearance` → `Layout`
3. 在右侧找到 `Toolbar style` 配置区域，可以调整：
   - 工具栏图标大小（`Toolbar icon size`）：Small / Medium / Large
   - 是否显示文字标签（`Show text in toolbar`）
   - 工具栏可见性开关

**方法 2**：右键工具栏空白区域

1. 在工具栏空白区域右键
2. 勾选/取消勾选特定工具栏组

**方法 3**：编辑配置文件（高级用户）

Wireshark 的工具栏配置存储在 `preferences` 文件中，可以直接编辑：

```
# Windows 路径
C:\Users\<用户名>\AppData\Roaming\Wireshark\preferences

# Linux 路径
~/.config/wireshark/preferences

# macOS 路径
~/Library/Application Support/Wireshark/preferences
```

#### 4.2.3 显示过滤器工具栏的定制

显示过滤器是 Wireshark 中使用频率最高的功能之一。你可以这样定制：

**添加过滤器书签**：

1. 在过滤器输入框中输入过滤器表达式（如 `http.request.method == "GET"`）
2. 点击输入框左侧的 :bookmark: 书签图标
3. 选择 `Save this filter`，为它命名（如"HTTP GET 请求"）
4. 之后在书签下拉菜单中直接选择，无需重新输入

**管理过滤器书签**：

1. `Analyze` → `Display Filter Bookmarks…`
2. 在对话框中可以添加、编辑、删除、排序所有已保存的过滤器

**过滤器输入框的自动补全**：

在输入过滤器表达式时，Wireshark 会提供智能提示：
- 输入 `http.` 会列出所有 HTTP 协议下的字段
- 输入 `ip.addr` 会提示匹配方式（`==`、`!=`、`contains` 等）
- 绿色底框表示语法正确，红色底框表示语法有误

> :pencil: **动手练习 4.2**：
> 1. 将工具栏图标大小调整为 `Large`，观察变化
> 2. 取消勾选工具栏中的文字标签，再恢复
> 3. 保存 3 个常用的过滤器书签：`http`、`dns`、`tcp.port==443`
> 4. 通过书签菜单快速切换这三个过滤器

---

### 4.3 实验三：时间格式 —— 精准定位通信时序

> :bulb: **实验目标**：理解 Wireshark 提供的各种时间显示格式，能够根据分析场景（性能分析/延迟定位/时序重建）选择合适的格式。

#### 4.3.1 时间显示格式总览

菜单路径：`View` → `Time Display Format` → 选择格式

Wireshark 支持以下 6 种时间显示格式：

| 格式选项 | 子选项 | 显示示例 | 适用场景 |
|---|---|---|---|
| **Date and Time of Day** | 默认 | `2024-03-15 14:32:05.123456` | 需要绝对时间戳的场合（如日志关联分析） |
| **Time of Day** | 默认 | `14:32:05.123456` | 当天内的抓包分析 |
| **Seconds Since First Captured Packet** | 默认 | `0.000000` | 分析各包之间的**相对时间间隔**（最常用） |
| **Seconds Since Previous Captured Packet** | 默认 | `0.001234` | 分析**相邻包的间隔**（定位突发流量） |
| **Seconds Since Previous Displayed Packet** | 默认 | `0.005678` | 使用显示过滤器后，看过滤结果的时间间隔 |
| **UTC Date and Time of Day** | 默认 | `2024-03-15 06:32:05.123456` | 跨时区协作分析 |
| **Seconds Since Beginning of Capture** | 默认 | `0.000000` | 与第一种类似但独立于"第一个捕获包"概念 |

#### 4.3.2 精度（Precision）设置

在 `View` → `Time Display Format` 菜单中，还可以设置时间精度：

| 精度 | 显示格式 | 说明 |
|---|---|---|
| `Automatic` | 自动选择 | 根据 pcap 文件的时间戳精度自适应 |
| `Seconds` | `0` | 整数秒，最粗略 |
| `Tenths of a second` | `0.0` | 十分之一秒 |
| `Hundredths of a second` | `0.00` | 百分之一秒 |
| `Milliseconds` | `0.000` | 毫秒级（常用） |
| `Microseconds` | `0.000000` | 微秒级（高精度分析） |
| `Nanoseconds` | `0.000000000` | 纳秒级（需要硬件支持） |

> :warning: 纳秒级精度需要 pcapng 格式和硬件时间戳支持，普通 PC 的网卡通常只到微秒级。

#### 4.3.3 设置"时间参考点"（Time Reference）

在实际分析中，你经常需要以某个数据包为"零点"来测量后续包的时间。这就是"时间参考"的用途。

**操作步骤**：

1. 在数据包列表中选择一个包（例如 TCP 三次握手的第一个 SYN 包）
2. 右键 → `Set/Unset Time Reference`（或 `Ctrl+T`）
3. 该包所在行的 Time 列会显示 `*REF*` 标记，时间变为 `0.000000`
4. 后续所有包的时间将相对于这个参考包计算
5. 再次按 `Ctrl+T` 可取消该时间参考

**实战场景**：

```text
场景：分析一次 HTTP 请求从发出到收到响应经历了多长时间。

步骤：
1. 找到 HTTP GET 请求包（例如第 42 号包）
2. 按 Ctrl+T 设为时间参考
3. 找到对应的 HTTP 200 OK 响应包（例如第 56 号包）
4. 查看第 56 号包的 Time 列 → 这就是"服务器响应时间"
```

> :pencil: **动手练习 4.3**：
> 1. 加载 `http.cap`，分别尝试每种时间格式，观察 Time 列的变化
> 2. 切换到 `Seconds Since Previous Captured Packet`，定位间隔超过 1 秒的包（可能是网络延迟）
> 3. 设置一个 SYN 包为时间参考，测量到 SYN-ACK 的时间（即网络往返时延）
> 4. 切换到毫秒精度，观察前后显示的变化

---

### 4.4 实验四：着色规则（Coloring Rules）—— 让数据"可视化"

> :bulb: **实验目标**：理解 Wireshark 默认着色的含义，能够创建、编辑和管理自定义着色规则，让重要流量"一眼识别"。

#### 4.4.1 Wireshark 默认着色规则解读

Wireshark 预置了约 20 条着色规则。打开 `View` → `Coloring Rules…` 查看完整列表。

以下是常见默认规则及其含义：

| 颜色 | 规则名称 | 过滤条件 | 含义 |
|:---:|---|---|---|
| :green_circle: 浅绿 | TCP | `tcp` | TCP 流量 |
| :blue_circle: 浅蓝 | UDP | `udp` | UDP 流量 |
| :yellow_circle: 浅黄 | HTTP | `http` | HTTP 流量 |
| :purple_circle: 浅紫 | DNS | `dns` | DNS 流量 |
| :red_circle: 浅红背景 | Bad TCP | `tcp.analysis.flags` | TCP 异常（重传、重复 ACK 等） |
| 黑底红字 | Checksum Errors | `tcp.checksum.status == "Bad"` | 校验和错误 |
| :orange_circle: 浅橙 | ICMP | `icmp` | ICMP 流量 |
| 黑底亮绿 | ARP | `arp` | ARP 请求/响应 |

> :bulb: **关键理解**：着色规则按照**从上到下的优先级**进行匹配。当一个数据包匹配到某条规则后，就不会再匹配后面优先级更低的规则。这就是为什么 "Bad TCP" 规则要放在 "TCP" 规则之前——否则坏包会被先染成正常 TCP 的颜色。

#### 4.4.2 创建第一条自定义着色规则

**需求**：将目标端口为 443（HTTPS）的 TCP 流量标记为深蓝色。

**操作步骤**：

1. `View` → `Coloring Rules…`
2. 点击左下角的 :heavy_plus_sign:（Add）按钮
3. 在弹出的编辑框中填写：

```
Name: HTTPS 流量
Filter: tcp.port == 443
Foreground: 白色 (#FFFFFF)
Background: 深蓝色 (#000080)
```

4. 点击 `OK` 保存
5. 用 :arrow_up: / :arrow_down: 按钮将新规则调整到合适位置（建议放在 "TCP" 规则之前）

#### 4.4.3 着色规则的常用过滤器表达式

以下是几条实用的自定义着色规则供你参考：

| 规则名称 | 过滤表达式 | 颜色建议 | 用途 |
|---|---|---|---|
| TCP SYN 包 | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | 亮绿背景 | 快速定位三次握手 |
| TCP 重传 | `tcp.analysis.retransmission` | 红色背景 + 黄色字体 | 网络故障诊断 |
| HTTP 404 错误 | `http.response.code == 404` | 橙色背景 | 定位页面缺失 |
| HTTP 500 错误 | `http.response.code >= 500 && http.response.code < 600` | 红色背景 + 白色字体 | 服务器错误告警 |
| 大包（>1500字节） | `frame.len > 1500` | 紫色背景 | 识别巨型帧 |
| SSH 流量 | `ssh` | 深蓝背景 | 安全审计 |
| ICMP 目的不可达 | `icmp.type == 3` | 粉色背景 | 路由/防火墙问题 |
| DNS 查询失败 | `dns.flags.rcode != 0` | 红色字体 | DNS 故障定位 |

#### 4.4.4 导入和导出着色规则

**导出**：在 `Coloring Rules` 对话框中，点击 `Export…` 按钮 → 保存为 `.txt` 文件（或复制到剪贴板）。

**导入**：在 `Coloring Rules` 对话框中，点击 `Import…` 按钮 → 选择某个 `.txt` 文件。

导出的规则文件格式示例：

```ini
@wireshark-coloringrules
HTTPS 流量
tcp.port == 443
#FFFFFF,#000080
```

> :bulb: **团队协作技巧**：将团队共享的着色规则导出为文件，放在共享目录或 Git 仓库中，确保团队所有分析者使用一致的"配色方案"。

#### 4.4.5 临时禁用和快速切换着色

| 操作 | 方法 |
|---|---|
| 临时禁用着色 | `View` → `Colorize Packet List`（取消勾选），所有包变为白底黑字 |
| 禁用单条规则 | 在 `Coloring Rules` 对话框中取消规则前面的勾选 |
| 按会话着色 | `View` → `Colorize Conversation` → 选择协议（如 Color 1-10） |

> :pencil: **动手练习 4.4**：
> 1. 加载 `http.cap`，观察默认着色效果
> 2. 创建 3 条自定义着色规则：HTTPS 流量、TCP 重传、HTTP 错误
> 3. 将规则导入导出到本地文件
> 4. 临时禁看着色后再恢复，感受着色对阅读数据包的重要性
> 5. 启用会话着色，观察同一个 TCP 流中的包是否有连续的颜色

---

### 4.5 实验五：Profile 管理 —— 多套配置，一键切换

> :bulb: **实验目标**：掌握 Wireshark Profile 的创建、切换、复制和删除，能够在不同分析场景下快速切换工作环境。

#### 4.5.1 什么是 Profile？

Profile 是 Wireshark 中一组"配置快照"的集合，每个 Profile 独立包含：

| 配置项 | 说明 |
|---|---|
| 列定义 | 列的名称、顺序、宽度 |
| 着色规则 | 所有着色规则的列表 |
| 显示过滤器书签 | 已保存的过滤器 |
| 布局偏好 | 面板排列方式、字体大小 |
| 协议首选项 | 每个协议的解析选项、端口映射 |
| 抓包过滤器书签 | 已保存的抓包过滤器 |
| 用户 DLT 表 | 自定义的链路类型映射 |
| 字体和颜色 | 界面字体、列文本颜色等 |

#### 4.5.2 Profile 的 CRUD 操作

**查看当前 Profile**：状态栏最左侧显示，如 `Profile: Default`

**创建新 Profile**（三种方式）：

| 方式 | 操作 |
|---|---|
| 菜单 | `Edit` → `Configuration Profiles…` |
| 状态栏 | 点击状态栏上的 `Profile: xxx` 文字 |
| 快捷键 | `Ctrl+Shift+A`（部分版本） |

在 `Configuration Profiles` 对话框中：

1. 点击 :heavy_plus_sign: 按钮创建新 Profile
2. 输入名称（建议英文命名，如 `Malware-Analysis`、`Web-Debug`）
3. 新 Profile 可以：
   - 从空白创建：创建全新空白配置
   - 从 Default 复制：基于当前 Default Profile 创建
   - 从其他 Profile 复制：选择已有的 Profile 作为模板
4. 点击 `OK` 创建

**切换 Profile**：

- 状态栏上点击 `Profile: xxx`，从下拉列表选择目标 Profile
- 或者在 `Configuration Profiles` 对话框中双击目标 Profile

**删除 Profile**：

- 在 `Configuration Profiles` 对话框中选择 Profile → 点击 :wastebasket: 按钮
- **注意**：`Default` / `Bluetooth` / `Classic` 三个内置 Profile 不可删除

#### 4.5.3 推荐 Profile 配置方案

以下是几种实用的 Profile 配置建议：

**Profile 1：Default（保持原样）**

作为基准配置，不修改。

**Profile 2：Web 调试**

| 配置项 | 设置 |
|---|---|
| 列 | 添加 `Host`（http.host）、`Request URI`（http.request.uri）、`Status Code`（http.response.code） |
| 着色规则 | 添加 HTTP 状态码着色（2xx 绿、3xx 黄、4xx 橙、5xx 红） |
| 过滤器书签 | `http`、`http.request`、`http.response`、`tls.handshake` |

**Profile 3：安全分析**

| 配置项 | 设置 |
|---|---|
| 列 | 添加 `TTL`（ip.ttl）、`TCP Flags`（tcp.flags）、`Payload Length` |
| 着色规则 | 添加 ICMP 隧道检测、DNS 隧道检测、异常端口连接着色 |
| 过滤器书签 | `tcp.flags.syn==1 && tcp.flags.ack==0`、`tcp.analysis.retransmission`、`dns.qry.name contains "malware"` |

**Profile 4：语音/视频分析**

| 配置项 | 设置 |
|---|---|
| 列 | 添加 `SSRC`、`RTP Payload Type`、`Jitter` |
| 着色规则 | 基于 RTP payload type 着色 |
| 时间格式 | `Seconds Since First Captured Packet` → 微秒精度 |

#### 4.5.4 Profile 文件的物理位置

如果你需要在不同电脑间迁移 Profile，可以直接复制配置文件：

| 操作系统 | 路径 |
|---|---|
| Windows | `C:\Users\<用户名>\AppData\Roaming\Wireshark\profiles\<Profile名称>\` |
| Linux | `~/.config/wireshark/profiles/<Profile名称>/` |
| macOS | `~/Library/Application Support/Wireshark/profiles/<Profile名称>/` |

每个 Profile 目录下包含：

- `preferences`：首选项配置文件
- `colorfilters`：着色规则
- `dfilters`：显示过滤器书签
- `cfilters`：抓包过滤器书签
- `disabled_protos`：禁用的协议列表
- `decode_as_entries`：协议解码映射

> :pencil: **动手练习 4.5**：
> 1. 基于 Default 创建一个名为 `Web-Debug` 的新 Profile
> 2. 在 `Web-Debug` Profile 中添加 `http.host` 列
> 3. 创建一条"404 错误高亮"的着色规则
> 4. 保存一个 `http.response.code >= 400` 的过滤器书签
> 5. 切换回 Default Profile，确认刚才的修改没有影响 Default
> 6. 切换回 Web-Debug Profile，确认配置依旧存在

---

### 4.6 实验六：快捷键 —— 让手指比眼睛更快

> :bulb: **实验目标**：掌握 Wireshark 20+ 核心快捷键，实现"无鼠标化"数据包分析。

#### 4.6.1 核心快捷键速查表

**抓包控制**：

| 快捷键 | 功能 | 记忆技巧 |
|---|---|---|
| `Ctrl+E` | 开始/停止抓包 | **E** = End / Execute |
| `Ctrl+K` | 打开抓包选项对话框 | **K** = Kapture（Capture 的谐音） |

**导航**：

| 快捷键 | 功能 | 记忆技巧 |
|---|---|---|
| `Ctrl+Home` | 跳转到第一个包 | Home = 首页 |
| `Ctrl+End` | 跳转到最后一个包 | End = 末页 |
| `Ctrl+↑` | 上一个包（历史跳转） | ↑ = 向上追溯 |
| `Ctrl+↓` | 下一个包（历史跳转） | ↓ = 向下前进 |
| `Ctrl+G` | 跳转到指定包号 | **G**o to packet |

**包详情面板操作**：

| 快捷键 | 功能 | 记忆技巧 |
|---|---|---|
| `→` | 展开当前层 | 向右 = 深入 |
| `←` | 折叠当前层 | 向左 = 返回 |
| `Ctrl+→` | 展开所有子树 | 一键展开全部 |
| `Ctrl+←` | 折叠所有子树 | 一键折叠全部 |
| `Enter` 或 `Tab` | 在包列表、包详情和包字节面板之间切换焦点 | 在三个面板间轮转 |

**过滤与查找**：

| 快捷键 | 功能 | 记忆技巧 |
|---|---|---|
| `Ctrl+/`（或 `Ctrl+F`）| 查找数据包 | **F**ind |
| `Ctrl+N` | 查找下一个 | **N**ext |
| `Ctrl+B` | 查找上一个 | **B**ack / Before |
| `Ctrl+Shift+F` | 设置/清除显示过滤器 | **F**ilter |

**标记与时间参考**：

| 快捷键 | 功能 | 记忆技巧 |
|---|---|---|
| `Ctrl+M` | 标记/取消标记当前包 | **M**ark |
| `Ctrl+T` | 设置/取消时间参考 | **T**ime Reference |
| `Shift+Ctrl+N` | 下一个已标记的包 | Next **M**arked（M 被 Shift+N 替代） |
| `Shift+Ctrl+B` | 上一个已标记的包 | Before **M**arked |

**追踪流**：

| 快捷键 | 功能 | 记忆技巧 |
|---|---|---|
| `Ctrl+Alt+Shift+T` | 追踪 TCP 流 | **T**CP |
| `Ctrl+Alt+Shift+U` | 追踪 UDP 流 | **U**DP |
| `Ctrl+Alt+Shift+H` | 追踪 HTTP 流 | **H**TTP |

> :warning: 追踪流的快捷键组合较多，初学者建议先记住 `Ctrl+Alt+Shift+T`（TCP 流追踪），这是使用频率最高的流追踪场景，覆盖了 90% 的实际需求。

**其他实用快捷键**：

| 快捷键 | 功能 |
|---|---|
| `Ctrl+R` | 应用显示过滤器 |
| `Ctrl+Shift+E` | 展开/折叠包详情面板 |
| `Ctrl+.` | 移动到下一个对话中的包 |
| `Ctrl+,` | 移动到上一个对话中的包 |
| `Ctrl+Shift+P` | 打开首选项 |

#### 4.6.2 快捷键的"肌肉记忆"训练方法

建议按以下节奏练习：

```
第 1 天：反复练习 Ctrl+E（开始抓包）→ 等待5秒 → Ctrl+E（停止抓包）→ 重复 20 次
第 2 天：练习导航快捷键 Ctrl+G / Ctrl+Home / Ctrl+End / ↑↓ → 在 http.cap 中自由跳转
第 3 天：练习过滤与标记 Ctrl+/ Ctrl+M Ctrl+T → 标记关键包并设置时间参考
第 4 天：练习流追踪 Ctrl+Alt+Shift+T → 追踪 10 个不同的 TCP 流
第 5 天：组合训练 → 完成"5 秒挑战"（见下文）
```

**5 秒挑战**：

```
目标：在 5 秒内完成以下操作：
1. Ctrl+E 停止抓包
2. Ctrl+G → 输入包号 → 跳转到目标包
3. Ctrl+Alt+Shift+T → 追踪 TCP 流
4. 检查执行结果
```

> :pencil: **动手练习 4.6**：
> 1. 打开 http.cap，不使用鼠标，仅用键盘完成以下操作：
>    - 跳转到第 100 号包
>    - 展开 IP 层
>    - 标记该包
>    - 设置该包为时间参考
>    - 查找下一个 HTTP 400 响应的包
>    - 追踪该 TCP 流
> 2. 在纸上画出你常用功能的快捷键映射图（参考键盘布局）

---

## :bulb: 五、解题技巧（Troubleshooting Tips）

在 Wireshark 界面操作中，以下是初学者最常遇到的问题及其解法：

### 5.1 数据包列表突然一片空白

| 可能原因 | 解决方法 |
|---|---|
| 显示过滤器语法错误 | 检查过滤器输入框是否变红，清空过滤器（点击 :x: 按钮） |
| 误点工具栏中的"清空"操作 | 重新加载 pcap 文件 |
| 主窗口被其他窗口覆盖 | 最小化/恢复窗口试试 |

### 5.2 着色规则不生效

| 可能原因 | 解决方法 |
|---|---|
| 规则被禁用 | 检查 `Coloring Rules` 对话框中规则前面的勾选框 |
| 规则优先级太低 | 使用 ↑ 按钮将规则移到列表较上方 |
| 过滤器语法错误 | 验证过滤器表达式（点击规则编辑时，输入框出现红色底框表示语法错误） |
| 未启用着色 | `View` → `Colorize Packet List` 是否已勾选 |

### 5.3 时间戳不对/乱了

| 可能原因 | 解决方法 |
|---|---|
| 误设了时间参考 | 检查包的 Time 列是否有 `*REF*` 标记，按 `Ctrl+T` 取消 |
| 无意中切换了格式 | `View` → `Time Display Format` → 检查当前选中的是哪种格式 |
| pcap 文件本身时区问题 | `Edit` → `Preferences` → `Name Resolution` → 调整时区设置 |

### 5.4 Profile 配置"消失"了

| 可能原因 | 解决方法 |
|---|---|
| 切换到了其他 Profile | 检查状态栏左侧的 Profile 名称，切换回目标 Profile |
| Wireshark 版本升级 | 大版本升级可能重置配置，检查 profiles 目录是否有备份文件 |
| 磁盘空间不足导致写入失败 | 清理磁盘空间后重新配置 |

### 5.5 界面字体太小/太大看不清

1. `Edit` → `Preferences…`
2. `Appearance` → `Font and Colors`
3. 调整 `Main font` 的大小

### 5.6 列太多导致数据包列表横向滚动困难

- 右键不需要的列标题 → 取消勾选
- 或者右键列标题 → `Column Preferences…` → 删除不需要的列
- 最佳实践：保持在 7 ~ 10 列以内

---

## :shield: 六、防御措施（Defensive Measures）

### 6.1 界面配置的备份策略

在网络分析工作中，一个精心调校的 Wireshark 界面配置是你最重要的"生产工具"之一。为防止配置丢失，建议：

**策略 1：定期导出 Profile**

```bash
# Windows PowerShell
Copy-Item -Path "$env:APPDATA\Wireshark\profiles\*" `
          -Destination "D:\Backups\Wireshark\profiles\" -Recurse

# Linux / macOS
cp -r ~/.config/wireshark/profiles/ ~/backups/wireshark/profiles/
```

**策略 2：导出着色规则**

在 `Coloring Rules` 对话框中点击 `Export…`，将 `.txt` 文件保存在可靠位置。

**策略 3：导出过滤器书签**

- 显示过滤器书签位于：`dfilters` 文件
- 抓包过滤器书签位于：`cfilters` 文件
- 这两个文件的路径与 Profile 目录相同

### 6.2 多人合作时的界面一致性

在一个安全运维团队中，统一 Wireshark 界面配置可以大幅提升协作效率：

1. **统一着色规则**：一人创建，导出 → 团队成员导入
2. **统一列定义**：通过共享 Profile 目录实现
3. **统一过滤器书签**：创建标准化的过滤器书签列表
4. **文档化界面规范**：编写团队内部的"Wireshark 界面配置标准"

### 6.3 操作安全注意事项

| 场景 | 安全建议 |
|---|---|
| 向第三方分享截图时 | 隐藏/模糊化 IP 地址、MAC 地址和主机名 |
| 分享 pcap 文件 | 使用 `File` → `Export Specified Packets…` 仅导出无敏感信息的包 |
| 使用 Remote Capture | 确保 SSH 隧道加密，避免明文传输 |
| 在客户现场分析 | 使用独立的 Profile，分析完成后删除 |

### 6.4 性能优化

大型 pcap 文件（GB 级别）可能导致界面卡顿：

| 优化手段 | 操作 |
|---|---|
| 禁用名称解析 | `View` → `Name Resolution` → 取消所有勾选（DNS/MAC/Transport） |
| 关闭实时包列表刷新 | 抓包时 `Capture Options` → 取消勾选 `Update list of packets in real time` |
| 使用显示过滤器缩小范围 | 尽早应用显示过滤器，减少界面渲染的包数量 |
| 关闭着色 | `View` → 取消勾选 `Colorize Packet List` |

---

## :memo: 七、课后练习

### 7.1 基础题目（每题 10 分，共 50 分）

1. **请写出 Wireshark 主界面的六大功能区域名称。**

2. **判断题**：Wireshark 中，"着色规则"从上到下匹配，第一个匹配的规则生效。（正确 / 错误）

3. **请解释** `Seconds Since Previous Captured Packet` 和 `Seconds Since Previous Displayed Packet` 两种时间格式的区别。

4. **在 Wireshark 中创建一个新的 Profile 后，以下哪些配置是独立的？**（多选）
   - A. 列定义
   - B. 着色规则
   - C. 字体大小
   - D. 菜单栏语言
   - E. 显示过滤器书签
   - F. 抓包接口设置

5. **填空题**：
   - 跳转到第 42 号包的快捷键是 _______
   - 展开所有协议子树的快捷键是 _______
   - 追踪 TCP 流的快捷键是 _______

### 7.2 实战题目（每题 25 分，共 50 分）

**实战题 1：创建安全分析 Profile**

请完成以下操作并截图：

1. 基于 Default 创建一个名为 `Security-Analysis` 的 Profile
2. 添加自定义列：`TTL`（`ip.ttl`）和 `HTTP Host`（`http.host`）
3. 创建以下着色规则：
   - TCP SYN 扫描检测：`tcp.flags.syn == 1 && tcp.flags.ack == 0`（背景色：红色）
   - ICMP 流量：`icmp`（背景色：橙色）
   - DNS 大查询（>100 字节）：`dns && frame.len > 100`（背景色：黄色）
4. 保存三个过滤器书签：
   - `tcp.flags.syn == 1 && tcp.flags.ack == 0`
   - `tcp.analysis.flags`
   - `icmp`
5. 导出色规则文件并保存

**实战题 2：时间分析**

加载一个 HTTP 抓包文件，回答以下问题：

1. 从客户端发出 HTTP GET 请求到收到服务器第一条响应数据，间隔了多长时间？（精确到微秒）
2. TCP 三次握手总共花费了多少时间？
3. 是否存在间隔超过 5 秒的连续数据包？如有，列出包号。

---

## :question: 八、常见问题解答（FAQ）

### Q1：为什么我点击"开始抓包"后界面不动，但右下角的包计数在涨？

**A**：`View` → `Time Display Format` 中可能开启了 `Automatic Update` 关闭。检查 `View` → `Auto Scroll in Live Capture` 是否勾选。此外，在抓包选项中如果取消勾选了 `Update list of packets in real time`，界面也不会实时更新。

---

### Q2：数据包详情面板中某个字段显示为灰色是什么意思？

**A**：灰色字段表示该字段"未被 Wireshark 已启用的协议解析器生成"。可能原因：
1. 该协议解析器被禁用（`Analyze` → `Enabled Protocols…` 检查）
2. 该字段属于更高层的协议但 TCP 分段重组未完成
3. 数据包被截断，字段数据不完整

---

### Q3：如何让数据包列表中的 IP 地址显示为主机名？

**A**：`View` → `Name Resolution` → 勾选 `Resolve Network Addresses`。但注意：
- 这将向 DNS 服务器发出查询请求，可能减慢分析速度
- 在安全分析场景中，**不应开启名称解析**，因为 DNS 查询会"污染"网络环境并暴露你的分析活动

---

### Q4：我想让 Wireshark 的界面看起来像老旧版本（Classic）那样，怎么办？

**A**：Wireshark 内置了 `Classic` Profile，但一般不推荐手动切换。如果你怀念旧布局，可以在 `Edit` → `Configuration Profiles…` 中查看 `Classic` Profile 的配置，然后在当前 Profile 中手动调整列宽和面板布局。

---

### Q5：在包详情面板中展开太多层，界面变得很卡，怎么办？

**A**：按 `Ctrl+←` 一键折叠所有子树。如果打开的是非常大的 pcap 文件，建议先应用显示过滤器缩小范围再深入分析。

---

### Q6：我的着色规则导出后，在另一台电脑上导入失败了，文件格式对吗？

**A**：着色规则文件的标准格式为：

```ini
@wireshark-coloringrules
<规则名称>
<过滤器表达式>
<背景色>,<前景色>
```

注意第一行必须是 `@wireshark-coloringrules`，每个规则占三行，行尾不要有多余空格。

---

### Q7：如何在包字节面板中以"二进制"形式查看数据？

**A**：在包字节面板右键 → `bits view`，即可切换到二进制显示（8 列 0/1）。这个功能在分析"标志位"特别有用，比如 TCP Flags 字段和 IP Fragmentation 字段。

---

### Q8：不小心把某个面板关闭了，请问怎么恢复？

**A**：
- `View` → 勾选 `Packet List` / `Packet Details` / `Packet Bytes`
- 或使用底部的面板快捷切换按钮
- 如果整个 Wireshark 布局完全乱掉，可以 `Edit` → `Configuration Profiles…` → 选择 Default Profile → 点击 `Reset` 恢复默认布局

---

### Q9：Wireshark 界面语言可以改成中文吗？

**A**：Wireshark 官方版不支持中文界面（仅支持英文）。第三方汉化版可能存在，但不能保证与最新版本同步，且可能有安全风险（被植入恶意代码）。建议直接使用官方英文版。

---

### Q10：如何在 Wireshark 中调整数据包列表的"行高"？

**A**：Wireshark 没有直接的行高调节选项。行高由字体大小间接决定：
1. `Edit` → `Preferences…` → `Appearance` → `Font and Colors`
2. 调整 `Main font` 的大小，所有界面的文字（包括行高）都会按比例变化

---

## :white_check_mark: 九、总结 + 检查清单

### 9.1 本章核心收获

经过本章的学习，你应该已经：

- **认识了 Wireshark 的六大功能区域**，理解了"自顶向下、由粗到细"的分析逻辑
- **学会了自定义工具栏**，能够根据工作习惯将常用功能放在最顺手的位置
- **掌握了 6 种时间格式**的使用场景，能够精准测量网络延迟和通信时序
- **能够创建和管理着色规则**，让重要数据包在列表中"一眼可见"
- **熟悉了 Profile 管理**，能够在不同分析场景之间一键切换
- **掌握了 20+ 核心快捷键**，大大提升了数据包分析的效率

### 9.2 自检清单

请逐项确认：

- [ ] 我能说出 Wireshark 主界面 6 个区域的名称
- [ ] 我能解释 Packet List / Packet Details / Packet Bytes 三个面板的关系
- [ ] 我能独立创建一个 Profile 并配置独立的列定义和着色规则
- [ ] 我能创建至少 3 条有意义的分组着色规则
- [ ] 我能切换 6 种时间格式并解释各自的适用场景
- [ ] 我能使用时间参考功能测量网络延迟
- [ ] 我能使用 Ctrl+E / Ctrl+G / Ctrl+T / Ctrl+Alt+Shift+T 完成基本分析流程
- [ ] 我能导出和导入着色规则
- [ ] 我能在 3 秒内完成"跳转→标记→设置时间参考→追踪 TCP 流"
- [ ] 我知道如何备份和恢复 Wireshark 配置

### 9.3 下一章预告

在**第 03 章**中，我们将进入 Wireshark 最强大的功能领域——**"显示过滤器与抓包过滤器实战"**。你将学习：

- 过滤器的语法规则和逻辑运算符
- 超过 50 个实用过滤器表达式
- 如何用过滤器快速定位攻击流量
- 过滤器的性能优化技巧

---

> :closed_book: **参考资料**
>
> - Wireshark 官方用户手册：https://www.wireshark.org/docs/wsug_html_chunked/
> - Wireshark Wiki 界面自定义：https://wiki.wireshark.org/Customize
> - Wireshark Sample Captures：https://wiki.wireshark.org/SampleCaptures
> - Wireshark Display Filters Reference：https://www.wireshark.org/docs/dfref/

---

*本章编写于 2026 年 6 月 | Wireshark 网络分析入门指南 | 第 02 章* :closed_book:
