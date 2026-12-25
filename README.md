# wifit3-sniffer

Windows 下的 802.11 空口抓包工具（中文交互菜单 + 命令行 + rpcap 服务），
基于 [derv82/wifit3](https://github.com/derv82/wifit3) **v0.9.0**（GPL-2.0-only）封装，
复用其 42 种 USB 无线网卡芯片驱动，提供开箱即用的抓包体验，并可打包为单文件 `exe`。

> 仅用于无线网络安全研究、教学与学习交流。请遵守当地法律法规，勿用于未授权的网络活动。

## 功能

| 序号 | 功能 | 说明 |
|---|---|---|
| `[1]` | 全信道跳频抓包 | 自动在网卡支持的信道间跳频，抓全频段帧 |
| `[2]` | 固定信道抓包 | 指定单个信道抓包，带信道纯净度过滤 |
| `[3]` | 指定信道列表抓包 | 只在指定的一组信道内跳频 |
| `[4]` | 扫描 WiFi 列表 | 列出 AP 的 SSID / BSSID / 信道 / 频段 / 加密 / 信号；**同名双频（2.4G 与 5G）分别列出、成对相邻**，扫描时长自动保证覆盖全部信道 |
| `[5]` | 抓取指定终端 | 选定目标 AP 与终端 MAC，只抓两者间的数据帧；抓包期间**实时识别 WPA 四次握手**（ANonce/SNonce/Replay 校验）并逐条提示 msg1→2→3→4 |
| `[6]` | 卸载 / 还原网卡驱动 | 调用 wifit3 的驱动卸载流程，恢复网卡为系统原始驱动 |
| `[7]` | 重新扫描网卡 | 重新枚举 USB 设备 |
| `[8]` | 启动 rpcap 服务 | 启动内置 rpcap 服务（默认端口 `12002`），供 Wireshark / tshark / dumpcap 远程抓包；启动后倒计时 **30 秒**提示打开 Wireshark 监听，到期自动推送数据流 |
| `[0]` | 退出 | — |

其他特性：

- **单实例互斥**：同一时刻仅允许一个抓包进程占用网卡，避免多进程抢帧导致"连上但无包"。
- **稳定长连接**：整个菜单会话只连接一次网卡，所有扫描/抓包在同一连接上完成。
- **固件与驱动完整性自检**：`--selftest` 校验驱动模块导入、资源式固件可读性、协议与路径校验等。

## 目录结构

```
.
├── wifit3_menu.py          # 交互式中文菜单入口（功能 [1]~[8]）
├── wifit3_sniffer.py       # 设备枚举、连接、扫描、抓包核心 + 命令行入口
├── rpcap_server.py         # rpcap v0 服务端（供 Wireshark 等远程抓包）
├── eapol.py                # EAPOL-Key / WPA 四次握手解析与握手识别
├── verify_pcap.py          # pcap 文件校验工具（radiotap/802.11 解析）
├── pcap_writer.py          # pcap 写入封装
├── env_fix.py              # 自动检测/重建 Python 虚拟环境
├── build_exe.bat           # 一键打包单文件 exe（PyInstaller）
├── wifit3_menu.bat         # Windows 启动脚本（自动修复环境）
├── wifit3-menu.spec        # PyInstaller 配置
├── dist/                   # 打包输出（未入库，由 build_exe.bat 生成）
└── wifit3-master/          # 上游 wifit3 v0.9.0 源码快照（GPL-2.0-only）
```

## 环境要求

- Windows 10/11 x64
- Python 3.11+（仅源码运行与打包需要；使用已打包 exe 不需要）
- 一块受 wifit3 支持的 USB 无线网卡（支持 42 种芯片、413 个 VID:PID；
  完整列表见 `wifit3-master/docs/SUPPORTED-HARDWARE.md` 与 `python wifit3_sniffer.py --list`）
- 首次使用若提示需要 WinUSB 驱动，按程序提示确认安装（由 wifit3 内置的 `wdi-simple` 完成）
- 可选：Wireshark（使用 `[8]` rpcap 服务时）

## 快速开始

### 1. 源码运行

双击 `wifit3_menu.bat`：脚本会检查 `wifit3-master/.venv`，缺失或失效时自动调用 `env_fix.py`
重建环境并安装依赖，然后启动菜单。

也可以手动启动：

```bat
wifit3-master\.venv\Scripts\python.exe wifit3_menu.py
```

### 2. 打包为单文件 exe

双击 `build_exe.bat`（需要先具备可用的 venv；脚本会自动安装 PyInstaller），
产物位于 `dist\wifit3-menu.exe`。打包已排除 UI / 爆破 / 保险库等无关模块与依赖，只保留抓包所需部分。

```bat
build_exe.bat
dist\wifit3-menu.exe --selftest
```

### 3. 命令行抓包

`wifit3_sniffer.py` 也可直接作为命令行工具使用：

```bat
:: 列出检测到的受支持网卡
wifit3-master\.venv\Scripts\python.exe wifit3_sniffer.py --list

:: 固定信道 6 抓包 10 秒，保存到 out.pcap
wifit3-master\.venv\Scripts\python.exe wifit3_sniffer.py --channel 6 --duration 10 --out out.pcap

:: 在 1/6/11/36/48 信道间跳频抓包
wifit3-master\.venv\Scripts\python.exe wifit3_sniffer.py --channels 1 6 11 36 48 --hop-interval 0.5 --duration 20 --out hop.pcap
```

常用参数：`--device` 选择网卡、`--channel` 固定信道、`--channels` 指定跳频信道、
`--hop-interval` 跳频间隔、`--duration` 抓包秒数、`--snaplen` 抓包长度、`--out` 输出 pcap、`--no-log` 关闭帧日志。

### 4. rpcap 联调 Wireshark

1. 在菜单中按 `8`，端口直接回车使用默认 `12002`；选择抓包信道（回车为全信道跳频）。
   在"同时存一份 pcap?"提示处可按需输入文件名或回车只推流。
2. 服务会立即启动并开始 30 秒倒计时，此时打开 Wireshark：

```bat
"D:\Wireshark\Wireshark.exe" -k -i rpcap://127.0.0.1:12002/wifit3
```

或在 Wireshark 图形界面「捕获 → 选项」的接口栏填入 `rpcap://127.0.0.1:12002/wifit3`。
倒计时结束后开始接收空口帧；在菜单窗口按 `q` 停止服务。

### 5. 自检与校验

```bat
wifit3-master\.venv\Scripts\python.exe wifit3_menu.py --selftest
wifit3-master\.venv\Scripts\python.exe eapol.py --selftest
wifit3-master\.venv\Scripts\python.exe verify_pcap.py --selftest
wifit3-master\.venv\Scripts\python.exe verify_pcap.py out.pcap
```

## 上游版本与改动说明

本仓库在 `wifit3-master/` 内置了上游 [derv82/wifit3](https://github.com/derv82/wifit3)
**v0.9.0** 的完整源码快照（未修改上游代码），并在此基础上增加了本仓库根目录的菜单封装、
rpcap 服务端、EAPOL 握手识别与抓包工具链。相对上游的主要封装层改动包括：

- 中文交互菜单与稳定的单连接会话管理、单实例互斥；
- 扫描结果按 SSID 分组展示并区分 2.4G / 5G BSSID，跳频间隔按扫描时长自适应；
- 定频抓包对旧信道残留帧的过滤；
- rpcap v0 服务端（多客户端隔离、默认端口 12002、30 秒延时推流、异常与超时保护）；
- EAPOL-Key 大端字段解析与 WPA 四次握手校验；
- 单文件 exe 打包配置（排除与抓包无关的 ui / campaigns / crack / vault / persist 等模块）。

## 许可协议与第三方声明

- 本项目为 [derv82/wifit3](https://github.com/derv82/wifit3)（**GPL-2.0-only**）的衍生作品，
  整体按 **GNU General Public License v2.0** 发布，完整条款见根目录 [`LICENSE`](LICENSE)。
- 上游版权归 derv82 及 wifit3 贡献者所有；`wifit3-master/` 保留其原始 `LICENSE`、版权与文档。
- **固件二进制**（`wifit3-master/src/wifit3/chips/*/assets/*.bin` 等）**不属于 GPL**，
  是各芯片厂商按各自许可原样分发的固件，来源、授权与校验信息详见
  `wifit3-master/docs/FIRMWARE.md`。
- Windows 驱动安装辅助工具 `wdi-simple.exe` 为 **LGPL-3.0**，以独立进程方式调用；
  详见 `wifit3-master/src/wifit3/setup/bin/`。
- 其他第三方依赖（`libusb-package`、`pyusb` 等）遵循各自的开源许可。

如果你再分发本项目的二进制（包括 `dist\wifit3-menu.exe`），请随附本仓库对应源码与 `LICENSE`，
并保留上游署名与上述第三方声明。

## 致谢

- [derv82/wifit3](https://github.com/derv82/wifit3) —— 芯片驱动与协议实现基础
- 各芯片厂商与 `linux-firmware` —— 固件来源
- Wireshark / libpcap / Npcap —— rpcap 协议与抓包生态
