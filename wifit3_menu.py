#!/usr/bin/env python3
"""wifit3 空口抓包器 — 交互式菜单入口 (Windows)

双击运行 wifit3_menu.bat 启动本程序。按序号选择功能模块进入对应功能。

设计要点 (适配 MT7921AU 驱动的特性):
  - 整个菜单进程**只 connect 一次** (connect_iface), 所有抓包/扫描在同一连接上切信道完成,
    规避 wifit3 驱动 close 只停 RX、不释放 USB 句柄导致的同进程二次 connect 的 Access denied。
  - 所有异步操作 (connect / scan_on / capture / close) 跑在**同一个事件循环**里
    (asyncio.run(_menu_loop)), 交互输入走 worker 线程 (to_thread), 保证 RX reader 线程
    始终持有有效的 loop, 不会报 "Event loop is closed"。
"""
from __future__ import annotations

import asyncio
import os
import re
import sys
import time
import unicodedata
from pathlib import Path

_FROZEN = bool(getattr(sys, "frozen", False))
if not _FROZEN:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from wifit3_sniffer import (  # noqa: E402
    devices, connect_iface, scan_on, capture, platform_setup, HeadlessPrompter, _brand,
)
from rpcap_server import (  # noqa: E402
    DEFAULT_PORT, PUSH_DELAY, RpcapServer, lan_ip,
)

# 脚本目录: pcap 默认输出到这里, 与 cwd 无关。打成 exe 后取 exe 所在目录, 而不是临时解包目录
BASE = (Path(sys.executable).resolve().parent if _FROZEN else Path(__file__).resolve().parent)

# [8] rpcap 服务运行中的停止指令 (大小写不敏感); 用户习惯敲 quit/exit, 都放行
_STOP_WORDS = frozenset({"q", "quit", "exit", "stop", "esc"})

_MUTEX = None


def _acquire_single_instance() -> bool:
    """单实例互斥: 同一块 USB 网卡同一时刻只能被一个进程读取。

    两个实例同时提交 bulk-IN 读时, 帧不会被复制, 而是被其中一个抢先取走,
    表现为 "rpcap 已连上、数据通道已建立, 但 Wireshark 一包都收不到"。
    命名互斥量随进程销毁自动释放, 崩溃也不会残留。
    """
    global _MUTEX
    if os.name != "nt":
        return True
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    _MUTEX = k32.CreateMutexW(None, False, "Local\\wifit3-capture-singleton")
    if not _MUTEX:
        return True                          # 拿不到句柄时不要挡住正常使用
    return ctypes.get_last_error() != 183    # 183 = ERROR_ALREADY_EXISTS

BANNER = r"""
======================================================
        wifit3 空口抓包器  (Windows)
   复用 wifit3 芯片驱动, 抓取 802.11 空口帧
======================================================
"""

MENU_TEXT = """
  功能模块
  ─────────────────────────────
  [1] 全信道跳频抓包 · 全部信道
  [2] 固定信道抓包 · 单个信道
  [3] 指定信道列表抓包 · 多个信道
  [4] 扫描 WiFi 列表 (选 SSID 抓包)
  [5] 抓取指定终端
  [6] 卸载 / 还原网卡驱动
  [7] 重新扫描网卡
  [8] 启动 rpcap 服务
  [0] 退出
  ─────────────────────────────
"""

# 菜单文字是手改的, 分发写在 _menu_loop 里, 两者容易脱节 (改了号码忘改代码,
# 或删了一行忘了删分支)。这里登记代码实际支持的序号, 启动时与 MENU_TEXT 比对。
MENU_KEYS = {
    "1": "全信道跳频抓包",
    "2": "固定信道抓包",
    "3": "指定信道列表抓包",
    "4": "扫描 WiFi 列表",
    "5": "抓取指定终端",
    "6": "卸载 / 还原网卡驱动",
    "7": "重新扫描网卡",
    "8": "启动 rpcap 服务",
    "0": "退出",
}


def audit_menu() -> list[str]:
    """比对 MENU_TEXT 里的 [序号] 与 MENU_KEYS, 返回不一致项 (空列表 = 已同步)。"""
    shown = re.findall(r"^\s*\[([^\]]+)\]", MENU_TEXT, flags=re.M)
    problems: list[str] = []
    dup = sorted({k for k in shown if shown.count(k) > 1})
    if dup:
        problems.append("序号重复: " + ", ".join(f"[{k}]" for k in dup))
    missing = [k for k in MENU_KEYS if k not in shown]        # 代码有, 菜单没写
    extra = [k for k in shown if k not in MENU_KEYS]          # 菜单有, 代码不认
    if missing:
        problems.append("菜单漏了 (代码里有): " + ", ".join(f"[{k}]" for k in missing))
    if extra:
        problems.append("菜单多了 (代码不认, 按了会报无效序号): " + ", ".join(f"[{k}]" for k in extra))
    return problems


def q(prompt: str, default: str = "") -> str:
    """同步 input() (仅用于选卡); Ctrl+C / EOF 直接抛出以优雅退出。"""
    try:
        v = input(prompt).strip()
    except KeyboardInterrupt:
        print()
        raise
    return v or default


def _chfmt(ch) -> str:
    """信道显示: ch6(2.4G) / ch48(5G)。同一个 SSID 在 2.4G/5G 上是两个不同 BSSID, 标出频段
    才不会选错 —— 选错频段 [5] 就一帧都抓不到。"""
    if ch is None:
        return "ch??(?)"
    band = "2.4G" if 1 <= ch <= 14 else ("5G" if 32 <= ch <= 196 else "?")
    return f"ch{ch:<3}({band})"


def _disp_w(s: str) -> int:
    """终端显示宽度: 中日韩全角字符占 2 列, 否则 1 列。用于对齐含中文的表格。"""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def _fit(s: str, width: int) -> str:
    """按显示宽度截断 (超宽以 … 结尾), 避免超长/中文 SSID 把后面列挤歪。"""
    if _disp_w(s) <= width:
        return s
    out: list[str] = []
    used = 0
    for ch in s:
        cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + cw > width - 1:
            break
        out.append(ch)
        used += cw
    return "".join(out) + "…"


# Windows 保留设备名: 用它们当文件名会打开设备而不是建文件
_WIN_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def _resolve_pcap_path(name: str) -> tuple[Path | None, str]:
    """校验并解析用户输入的 pcap 文件名, 返回 (绝对路径, 错误信息)。

    拒绝: 非法字符 < > : " | ? *、控制字符、以空格/点结尾、保留设备名、
    ``..`` 路径、盘符后缺分隔符 (``C:foo`` 会落到进程 CWD, 不是脚本目录)、
    不存在的父目录。校验在写文件之前做, 免得 PcapWriter 抛 OSError 把整个程序带崩。
    """
    raw = name.strip().strip('"')
    if not raw:
        return None, "文件名为空"
    if not raw.lower().endswith(".pcap"):
        raw += ".pcap"
    if any(ord(c) < 32 for c in raw):
        return None, "含控制字符"
    drive = ""
    rest = raw
    m = re.match(r"^([A-Za-z]):(.*)$", raw)
    if m:
        drive = m.group(1).upper() + ":"
        rest = m.group(2)
        if not rest.startswith(("\\", "/")):
            return None, "盘符后需紧跟路径分隔符 (例 D:\\cap.pcap)"
        rest = rest.lstrip("\\/")
    parts = [x for x in re.split(r"[\\/]+", rest) if x not in ("", ".")]
    if not parts:
        return None, "缺少文件名"
    if any(x == ".." for x in parts):
        return None, "不允许包含 .. 路径"
    for part in parts:
        if any(c in '<>:"|?*' for c in part):
            return None, '含非法字符 (不能有 < > : " | ? *)'
        if part != part.rstrip(" ."):
            return None, "名称不能以空格或点结尾"
        if part.split(".")[0].upper() in _WIN_RESERVED:
            return None, f"'{part}' 是系统保留名"
    if drive:
        p = Path(drive + "\\" + "\\".join(parts))
    elif raw[:1] in ("\\", "/"):
        p = Path("\\" + "\\".join(parts))
    else:
        p = BASE.joinpath(*parts)
    parent = p.parent
    if not parent.is_dir():
        return None, f"目录不存在: {parent}"
    if p.is_dir():
        return None, "这是目录, 请给出文件名"
    return p, ""


def _ap_group_key(a: dict) -> str:
    """同名判定用的键: 隐藏 SSID 按 BSSID 各自成组, 不互相合并。"""
    return a.get("ssid") or f"(hidden:{a['bssid']})"


def _print_ap_list(items: list[dict]) -> None:
    """打印扫描结果表 —— 重点是把**同名 SSID 的 2.4G / 5G 区分开**。

    同一个 SSID 通常有两个 BSSID (2.4G 一个、5G 一个), 只写 SSID 会让人以为只有一个热点,
    选错那个频段 [5] 就一帧都抓不到。这里: 同名相邻排列 + 频段单列 + "同名 1/2" 标号。
    """
    total_bssid = len(items)
    total_ssid = len({_ap_group_key(a) for a in items})
    twins = total_bssid - total_ssid
    head = f"\n[*] 扫描到 {total_bssid} 个 BSSID / {total_ssid} 个 SSID"
    if twins:
        head += f" (其中 {twins} 条是同名 SSID 的另一频段, 已排在相邻行)"
    print(head + ":")

    # 列: (表头, 显示宽度, 对齐)。加密列放最后且不补宽度 —— "WPA2/WPA3-PSK+SAE-CCMP"
    # 这类长串会把后面的 BSSID 挤歪, 放最后就只影响行尾留白。
    cols = [("#", 4, "r"), ("SSID", 20, "l"), ("频段", 5, "l"), ("信道", 6, "l"),
            ("信号", 5, "r"), ("BSSID", 17, "l"), ("同名", 4, "l")]

    def render(cells: list[str], enc: str = "") -> str:
        out = []
        for (_, w, al), v in zip(cols, cells):
            v = _fit(v, w)
            pad = " " * max(0, w - _disp_w(v))
            out.append((pad + v) if al == "r" else (v + pad))
        return "  " + "  ".join(out).rstrip() + (f"  {enc}" if enc else "")

    hdr = render([c[0] for c in cols])
    print(hdr)
    print("  " + "-" * _disp_w(hdr))

    seen: dict[str, int] = {}
    for i, a in enumerate(items, 1):
        k = _ap_group_key(a)
        seen[k] = seen.get(k, 0) + 1
        cnt = sum(1 for x in items if _ap_group_key(x) == k)
        same = f"{seen[k]}/{cnt}" if cnt > 1 else ""
        ssid = a.get("ssid") or "(hidden)"
        band = a.get("band") or ("2.4G" if (a.get("channel") or 0) <= 14 else "5G")
        ch = a.get("channel")
        print(render([f"[{i:>2}]", ssid, band, f"ch{ch}" if ch else "ch?", str(a["rssi"]),
                      a["bssid"], same], a.get("encryption") or "OPEN"))
    if twins:
        print("  (同名 1/2、2/2 = 同一个 SSID 的两个 BSSID, 通常就是 2.4G 与 5G; "
              "要抓的终端只连在其中一个上)")


def _print_twins(items: list[dict], a: dict, when: str = "") -> None:
    """提示同名 SSID 的其它 BSSID (强调频段不同、BSSID 不同)。"""
    twins = [x for x in items if _ap_group_key(x) == _ap_group_key(a) and x["bssid"] != a["bssid"]]
    if not twins:
        return
    print(f"[!] {when}同名 SSID 还有 {len(twins)} 个 BSSID: "
          + ", ".join(f"{x['bssid']} @ {x.get('band') or '?'} {_chfmt(x['channel'])}" for x in twins))
    print("    2.4G 与 5G 是**两个独立的 BSSID**, 终端只会关联其中一个; "
          "抓错频段一帧都收不到。")


def _short(d) -> str:
    brand = _brand(d)
    st = f"{d.bus}:{d.address}" if d.bus is not None else "无WinUSB"
    return f"{d.chipset:<12} {st:<10} {brand}"


def pick_device(devs):
    """多卡时让用户选, 单卡直接用。返回 DeviceID 或 None。"""
    if not devs:
        return None
    if len(devs) == 1:
        return devs[0]
    print("请选择网卡:")
    for i, d in enumerate(devs, 1):
        print(f"  [{i}] {_short(d)}")
    try:
        i = int(q("编号 (回车取消): "))
    except ValueError:
        return None
    if 1 <= i <= len(devs):
        return devs[i - 1]
    return None


def _echo(s: str) -> None:
    try:
        sys.stdout.write(s)
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        pass


async def _read_line(prompt: str) -> str:
    """读一行输入。

    控制台 (isatty) 下用 msvcrt 非阻塞轮询: 任务被取消时不会留下一个卡在 input()
    上的后台线程去吞下一次输入 (旧实现用 to_thread(input), 取消后旧线程仍占着 stdin,
    下一个提示会读不到任何输入而挂起)。
    stdin 被重定向 (管道/测试) 时退回 to_thread(input)。
    """
    try:
        is_tty = sys.stdin.isatty()
    except Exception:  # noqa: BLE001
        is_tty = False
    if not is_tty:
        try:
            return await asyncio.to_thread(input, prompt)
        except KeyboardInterrupt:
            print()
            raise
    try:
        import msvcrt
    except ImportError:
        return await asyncio.to_thread(input, prompt)

    _echo(prompt)
    buf: list[str] = []
    while True:
        try:
            while msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):        # 方向键/功能键前缀, 吞掉后续一字节
                    try:
                        msvcrt.getwch()
                    except Exception:  # noqa: BLE001
                        pass
                    continue
                if ch == "\x03":                  # Ctrl+C
                    _echo("\n")
                    raise KeyboardInterrupt
                if ch == "\x1a":                  # Ctrl+Z = EOF
                    _echo("\n")
                    raise EOFError
                if ch in ("\r", "\n"):
                    _echo("\n")
                    return "".join(buf)
                if ch == "\x08":                  # 退格
                    if buf:
                        buf.pop()
                        _echo("\b \b")
                    continue
                if ch >= " ":
                    buf.append(ch)
                    _echo(ch)
        except (KeyboardInterrupt, EOFError):
            raise
        except Exception:  # noqa: BLE001  句柄异常时退回阻塞读
            return await asyncio.to_thread(input, "")
        await asyncio.sleep(0.03)


async def aq(prompt: str, default: str = "") -> str:
    """协程内交互输入 (不阻塞事件循环, 让 RX reader 线程投递保持有效)。"""
    v = (await _read_line(prompt)).strip()
    return v or default


async def _enter() -> None:
    await _read_line("按回车继续…")


async def _ask_out() -> str:
    """命名规则: 直接回车 = 自动命名; 输入名称 = 自定义 (自动补 .pcap 并落到脚本目录)。"""
    while True:
        v = (await aq("保存 pcap? (回车=自动命名; 输入名称=自定义): ")).strip().strip('"')
        if not v or v == "auto":
            return str(BASE / time.strftime("sniff-%Y%m%d-%H%M%S.pcap"))
        p, err = _resolve_pcap_path(v)
        if err == "":
            return str(p)
        print(f"[!] 文件名不可用: {err}")


async def _ask_duration() -> float:
    d_raw = await aq("抓取秒数 (回车=持续到按 q 停止): ")
    try:
        return float(d_raw) if d_raw else 0.0
    except ValueError:
        print("[!] 秒数无效, 按持续模式。")
        return 0.0


async def _uninstall(dev) -> None:
    print("[*] 正在卸载该卡 WinUSB 驱动 (将弹出 UAC 授权), 请确认…")
    try:
        result = await platform_setup().uninstall(dev, HeadlessPrompter(confirm=True))
        print(f"[*] {result.message}")
    except Exception as e:  # noqa: BLE001
        print(f"[!] 卸载出错: {type(e).__name__}: {e}")


async def _run_capture(kind: str, iface) -> None:
    """在已连接 iface 上按功能类型抓包 (复用同一连接, 不重新 connect)。"""
    out = await _ask_out()
    d = await _ask_duration()
    if kind == "1":
        n = await capture(iface, out=out, duration=d, no_log=True)
    elif kind == "2":
        ch_raw = await aq("信道号 (1-14 或 36-165): ")
        try:
            ch = int(ch_raw)
        except ValueError:
            print("[!] 无效信道。")
            return
        n = await capture(iface, channel=ch, out=out, duration=d, no_log=True)
    elif kind == "3":
        raw = await aq("信道列表 (空格分隔, 如: 1 6 11): ")
        try:
            chs = [int(x) for x in raw.split()]
        except ValueError:
            chs = []
        if not chs:
            print("[!] 无效信道列表。")
            return
        n = await capture(iface, channels=chs, out=out, duration=d, no_log=True)
    else:
        return
    if n < 0:
        print("\n[-] 抓包未启动 (原因见上方提示), 返回主菜单。")
    else:
        print(f"\n[*] 抓包结束 (保存 {n} 帧), 返回主菜单。")
    await _enter()


async def _scan_capture(iface) -> None:
    """在已连接 iface 上扫描热点 -> 用户选 SSID -> 同一连接抓包 (全程一次事件循环)。"""
    dur_raw = await aq("扫描秒数 (默认 10): ")
    try:
        dur = float(dur_raw) if dur_raw else 10.0
    except ValueError:
        dur = 10.0
    items = await scan_on(iface, duration=dur)
    if not items:
        print("[!] 扫描未发现任何热点。")
        await _enter()
        return
    _print_ap_list(items)
    raw = await aq("选择要抓包的 SSID 序号 (回车取消): ")
    try:
        i = int(raw) if raw else 0
    except ValueError:
        i = 0
    if not (1 <= i <= len(items)):
        return
    a = items[i - 1]
    print(f"[*] 目标热点: {a['ssid'] or '(hidden)'}  BSSID={a['bssid']}  "
          f"{a.get('band') or '?'} {_chfmt(a['channel'])}  {a['encryption']}")
    _print_twins(items, a, "该 SSID ")
    out = await _ask_out()
    d = await _ask_duration()
    n = await capture(iface, channel=a["channel"], bssid_filter=a["bssid"], out=out, duration=d, no_log=True)
    if n < 0:
        print("\n[-] 抓包未启动 (原因见上方提示), 返回主菜单。")
    else:
        print(f"\n[*] 抓包结束 (保存 {n} 帧), 返回主菜单。")
    await _enter()


async def _ask_mac(prompt: str) -> str | None:
    """读取并校验 MAC (XX:XX:XX:XX:XX:XX); 回车返回 None 表示取消。"""
    while True:
        v = (await aq(prompt)).strip().replace("-", ":").replace(".", ":")
        if not v:
            return None
        parts = v.split(":")
        if len(parts) == 6 and all(len(p) == 2 for p in parts):
            try:
                [int(p, 16) for p in parts]
                return v.lower()
            except ValueError:
                pass
        print("[!] MAC 格式应为 XX:XX:XX:XX:XX:XX, 请重新输入。")


async def _target_capture(iface) -> None:
    """扫描选 AP -> 输入目标终端 MAC -> 定频到 AP 信道, 只抓该 STA 与 AP 之间的帧(含数据/EAPOL)。"""
    dur_raw = await aq("扫描秒数 (默认 10): ")
    try:
        dur = float(dur_raw) if dur_raw else 10.0
    except ValueError:
        dur = 10.0
    items = await scan_on(iface, duration=dur)
    if not items:
        print("[!] 扫描未发现任何热点。")
        await _enter()
        return
    _print_ap_list(items)
    raw = await aq("选择目标 AP 序号 (回车取消): ")
    try:
        i = int(raw) if raw else 0
    except ValueError:
        i = 0
    if not (1 <= i <= len(items)):
        return
    a = items[i - 1]
    if a.get("channel") is None:
        print("[!] 该 AP 未探测到信道, 无法定频, 请改用 [2] 固定信道抓包。")
        await _enter()
        return
    print(f"[*] 目标 AP: {a['ssid'] or '(hidden)'}  BSSID={a['bssid']}  "
          f"{a.get('band') or '?'} {_chfmt(a['channel'])}  {a['encryption']}")
    _print_twins(items, a, "")
    sta = await _ask_mac("目标终端 MAC (XX:XX:XX:XX:XX:XX, 回车取消): ")
    if not sta:
        print("[-] 已取消。")
        return
    print(f"[*] 将只抓取 {sta} <-> {a['bssid']} 之间的帧 (定频 ch{a['channel']}, 含数据帧)。")
    print("[!] 想捕获 EAPOL 4-way 握手用于 Wireshark 解密, 请在抓包期间让该终端断开重连一次。")
    print("[*] 收齐完整四次握手 (msg1→2→3→4) 时会立即在终端提示, 看到后按 q 或回车停止。")
    out = await _ask_out()
    d = await _ask_duration()
    n = await capture(iface, channel=a["channel"], bssid_filter=a["bssid"],
                      sta_filter=sta, hs_notify=True, out=out, duration=d, no_log=True)
    if n < 0:
        print("\n[-] 抓包未启动 (原因见上方提示), 返回主菜单。")
    else:
        print(f"\n[*] 抓取结束 (保存 {n} 帧), 返回主菜单。")
        if n <= 0:
            print("[!] 这个 BSSID / 信道上没有抓到该终端的任何帧。常见原因:")
            print("    - 终端此刻不在线或在省电休眠: 在终端上关一次再开 WiFi, 趁重连时抓。")
            others = [x for x in items
                      if _ap_group_key(x) == _ap_group_key(a) and x["bssid"] != a["bssid"]]
            for x in others:
                print(f"    - 同名 SSID 的另一个 BSSID: {x['bssid']} @ {x.get('band') or '?'} "
                      f"{_chfmt(x['channel'])} rssi={x['rssi']} —— 终端多半连的是这个 (2.4G/5G 是两个不同 BSSID)。")
        else:
            print("[!] 若全程没有出现 EAPOL 提示: EAPOL 只在终端重连时出现, 请让该终端断开再连一次。")
    await _enter()


async def _rpcap(iface) -> None:
    """[8] 启动 rpcap 服务: 把抓到的帧实时推给远程 Wireshark (rpcap:// 接口)。

    注意顺序: "同时存一份 pcap?" 一回车就**立刻监听端口**, 然后空转 ``PUSH_DELAY``
    秒才开始推帧 —— 这段时间专门留给用户去 Wireshark 里连上并点 Start。反过来先抓再等人
    来连, 客户端连上时前面已经攒了一批帧 (还没人收), 握手那一瞬间很容易被错过。
    """
    port_raw = await aq(f"监听端口 (回车={DEFAULT_PORT}): ")
    try:
        port = int(port_raw) if port_raw else DEFAULT_PORT
    except ValueError:
        print("[!] 端口无效。")
        await _enter()
        return
    if not 1 <= port <= 65535:
        print("[!] 端口需在 1-65535 之间。")
        await _enter()
        return

    ch_raw = await aq("固定信道 (1-14 / 36-165, 回车=全信道跳频): ")
    channel = None
    if ch_raw:
        try:
            channel = int(ch_raw)
        except ValueError:
            print("[!] 信道无效。")
            await _enter()
            return
        supported = list(getattr(iface, "supported_channels", None) or [])
        if supported and channel not in supported:
            print(f"[!] 该网卡不支持信道 {channel} (支持: {supported})。")
            await _enter()
            return

    out = ""
    while True:
        name_raw = (await aq("同时存一份 pcap? (回车=只推流; 输入名称=落盘): ")).strip().strip('"')
        if not name_raw:
            break
        p, err = _resolve_pcap_path(name_raw)
        if err:
            print(f"[!] 文件名不可用: {err}")
            continue
        out = str(p)
        break

    desc = f"wifit3 802.11 monitor ({iface.mac_address or 'MT7921AU'}) @ch{channel or 'hop'}"
    srv = RpcapServer(port=port, iface_name="wifit3", iface_desc=desc)
    try:
        actual = await srv.start()
    except OSError as e:
        print(f"[!] rpcap 服务启动失败: {e}")
        await _enter()
        return

    ip = lan_ip()
    print(f"\n[*] rpcap 服务已在端口 {actual} 监听  ("
          f"{'定频 ch%d' % channel if channel else '全信道跳频'})")
    print("    本机连接:  rpcap://127.0.0.1:%d/wifit3" % actual)
    print("    局域网:    rpcap://%s:%d/wifit3" % (ip, actual))
    print("    Wireshark: Wireshark -i rpcap://%s:%d/wifit3  (dumpcap 同理)" % (ip, actual))
    if out:
        print(f"    同时落盘:  {Path(out).resolve()}")
    print("[!] 远程访问需放行防火墙入站 TCP %d (首次会弹窗, 选允许)。" % actual)

    # 端口已监听, 但**先不推流**: 空转 PUSH_DELAY 秒给用户去 Wireshark 里点 Start。
    # 倒计时期间连上也能连上 (server 照常响应 AUTH/OPEN/STARTCAP), 只是暂时没有包。
    delay = int(PUSH_DELAY)
    print()
    print(f"[*] 服务已就绪, {delay} 秒后才开始推送数据帧 —— 现在就去开启 Wireshark 监听:")
    print(f"    Wireshark -> 捕获 -> 选项 -> 接口输入 rpcap://127.0.0.1:{actual}/wifit3 -> 开始")
    print(f"    (倒计时内连上不会丢包; 倒计时结束才开始抓, 到时界面上会开始出包)")
    try:
        for left in range(delay, 0, -1):
            print(f"\r[*] 等待 Wireshark 连接… {left:2d} 秒后开始推流 ", end="", flush=True)
            await asyncio.sleep(1)
        print("\r[*] 开始推流, 等待 Wireshark 收包…" + " " * 24)
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n[*] 已取消, 正在关闭 rpcap 服务…")
        await srv.stop()
        await _enter()
        return

    print("[*] 服务运行中; 输入 q / quit / exit 回车停止 (Ctrl+C 也可)。")
    print("    若一直没看到 \"已收到第一帧\", 说明当前信道没抓到帧, 换个信道重试。")

    first = [True]

    def _push(sec: int, usec: int, raw: bytes, ch: int, rssi: int) -> None:
        if first[0]:
            first[0] = False
            print(f"[+] 已收到第一帧 (ch{ch}, {rssi} dBm), 开始推给客户端。")
        srv.push_frame(sec, usec, raw, ch, rssi)

    cap = asyncio.create_task(capture(
        iface, channel=channel, out=out, duration=0, no_log=True,
        on_packet=_push, stop_key=False))   # 本模式自己读 q, 不能再抢 stdin
    user_stop = False
    try:
        while not cap.done():
            ask = asyncio.create_task(aq(">>> "))
            done, _ = await asyncio.wait({ask, cap}, return_when=asyncio.FIRST_COMPLETED)
            if ask in done:
                try:
                    cmd = ask.result()
                except (KeyboardInterrupt, EOFError):
                    print("\n[*] 收到停止信号…")
                    user_stop = True
                    break
                if cmd.strip().lower() in _STOP_WORDS:
                    user_stop = True
                    break
                if cmd.strip():
                    print("    (输入 q / quit / exit 停止服务, 其余输入会被忽略)")
            else:
                # cap 自己先结束 (网卡掉线 / 定频失败等), 不必再等用户输入
                ask.cancel()
                try:
                    await ask
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass
                break
    finally:
        print("[*] 正在停止 rpcap 服务…", end="", flush=True)
        cap_was_done = cap.done()
        if not cap_was_done:
            cap.cancel()
        cap_err: BaseException | None = None
        try:
            await cap
        except asyncio.CancelledError:
            pass
        except Exception as e:  # noqa: BLE001
            cap_err = e
        await srv.stop()
        cli, frames = srv.clients, srv.frames
        print(f" 完成 (推送 {frames} 帧, 停止时在线 {cli} 个会话)。")
        if cap_err is not None:
            print(f"[!] 抓包任务异常终止: {type(cap_err).__name__}: {cap_err}")
        elif not user_stop and cap_was_done:
            if cap.cancelled():
                print("[-] 抓包任务被取消。")
            else:
                n = cap.result()
                if n < 0:
                    print("[-] 抓包未能启动 (原因见上方提示), 服务期间没有采集到任何帧。")
                else:
                    print(f"[-] 抓包任务已自行结束 (网卡掉线?), 已停止服务 (共 {n} 帧)。")
    await _enter()


async def _menu_loop(dev) -> None:
    """菜单主循环 (单例连接 + 单事件循环)。返回时关闭连接、停掉 RX 线程。"""
    iface = await connect_iface(dev)
    if iface is None:
        print("[!] 未进入监听模式 (见上方提示: 网卡需绑定 WinUSB 驱动 / 需重新插拔 / 或未被占用)。")
        return
    # 芯片没应答 MCU 命令时 connect 仍会"成功", 但 MAC 读不到、RX 一帧都没有。
    # 常见于上一次进程被强行结束 (任务管理器/Stop-Process) 后 USB 句柄未走 close。
    if not iface.mac_address:
        print("[!] 网卡无响应 (未能读到 MAC): 芯片处于异常状态, 现在抓不到任何帧。")
        print("    多半是上次程序被强制结束 (任务管理器结束进程 / 直接杀 python.exe) 导致,")
        print("    请拔掉网卡重新插入, 等 3 秒后再启动本程序。")
        try:
            await iface.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            input("按回车退出…")
        except (KeyboardInterrupt, EOFError):
            pass
        return
    try:
        while True:
            print(BANNER)
            print(f"当前网卡: {_short(dev)}")
            print(MENU_TEXT)
            c = await aq("请输入功能序号: ")
            if c == "0":
                break
            if c == "5":                     # 原 [8] 抓取指定终端
                await _target_capture(iface)
                continue
            if c == "7":
                ds = devices()
                print(f"[*] 已重新扫描, 当前 {len(ds)} 块网卡。若插了新卡请重启程序重新连接。")
                await _enter()
                continue
            if c in ("1", "2", "3", "4"):
                if c == "4":
                    await _scan_capture(iface)
                else:
                    await _run_capture(c, iface)
                continue
            if c == "8":                     # 原 [9] rpcap 服务
                await _rpcap(iface)
                continue
            if c == "6":
                try:
                    await iface.close()
                except Exception:  # noqa: BLE001
                    pass
                await _uninstall(dev)
                print("[!] 驱动已卸载, 请重新插拔网卡并重启本程序。")
                await _enter()
                break
            print(f"[!] 无效序号 '{c}'")
            await _enter()
    finally:
        # 关闭要停 RX 线程并释放 USB 句柄, 有 1-2 秒静默; 先给出进度, 避免被误当成卡死
        # 而按 Ctrl+C (那会让 cmd.exe 弹出 "Terminate batch job (Y/N)?" 的询问)。
        print("[*] 正在关闭网卡…", end="", flush=True)
        try:
            await iface.close()
        except Exception:  # noqa: BLE001
            pass
        print(" 完成。再见。")


def _selftest() -> int:
    """体检模式 (wifit3-menu.exe --selftest): 确认打包后的关键依赖都在。

    检查项: 是否 frozen、libusb DLL、wdi-simple.exe、芯片固件 assets、全部芯片驱动能否导入、
    网卡枚举、radiotap 写包。任何一项失败都会打印 [FAIL], 便于排查"exe 没反应/找不到网卡"。
    """
    import importlib
    import pkgutil

    from pcap_writer import build_radiotap

    ok = True
    print(f"[*] frozen={_FROZEN}  exe={sys.executable}")
    print(f"[*] 输出目录 BASE={BASE}")

    try:
        import libusb_package
        lib = libusb_package.get_library_path()
        print(f"[{'OK' if lib else 'FAIL'}] libusb: {lib}")
        ok &= bool(lib)
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] libusb: {type(e).__name__}: {e}")
        ok = False

    if sys.platform == "win32":
        try:
            from wifit3.setup.windows import wdi_simple_path
            p = wdi_simple_path()
            print(f"[{'OK' if p.is_file() else 'FAIL'}] wdi-simple: {p}")
            ok &= p.is_file()
        except Exception as e:  # noqa: BLE001
            print(f"[FAIL] wdi-simple: {type(e).__name__}: {e}")
            ok = False

    # Windows 首次安装 / [6] 卸载 WinUSB: 走无头路径, 不得依赖已被打包排除的 wifit3.ui
    if sys.platform == "win32":
        try:
            import contextlib
            import io
            from types import SimpleNamespace

            from wifit3.setup import windows as _win
            from wifit3.setup.base import SetupResult
            from wifit3_sniffer import platform_setup

            dev = SimpleNamespace(vid=0x0cf3, pid=0x9271, bus=1, address=2,
                                  description="selftest card", chipset="AR9271")
            saved = (_win._launch_winusb, _win._finish_winusb,
                     _win.restore_driver, _win.find_device)
            try:
                _win._launch_winusb = lambda *a, **k: SimpleNamespace(launched=False)
                _win._finish_winusb = lambda pending: SetupResult(
                    ok=False, cancelled=True, message="Elevation cancelled.")
                _win.restore_driver = lambda *a, **k: SetupResult(ok=True, message="Removed.")
                _win.find_device = lambda d: d
                setup = platform_setup()
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    inst_cancel = asyncio.run(setup.install(dev, HeadlessPrompter(confirm=True)))
                    uninst = asyncio.run(setup.uninstall(dev, HeadlessPrompter(confirm=True)))
                    _win._finish_winusb = lambda pending: SetupResult(
                        ok=True, message="WinUSB installed.")
                    inst_ok = asyncio.run(setup.install(dev, HeadlessPrompter(confirm=True)))
            finally:
                (_win._launch_winusb, _win._finish_winusb,
                 _win.restore_driver, _win.find_device) = saved

            checks = {
                "取消安装返回 None": inst_cancel is None,
                "无 wifit3.ui 可安装": inst_ok is dev,
                "无 wifit3.ui 可卸载": bool(uninst.ok),
                "未导入 wifit3.ui": "wifit3.ui" not in sys.modules,
            }
            bad = [k for k, v in checks.items() if not v]
            print(f"[{'OK' if not bad else 'FAIL'}] WinUSB 无头安装/卸载: "
                  + ("4/4 通过" if not bad else ", ".join(bad)))
            ok &= not bad
        except Exception as e:  # noqa: BLE001
            print(f"[FAIL] WinUSB 无头安装/卸载: {type(e).__name__}: {e}")
            ok = False

    # 芯片固件 assets (以 mt7921au 为例; 其余芯片同目录结构)
    try:
        import wifit3.chips.mt7921au.driver as _drv
        assets = Path(_drv.__file__).parent / "assets"
        bins = sorted(p.name for p in assets.glob("*.bin")) if assets.is_dir() else []
        print(f"[{'OK' if bins else 'FAIL'}] 固件: {assets} -> {len(bins)} 个 .bin")
        ok &= bool(bins)
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] 固件: {type(e).__name__}: {e}")
        ok = False

    # 部分驱动用 importlib.resources.files(__package__) 读固件, 打包后走 FrozenImporter
    try:
        from importlib.resources import files as _res_files
        probes = [("wifit3.chips.rtl8192eu", "assets/rtl8192eu_nic.bin"),
                  ("wifit3.chips.rtl8192cu", "assets/rtl8192cufw_A.bin"),
                  # 0.8/0.9 新增驱动 (RT2870 / RTL8852AU) 的固件也要打进包里
                  ("wifit3.chips.rt2870", "assets/rt2870.bin"),
                  ("wifit3.chips.rtl8852au", "assets/rtw8852a_fw-1.bin")]
        missing = []
        for pkg, rel in probes:
            try:
                if not _res_files(pkg).joinpath(rel).read_bytes():
                    missing.append(f"{pkg}:{rel}(空)")
            except Exception as e:  # noqa: BLE001
                missing.append(f"{pkg}:{rel}({type(e).__name__})")
        print(f"[{'OK' if not missing else 'FAIL'}] 资源式固件: "
              + (f"{len(probes)}/{len(probes)} 可读" if not missing else ", ".join(missing)))
        ok &= not missing
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] 资源式固件: {type(e).__name__}: {e}")
        ok = False

    # 全部芯片驱动能否导入 (打包时是 hiddenimport, 漏一个就会在这里暴露)
    import wifit3.chips as _chips
    total = failed = 0
    for m in pkgutil.walk_packages(_chips.__path__, "wifit3.chips."):
        total += 1
        try:
            importlib.import_module(m.name)
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"[FAIL] 驱动导入 {m.name}: {type(e).__name__}: {e}")
    print(f"[{'OK' if not failed and total else 'FAIL'}] 芯片驱动导入: {total - failed}/{total}")
    ok &= not failed and total > 0

    try:
        from wifit3.device.manager import supported_ids
        chips = {c.entry.chipset for c in supported_ids().values()}
        print(f"[OK] 支持芯片: {len(chips)} 种")
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] 芯片表: {type(e).__name__}: {e}")
        ok = False

    try:
        devs = devices()
        print(f"[{'OK' if devs else 'WARN'}] 在位网卡: "
              + (", ".join(f"{d.chipset} {d.bus}:{d.address}" for d in devs) or "无 (插卡后重试)"))
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] 网卡枚举: {type(e).__name__}: {e}")
        ok = False

    try:
        hdr = build_radiotap(0, 6, -42)
        good = len(hdr) == 24
        print(f"[{'OK' if good else 'FAIL'}] radiotap: {len(hdr)} 字节")
        ok &= good
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] radiotap: {type(e).__name__}: {e}")
        ok = False

    # [5] 抓指定终端依赖的两段逻辑: EAPOL 字节识别 + "终端<->AP" 地址过滤
    try:
        from types import SimpleNamespace
        from wifit3_sniffer import _is_eapol, _sta_match

        ap, sta = "54:e1:05:16:08:a0", "70:cd:0d:44:a4:99"
        fake_eapol = (b"\x08\x41" + b"\x00" * 22
                      + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + b"\x02\x03\x00\x75")
        m2 = SimpleNamespace(source=sta, dest=ap, bssid=ap, type="eapol")   # 终端 -> AP
        m1 = SimpleNamespace(source=ap, dest=sta, bssid=ap, type="eapol")   # AP -> 终端
        other = SimpleNamespace(source="aa:bb:cc:dd:ee:ff", dest=ap, bssid=ap, type="data")
        checks = {
            "EAPOL 字节识别": _is_eapol(fake_eapol),
            "过滤: 终端上行帧": _sta_match(m2, sta, ap),
            "过滤: AP 下行帧": _sta_match(m1, sta, ap),
            "过滤: 无关终端的帧被挡": not _sta_match(other, sta, ap),
        }
        bad = [k for k, v in checks.items() if not v]
        print(f"[{'OK' if not bad else 'FAIL'}] [5] EAPOL/终端过滤: "
              + ("4/4 通过" if not bad else ", ".join(bad)))
        ok &= not bad
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] [5] EAPOL/终端过滤: {type(e).__name__}: {e}")
        ok = False

    # [8] rpcap: 默认端口 12002 + 启动后 30 秒空转 (留给用户开 Wireshark)
    try:
        srv = RpcapServer()
        checks = {
            "默认端口 12002": DEFAULT_PORT == 12002 and srv.requested_port == 12002,
            "推流延时 30 秒": abs(float(PUSH_DELAY) - 30.0) < 1e-6,
        }
        bad = [k for k, v in checks.items() if not v]
        print(f"[{'OK' if not bad else 'FAIL'}] [8] rpcap 默认端口/延时: "
              + (f"2/2 通过 (:{DEFAULT_PORT}, {int(PUSH_DELAY)}s)"
                 if not bad else ", ".join(bad)))
        ok &= not bad
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] [8] rpcap 默认端口/延时: {type(e).__name__}: {e}")
        ok = False

    # 文件名校验 + rpcap 有客户端在线时 stop() 不阻塞 (按 q 停止不再卡死)
    try:
        bad_name = _resolve_pcap_path("a?b.pcap")[0] is None
        good_name = _resolve_pcap_path("ok.pcap")[0] is not None

        async def _stop_check() -> bool:
            s = RpcapServer(port=0, log=lambda *a: None)
            p = await s.start()
            r, w = await asyncio.open_connection("127.0.0.1", p)
            await asyncio.sleep(0.05)
            try:
                await asyncio.wait_for(s.stop(), timeout=2.0)
                return True
            except asyncio.TimeoutError:
                return False
            finally:
                w.close()

        stopped = asyncio.run(_stop_check())
        checks = {"非法文件名被拒绝": bad_name, "合法文件名通过": good_name,
                  "在线客户端时 rpcap stop 不阻塞": stopped}
        bad = [k for k, v in checks.items() if not v]
        print(f"[{'OK' if not bad else 'FAIL'}] rpcap 停止/文件名校验: "
              + ("3/3 通过" if not bad else ", ".join(bad)))
        ok &= not bad
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] rpcap 停止/文件名校验: {type(e).__name__}: {e}")
        ok = False

    # 扫描列表: 同名 SSID 的 2.4G / 5G 必须成对出现、相邻、各自带频段标签
    try:
        from wifit3_sniffer import _band_of, sort_ap_items

        sample = [
            {"ssid": "1030", "bssid": "54:e1:05:16:08:a8", "channel": 48, "band": "5G", "rssi": -28},
            {"ssid": "Other", "bssid": "aa:bb:cc:dd:ee:01", "channel": 1, "band": "2.4G", "rssi": -60},
            {"ssid": "1030", "bssid": "54:e1:05:16:08:a0", "channel": 6, "band": "2.4G", "rssi": -16},
            # 与另一组的 2.4G 同信号 (实测 -71 vs -71): 分组排序不能让别的组插进来
            {"ssid": "Xiaomi", "bssid": "50:92:6a:a3:1b:6e", "channel": 1, "band": "2.4G", "rssi": -71},
            {"ssid": "ARC", "bssid": "04:f9:f8:1f:42:18", "channel": 6, "band": "2.4G", "rssi": -71},
            {"ssid": "Xiaomi", "bssid": "50:92:6a:a3:1b:6f", "channel": 40, "band": "5G", "rssi": -94},
        ]
        sort_ap_items(sample)
        order = [x["bssid"][-2:] for x in sample]
        checks = {
            "频段判定 ch6=2.4G": _band_of(6) == "2.4G",
            "频段判定 ch48=5G": _band_of(48) == "5G",
            "同名 SSID 相邻": order[:2] == ["a0", "a8"],
            "组内 2.4G 在 5G 之前": order[0] == "a0",
            "组间按最强信号排": order[2] == "01",
            "同信号时同名不被插队": order[4:6] == ["6e", "6f"],
        }
        bad = [k for k, v in checks.items() if not v]
        print(f"[{'OK' if not bad else 'FAIL'}] [4] 扫描列表 2.4G/5G 区分: "
              + ("6/6 通过" if not bad else ", ".join(bad)))
        ok &= not bad
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] [4] 扫描列表 2.4G/5G 区分: {type(e).__name__}: {e}")
        ok = False

    print(f"\n{'[OK] 自检通过' if ok else '[FAIL] 自检未通过'} (退出码 {0 if ok else 1})")
    return 0 if ok else 1


def menu() -> None:
    """选卡后启动单事件循环菜单 (所有抓包共用一次连接)。"""
    # 输出被重定向到文件/管道时, 用 UTF-8 而不是系统代码页, 免得中文变乱码
    try:
        if not sys.stdout.isatty():
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass
    if "--selftest" in sys.argv:
        sys.exit(_selftest())

    if not _acquire_single_instance():
        print(BANNER)
        print("[!] 已经有另一个 wifit3 正在运行, 本实例退出。")
        print("    同一块网卡同一时刻只能被一个进程读取; 开两个实例时帧会被另一个抢走,")
        print("    表现就是 rpcap 连上了、数据通道也建立了, 但 Wireshark 一包都收不到。")
        print("    请关掉其它 wifit3 窗口 (或结束多余的 python.exe) 后重新启动。")
        try:
            input("按回车退出…")
        except (KeyboardInterrupt, EOFError):
            pass
        return

    devs = devices()
    print(BANNER)
    for line in audit_menu():
        print(f"[!] 菜单自检: {line}")
        print("    请让 MENU_TEXT 与 _menu_loop 的分发保持一致 (改菜单后跑一次 python wifit3_menu.py 即可看到)。")
    if not devs:
        print("当前网卡: 无 (插入 wifit3 支持的网卡后重试)。")
        try:
            input("按回车退出…")
        except (KeyboardInterrupt, EOFError):
            print()
        return
    print(f"当前网卡 ({len(devs)} 块):")
    for d in devs:
        print(f"   - {_short(d)}")
    dev = pick_device(devs)
    if dev is None:
        print("再见。")
        return
    print(f"[*] 目标网卡: {dev.chipset}  {_short(dev)}\n")
    try:
        asyncio.run(_menu_loop(dev))
    except KeyboardInterrupt:
        # Ctrl+C 同时打给 python 和外层的 cmd.exe, cmd 会追问 "Terminate batch job (Y/N)?"
        print("\n[!] 已中断。若随后出现 \"Terminate batch job (Y/N)?\", 那是 cmd 在问, 按 N 即可。")
    except EOFError:
        print("\n再见。")
    except Exception as e:  # noqa: BLE001  兜底: 任何未预期异常都不应让窗口直接消失
        import traceback
        print(f"\n[!] 程序异常: {type(e).__name__}: {e}")
        traceback.print_exc()
        try:
            input("按回车退出…")
        except (KeyboardInterrupt, EOFError):
            pass


if __name__ == "__main__":
    menu()
