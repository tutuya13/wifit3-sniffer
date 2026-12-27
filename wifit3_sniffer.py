#!/usr/bin/env python3
"""wifit3 空口抓包器 (Windows)

复用 wifit3 的纯 Python 芯片驱动层 (chips/*), 抓取 802.11 空口帧, 绕开系统无线协议栈。

输出:
  * pcap   -- 原始 802.11 帧 + radiotap 头 (含信道 / 信号强度), 可直接用 Wireshark 打开
  * 终端   -- 每帧实时摘要日志 (时间 / 类型 / BSSID / 源 / 目的 / 信号 / 信道)

用法:
  python wifit3_sniffer.py --list                  # 列出所有被支持的 USB 网卡及 WinUSB 状态
  python wifit3_sniffer.py                          # 交互选择网卡, 全信道跳频抓包
  python wifit3_sniffer.py --device 8821 --channel 6
  python wifit3_sniffer.py --device 1:5 --hop-interval 1 --out cap.pcap

仅用于你拥有或已获明确授权审计的网络。
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

# 打包成 exe 后 __file__ 指向 PyInstaller 临时解包目录 (_MEIPASS); 输出文件默认放 exe 所在目录
_FROZEN = bool(getattr(sys, "frozen", False))
_BASE = Path(sys.executable).resolve().parent if _FROZEN else Path(__file__).resolve().parent
if not _FROZEN:
    # 源码运行: 把 wifit3-master/src 与本目录挂到 sys.path
    sys.path.insert(0, str(_BASE / "wifit3-master" / "src"))
    sys.path.insert(0, str(_BASE))

import usb.core  # noqa: E402  (keep import to surface backend issues early)

from wifit3.device.manager import devices, wlan_iface  # noqa: E402
from wifit3.setup.base import Setup  # noqa: E402

# pcap/radiotap 封装放在零依赖的 pcap_writer.py: 写包逻辑可离线自测 (verify_pcap.py --selftest)
from pcap_writer import (  # noqa: E402
    LINKTYPE_IEEE802_11_RADIOTAP, PcapWriter, channel_to_freq,
)
# 四次握手识别同样零依赖 (eapol.py 自带 --selftest), 不引入 scapy
from eapol import HandshakeTracker, describe as describe_handshake  # noqa: E402


# ---- headless Prompter (让 Windows 的 WinUSB 安装无需 TUI) -------------------------


class HeadlessPrompter:
    """A stub of the ``Prompter`` protocol for the setup/install path.

    wifit3's Windows setup asks via ``ui.ask`` before elevating; here we auto-confirm
    (print what we are doing) so the UAC prompt is the only interaction the user sees.
    """

    def __init__(self, confirm: bool = True) -> None:
        self.confirm = confirm

    async def ask(self, dialog) -> bool:  # noqa: ANN001
        name = getattr(dialog, "description", None) or getattr(dialog, "title", "") or "device"
        print(f"[setup] 确认: 为 {name} 安装 WinUSB 驱动" if self.confirm else f"[setup] 已取消安装 {name}")
        return self.confirm

    async def wait_replug(self, device_id):
        return device_id

    def status(self, message: str) -> None:
        print(f"[setup] {message}")

    def error(self, title: str, body: str) -> None:
        print(f"[setup ERROR] {title}: {body}", file=sys.stderr)

    async def run_with_terminal(self, run) -> None:
        return None

    def begin_assistant(self, *a, **k) -> None:  # noqa: ANN002, ANN003
        pass

    async def end_assistant(self, ok: bool) -> None:  # noqa: ANN001
        pass


def platform_setup():
    """返回平台 Setup; Windows 用不带 wifit3.ui 的无头实现。

    wifit3 0.9.0 的 ``SetupWindows.install/uninstall`` 在方法开头硬编码导入
    ``wifit3.ui.screens.confirm_install`` / ``confirm_uninstall`` / ``wiffy``,
    而单文件 exe 为减小体积排除了整个 wifit3.ui (以及 textual/rich)。
    在需要首次安装 WinUSB 的机器上 (或使用 [6] 卸载时) 会直接
    ``ModuleNotFoundError: No module named 'wifit3.ui'``。

    这里继承 SetupWindows, 只重写这两个方法: 安装/卸载动作仍复用上游的
    ``_launch_winusb`` / ``_finish_winusb`` / ``restore_driver``, 仅把
    UI 确认框换成无头对话框并交给 ``HeadlessPrompter`` 输出。
    """
    if sys.platform != "win32":
        return Setup.for_platform()

    from wifit3.setup import windows as _win
    from wifit3.setup.base import SetupResult
    from wifit3.setup.windows import SetupWindows

    class _ConfirmDialog:
        """ConfirmInstallDialog / ConfirmUninstallDialog 的无头替身 (仅属性)。"""

        def __init__(self, description: str = "", *, chipset: str = "",
                     title: str = "") -> None:
            self.description = description
            self.chipset = chipset
            self.title = title

    class HeadlessWindowsSetup(SetupWindows):
        async def install(self, device_id, ui):  # noqa: ANN001
            if not await ui.ask(_ConfirmDialog(device_id.description,
                                               chipset=device_id.chipset)):
                return None
            ui.status(f"Installing WinUSB driver for {device_id.description}… (up to a minute)")
            tail = asyncio.create_task(self._tail_log(ui))
            try:
                iid = await asyncio.to_thread(_win._composite_iid,
                                              device_id.vid, device_id.pid)
                pending = await asyncio.to_thread(
                    _win._launch_winusb, device_id.vid, device_id.pid, iid=iid,
                    name=device_id.description)
                if pending.launched:
                    ui.begin_assistant()            # UAC dismissed
                result = await asyncio.to_thread(_win._finish_winusb, pending)
            finally:
                tail.cancel()
                try:
                    await tail
                except asyncio.CancelledError:
                    pass
            await ui.end_assistant(result.ok)

            if not result.ok:
                if not result.cancelled:
                    bits = []
                    if result.wdi_code is not None:
                        bits.append(f"libwdi code {result.wdi_code}")
                    if result.detail:
                        bits.append(result.detail)
                    detail = " · ".join(bits)
                    ui.error("WinUSB install failed",
                             f"{result.message} ({detail})" if detail else result.message)
                return None
            # WinUSB 可能重新枚举设备, 换成新的 USB 地址
            return await asyncio.to_thread(_win.find_device, device_id) or device_id

        async def uninstall(self, device_id, ui):  # noqa: ANN001
            name = device_id.chipset
            if not await ui.ask(_ConfirmDialog(name, title=name)):
                return SetupResult(ok=False, cancelled=True, message="Uninstall cancelled.")
            ui.status(f"Removing wifit3 driver for {device_id.description}…")
            ui.begin_assistant()
            result = await asyncio.to_thread(
                _win.restore_driver, device_id.vid, device_id.pid,
                name=device_id.description, chipset=device_id.chipset)
            await ui.end_assistant(result.ok)
            return SetupResult(ok=result.ok, message=result.message,
                               cancelled=result.cancelled, detail=result.detail)

    return HeadlessWindowsSetup()


# ---- 帧日志 -----------------------------------------------------------------------


def _fmt_mac(m: str | None) -> str:
    return (m or "-").upper()


def _attr(pkt, name: str, default=None):
    """读 Packet 字段, 取不到就回落到 ``pkt.elements``。

    wifit3 0.7.x 把 ``ssid`` / ``encryption`` / ``channel`` 从 Packet 挪到了
    ``pkt.elements`` (BeaconPacket/ProbeResponsePacket 才带); 这里统一兜住两个位置,
    免得扫出来的热点全部显示成 OPEN、SSID 全空。
    """
    val = getattr(pkt, name, None)
    if val is None:
        val = getattr(getattr(pkt, "elements", None), name, None)
    return default if val is None else val


def _fmt_frame(pkt, channel: int | None) -> str:
    ssid = ""
    ss = _attr(pkt, "ssid")
    if ss:
        ssid = f"  SSID={ss!r}"
    reason = ""
    r = getattr(pkt, "reason", None)
    if r is not None:
        reason = f"  reason={r}"
    status = ""
    st = getattr(pkt, "status", None)
    if st is not None:
        status = f"  status={st}"
    ch = f"ch{channel:>3}" if channel is not None else "ch--"
    return (f"{pkt.type:<14} {ch}  {_fmt_mac(pkt.bssid):<18} "
            f"->{_fmt_mac(pkt.dest):<18} <-{_fmt_mac(pkt.source):<18} "
            f"rssi={pkt.rssi:>4}{ssid}{reason}{status}")


# ---- 设备选择 ---------------------------------------------------------------------


def _brand(d) -> str:
    """网卡产品标签: wifit3 0.9.x DeviceID 用 ``products``/``product_names`` (vendor/product_name 已删),
    旧版回落到 vendor/product_name; 都没有时返回 ``description`` (芯片名)。"""
    names = getattr(d, "product_names", None)
    if names:
        return names
    legacy = " ".join(x for x in (getattr(d, "vendor", None), getattr(d, "product_name", None)) if x)
    return legacy or getattr(d, "description", None) or d.chipset


def _pick_device(devs, selector: str):
    """Pick a DeviceID by --device selector (chipset/desc substring or BUS:ADDR) or interactively."""
    if selector:
        parts = selector.split(":")
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            bus, addr = int(parts[0]), int(parts[1])
            hits = [d for d in devs if d.bus == bus and d.address == addr]
            if not hits:
                print(f"[-] 未找到 USB 实例 {selector} (可用: --list)", file=sys.stderr)
                sys.exit(2)
            return hits[0]
        q = selector.lower()
        hits = [d for d in devs
                if q in f"{d.chipset} {_brand(d)} {d.description}".lower()]
        if not hits:
            print(f"[-] 无匹配 '{selector}' 的网卡 (可用: --list)", file=sys.stderr)
            sys.exit(2)
        if len(hits) > 1:
            print(f"[!] '{selector}' 匹配多块卡, 请用 BUS:ADDR 精确指定:")
            for d in hits:
                _print_dev(d)
            sys.exit(2)
        return hits[0]

    if len(devs) == 1:
        return devs[0]

    print("检测到多块支持的网卡, 请选择:")
    for i, d in enumerate(devs):
        _print_dev(d, idx=i + 1)
    try:
        raw = input("编号 (回车取消): ").strip()
    except EOFError:
        raw = ""
    if not raw:
        print("[-] 已取消", file=sys.stderr)
        sys.exit(2)
    try:
        return devs[int(raw) - 1]
    except (ValueError, IndexError):
        print(f"[-] 无效编号 '{raw}'", file=sys.stderr)
        sys.exit(2)


def _print_dev(d, idx: int | None = None):
    brand = _brand(d)
    state = f"{d.bus}:{d.address}" if d.bus is not None else "无 WinUSB"
    prefix = f"[{idx}] " if idx else ""
    print(f"  {prefix}{d.chipset:<12} {state:<10} {brand}")


# ---- 主流程 -----------------------------------------------------------------------


async def _prepare(dev, yes: bool = False):
    """WinUSB 检查/安装 + 构造驱动接口。返回 (可用 dev, iface); 失败返回 (None, None)。"""
    setup = platform_setup()
    if setup.requires_setup(dev):
        print("[*] 该卡尚无 WinUSB 驱动, 需要安装 (将弹出 UAC 授权)。")
        print("    安装完成后请**重新插拔**网卡。")
        dev = await setup.install(dev, HeadlessPrompter(confirm=yes))
        if dev is None:
            print("[-] WinUSB 安装失败或已取消, 退出。", file=sys.stderr)
            return None, None
        print(f"[*] 安装完成, 设备实例: "
              + (f"{dev.bus}:{dev.address}" if dev.bus is not None else "(待重新插拔)"))

    iface = wlan_iface(dev)
    if iface is None:
        print("[-] 无法构造驱动接口 (驱动缺失或设备被占用)。重新插拔后再试。", file=sys.stderr)
        return None, None
    return dev, iface


def _fold_beacon(pkt, ch: int | None, aps: dict, order: list) -> None:
    """聚合一个 beacon 到结果表: **按 BSSID 去重**。

    同一个 SSID 在 2.4G / 5G 上是两个不同 BSSID (例: 54:e1:05:16:08:a0@ch6 与
    54:e1:05:16:08:a8@ch48)。以前按 SSID 去重只留信号最强的一条, 导致 [5] 想抓的终端
    在另一个频段时永远定频到错的那个 BSSID 上, 一帧都抓不到。

    信道优先取 beacon 自己的 DS/HT Parameter IE (``pkt.elements.channel``), 而不是
    ``iface.current_channel``: 跳频时 USB 取帧有延迟, 回调到达时 ``current_channel``
    可能已经跳到下一个信道, 会把 AP 记到错误的信道上 (实测 a0 在 ch6 被记成 ch7)。
    """
    ssid = _attr(pkt, "ssid") or None
    ie_ch = _attr(pkt, "channel")          # beacon 自带 DS/HT IE 的信道, 最可信
    enc = _attr(pkt, "encryption", None)
    key = pkt.bssid
    rssi = pkt.rssi
    e = aps.get(key)
    if e is None:
        use_ch = ie_ch if ie_ch is not None else ch
        aps[key] = {"ssid": ssid, "bssid": pkt.bssid, "channel": use_ch,
                    "band": _band_of(use_ch), "rssi": rssi,
                    "encryption": enc or "OPEN"}
        order.append(key)
        return
    # 信道: 显式 IE 总能纠正此前跳频错记的值; 没有 IE 时才用 current_channel 补空
    if ie_ch is not None:
        e["channel"] = ie_ch
        e["band"] = _band_of(ie_ch)
    elif e.get("channel") is None and ch is not None:
        e["channel"] = ch
        e["band"] = _band_of(ch)
    # SSID: 已知就不被隐藏/空 SSID 覆盖
    if ssid and not e.get("ssid"):
        e["ssid"] = ssid
    if rssi > e["rssi"]:
        e["rssi"] = rssi
    if enc and (enc != "OPEN" or e.get("encryption") in (None, "", "OPEN")):
        e["encryption"] = enc


def _band_of(ch: int | None) -> str:
    """信道 -> 频段标签。2.4G 是 ch1-14, 5G 是 ch32-196。

    同一个 SSID 在 2.4G / 5G 上通常是**两个不同 BSSID**, 只有标出频段才能看出区别。
    """
    if ch is None:
        return "?"
    if 1 <= ch <= 14:
        return "2.4G"
    if 32 <= ch <= 196:
        return "5G"
    return "?"


_BAND_ORDER = {"2.4G": 0, "5G": 1, "?": 2}


def sort_ap_items(items: list[dict]) -> list[dict]:
    """把扫描结果排成"同名 SSID 相邻"的顺序, 方便一眼看出 2.4G/5G 双频。

    - SSID 分组, 组间按组内最强信号降序 (最强的热点仍排最前)
    - 组内按频段 2.4G -> 5G, 同频段再按信号降序
    - 隐藏 SSID 按 BSSID 单独成组, 不互相合并

    **必须先分组再排组内**, 不能对扁平列表直接 sort: 两个 SSID 的最强信号相同时
    (实测两个都是 -71 dBm), 另一组的条目会插到同名两条中间, 又看不出双频关系了。
    原地排序并返回, 序号与菜单里的选择序号一一对应。
    """
    groups: dict[str, list[dict]] = {}
    for a in items:
        groups.setdefault(a["ssid"] or f"(hidden:{a['bssid']})", []).append(a)

    out: list[dict] = []
    for members in sorted(groups.values(),
                          key=lambda g: (-max(x["rssi"] for x in g), str(g[0]["ssid"] or ""))):
        members.sort(key=lambda a: (_BAND_ORDER.get(a.get("band") or "?", 2),
                                    -a["rssi"], a["bssid"]))
        out.extend(members)
    items[:] = out
    return items


def _bssid_match(pkt, bssid_filter: str | None) -> bool:
    """按 BSSID 过滤 (大小写不敏感); 过滤为空则全部通过。"""
    if not bssid_filter:
        return True
    return (getattr(pkt, "bssid", None) or "").upper() == bssid_filter.upper()


def _sta_match(pkt, sta_filter: str | None, bssid_filter: str | None) -> bool:
    """按"终端 MAC + AP BSSID"过滤: 帧的源/目的必须命中该终端, 且 BSSID 命中该 AP。

    上行帧 (STA -> AP) 的 source 是终端; 下行帧 (AP -> STA) 的 dest 是终端。
    """
    if sta_filter:
        sta = sta_filter.upper()
        src = (getattr(pkt, "source", None) or "").upper()
        dst = (getattr(pkt, "dest", None) or "").upper()
        if sta not in (src, dst):
            return False
    return _bssid_match(pkt, bssid_filter)


# LLC/SNAP 头后紧跟 EAPOL (EtherType 0x888E)。4-way 握手的 EAPOL-Key 帧是明文数据帧,
# raw 里可直接搜索该序列 (加密业务帧的密文中几乎不可能出现)。
_EAPOL_LLC_SNAP = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def _is_eapol(raw: bytes | None) -> bool:
    """判断一个 802.11 raw MPDU 是否为未加密的 EAPOL 帧 (用于提示可解密)。"""
    return bool(raw) and _EAPOL_LLC_SNAP in raw


# 调谐完成后再等一小会儿才挂 RX 回调: 驱动/USB 里还残留着调谐前信道的在途帧,
# 不等它们排空, 定频 ch6 的 pcap 里会混进旧信道的 ch48/ch1 帧 (实测混入 26 帧)。
_SETTLE = 0.15


async def _tune(iface, channel: int) -> bool:
    """定频到 ``channel``, 成功返回 True。

    wifit3 0.7.2 起 ``WlanInterface.set_channel()`` 不再返回 bool: 调谐失败会**抛异常**
    (并已把 current_channel 置 None), 成功返回 None。所以不能再用 ``if not await
    set_channel(...)`` 判失败, 否则每次定频都会被误判为失败。
    """
    try:
        await iface.set_channel(channel, scan=True)
    except Exception as e:  # noqa: BLE001  驱动/硬件抛什么都当作本次定频失败
        print(f"[-] 定频到信道 {channel} 失败: {type(e).__name__}: {e}", file=sys.stderr)
        return False
    return True


async def connect_iface(dev, yes: bool = False):
    """一次性上电并**保持连接**, 供菜单全程复用 (规避 MT7921AU 同进程二次 connect 的 Access denied)。

    若网卡缺少 WinUSB 驱动 (如刚用 [6] 卸载过):
      - ``yes=True``: 直接安装 (弹 UAC, 安装后需重新插拔并重启程序);
      - ``yes=False``: 询问用户是否安装, 确认后安装, 拒绝则返回 None。
    返回已连接的 WlanInterface; 失败返回 None (未建立连接)。
    """
    setup = platform_setup()
    if setup.requires_setup(dev):
        if not yes:
            print("[*] 该卡尚无 WinUSB 驱动, 需要安装 (将弹出 UAC 授权)。")
            try:
                v = (await asyncio.to_thread(
                    input, "是否现在安装 WinUSB 驱动? (y/N): ")).strip().lower()
            except (KeyboardInterrupt, EOFError):
                print("\n再见。")
                return None
            if v not in ("y", "yes"):
                print("[-] 未安装驱动, 无法抓包。")
                return None
        print("[*] 正在安装 WinUSB 驱动 (将弹出 UAC 授权)…")
        try:
            dev = await setup.install(dev, HeadlessPrompter(confirm=True))
        except Exception as e:  # noqa: BLE001
            print(f"[-] WinUSB 安装出错: {type(e).__name__}: {e}", file=sys.stderr)
            return None
        if dev is None:
            print("[-] WinUSB 安装失败或已取消。")
            return None
        print("[*] 安装完成。请**重新插拔**网卡, 然后重启本程序。")
        return None

    dev, iface = await _prepare(dev, yes=False)
    if iface is None:
        return None
    print("[*] 上电初始化 (监听模式) …")
    try:
        ok = await iface.connect()
    except Exception as e:  # noqa: BLE001
        print(f"[-] 上电失败: {type(e).__name__}: {e}", file=sys.stderr)
        try:
            await iface.close()
        except Exception:  # noqa: BLE001
            pass
        return None
    if not ok:
        print("[-] 上电返回失败。重新插拔网卡后再试。", file=sys.stderr)
        try:
            await iface.close()
        except Exception:  # noqa: BLE001
            pass
        return None
    print(f"[*] 已进入监听模式, 网卡 MAC: {iface.mac_address or 'N/A'}")
    return iface


async def scan_on(iface, duration: float = 10.0, hop_interval: float = 0.5) -> list[dict]:
    """在**已连接**的 iface 上跳频扫描, 返回按 SSID 聚合的热点列表 (不关闭连接)。"""
    stop = asyncio.Event()
    aps: dict[str, dict] = {}
    order: list[str] = []

    def on_frame(pkt) -> None:  # noqa: ANN001
        if pkt.type != "beacon":
            return
        _fold_beacon(pkt, iface.current_channel, aps, order)

    def on_lost(exc) -> None:  # noqa: ANN001
        print(f"[-] 设备断开: {exc}", file=sys.stderr)
        stop.set()

    iface.register_rx_callback(on_frame)
    iface.register_disconnect_callback(on_lost)
    try:
        chans = list(iface.supported_channels or [])
        # 默认 0.5s/信道 × 39 个信道 = 19.5s 才轮完一整轮, 默认 10s 只能扫一半:
        # 排在后面的 5G 信道 (ch48/149/153…) 时有时无, 同名 SSID 的 5G BSSID 就会漏掉。
        # 按扫描时长自动压缩跳频间隔 (留 25% 余量给调谐耗时), 保证 duration 内每个信道都扫到。
        min_span = len(chans) * 0.15
        if duration < min_span:
            print(f"[!] 扫描 {duration:.1f}s 扫不完 {len(chans)} 个信道, 自动延长到 {min_span:.1f}s")
            duration = min_span
        per = duration / max(1, len(chans))
        eff = min(hop_interval, max(0.08, per * 0.75))
        if eff < hop_interval - 1e-9:
            print(f"[*] {len(chans)} 个信道需在 {duration:.1f}s 内扫完, "
                  f"跳频间隔 {hop_interval:.2f}s -> {eff:.2f}s")
        await iface.start_hopping(chans, interval=eff)
        print(f"[*] 扫描中… ({duration:.1f}s, 跳频 {len(chans)} 个信道)")
        deadline = time.monotonic() + duration
        while not stop.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.2)
    finally:
        # 单例连接下 iface 会被后续操作复用: 无论成功还是异常都必须注销回调
        try:
            await iface.stop_hopping()
        except Exception:  # noqa: BLE001
            pass
        try:
            iface.unregister_rx_callback(on_frame)
            iface.unregister_disconnect_callback(on_lost)
        except Exception:  # noqa: BLE001
            pass
    items = [aps[k] for k in order]
    sort_ap_items(items)
    return items


def _stop_key_hit() -> bool:
    """非阻塞检测是否按下了停止键 (q / 回车 / Esc)。

    抓包时用键盘轮询而不是 input(), 因为 input() 会阻塞事件循环 (只能丢进线程,
    而该线程无法被取消)。仅 Windows 控制台有效: stdin 被重定向时 kbhit 返回 False。
    """
    try:
        import msvcrt
    except ImportError:
        return False
    try:
        if not msvcrt.kbhit():
            return False
        ch = msvcrt.getwch()
    except Exception:  # noqa: BLE001  (无控制台 / 句柄被重定向)
        return False
    if ch in ("\x00", "\xe0"):      # 功能键前缀后面还有一字节, 读掉避免残留影响下次判断
        try:
            msvcrt.getwch()
        except Exception:  # noqa: BLE001
            pass
        return False
    return ch in ("q", "Q", "\r", "\n", "\x1b")


async def capture(iface, *, channel: int | None = None, channels: list[int] | None = None,
                  hop_interval: float = 0.5, bssid_filter: str | None = None,
                  sta_filter: str | None = None, hs_notify: bool | None = None,
                  on_packet=None, stop_key: bool = True,
                  out: str = "", snaplen: int = 65535, no_log: bool = False,
                  duration: float = 0.0) -> int:
    """在**已连接**的 iface 上抓包 (不重新 connect/close)。支持定频或跳频。

    ``channel`` 非空 -> 定频; 否则 ``channels`` 或全部信道跳频。
    ``bssid_filter`` 非空 -> 只记该 AP 的帧; ``sta_filter`` 非空 -> 只记该终端与 AP 之间的帧
    (建议同时定频到 AP 所在信道, 否则数据帧会因跳频被大量漏抓)。
    ``hs_notify`` -> 收齐 WPA 四次握手时在终端实时提示; 默认仅在定向抓单终端
    (``sta_filter`` 非空, 即菜单 [5] 抓取指定终端) 时开启, 跳频扫描等其他模式不打印以免混淆多组握手。
    ``on_packet(sec, usec, raw, channel, rssi)`` -> 每帧的旁路回调 (菜单 [8] rpcap 服务用它把
    帧推给 rpcap 客户端), 抛异常只打日志, 不影响落盘。
    ``stop_key`` -> 抓包中按 q/回车/Esc 立即停止 (默认开启); 调用方自己还要读 stdin
    时必须关掉, 否则两边会抢同一个输入缓冲。
    返回保存帧数。
    """
    stop = asyncio.Event()
    writer: PcapWriter | None = None
    eapol = [0]
    hs_on = (sta_filter is not None) if hs_notify is None else bool(hs_notify)
    hs = HandshakeTracker() if hs_on else None
    if hs is not None:
        print("[*] 已开启四次握手识别: 收齐 msg1→2→3→4 会立即提示。")

    def on_frame(pkt) -> None:  # noqa: ANN001
        if not _sta_match(pkt, sta_filter, bssid_filter):
            return
        if channel is not None:
            # 定频时固件 RX 队列仍可能吐出调谐瞬间残留的旧信道帧 (带显式信道且与目标不符):
            # 0.15s 排空挡不住最后那一两帧, 这里按显式信道再兜一层, 保证 pcap 里只有本信道。
            pch = _attr(pkt, "channel")
            try:
                pch = int(pch) if pch is not None else None
            except (TypeError, ValueError):
                pch = None
            if pch is not None and pch != channel:
                return
        raw = getattr(pkt, "raw", None)
        if raw and _is_eapol(raw):
            eapol[0] += 1
            if eapol[0] == 1:
                print("[*] 已捕获 EAPOL 握手帧 (可用于 Wireshark 解密)")
        if raw and hs is not None:
            ev = hs.feed(raw)
            if ev is not None:
                for line in describe_handshake(ev):
                    print(line)
        # 信道: beacon 自带 DS/HT IE 最准; 数据帧没有 elements, 退回网卡当前信道
        ch = _attr(pkt, "channel") or iface.current_channel
        now = time.time()
        sec, usec = int(now), int((now - int(now)) * 1_000_000)
        if writer is not None and pkt.raw:
            try:
                writer.write_frame(pkt.raw, sec, usec, ch or 1, pkt.rssi)
            except Exception as e:  # noqa: BLE001
                print(f"[-] pcap 写入失败: {e}", file=sys.stderr)
        if on_packet is not None and pkt.raw:
            try:
                on_packet(sec, usec, pkt.raw, ch or 1, pkt.rssi)
            except Exception as e:  # noqa: BLE001
                print(f"[-] 帧旁路回调出错: {type(e).__name__}: {e}", file=sys.stderr)
        if not no_log:
            print(f"[{time.strftime('%H:%M:%S', time.localtime(now))}] {_fmt_frame(pkt, ch)}")

    def on_lost(exc) -> None:  # noqa: ANN001
        print(f"[-] 设备断开: {exc}", file=sys.stderr)
        stop.set()

    iface.register_disconnect_callback(on_lost)
    try:
        chans = iface.supported_channels
        if channel is not None:
            if channel not in chans:
                print(f"[-] 该网卡不支持信道 {channel} (支持: {chans})", file=sys.stderr)
                return -1
            if not await _tune(iface, channel):
                return -1
            # 先排空调谐前残留的在途帧, 再挂 RX 回调, 保证 pcap 里只有本信道的帧
            await asyncio.sleep(_SETTLE)
            iface.register_rx_callback(on_frame)
            print(f"[*] 固定信道 {channel} (freq {channel_to_freq(channel)} MHz) 抓包中…"
                  + (f"  (BSSID过滤: {bssid_filter})" if bssid_filter else ""))
        else:
            if channels:
                wanted = [c for c in channels if c in chans]
                if not wanted:
                    print(f"[-] 指定信道中无该网卡支持的信道 (支持: {chans})", file=sys.stderr)
                    return -1
            else:
                wanted = chans
            await iface.start_hopping(wanted, interval=hop_interval)
            await asyncio.sleep(_SETTLE)
            iface.register_rx_callback(on_frame)
            print(f"[*] 全信道跳频抓包中 ({len(wanted)} 个信道, 间隔 {hop_interval}s)…"
                  + (f"  (BSSID过滤: {bssid_filter})" if bssid_filter else ""))

        # 校验/定频都通过后再建文件: 失败时不会留下 24 字节的空 pcap
        if out:
            try:
                writer = PcapWriter(Path(out), snaplen)
            except OSError as e:
                print(f"[-] 无法创建 pcap 文件 {out}: {e}", file=sys.stderr)
                return -1
            print(f"[*] pcap 输出: {Path(out).resolve()}  "
                  f"(linktype={LINKTYPE_IEEE802_11_RADIOTAP}, radiotap)")

        print("[*] 抓包中: 按 q 或回车停止并返回菜单"
              + (" (也可 Ctrl+C, 但 cmd 会追问 Terminate batch job)" if stop_key else ""))
        deadline = time.monotonic() + duration if duration else None
        try:
            while not stop.is_set():
                if deadline and time.monotonic() >= deadline:
                    print(f"[*] 达到设定时长 {duration}s, 停止。")
                    break
                if stop_key and _stop_key_hit():
                    print("\n[*] 收到停止键, 结束抓包。")
                    break
                await asyncio.sleep(0.2)
        except asyncio.CancelledError:
            # 取消必须继续向上抛 (rpcap 等调用方靠它区分"取消"与"正常结束"),
            # 否则任务取消后还会继续走下面的汇总与返回值。
            print("\n[*] 收到取消信号…")
            raise
        except KeyboardInterrupt:
            print("\n[*] 收到停止信号…")
        n = writer.count if writer else 0
        if eapol[0]:
            print(f"[*] 共捕获 {eapol[0]} 个 EAPOL 握手帧")
        if hs is not None:
            if hs.completed:
                print(f"[+] 本次共捕获 {hs.completed} 组完整四次握手 (可直接用于解密)")
            elif hs.best_seen:
                print(f"[-] 未凑齐完整握手 (已见 {hs.best_seen}/4 帧, 缺 "
                      + ", ".join(f"msg{m}" for m in hs.missing())
                      + "), 请让终端断开重连后再抓一次。")
            elif eapol[0]:
                print("[-] 有 EAPOL 帧但未识别出 4-way 握手 (可能只是 group key 或解析不到的数据帧)。")
            else:
                print("[*] 本次未捕获到 EAPOL: 已关联的终端不会重发 EAPOL, "
                      "需在抓包期间让终端断开重连一次 (手机开关一次 WiFi)。")
        if writer:
            print(f"[*] 已保存 {n} 帧 -> {Path(out).resolve()}")
        return n
    finally:
        # 单例连接下 RX 线程持续投递: 必须注销本回调并关 writer, 避免残留回调
        # 写已关闭的 writer 报错 / 多次抓包累积回调。
        try:
            await iface.stop_hopping()
        except Exception:  # noqa: BLE001
            pass
        try:
            iface.unregister_rx_callback(on_frame)
            iface.unregister_disconnect_callback(on_lost)
        except Exception:  # noqa: BLE001
            pass
        if writer:
            writer.close()


async def sniff(dev, *, channel: int | None = None,
                channels: list[int] | None = None,
                hop_interval: float = 0.5,
                out: str = "", snaplen: int = 65535,
                no_log: bool = False, duration: float = 0.0,
                yes: bool = False,
                bssid_filter: str | None = None) -> int:
    """抓包核心: 设备准备 -> 上电 -> 定频/跳频 -> 收帧 -> 收尾。

    ``bssid_filter`` 非空时只记录/打印 BSSID 匹配的帧 (定向抓取单个 AP 及其客户端)。
    返回保存的帧数 (>=0); 失败返回 -1。CLI 与交互式菜单共用同一实现。
    """
    dev, iface = await _prepare(dev, yes)
    if iface is None:
        return -1

    # 收帧 / 断连
    stop = asyncio.Event()
    writer = None
    if out:
        writer = PcapWriter(Path(out), snaplen)
        print(f"[*] pcap 输出: {Path(out).resolve()}  (linktype={LINKTYPE_IEEE802_11_RADIOTAP}, radiotap)")

    def on_frame(pkt) -> None:  # noqa: ANN001
        if not _bssid_match(pkt, bssid_filter):
            return
        if channel is not None:
            pch = _attr(pkt, "channel")            # 同 capture(): 丢弃残留旧信道帧
            try:
                pch = int(pch) if pch is not None else None
            except (TypeError, ValueError):
                pch = None
            if pch is not None and pch != channel:
                return
        ch = _attr(pkt, "channel") or iface.current_channel
        now = time.time()
        sec, usec = int(now), int((now - int(now)) * 1_000_000)
        if writer is not None and pkt.raw:
            try:
                writer.write_frame(pkt.raw, sec, usec, ch or 1, pkt.rssi)
            except Exception as e:  # noqa: BLE001
                print(f"[-] pcap 写入失败: {e}", file=sys.stderr)
        if not no_log:
            print(f"[{time.strftime('%H:%M:%S', time.localtime(now))}] {_fmt_frame(pkt, ch)}")

    def on_lost(exc) -> None:  # noqa: ANN001
        print(f"[-] 设备断开: {exc}", file=sys.stderr)
        stop.set()

    iface.register_disconnect_callback(on_lost)

    # 上电
    print("[*] 上电初始化 (监听模式) …")
    try:
        ok = await iface.connect()
    except Exception as e:  # noqa: BLE001
        print(f"[-] 上电失败: {type(e).__name__}: {e}", file=sys.stderr)
        await _safe_close(iface, writer)
        return -1
    if not ok:
        print("[-] 上电返回失败。重新插拔网卡后再试。", file=sys.stderr)
        await _safe_close(iface, writer)
        return -1
    print(f"[*] 已进入监听模式, 网卡 MAC: {iface.mac_address or 'N/A'}")

    # 定频或跳频
    chans = iface.supported_channels
    if channel is not None:
        if channel not in chans:
            print(f"[-] 该网卡不支持信道 {channel} (支持: {chans})", file=sys.stderr)
            await _safe_close(iface, writer)
            return -1
        if not await _tune(iface, channel):
            await _safe_close(iface, writer)
            return -1
        await asyncio.sleep(_SETTLE)          # 排空上电/调谐前的在途帧
        iface.register_rx_callback(on_frame)
        print(f"[*] 固定信道 {channel} (freq {channel_to_freq(channel)} MHz) 抓包中…")
    else:
        if channels:
            wanted = [c for c in channels if c in chans]
            if not wanted:
                print(f"[-] 指定信道中无该网卡支持的信道 (支持: {chans})", file=sys.stderr)
                await _safe_close(iface, writer)
                return -1
        else:
            wanted = chans
        await iface.start_hopping(wanted, interval=hop_interval)
        await asyncio.sleep(_SETTLE)
        iface.register_rx_callback(on_frame)
        print(f"[*] 全信道跳频抓包中 ({len(wanted)} 个信道, 间隔 {hop_interval}s)…")

    print("[*] 按 Ctrl+C 停止并保存 pcap。")
    deadline = time.monotonic() + duration if duration else None
    try:
        while not stop.is_set():
            if deadline and time.monotonic() >= deadline:
                print(f"[*] 达到设定时长 {duration}s, 停止。")
                break
            await asyncio.sleep(0.2)
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n[*] 收到停止信号…")
    finally:
        await iface.stop_hopping()
        await _safe_close(iface, writer)

    n = writer.count if writer else 0
    if writer is not None:
        print(f"[*] 已保存 {n} 帧 -> {Path(out).resolve()}")
    return n


async def run(args: argparse.Namespace) -> int:
    devs = devices()
    if not devs:
        print("[-] 总线上没有检测到 wifit3 支持的 USB 网卡。", file=sys.stderr)
        print("    支持的芯片: 见 wifit3-master/docs/SUPPORTED-HARDWARE.md", file=sys.stderr)
        return 1

    dev = _pick_device(devs, args.device)
    print(f"[*] 目标网卡: {dev.chipset}  {dev.description}"
          + (f" @ {dev.bus}:{dev.address}" if dev.bus is not None else "  (未绑定 WinUSB)"))

    n = await sniff(
        dev, channel=args.channel, channels=args.channels,
        hop_interval=args.hop_interval, out=args.out, snaplen=args.snaplen,
        no_log=args.no_log, duration=args.duration, yes=args.yes)
    return 0 if n >= 0 else 1


async def _safe_close(iface, writer) -> None:
    try:
        await iface.close()
    except Exception:  # noqa: BLE001
        pass
    if writer is not None:
        writer.close()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="wifit3_sniffer",
        description="复用 wifit3 芯片驱动抓取 802.11 空口帧 (pcap + 终端日志)。",
    )
    p.add_argument("--list", action="store_true", help="列出所有支持的 USB 网卡后退出")
    p.add_argument("--device", default="", help="选择网卡: 芯片/描述子串 或 BUS:ADDR (如 8821 / 1:5)")
    p.add_argument("--channel", type=int, default=None,
                   help="固定在某信道 (默认 None = 全信道跳频)")
    p.add_argument("--channels", type=int, nargs="*", default=None,
                   help="指定要扫描的信道列表 (跳频时使用)")
    p.add_argument("--hop-interval", type=float, default=0.5,
                   help="跳频间隔秒数 (默认 0.5)")
    p.add_argument("--out", default="", help="pcap 输出路径 (默认无; 用 --out auto 自动命名)")
    p.add_argument("--duration", type=float, default=0.0,
                   help="抓取秒数后自动停止 (默认 0 = 持续到 Ctrl+C)")
    p.add_argument("--snaplen", type=int, default=65535, help="pcap 抓包长度 (默认 65535)")
    p.add_argument("--no-log", action="store_true", help="关闭终端帧日志 (仍写 pcap)")
    p.add_argument("--yes", action="store_true", help="自动确认 WinUSB 安装 (不弹确认)")
    return p.parse_args()


async def _main() -> int:
    args = parse_args()
    if args.list:
        devs = devices()
        if not devs:
            print("[-] 总线上没有检测到 wifit3 支持的 USB 网卡。", file=sys.stderr)
            return 1
        print(f"检测到 {len(devs)} 块被支持的网卡:")
        for d in devs:
            _print_dev(d)
        return 0
    if args.channel is not None and args.channels:
        print("[!] 已用 --channel 定频, --channels 被忽略。")
    if args.out == "auto":
        args.out = str(_BASE / time.strftime("sniff-%Y%m%d-%H%M%S.pcap"))
    return await run(args)


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(_main()))
    except KeyboardInterrupt:
        print("\n[!] 已中断。")
