#!/usr/bin/env python3
"""RPCAP 服务端 — 把 wifit3 抓到的 802.11 帧实时推给远程 Wireshark。

协议: WinPcap Remote Capture Protocol v0 (Wireshark/libpcap 的 rpcap:// 客户端实现)。
 - 控制连接: 监听 12002 (可改), 走认证/列接口/打开/启动/统计等命令;
 - 数据连接: STARTCAP 时另开临时端口, 端口号放在 staratcap reply 里告诉客户端;
 - 所有整数大端, 公共头 8 字节: ver(1) type(1) value(2) plen(4)。

关键点: linktype 报 127 (IEEE802_11_RADIOTAP), 每帧自带 radiotap 头, 所以远程 Wireshark
打开后看到的就是真正的 802.11 空口帧, 而不是以太网帧。

本模块零第三方依赖, 但需要 Python 3.11+ (asyncio + struct)。
"""
from __future__ import annotations

import asyncio
import socket
import struct
import subprocess

from pcap_writer import build_radiotap

# 默认控制端口。刻意避开 rpcapd 的 2002: 那个端口常年被别的抓包软件/残留 rpcapd 占着,
# 而且 Hyper-V / WSL 的 winNAT 会把 2002-5000 整段保留 (netstat 还看不到占用者),
# 换到 5 位数的 12002 基本不会再撞上。
DEFAULT_PORT = 12002

# 服务启动后空转多久才开始推帧 (秒)。留给用户去 Wireshark 里连上并点 Start, 否则客户端
# 连上之前抓到的帧没人收, 握手瞬间容易丢。30 秒是留足"打开 Wireshark -> 输入 rpcap 接口 ->
# 点开始"这套动作的时间, 手慢也不会错过。
PUSH_DELAY = 30.0

# 端口被占用时向后尝试的个数: 12002 很少撞车, 但残留实例 / 端口保留段仍可能命中;
# 退避范围要足够大, 才能自动跳出 Hyper-V / WSL 保留段。
_PORT_SCAN = 4096
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def port_owner(port: int) -> str:
    """查占用某 TCP 端口的进程, 返回 "python.exe (PID 1234)" 或空串。

    纯标准库 (netstat + tasklist), 用于端口冲突时给出可操作的提示。
    注意不能加 -p TCP: 那只查 IPv4, 漏掉 IPv6 监听 (dual-stack 会挡住 IPv4 bind)。
    """
    try:
        out = subprocess.run(["netstat", "-ano"], capture_output=True,
                             text=True, errors="replace", timeout=5,
                             creationflags=_NO_WINDOW).stdout
    except Exception:  # noqa: BLE001
        return ""
    pids: list[str] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or not parts[0].upper().startswith("TCP"):
            continue
        if parts[-2].upper() != "LISTENING":
            continue
        if parts[1].rsplit(":", 1)[-1] == str(port) and parts[-1] not in pids:
            pids.append(parts[-1])
    if not pids:
        return ""
    names: list[str] = []
    for pid in pids:
        try:
            r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                               capture_output=True, text=True, errors="replace",
                               timeout=5, creationflags=_NO_WINDOW).stdout.strip()
        except Exception:  # noqa: BLE001
            r = ""
        # CSV: "python.exe","1234","Console","1","30,000 K"
        name = r.split(",")[0].strip('"') if "," in r else ""
        names.append(f"{name or '?'} (PID {pid})")
    return ", ".join(names)

_HEADER = struct.Struct(">BBHI")
_PKTHDR = struct.Struct(">IIIII")          # ts_sec, ts_usec, caplen, len, npkt

# 消息类型 (WinPcap rpcap-protocol.h)
MSG_ERROR = 0x01
FINDALLIF_REQ = 0x02
OPEN_REQ = 0x03
STARTCAP_REQ = 0x04
UPDATEFILTER_REQ = 0x05
CLOSE = 0x06
PACKET = 0x07
AUTH_REQ = 0x08
STATS_REQ = 0x09
ENDCAP_REQ = 0x0A
SETSAMPLING_REQ = 0x0B
_REPLY = 0x80

# 错误码 (rpcap-protocol.h)
ERR_NETW = 1
ERR_AUTH = 3
ERR_FINDALLIF = 4
ERR_OPEN = 6
ERR_UPDATEFILTER = 7
ERR_GETSTATS = 8
ERR_READEX = 9
ERR_STARTCAPTURE = 12
ERR_WRONGMSG = 16
ERR_WRONGVER = 17

LINKTYPE_IEEE802_11_RADIOTAP = 127
_SNAPLEN_MAX = 65535
_QUEUE_MAX = 1024          # 每个客户端最多积压的帧数 (慢了就丢最旧, 保证实时性)
_MAX_PAYLOAD = 1 << 20     # 单条控制消息最大载荷 (防畸形/恶意客户端用 plen 撑爆内存)
_IDLE_TIMEOUT = 60.0       # 尚未 STARTCAP 的空闲控制连接超时 (秒); 已启动会话不设超时


def lan_ip() -> str:
    """猜本机局域网 IP (不真的发包); 失败返回 127.0.0.1。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class _Session:
    """一个控制连接自己的抓包会话 (独立的数据监听端口 + 该会话的数据队列)。"""

    __slots__ = ("data_server", "sinks", "started")

    def __init__(self) -> None:
        self.data_server: asyncio.AbstractServer | None = None
        self.sinks: set[asyncio.Queue] = set()
        self.started = False


class RpcapServer:
    """RPCAP v0 服务端。

    用法::

        srv = RpcapServer()
        port = await srv.start()          # 真正监听后返回端口
        srv.push_frame(sec, usec, frame)  # 可在 RX 线程里直接调用
        await srv.stop()
    """

    def __init__(self, *, host: str = "0.0.0.0", port: int = DEFAULT_PORT,
                 iface_name: str = "wifit3",
                 iface_desc: str = "wifit3 802.11 monitor (WinUSB)",
                 log=print) -> None:
        self.host = host
        self.requested_port = port
        self.iface_name = iface_name
        self.iface_desc = iface_desc
        self._log = log
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: asyncio.AbstractServer | None = None
        self._sinks: set[asyncio.Queue] = set()
        self._sessions: set[_Session] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._tasks: set[asyncio.Task] = set()
        self._stopping = False
        self._conns = 0
        self._npkt = 0
        self.frames = 0        # 交给服务的帧数
        self.dropped = 0       # 客户端太慢丢掉的帧数
        self.clients = 0       # 当前在线抓包会话数
        self.port = self.requested_port

    # ---- 生命周期 ----------------------------------------------------------------

    async def start(self) -> int:
        """监听控制端口; 端口被占用时自动向后找空闲端口, 并说明占用者。

        不直接抛错的原因: 上一个 wifit3 实例没退出、别的抓包软件占着都很常见,
        此时静默失败会让用户以为程序坏了。
        """
        self._loop = asyncio.get_running_loop()
        self._stopping = False
        last: OSError | None = None
        for offset in range(_PORT_SCAN):
            port = self.requested_port + offset
            if port > 65535:
                break
            try:
                self._server = await asyncio.start_server(
                    self._handle_control, self.host, port)
            except OSError as e:
                last = e
                continue
            self.port = self._server.sockets[0].getsockname()[1]
            if offset:
                who = port_owner(self.requested_port)
                if who:
                    detail = f" ({who})"
                    span = str(self.requested_port)
                else:
                    detail = " (netstat 无占用者, 疑为系统/Hyper-V/WSL 保留段)"
                    span = (f"{self.requested_port}-{self.port - 1}"
                            if offset > 1 else str(self.requested_port))
                self._log(f"[!] 端口 {span} 不可用{detail}, 自动改用 {self.port}。")
            return self.port
        who = port_owner(self.requested_port)
        detail = f" ({who})" if who else ""
        raise OSError(f"无法监听 {self.host}:{self.requested_port}{detail} — {last}")

    async def stop(self) -> None:
        """停止监听, 主动断开所有客户端并**等待套接字真正释放** (否则同进程重启报 10048)。

        注意不能只 close 服务器再 wait_closed(): Python 3.12+ 的 wait_closed() 会等待
        所有已接入连接的处理协程退出, 而它们正卡在 readexactly()/drain() 上不会自己返回,
        用户按 q 停止时就会一直卡在"正在停止 rpcap 服务…"。所以这里主动 abort 连接、
        取消 handler 任务, 再等服务器关闭。
        """
        self._stopping = True
        data_servers: list[asyncio.AbstractServer] = []
        for sess in list(self._sessions):
            if sess.data_server is not None:
                data_servers.append(sess.data_server)
            self._close_session(sess)
        self._sessions.clear()
        for q in list(self._sinks):
            _put_nowait(q, None)
        self._sinks.clear()

        servers: list[asyncio.AbstractServer] = []
        if self._server is not None:
            servers.append(self._server)
            self._server = None
        for srv in servers:
            try:
                srv.close()
            except Exception:  # noqa: BLE001
                pass

        for w in list(self._writers):
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                tr = getattr(w, "transport", None)
                if tr is not None:
                    tr.abort()
            except Exception:  # noqa: BLE001
                pass
        self._writers.clear()

        me = asyncio.current_task()
        tasks = [t for t in self._tasks if t is not me and not t.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()

        for srv in servers + data_servers:
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass

    # ---- 帧注入 (线程安全) ---------------------------------------------------------

    def push_frame(self, ts_sec: int, ts_usec: int, mpdu: bytes | None,
                   channel: int = 1, rssi: int = 0) -> None:
        """把一帧 802.11 MPDU (自动补 radiotap 头) 广播给所有客户端。

        由 RX 线程调用, 因此必须切回事件循环; 没有客户端时直接丢弃, 不做无谓排队。
        """
        if not mpdu or not self._sinks or self._loop is None:
            return
        frame = build_radiotap(int(ts_sec) * 1_000_000 + int(ts_usec), channel, rssi) + mpdu
        item = (int(ts_sec), int(ts_usec), frame)
        try:
            self._loop.call_soon_threadsafe(self._fanout, item)
        except RuntimeError:      # 事件循环已关闭
            pass

    def _fanout(self, item) -> None:
        self.frames += 1
        for q in list(self._sinks):
            if not _put_nowait(q, item):
                self.dropped += 1

    # ---- 控制连接 ----------------------------------------------------------------

    async def _handle_control(self, reader: asyncio.StreamReader,
                              writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        tag = f"{peer[0]}:{peer[1]}"
        sess = _Session()
        self._sessions.add(sess)
        self._writers.add(writer)
        self._tasks.add(asyncio.current_task())
        self._log(f"[+] rpcap 客户端接入: {tag}")
        try:
            while True:
                if sess.started:
                    raw = await reader.readexactly(_HEADER.size)
                else:
                    # 连上却一直不发命令的连接 (扫描器/半开连接) 不能永久占着
                    raw = await asyncio.wait_for(reader.readexactly(_HEADER.size),
                                                 timeout=_IDLE_TIMEOUT)
                ver, mtype, value, plen = _HEADER.unpack(raw)
                if plen > _MAX_PAYLOAD:
                    await self._error(writer, ERR_WRONGMSG,
                                      f"payload too large ({plen} > {_MAX_PAYLOAD})")
                    return
                payload = await reader.readexactly(plen) if plen else b""

                if ver > 0:
                    await self._error(writer, ERR_WRONGVER,
                                      f"unsupported rpcap version {ver}")
                    return
                if mtype == AUTH_REQ:
                    await self._auth(writer, payload, tag)
                elif mtype == FINDALLIF_REQ:
                    await self._findallif(writer)
                elif mtype == OPEN_REQ:
                    name = payload.decode("utf-8", "replace").rstrip("\x00")
                    await self._open(writer, name, tag)
                elif mtype == STARTCAP_REQ:
                    await self._startcap(writer, payload, tag, sess)
                elif mtype == UPDATEFILTER_REQ:
                    # 不做 BPF 过滤: 空回复表示已接受 (客户端不会因此报错)
                    self._send(writer, UPDATEFILTER_REQ | _REPLY)
                elif mtype == STATS_REQ:
                    await self._stats(writer)
                elif mtype == SETSAMPLING_REQ:
                    self._send(writer, SETSAMPLING_REQ | _REPLY)
                elif mtype == ENDCAP_REQ:
                    self._close_session(sess)
                    self._send(writer, ENDCAP_REQ | _REPLY)
                    self._log(f"[-] 停止抓包: {tag}")
                elif mtype == CLOSE:
                    break
                else:
                    await self._error(writer, ERR_WRONGMSG,
                                      f"unexpected message type {mtype}")
                    return
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except asyncio.TimeoutError:
            self._log(f"[!] 控制连接 {_IDLE_TIMEOUT:.0f}s 无操作, 断开: {tag}")
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            self._log(f"[!] rpcap 控制连接异常: {type(e).__name__}: {e}")
        finally:
            self._close_session(sess)
            self._sessions.discard(sess)
            self._writers.discard(writer)
            self._tasks.discard(asyncio.current_task())
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
            self._log(f"[-] rpcap 客户端断开: {tag}")

    # ---- 各命令 ------------------------------------------------------------------

    async def _auth(self, writer, payload: bytes, tag: str) -> None:
        # rpcap_auth: type(2) dummy(2) slen1(2) slen2(2) + 用户名 + 密码
        # 本服务不校验身份, 但要把载荷读完 (已由上层读完), 回一个旧式空回复:
        # plen=0 表示"仅支持 v0", libpcap 会按本机字节序继续。
        if len(payload) >= 2:
            atype = struct.unpack_from(">H", payload, 0)[0]
            self._log(f"[*] 认证请求: {'密码' if atype == 1 else '空'} (已放行) {tag}")
        self._send(writer, AUTH_REQ | _REPLY, payload=b"")

    async def _findallif(self, writer) -> None:
        name = self.iface_name.encode("ascii", "replace")
        desc = self.iface_desc.encode("ascii", "replace")
        # rpcap_findalldevs_if: namelen desclen naddr dummy flags —— naddr/flags 全 0,
        # 这样即便不同实现对字段顺序理解有差异, 读到的也都是 0, 且 12 字节长度一致。
        body = struct.pack(">HHHHH", len(name), len(desc), 0, 0, 0) + b"\x00\x00"
        self._send(writer, FINDALLIF_REQ | _REPLY, value=1, payload=body + name + desc)

    async def _open(self, writer, name: str, tag: str) -> None:
        if name and name not in (self.iface_name, "*"):
            self._log(f"[!] 客户端打开接口 '{name}', 本服务只有一个接口, 按 '{self.iface_name}' 处理")
        # rpcap_openreply: linktype(4) tzoff(4)
        self._send(writer, OPEN_REQ | _REPLY,
                   payload=struct.pack(">ii", LINKTYPE_IEEE802_11_RADIOTAP, 0))
        self._log(f"[*] 接口已打开 (linktype=127 radiotap): {tag}")

    async def _startcap(self, writer, payload: bytes, tag: str, sess: _Session) -> None:
        # rpcap_startcapreq: snaplen(4) read_timeout(4) flags(2) portdata(2) [filter...]
        if len(payload) < 12:
            await self._error(writer, ERR_STARTCAPTURE, "startcap payload too short")
            return
        snaplen, timeout, flags, _portdata = struct.unpack_from(">IIHH", payload, 0)
        self._log(f"[*] 启动抓包: snaplen={snaplen} timeout={timeout}ms flags=0x{flags:x} {tag}")

        # 只关掉本连接之前的数据通道; 其它客户端的会话不受影响
        self._close_session(sess)
        try:
            sess.data_server = await asyncio.start_server(
                lambda r, w: self._handle_data(r, w, sess), self.host, 0)
        except OSError as e:
            await self._error(writer, ERR_STARTCAPTURE, f"data listen failed: {e}")
            return
        port = sess.data_server.sockets[0].getsockname()[1]
        sess.started = True
        # rpcap_startcapreply: bufsize(4) portdata(2) dummy(2)
        self._send(writer, STARTCAP_REQ | _REPLY,
                   payload=struct.pack(">iHH", 65536, port, 0))

    async def _stats(self, writer) -> None:
        # rpcap_stats: ifrecv ifdrop krnldrop svrcapt
        self._send(writer, STATS_REQ | _REPLY,
                   payload=struct.pack(">IIII", self.frames, 0, self.dropped, self.frames))

    async def _error(self, writer, code: int, text: str) -> None:
        self._send(writer, MSG_ERROR, value=code,
                   payload=text.encode("utf-8", "replace")[:200])

    # ---- 数据连接 ----------------------------------------------------------------

    async def _handle_data(self, reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter, sess: _Session) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        q: asyncio.Queue = asyncio.Queue(maxsize=_QUEUE_MAX)
        sess.sinks.add(q)
        self._sinks.add(q)
        self._writers.add(writer)
        self._tasks.add(asyncio.current_task())
        self.clients = len(self._sinks)
        self._log(f"[+] 数据通道建立: {peer[0]}:{peer[1]} (开始推帧)")
        try:
            while True:
                item = await q.get()
                if item is None:
                    break
                sec, usec, frame = item
                self._npkt += 1
                msg = (_HEADER.pack(0, PACKET, 0, _PKTHDR.size + len(frame))
                       + _PKTHDR.pack(sec & 0xFFFFFFFF, usec & 0xFFFFFFFF,
                                      len(frame), len(frame), self._npkt & 0xFFFFFFFF)
                       + frame)
                writer.write(msg)
                if q.empty():            # 队列空了再 flush, 避免每帧一次系统调用
                    await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
        finally:
            sess.sinks.discard(q)
            self._sinks.discard(q)
            self._writers.discard(writer)
            self._tasks.discard(asyncio.current_task())
            self.clients = len(self._sinks)
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
            self._log(f"[-] 数据通道关闭: {peer[0]}:{peer[1]}")

    def _close_session(self, sess: _Session) -> None:
        """关闭某个会话自己的数据通道 (只影响该客户端, 不波及其它客户端)。"""
        srv = sess.data_server
        sess.data_server = None
        if srv is not None:
            try:
                srv.close()
            except Exception:  # noqa: BLE001
                pass
        for q in list(sess.sinks):
            self._sinks.discard(q)
            _put_nowait(q, None)
        sess.sinks.clear()

    # ---- 小工具 ------------------------------------------------------------------

    def _send(self, writer: asyncio.StreamWriter, mtype: int, *,
              value: int = 0, payload: bytes = b"") -> None:
        try:
            writer.write(_HEADER.pack(0, mtype, value, len(payload)) + payload)
        except (ConnectionResetError, BrokenPipeError):
            pass


def _put_nowait(q: asyncio.Queue, item) -> bool:
    """入队; 满了丢最旧的, 保证画面跟得上实时。

    返回 True 表示直接入队, False 表示丢了旧帧 (调用方据此累加 dropped)。
    """
    try:
        q.put_nowait(item)
        return True
    except asyncio.QueueFull:
        try:
            q.get_nowait()
        except Exception:  # noqa: BLE001
            pass
        try:
            q.put_nowait(item)
        except Exception:  # noqa: BLE001
            return False
        return False
