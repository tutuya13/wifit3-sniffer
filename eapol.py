#!/usr/bin/env python3
"""WPA 四次握手识别 (零依赖, 可离线自测)。

从 802.11 raw MPDU 中精确解析未加密的 EAPOL-Key 帧, 再按 ANonce / Replay Counter
把 msg1..msg4 归组成一组握手; 收齐时返回完成事件, 供抓包器在终端实时提示。

刻意不依赖 scapy / pyusb: 没有网卡也能用 `python eapol.py` 跑自测。

EAPOL-Key body 布局 (IEEE 802.11-2016 §12.7.2), 偏移都相对 body 起点:
  0 desc(1) | 1 keyinfo(2) | 3 keylen(2) | 5 replay(8) | 13 nonce(32)
  45 IV(16) | 61 RSC(8) | 69 KeyID(8) | 77 MIC(16) | 93 keydata_len(2) | 95 data
"""
from __future__ import annotations

import struct

LLC_SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
KEY_BODY_MIN = 95          # 固定部分长度 (到 Key Data Length 结束)
_REPLAY_MASK = 0xFFFFFFFFFFFFFFFF

# Key Information 位
KI_INSTALL = 0x0040
KI_ACK = 0x0080
KI_MIC = 0x0100
KI_SECURE = 0x0200
KI_KEY_TYPE = 0x0008       # 1 = pairwise (4-way), 0 = group key
KI_ERROR = 0x0400          # bit10 Error (之前误写成 0x2000 = SMK Message)
KI_REQUEST = 0x0800        # bit11 Request
KI_SMK = 0x2000            # bit13 SMK Message

MSG_NAMES = {1: "msg1(ANonce)", 2: "msg2(SNonce)", 3: "msg3(ANonce+GTK)", 4: "msg4(MIC)"}


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _dot11_payload_offset(raw: bytes) -> int | None:
    """算 802.11 数据帧头长度; 非数据帧/加密帧返回 None。"""
    if len(raw) < 24:
        return None
    fc = raw[0] | (raw[1] << 8)
    if (fc >> 2) & 0x3 != 2:          # 只要 data
        return None
    if (fc >> 14) & 0x1:              # Protected: 载荷已加密, 无法解析
        return None
    to_ds = (fc >> 8) & 0x1
    from_ds = (fc >> 9) & 0x1
    hlen = 24 + (6 if to_ds and from_ds else 0)
    subtype = (fc >> 4) & 0xF
    if subtype & 0x8:                 # QoS Data: +2 QoS Control
        hlen += 2
        if (fc >> 15) & 0x1:          # +HTC
            hlen += 4
    return hlen


def parse_eapol_key(raw: bytes | None) -> dict | None:
    """解析 EAPOL-Key 帧; 不是 4-way 的 EAPOL-Key 返回 None。

    返回: msg / key_info / replay / nonce / src / dst / bssid (MAC 均为小写)
    """
    if not raw:
        return None
    hlen = _dot11_payload_offset(raw)
    if hlen is None or len(raw) < hlen + 8 + 4 + KEY_BODY_MIN:
        return None
    if raw[hlen:hlen + 8] != LLC_SNAP_EAPOL:
        return None
    eapol = raw[hlen + 8:]
    if eapol[1] != 3:                 # 3 = EAPOL-Key
        return None
    body = eapol[4:]
    # EAPOL-Key body 的所有多字节字段都是网络字节序 (大端, IEEE 802.11-2016 §12.7.2)。
    # 这里曾按小端解, 离线自测帧也用小端造, 导致自测全过但真机 4 个 EAPOL 帧一个都认不出。
    key_info = struct.unpack_from(">H", body, 1)[0]
    if not key_info & KI_KEY_TYPE:    # group key handshake, 不是 4-way
        return None
    if key_info & (KI_REQUEST | KI_ERROR | KI_SMK):
        return None

    if key_info & KI_ACK:
        msg = 3 if key_info & KI_INSTALL else 1
    else:
        if not key_info & KI_MIC:     # msg2/msg4 必带 MIC
            return None
        msg = 4 if key_info & KI_SECURE else 2

    replay = struct.unpack_from(">Q", body, 5)[0]
    nonce = body[13:45]

    a1, a2, a3 = raw[4:10], raw[10:16], raw[16:22]
    to_ds = raw[1] & 0x1
    from_ds = (raw[1] >> 1) & 0x1
    if to_ds and not from_ds:
        bssid = a1
    elif from_ds and not to_ds:
        bssid = a2
    else:
        bssid = a3
    return {
        "msg": msg,
        "key_info": key_info,
        "replay": replay,
        "nonce": nonce,
        "src": _mac(a2),
        "dst": _mac(a1),
        "bssid": _mac(bssid),
    }


class HandshakeTracker:
    """按 ANonce / Replay Counter 归组 4-way 握手。

    - AP 重传 msg1 (同 ANonce 同 replay) 不清状态;
    - 终端重开一轮 (SNonce 变) 或 AP 换 ANonce 时丢弃旧进度, 避免跨会话误判;
    - 收齐 msg1..msg4 后返回完成事件并复位, 一次抓包可识别多组握手。
    """

    def __init__(self) -> None:
        self.completed = 0
        self.best_seen = 0
        self.reset()

    def reset(self) -> None:
        self.m1_nonce: bytes | None = None
        self.m1_replay: int | None = None
        self.m2_nonce: bytes | None = None
        self.m2_replay: int | None = None
        self.m3_nonce: bytes | None = None
        self.m3_replay: int | None = None
        self.m4_replay: int | None = None
        self.got: set[int] = set()

    def missing(self) -> list[int]:
        return [m for m in (1, 2, 3, 4) if m not in self.got]

    def feed(self, raw: bytes | None) -> dict | None:
        info = parse_eapol_key(raw)
        if info is None:
            return None
        return self.feed_parsed(info)

    def feed_parsed(self, info: dict) -> dict | None:
        msg, replay, nonce = info["msg"], info["replay"], info["nonce"]

        if msg == 1:
            if self.m1_nonce is not None and nonce != self.m1_nonce:
                self.reset()                        # 换 ANonce: 新一轮握手
            elif self.m1_replay is not None and replay != self.m1_replay:
                self.got -= {3, 4}                  # 重开一轮, 旧 msg3/4 作废
                self.m3_nonce = self.m3_replay = self.m4_replay = None
            self.m1_nonce, self.m1_replay = nonce, replay
            self.got.add(1)
            if 2 in self.got and self.m2_replay != replay:
                self.got.discard(2)                 # msg2 属于上一轮
                self.m2_nonce = self.m2_replay = None

        elif msg == 2:
            if self.m2_nonce is not None and nonce != self.m2_nonce:
                self.got -= {3, 4}                  # 终端重开, 旧 msg3/4 作废
                self.m3_nonce = self.m3_replay = self.m4_replay = None
            self.m2_nonce, self.m2_replay = nonce, replay
            self.got.add(2)
            if self.m1_replay is not None and replay != self.m1_replay:
                self.got.discard(1)                 # 对应的 msg1 没抓到/不是同一轮

        elif msg == 3:
            if nonce and self.m1_nonce is not None and nonce != self.m1_nonce:
                self.got = {m for m in self.got if m in (3, 4)}
                self.m1_nonce = self.m1_replay = None
                self.m2_nonce = self.m2_replay = None   # 旧 msg1/2 与新 ANonce 无关
            self.m3_nonce, self.m3_replay = nonce, replay
            self.got.add(3)

        else:  # msg4
            self.m4_replay = replay
            self.got.add(4)

        self.best_seen = max(self.best_seen, len(self.got))
        if len(self.got) < 4:
            return None

        ev = self._event(info)
        self.completed += 1
        self.reset()
        return ev

    def _event(self, info: dict) -> dict:
        checks = {
            # msg1 与 msg3 必须带同一个 ANonce: 这是同一轮握手的锚点
            "ANonce": (self.m1_nonce is not None and self.m1_nonce == self.m3_nonce),
            # SNonce 不能等于 ANonce, 否则是重放/解析错位
            "SNonce": (self.m2_nonce is not None and self.m2_nonce != self.m1_nonce),
            # msg2 回显 msg1 的 replay, msg3 = msg1+1, msg4 回显 msg3
            "Replay": (self.m2_replay == self.m1_replay
                       and self.m3_replay == ((self.m1_replay or 0) + 1) & _REPLAY_MASK
                       and self.m4_replay == self.m3_replay),
        }
        return {
            "verified": all(checks.values()),
            "checks": checks,
            "anonce": (self.m1_nonce or b"").hex(),
            "snonce": (self.m2_nonce or b"").hex(),
            "replay": self.m1_replay or 0,
            "src": info["src"],
            "dst": info["dst"],
            "bssid": info["bssid"],
        }


def describe(ev: dict) -> list[str]:
    """把完成事件格式化成终端提示 (多行)。"""
    head = "[+] 已捕获完整 WPA 四次握手 (msg1→2→3→4)"
    if ev["verified"]:
        head += " —— ANonce / SNonce / Replay 校验一致"
    else:
        bad = [k for k, v in ev["checks"].items() if not v]
        head += f" —— 注意: {'/'.join(bad)} 不一致 (重传或丢帧)"
    return [
        head,
        f"    STA {ev['src']}  ⇄  AP {ev['bssid']}    replay=0x{ev['replay']:x}",
        f"    ANonce {ev['anonce'][:16]}…   SNonce {ev['snonce'][:16]}…",
        "    4 帧已在 pcap 中, Wireshark 载入已知密码即可解密该会话。",
    ]


# ---- 自测 (无需硬件) ---------------------------------------------------------------

def _build_data(addr1: bytes, addr2: bytes, addr3: bytes, body: bytes,
                to_ds: int, from_ds: int) -> bytes:
    fc = 0x0008 | (to_ds << 8) | (from_ds << 9) | (0x8 << 4)   # QoS Data
    hdr = (struct.pack("<H", fc) + b"\x00\x00" + addr1 + addr2 + addr3
           + b"\x00\x00" + b"\x00\x00")
    return hdr + LLC_SNAP_EAPOL + body


def _build_key(msg: int, anonce: bytes, snonce: bytes, replay: int) -> bytes:
    ki = KI_KEY_TYPE
    nonce = b"\x00" * 32
    if msg == 1:
        ki |= KI_ACK
        nonce = anonce
    elif msg == 2:
        ki |= KI_MIC
        nonce = snonce
    elif msg == 3:
        ki |= KI_ACK | KI_MIC | KI_INSTALL | KI_SECURE
        nonce = anonce
    else:
        ki |= KI_MIC | KI_SECURE
    body = (b"\x02" + struct.pack(">H", ki) + struct.pack(">H", 16)
            + struct.pack(">Q", replay) + nonce + b"\x00" * 16 + b"\x00" * 8
            + b"\x00" * 8 + b"\x10" * 16 + struct.pack(">H", 0))
    assert len(body) == KEY_BODY_MIN, len(body)
    return b"\x02\x03" + struct.pack("<H", len(body)) + body


def _selftest() -> int:
    ap = bytes.fromhex("a4a930c45b26")
    sta = bytes.fromhex("3c5a37f1a2b4")
    anonce = bytes(range(32))
    snonce = bytes(range(32, 64))
    fails: list[str] = []

    def check(name: str, cond: bool) -> None:
        print(("  [OK]   " if cond else "  [FAIL] ") + name)
        if not cond:
            fails.append(name)

    # msg1/3 由 AP 发出 (from_ds=1), msg2/4 由 STA 发出 (to_ds=1)
    m1 = _build_data(sta, ap, sta, _build_key(1, anonce, snonce, 7), 0, 1)
    m2 = _build_data(ap, sta, ap, _build_key(2, anonce, snonce, 7), 1, 0)
    m3 = _build_data(sta, ap, sta, _build_key(3, anonce, snonce, 8), 0, 1)
    m4 = _build_data(ap, sta, ap, _build_key(4, anonce, snonce, 8), 1, 0)

    print("1) 完整握手 (乱序 2,1,3,4)")
    t = HandshakeTracker()
    evs = [t.feed(f) for f in (m2, m1, m3, m4)]
    check("前三帧不触发提示", all(e is None for e in evs[:3]))
    check("第四帧触发完成事件", evs[3] is not None)
    ev = evs[3] or {}
    check("校验通过", bool(ev.get("verified")))
    check("识别出 STA/AP", ev.get("src") == _mac(sta) and ev.get("bssid") == _mac(ap))
    check("完成后自动复位", t.completed == 1 and not t.got)
    for line in describe(ev):
        print("      " + line)

    print("2) AP 重传 msg1 不破坏进度")
    t = HandshakeTracker()
    for f in (m1, m2, m3):
        t.feed(f)
    t.feed(m1)
    check("重传后仍保留 msg1/2/3", t.got == {1, 2, 3})
    t.feed(m4)
    check("重传后仍能完成", t.completed == 1)

    print("3) 缺帧时给出缺失项")
    t = HandshakeTracker()
    for f in (m1, m2, m3):
        t.feed(f)
    check("三帧未完成", t.completed == 0 and t.missing() == [4])

    print("4) 新一轮握手 (ANonce 变) 丢弃旧进度")
    t = HandshakeTracker()
    for f in (m1, m2):
        t.feed(f)
    anonce2 = bytes(range(64, 96))
    t.feed(_build_data(sta, ap, sta, _build_key(1, anonce2, snonce, 20), 0, 1))
    check("重置为仅 msg1", t.got == {1} and t.m1_nonce == anonce2)

    print("5) 异常帧被忽略")
    enc = bytearray(m4)
    enc[1] |= 0x40
    check("加密帧", parse_eapol_key(bytes(enc)) is None)
    check("非 EAPOL 载荷", parse_eapol_key(b"\x08\x01" + b"\x00" * 40) is None)
    gk = bytearray(_build_key(1, anonce, snonce, 1))
    struct.pack_into(">H", gk, 5, struct.unpack_from(">H", gk, 5)[0] & ~KI_KEY_TYPE)
    check("group key (KEY_TYPE=0)",
          parse_eapol_key(_build_data(ap, sta, ap, bytes(gk), 1, 0)) is None)
    err = bytearray(_build_key(2, anonce, snonce, 7))
    struct.pack_into(">H", err, 5, struct.unpack_from(">H", err, 5)[0] | KI_ERROR)
    check("Error 位 (0x0400) 的 msg2 被忽略",
          parse_eapol_key(_build_data(ap, sta, ap, bytes(err), 1, 0)) is None)
    smk = bytearray(_build_key(2, anonce, snonce, 7))
    struct.pack_into(">H", smk, 5, struct.unpack_from(">H", smk, 5)[0] | KI_SMK)
    check("SMK 位 (0x2000) 的 msg2 被忽略",
          parse_eapol_key(_build_data(ap, sta, ap, bytes(smk), 1, 0)) is None)

    print("6) 非 QoS 数据帧 (头 24 字节)")
    plain = bytearray(m1)
    fc = struct.unpack_from("<H", plain, 0)[0] & ~(0xF << 4)
    plain[0:2] = struct.pack("<H", fc)
    del plain[24:26]                                    # 去掉 QoS Control
    check("解析正确", (parse_eapol_key(bytes(plain)) or {}).get("msg") == 1)

    # 真机抓包回归: 以下 4 帧是实机 (MT7921AU 监听 ch48, 本机 Intel AX210 重连 1030 5G)
    # 抓到的完整 4-way 握手原始 MPDU。字段为大端; 以前按小端解, 这 4 帧全部返回 None。
    print("7) 真实抓包帧 (大端字段)")
    real = [
        bytes.fromhex(
            "8802240070cd0d44a49954e1051608a854e1051608a800000000aaaa03000000888e0103005f02008a00100000000000"
            "000001fb52233e18411124e6e40c3c67e9f912f635724765aeefa8dbb101ba96db63bd00000000000000000000000000"
            "00000000000000000000000000000000000000000000000000000000000000000000000000"),
        bytes.fromhex(
            "88013c0054e1051608a870cd0d44a49954e1051608a800000000aaaa03000000888e0103007702010a00000000000000"
            "000001e29fcad5bb4f1388d40944d51f7168227dd8368cb6a1af713d212718673bb13c00000000000000000000000000"
            "00000000000000000000000000000000000000da11ec903acf3372f147240e49c3bfce001830160100000fac02010000"
            "0fac040100000fac023c000000"),
        bytes.fromhex(
            "8802240070cd0d44a49954e1051608a854e1051608a810000000aaaa03000000888e010300af0213ca00100000000000"
            "000002fb52233e18411124e6e40c3c67e9f912f635724765aeefa8dbb101ba96db63bd00000000000000000000000000"
            "0000009093040000000000000000000000000050a8df7cf61c69cec3a4ad81125a24a500505918122698272f66cec886"
            "a30c306e862dddb563c64868228616d45f9d6cbec7cec382dce54567bb91c48a78f470a0b37eceae81ae37ea72f8c4c8"
            "da225118ab4ee751a6f9cc64a4b1322fe9957beb31"),
        bytes.fromhex(
            "88013c0054e1051608a870cd0d44a49954e1051608a810000000aaaa03000000888e0103005f02030a00000000000000"
            "000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            "000000000000000000000000000000000000005906441170fe30fa010436c25f0568c20000"),
    ]
    parsed = [parse_eapol_key(f) for f in real]
    check("4 帧依次识别为 msg1/2/3/4",
          [p["msg"] if p else None for p in parsed] == [1, 2, 3, 4])
    check("replay 大端解析: 1,1,2,2",
          [p["replay"] if p else None for p in parsed] == [1, 1, 2, 2])
    t = HandshakeTracker()
    evs = [t.feed(f) for f in real]
    check("前三帧不触发, 第 4 帧完成", all(e is None for e in evs[:3]) and evs[3] is not None)
    check("真实握手校验通过 (ANonce/SNonce/Replay)",
          bool((evs[3] or {}).get("verified")))
    check("真实握手 STA/AP 识别正确",
          (evs[3] or {}).get("src") == "70:cd:0d:44:a4:99"
          and (evs[3] or {}).get("bssid") == "54:e1:05:16:08:a8")

    print(f"\n{'[OK] 全部通过' if not fails else '[FAIL] ' + str(len(fails)) + ' 项失败'}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
