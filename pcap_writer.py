#!/usr/bin/env python3
"""pcap + radiotap 封装 (零第三方依赖, 不 import 任何 USB/驱动代码)。

单独成模块的原因: 写包逻辑必须能在没有网卡、没有 pyusb 的机器上离线自测
(见 verify_pcap.py --selftest), 而 wifit3_sniffer 顶层要 import usb.core。
"""
from __future__ import annotations

import struct
from pathlib import Path

LINKTYPE_IEEE802_11_RADIOTAP = 127

# radiotap 字段必须按各自对齐要求排布 (radiotap.h), 少一个 pad 就会让解析器整体错位:
#   TSFT @8  (align 8, 8B) | Flags @16 (align 1, 1B) | pad @17
#   Channel @18 (align 2, 4B) | dBm @22 (align 1, 1B) | pad @23
# 头长 24 = 8(hdr+present) + 8 + 1 + 1 + 4 + 1 + 1
RADIOTAP_PRESENT = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 5)
RADIOTAP_LEN = 24


def channel_to_freq(ch: int) -> int:
    """802.11 channel number -> centre frequency (MHz)."""
    if ch <= 14:
        return 2484 if ch == 14 else 2407 + ch * 5
    return 5000 + ch * 5


def channel_flags(ch: int) -> int:
    """radiotap channel flags: 2.4 GHz spectrum (0x0008) vs 5 GHz (0x0010)."""
    return 0x0008 if ch <= 14 else 0x0010


def build_radiotap(ts_usec_total: int, channel: int, rssi: int) -> bytes:
    """构造一个最小但严格对齐的 radiotap 头 (24B, 含 TSFT/Flags/Channel/dBm)。"""
    radiotap = b"".join([
        struct.pack("<BBHI", 0, 0, RADIOTAP_LEN, RADIOTAP_PRESENT),
        struct.pack("<Q", ts_usec_total),                          # TSFT        @8
        b"\x00",                                                   # Flags: 0    @16
        b"\x00",                                                   # pad         @17
        struct.pack("<HH", channel_to_freq(channel),               # Channel     @18
                    channel_flags(channel)),
        struct.pack("<b", max(-128, min(127, int(rssi)))),         # dBm_AntSig  @22
        b"\x00",                                                   # pad 到头长 24
    ])
    assert len(radiotap) == RADIOTAP_LEN, "radiotap 头长度与声明不符"
    return radiotap


class PcapWriter:
    """Microsecond-timestampped pcap with a minimal radiotap header per packet."""

    def __init__(self, path: Path, snaplen: int) -> None:
        self.path = path
        self.fh = open(path, "wb")
        self.fh.write(struct.pack(
            "<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, LINKTYPE_IEEE802_11_RADIOTAP))
        self.count = 0

    def write_frame(self, raw: bytes, ts_sec: int, ts_usec: int,
                    channel: int, rssi: int) -> None:
        """Append one 802.11 MPDU wrapped in a radiotap header."""
        rec = build_radiotap(ts_sec * 1_000_000 + ts_usec, channel, rssi) + raw
        self.fh.write(struct.pack("<IIII", ts_sec, ts_usec, len(rec), len(rec)))
        self.fh.write(rec)
        self.count += 1

    def close(self) -> None:
        try:
            self.fh.close()
        except Exception:
            pass
