#!/usr/bin/env python3
"""pcap (radiotap + 802.11) 校验工具 — 纯标准库, 不依赖 scapy / 不需要插网卡。

严格按 radiotap.h 的对齐规则逐字段推进, 与 Wireshark 的判定一致; 因此"字段未对齐"
"声明长度与实际不符"这类写包 bug 会在这里直接表现为错位的频率/信号/MAC, 而不是
等你在 Wireshark 里看到一堆 Association Request。

用法:
  python verify_pcap.py                  # 校验脚本目录下最新的 pcap
  python verify_pcap.py xxx.pcap         # 校验指定文件
  python verify_pcap.py --selftest       # 用合成帧验证 PcapWriter 写出的头是否正确
"""
from __future__ import annotations

import argparse
import collections
import struct
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
LINKTYPE_IEEE802_11_RADIOTAP = 127

# radiotap bit -> (名称, 对齐, 字节数)。跨 present 字按 bit 索引递增。
_RT_FIELDS = {
    0: ("TSFT", 8, 8), 1: ("Flags", 1, 1), 2: ("Rate", 1, 1), 3: ("Channel", 2, 4),
    4: ("FHSS", 2, 2), 5: ("dBm_AntSignal", 1, 1), 6: ("dBm_AntNoise", 1, 1),
    7: ("LockQuality", 2, 2), 8: ("TX_Attenuation", 2, 2), 9: ("dB_TX_Attenuation", 2, 2),
    10: ("dBm_TX_Power", 1, 1), 11: ("Antenna", 1, 1), 12: ("dB_AntSignal", 1, 1),
    13: ("dB_AntNoise", 1, 1), 14: ("RX_Flags", 2, 2), 15: ("TX_Flags", 2, 2),
    16: ("RTS_Retries", 1, 1), 17: ("Data_Retries", 1, 1),
    18: ("XChannel", 4, 8), 19: ("MCS", 1, 3), 20: ("A_MPDU", 4, 8),
    21: ("VHT", 2, 12), 22: ("Timestamp", 8, 12), 23: ("HE", 2, 12), 24: ("HE_MU", 2, 12),
}

_MGMT = {0: "AssocReq", 1: "AssocResp", 2: "ReassocReq", 3: "ReassocResp", 4: "ProbeReq",
         5: "ProbeResp", 8: "Beacon", 9: "ATIM", 10: "Disassoc", 11: "Auth",
         12: "Deauth", 13: "Action", 14: "ActionNoAck"}
_CTRL = {4: "Beamforming", 5: "VHT-NDP", 6: "CtrlExt", 7: "CtrlWrapper", 8: "BlockAckReq",
         9: "BlockAck", 10: "PS-Poll", 11: "RTS", 12: "CTS", 13: "ACK",
         14: "CF-End", 15: "CF-End+Ack"}
_DATA = {0: "Data", 1: "Data+CFAck", 2: "Data+CFPoll", 3: "Data+CFAckPoll", 4: "Null",
         5: "CF-Ack", 6: "CF-Poll", 7: "CF-AckPoll", 8: "QoS-Data", 9: "QoS+CFAck",
         10: "QoS+CFPoll", 11: "QoS+CFAckPoll", 12: "QoS-Null", 14: "QoS-CF-Poll",
         15: "QoS-CF-AckPoll"}


def freq_to_channel(freq: int) -> int | None:
    """MHz -> 802.11 channel number (2.4 / 4.9 / 5 / 6 GHz); 无法识别返回 None。"""
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472 and (freq - 2407) % 5 == 0:
        return (freq - 2407) // 5
    if 4910 <= freq <= 4980:
        return (freq - 4000) // 5
    if 5000 < freq <= 5925 and (freq - 5000) % 5 == 0:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115 and (freq - 5950) % 5 == 0:
        return (freq - 5950) // 5       # 6 GHz: 5955 MHz = ch1, 7115 MHz = ch233
    return None


def channel_to_freq(ch: int) -> int:
    """802.11 channel number -> centre frequency (MHz)。"""
    if ch <= 14:
        return 2484 if ch == 14 else 2407 + ch * 5
    return 5000 + ch * 5


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


# ---- radiotap ---------------------------------------------------------------------


def parse_radiotap(buf: bytes) -> tuple[dict, int, list[str]]:
    """解析 radiotap 头。

    返回 ``(fields, declared_len, problems)``:
      * ``fields``      -- 已知字段的原始字节 (Channel / dBm_AntSignal 等)
      * ``declared_len``-- 头部 len 字段, 也是 Wireshark 认定的 802.11 起点
      * ``problems``    -- 结构性问题 (字段结束位置与 len 不一致即写包 bug)

    字段起始偏移永远从 radiotap 头 0 算起, 且必须先按对齐要求补 pad。
    """
    problems: list[str] = []
    if len(buf) < 8:
        return {}, 0, ["radiotap 不足 8 字节"]

    version, _pad, declared_len, present = struct.unpack_from("<BBHI", buf, 0)
    if version != 0:
        problems.append(f"version={version} (应为 0)")

    words = [present]
    off = 8
    while words[-1] & (1 << 31):                       # bit31 = 还有下一个 present 字
        if len(buf) < off + 4:
            problems.append("present 扩展字被截断")
            break
        words.append(struct.unpack_from("<I", buf, off)[0])
        off += 4

    fields: dict[str, bytes] = {}
    for wi, word in enumerate(words):
        for bit in range(31):
            if not word & (1 << bit):
                continue
            spec = _RT_FIELDS.get(wi * 32 + bit)
            if spec is None:
                problems.append(f"未知字段 bit{wi * 32 + bit}, 后续偏移不可信")
                return fields, declared_len, problems
            name, align, size = spec
            off = (off + align - 1) // align * align    # 对齐: 不足则补 pad
            if off + size > len(buf):
                problems.append(f"{name} 字段越界 (需要 {size}B @{off})")
                return fields, declared_len, problems
            fields[name] = buf[off:off + size]
            off += size

    if declared_len < off:
        problems.append(f"len={declared_len} 但字段实际结束于 {off} (少 {off - declared_len}B, 解析器会整体错位)")
    elif declared_len > off + 4:
        problems.append(f"len={declared_len} 远大于字段结尾 {off} (多 {declared_len - off}B 未定义填充)")
    if declared_len > len(buf):
        problems.append(f"len={declared_len} 超过本帧长度 {len(buf)}")
    return fields, declared_len, problems


# ---- 802.11 -----------------------------------------------------------------------


def _parse_ies(body: bytes) -> dict[int, bytes]:
    ies: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(body):
        eid, elen = body[i], body[i + 1]
        if i + 2 + elen > len(body):
            break
        ies.setdefault(eid, body[i + 2:i + 2 + elen])
        i += 2 + elen
    return ies


def parse_dot11(frame: bytes) -> dict:
    """解析 802.11 MPDU 头; beacon/probe response 额外解出 SSID 与 DS 信道。"""
    info: dict = {}
    if len(frame) < 10:
        info["error"] = "帧太短"
        return info
    fc = struct.unpack_from("<H", frame, 0)[0]
    info["type"] = (fc >> 2) & 0x3
    info["subtype"] = (fc >> 4) & 0xF
    info["to_ds"] = (fc >> 8) & 1
    info["from_ds"] = (fc >> 9) & 1
    info["protected"] = (fc >> 14) & 1
    tables = (_MGMT, _CTRL, _DATA)
    table = tables[info["type"]] if info["type"] < len(tables) else {}
    fallback = f"sub{info['subtype']}" if table else f"type{info['type']}-sub{info['subtype']}"
    info["type_name"] = table.get(info["subtype"], fallback)
    if len(frame) >= 24:
        info["addr1"] = mac_str(frame[4:10])
        info["addr2"] = mac_str(frame[10:16])
        info["addr3"] = mac_str(frame[16:22])
    if info["type"] == 0 and info["subtype"] in (5, 8) and len(frame) >= 36:
        ies = _parse_ies(frame[36:])
        info["ssid"] = ies.get(0, b"").decode("utf-8", "replace")
        info["ds_channel"] = ies[3][0] if ies.get(3) else None
    return info


# ---- pcap -------------------------------------------------------------------------


def read_pcap(path: Path):
    """逐帧产出 ``(ts, frame_bytes)``; linktype 不是 radiotap 时抛错。"""
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("文件不足 24 字节")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic not in (0xA1B2C3D4, 0xD4C3B2A1):
        raise ValueError(f"不是 libpcap 文件 (magic={magic:#08x})")
    endian = "<" if magic == 0xA1B2C3D4 else ">"
    _m, _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack_from(endian + "IHHiIII", data, 0)
    if linktype != LINKTYPE_IEEE802_11_RADIOTAP:
        raise ValueError(f"linktype={linktype}, 期望 {LINKTYPE_IEEE802_11_RADIOTAP} (radiotap)")
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, _orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        yield ts_sec + ts_usec / 1e6, data[off:off + incl]
        off += incl


def inspect(path: Path) -> int:
    """打印一份人读报告; 结构性问题返回 1, 全部正常返回 0。"""
    print(f"文件: {path.name}  ({path.stat().st_size} B)")
    frames = 0
    type_counts: collections.Counter = collections.Counter()
    freqs: collections.Counter = collections.Counter()
    channels: collections.Counter = collections.Counter()
    rssis: list[int] = []
    bssid_ssid: dict[str, set[str]] = collections.defaultdict(set)
    t0 = t1 = None
    eapol = 0
    bad = 0
    issues: list[str] = []

    for ts, rec in read_pcap(path):
        frames += 1
        t0 = ts if t0 is None else min(t0, ts)
        t1 = ts if t1 is None else max(t1, ts)
        rt, declared, problems = parse_radiotap(rec)
        if problems:
            bad += 1
            if bad <= 3:
                issues.append(f"帧#{frames - 1}: " + "; ".join(problems))
        if "Channel" in rt:
            freq, cflags = struct.unpack("<HH", rt["Channel"])
            freqs[freq] += 1
            ch = freq_to_channel(freq)
            channels[ch if ch is not None else f"freq{freq}"] += 1
        if "dBm_AntSignal" in rt:
            rssis.append(struct.unpack("<b", rt["dBm_AntSignal"])[0])
        frame = rec[declared:] if declared else b""
        info = parse_dot11(frame)
        type_counts[info.get("type_name", "?")] += 1
        if info.get("type") == 0 and info.get("subtype") in (5, 8):
            bssid = info.get("addr3") or info.get("addr2") or "-"
            bssid_ssid[bssid].add(info.get("ssid", ""))
        if b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" in frame:
            eapol += 1

    if not frames:
        print("[!] 文件里没有帧")
        return 1

    span = (t1 - t0) if t0 is not None else 0.0
    print(f"帧数: {frames}   时长: {span:.2f}s   EAPOL(握手)帧: {eapol}")
    print("帧类型: " + ", ".join(f"{k}×{v}" for k, v in type_counts.most_common(6)))
    print(f"信道分布: " + ", ".join(f"ch{k}×{v}" for k, v in channels.most_common(8)))
    if rssis:
        print(f"信号 dBm: min={min(rssis)} max={max(rssis)} "
              f"avg={sum(rssis) / len(rssis):.1f} (样本 {len(rssis)})")
        if len(rssis) > 5 and set(rssis) == {-128}:
            issues.append("所有帧 dBm_AntSignal 都是 -128: 信号字段没有真正写入")
    if bssid_ssid:
        tag = " (错位, 内容不可信)" if bad else ""
        print(f"可见 AP: {len(bssid_ssid)} 个{tag}")
        for bssid, ssids in list(bssid_ssid.items())[:10]:
            label = "/".join(s if s else "(hidden)" for s in sorted(ssids))
            print(f"  {bssid}  {label}")
        if len(bssid_ssid) > 10:
            print(f"  … 另有 {len(bssid_ssid) - 10} 个")

    if bad:
        print(f"\n[!] {bad}/{frames} 帧 radiotap 头不自洽 (Wireshark 会把字段读错):")
        for line in issues:
            print("    " + line)
        print("    原因通常是 Channel 字段没有按 2 字节对齐, 或 len 声明与实际写入不符。")
        print(f"    旧文件可用 --repair 重写为规范头: python verify_pcap.py {path.name} --repair")
        return 1
    print("\n[OK] radiotap 头结构自洽, 字段偏移与声明长度一致。")
    return 0


def repair(path: Path, out: Path | None = None) -> int:
    """把旧版写包器 (Channel 未对齐、len=22) 的抓包重写为规范 radiotap。

    旧布局: flags@16 | freq@17 (u16) | chflags@19 (u16) | rssi@21 (s8) | MPDU@22
    帧数据本身完好, 只是把头里少写的那 1 字节 pad 补回来并按 24B 头重排。
    """
    out = out or path.with_name(path.stem + "-fixed.pcap")
    if out.resolve() == path.resolve():
        print("[!] 输出路径不能与源文件相同")
        return 1
    n = skipped = 0
    with open(out, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                             LINKTYPE_IEEE802_11_RADIOTAP))
        for ts, rec in read_pcap(path):
            n += 1
            if len(rec) < 23 or rec[0:4] != b"\x00\x00\x16\x00":
                skipped += 1
                continue
            freq = struct.unpack_from("<H", rec, 17)[0]
            rssi = struct.unpack_from("<b", rec, 21)[0]
            payload = rec[22:]
            radiotap = _build_radiotap(ts, freq_to_channel(freq) or 1, rssi)
            sec = int(ts)
            usec = min(999_999, int(round((ts - sec) * 1_000_000)))
            fh.write(struct.pack("<IIII", sec, usec,
                                 len(radiotap) + len(payload), len(radiotap) + len(payload)))
            fh.write(radiotap + payload)

    print(f"[*] 已重写 {n - skipped}/{n} 帧 -> {out.name}")
    if skipped:
        print(f"[!] 跳过 {skipped} 帧 (不是旧布局, 可能是别的工具写的)")
    return 0 if n - skipped else 1


def _build_radiotap(ts: float, channel: int, rssi: int) -> bytes:
    """按严格对齐规则生成 24B radiotap 头 (与 pcap_writer.build_radiotap 一致)。"""
    freq = channel_to_freq(channel)
    flags = 0x0008 if channel <= 14 else 0x0010
    return b"".join([
        struct.pack("<BBHI", 0, 0, 24, (1 << 0) | (1 << 1) | (1 << 3) | (1 << 5)),
        struct.pack("<Q", int(ts * 1_000_000)),
        b"\x00", b"\x00",
        struct.pack("<HH", freq, flags),
        struct.pack("<b", max(-128, min(127, rssi))),
        b"\x00",
    ])


# ---- 写包自测 ----------------------------------------------------------------------


def _mac(text: str) -> bytes:
    return bytes(int(p, 16) for p in text.split(":"))


def _build_beacon(bssid: str, ssid: str, channel: int) -> bytes:
    b = _mac(bssid)
    body = struct.pack("<QHH", 0x112233445566, 100, 0x0411)      # timestamp/interval/cap
    raw_ssid = ssid.encode()
    body += b"\x00" + bytes([len(raw_ssid)]) + raw_ssid          # SSID
    body += b"\x01\x08" + bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])
    body += b"\x03\x01" + bytes([channel])                        # DS parameter
    return struct.pack("<H", 0x0080) + b"\x00\x00" + b"\xff" * 6 + b + b + b"\x00\x00" + body


def _build_data(sta: str, ap: str) -> bytes:
    return (struct.pack("<H", 0x0108) + b"\x00\x00"              # Data + toDS
            + _mac(ap) + _mac(sta) + _mac(ap) + b"\x00\x00" + b"\xaa" * 8)


def selftest() -> int:
    """用合成帧走一遍 PcapWriter -> 读回 -> 断言, 覆盖 2.4G/5G/负 RSSI。"""
    sys.path.insert(0, str(BASE))
    from pcap_writer import PcapWriter

    bssid2, bssid5 = "c6:e1:84:72:45:d0", "94:02:4c:17:43:04"
    cases = [
        (_build_beacon(bssid2, "wifit3-test", 6), 6, -42),
        (_build_beacon(bssid5, "5G-net", 36), 36, -77),
    ]
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "selftest.pcap"
        writer = PcapWriter(out, 65535)
        for i, (frame, ch, rssi) in enumerate(cases):
            writer.write_frame(frame, 1_700_000_000 + i, 500_000, ch, rssi)
        writer.close()

        frames = list(read_pcap(out))
        if len(frames) != len(cases):
            return _fail(f"写入了 {len(cases)} 帧, 读回 {len(frames)} 帧")

        for i, ((_ts, rec), (frame, ch, rssi)) in enumerate(zip(frames, cases)):
            rt, declared, problems = parse_radiotap(rec)
            if problems:
                failures.append(f"帧#{i} radiotap: " + "; ".join(problems))
            if declared != 24:
                failures.append(f"帧#{i} 头长 {declared}, 期望 24")
            if "Channel" in rt:
                freq, _flags = struct.unpack("<HH", rt["Channel"])
                if freq != channel_to_freq(ch):
                    failures.append(f"帧#{i} 频率 {freq}, 期望 {channel_to_freq(ch)}")
                if freq_to_channel(freq) != ch:
                    failures.append(f"帧#{i} 频率 {freq} 反解信道不是 {ch}")
            else:
                failures.append(f"帧#{i} 缺 Channel 字段")
            if "dBm_AntSignal" in rt:
                got = struct.unpack("<b", rt["dBm_AntSignal"])[0]
                if got != rssi:
                    failures.append(f"帧#{i} RSSI {got}, 期望 {rssi}")
            else:
                failures.append(f"帧#{i} 缺 dBm_AntSignal 字段")
            payload = rec[declared:]
            if payload != frame:
                failures.append(f"帧#{i} 802.11 载荷被打乱 (头长 {declared} 与写入不一致)")

            info = parse_dot11(payload)
            if i == 0:
                if info.get("type_name") != "Beacon":
                    failures.append(f"帧#0 类型 {info.get('type_name')}, 期望 Beacon")
                if info.get("ssid") != "wifit3-test":
                    failures.append(f"帧#0 SSID {info.get('ssid')!r}, 期望 'wifit3-test'")
                if info.get("addr1") != "ff:ff:ff:ff:ff:ff":
                    failures.append(f"帧#0 广播地址被读成 {info.get('addr1')}")
                if info.get("addr3") != bssid2:
                    failures.append(f"帧#0 BSSID {info.get('addr3')}, 期望 {bssid2}")
                if info.get("ds_channel") != 6:
                    failures.append(f"帧#0 DS 信道 {info.get('ds_channel')}, 期望 6")

    if failures:
        return _fail("\n".join("  ✗ " + f for f in failures))
    print(f"[OK] 自测通过: {len(cases)} 帧 (2.4G/ch6/-42dBm, 5G/ch36/-77dBm)")
    print("     radiotap 头 24B, Channel@18, dBm@22, 载荷起点与 Wireshark 判定一致。")
    return 0


def _fail(msg: str) -> int:
    print("[FAIL] " + msg if "\n" not in msg else "[FAIL]\n" + msg)
    return 1


def main() -> int:
    p = argparse.ArgumentParser(prog="verify_pcap", description="校验 radiotap/802.11 抓包文件")
    p.add_argument("file", nargs="?", help="pcap 路径 (默认取目录下最新的)")
    p.add_argument("--selftest", action="store_true", help="用合成帧验证 PcapWriter 的写包逻辑")
    p.add_argument("--repair", action="store_true", help="把旧版未对齐的 pcap 重写成规范头")
    p.add_argument("--out", default="", help="--repair 的输出路径 (默认 <原名>-fixed.pcap)")
    args = p.parse_args()

    if args.selftest:
        return selftest()
    path = Path(args.file) if args.file else (
        max(BASE.glob("*.pcap"), key=lambda f: f.stat().st_mtime, default=None))
    if path is None:
        print("[!] 目录下没有 pcap 文件, 先抓包或用 --selftest。")
        return 1
    try:
        if args.repair:
            return repair(path, Path(args.out) if args.out else None)
        return inspect(path)
    except Exception as e:  # noqa: BLE001
        print(f"[!] 处理失败: {type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
