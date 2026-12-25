#!/usr/bin/env python3
"""重建 wifit3 的 Python 虚拟环境 (自愈脚本)。

背景: wifit3-master/.venv 的 pyvenv.cfg 记录了创建时的基础解释器路径。一旦那个
目录被清理/迁移 (例如在临时环境里创建的 venv), python.exe 还在但一启动就退出
(错误码 103)。本脚本自动找可用的 3.11+ 解释器重建 venv 并装依赖。

用法:
  python env_fix.py            # 检测 -> 重建 -> 装依赖 -> 自检
  python env_fix.py --check    # 只检测, 不改动任何文件
  python env_fix.py --list     # 列出所有找到的 Python 解释器
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
VENV = BASE / "wifit3-master" / ".venv"
PY = VENV / "Scripts" / "python.exe"
SRC = BASE / "wifit3-master" / "src"
MIN_VERSION = (3, 11)
DEPS = ["pyusb", "libusb-package", "platformdirs", "rich", "textual"]
# pip 名称 -> import 名称 (pyusb 的包名是 usb, libusb-package 是 libusb_package)
MODULES = {"pyusb": "usb", "libusb-package": "libusb_package",
           "platformdirs": "platformdirs", "rich": "rich", "textual": "textual"}


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


def _probe(exe: str) -> tuple[str, tuple[int, int]] | None:
    """解释器可用且 >=3.11 时返回 (路径, 版本元组)。"""
    try:
        r = _run([exe, "-c", "import sys;print('%d %d' % sys.version_info[:2])"], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        major, minor = (int(x) for x in r.stdout.split()[:2])
    except ValueError:
        return None
    return (exe, (major, minor)) if (major, minor) >= MIN_VERSION else None


def find_interpreters() -> list[tuple[str, tuple[int, int]]]:
    """按可靠性排序候选: 当前解释器 -> py launcher -> PATH -> 常见安装位置。"""
    seen: set[str] = set()
    found: list[tuple[str, tuple[int, int]]] = []

    def add(exe: str | None) -> None:
        if not exe:
            return
        key = exe.lower()
        if key in seen or not Path(exe).is_file():
            return
        if VENV.resolve() in Path(exe).resolve().parents:   # 不能用待重建的 venv 自己
            return
        seen.add(key)
        hit = _probe(exe)
        if hit:
            found.append(hit)

    add(sys.executable)

    for launcher in ("py", "python"):
        if not shutil.which(launcher):
            continue
        args = [launcher, "-3"] if launcher == "py" else [launcher]
        r = _run(args + ["-c", "import sys;print(sys.executable)"], timeout=20)
        add(r.stdout.strip() if r.returncode == 0 else None)

    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    direct = [home / ".workbuddy/binaries/python/versions/3.13.12/python.exe"]
    for ver in ("313", "312", "311", "314"):
        direct += [
            home / f"AppData/Local/Programs/Python/Python{ver}/python.exe",
            Path("C:/") / f"Python{ver}/python.exe",
            Path("C:/Program Files/Python{ver}/python.exe"),
        ]
    for exe in direct:
        add(str(exe))

    return found


def venv_state() -> tuple[bool, str]:
    """返回 (是否可用, 说明)。"""
    if not PY.is_file():
        return False, f"未找到 {PY.relative_to(BASE)}"
    r = _run([str(PY), "-c", "import sys;print(sys.version.split()[0])"])
    if r.returncode != 0:
        head = (r.stderr.strip().splitlines() or ["未知错误"])[0]
        return False, f"解释器无法启动: {head}"
    missing = _run([str(PY), "-c",
                    "import importlib.util as u;"
                    f"print(','.join(k for k, m in {MODULES!r}.items() if not u.find_spec(m)))"])
    lack = missing.stdout.strip()
    if missing.returncode == 0 and lack:
        return False, f"缺少依赖: {lack}"
    return True, f"可用 (Python {r.stdout.strip()})"


def backup_venv() -> Path | None:
    if not VENV.exists():
        return None
    target = VENV.with_name(".venv.broken")
    n = 1
    while target.exists():
        target = VENV.with_name(f".venv.broken-{n}")
        n += 1
    VENV.rename(target)
    return target


def build(base: tuple[str, tuple[int, int]]) -> int:
    exe, ver = base
    print(f"[*] 基础解释器: {exe}  (Python {ver[0]}.{ver[1]})")

    bak = backup_venv()
    if bak:
        print(f"[*] 旧环境已备份 -> {bak.name}")

    print("[*] 创建虚拟环境…")
    r = _run([exe, "-m", "venv", str(VENV)])
    if r.returncode != 0:
        print(f"[ERROR] 创建 venv 失败:\n{r.stderr.strip()}")
        return 1

    print(f"[*] 安装依赖: {' '.join(DEPS)}  (需要联网, 稍等)…")
    r = _run([str(PY), "-m", "pip", "install", "--disable-pip-version-check",
              "-q", *DEPS])
    if r.returncode != 0:
        print(f"[ERROR] 安装依赖失败:\n{(r.stderr or r.stdout).strip()[:800]}")
        return 1

    ok, msg = venv_state()
    if not ok:
        print(f"[ERROR] 自检未通过: {msg}")
        return 1
    print(f"[OK] 环境就绪: {msg}")

    check_devices()
    print("\n[OK] 修复完成, 可以运行 wifit3_menu.bat 了。")
    return 0


def check_devices() -> None:
    code = (f"import sys;sys.path.insert(0,{str(SRC)!r});"
            "from wifit3.device.manager import devices;"
            "d=devices();print(len(d));"
            "[print('   ', x.chipset, f'{x.bus}:{x.address}') for x in d]")
    r = _run([str(PY), "-c", code])
    if r.returncode != 0:
        print(f"[!] 驱动层自检失败:\n{r.stderr.strip()[:400]}")
        return
    lines = r.stdout.strip().splitlines()
    print(f"[*] 驱动层自检通过, 检测到 {lines[0] if lines else 0} 块支持网卡")
    for line in lines[1:]:
        print(line)


def main() -> int:
    args = set(sys.argv[1:])
    print("=" * 54)
    print("        wifit3 环境检测 / 修复")
    print("=" * 54)

    ok, msg = venv_state()
    print(f"[*] 当前虚拟环境: {msg}")
    if "--check" in args:
        return 0 if ok else 1

    cands = find_interpreters()
    if "--list" in args:
        for exe, ver in cands:
            print(f"  Python {ver[0]}.{ver[1]}  {exe}")
        return 0 if cands else 1

    if ok:
        check_devices()
        print("\n[*] 环境本来就好, 无需重建。")
        return 0

    if not cands:
        print("\n[ERROR] 没找到 Python 3.11 及以上的解释器。")
        print("        请安装 Python 3.11+ (勾选 Add python.exe to PATH):")
        print("        https://www.python.org/downloads/")
        return 1

    print(f"[*] 可用的基础解释器 {len(cands)} 个, 优先使用: {cands[0][0]}")
    return build(cands[0])


if __name__ == "__main__":
    raise SystemExit(main())
