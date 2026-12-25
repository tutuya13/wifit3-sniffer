# -*- mode: python ; coding: utf-8 -*-
r"""PyInstaller spec: 把 wifit3 菜单版 (wifit3_menu.py) 打成单文件 exe。

只带菜单真正用到的部分:
  * wifit3 的芯片驱动层 (chips/* 全部迷你驱动 + 各自固件 assets)
  * device / wlan / dot11 / setup / models / errors / text
  * libusb_package 自带的 libusb-1.0.dll
  * wdi-simple.exe (x64, 装 WinUSB 用)

明确排除: wifit3 的 Textual TUI (ui/)、campaigns、crack、vault、persist,
以及 textual / rich / PIL / tkinter —— 菜单版一行都用不到, 排除后体积少一半。

构建:  wifit3-master\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean wifit3-menu.spec
产物:  dist\wifit3-menu.exe
"""
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).resolve()
SRC = ROOT / "wifit3-master" / "src"
APP = SRC / "wifit3"
ENTRY = ROOT / "wifit3_menu.py"

# ---- 隐藏导入: chips/* 是 pkgutil + importlib 动态加载的, 静态分析看不到 ----------
hiddenimports = []
for path in sorted((APP / "chips").rglob("*.py")):
    parts = list(path.relative_to(SRC).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    hiddenimports.append(".".join(parts))

# ---- 数据文件: 各芯片固件 assets + wdi-simple.exe (只留 x64) ----------------------
datas = []
for path in sorted((APP / "chips").rglob("*")):
    if path.is_file() and path.suffix not in (".py", ".pyc"):
        datas.append((str(path), path.parent.relative_to(SRC).as_posix()))

for arch in ("win-x64",):
    exe = APP / "setup" / "bin" / arch / "wdi-simple.exe"
    if exe.is_file():
        datas.append((str(exe), f"wifit3/setup/bin/{arch}"))

# ---- libusb: 打包 libusb_package 里对应平台的 DLL ---------------------------------
lp_datas, lp_binaries, lp_hidden = collect_all("libusb_package")
datas += lp_datas
binaries = lp_binaries
hiddenimports += lp_hidden

excludes = [
    # 菜单版不用的 wifit3 子系统
    "wifit3.ui", "wifit3.campaigns", "wifit3.crack", "wifit3.vault", "wifit3.persist",
    # TUI / 绘图 / 测试依赖
    "textual", "rich", "PIL", "numpy", "pytest", "IPython", "matplotlib",
    "tkinter", "pydoc_data", "unittest",
]

a = Analysis(
    [str(ENTRY)],
    pathex=[str(SRC), str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="wifit3-menu",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
