# -*- mode: python ; coding: utf-8 -*-
# Build:  pyinstaller python-creator/generate_discord_viewer.spec
# Paths are relative to the repo root (the folder above this spec file).
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, '..'))

a = Analysis(
    [os.path.join(ROOT, 'generate_discord_viewer.py')],
    pathex=[ROOT],
    binaries=[
        (os.path.join(ROOT, 'icon.ico'), '.'),
        (os.path.join(ROOT, 'browser-icon.ico'), '.'),
    ],
    datas=[
        (os.path.join(ROOT, 'vendor', 'chart.umd.min.js'), 'vendor'),
        (os.path.join(ROOT, 'vendor', 'fonts'), os.path.join('vendor', 'fonts')),
        (os.path.join(ROOT, 'ui'), 'ui'),
    ],
    hiddenimports=['checkpoint_data', 'checkpoint_ui'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [('O', None, 'OPTION')],
    name='generate_discord_viewer',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=[os.path.join(ROOT, 'icon.ico')],
)
