"""《星布谷地》Sidecar 插件薄启动入口（与 `plugin.toml` 中 `args = ["main.py"]` 对应）。"""

from __future__ import annotations

import sys
from pathlib import Path

_PLUGIN_DIR = Path(__file__).resolve().parent
_SDK_SRC = _PLUGIN_DIR.parents[1] / "sdks" / "python" / "src"
for _path in (_PLUGIN_DIR, _SDK_SRC):
    if _path.is_dir() and str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from petit_planet_pkg.app import build_app as build_app  # noqa: E402
from petit_planet_pkg.app import main  # noqa: E402

if __name__ == "__main__":
    main()
