from __future__ import annotations

import sys
import traceback
from pathlib import Path

from .cli import cli_main
from .colours import C, color
from .config import CONFIG, _APP_DIR
from .menu import main_menu

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            # ensure save dir exists
            try:
                Path(CONFIG.get("save_dir", str(_APP_DIR))).expanduser().mkdir(
                    parents=True, exist_ok=True)
            except OSError:
                pass
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
