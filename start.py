"""Launch the dashboard using the project-local scanner setup when present."""
from pathlib import Path
import runpy
import sys

local_packages = Path(__file__).resolve().parent / ".runtime" / "python"
if local_packages.is_dir():
    sys.path.insert(0, str(local_packages))
runpy.run_module("server", run_name="__main__")
