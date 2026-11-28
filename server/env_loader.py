"""Load project-local env files while preserving platform environment variables."""

import os
from pathlib import Path

from dotenv import load_dotenv


def load_project_env(project_root=None):
    root = Path(project_root or Path(__file__).resolve().parent.parent).resolve()
    env_file = root / ".env"
    if not env_file.is_file():
        env_file = root / ".env.local"
    if env_file.is_file():
        load_dotenv(env_file, override=False)
        return env_file
    return None
