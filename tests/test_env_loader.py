import os
import tempfile
import unittest
from pathlib import Path

from env_loader import load_project_env


class ProjectEnvLoadingTests(unittest.TestCase):
    def setUp(self):
        self.original = os.environ.pop("SPEARCHAT_ENV_LOADER_TEST", None)

    def tearDown(self):
        os.environ.pop("SPEARCHAT_ENV_LOADER_TEST", None)
        if self.original is not None:
            os.environ["SPEARCHAT_ENV_LOADER_TEST"] = self.original

    def test_loads_neon_env_local_when_env_is_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".env.local").write_text(
                "SPEARCHAT_ENV_LOADER_TEST=from-env-local\n",
                encoding="utf-8",
            )
            loaded = load_project_env(directory)
            self.assertEqual(Path(loaded).name, ".env.local")
            self.assertEqual(os.environ["SPEARCHAT_ENV_LOADER_TEST"], "from-env-local")

    def test_prefers_env_when_both_files_exist(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".env").write_text(
                "SPEARCHAT_ENV_LOADER_TEST=from-env\n",
                encoding="utf-8",
            )
            Path(directory, ".env.local").write_text(
                "SPEARCHAT_ENV_LOADER_TEST=from-env-local\n",
                encoding="utf-8",
            )
            loaded = load_project_env(directory)
            self.assertEqual(Path(loaded).name, ".env")
            self.assertEqual(os.environ["SPEARCHAT_ENV_LOADER_TEST"], "from-env")

    def test_existing_process_environment_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".env.local").write_text(
                "SPEARCHAT_ENV_LOADER_TEST=from-file\n",
                encoding="utf-8",
            )
            os.environ["SPEARCHAT_ENV_LOADER_TEST"] = "from-process"
            load_project_env(directory)
            self.assertEqual(os.environ["SPEARCHAT_ENV_LOADER_TEST"], "from-process")


if __name__ == "__main__":
    unittest.main()
