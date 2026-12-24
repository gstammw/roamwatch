import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / "scripts" / "check-source.py"


class SourceSafetyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.git("init", "--quiet")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args], cwd=self.root,
        )

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)

    def check(self, *args, data=None):
        return subprocess.run([sys.executable, CHECKER, *args], cwd=self.root, text=True,
                              capture_output=True, input=data, timeout=10)

    def test_force_added_configuration_and_key(self):
        self.write(".gitignore", ".env\ndeploy-ssh/\n")
        for path in (".env", "deploy-ssh/id_ed25519", "config/sites.json"):
            self.write(path, "synthetic local configuration")
            self.git("add", "-f", path)
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout)
        for path in (".env", "deploy-ssh/id_ed25519", "config/sites.json"):
            self.assertIn(path, result.stderr)
        self.assertNotIn("synthetic local configuration", result.stderr)

    def test_safe_examples_and_credential_content(self):
        self.write(".env.example", "WEB_PASSWORD=\nOBSERVER_TOKEN=\n")
        self.write("config/sites.example.json", "{}\n")
        self.write("app.py", 'password = os.environ["WEB_PASSWORD"]\n')
        self.git("add", ".")
        self.assertEqual(self.check().returncode, 0)
        secret = "synthetic-value-to-keep-local"
        self.write("notes.txt", "OBSERVER_TOKEN" + "=" + secret + "\n")
        self.git("add", "notes.txt")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("literal credential", result.stderr)
        self.assertNotIn(secret, result.stderr)

    def test_channel_key_is_private_even_when_renamed(self):
        self.write("copy.txt", '{"current":"' + "a" * 64 + '"}')
        self.write("channel.json", "{}")
        self.git("add", "-f", "copy.txt", "channel.json")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("observer channel key pattern", result.stderr)
        self.assertIn("channel.json", result.stderr)
        self.assertNotIn("a" * 64, result.stderr)

    def test_push_rejects_a_secret_removed_from_the_tip(self):
        self.write("README.md", "Example repository\n")
        self.git("add", ".")
        self.git("commit", "-qm", "Initial commit")
        base = self.git("rev-parse", "HEAD").decode().strip()
        self.write(".env", "local data\n")
        self.git("add", ".env")
        self.git("commit", "-qm", "Accident")
        self.git("rm", "-q", ".env")
        self.git("commit", "-qm", "Remove local file")
        tip = self.git("rev-parse", "HEAD").decode().strip()
        result = self.check("--pre-push", data=f"refs/heads/main {tip} refs/heads/main {base}\n")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(".env", result.stderr)
