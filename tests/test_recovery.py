"""Offline recovery invariants. No user resources or Docker daemon required."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import acceptance


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(acceptance, "ROOT", self.root))
        self.project = "rulegate-accept-123456789abc"
        self.output = self.root / "reports" / self.project
        self.output.mkdir(parents=True)
        self.stage = self.output / "tmp-stage"
        self.record = dict(project=self.project, stage=self.stage.name, containers=[])
        acceptance.save(self.output / "owner.json", self.record)
        self.empty = self.enterContext(patch.object(acceptance, "verify_empty"))

    def test_receipt_does_not_mask_stage(self):
        self.stage.mkdir()
        acceptance.save(self.output / "cleanup.json", {"removed": True, "owner": self.project})
        with self.assertRaises(RuntimeError):
            acceptance.recover(self.project)
        self.assertTrue(self.stage.is_dir())

    def test_cleanup_owner_must_match(self):
        acceptance.save(self.output / "cleanup.json", {"removed": True, "owner": "another"})
        with self.assertRaises(RuntimeError):
            acceptance.recover(self.project)

    def test_repeat_checks_reality(self):
        acceptance.save(self.output / "cleanup.json", {"removed": True, "owner": self.project})
        self.assertEqual(acceptance.recover(self.project), 0)
        self.empty.assert_called_once_with(self.project)

    def test_foreign_container_rejected_before_down(self):
        self.stage.mkdir()
        with patch.object(acceptance, "container_ids", return_value=["foreign"]), patch.object(
            acceptance.subprocess, "run"
        ) as run:
            with self.assertRaises(RuntimeError):
                acceptance.cleanup(self.output, None)
            run.assert_not_called()

    def test_cleanup_rejects_changed_mount_before_down(self):
        self.stage.mkdir()
        self.record.update(containers=["owned"])
        acceptance.save(self.output / "owner.json", self.record)
        fake = [{"Config": {"Labels": {
            "com.docker.compose.project": self.project,
            "com.docker.compose.project.working_dir": str(self.root),
            "com.docker.compose.service": "canary",
        }}, "Mounts": [{"Destination": "/policy", "RW": True, "Source": str(self.stage)}]}]
        with patch.object(acceptance, "container_ids", return_value=["owned"]), patch.object(
            acceptance.subprocess, "check_output", return_value=json.dumps(fake)
        ), patch.object(acceptance.subprocess, "run") as run:
            with self.assertRaises(RuntimeError):
                acceptance.cleanup(self.output, None)
            run.assert_not_called()
