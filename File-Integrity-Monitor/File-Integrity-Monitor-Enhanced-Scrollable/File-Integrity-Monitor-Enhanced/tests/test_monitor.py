import tempfile
import unittest
from pathlib import Path

from monitor import FileMonitor, calculate_sha256, count_files_in_folder


class FileMonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        (self.root / "nested").mkdir()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_sha256_changes_when_content_changes(self):
        target = self.root / "sample.txt"
        target.write_text("alpha", encoding="utf-8")
        first_hash = calculate_sha256(target)
        target.write_text("bravo", encoding="utf-8")
        self.assertNotEqual(first_hash, calculate_sha256(target))

    def test_recursive_scan_and_file_count(self):
        (self.root / "top.txt").write_text("top", encoding="utf-8")
        (self.root / "nested" / "inside.txt").write_text("inside", encoding="utf-8")
        monitor = FileMonitor(self.root)
        baseline = monitor.create_baseline()
        self.assertIn("top.txt", baseline)
        self.assertIn("nested/inside.txt", baseline)
        self.assertEqual(count_files_in_folder(self.root), 2)

    def test_detect_created_modified_and_deleted(self):
        changed = self.root / "nested" / "changed.txt"
        removed = self.root / "removed.txt"
        changed.write_text("before", encoding="utf-8")
        removed.write_text("remove me", encoding="utf-8")

        monitor = FileMonitor(self.root)
        monitor.create_baseline()

        # Change content but preserve the original file size.
        changed.write_text("after!", encoding="utf-8")
        removed.unlink()
        (self.root / "nested" / "new.txt").write_text("new", encoding="utf-8")

        events = monitor.detect_changes()
        event_types = {event["file_name"]: event["type"] for event in events}

        self.assertEqual(event_types["nested/changed.txt"], "FILE_MODIFIED")
        self.assertEqual(event_types["removed.txt"], "FILE_DELETED")
        self.assertEqual(event_types["nested/new.txt"], "FILE_CREATED")

    def test_same_name_in_different_folders_is_tracked_separately(self):
        (self.root / "one").mkdir()
        (self.root / "two").mkdir()
        (self.root / "one" / "same.txt").write_text("one", encoding="utf-8")
        (self.root / "two" / "same.txt").write_text("two", encoding="utf-8")
        baseline = FileMonitor(self.root).create_baseline()
        self.assertIn("one/same.txt", baseline)
        self.assertIn("two/same.txt", baseline)


if __name__ == "__main__":
    unittest.main()
