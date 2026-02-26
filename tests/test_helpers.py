import unittest
import os
import sys
from unittest.mock import MagicMock, patch

# Mock ctypes for non-Windows environments or just generally
sys.modules['ctypes'] = MagicMock()

# Import the function to test
from utils.helpers import is_cloud_placeholder

class TestIsCloudPlaceholder(unittest.TestCase):
    def setUp(self):
        self.small_file = "small_helper_test.docx"
        with open(self.small_file, "wb") as f:
            f.write(b"A" * 50) # < 100

        self.normal_file = "normal_helper_test.docx"
        with open(self.normal_file, "wb") as f:
            f.write(b"A" * 200) # > 100

        self.empty_file = "empty_helper_test.docx"
        with open(self.empty_file, "wb") as f:
            pass # 0 bytes

    def tearDown(self):
        if os.path.exists(self.small_file): os.remove(self.small_file)
        if os.path.exists(self.normal_file): os.remove(self.normal_file)
        if os.path.exists(self.empty_file): os.remove(self.empty_file)

    def test_small_file(self):
        self.assertTrue(is_cloud_placeholder(self.small_file), "Small file should be detected")

    def test_normal_file(self):
        self.assertFalse(is_cloud_placeholder(self.normal_file), "Normal file should NOT be detected")

    def test_empty_file(self):
        self.assertTrue(is_cloud_placeholder(self.empty_file), "Empty file should be detected")

    def test_non_existent_file(self):
        self.assertFalse(is_cloud_placeholder("non_existent_file.docx"), "Non-existent file should return False")

    def test_temp_file(self):
        # Mock os.path.exists to return True
        # Mock os.path.getsize to return 0 (which would trigger True if not for Temp check)
        with patch('os.path.exists', return_value=True), \
             patch('os.path.getsize', return_value=0):

            # Verify that for temp paths, it returns False (ignored)
            self.assertFalse(is_cloud_placeholder("/tmp/fakefile.docx"), "Should ignore /tmp/ files")
            self.assertFalse(is_cloud_placeholder("C:\\Users\\User\\AppData\\Local\\Temp\\fake.docx"), "Should ignore \\Temp\\ files")

            # Verify that for non-temp path, it returns True (due to size 0)
            self.assertTrue(is_cloud_placeholder("/home/user/doc.docx"), "Should detect non-temp file with size 0")

if __name__ == '__main__':
    unittest.main()
