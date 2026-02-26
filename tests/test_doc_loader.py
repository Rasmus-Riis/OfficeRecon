import unittest
import os
import sys
from unittest.mock import MagicMock, patch

# Mock tkinter/customtkinter
sys.modules['customtkinter'] = MagicMock()
sys.modules['tkinter'] = MagicMock()

# Mock lxml
mock_lxml = MagicMock()
sys.modules['lxml'] = mock_lxml
sys.modules['lxml.etree'] = MagicMock()

# Mock PIL
sys.modules['PIL'] = MagicMock()
sys.modules['PIL.Image'] = MagicMock()

# Add root to path
sys.path.append(os.getcwd())

from core.loader import DocLoader
from utils.helpers import is_cloud_placeholder

class TestDocLoaderIntegration(unittest.TestCase):
    def setUp(self):
        self.small_file = "small_loader_test.docx"
        with open(self.small_file, "wb") as f:
            f.write(b"A" * 50) # 50 bytes < 100

        self.normal_file = "normal_loader_test.docx"
        with open(self.normal_file, "wb") as f:
            f.write(b"A" * 200) # 200 bytes > 100

    def tearDown(self):
        if os.path.exists(self.small_file):
            os.remove(self.small_file)
        if os.path.exists(self.normal_file):
            os.remove(self.normal_file)

    def test_small_file_load(self):
        # Should return False (placeholder)
        loader = DocLoader(self.small_file)
        self.assertFalse(loader.load(), "Small file load should return False")

    def test_normal_file_load(self):
        # Should return False (invalid zip) but NOT crash
        loader = DocLoader(self.normal_file)
        self.assertFalse(loader.load(), "Invalid zip load should return False")

    def test_is_cloud_placeholder_integration(self):
        # Verify that DocLoader is using the correct logic (via utils.helpers)
        self.assertTrue(is_cloud_placeholder(self.small_file))
        self.assertFalse(is_cloud_placeholder(self.normal_file))

if __name__ == '__main__':
    unittest.main()
