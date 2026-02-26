import sys
import unittest
from unittest.mock import MagicMock, patch

# Define a mock base class for ReportWindow to inherit from
class MockToplevel:
    def __init__(self, master=None, **kwargs):
        pass
    def title(self, title): pass
    def geometry(self, g): pass
    def attributes(self, *args): pass
    def pack(self, **kwargs): pass
    def grid(self, **kwargs): pass

# Setup custom mock for customtkinter
mock_ctk = MagicMock()
mock_ctk.CTkToplevel = MockToplevel
# We need CTkTabview to return a mock that has .add returning a frame/mock
mock_ctk.CTkTabview = MagicMock()
mock_ctk.CTkTextbox = MagicMock()
mock_ctk.CTkLabel = MagicMock()
mock_ctk.CTkImage = MagicMock()

sys.modules['customtkinter'] = mock_ctk
sys.modules['PIL'] = MagicMock()
sys.modules['PIL.Image'] = MagicMock()
sys.modules['lxml'] = MagicMock()
sys.modules['lxml.etree'] = MagicMock()
sys.modules['zipfile'] = MagicMock()

# Now we can import the module to test
import gui.report
from gui.report import ReportWindow

class TestReportWindow(unittest.TestCase):
    @patch('gui.report.DocLoader')
    def test_thumbnail_loading(self, MockDocLoader):
        # Setup the mock
        mock_loader_instance = MockDocLoader.return_value
        mock_loader_instance.load.return_value = True

        # Setup zip_ref mock
        mock_zip_ref = MagicMock()
        mock_loader_instance.zip_ref = mock_zip_ref

        # Simulate a file list containing a thumbnail
        mock_zip_ref.namelist.return_value = ['thumbnail.png', 'word/document.xml']
        mock_zip_ref.read.return_value = b'fake_image_data'

        # Instantiate ReportWindow
        try:
            ReportWindow(MagicMock(), "Test Title", "Main Text", "Author Text", "test.docx")
        except Exception as e:
            pass

        # Check how many times DocLoader was instantiated
        # After fix, it should be 1
        print(f"DocLoader call count: {MockDocLoader.call_count}")
        self.assertEqual(MockDocLoader.call_count, 1, f"DocLoader should be called exactly once. Called {MockDocLoader.call_count} times.")

        # Also check that load() was called once
        print(f"DocLoader.load call count: {mock_loader_instance.load.call_count}")
        self.assertEqual(mock_loader_instance.load.call_count, 1, f"load() should be called exactly once. Called {mock_loader_instance.load.call_count} times.")

if __name__ == '__main__':
    unittest.main()
