import unittest
from utils.helpers import get_xml_text

class MockElement:
    def __init__(self, text):
        self.text = text

class MockTree:
    def __init__(self, return_value=None, side_effect=None):
        self.return_value = return_value
        self.side_effect = side_effect

    def xpath(self, query, namespaces=None):
        if self.side_effect:
            raise self.side_effect
        return self.return_value

class TestHelpers(unittest.TestCase):
    def test_get_xml_text(self):
        ns = {'ns': 'http://example.com'}

        # Scenario 1: Element exists and has text
        tree_with_text = MockTree(return_value=[MockElement("Content")])
        self.assertEqual(get_xml_text(tree_with_text, '//ns:child', ns), "Content")

        # Scenario 2: Element exists but text is empty/None
        tree_empty_text = MockTree(return_value=[MockElement(None)])
        self.assertIsNone(get_xml_text(tree_empty_text, '//ns:empty', ns))

        tree_empty_string = MockTree(return_value=[MockElement("")])
        # Note: If text is "", get_xml_text returns None because of `elements[0].text` check
        self.assertIsNone(get_xml_text(tree_empty_string, '//ns:empty', ns))

        # Scenario 3: Element does not exist (empty list returned by xpath)
        tree_missing = MockTree(return_value=[])
        self.assertIsNone(get_xml_text(tree_missing, '//ns:missing', ns))

        # Scenario 4: XPath raises exception
        tree_error = MockTree(side_effect=Exception("XPath Error"))
        self.assertIsNone(get_xml_text(tree_error, '//ns:error', ns))

if __name__ == '__main__':
    unittest.main()
