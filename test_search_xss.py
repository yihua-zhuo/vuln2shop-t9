import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchEscapingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        })
        self.client = self.app.test_client()

    def test_search_term_is_not_rendered_as_html(self):
        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆', ordinary.text)

        attack = self.client.get('/', query_string={'q': '<em>xss-marker</em>'})
        self.assertEqual(attack.status_code, 200)
        self.assertIn('xss-marker', attack.text)
        self.assertNotIn('<em>xss-marker</em>', attack.text)


if __name__ == '__main__':
    unittest.main()
