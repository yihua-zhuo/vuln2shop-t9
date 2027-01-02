import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchRenderingSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        config = {
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        }
        self.client = create_app(config).test_client()

    def test_search_term_is_escaped(self):
        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.text)

        attack = self.client.get('/', query_string={'q': '<b>search-marker</b>'})
        self.assertEqual(attack.status_code, 200)
        self.assertNotIn(
            '<b>search-marker</b>', attack.text,
            'search query rendered as trusted HTML',
        )


if __name__ == '__main__':
    unittest.main()
