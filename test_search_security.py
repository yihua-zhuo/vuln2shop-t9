import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSearchSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        })
        self.client = self.app.test_client()

    def test_public_search_does_not_return_user_rows(self):
        marker = 'private-user-record-marker'
        self.client.get('/register')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        registration = self.client.post('/register', data={
            'username': marker,
            'password': 'password123',
            'csrf': csrf,
        })
        self.assertEqual(registration.status_code, 302)

        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.text)

        attack_input = "' UNION SELECT 999, username, password_hash, 0 FROM users -- "
        attacked = self.client.get('/', query_string={'q': attack_input})
        self.assertEqual(attacked.status_code, 200)
        self.assertNotIn(
            marker,
            attacked.text,
            'public search must not return a user row as a product',
        )


if __name__ == '__main__':
    unittest.main()
