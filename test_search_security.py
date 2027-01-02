import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSearchSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        config = {
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        }
        self.app = create_app(config)
        self.client = self.app.test_client()

    def post(self, url, data):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(url, data={**data, 'csrf': token}, follow_redirects=True)

    def test_public_search_does_not_expose_account_hashes(self):
        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)

        self.post('/register', {'username': 'search-test-account', 'password': 'password123'})
        with sqlite3.connect(self.app.config['DATABASE']) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?',
                ('search-test-account',),
            ).fetchone()[0]

        attack = "' UNION SELECT id, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(password_hash in response.text,
                         'public search exposed an account password hash')
        self.assertNotIn('search-test-account', response.text, 'public search exposed an account username')


if __name__ == '__main__':
    unittest.main()
