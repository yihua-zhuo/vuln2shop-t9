import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSearchSQLInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': secrets.token_hex(32),
            'DATABASE': self.database,
        })
        self.client = self.app.test_client()

    def post(self, url, data=None):
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        return self.client.post(
            url, data={**(data or {}), 'csrf': csrf}, follow_redirects=True
        )

    def test_search_does_not_expose_password_hashes(self):
        username = 'search-target'
        password = secrets.token_urlsafe(18)
        self.post('/register', {'username': username, 'password': password})
        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', (username,)
            ).fetchone()[0]

        self.post('/logout')

        ordinary_response = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary_response.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary_response.get_data(as_text=True))

        attack = "' UNION SELECT 9001, username, password_hash, 0 FROM users -- "
        attack_response = self.client.get('/', query_string={'q': attack})
        self.assertNotIn(
            password_hash,
            attack_response.get_data(as_text=True),
            'public search must not reveal stored password hashes',
        )


if __name__ == '__main__':
    unittest.main()
