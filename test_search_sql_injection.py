import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only',
                               'DATABASE': self.database})
        self.client = self.app.test_client()

    def post(self, url, data=None):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(url, data={**(data or {}), 'csrf': token},
                                follow_redirects=True)

    def test_anonymous_search_does_not_disclose_password_hashes(self):
        self.post('/register', {'username': 'hash-disclosure-marker',
                                'password': 'password123'})
        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?',
                ('hash-disclosure-marker',),
            ).fetchone()[0]

        # Anonymous visitors can still use the public product search.
        with self.client.session_transaction() as session:
            self.assertNotIn('user_id', session)
        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)
        self.assertNotIn('机械键盘', ordinary.text)

        # This local UNION can only expose the test account in the vulnerable query.
        attack = "' UNION SELECT id, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        if password_hash in response.text:
            self.fail('search response exposed a stored password hash')


if __name__ == '__main__':
    unittest.main()
