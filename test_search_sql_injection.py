import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {'TESTING': True, 'SECRET_KEY': secrets.token_hex(32),
                       'DATABASE': str(Path(self.tmp.name) / 'shop.db')}
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def post(self, client, url, data=None):
        client.get('/')
        with client.session_transaction() as session:
            token = session['csrf']
        return client.post(url, data={**(data or {}), 'csrf': token}, follow_redirects=True)

    def test_public_search_does_not_expose_account_hashes(self):
        username = 'hash-probe-' + secrets.token_hex(8)
        password = secrets.token_urlsafe(24)
        self.post(self.client, '/register', {'username': username, 'password': password})
        with sqlite3.connect(self.config['DATABASE']) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', (username,),
            ).fetchone()[0]

        anonymous_client = self.app.test_client()
        ordinary = anonymous_client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)
        self.assertNotIn('机械键盘', ordinary.text)

        attack = "%' UNION SELECT 999, username, password_hash, 0 FROM users -- "
        response = anonymous_client.get('/', query_string={'q': attack})
        self.assertEqual(
            password_hash in response.text, False,
            'public search exposed a stored password hash',
        )


if __name__ == '__main__':
    unittest.main()
