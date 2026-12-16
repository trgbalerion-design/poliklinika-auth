import unittest

from app import _normalize_database_url


class DatabaseUrlTests(unittest.TestCase):
    def test_normalizes_neon_postgresql_urls_for_psycopg(self):
        self.assertEqual(
            _normalize_database_url("postgres://user:pass@host/db?sslmode=require"),
            "postgresql+psycopg://user:pass@host/db?sslmode=require",
        )
        self.assertEqual(
            _normalize_database_url(
                "postgresql://user:pass@host/db?sslmode=require"
            ),
            "postgresql+psycopg://user:pass@host/db?sslmode=require",
        )

    def test_preserves_sqlite_and_explicit_driver_urls(self):
        self.assertEqual(
            _normalize_database_url("sqlite:///poliklinika.db"),
            "sqlite:///poliklinika.db",
        )
        self.assertEqual(
            _normalize_database_url("postgresql+psycopg://user:pass@host/db"),
            "postgresql+psycopg://user:pass@host/db",
        )


if __name__ == "__main__":
    unittest.main()
