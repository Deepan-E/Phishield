import mysql.connector
from contextlib import contextmanager

from config import DB_CONFIG


def get_connection():
    return mysql.connector.connect(**DB_CONFIG)


@contextmanager
def transaction():
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        yield cursor

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


def fetch_all(query, params=()):
    with transaction() as cursor:
        cursor.execute(query, params)
        return cursor.fetchall()


def fetch_one(query, params=()):
    with transaction() as cursor:
        cursor.execute(query, params)
        return cursor.fetchone()


def execute(query, params=()):
    with transaction() as cursor:
        cursor.execute(query, params)
        return cursor.rowcount


def test_connection():
    result = fetch_one("SELECT DATABASE() AS db")

    print("MySQL connected successfully!")
    print("Connected database:", result["db"])


if __name__ == "__main__":
    test_connection()