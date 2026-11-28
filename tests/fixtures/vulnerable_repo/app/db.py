import hashlib
import sqlite3

DB_PASSWORD = "Sup3rS3cretDBpass!"


def find_user(username):
    conn = sqlite3.connect("app.db")
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return conn.execute(query).fetchall()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()