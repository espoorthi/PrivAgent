
import os
import psycopg2
import bcrypt


def get_db_config():
    return {
        "host": os.getenv("DB_HOST"),
        "port": int(os.getenv("DB_PORT", "5432")),
        "database": os.getenv("DB_NAME"),
        "user": os.getenv("DB_USER"),
        "password": os.getenv("DB_PASSWORD"),
        "sslmode": os.getenv("DB_SSLMODE", "require"),
    }


def get_connection():
    config = get_db_config()

    required = ["host", "database", "user", "password"]
    missing = [key for key in required if not config.get(key)]

    if missing:
        raise ValueError(
            "Missing database configuration: " + ", ".join(missing)
        )

    return psycopg2.connect(**config)


def create_users_table():
    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id SERIAL PRIMARY KEY,
                username VARCHAR(100) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role VARCHAR(20) NOT NULL
                    CHECK (role IN ('Admin', 'Analyst')),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        conn.commit()
    finally:
        cur.close()
        conn.close()


def register_user(username, password, role="Analyst"):
    if role not in ("Admin", "Analyst"):
        return False, "Invalid role."

    if not username.strip() or not password:
        return False, "Username and password are required."

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    ).decode("utf-8")

    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role)
            VALUES (%s, %s, %s)
            """,
            (username.strip(), password_hash, role)
        )
        conn.commit()
        return True, "User registered successfully."

    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        return False, "Username already exists."

    finally:
        cur.close()
        conn.close()


def login_user(username, password):
    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute(
            """
            SELECT user_id, password_hash, role
            FROM users
            WHERE username = %s
            """,
            (username.strip(),)
        )

        user = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    if user is None:
        return None

    user_id, password_hash, role = user

    if bcrypt.checkpw(
        password.encode("utf-8"),
        password_hash.encode("utf-8")
    ):
        return {
            "user_id": user_id,
            "username": username,
            "role": role
        }

    return None


def has_permission(user, allowed_roles):
    if not user:
        return False

    return user["role"] in allowed_roles
