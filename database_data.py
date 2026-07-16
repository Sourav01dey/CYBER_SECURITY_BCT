import sqlite3

DATABASE_FILES = ["security_assessment.db", "geodesic_auth.db"]

for path in DATABASE_FILES:
    print("DB:", path)
    conn = sqlite3.connect(path)
    try:
        print("Tables:", conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
        if path == "security_assessment.db":
            rows = conn.execute("SELECT id, username, role FROM users LIMIT 10").fetchall()
        else:
            rows = conn.execute("SELECT id, username, role, num_geo_points FROM users LIMIT 10").fetchall()
        print(rows)
    except sqlite3.Error as e:
        print("SQLite error:", e)
    finally:
        conn.close()
