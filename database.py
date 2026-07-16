import sqlite3
for path in ["security_assessment.db", "geodesic_auth.db"]:
    conn = sqlite3.connect(path)
    print(path)
    print(conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
    conn.close()