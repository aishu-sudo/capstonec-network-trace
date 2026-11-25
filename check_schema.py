import sqlite3, sys

db = sys.argv[1]
conn = sqlite3.connect(db)
for name, sql in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table'"):
    print(sql)
    print()
conn.close()