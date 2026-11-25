import sqlite3
conn = sqlite3.connect('networktrace.db')
conn.execute("DELETE FROM investigations WHERE url LIKE '%127.0.0.1%'")
conn.commit()
print('Deleted:', conn.total_changes, 'rows')
conn.close()