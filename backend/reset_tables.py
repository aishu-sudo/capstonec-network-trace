import sqlite3
conn = sqlite3.connect('networktrace.db')
for t in ("source_trace", "infra_intel", "url_origin"):
    try:
        conn.execute(f"DROP TABLE {t}")
    except Exception:
        pass
conn.commit()
conn.close()
print("Done.")