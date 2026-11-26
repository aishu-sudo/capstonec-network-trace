import re, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    content = f.read()

pattern = re.compile(r"\?[\s\u00A0]+\.")
fixed, n = pattern.subn("?.", content)

with open(path, "w", encoding="utf-8") as f:
    f.write(fixed)

print(f"Fixed {n} occurrence(s) in {path}")
