from entropy import ScanDetector

d = ScanDetector()
for i in range(40):
    d.record("normal", 80 if i % 4 else 443, i * 0.2)
print("normal host:", d.check("normal", 8.0))

for i in range(100):
    d.record("scanner", 1000 + i, i * 0.1)
print("scanner host:", d.check("scanner", 10.0))

for i in range(5):
    d.record("quiet", 1000 + i, i)
print("quiet host:", d.check("quiet", 5.0))
