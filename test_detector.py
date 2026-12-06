from detector import Detector
d = Detector()
data = [10, 11, 9, 10, 12, 10, 11, 9, 10, 10, 11, 10, 10, 500, 520, 10, 10]
for i, x in enumerate(data, 1):
    z, alert = d.update(x)
    print(i, x, round(z, 1), "ALERT" if alert else "ok")
