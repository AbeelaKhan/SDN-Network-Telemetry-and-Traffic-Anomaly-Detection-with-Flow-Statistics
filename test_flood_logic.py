from flood_logic import pick_attacker

normal = {("10.0.0.1", "10.0.0.4", 80): 2, ("10.0.0.3", "10.0.0.5", 80): 1, ("10.0.0.6", "10.0.0.2", 22): 3}
print("normal:", pick_attacker(normal))

flood = {("10.0.0.2", "10.0.0.4", 80): 200}
for i in range(30):
    flood[("10.0.0.4", "10.0.0.2", 40000 + i)] = 1
print("flood:", pick_attacker(flood))

two = {("10.0.0.2", "10.0.0.4", 80): 200, ("10.0.0.1", "10.0.0.5", 80): 180}
print("two heavy:", pick_attacker(two))
