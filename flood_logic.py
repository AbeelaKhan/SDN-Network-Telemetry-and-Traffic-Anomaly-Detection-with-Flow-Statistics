def pick_attacker(deltas, min_packets=50, ratio=5):
    if not deltas:
        return None
    ranked = sorted(deltas.items(), key=lambda kv: kv[1], reverse=True)
    top_key, top = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0
    if top >= min_packets and top >= ratio * max(second, 1):
        return top_key
    return None
