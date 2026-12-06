class Detector:
    def __init__(self, alpha=0.2, threshold=3.0, warmup=10, min_rate=30.0):
        self.alpha = alpha
        self.threshold = threshold
        self.warmup = warmup
        self.min_rate = min_rate
        self.mean = None
        self.var = 0.0
        self.count = 0

    def update(self, x):
        self.count += 1
        if self.mean is None:
            self.mean = x
            return 0.0, False
        std = max(self.var ** 0.5, 1.0)
        z = (x - self.mean) / std
        alert = self.count > self.warmup and z > self.threshold and x >= self.min_rate
        if not alert:
            diff = x - self.mean
            self.mean += self.alpha * diff
            self.var = (1 - self.alpha) * (self.var + self.alpha * diff * diff)
        return z, alert
