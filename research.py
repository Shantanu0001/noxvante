"""Reproducible client-cluster percentile intervals for the combined decision."""
from random import Random
from statistics import quantiles
from ops import StopBatch


class ClientSample:
    def __init__(self, replicates):
        self.replicates = replicates
        self.groups = {}

    def add(self, row, label):
        # Columns ordered TN, FP, FN, TP. Keep all windows of a client together.
        counts = self.groups.setdefault(row["client"], [0, 0, 0, 0])
        counts[2*label+int(row["review"])] += 1
        if self.replicates * len(self.groups) > 50_000_000:
            raise StopBatch("bootstrap_work_limit", 5)

    def intervals(self, seed=20261227):
        rng = Random(seed)
        groups = [self.groups[key] for key in sorted(self.groups)]
        scores = dict(precision=[], recall=[], false_positive_rate=[])
        total = len(groups)
        summary = dict(unit="client_ip", clients=total, seed=seed, replicates=self.replicates,
                       method="percentile_95_linear", path="combined")
        if total < 2:
            return dict(summary, status="insufficient_clients")
        for _ in range(self.replicates):
            tn = fp = fn = tp = 0
            for _ in range(total):
                a, b, c, d = rng.choice(groups)
                tn += a
                fp += b
                fn += c
                tp += d
            if tp+fp:
                scores["precision"].append(tp/(tp+fp))
            if tp+fn:
                scores["recall"].append(tp/(tp+fn))
            if fp+tn:
                scores["false_positive_rate"].append(fp/(fp+tn))
        for name, values in scores.items():
            # Withhold bounds if too many resamples have an undefined rate.
            bounds = None
            if len(values) >= 0.95*self.replicates:
                cuts = quantiles(values, n=40, method="inclusive")
                bounds = [cuts[0], cuts[-1]]
            summary[name] = dict(defined=len(values), interval=bounds)
        return summary
