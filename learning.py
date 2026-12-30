"""Bounded supervised shadow assessment. No executable model deserialization."""
from hashlib import sha256
import math
from telemetry import obj, Evaluation
from ops import bounded_read, StopBatch

FEATURES = ["log_events","nx_fraction","missing_share","distinct_share","log_nx_sites","other_share"]


def inputs(row):
    n = row["events"]
    return [math.log1p(n), row["nx_fraction"] or 0., row["missing_response"]/n,
            row["distinct_hosts"]/n, math.log1p(row["distinct_nx_sites"]), row["other_response"]/n]


def sigmoid(z):
    return 1/(1+math.exp(-max(-40,min(40,z))))


def descriptor(report):
    return dict(sensor=report["sensor"], psl=report["psl_sha256"], seconds=report["policy"]["seconds"],
                offset=report["policy"]["offset"], idna=report["idna"], features=FEATURES, version=1)


def predict(model, row):
    values = inputs(row)
    components = [w*(x-m)/s for w,x,m,s in zip(model["weights"],values,model["mean"],model["scale"])]
    score = sigmoid(sum(components)+model["bias"])
    return {"score":round(score,8),"largest_absolute_term":FEATURES[max(range(len(components)),
            key=lambda i:abs(components[i]))],"above_threshold":score>=0.5}


def load(path, report, expected):
    raw = bounded_read(path,65536)
    digest = sha256(raw).hexdigest()
    if digest != expected:
        raise StopBatch("model_pin_mismatch",3)
    model = obj(raw.decode())
    if model.get("schema") != descriptor(report) or model.get("kind") != "logistic_shadow":
        raise StopBatch("incompatible_model",3)
    for key in ("weights","mean","scale","bias"):
        values = [model.get(key)] if key == "bias" else model.get(key)
        if not isinstance(values,list) or len(values) != (1 if key=="bias" else len(FEATURES)):
            raise StopBatch("invalid_model_shape",2)
        for x in values:
            if type(x) not in (int,float) or not -1e4 <= x <= 1e4 or (key=="scale" and x<1e-6):
                raise StopBatch("invalid_model_number",2)
    report["shadow_model_sha256"] = digest
    return model


class Trainer:
    def __init__(self, split):
        self.split = split
        self.train, self.holdout = [], []
        self.early, self.late = set(),set()

    def add(self,row,label):
        if len(self.train)+len(self.holdout)>=100000:
            raise StopBatch("training_window_limit",5)
        if row["end"]<=self.split:
            self.early.add(row["client"])
            self.train.append((inputs(row),label))
        elif row["start"]>=self.split:
            self.late.add(row["client"])
            self.holdout.append((row,label))
        else:
            raise StopBatch("unaligned_split",2)

    def fit(self,report):
        if self.early & self.late:
            raise StopBatch("overlapping_train_test_clients",3)
        for data, clients in ((self.train,self.early),(self.holdout,self.late)):
            positives = sum(y for _,y in data)
            if min(positives,len(data)-positives,len(clients))<10:
                raise StopBatch("insufficient_training_or_holdout_support",3)
        n = len(self.train)
        means = [sum(col)/n for col in zip(*(x for x,_ in self.train))]
        scales = [max(1e-6,math.sqrt(sum((x[i]-m)**2 for x,y in self.train)/n))
                  for i,m in enumerate(means)]
        design = [([1.]+[(v-m)/s for v,m,s in zip(x,means,scales)],y) for x,y in self.train]
        weights = [0.]*(len(FEATURES)+1)
        for _ in range(100):
            grad = [0.]*len(weights)
            for x,y in design:
                delta = sigmoid(sum(a*b for a,b in zip(x,weights)))-y
                for j,value in enumerate(x):
                    grad[j] += value*delta
            for j in range(len(weights)):
                weights[j] -= 0.2*(grad[j]/n + (0.01*weights[j] if j else 0.))
        model = dict(kind="logistic_shadow",schema=descriptor(report),mean=means,scale=scales,
                     weights=weights[1:],bias=weights[0],train_windows=n,split=self.split,
                     train_clients=len(self.early),holdout_clients=len(self.late),
                     data_sha256=report["input"]["sha256"],truth_sha256=report["truth"]["sha256"])
        # Baseline decisions depend on this policy, unlike the fitted coefficients.
        model["baseline_policy"] = {
            **report["policy"],
            "watch_sha256": report.get("watch", {}).get("sha256", "disabled"),
            "config_sha256": report.get("config_sha256"),
            "version": report["version"],
        }
        baseline,shadow = Evaluation(),Evaluation()
        for r,y in self.holdout:
            baseline.add(r,y)
            shadow.add(dict(r,review=predict(model,r)["above_threshold"]),y)
        model["holdout"] = dict(windows=len(self.holdout),baseline=baseline.metrics()["combined"],
                                logistic=shadow.metrics()["combined"],threshold=0.5)
        return model
