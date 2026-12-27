"""Shallow decision tree detector. Trained on 70% of the data; the other 30% stays unseen."""
from pathlib import Path

import pandas as pd
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.tree import DecisionTreeClassifier, export_text

DATA = Path(__file__).parent / "data" / "cybersecurity_intrusion_data.csv"
NUMERIC = ["network_packet_size", "login_attempts", "session_duration",
           "ip_reputation_score", "failed_logins", "unusual_time_access"]
CATEGORIES = {"protocol_type": ["ICMP", "TCP", "UDP"],
              "encryption_used": ["AES", "DES", "None"],
              "browser_type": ["Chrome", "Edge", "Firefox", "Safari", "Unknown"]}
FEATURES = NUMERIC + list(CATEGORIES)
LABEL = "attack_detected"


def read_csv(source):
    # keep_default_na=False: otherwise the encryption value "None" is read as a blank
    return pd.read_csv(source, keep_default_na=False, dtype=str)


def clean(df):
    """Return (numeric-typed frame, list of problem text per row; '' means the row is fine)."""
    missing = [c for c in FEATURES if c not in df.columns]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(missing))
    df = df.reset_index(drop=True).copy()
    problems = [[] for _ in range(len(df))]
    for c in NUMERIC:
        df[c] = pd.to_numeric(df[c], errors="coerce")
        bad = df[c].isna() | (df[c] < 0) | (df[c] == float("inf"))
        if c == "ip_reputation_score":
            bad |= df[c] > 1
        for i in df.index[bad]:
            problems[i].append(f"bad value in {c}")
    for c, allowed in CATEGORIES.items():
        for i in df.index[~df[c].isin(allowed)]:
            problems[i].append(f"unrecognised {c}")
    return df, ["; ".join(p) for p in problems]


def encode(df):
    X = df[NUMERIC].astype(float).copy()
    for c, values in CATEGORIES.items():
        for v in values:
            X[f"{c}={v}"] = (df[c] == v).astype(float)
    return X


class Detector:
    def __init__(self, path=DATA):
        df, problems = clean(read_csv(path))
        assert not any(problems), "training data has bad rows"
        y = df[LABEL].astype(int)
        train, test = train_test_split(df.index, test_size=0.3, stratify=y, random_state=42)
        X = encode(df)
        self.columns = list(X.columns)
        # depth is chosen on the training part only: smallest depth within 0.1 point of the best
        cv = {d: cross_val_score(self._tree(d), X.loc[train], y.loc[train], cv=5).mean()
              for d in range(2, 9)}
        self.depth = min(d for d in cv if cv[d] >= max(cv.values()) - 0.001)
        self.tree = self._tree(self.depth).fit(X.loc[train], y.loc[train])
        self.train_ids = set(df.loc[train, "session_id"])
        self.test_rows = read_csv(path).loc[test]
        self.test_metrics = self.metrics(y.loc[test], self.tree.predict(X.loc[test]))

    @staticmethod
    def _tree(depth):
        return DecisionTreeClassifier(max_depth=depth, min_samples_leaf=30, random_state=0)

    @staticmethod
    def metrics(truth, flagged):
        tn, fp, fn, tp = (int(v) for v in confusion_matrix(truth, flagged, labels=[0, 1]).ravel())
        return {"sessions": tn + fp + fn + tp, "caught": tp, "missed": fn,
                "false_alarms": fp, "passed_correctly": tn,
                "precision": tp / (tp + fp) if tp + fp else None,
                "recall": tp / (tp + fn) if tp + fn else None,
                "accuracy": (tp + tn) / (tn + fp + fn + tp)}

    def rules(self):
        return export_text(self.tree, feature_names=self.columns)

    def plain_rules(self):
        """One sentence per branch of the tree that ends in 'attack'."""
        t, out = self.tree.tree_, []

        def walk(node, need):
            if t.children_left[node] == -1:
                if self.tree.classes_[t.value[node][0].argmax()] == 1:
                    parts = []
                    for name, limit in need.items():
                        if "=" in name:
                            col, value = name.split("=")
                            parts.append(f"{col.replace('_', ' ')} is {value}")
                        elif name == "ip_reputation_score":
                            parts.append(f"IP risk score above {limit:.2f}")
                        else:
                            parts.append(f"{int(limit) + 1} or more {name.replace('_', ' ')}")
                    out.append(" and ".join(parts))
                return
            name, limit = self.columns[t.feature[node]], float(t.threshold[node])
            walk(t.children_left[node], need)
            walk(t.children_right[node], {**need, name: max(limit, need.get(name, limit))})

        walk(0, {})
        return out[::-1]

    def _reasons(self, row, path):
        """Explain a flag using the 'greater than' checks the session passed on its way down."""
        t, found = self.tree.tree_, {}
        for node, child in zip(path, path[1:]):
            if child == t.children_right[node]:
                name, limit = self.columns[t.feature[node]], t.threshold[node]
                found[name] = max(limit, found.get(name, limit))
        out = []
        for name, limit in found.items():
            if "=" in name:
                col, value = name.split("=")
                out.append(f"{col.replace('_', ' ')} is {value}")
            elif name == "ip_reputation_score":
                out.append(f"IP risk score {row[name]:.2f} is above {limit:.2f}")
            else:
                out.append(f"{name.replace('_', ' ')} is {row[name]:g} (limit {int(limit)})")
        return "; ".join(out) or "matches an attack pattern"

    def score(self, raw):
        df, problems = clean(raw)
        results = [None] * len(df)
        good = [i for i, p in enumerate(problems) if not p]
        if good:
            X = encode(df.loc[good])
            flags = self.tree.predict(X)
            paths = self.tree.decision_path(X)
            for n, i in enumerate(good):
                if flags[n] == 1:
                    path = paths.indices[paths.indptr[n]:paths.indptr[n + 1]]
                    results[i] = ("FLAGGED", self._reasons(df.loc[i], path))
                else:
                    results[i] = ("PASSED", "no attack pattern found")
        for i, p in enumerate(problems):
            if p:
                results[i] = ("CHECK", p)
        return results
