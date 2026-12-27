"""Intrusion Detection - The Lan Wars (Code202)
Run: python train.py cybersecurity_intrusion_data.csv
"""
import sys, json, joblib, numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.inspection import permutation_importance
from sklearn.metrics import (roc_auc_score, precision_recall_curve, classification_report,
                             confusion_matrix, ConfusionMatrixDisplay, average_precision_score)

path = sys.argv[1] if len(sys.argv) > 1 else "cybersecurity_intrusion_data.csv"
# keep_default_na=False: the string "None" in encryption_used is a real category, not NaN
df = pd.read_csv(path, keep_default_na=False).drop(columns="session_id")

def engineer(d):
    d = d.copy()
    d["fail_ratio"] = d.failed_logins / d.login_attempts.clip(lower=1)
    d["time_per_attempt"] = d.session_duration / d.login_attempts.clip(lower=1)
    d["browser_unknown"] = (d.browser_type == "Unknown").astype(int)
    d["no_encryption"] = (d.encryption_used == "None").astype(int)
    d["flag_failed"] = (d.failed_logins >= 3).astype(int)
    d["flag_attempts"] = (d.login_attempts >= 7).astype(int)
    d["flag_ip"] = (d.ip_reputation_score > 0.6).astype(int)
    d["rule_hits"] = d.flag_failed + d.flag_attempts + d.flag_ip
    return d

y = df.pop("attack_detected")
X = pd.get_dummies(engineer(df), columns=["protocol_type", "encryption_used", "browser_type"], dtype=int)
cols = list(X.columns)
Xt, Xv, yt, yv = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

models = {
    "LogReg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
    "RandomForest": RandomForestClassifier(400, min_samples_leaf=3, class_weight="balanced", random_state=42, n_jobs=-1),
    "HistGB": HistGradientBoostingClassifier(learning_rate=0.05, max_iter=300, random_state=42),
}
cv = StratifiedKFold(5, shuffle=True, random_state=42)
print("== 5-fold CV (ROC-AUC / avg precision) ==")
scores = {}
for n, m in models.items():
    auc = cross_val_score(m, Xt, yt, cv=cv, scoring="roc_auc").mean()
    ap = cross_val_score(m, Xt, yt, cv=cv, scoring="average_precision").mean()
    scores[n] = auc; print(f"{n:13s} AUC={auc:.4f}  AP={ap:.4f}")
best = max(scores, key=scores.get); model = models[best].fit(Xt, yt)
print("Best:", best)

# Threshold: maximise recall subject to precision >= 0.95 (a missed attack costs more than a false alarm)
p = model.predict_proba(Xv)[:, 1]
prec, rec, thr = precision_recall_curve(yv, p)
ok = np.where(prec[:-1] >= 0.95)[0]
t = float(thr[ok[np.argmax(rec[ok])]]) if len(ok) else 0.5
pred = (p >= t).astype(int)
print(f"\nHold-out AUC={roc_auc_score(yv,p):.4f}  AP={average_precision_score(yv,p):.4f}  threshold={t:.3f}")
print(classification_report(yv, pred, target_names=["normal", "attack"]))

ConfusionMatrixDisplay(confusion_matrix(yv, pred), display_labels=["normal", "attack"]).plot(cmap="Greens")
plt.title("Confusion matrix"); plt.savefig("confusion.png", dpi=150, bbox_inches="tight"); plt.close()
plt.plot(rec, prec); plt.xlabel("Recall"); plt.ylabel("Precision"); plt.title("Precision-Recall"); plt.grid(alpha=.3)
plt.savefig("pr_curve.png", dpi=150, bbox_inches="tight"); plt.close()

imp = permutation_importance(model, Xv, yv, n_repeats=10, random_state=42, scoring="roc_auc")
imp = pd.Series(imp.importances_mean, index=cols).sort_values().tail(12)
imp.plot.barh(color="seagreen"); plt.title("Permutation importance (top 12)")
plt.savefig("importance.png", dpi=150, bbox_inches="tight"); plt.close()
print("Top features:\n", imp.sort_values(ascending=False).head(8).round(4))

joblib.dump({"model": model, "columns": cols, "threshold": t}, "ids_model.joblib")
print("Saved ids_model.joblib, confusion.png, pr_curve.png, importance.png")
