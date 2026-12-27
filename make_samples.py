"""Creates the files to upload during testing and the demo."""
from pathlib import Path
import pandas as pd
from model import Detector, LABEL

out = Path(__file__).parent / "samples"
d = Detector()
d.test_rows.to_csv(out / "1_unseen_with_answers.csv", index=False)
d.test_rows.drop(columns=LABEL).to_csv(out / "2_unseen_without_answers.csv", index=False)
cols = list(d.test_rows.columns.drop(LABEL))
pd.DataFrame([
    ["DEMO_normal", 500, "TCP", 2, 600, "AES", 0.20, 0, "Chrome", 0],
    ["DEMO_password_guessing", 500, "TCP", 5, 600, "AES", 0.20, 4, "Chrome", 0],
    ["DEMO_many_attempts", 500, "TCP", 9, 600, "AES", 0.20, 1, "Chrome", 0],
    ["DEMO_risky_ip", 500, "TCP", 2, 600, "AES", 0.85, 0, "Chrome", 0],
    ["DEMO_bot_browser", 500, "TCP", 5, 600, "None", 0.20, 1, "Unknown", 0],
    ["DEMO_slow_attacker", 500, "TCP", 3, 600, "AES", 0.20, 2, "Chrome", 1],
    ["DEMO_bad_data", 500, "TCP", "abc", 600, "AES", 0.20, 0, "Chrome", 0],
], columns=cols).to_csv(out / "3_demo_cases.csv", index=False)
print(d.depth, d.test_metrics)
print(d.rules())
