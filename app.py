# Run: pip install streamlit joblib scikit-learn pandas && streamlit run app.py
import joblib, pandas as pd, streamlit as st
art = joblib.load("ids_model.joblib"); model, cols, thr = art["model"], art["columns"], art["threshold"]

def build(r):
    d = pd.DataFrame([r])
    d["fail_ratio"] = d.failed_logins / d.login_attempts.clip(lower=1)
    d["time_per_attempt"] = d.session_duration / d.login_attempts.clip(lower=1)
    d["browser_unknown"] = (d.browser_type == "Unknown").astype(int)
    d["no_encryption"] = (d.encryption_used == "None").astype(int)
    d["flag_failed"] = (d.failed_logins >= 3).astype(int)
    d["flag_attempts"] = (d.login_attempts >= 7).astype(int)
    d["flag_ip"] = (d.ip_reputation_score > 0.6).astype(int)
    d["rule_hits"] = d.flag_failed + d.flag_attempts + d.flag_ip
    for c, vals in {"protocol_type": ["ICMP","TCP","UDP"], "encryption_used": ["AES","DES","None"],
                    "browser_type": ["Chrome","Edge","Firefox","Safari","Unknown"]}.items():
        for v in vals: d[f"{c}_{v}"] = int(d[c].iloc[0] == v)
        d = d.drop(columns=c)
    return d.reindex(columns=cols, fill_value=0)

st.set_page_config(page_title="The Lan Wars IDS", page_icon="🛡️")
st.title("🛡️ Session Intrusion Detector")
st.caption("Team The Lan Wars · Code202")
c1, c2 = st.columns(2)
with c1:
    size = st.slider("Packet size (bytes)", 64, 1500, 500)
    proto = st.selectbox("Protocol", ["TCP","UDP","ICMP"])
    enc = st.selectbox("Encryption", ["AES","DES","None"])
    browser = st.selectbox("Browser", ["Chrome","Firefox","Edge","Safari","Unknown"])
with c2:
    attempts = st.slider("Login attempts", 1, 15, 3)
    failed = st.slider("Failed logins", 0, 6, 1)
    dur = st.number_input("Session duration (s)", 0.0, 10000.0, 800.0)
    ip = st.slider("IP reputation (0 good - 1 bad)", 0.0, 1.0, 0.3)
    odd = st.checkbox("Unusual-time access")

if st.button("Analyse session", type="primary"):
    row = dict(network_packet_size=size, protocol_type=proto, login_attempts=attempts, session_duration=dur,
               encryption_used=enc, ip_reputation_score=ip, failed_logins=failed, browser_type=browser,
               unusual_time_access=int(odd))
    p = float(model.predict_proba(build(row))[0, 1])
    st.progress(min(p, 1.0), text=f"Risk score: {p:.0%}")
    (st.error if p >= thr else st.success)("🚨 ATTACK DETECTED" if p >= thr else "✅ Session looks normal")
    why = [m for ok, m in [(failed >= 3, f"{failed} failed logins (≥3)"), (attempts >= 7, f"{attempts} login attempts (≥7)"),
           (ip > 0.6, f"IP reputation {ip:.2f} (>0.6)"), (browser == "Unknown", "Unknown browser (possible bot)"),
           (enc == "None", "Unencrypted traffic"), (odd, "Unusual access time")] if ok]
    if why: st.write("**Risk factors:**"); [st.write("• " + w) for w in why]
