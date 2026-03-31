import os
import re
import pickle

import numpy as np
import pandas as pd
import streamlit as st

from feature_extract import extract_features

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="centered",
)

st.markdown(
    """
<style>
    .stApp { background-color: #f0f4f8; }
    h1 { color: #0d47a1; text-align: center; }
    .risk-box {
        padding: 18px 24px;
        border-radius: 12px;
        text-align: center;
        font-size: 1.3rem;
        font-weight: bold;
        margin: 1rem 0;
    }
    .risk-phishing   { background:#ffebee; color:#b71c1c; border:2px solid #c62828; }
    .risk-suspicious { background:#fff3e0; color:#e65100; border:2px solid #f57c00; }
    .risk-legit      { background:#e8f5e9; color:#1b5e20; border:2px solid #2e7d32; }
    .stButton > button {
        background-color: #1976d2;
        color: white;
        border-radius: 8px;
        font-weight: bold;
        width: 100%;
        padding: 0.55rem 1rem;
    }
    .stButton > button:hover { background-color: #1565c0; }
</style>
""",
    unsafe_allow_html=True,
)

st.markdown("<h1>🛡️ Phishing URL Detector</h1>", unsafe_allow_html=True)
st.write("Enter a URL to analyse it for phishing indicators using machine learning.")

# ── Model loading (cached across Streamlit reruns) ────────────────────────

FEATURE_ORDER = [
    "having_IP_Address", "URL_Length", "Shortining_Service",
    "having_At_Symbol", "double_slash_redirecting", "Prefix_Suffix",
    "having_Sub_Domain", "SSLfinal_State", "Domain_registeration_length",
    "Favicon", "port", "HTTPS_token", "Request_URL", "URL_of_Anchor",
    "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
    "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe",
    "age_of_domain", "DNSRecord", "web_traffic", "Page_Rank",
    "Google_Index", "Links_pointing_to_page", "Statistical_report",
]

FEATURE_LABELS = {1: "✅ Legit", 0: "⚡ Suspicious", -1: "🚨 Phishing"}


@st.cache_resource
def load_model():
    for path in ("app/models/randomforest.pkl", "models/randomforest.pkl"):
        if os.path.exists(path):
            with open(path, "rb") as f:
                return pickle.load(f)
    return None


model = load_model()
if model is None:
    st.warning(
        "⚠️ Model not found. Place `randomforest.pkl` in `app/models/` "
        "or `models/` and restart the app."
    )
else:
    st.sidebar.success("✅ Random Forest model loaded")
    if hasattr(model, "classes_"):
        st.sidebar.caption(f"Model classes: {list(model.classes_)}")

# ── URL input ─────────────────────────────────────────────────────────────

url_input = st.text_input(
    "Website URL:",
    placeholder="https://www.example.com",
    help="Include http:// or https://. Bare domains such as example.com are also accepted.",
)


def _looks_like_url(raw: str) -> bool:
    raw = raw.strip()
    return bool(re.match(r"^https?://", raw) or re.match(r"^[\w.-]+\.[a-zA-Z]{2,}", raw))


# ── Prediction ────────────────────────────────────────────────────────────

if st.button("🔍 Analyse URL"):
    url_clean = url_input.strip()

    if not url_clean:
        st.error("Please enter a URL.")
    elif not _looks_like_url(url_clean):
        st.error("That doesn't look like a valid URL. Please include a domain name.")
    elif model is None:
        st.info("Model not loaded — cannot make a prediction.")
    else:
        with st.spinner("Extracting features and running model…"):
            feats = extract_features(url_clean)
            X = pd.DataFrame(
                [[feats[k] for k in FEATURE_ORDER]], columns=FEATURE_ORDER
            )
            try:
                probs = model.predict_proba(X)[0]
                classes = list(model.classes_)
                prob_map = dict(zip(classes, probs))
            except Exception as exc:
                st.warning(f"predict_proba failed ({exc}); falling back to hard predict.")
                pred = int(model.predict(X)[0])
                prob_map = {pred: 1.0}

        # ── Interpret class probabilities ──────────────────────────────
        # Model classes: -1 = Phishing, 0 = Suspicious, 1 = Legitimate
        p_phish = float(prob_map.get(-1, prob_map.get("-1", 0.0))) * 100
        p_susp  = float(prob_map.get(0,  prob_map.get("0",  0.0))) * 100
        p_legit = float(prob_map.get(1,  prob_map.get("1",  0.0))) * 100

        # Label based on the dominant class
        dominant = max(prob_map, key=prob_map.get)
        if dominant in (-1, "-1"):
            label, css = "Phishing",   "risk-phishing"
            icon = "⚠️"
        elif dominant in (0, "0"):
            label, css = "Suspicious", "risk-suspicious"
            icon = "⚡"
        else:
            label, css = "Legitimate", "risk-legit"
            icon = "✅"

        st.markdown(
            f"<div class='risk-box {css}'>{icon} &nbsp; {label}</div>",
            unsafe_allow_html=True,
        )

        col1, col2, col3 = st.columns(3)
        col1.metric("🚨 Phishing",   f"{p_phish:.1f}%")
        col2.metric("⚡ Suspicious", f"{p_susp:.1f}%")
        col3.metric("✅ Legitimate", f"{p_legit:.1f}%")

        # Risk bar: 0 % = fully legit, 100 % = fully phishing
        risk_pct = int(p_phish + 0.5 * p_susp)
        st.progress(min(max(risk_pct, 0), 100))
        st.caption(f"Risk score: {risk_pct} / 100")

        # ── Feature breakdown ──────────────────────────────────────────
        with st.expander("Feature breakdown", expanded=False):
            feat_df = pd.DataFrame(
                {
                    "Feature": FEATURE_ORDER,
                    "Value": [feats[k] for k in FEATURE_ORDER],
                    "Signal": [FEATURE_LABELS.get(feats[k], "?") for k in FEATURE_ORDER],
                }
            )
            st.dataframe(feat_df, use_container_width=True, hide_index=True)
