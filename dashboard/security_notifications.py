import pandas as pd
import streamlit as st
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
INCIDENT_FILE = PROJECT_DIR / "data" / "incident_history.csv"


def show_security_notifications():

    st.header("🔔 Security Event Notifications")

    if not INCIDENT_FILE.exists():
        st.info("No incident history available yet.")
        return

    try:
        df = pd.read_csv(INCIDENT_FILE)
    except Exception as error:
        st.error(f"Unable to load notifications: {error}")
        return

    if df.empty:
        st.info("No security notifications available.")
        return

    required_columns = [
        "incident_id",
        "detected_at",
        "entity_id",
        "risk_level",
        "status"
    ]

    missing = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing:
        st.error(f"Missing columns: {', '.join(missing)}")
        return

    df["risk_level"] = (
        df["risk_level"].astype(str).str.upper()
    )

    critical = df[df["risk_level"] == "CRITICAL"]
    high = df[df["risk_level"] == "HIGH"]

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Incidents", len(df))
    col2.metric("Critical Alerts", len(critical))
    col3.metric("High Risk Alerts", len(high))

    st.subheader("Recent Security Alerts")

    recent = df.copy()

    recent["detected_at"] = pd.to_datetime(
        recent["detected_at"],
        errors="coerce"
    )

    recent = recent.sort_values(
        "detected_at",
        ascending=False
    ).head(20)

    for _, incident in recent.iterrows():

        level = incident["risk_level"]

        if level == "CRITICAL":
            st.error(
                f"🚨 CRITICAL INCIDENT: "
                f"{incident['incident_id']} | "
                f"Entity: {incident['entity_id']}"
            )

        elif level == "HIGH":
            st.warning(
                f"⚠️ HIGH RISK INCIDENT: "
                f"{incident['incident_id']} | "
                f"Entity: {incident['entity_id']}"
            )

        else:
            st.info(
                f"ℹ️ {level} INCIDENT: "
                f"{incident['incident_id']} | "
                f"Entity: {incident['entity_id']}"
            )

        st.caption(
            f"Detected: {incident['detected_at']} | "
            f"Status: {incident['status']}"
        )

    if st.button("Refresh Notifications"):
        st.rerun()