
import pandas as pd
import streamlit as st
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
INCIDENT_FILE = PROJECT_DIR / "data" / "incident_history.csv"


def show_incident_timeline():

    st.subheader("Incident Timeline")
    st.write("Chronological history of detected security incidents.")

    if not INCIDENT_FILE.exists():
        st.warning("Incident history file not found.")
        return

    try:
        df = pd.read_csv(INCIDENT_FILE)

        required_columns = [
            "incident_id",
            "detected_at",
            "entity_id",
            "event_count",
            "matched_events",
            "risk_level",
            "recommended_action",
            "status"
        ]

        missing = [
            column for column in required_columns
            if column not in df.columns
        ]

        if missing:
            st.error(f"Missing columns: {missing}")
            return

        if df.empty:
            st.info("No incidents available yet.")
            return

        df["detected_at"] = pd.to_datetime(
            df["detected_at"], errors="coerce"
        )

        df = df.dropna(subset=["detected_at"])
        df = df.sort_values("detected_at", ascending=False)

        st.metric("Total Recorded Incidents", len(df))

        st.markdown("#### Filter by Incident Status")

        statuses = ["All"] + sorted(
            df["status"].dropna().unique().tolist()
        )

        selected_status = st.selectbox(
            "Select status",
            statuses,
            key="timeline_status"
        )

        if selected_status != "All":
            df = df[df["status"] == selected_status]

        st.markdown("#### Investigation History")

        for _, incident in df.iterrows():

            with st.expander(
                f"{incident['incident_id']} | "
                f"{incident['risk_level']} | "
                f"{incident['status']}"
            ):
                st.write("**Detected at:**",
                         incident["detected_at"])
                st.write("**Entity:**",
                         incident["entity_id"])
                st.write("**Event count:**",
                         incident["event_count"])
                st.write("**Matched events:**",
                         incident["matched_events"])
                st.write("**Recommended action:**",
                         incident["recommended_action"])
                st.write("**Current status:**",
                         incident["status"])

    except Exception as error:
        st.error(f"Unable to load incident timeline: {error}")
