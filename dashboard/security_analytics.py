
import pandas as pd
import plotly.express as px
import streamlit as st
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
INCIDENT_FILE = PROJECT_DIR / "data" / "incident_history.csv"


def show_security_analytics():

    st.header("Advanced Security Analytics")
    st.caption("Incident statistics, threat trends and security reports.")

    if not INCIDENT_FILE.exists():
        st.warning("Incident history file not found.")
        return

    try:
        df = pd.read_csv(INCIDENT_FILE)

        if df.empty:
            st.info("No incident records available.")
            return

        required = ["incident_id", "detected_at", "risk_level", "status"]

        if not all(column in df.columns for column in required):
            st.error("Required incident columns are missing.")
            return

        df["risk_level"] = df["risk_level"].astype(str).str.upper()
        df["status"] = df["status"].astype(str).str.upper()
        df["detected_at"] = pd.to_datetime(
            df["detected_at"], errors="coerce"
        )

        st.subheader("1. Incident Statistics")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Incidents", len(df))
        col2.metric("Critical", int((df["risk_level"] == "CRITICAL").sum()))
        col3.metric("High", int((df["risk_level"] == "HIGH").sum()))
        col4.metric("Open", int((df["status"] == "OPEN").sum()))

        st.divider()

        st.subheader("2. Threat Severity Distribution")

        severity = (
            df["risk_level"]
            .value_counts()
            .reindex(["LOW", "MEDIUM", "HIGH", "CRITICAL"], fill_value=0)
            .rename_axis("Risk Level")
            .reset_index(name="Incidents")
        )

        fig = px.bar(
            severity,
            x="Risk Level",
            y="Incidents",
            title="Incidents by Severity"
        )

        st.plotly_chart(fig, use_container_width=True)

        st.divider()

        st.subheader("3. Threat Detection Trends")

        dated = df.dropna(subset=["detected_at"]).copy()

        if not dated.empty:
            dated["Date"] = dated["detected_at"].dt.date

            trends = (
                dated.groupby("Date")
                .size()
                .reset_index(name="Incidents")
            )

            fig = px.line(
                trends,
                x="Date",
                y="Incidents",
                markers=True,
                title="Incidents Detected Over Time"
            )

            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No valid incident timestamps available.")

        st.divider()

        st.subheader("4. Incident Status Analysis")

        status_counts = (
            df["status"]
            .value_counts()
            .rename_axis("Status")
            .reset_index(name="Incidents")
        )

        fig = px.pie(
            status_counts,
            names="Status",
            values="Incidents",
            title="Incident Status Distribution"
        )

        st.plotly_chart(fig, use_container_width=True)

        st.divider()

        st.subheader("5. Download Security Report")

        report = df.copy()

        csv_data = report.to_csv(index=False).encode("utf-8")

        st.download_button(
            label="Download Incident Report (CSV)",
            data=csv_data,
            file_name="aegis_security_report.csv",
            mime="text/csv"
        )

        st.success("Security analytics generated successfully.")

        st.caption(
            "Analytics are based on recorded incidents in the local "
            "synthetic-data environment."
        )

    except Exception as error:
        st.error(f"Security Analytics Error: {error}")
