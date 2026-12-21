
import sys
from pathlib import Path
from incident_timeline import show_incident_timeline
from security_analytics import show_security_analytics
from threat_intelligence import show_threat_intelligence
from security_notifications import show_security_notifications
from incident_response import show_incident_response
from ioc_management import show_ioc_management

import streamlit as st
import pandas as pd
import plotly.express as px
import joblib

from streamlit_autorefresh import st_autorefresh


# =====================================================
# 1. PROJECT PATHS AND CONFIGURATION
# =====================================================

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"

INCIDENT_FILE = DATA_DIR / "incident_history.csv"
LOG_FILE = DATA_DIR / "security_logs.csv"
EVENT_FILE = DATA_DIR / "security_events.csv"

MODEL_FILE = PROJECT_DIR / "models" / "aegis_anomaly_model.pkl"

sys.path.insert(0, str(PROJECT_DIR))
from config.access_control import (
    show_access_control,
    is_authenticated,
    is_admin,
    create_user,
    show_user_management
)


from risk_engine import RiskEngine


# =====================================================
# 2. PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="AEGIS AI Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)
# =====================================================
# ACCESS CONTROL
# =====================================================

show_access_control()

if not is_authenticated():
    st.stop()
    # =====================================================
# USER MANAGEMENT
# =====================================================

show_user_management()

st_autorefresh(
    interval=10000,
    key="aegis_dashboard_refresh"
)


# =====================================================
# 3. CUSTOM STYLING
# =====================================================

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0b1120;
        color: white;
    }

    h1, h2, h3 {
        color: #38bdf8;
    }

    div[data-testid="stMetric"] {
        background-color: #172033;
        padding: 15px;
        border-radius: 10px;
        border: 1px solid #26364f;
    }

    </style>
    """,
    unsafe_allow_html=True
)


# =====================================================
# 4. DATA LOADING FUNCTIONS
# =====================================================

@st.cache_data(ttl=10)
def load_csv(file_path):

    if Path(file_path).exists():
        return pd.read_csv(file_path)

    return pd.DataFrame()


@st.cache_resource
def load_ml_model():

    if MODEL_FILE.exists():
        return joblib.load(MODEL_FILE)

    return None


incident_df = load_csv(str(INCIDENT_FILE))
security_df = load_csv(str(LOG_FILE))


# =====================================================
# 5. DASHBOARD HEADER
# =====================================================

st.title("🛡️ AEGIS AI")
st.subheader("Intelligent Enterprise Security Agent")

st.caption(
    "AI-assisted security monitoring, anomaly detection "
    "and incident management"
)

st.divider()


# =====================================================
# 6. SECURITY OVERVIEW
# =====================================================

st.header("Security Overview")

total_incidents = len(incident_df)

if not incident_df.empty and "status" in incident_df.columns:

    open_incidents = (
        incident_df["status"].astype(str).str.upper() == "OPEN"
    ).sum()

    investigating_incidents = (
        incident_df["status"].astype(str).str.upper()
        == "INVESTIGATING"
    ).sum()

else:
    open_incidents = 0
    investigating_incidents = 0


if not incident_df.empty and "risk_level" in incident_df.columns:

    critical_incidents = (
        incident_df["risk_level"].astype(str).str.upper()
        == "CRITICAL"
    ).sum()

else:
    critical_incidents = 0


col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Incidents", total_incidents)
col2.metric("Open Incidents", int(open_incidents))
col3.metric("Investigating", int(investigating_incidents))
col4.metric("Critical Incidents", int(critical_incidents))


# =====================================================
# 7. THREAT SEVERITY MONITORING
# =====================================================

st.divider()
st.header("Threat Severity Monitoring")

if not incident_df.empty and "risk_level" in incident_df.columns:

    severity_counts = (
        incident_df["risk_level"]
        .astype(str)
        .str.upper()
        .value_counts()
        .reindex(
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
            fill_value=0
        )
        .reset_index()
    )

    severity_counts.columns = ["Risk Level", "Count"]

    fig = px.bar(
        severity_counts,
        x="Risk Level",
        y="Count",
        title="Incident Severity Distribution"
    )

    st.plotly_chart(fig, use_container_width=True)

else:
    st.info("No incident severity data available.")


# =====================================================
# 8. INCIDENT MANAGEMENT
# =====================================================

st.divider()
st.header("Incident Management")

if not incident_df.empty:

    st.dataframe(
        incident_df,
        use_container_width=True
    )

else:
    st.info("No incidents have been recorded yet.")


# =====================================================
# 9. INCIDENT INVESTIGATION
# =====================================================

st.divider()
st.header("Incident Investigation")

if not incident_df.empty and "incident_id" in incident_df.columns:

    incident_ids = incident_df["incident_id"].dropna().astype(str).tolist()

    selected_id = st.selectbox(
        "Select Incident ID",
        incident_ids,
        key="investigation_incident"
    )

    selected_incident = incident_df[
        incident_df["incident_id"].astype(str) == selected_id
    ].iloc[0]

    st.subheader("Incident Details")

    st.write("**Incident ID:**", selected_incident.get("incident_id", "N/A"))
    st.write("**Affected Entity:**", selected_incident.get("entity_id", "N/A"))
    st.write("**Detected At:**", selected_incident.get("detected_at", "N/A"))
    st.write("**Risk Level:**", selected_incident.get("risk_level", "N/A"))
    st.write("**Event Count:**", selected_incident.get("event_count", "N/A"))
    st.write("**Matched Events:**", selected_incident.get("matched_events", "N/A"))
    st.write("**Recommended Action:**", selected_incident.get("recommended_action", "N/A"))
    st.write("**Current Status:**", selected_incident.get("status", "N/A"))

else:
    st.info("No incidents available for investigation.")


# =====================================================
# 10. AI SECURITY ANALYSIS
# =====================================================

st.divider()
st.header("AI Security Analysis")

if not incident_df.empty and "incident_id" in incident_df.columns:

    analysis_id = st.selectbox(
        "Select Incident for AI Analysis",
        incident_df["incident_id"].dropna().astype(str).tolist(),
        key="ai_analysis_incident"
    )

    analysis_incident = incident_df[
        incident_df["incident_id"].astype(str) == analysis_id
    ].iloc[0]

    matched_events = str(
        analysis_incident.get("matched_events", "")
    )

    st.subheader("Detected Security Indicators")

    for event in matched_events.split(","):

        event = event.strip()

        if event:
            st.write("•", event)

    st.subheader("Potential Risks")

    risk_explanations = {
        "failed_login": "Repeated failed login attempts may indicate password guessing.",
        "new_device": "An unfamiliar device may indicate unauthorized access.",
        "unusual_access": "Unusual access patterns require further investigation.",
        "large_data_transfer": "Large outbound transfers may indicate possible data exfiltration."
    }

    for event in matched_events.split(","):

        event = event.strip()

        if event in risk_explanations:
            st.write("- " + risk_explanations[event])

    st.subheader("Suggested Investigation Steps")

    st.write(
        """
        1. Verify the affected user's identity.
        2. Review authentication records.
        3. Check the device and access history.
        4. Examine outbound network activity.
        5. Escalate suspicious findings to an administrator.
        """
    )

    st.caption(
        "These are rule-based investigation suggestions. "
        "Indicators alone do not prove an attack."
    )

else:
    st.info("No incident available for AI analysis.")


# =====================================================
# 11. INCIDENT RISK MONITORING
# =====================================================

st.divider()
st.header("Incident Risk Monitoring")

if (
    not incident_df.empty
    and "risk_level" in incident_df.columns
):

    risk_summary = (
        incident_df["risk_level"]
        .astype(str)
        .str.upper()
        .value_counts()
        .reset_index()
    )

    risk_summary.columns = ["Risk Level", "Incidents"]

    fig = px.pie(
        risk_summary,
        names="Risk Level",
        values="Incidents",
        title="Incident Risk Distribution"
    )

    st.plotly_chart(fig, use_container_width=True)

else:
    st.info("No risk information available.")


# =====================================================
# 12. SECURITY LOG MONITORING
# =====================================================

st.divider()
st.header("Security Log Monitoring")

if not security_df.empty:

    st.metric(
        "Total Security Logs",
        len(security_df)
    )

    if "label" in security_df.columns:

        label_counts = (
            security_df["label"]
            .value_counts()
            .rename(index={
                0: "Normal",
                1: "Suspicious"
            })
            .reset_index()
        )

        label_counts.columns = ["Event Type", "Count"]

        fig = px.pie(
            label_counts,
            names="Event Type",
            values="Count",
            title="Normal vs Suspicious Events"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    st.subheader("Recent Security Logs")

    st.dataframe(
        security_df.tail(20),
        use_container_width=True
    )

else:
    st.info("Security log file is empty or unavailable.")


# =====================================================
# 13. ML THREAT DETECTION AND RISK ENGINE
# =====================================================

st.divider()
st.header("ML Threat Detection and Risk Engine")

model = load_ml_model()

if model is not None and not security_df.empty:

    feature_columns = [
        "failed_logins",
        "connections",
        "unique_destinations",
        "outbound_mb",
        "new_device",
        "unusual_hour"
    ]

    if all(
        column in security_df.columns
        for column in feature_columns
    ):

        try:

            ml_data = security_df.copy()

            features = ml_data[feature_columns].apply(
                pd.to_numeric,
                errors="coerce"
            ).fillna(0)

            predictions = model.predict(features)
            anomaly_scores = model.decision_function(features)

            ml_data["ML_Result"] = [
                "ANOMALY" if prediction == -1 else "NORMAL"
                for prediction in predictions
            ]

            ml_data["Anomaly_Score"] = anomaly_scores

            risk_engine = RiskEngine()

            risk_scores = []
            risk_levels = []
            risk_factors = []
            recommended_actions = []

            for position, row in features.iterrows():

                is_anomaly = predictions[position] == -1

                score, level, reasons, action = (
                    risk_engine.calculate_risk(
                        failed_logins=row["failed_logins"],
                        connections=row["connections"],
                        unique_destinations=row["unique_destinations"],
                        outbound_mb=row["outbound_mb"],
                        new_device=row["new_device"],
                        unusual_hour=row["unusual_hour"],
                        is_anomaly=is_anomaly
                    )
                )

                risk_scores.append(score)
                risk_levels.append(level)
                risk_factors.append(", ".join(reasons))
                recommended_actions.append(action)

            ml_data["Risk_Score"] = risk_scores
            ml_data["Risk_Level"] = risk_levels
            ml_data["Risk_Factors"] = risk_factors
            ml_data["Recommended_Action"] = recommended_actions

            total_analyzed = len(ml_data)

            anomaly_count = (
                ml_data["ML_Result"] == "ANOMALY"
            ).sum()

            normal_count = (
                ml_data["ML_Result"] == "NORMAL"
            ).sum()

            col1, col2, col3 = st.columns(3)

            col1.metric("Analyzed Events", total_analyzed)
            col2.metric("Anomalies", int(anomaly_count))
            col3.metric("Normal Events", int(normal_count))

            st.subheader("Risk Level Distribution")

            risk_counts = (
                ml_data["Risk_Level"]
                .value_counts()
                .reindex(
                    ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    fill_value=0
                )
                .reset_index()
            )

            risk_counts.columns = ["Risk Level", "Count"]

            risk_fig = px.bar(
                risk_counts,
                x="Risk Level",
                y="Count",
                title="ML Risk Engine Results"
            )

            st.plotly_chart(
                risk_fig,
                use_container_width=True
            )

            st.subheader("Detailed ML and Risk Results")

            st.dataframe(
                ml_data,
                use_container_width=True
            )

            st.caption(
                "Risk scores are prototype rule-based scores, "
                "not calibrated probabilities. ML results are "
                "based on synthetic training data."
            )

        except Exception as error:

            st.error(
                f"ML Threat Detection Error: {error}"
            )

    else:

        st.error(
            "Required ML feature columns are missing from security_logs.csv."
        )

else:

    st.warning(
        "ML model or security logs are unavailable."
    )


# =====================================================
# 14. EVENT CORRELATION MONITORING
# =====================================================

st.divider()
st.header("Event Correlation Monitoring")

if EVENT_FILE.exists():

    try:

        correlation_df = pd.read_csv(EVENT_FILE)

        required_columns = [
            "entity_id",
            "event_type",
            "timestamp"
        ]

        if not all(
            column in correlation_df.columns
            for column in required_columns
        ):

            st.error(
                "Required columns are missing from security_events.csv."
            )

        elif correlation_df.empty:

            st.info("No security events available.")

        else:

            correlation_df["timestamp"] = pd.to_datetime(
                correlation_df["timestamp"],
                errors="raise"
            )

            st.subheader("Security Event Records")

            st.dataframe(
                correlation_df,
                use_container_width=True
            )

            from event_correlation import EventCorrelationEngine
            from incident_logger import IncidentLogger

            correlation_engine = EventCorrelationEngine(
                time_window_minutes=30
            )

            incident_logger = IncidentLogger(
                file_path=str(INCIDENT_FILE)
            )

            event_records = correlation_df.to_dict(
                orient="records"
            )

            correlated_incidents = (
                correlation_engine.correlate_events(
                    event_records
                )
            )

            st.subheader("Correlation Results")

            if correlated_incidents:

                st.warning(
                    f"{len(correlated_incidents)} "
                    "possible security incident(s) detected."
                )

                for number, incident in enumerate(
                    correlated_incidents,
                    start=1
                ):

                    with st.expander(
                        f"Incident {number} - "
                        f"{incident['entity_id']} - "
                        f"{incident['risk_level']}",
                        expanded=True
                    ):

                        col1, col2 = st.columns(2)

                        col1.metric(
                            "Affected Entity",
                            incident["entity_id"]
                        )

                        col2.metric(
                            "Risk Level",
                            incident["risk_level"]
                        )

                        st.metric(
                            "Related Events",
                            incident["event_count"]
                        )

                        st.write("**Matched Events:**")

                        for pattern in incident["matched_patterns"]:
                            st.write(f"- {pattern}")

                        st.write(
                            "**Start Time:**",
                            incident["start_time"]
                        )

                        st.write(
                            "**End Time:**",
                            incident["end_time"]
                        )

                # MANUAL INCIDENT SAVING
                if st.button(
                    "Save Detected Incidents",
                    type="primary",
                    key="save_correlated_incidents"
                ):

                    saved_count = 0
                    duplicate_count = 0

                    for incident in correlated_incidents:

                        incident_id = incident_logger.save_incident(
                            incident
                        )

                        if incident_id:
                            saved_count += 1
                        else:
                            duplicate_count += 1

                    st.success(
                        f"Successfully saved: {saved_count} incident(s)."
                    )

                    if duplicate_count:
                        st.info(
                            f"Skipped existing incidents: {duplicate_count}."
                        )

                    st.cache_data.clear()
                    st.rerun()

            else:

                st.success(
                    "No correlated security incidents detected."
                )

    except Exception as error:

        st.error(
            f"Event Correlation Monitoring Error: {error}"
        )

else:

    st.warning(
        "security_events.csv was not found in the data folder."
    )


# =====================================================
# 15. FOOTER
# =====================================================

st.divider()

st.caption(
    "AEGIS AI Prototype | Local synthetic data environment | "
    "Not connected to live enterprise networks"
)
# =====================================================
# 16. INCIDENT TIMELINE
# =====================================================

st.divider()
show_incident_timeline()

# =====================================================
# 17. ADVANCED SECURITY ANALYTICS
# =====================================================

st.divider()
show_security_analytics()
# =====================================================
# 18. THREAT INTELLIGENCE CENTER
# =====================================================

st.divider()
show_threat_intelligence()
# =====================================================
# SECTION 19 - SECURITY EVENT NOTIFICATIONS
# =====================================================

st.divider()
show_security_notifications()
# =====================================================
# SECTION 20 - AUTOMATED INCIDENT RESPONSE
# =====================================================

st.divider()
show_incident_response()
# =====================================================
# SECTION 21 - IOC MANAGEMENT
# =====================================================

st.divider()
show_ioc_management()
