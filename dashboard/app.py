import sys
import importlib
from pathlib import Path

import streamlit as st
import pandas as pd
import plotly.express as px
import joblib

# =====================================================
# PROJECT PATHS
# =====================================================

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "data"
MODEL_FILE = PROJECT_DIR / "models" / "aegis_anomaly_model.pkl"

LIVE_LOG_FILE = DATA_DIR / "live_security_logs.csv"
SECURITY_LOG_FILE = DATA_DIR / "security_logs.csv"
INCIDENT_FILE = DATA_DIR / "incident_history.csv"
EVENT_FILE = DATA_DIR / "security_events.csv"
AUDIT_FILE = DATA_DIR / "incident_audit.csv"

sys.path.insert(0, str(PROJECT_DIR))

# =====================================================
# PAGE CONFIG
# =====================================================

st.set_page_config(
    page_title="AEGIS AI | Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# =====================================================
# ROYAL BLACK & GOLD THEME
# =====================================================

st.markdown("""
<style>
.stApp {
    background-color: #050505;
    color: #F5F5F5;
}

[data-testid="stHeader"] {
    background-color: #050505;
}

[data-testid="stSidebar"] {
    background-color: #090909;
    border-right: 1px solid #55451C;
}

[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2 {
    color: #D4AF37 !important;
}

h1, h2, h3, h4 {
    color: #D4AF37 !important;
}

[data-testid="stSidebar"] [role="radiogroup"] {
    gap: 7px;
}

[data-testid="stSidebar"] [role="radio"] {
    background-color: transparent !important;
    color: #C8C8C8 !important;
    border: 1px solid transparent !important;
    border-radius: 9px !important;
    padding: 10px 12px !important;
    transition: all 0.2s ease;
}

[data-testid="stSidebar"] [role="radio"]:hover {
    background-color: #211B0D !important;
    color: #F5D76E !important;
    border-color: #806A28 !important;
}

[data-testid="stSidebar"] [role="radio"][aria-checked="true"] {
    background-color: #30250B !important;
    color: #F5D76E !important;
    border: 1px solid #D4AF37 !important;
    font-weight: 700 !important;
}

div[data-testid="stMetric"] {
    background: linear-gradient(145deg, #191919, #0B0B0B);
    border: 1px solid #55451C;
    border-radius: 12px;
    padding: 18px;
}

div[data-testid="stMetricValue"] {
    color: #D4AF37 !important;
}

div[data-testid="stMetricLabel"] {
    color: #AAAAAA !important;
}

.metric-card {
    background: linear-gradient(145deg, #191919, #0B0B0B);
    border: 1px solid #806A28;
    padding: 20px;
    border-radius: 12px;
    min-height: 120px;
}

.metric-title {
    color: #AAAAAA;
    font-size: 14px;
}

.metric-value {
    color: #D4AF37;
    font-size: 30px;
    font-weight: 700;
}

.stButton button {
    background-color: #D4AF37;
    color: #050505;
    border: 1px solid #D4AF37;
    border-radius: 8px;
    font-weight: 700;
}

.stButton button:hover {
    background-color: #F5D76E;
    color: #050505;
    border-color: #F5D76E;
}

.stTextInput input,
.stNumberInput input,
.stTextArea textarea {
    background-color: #151515;
    color: #F5F5F5;
    border: 1px solid #55451C;
}

[data-testid="stDataFrame"] {
    border: 1px solid #55451C;
    border-radius: 10px;
}

p, label {
    color: #E5E5E5;
}

.small-muted {
    color: #999999;
    font-size: 13px;
}

.status-online {
    color: #D4AF37;
    font-weight: bold;
}

hr {
    border-color: #55451C;
}

[data-baseweb="select"] > div {
    background-color: #151515;
    border-color: #55451C;
}

[data-testid="stExpander"] {
    background-color: #111111;
    border: 1px solid #55451C;
    border-radius: 10px;
}
</style>
""", unsafe_allow_html=True)

# =====================================================
# AUTO REFRESH
# =====================================================

try:
    from streamlit_autorefresh import st_autorefresh
    st_autorefresh(interval=10000, key="aegis_dashboard_refresh")
except ImportError:
    pass

# =====================================================
# ACCESS CONTROL
# =====================================================

try:
    from config.access_control import (
        show_access_control,
        is_authenticated,
        is_admin,
        show_user_management
    )
except Exception as error:
    st.error("Access control module could not be loaded.")
    st.exception(error)
    st.stop()

show_access_control()

if not is_authenticated():
    st.info("Please log in to access AEGIS AI.")
    st.stop()

try:
    admin_user = bool(is_admin())
except Exception:
    admin_user = False

# =====================================================
# HELPER FUNCTIONS
# =====================================================

def load_csv(path):
    try:
        if path.exists():
            return pd.read_csv(path)
    except Exception as error:
        st.warning(f"Unable to read {path.name}: {error}")

    return pd.DataFrame()


def metric_card(title, value, description=""):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">{title}</div>
            <div class="metric-value">{value}</div>
            <div class="small-muted">{description}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


def show_table(data, message="No records available."):
    if data is None or data.empty:
        st.info(message)
    else:
        st.dataframe(
            data,
            use_container_width="stretch",
            hide_index=True
        )


def show_module(module_name, function_name):
    try:
        module = importlib.import_module(module_name)
        function = getattr(module, function_name)
        function()

    except Exception as error:
        st.error(f"Unable to load {function_name}.")
        st.exception(error)


def styled_chart(fig):
    fig.update_layout(
        paper_bgcolor="#101010",
        plot_bgcolor="#101010",
        font_color="#F5F5F5",
        title_font_color="#D4AF37",
        margin=dict(l=20, r=20, t=55, b=20)
    )

    return fig


def get_ml_results(data):

    required_columns = [
        "failed_logins",
        "connections",
        "unique_destinations",
        "outbound_mb",
        "new_device",
        "unusual_hour"
    ]

    if data.empty:
        return pd.DataFrame()

    if not all(col in data.columns for col in required_columns):
        return pd.DataFrame()

    if not MODEL_FILE.exists():
        return pd.DataFrame()

    model = joblib.load(MODEL_FILE)

    features = data[required_columns].apply(
        pd.to_numeric,
        errors="coerce"
    ).fillna(0)

    predictions = model.predict(features)

    results = data.copy()

    results["ML_Result"] = [
        "SUSPICIOUS" if value == -1 else "NORMAL"
        for value in predictions
    ]

    return results


def get_risk_results(data):

    if data.empty:
        return pd.DataFrame()

    required_columns = [
        "failed_logins",
        "connections",
        "unique_destinations",
        "outbound_mb",
        "new_device",
        "unusual_hour"
    ]

    if not all(col in data.columns for col in required_columns):
        return pd.DataFrame()

    try:
        from risk_engine import RiskEngine

        engine = RiskEngine()
        rows = []

        for index, row in data.iterrows():

            def number(column):
                value = pd.to_numeric(
                    row[column],
                    errors="coerce"
                )

                return 0 if pd.isna(value) else value

            score, level, reasons, action = engine.calculate_risk(
                failed_logins=int(number("failed_logins")),
                connections=int(number("connections")),
                unique_destinations=int(number("unique_destinations")),
                outbound_mb=float(number("outbound_mb")),
                new_device=int(number("new_device")),
                unusual_hour=int(number("unusual_hour")),
                is_anomaly=(
                    str(row.get("ML_Result", "NORMAL")).upper()
                    == "SUSPICIOUS"
                )
            )

            rows.append({
                "Log Row": index + 1,
                "Risk Score": score,
                "Risk Level": level,
                "Reasons": "; ".join(reasons),
                "Recommended Action": action
            })

        return pd.DataFrame(rows)

    except Exception as error:
        st.warning(
            f"Risk assessment could not be completed: {error}"
        )

        return pd.DataFrame()


# =====================================================
# HEADER
# =====================================================

st.markdown("# 🛡️ AEGIS AI")

st.markdown(
    "### Intelligent Enterprise Security Operations Center"
)

st.caption(
    "AI-powered threat detection | Incident monitoring | Security intelligence"
)

st.divider()

# =====================================================
# SIDEBAR
# =====================================================

st.sidebar.markdown("# 🛡️ AEGIS AI")
st.sidebar.caption("SECURITY OPERATIONS CENTER")
st.sidebar.divider()

pages = [
    "Security Overview",
    "Threat Severity Monitoring",
    "Incident Management",
    "Incident Investigation",
    "AI Security Analysis",
    "Incident Risk Monitoring",
    "Security Log Monitoring",
    "ML Threat Detection",
    "Event Correlation Monitoring",
    "Incident Timeline",
    "Advanced Security Analytics",
    "Threat Intelligence Center",
    "Security Notifications",
    "Automated Incident Response",
    "IOC Management",
    "Live SOC Monitoring"
]

if admin_user:
    pages.append("User Management")

selected_page = st.sidebar.radio(
    "NAVIGATION",
    pages
)

st.sidebar.divider()

st.sidebar.markdown(
    '<p class="status-online">● SYSTEM ACTIVE</p>',
    unsafe_allow_html=True
)

st.sidebar.caption("AEGIS AI Prototype")
st.sidebar.caption("Local synthetic data environment")

# =====================================================
# LOAD DATA
# =====================================================

incidents = load_csv(INCIDENT_FILE)

logs = load_csv(LIVE_LOG_FILE)

if logs.empty:
    logs = load_csv(SECURITY_LOG_FILE)

events = load_csv(EVENT_FILE)
audit = load_csv(AUDIT_FILE)
# =====================================================
# SECURITY OVERVIEW
# =====================================================

if selected_page == "Security Overview":

    st.header("Security Overview")
    st.caption("Centralized AI-assisted security monitoring dashboard.")

    total_logs = len(logs)
    total_incidents = len(incidents)

    critical = high = medium = low = 0
    open_incidents = investigating = resolved = 0

    if not incidents.empty:

        if "risk_level" in incidents.columns:
            severity = incidents["risk_level"].astype(str).str.upper()

            critical = int((severity == "CRITICAL").sum())
            high = int((severity == "HIGH").sum())
            medium = int((severity == "MEDIUM").sum())
            low = int((severity == "LOW").sum())

        if "status" in incidents.columns:
            status = incidents["status"].astype(str).str.upper()

            open_incidents = int((status == "OPEN").sum())
            investigating = int((status == "INVESTIGATING").sum())
            resolved = int((status == "RESOLVED").sum())

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        metric_card("Security Logs", total_logs)

    with c2:
        metric_card("Total Incidents", total_incidents)

    with c3:
        metric_card("Critical Incidents", critical)

    with c4:
        metric_card("Open + Investigating", open_incidents + investigating)

    st.divider()
    st.subheader("AI Detection Intelligence")

    ml_results = pd.DataFrame()
    risk_results = pd.DataFrame()

    if MODEL_FILE.exists() and not logs.empty:

        try:
            ml_results = get_ml_results(logs)

            if not ml_results.empty:

                suspicious_count = int(
                    (ml_results["ML_Result"] == "SUSPICIOUS").sum()
                )

                normal_count = int(
                    (ml_results["ML_Result"] == "NORMAL").sum()
                )

                risk_results = get_risk_results(ml_results)

                m1, m2, m3 = st.columns(3)

                with m1:
                    metric_card("ML Anomalies", suspicious_count)

                with m2:
                    metric_card("Normal Events", normal_count)

                with m3:
                    metric_card("Risk Assessments", len(risk_results))

                st.success(
                    "Isolation Forest model loaded and analysed the available logs."
                )

            else:
                st.warning(
                    "Required ML feature columns are missing from the current log file."
                )

        except Exception as error:
            st.error("AI detection could not be completed.")
            st.exception(error)

    else:
        st.warning("ML model or security log data is not available.")

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Threat Severity Distribution")

        if not incidents.empty and "risk_level" in incidents.columns:

            chart_data = (
                incidents["risk_level"]
                .astype(str)
                .str.upper()
                .value_counts()
                .reset_index()
            )

            chart_data.columns = ["Severity", "Count"]

            fig = px.pie(
                chart_data,
                names="Severity",
                values="Count",
                hole=0.55,
                color="Severity",
                color_discrete_map={
                    "CRITICAL": "#D62828",
                    "HIGH": "#E76F00",
                    "MEDIUM": "#D4AF37",
                    "LOW": "#3B9B69"
                }
            )

            st.plotly_chart(
                styled_chart(fig),
                width="stretch"
            )

        else:
            st.info("No severity data available.")

    with right:
        st.subheader("Incident Status")

        if not incidents.empty and "status" in incidents.columns:

            chart_data = (
                incidents["status"]
                .astype(str)
                .value_counts()
                .reset_index()
            )

            chart_data.columns = ["Status", "Count"]

            fig = px.bar(
                chart_data,
                x="Status",
                y="Count",
                color_discrete_sequence=["#D4AF37"]
            )

            st.plotly_chart(
                styled_chart(fig),
                width="stretch"
            )

        else:
            st.info("No status data available.")

    st.subheader("Incident Workflow")

    w1, w2, w3 = st.columns(3)

    w1.metric("OPEN", open_incidents)
    w2.metric("INVESTIGATING", investigating)
    w3.metric("RESOLVED", resolved)

    st.divider()
    st.subheader("Recent Incidents")

    show_table(incidents.tail(10).iloc[::-1])

    if not risk_results.empty:

        st.divider()
        st.subheader("Latest AI Risk Assessments")

        show_table(risk_results.tail(20).iloc[::-1])

    st.caption(
        "AEGIS AI Prototype | Local synthetic security data | "
        "Not connected to live enterprise networks"
    )


# =====================================================
# THREAT SEVERITY MONITORING
# =====================================================

elif selected_page == "Threat Severity Monitoring":

    st.header("Threat Severity Monitoring")

    if incidents.empty:
        st.info("No security incidents available.")
    elif "risk_level" in incidents.columns:

        severity = incidents["risk_level"].astype(str).str.upper()

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("CRITICAL", int((severity == "CRITICAL").sum()))
        c2.metric("HIGH", int((severity == "HIGH").sum()))
        c3.metric("MEDIUM", int((severity == "MEDIUM").sum()))
        c4.metric("LOW", int((severity == "LOW").sum()))

        chart_data = severity.value_counts().reset_index()
        chart_data.columns = ["Severity", "Count"]

        fig = px.bar(
            chart_data,
            x="Severity",
            y="Count",
            color="Severity",
            color_discrete_map={
                "CRITICAL": "#D62828",
                "HIGH": "#E76F00",
                "MEDIUM": "#D4AF37",
                "LOW": "#3B9B69"
            }
        )

        st.plotly_chart(
            styled_chart(fig),
            width="stretch"
        )

        st.subheader("Incident Records")
        show_table(incidents)

    else:
        st.warning("Risk level information is not available.")


# =====================================================
# INCIDENT MANAGEMENT
# =====================================================

elif selected_page == "Incident Management":

    st.header("Incident Management")

    if incidents.empty:
        st.info("No incidents have been recorded yet.")

    else:
        st.subheader("All Security Incidents")

        show_table(incidents.tail(100).iloc[::-1])

        if "incident_id" in incidents.columns:

            st.divider()
            st.subheader("Search Incident")

            incident_id = st.text_input(
                "Enter Incident ID",
                key="incident_search"
            )

            if incident_id:

                matched = incidents[
                    incidents["incident_id"]
                    .astype(str)
                    .str.contains(
                        incident_id,
                        case=False,
                        na=False
                    )
                ]

                if not matched.empty:
                    st.success("Incident found.")
                    show_table(matched)
                else:
                    st.warning("No matching incident found.")


# =====================================================
# INCIDENT INVESTIGATION
# =====================================================

elif selected_page == "Incident Investigation":

    st.header("Incident Investigation")

    if incidents.empty:
        st.info("No incidents available for investigation.")

    elif "incident_id" in incidents.columns:

        incident_ids = incidents["incident_id"].astype(str).tolist()

        selected_incident = st.selectbox(
            "Select an incident",
            incident_ids
        )

        incident_details = incidents[
            incidents["incident_id"].astype(str) == selected_incident
        ]

        st.subheader("Incident Details")
        show_table(incident_details)

        st.divider()
        st.subheader("Investigation Audit History")

        if not audit.empty:

            if "incident_id" in audit.columns:

                incident_audit = audit[
                    audit["incident_id"].astype(str) == selected_incident
                ]

                if not incident_audit.empty:
                    show_table(incident_audit)
                else:
                    st.info("No audit history found for this incident.")

            else:
                show_table(audit.tail(50))

        else:
            st.info("No investigation audit records available.")


# =====================================================
# AI SECURITY ANALYSIS
# =====================================================

elif selected_page == "AI Security Analysis":

    st.header("AI Security Analysis")

    st.write(
        "AEGIS.AI uses machine learning to identify unusual security activity "
        "from the available security log dataset."
    )

    if MODEL_FILE.exists():

        st.success("Isolation Forest anomaly detection model is available.")

        st.write("**Model:** Isolation Forest")
        st.write("**Purpose:** Detect unusual security activity")
        st.write("**Input:** Security event features")

        if not logs.empty:

            ml_results = get_ml_results(logs)

            if not ml_results.empty:

                suspicious = int(
                    (ml_results["ML_Result"] == "SUSPICIOUS").sum()
                )

                normal = int(
                    (ml_results["ML_Result"] == "NORMAL").sum()
                )

                c1, c2 = st.columns(2)

                c1.metric("Suspicious Events", suspicious)
                c2.metric("Normal Events", normal)

                st.subheader("AI Analysis Results")
                show_table(ml_results.tail(50).iloc[::-1])

            else:
                st.warning("Unable to analyse the current log columns.")

        else:
            st.info("No security logs available.")

    else:
        st.warning("Machine learning model file was not found.")


# =====================================================
# INCIDENT RISK MONITORING
# =====================================================

elif selected_page == "Incident Risk Monitoring":

    st.header("Incident Risk Monitoring")

    if not incidents.empty:

        st.subheader("Recorded Incident Risks")

        if "risk_level" in incidents.columns:

            severity = incidents["risk_level"].astype(str).str.upper()

            c1, c2, c3, c4 = st.columns(4)

            c1.metric("CRITICAL", int((severity == "CRITICAL").sum()))
            c2.metric("HIGH", int((severity == "HIGH").sum()))
            c3.metric("MEDIUM", int((severity == "MEDIUM").sum()))
            c4.metric("LOW", int((severity == "LOW").sum()))

        show_table(incidents.tail(50).iloc[::-1])

    else:
        st.info("No recorded incident risks available.")

    st.divider()
    st.subheader("AI-Based Risk Assessment")

    if not logs.empty:

        risk_results = get_risk_results(get_ml_results(logs))

        if not risk_results.empty:

            show_table(risk_results.tail(50).iloc[::-1])

            fig = px.bar(
                risk_results.tail(30),
                x="Log Row",
                y="Risk Score",
                color="Risk Level",
                color_discrete_map={
                    "CRITICAL": "#D62828",
                    "HIGH": "#E76F00",
                    "MEDIUM": "#D4AF37",
                    "LOW": "#3B9B69"
                }
            )

            st.plotly_chart(
                styled_chart(fig),
                width="stretch"
            )

        else:
            st.info("AI risk assessment results are not available.")

    else:
        st.info("No security logs available for risk assessment.")


# =====================================================
# SECURITY LOG MONITORING
# =====================================================

elif selected_page == "Security Log Monitoring":

    st.header("Security Log Monitoring")

    if logs.empty:

        st.warning("No security logs available.")

    else:

        c1, c2 = st.columns(2)

        c1.metric("Total Security Logs", len(logs))
        c2.metric("Total Features", len(logs.columns))

        st.subheader("Latest Security Events")

        show_table(logs.tail(100).iloc[::-1])

        st.divider()
        st.subheader("Dataset Information")

        st.write("**Rows:**", logs.shape[0])
        st.write("**Columns:**", logs.shape[1])

        st.write("**Available Features:**")

        st.write(", ".join(map(str, logs.columns.tolist())))


# =====================================================
# ML THREAT DETECTION
# =====================================================

elif selected_page == "ML Threat Detection":

    st.header("ML Threat Detection")

    if not MODEL_FILE.exists():

        st.error("Isolation Forest model file not found.")

    elif logs.empty:

        st.warning("No security logs available for analysis.")

    else:

        try:

            ml_results = get_ml_results(logs)

            if ml_results.empty:

                st.warning("Required machine learning features are missing.")

            else:

                suspicious = int(
                    (ml_results["ML_Result"] == "SUSPICIOUS").sum()
                )

                normal = int(
                    (ml_results["ML_Result"] == "NORMAL").sum()
                )

                c1, c2, c3 = st.columns(3)

                c1.metric("Total Analysed", len(ml_results))
                c2.metric("Suspicious Events", suspicious)
                c3.metric("Normal Events", normal)

                st.success("Machine learning analysis completed.")

                st.subheader("Detection Results")

                show_table(ml_results.tail(100).iloc[::-1])

                chart_data = pd.DataFrame({
                    "Detection": ["Suspicious", "Normal"],
                    "Count": [suspicious, normal]
                })

                fig = px.pie(
                    chart_data,
                    names="Detection",
                    values="Count",
                    hole=0.55,
                    color="Detection",
                    color_discrete_map={
                        "Suspicious": "#D62828",
                        "Normal": "#D4AF37"
                    }
                )

                st.plotly_chart(
                    styled_chart(fig),
                    width="stretch"
                )

        except Exception as error:

            st.error("Machine learning detection failed.")
            st.exception(error)


# =====================================================
# EVENT CORRELATION MONITORING
# =====================================================

elif selected_page == "Event Correlation Monitoring":

    st.header("Event Correlation Monitoring")

    st.write(
        "This module displays security events used by the event correlation "
        "engine to identify related suspicious activities."
    )

    if not events.empty:

        st.subheader("Security Events")

        st.metric("Total Events", len(events))

        show_table(events.tail(100).iloc[::-1])

    else:

        st.info("No security events available.")

    st.divider()
    st.subheader("Correlated Security Incidents")

    if not incidents.empty:

        show_table(incidents.tail(50).iloc[::-1])

    else:

        st.info("No correlated incidents have been recorded.")
        # =====================================================
# INCIDENT TIMELINE
# =====================================================

elif selected_page == "Incident Timeline":

    st.header("Incident Timeline")

    show_module(
        "incident_timeline",
        "show_incident_timeline"
    )


# =====================================================
# ADVANCED SECURITY ANALYTICS
# =====================================================

elif selected_page == "Advanced Security Analytics":

    st.header("Advanced Security Analytics")

    show_module(
        "security_analytics",
        "show_security_analytics"
    )


# =====================================================
# THREAT INTELLIGENCE CENTER
# =====================================================

elif selected_page == "Threat Intelligence Center":

    st.header("Threat Intelligence Center")

    show_module(
        "threat_intelligence",
        "show_threat_intelligence"
    )


# =====================================================
# SECURITY NOTIFICATIONS
# =====================================================

elif selected_page == "Security Notifications":

    st.header("Security Notifications")

    show_module(
        "security_notifications",
        "show_security_notifications"
    )


# =====================================================
# AUTOMATED INCIDENT RESPONSE
# =====================================================

elif selected_page == "Automated Incident Response":

    st.header("Automated Incident Response")

    show_module(
        "dashboard.incident_response",
        "show_incident_response"
    )


# =====================================================
# IOC MANAGEMENT
# =====================================================

elif selected_page == "IOC Management":

    st.header("IOC Management")

    show_module(
        "ioc_management",
        "show_ioc_management"
    )


# =====================================================
# LIVE SOC MONITORING
# =====================================================

elif selected_page == "Live SOC Monitoring":

    st.header("Live SOC Monitoring")

    live_logs = load_csv(LIVE_LOG_FILE)

    if live_logs.empty:

        st.warning(
            "No live security events are currently available."
        )

        st.info(
            "AEGIS.AI currently operates with local synthetic security data. "
            "Connect a supported log source to enable live monitoring."
        )

    else:

        st.success("Live monitoring data loaded.")

        c1, c2 = st.columns(2)

        c1.metric("Live Events", len(live_logs))
        c2.metric("Available Fields", len(live_logs.columns))

        st.subheader("Latest Live Security Events")

        show_table(live_logs.tail(100).iloc[::-1])

        if "label" in live_logs.columns:

            st.subheader("Live Threat Distribution")

            chart_data = (
                live_logs["label"]
                .astype(str)
                .value_counts()
                .reset_index()
            )

            chart_data.columns = ["Threat Type", "Count"]

            fig = px.bar(
                chart_data,
                x="Threat Type",
                y="Count",
                color_discrete_sequence=["#D4AF37"]
            )

            st.plotly_chart(
                styled_chart(fig),
                width="stretch"
            )


# =====================================================
# USER MANAGEMENT
# =====================================================

elif selected_page == "User Management":

    st.header("User Management")

    if is_admin():

        show_user_management()

    else:

        st.error(
            "Administrator access is required to manage users."
        )


# =====================================================
# INVALID PAGE
# =====================================================

else:

    st.warning("Select a valid dashboard module from the sidebar.")


# =====================================================
# FOOTER
# =====================================================

st.markdown(
    """
    <div style="
        margin-top: 35px;
        padding: 18px;
        text-align: center;
        background-color: #111111;
        border: 1px solid #D4AF37;
        border-radius: 10px;
        color: #D4AF37;
        font-size: 13px;
        letter-spacing: 1px;
    ">
        <strong>AEGIS.AI</strong><br>
        Intelligent Enterprise Security Agent<br>
        <span style="color: #999999;">
            Local Synthetic Data Environment |
            Not Connected to Live Enterprise Networks
        </span>
    </div>
    """,
    unsafe_allow_html=True
)