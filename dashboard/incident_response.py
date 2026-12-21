import pandas as pd
import streamlit as st
from pathlib import Path
from datetime import datetime
import json
from config.access_control import is_admin

PROJECT_DIR = Path(__file__).resolve().parent.parent

INCIDENT_FILE = PROJECT_DIR / "data" / "incident_history.csv"
RESPONSE_FILE = PROJECT_DIR / "data" / "response_history.json"


def load_responses():

    if not RESPONSE_FILE.exists():
        return []

    try:
        with open(RESPONSE_FILE, "r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError):
        return []


def save_response(response):

    responses = load_responses()
    responses.append(response)

    RESPONSE_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(RESPONSE_FILE, "w", encoding="utf-8") as file:
        json.dump(responses, file, indent=4)


def show_incident_response():

    st.header("🛡️ Automated Incident Response Simulation")

    if not INCIDENT_FILE.exists():
        st.info("No incident history available.")
        return

    try:
        df = pd.read_csv(INCIDENT_FILE)

    except Exception as error:
        st.error(f"Unable to load incidents: {error}")
        return

    if df.empty:
        st.info("No incidents available for response.")
        return

    required_columns = [
        "incident_id",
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

    st.subheader("Select an Incident")

    incident_options = df["incident_id"].astype(str).tolist()

    selected_id = st.selectbox(
        "Choose Incident ID",
        incident_options
    )

    incident = df[
        df["incident_id"].astype(str) == selected_id
    ].iloc[0]

    risk_level = str(incident["risk_level"]).upper()
    entity_id = incident["entity_id"]

    st.write("Incident ID:", selected_id)
    st.write("Entity:", entity_id)
    st.write("Risk Level:", risk_level)
    st.write("Current Status:", incident["status"])

    st.divider()

    st.subheader("Recommended Response")

    if risk_level == "CRITICAL":

        st.error("Critical threat detected.")

        action = st.selectbox(
            "Select Response Action",
            [
                "Simulate Account Suspension",
                "Simulate Network Isolation",
                "Escalate to Administrator"
            ]
        )

    elif risk_level == "HIGH":

        st.warning("High-risk threat detected.")

        action = st.selectbox(
            "Select Response Action",
            [
                "Increase Security Monitoring",
                "Escalate to Administrator"
            ]
        )

    else:

        st.info("No emergency response required.")

        action = st.selectbox(
            "Select Response Action",
            [
                "Continue Monitoring",
                "Escalate to Administrator"
            ]
        )

    st.warning(
        "Simulation only. No real account or network changes will occur."
    )

    if st.button("Execute Simulated Response"):

        if not is_admin():
            st.error("Administrator approval is required.")
            return

        response = {
            "incident_id": selected_id,
            "entity_id": str(entity_id),
            "risk_level": risk_level,
            "action": action,
            "executed_by": st.session_state.get("username"),
            "executed_at": datetime.now().isoformat(),
            "mode": "SIMULATION"
        }

        save_response(response)

        st.success("Simulated response recorded successfully!")

    st.divider()

    st.subheader("Response History")

    responses = load_responses()

    if responses:
        st.dataframe(
            pd.DataFrame(responses),
            use_container_width=True
        )
    else:
        st.info("No response actions recorded yet.")