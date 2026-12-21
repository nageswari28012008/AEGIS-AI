import csv
import ipaddress
import re
import streamlit as st

from pathlib import Path
from urllib.parse import urlparse
from config.access_control import is_admin


PROJECT_DIR = Path(__file__).resolve().parent.parent
IOC_FILE = PROJECT_DIR / "data" / "threat_watchlist.csv"

FIELDS = ["indicator", "type", "severity", "description"]


def load_iocs():
    IOC_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not IOC_FILE.exists():
        with open(IOC_FILE, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=FIELDS)
            writer.writeheader()

    try:
        with open(IOC_FILE, "r", newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))
    except (OSError, csv.Error):
        return []


def validate_indicator(indicator, indicator_type):

    indicator = indicator.strip()

    try:
        if indicator_type == "IP Address":
            ipaddress.ip_address(indicator)

        elif indicator_type == "Domain":
            if len(indicator) > 253:
                return False

            pattern = (
                r"(?=^.{1,253}$)"
                r"(?:[A-Za-z0-9]"
                r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                r"[A-Za-z]{2,63}"
            )

            if not re.fullmatch(pattern, indicator):
                return False

        elif indicator_type == "URL":
            parsed = urlparse(indicator)

            if parsed.scheme not in ["http", "https"]:
                return False

            if not parsed.hostname:
                return False

            if not re.fullmatch(
                r"[A-Za-z0-9.-]+",
                parsed.hostname
            ):
                return False

        else:
            return False

        return True

    except ValueError:
        return False


def show_ioc_management():

    st.header("🔎 IOC Management")

    st.caption(
        "Manage local Indicators of Compromise. "
        "Entries are not independently verified as malicious."
    )

    iocs = load_iocs()

    st.subheader("Search Indicators")

    search = st.text_input("Search IP, Domain or URL")

    if search:
        results = [
            item for item in iocs
            if search.lower() in item["indicator"].lower()
        ]
    else:
        results = iocs

    if results:
        st.dataframe(results, use_container_width=True)
    else:
        st.info("No matching indicators found.")

    st.divider()

    if not is_admin():
        st.info("Only Administrators can add or manage indicators.")
        return

    st.subheader("Add New Indicator")

    with st.form("add_ioc_form"):

        indicator = st.text_input("Indicator")

        indicator_type = st.selectbox(
            "Indicator Type",
            ["IP Address", "Domain", "URL"]
        )

        severity = st.selectbox(
            "Severity",
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        )

        description = st.text_area("Description")

        submitted = st.form_submit_button("Add Indicator")

        if submitted:

            if not validate_indicator(indicator, indicator_type):
                st.error("Please enter a valid indicator.")

            elif any(
                item["indicator"].lower() == indicator.strip().lower()
                for item in iocs
            ):
                st.error("This indicator already exists.")

            else:

                new_ioc = {
                    "indicator": indicator.strip(),
                    "type": indicator_type,
                    "severity": severity,
                    "description": description.strip()
                }

                try:
                    with open(
                        IOC_FILE,
                        "a",
                        newline="",
                        encoding="utf-8"
                    ) as file:

                        writer = csv.DictWriter(
                            file,
                            fieldnames=FIELDS
                        )

                        writer.writerow(new_ioc)

                    st.success("Indicator added successfully!")
                    st.rerun()

                except OSError as error:
                    st.error(f"Unable to save indicator: {error}")