
import ipaddress
import re
from urllib.parse import urlparse
from pathlib import Path

import pandas as pd
import streamlit as st


PROJECT_DIR = Path(__file__).resolve().parent.parent
WATCHLIST_FILE = PROJECT_DIR / "data" / "threat_watchlist.csv"


def validate_indicator(value, indicator_type):

    value = value.strip()

    if not value:
        return False, "Please enter an indicator."

    if indicator_type == "IP Address":
        try:
            ipaddress.ip_address(value)
            return True, "Valid IP address."
        except ValueError:
            return False, "Invalid IP address."

    elif indicator_type == "Domain":
        pattern = (
            r"^(?=.{1,253}$)"
            r"(?:[a-zA-Z0-9]"
            r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
            r"[a-zA-Z]{2,63}$"
        )

        if re.match(pattern, value):
            return True, "Valid domain format."

        return False, "Invalid domain format."

    elif indicator_type == "URL":
        try:
            parsed = urlparse(value)

            if (
                parsed.scheme in ["http", "https"]
                and parsed.hostname
                and not any(c.isspace() for c in value)
            ):
                return True, "Valid URL format."

        except ValueError:
            pass

        return False, "Invalid URL format."


def load_watchlist():

    if not WATCHLIST_FILE.exists():
        return pd.DataFrame(
            columns=["indicator", "type", "severity", "description"]
        )

    try:
        df = pd.read_csv(WATCHLIST_FILE)

        required = [
            "indicator",
            "type",
            "severity",
            "description"
        ]

        if not all(column in df.columns for column in required):
            return pd.DataFrame(columns=required)

        return df

    except Exception:
        return pd.DataFrame(
            columns=["indicator", "type", "severity", "description"]
        )


def show_threat_intelligence():

    st.header("Threat Intelligence Center")

    st.caption(
        "Validate and investigate IP addresses, domains and URLs "
        "against a local threat indicator watchlist."
    )

    st.info(
        "This prototype uses a local watchlist. "
        "It does not perform live internet reputation checks."
    )

    st.subheader("1. Indicator Investigation")

    indicator_type = st.selectbox(
        "Select indicator type",
        ["IP Address", "Domain", "URL"]
    )

    indicator = st.text_input(
        "Enter IP address, domain or URL",
        placeholder="Example: 192.0.2.10"
    )

    if st.button("Investigate Indicator", type="primary"):

        valid, message = validate_indicator(
            indicator,
            indicator_type
        )

        if not valid:
            st.error(message)

        else:
            st.success(message)

            watchlist = load_watchlist()

            st.subheader("2. Investigation Result")

            if not watchlist.empty:

                matches = watchlist[
                    watchlist["indicator"].astype(str).str.strip().str.lower()
                    == indicator.strip().lower()
                ]

                matches = matches[
                    matches["type"].astype(str).str.lower()
                    == indicator_type.lower()
                ]

                if not matches.empty:

                    for _, row in matches.iterrows():

                        st.error("Indicator found in local watchlist.")

                        st.write(
                            "**Threat Severity:**",
                            row["severity"]
                        )

                        st.write(
                            "**Description:**",
                            row["description"]
                        )

                else:
                    st.success(
                        "No matching indicator found in the local watchlist."
                    )

            else:
                st.warning(
                    "The local watchlist is empty. "
                    "No reputation conclusion can be made."
                )

            st.caption(
                "A watchlist match is an investigation lead, "
                "not proof of malicious activity."
            )

    st.divider()

    st.subheader("3. Local Threat Watchlist")

    watchlist = load_watchlist()

    if not watchlist.empty:
        st.dataframe(
            watchlist,
            use_container_width=True
        )
    else:
        st.info("No threat indicators have been added yet.")

    st.caption(
        "AEGIS AI Threat Intelligence | Local prototype"
    )
