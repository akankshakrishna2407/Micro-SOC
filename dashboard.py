
import streamlit as st
import pandas as pd
from database import (
    initialize_database,
    get_all_incidents,
    get_all_responses,
    update_incident_status,
    save_response
)

from database import (
    initialize_database,
    get_all_incidents,
    get_all_responses
)

initialize_database()

st.set_page_config(
    page_title="MicroSOC",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ MicroSOC")
st.subheader("Security Operations Dashboard")

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Choose a page",
    [
        "Overview",
        "Incidents",
        "Response History"
    ]
)

incidents = get_all_incidents()
responses = get_all_responses()

# ---------------- OVERVIEW ----------------

if page == "Overview":

    st.header("Overview")

    total_alerts = len(incidents)

    high_alerts = sum(
        1 for i in incidents
        if i.get("severity") in ["High", "Critical"]
    )

    pending_alerts = sum(
        1 for i in incidents
        if i.get("status") == "Pending"
    )

    total_responses = len(responses)

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Alerts", total_alerts)
    col2.metric("High/Critical", high_alerts)
    col3.metric("Pending Approval", pending_alerts)
    col4.metric("Response Records", total_responses)

    st.divider()

    st.subheader("Severity Distribution")

    if incidents:
        df = pd.DataFrame(incidents)

        severity_counts = (
            df["severity"]
            .fillna("Unknown")
            .value_counts()
        )

        st.bar_chart(severity_counts)

        st.subheader("Recent Incidents")

        st.dataframe(
            df[
                [
                    "incident_id",
                    "timestamp",
                    "source_ip",
                    "event_type",
                    "severity",
                    "status"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No incidents have been recorded yet.")

# ---------------- INCIDENTS ----------------


elif page == "Incidents":

    from datetime import datetime

    from database import (
        update_incident_fields,
        save_response
    )

    st.header("Incident Management")

    if incidents:

        df = pd.DataFrame(incidents)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        selected_id = st.selectbox(
            "Select an incident",
            df["incident_id"].tolist()
        )

        selected = next(
            i for i in incidents
            if i["incident_id"] == selected_id
        )

        st.subheader("Incident Details")

        st.write("**Source IP:**", selected.get("source_ip"))
        st.write("**Event:**", selected.get("event_type"))
        st.write("**Description:**", selected.get("description"))
        st.write("**Evidence:**", selected.get("evidence"))
        st.write("**Risk Score:**", selected.get("risk_score"))
        st.write("**Severity:**", selected.get("severity"))
        st.write("**Investigation:**", selected.get("investigation"))
        st.write(
            "**Recommended Action:**",
            selected.get("recommended_action")
        )
        st.write("**Status:**", selected.get("status"))

        st.divider()

        if selected.get("status") == "Pending":

            col1, col2 = st.columns(2)

            with col1:

                if st.button(
                    "Approve Simulated Response",
                    key=f"approve_{selected_id}"
                ):

                    action = selected.get(
                        "recommended_action",
                        "Review alert"
                    )

                    update_incident_status(
                        selected_id,
                        "Approved"
                    )

                    save_response(
                        incident_id=selected_id,
                        action=action,
                        approved="Approved",
                        execution_status="Simulated successfully",
                        timestamp=datetime.now().isoformat()
                    )

                    st.success(
                        "Approval recorded. "
                        "The response is simulated only."
                    )

                    st.rerun()

            with col2:

                if st.button(
                    "Reject Response",
                    key=f"reject_{selected_id}"
                ):

                    action = selected.get(
                        "recommended_action",
                        "Review alert"
                    )

                    update_incident_status(
                        selected_id,
                        "Rejected"
                    )

                    save_response(
                        incident_id=selected_id,
                        action=action,
                        approved="Rejected",
                        execution_status="Not executed",
                        timestamp=datetime.now().isoformat()
                    )

                    st.warning(
                        "Response rejected. "
                        "No response was executed."
                    )

                    st.rerun()

        else:

            st.info(
                "This incident is no longer pending approval."
            )

    else:

        st.info("No incidents available.")


# ---------------- RESPONSE HISTORY ----------------

elif page == "Response History":

    st.header("Response History")

    if responses:

        df = pd.DataFrame(responses)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No response records available.")
