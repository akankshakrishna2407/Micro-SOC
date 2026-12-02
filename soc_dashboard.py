
import streamlit as st

from ingestion import process_sample_logs

from database import (
    initialize_database,
    get_all_alerts,
    get_alert_by_id,
    update_alert_status,
    update_alert_ai_analysis,
    update_alert_response
)


# =====================================================
# 1. PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="MicroSOC | Threat Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =====================================================
# 2. DATABASE INITIALIZATION
# =====================================================

initialize_database()


# =====================================================
# 3. CUSTOM CSS
# =====================================================

st.markdown("""
<style>

.stApp {
    background-color: #101310;
    color: #E5E7EB;
}

[data-testid="stSidebar"] {
    background-color: #171C18;
    border-right: 1px solid #303A30;
}

[data-testid="stSidebar"] * {
    color: #E5E7EB;
}

.main-title {
    font-size: 34px;
    font-weight: 800;
    color: #D6FF55;
    letter-spacing: 1px;
}

.subtitle {
    color: #9CA89A;
    font-size: 14px;
}

.section-title {
    color: #D6FF55;
    font-size: 21px;
    font-weight: 700;
}

div[data-testid="stMetric"] {
    background-color: #1A211B;
    border: 1px solid #354334;
    padding: 18px;
    border-radius: 12px;
}

div[data-testid="stMetricLabel"] {
    color: #A7B5A3;
}

div[data-testid="stMetricValue"] {
    color: #D6FF55;
}

.stButton > button {
    background-color: #D6FF55;
    color: #101310;
    border: none;
    border-radius: 8px;
    font-weight: 700;
}

.stButton > button:hover {
    background-color: #B9E63F;
    color: #101310;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# 4. SIDEBAR
# =====================================================

with st.sidebar:

    st.markdown("## 🛡️ MicroSOC")
    st.caption("SECURITY OPERATIONS CENTER")

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Overview",
            "Threat Feed",
            "Threat Analytics",
            "AI Investigation",
            "Incident Response"
        ]
    )

    st.divider()

    st.markdown("🟢 System Status: Online")
    st.caption("AI-Powered Threat Monitoring")


# =====================================================
# 5. MAIN HEADER
# =====================================================

st.markdown(
    '<div class="main-title">THREAT COMMAND CENTER</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'MicroSOC | Agentic AI-Powered Security Operations Center'
    '</div>',
    unsafe_allow_html=True
)

st.write("")
st.divider()


# =====================================================
# 6. FETCH ALERTS
# =====================================================

alerts = get_all_alerts()

st.caption(f"Total records loaded: {len(alerts)}")


# =====================================================
# 7. OVERVIEW PAGE
# =====================================================

if page == "Overview":

    st.markdown(
        '<div class="section-title">Security Overview</div>',
        unsafe_allow_html=True
    )

    st.caption("Real-time overview of detected security threats")

    total_alerts = len(alerts)

    critical_alerts = sum(
        1 for a in alerts
        if str(a.get("severity", "")).lower() == "critical"
    )

    high_alerts = sum(
        1 for a in alerts
        if str(a.get("severity", "")).lower() == "high"
    )

    resolved_alerts = sum(
        1 for a in alerts
        if str(a.get("status", "")).lower()
        in ["resolved", "closed"]
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Alerts", total_alerts)
    col2.metric("Critical Threats", critical_alerts)
    col3.metric("High Severity", high_alerts)
    col4.metric("Resolved Incidents", resolved_alerts)

    st.write("")

    left, right = st.columns(2)

    severity_order = ["Low", "Medium", "High", "Critical"]

    severity_counts = [
        sum(
            1 for a in alerts
            if str(a.get("severity", "")).lower()
            == severity.lower()
        )
        for severity in severity_order
    ]

    with left:

        st.markdown("### Severity Distribution")

        st.bar_chart(
            {
                "Severity": severity_order,
                "Count": severity_counts
            },
            x="Severity",
            y="Count"
        )

    attack_counts = {}

    for alert in alerts:

        attack = alert.get("attack_type") or "Unknown"

        attack_counts[attack] = (
            attack_counts.get(attack, 0) + 1
        )

    with right:

        st.markdown("### Attack Type Distribution")

        if attack_counts:

            st.bar_chart(
                {
                    "Attack Type": list(attack_counts.keys()),
                    "Count": list(attack_counts.values())
                },
                x="Attack Type",
                y="Count"
            )

        else:
            st.info("No attack data available yet.")

    st.divider()

    st.markdown("### Recent Security Alerts")

    if alerts:

        recent_alerts = [
            {
                "Timestamp": a.get("timestamp"),
                "Source IP": a.get("source_ip"),
                "Attack": a.get("attack_type"),
                "Severity": a.get("severity"),
                "Status": a.get("status")
            }
            for a in alerts[:10]
        ]

        st.dataframe(
            recent_alerts,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No alerts found.")


# =====================================================
# 8. THREAT FEED PAGE
# =====================================================

if page == "Threat Feed":

    st.markdown(
        '<div class="section-title">Threat Feed</div>',
        unsafe_allow_html=True
    )

    st.caption("Search, inspect, and manage detected security alerts")

    if not alerts:

        st.info("No alerts found in the database.")

    else:

        search_query = st.text_input(
            "🔍 Search alerts",
            placeholder="Search by IP address, attack type, severity..."
        )

        filtered_alerts = []

        for alert in alerts:

            searchable_text = " ".join([
                str(alert.get("alert_id", "")),
                str(alert.get("source_ip", "")),
                str(alert.get("destination_ip", "")),
                str(alert.get("attack_type", "")),
                str(alert.get("severity", "")),
                str(alert.get("status", ""))
            ]).lower()

            if search_query.lower() in searchable_text:
                filtered_alerts.append(alert)

        st.caption(f"{len(filtered_alerts)} alerts found")

        table_data = [
            {
                "Alert ID": a.get("alert_id", ""),
                "Timestamp": a.get("timestamp", ""),
                "Source IP": a.get("source_ip", ""),
                "Destination IP": a.get("destination_ip", ""),
                "Attack": a.get("attack_type", ""),
                "Severity": a.get("severity", ""),
                "Status": a.get("status", "")
            }
            for a in filtered_alerts
        ]

        st.dataframe(
            table_data,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.markdown("### Alert Details")

        if filtered_alerts:

            alert_options = {
                f"{a.get('attack_type', 'Unknown')} | "
                f"{a.get('source_ip', 'Unknown')} | "
                f"{a.get('severity', 'Unknown')} | "
                f"{a.get('alert_id', '')}": a.get("alert_id")
                for a in filtered_alerts
            }

            selected_label = st.selectbox(
                "Select an alert",
                list(alert_options.keys())
            )

            selected_alert_id = alert_options[selected_label]

            selected_alert = get_alert_by_id(selected_alert_id)

            if selected_alert:

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Severity",
                    selected_alert.get("severity", "Unknown")
                )

                col2.metric(
                    "Confidence",
                    f"{selected_alert.get('confidence', 0) * 100:.1f}%"
                )

                col3.metric(
                    "Status",
                    selected_alert.get("status", "Unknown")
                )

                st.markdown("#### Network Information")

                col1, col2 = st.columns(2)

                with col1:

                    st.write("**Source IP**")
                    st.code(selected_alert.get("source_ip", "N/A"))

                    st.write("**Source Port**")
                    st.write(selected_alert.get("source_port") or "N/A")

                with col2:

                    st.write("**Destination IP**")
                    st.code(selected_alert.get("destination_ip", "N/A"))

                    st.write("**Destination Port**")
                    st.write(
                        selected_alert.get("destination_port") or "N/A"
                    )

                st.write("**Protocol**")
                st.write(selected_alert.get("protocol") or "N/A")

                st.markdown("#### Description")
                st.write(selected_alert.get("description", "No description"))

                st.markdown("#### Recommended Action")

                st.info(
                    selected_alert.get("recommended_action")
                    or "No recommendation available"
                )

                with st.expander("View Raw Log"):
                    st.json(selected_alert.get("raw_log", {}))

                st.divider()

                st.markdown("#### Update Alert Status")

                current_status = selected_alert.get("status", "New")

                status_options = [
                    "New",
                    "Investigating",
                    "Response Recommended",
                    "Resolved",
                    "Closed"
                ]

                if current_status not in status_options:
                    status_options.append(current_status)

                selected_status = st.selectbox(
                    "Change status",
                    status_options,
                    index=status_options.index(current_status)
                )

                if st.button("Update Status"):

                    success = update_alert_status(
                        selected_alert_id,
                        selected_status
                    )

                    if success:

                        st.success("Alert status updated!")
                        st.rerun()

                    else:
                        st.error("Could not update alert status.")

        else:
            st.warning("No alerts match your search.")


# =====================================================
# 9. AI INVESTIGATION PAGE
# =====================================================

if page == "AI Investigation":

    st.markdown(
        '<div class="section-title">AI Investigation Center</div>',
        unsafe_allow_html=True
    )

    st.caption("Gemini-powered analysis of detected security threats")

    if not alerts:

        st.info("No alerts available for investigation.")

    else:

        investigated_alerts = [
            a for a in alerts if a.get("investigation")
        ]

        col1, col2 = st.columns(2)

        col1.metric("Total Alerts", len(alerts))

        col2.metric(
            "AI Investigated Alerts",
            len(investigated_alerts)
        )

        alert_options = {
            f"{a.get('attack_type', 'Unknown')} | "
            f"{a.get('source_ip', 'Unknown')} | "
            f"{a.get('alert_id', '')}": a.get("alert_id")
            for a in alerts
        }

        selected_label = st.selectbox(
            "Select alert for AI investigation",
            list(alert_options.keys()),
            key="ai_alert_select"
        )

        selected_id = alert_options[selected_label]

        selected = get_alert_by_id(selected_id)

        if selected:

            st.divider()

            st.markdown("### Alert Information")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Attack Type",
                selected.get("attack_type") or "Unknown"
            )

            col2.metric(
                "Original Severity",
                selected.get("severity") or "Unknown"
            )

            col3.metric(
                "AI Severity",
                selected.get("ai_severity") or "Pending"
            )

            st.write("**Source IP:**", selected.get("source_ip"))
            st.write("**Destination IP:**", selected.get("destination_ip"))

            st.divider()

            st.markdown("### Gemini AI Investigation")

            if selected.get("investigation"):

                st.success("AI Investigation Completed")
                st.write(selected["investigation"])

            else:

                st.warning("This alert has not been investigated yet.")

            st.markdown("### AI Recommendation")

            if selected.get("ai_recommendation"):

                st.info(selected["ai_recommendation"])

            else:

                st.warning("No AI recommendation available.")

            st.divider()

            button_label = (
                "Re-investigate Alert"
                if selected.get("investigation")
                else "Investigate with Gemini AI"
            )

            if st.button(button_label, use_container_width=True):

                try:

                    with st.spinner(
                        "Gemini AI is investigating the alert..."
                    ):

                        from agents import analyze_alert

                        result = analyze_alert(selected)

                       

                        investigation = result["investigation"]
                        ai_severity = result["severity"]
                        recommendation = result["recommendation"]

                        # Save AI investigation
                        saved = update_alert_ai_analysis(
                            selected_id,
                            investigation,
                            ai_severity,
                            recommendation
                        )

                        if not saved:
                            raise RuntimeError(
                                "Could not save AI investigation to database."
                            )

                        # Save recommended response action
                        response_saved = update_alert_response(
                            selected_id,
                            recommendation,
                            "Response Recommended"
                        )

                        if not response_saved:
                            raise RuntimeError(
                                "AI analysis was saved, but response update failed."
                            )

                        # Verify values saved in database
                        saved_alert = get_alert_by_id(selected_id)

                        if not saved_alert:
                            raise RuntimeError(
                                "Could not retrieve saved alert from database."
                            )


                    st.rerun()

                except Exception as e:

                    st.error(f"AI Investigation failed: {e}")

            

            # Fetch fresh data after investigation
            latest_alert = get_alert_by_id(selected_id)

            st.markdown("### Recommended Response Action")

            st.write(
                latest_alert.get("recommended_action")
                or "Not available"
            )

            st.markdown("### Workflow Status")

            st.write(latest_alert.get("status") or "Unknown")

            with st.expander("View Original Raw Log"):
                st.json(latest_alert.get("raw_log", {}))


# =====================================================
# 10. THREAT ANALYTICS PAGE
# =====================================================

if page == "Threat Analytics":

    st.markdown(
        '<div class="section-title">Threat Analytics</div>',
        unsafe_allow_html=True
    )

    st.caption("Analyze attack patterns and AI severity distribution")

    if not alerts:

        st.info("No data available for analytics.")

    else:

        total = len(alerts)

        ai_analyzed = sum(
            1 for a in alerts if a.get("investigation")
        )

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Threats", total)
        col2.metric("AI Investigated", ai_analyzed)
        col3.metric("Pending AI Analysis", total - ai_analyzed)

        st.divider()

        left, right = st.columns(2)

        attack_counts = {}

        for a in alerts:

            attack = a.get("attack_type") or "Unknown"

            attack_counts[attack] = (
                attack_counts.get(attack, 0) + 1
            )

        with left:

            st.markdown("### Attack Type Distribution")
            st.bar_chart(attack_counts)

        ai_counts = {}

        for a in alerts:

            severity = a.get("ai_severity") or "Not analyzed"

            ai_counts[severity] = (
                ai_counts.get(severity, 0) + 1
            )

        with right:

            st.markdown("### AI Severity Distribution")
            st.bar_chart(ai_counts)

        status_counts = {}

        for a in alerts:

            status = a.get("status") or "Unknown"

            status_counts[status] = (
                status_counts.get(status, 0) + 1
            )

        st.markdown("### Alert Status Distribution")
        st.bar_chart(status_counts)

        st.markdown("### Threat Summary")

        st.dataframe(
            [
                {
                    "Attack": a.get("attack_type"),
                    "Original Severity": a.get("severity"),
                    "AI Severity": a.get("ai_severity") or "Not analyzed",
                    "Status": a.get("status")
                }
                for a in alerts
            ],
            use_container_width=True,
            hide_index=True
        )


# =====================================================
# 11. INCIDENT RESPONSE PAGE
# =====================================================

if page == "Incident Response":

    st.markdown(
        '<div class="section-title">Incident Response Center</div>',
        unsafe_allow_html=True
    )

    st.caption("Track and manage security incident responses")

    if not alerts:

        st.info("No incidents available.")

    else:

        total = len(alerts)

        pending = sum(
            1 for a in alerts
            if str(a.get("status", "")).lower()
            in [
                "new",
                "investigating",
                "response recommended"
            ]
        )

        resolved = sum(
            1 for a in alerts
            if str(a.get("status", "")).lower()
            in ["resolved", "closed"]
        )

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Incidents", total)
        col2.metric("Pending Incidents", pending)
        col3.metric("Resolved Incidents", resolved)

        st.divider()

        st.markdown("### Incident Records")

        st.dataframe(
            [
                {
                    "Alert ID": a.get("alert_id"),
                    "Attack": a.get("attack_type"),
                    "Severity": (
                        a.get("ai_severity") or a.get("severity")
                    ),
                    "Source IP": a.get("source_ip"),
                    "Response": a.get("recommended_action"),
                    "Status": a.get("status")
                }
                for a in alerts
            ],
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.markdown("### Manage Incident")

        incident_options = {
            f"{a.get('attack_type', 'Unknown')} | "
            f"{a.get('source_ip', 'Unknown')} | "
            f"{a.get('alert_id', '')}": a.get("alert_id")
            for a in alerts
        }

        selected_label = st.selectbox(
            "Select incident",
            list(incident_options.keys()),
            key="incident_select"
        )

        incident_id = incident_options[selected_label]

        incident = get_alert_by_id(incident_id)

        if incident:

            st.write("**Attack:**", incident.get("attack_type"))

            st.write(
                "**AI Recommendation:**",
                incident.get("ai_recommendation") or "Not available"
            )

            st.write(
                "**Response Action:**",
                incident.get("recommended_action") or "Not available"
            )

            current_status = incident.get("status") or "New"

            status_options = [
                "New",
                "Investigating",
                "Response Recommended",
                "Resolved",
                "Closed"
            ]

            if current_status not in status_options:
                status_options.append(current_status)

            new_status = st.selectbox(
                "Update incident status",
                status_options,
                index=status_options.index(current_status),
                key=f"incident_status_{incident_id}"
            )

            if st.button("Save Incident Status", key="incident_save"):

                success = update_alert_status(
                    incident_id,
                    new_status
                )

                if success:

                    st.success("Incident status updated!")
                    st.rerun()

                else:

                    st.error("Unable to update incident status.")


# =====================================================
# 12. RUN DETECTION
# =====================================================

st.divider()

if st.button("▶ Run Detection", use_container_width=True):

    try:

        with st.spinner("Analyzing network logs..."):

            result = process_sample_logs()

        st.success(
            f"Processed {result['logs_loaded']} logs. "
            f"New alerts saved: {result['new_alerts']}"
        )

        st.write(
            "Generated alerts:",
            result["generated_alerts"]
        )

        st.info(
            f"Rule detections: {result['rule_detections']} | "
            f"ML detections: {result['ml_detections']}"
        )

        st.rerun()

    except Exception as e:

        st.error(f"Detection failed: {e}")

