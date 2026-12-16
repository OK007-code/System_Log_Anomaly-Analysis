from __future__ import annotations

from io import BytesIO
from pathlib import Path
import re

import pandas as pd
import plotly.express as px
import streamlit as st


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG_PATH = ROOT / "securitylogs.csv"

EVENT_NAMES = {
    4624: "Successful Login",
    4625: "Failed Login",
    4634: "Account Logoff",
    4647: "User-Initiated Logoff",
    4648: "Explicit Credentials Used",
    4672: "Special Privileges Assigned",
    4720: "User Account Created",
    4722: "User Account Enabled",
    4726: "User Account Deleted",
    4732: "Security Group Membership Changed",
    4740: "Account Locked Out",
    1102: "Security Log Cleared",
}

REVIEW_ACTIONS = {
    4625: "Review the account, source address, failure reason, and surrounding events.",
    4648: "Confirm the account and process using explicit credentials were authorized.",
    4672: "Verify that privileged access was expected for the account and logon.",
    4720: "Confirm that the new account was approved and assigned appropriate access.",
    4732: "Review the group membership change and verify its authorization.",
    4740: "Identify the lockout cause and check for related authentication activity.",
    1102: "Investigate why the security audit log was cleared and preserve related evidence.",
}

REVIEW_EVENT_IDS = list(REVIEW_ACTIONS)
REQUIRED_COLUMNS = {"TimeCreated", "Id"}
OPTIONAL_COLUMNS = ("ProviderName", "LevelDisplayName", "Message")
CHART_COLORS = ["#54d6c7", "#ff7189", "#f6bd60", "#8ba6ff", "#c79cff"]


@st.cache_data(show_spinner=False)
def read_log_csv(content: bytes) -> pd.DataFrame:
    """Read and validate a Windows event-log CSV."""
    data = pd.read_csv(BytesIO(content), encoding="utf-8-sig")
    missing_columns = REQUIRED_COLUMNS.difference(data.columns)
    if missing_columns:
        missing = ", ".join(sorted(missing_columns))
        raise ValueError(f"CSV is missing required column(s): {missing}.")

    for column in OPTIONAL_COLUMNS:
        if column not in data.columns:
            data[column] = ""

    data["Id"] = pd.to_numeric(data["Id"], errors="coerce")
    data["_timestamp"] = pd.to_datetime(
        data["TimeCreated"],
        format="mixed",
        dayfirst=True,
        errors="coerce",
    )
    data["_event_name"] = data["Id"].map(EVENT_NAMES).fillna("Other / unclassified")
    return data


def event_label(event_id: int) -> str:
    return f"{event_id} — {EVENT_NAMES.get(event_id, 'Other / unclassified')}"


def extract_message_field(messages: pd.Series, field_name: str) -> pd.Series:
    pattern = rf"(?im)^\s*{re.escape(field_name)}:\s*([^\r\n]+)"
    return messages.fillna("").astype(str).str.extract(pattern, expand=False).str.strip()


def apply_filters(
    data: pd.DataFrame,
    start_date: object | None,
    end_date: object | None,
    selected_levels: list[str],
    selected_event_ids: list[int],
) -> pd.DataFrame:
    filtered = data
    if start_date is not None and end_date is not None:
        event_dates = filtered["_timestamp"].dt.date
        filtered = filtered.loc[
            event_dates.notna()
            & (event_dates >= start_date)
            & (event_dates <= end_date)
        ]
    filtered = filtered.loc[filtered["LevelDisplayName"].isin(selected_levels)]
    filtered = filtered.loc[
        filtered["Id"].isin(selected_event_ids) | filtered["Id"].isna()
    ]
    return filtered.copy()


def add_theme() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background:
                radial-gradient(ellipse at 85% 0%, rgba(35, 91, 112, .20), transparent 34%),
                #0b1118;
            color: #e7edf4;
        }
        [data-testid="stSidebar"] {
            background: #101923;
            border-right: 1px solid rgba(148, 163, 184, .14);
        }
        [data-testid="stMetric"] {
            background: linear-gradient(145deg, #151f2a, #111923);
            border: 1px solid rgba(148, 163, 184, .16);
            border-radius: 14px;
            padding: 16px 18px;
        }
        [data-testid="stMetricLabel"] p { color: #9eacba; }
        h1, h2, h3 { letter-spacing: -0.025em; }
        .eyebrow {
            color: #54d6c7;
            font-size: .78rem;
            font-weight: 700;
            letter-spacing: .14em;
            text-transform: uppercase;
            margin-bottom: .35rem;
        }
        .subtle { color: #9eacba; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_event_charts(filtered: pd.DataFrame) -> None:
    chart_columns = st.columns([1.2, 1])
    dated = filtered.dropna(subset=["_timestamp"])

    with chart_columns[0]:
        st.subheader("Event activity")
        if dated.empty:
            st.info("No events with a valid timestamp are available in this filter.")
        else:
            daily = (
                dated.assign(Date=dated["_timestamp"].dt.date)
                .groupby(["Date", "_event_name"], as_index=False)
                .size()
                .rename(columns={"size": "Events", "_event_name": "Event type"})
            )
            figure = px.bar(
                daily,
                x="Date",
                y="Events",
                color="Event type",
                title="Events per day",
                color_discrete_sequence=CHART_COLORS,
                template="plotly_dark",
            )
            figure.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                legend_title_text="",
                margin=dict(l=10, r=10, t=55, b=10),
            )
            st.plotly_chart(figure, width="stretch")

    with chart_columns[1]:
        st.subheader("Event mix")
        counts = filtered["_event_name"].value_counts().rename_axis("Event type").reset_index(name="Events")
        if counts.empty:
            st.info("No events match the current filters.")
        else:
            figure = px.pie(
                counts,
                names="Event type",
                values="Events",
                hole=0.62,
                color_discrete_sequence=CHART_COLORS,
                template="plotly_dark",
            )
            figure.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                legend_title_text="",
                margin=dict(l=10, r=10, t=25, b=10),
            )
            st.plotly_chart(figure, width="stretch")


def render_authentication(filtered: pd.DataFrame) -> None:
    auth = filtered.loc[filtered["Id"].isin([4624, 4625])].copy()
    successful = int(auth["Id"].eq(4624).sum())
    failed = auth.loc[auth["Id"].eq(4625)].copy()

    st.subheader("Authentication outcomes")
    metric_columns = st.columns(3)
    metric_columns[0].metric("Successful logons", f"{successful:,}")
    metric_columns[1].metric("Failed logons", f"{len(failed):,}")
    metric_columns[2].metric(
        "Failed / successful",
        f"{len(failed) / successful:.1%}" if successful else "—",
        help="Failed logons divided by successful logons; this is a ratio, not a risk score.",
    )

    if not auth.empty and auth["_timestamp"].notna().any():
        hourly = (
            auth.dropna(subset=["_timestamp"])
            .assign(Hour=lambda frame: frame["_timestamp"].dt.floor("h"))
            .groupby(["Hour", "Id"])
            .size()
            .unstack(fill_value=0)
            .reindex(columns=[4624, 4625], fill_value=0)
            .rename(columns={4624: "Successful logons", 4625: "Failed logons"})
            .reset_index()
            .melt(id_vars="Hour", var_name="Outcome", value_name="Events")
        )
        figure = px.line(
            hourly,
            x="Hour",
            y="Events",
            color="Outcome",
            markers=True,
            color_discrete_sequence=CHART_COLORS[:2],
            template="plotly_dark",
            title="Logon activity by hour",
        )
        figure.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            legend_title_text="",
            margin=dict(l=10, r=10, t=55, b=10),
        )
        st.plotly_chart(figure, width="stretch")

    st.markdown("#### Failed login events")
    if failed.empty:
        st.info("No failed-login events (Event ID 4625) are present in the selected data.")
        return

    failed["Source address"] = extract_message_field(
        failed["Message"], "Source Network Address"
    )
    sources = failed["Source address"].replace("", pd.NA).dropna().unique()
    if len(failed) > 1 and len(sources) == 1:
        st.warning(
            f"All {len(failed)} failed logons in this selection report the same source "
            f"address: **{sources[0]}**. Verify the host context and surrounding events; "
            "a repeated source alone does not establish malicious activity."
        )
    elif len(failed) > 1:
        st.caption(f"Observed source addresses: {len(sources)} distinct value(s).")

    failed_view = failed[["_timestamp", "Id", "Source address", "LevelDisplayName", "Message"]]
    st.dataframe(
        failed_view.rename(
            columns={
                "_timestamp": "Time",
                "Id": "Event ID",
                "LevelDisplayName": "Level",
            }
        ),
        width="stretch",
        hide_index=True,
    )


def render_review_queue(filtered: pd.DataFrame) -> None:
    st.subheader("Events to review")
    st.caption(
        "These event types are investigation prompts, not confirmed incidents. "
        "Counts reflect only the currently loaded data and filters."
    )
    review_rows = []
    for event_id, action in REVIEW_ACTIONS.items():
        count = int(filtered["Id"].eq(event_id).sum())
        if count:
            review_rows.append(
                {
                    "Event ID": event_id,
                    "Event": EVENT_NAMES[event_id],
                    "Occurrences": count,
                    "Suggested follow-up": action,
                }
            )

    if review_rows:
        st.dataframe(
            pd.DataFrame(review_rows),
            width="stretch",
            hide_index=True,
        )
    else:
        st.success(
            "No events from the configured review categories were found in this selection. "
            "This does not prove that the system is free of security issues."
        )


def render_log_explorer(filtered: pd.DataFrame) -> None:
    st.subheader("Search and export")
    search_text = st.text_input(
        "Search event ID, provider, level, or message",
        placeholder="For example: 4625, svchost.exe, or a status code",
    )
    searched = filtered
    if search_text.strip():
        searchable_columns = ["Id", "ProviderName", "LevelDisplayName", "Message"]
        matches = pd.Series(False, index=filtered.index)
        for column in searchable_columns:
            matches |= filtered[column].astype(str).str.contains(
                search_text.strip(), case=False, regex=False, na=False
            )
        searched = filtered.loc[matches]

    st.caption(f"{len(searched):,} matching event(s)")
    export = searched.drop(columns=["_timestamp", "_event_name"], errors="ignore")
    st.download_button(
        "Download filtered events (CSV)",
        data=export.to_csv(index=False).encode("utf-8"),
        file_name="filtered_security_events.csv",
        mime="text/csv",
    )
    display = searched.drop(columns=["_timestamp"], errors="ignore").rename(
        columns={"_event_name": "Event"}
    )
    if len(display) > 2_000:
        st.info("Showing the first 2,000 rows. Download the CSV for the complete selection.")
        display = display.head(2_000)
    st.dataframe(display, width="stretch", hide_index=True)


def main() -> None:
    st.set_page_config(
        page_title="System Log Analysis",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    add_theme()

    st.markdown('<div class="eyebrow">Security observability</div>', unsafe_allow_html=True)
    st.title("System Log Analysis")
    st.markdown(
        '<p class="subtle">A clear, interactive view of Windows Security events, '
        "authentication activity, and investigation priorities.</p>",
        unsafe_allow_html=True,
    )

    st.sidebar.title("Dashboard controls")
    st.sidebar.caption("Choose the log source and narrow the analysis.")
    upload = st.sidebar.file_uploader("Upload a security log CSV", type=["csv"])
    source_name = upload.name if upload else DEFAULT_LOG_PATH.name

    if upload is not None:
        content = upload.getvalue()
    elif DEFAULT_LOG_PATH.is_file():
        content = DEFAULT_LOG_PATH.read_bytes()
    else:
        content = None

    if content is None:
        st.info(
            "Upload a CSV with **TimeCreated** and **Id** columns to begin. "
            "On a local checkout, the app also loads `securitylogs.csv` from the project root."
        )
        st.stop()

    try:
        data = read_log_csv(content)
    except (ValueError, pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError) as error:
        st.error(f"Could not load the selected CSV: {error}")
        st.stop()

    if data.empty:
        st.warning("The selected CSV has headers but no event rows.")
        st.stop()

    valid_timestamps = data["_timestamp"].dropna()
    start_date = end_date = None
    if not valid_timestamps.empty:
        min_date = valid_timestamps.min().date()
        max_date = valid_timestamps.max().date()
        date_range = st.sidebar.date_input(
            "Event date range",
            value=(min_date, max_date),
            min_value=min_date,
            max_value=max_date,
        )
        if isinstance(date_range, tuple) and len(date_range) == 2:
            start_date, end_date = date_range

    levels = sorted(data["LevelDisplayName"].dropna().astype(str).unique().tolist())
    selected_levels = st.sidebar.multiselect("Event level", levels, default=levels)

    event_ids = sorted(
        int(event_id) for event_id in data["Id"].dropna().unique().tolist()
    )
    selected_event_ids = st.sidebar.multiselect(
        "Event ID",
        event_ids,
        default=event_ids,
        format_func=event_label,
    )
    filtered = apply_filters(
        data,
        start_date,
        end_date,
        selected_levels,
        selected_event_ids,
    )

    st.caption(
        f"Source: **{source_name}** · "
        f"{len(filtered):,} of {len(data):,} events in the selected scope"
    )
    if start_date is not None and end_date is not None:
        st.caption("Rows with unparseable timestamps are excluded by the date-range filter.")
    successful = int(filtered["Id"].eq(4624).sum())
    failed_count = int(filtered["Id"].eq(4625).sum())
    review_count = int(filtered["Id"].isin(REVIEW_EVENT_IDS).sum())
    valid_dates = filtered["_timestamp"].dropna()
    date_range_label = (
        f"{valid_dates.min():%d %b %Y} – {valid_dates.max():%d %b %Y}"
        if not valid_dates.empty
        else "No valid timestamps"
    )

    kpis = st.columns(4)
    kpis[0].metric("Security events", f"{len(filtered):,}")
    kpis[1].metric("Successful logons", f"{successful:,}", help="Windows Event ID 4624")
    kpis[2].metric("Failed logons", f"{failed_count:,}", help="Windows Event ID 4625")
    kpis[3].metric(
        "Review-priority events",
        f"{review_count:,}",
        help="Events matching the investigation categories documented for this project.",
    )
    st.caption(f"Selected event time span: {date_range_label}")

    overview_tab, auth_tab, review_tab, explorer_tab, quality_tab = st.tabs(
        ["Overview", "Authentication", "Review queue", "Log explorer", "Data quality"]
    )
    with overview_tab:
        render_event_charts(filtered)
        st.subheader("Event ID summary")
        summary = (
            filtered.groupby(["Id", "_event_name"], dropna=False)
            .size()
            .rename("Events")
            .reset_index()
            .rename(columns={"Id": "Event ID", "_event_name": "Event"})
            .sort_values("Events", ascending=False)
        )
        st.dataframe(summary, width="stretch", hide_index=True)

    with auth_tab:
        render_authentication(filtered)

    with review_tab:
        render_review_queue(filtered)

    with explorer_tab:
        render_log_explorer(filtered)

    with quality_tab:
        st.subheader("Data quality and coverage")
        quality_columns = st.columns(4)
        quality_columns[0].metric(
            "Rows with invalid timestamps",
            f"{int(data['_timestamp'].isna().sum()):,}",
        )
        quality_columns[1].metric(
            "Rows with missing event IDs",
            f"{int(data['Id'].isna().sum()):,}",
        )
        quality_columns[2].metric(
            "Rows with empty messages",
            f"{int(data['Message'].fillna('').astype(str).str.strip().eq('').sum()):,}",
        )
        quality_columns[3].metric(
            "Exact duplicate rows",
            f"{int(data.drop(columns=['_timestamp', '_event_name']).duplicated().sum()):,}",
        )

        if valid_timestamps.empty:
            st.warning("No parseable timestamps were found; time-based analysis is unavailable.")
        else:
            st.write(
                f"Valid timestamps span **{valid_timestamps.min():%d %b %Y, %H:%M:%S}** "
                f"to **{valid_timestamps.max():%d %b %Y, %H:%M:%S}**."
            )
        st.caption(
            "Findings describe the rows in the selected CSV only. Missing or absent events "
            "cannot establish that no security issue occurred."
        )

    st.divider()
    st.caption(
        "System Log Analysis · Windows Security Event Log review · "
        "Use investigation context before treating an event as an incident."
    )


if __name__ == "__main__":
    main()
