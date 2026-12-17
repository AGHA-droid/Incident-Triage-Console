from __future__ import annotations

import json
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

from src.agent.graph import run_triage_agent
from src.agent.tools import TriageToolset
from src.rag.ingest import collect_documents
from src.rag.vector_store import SecurityVectorStore

load_dotenv()

st.set_page_config(
    page_title="SOC Incident Triage Workbench",
    page_icon="🛡️",
    layout="wide",
)

SEVERITY_COLORS: dict[str, str] = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#2563eb",
    "informational": "#475569",
}

st.markdown(
    """
    <style>
    .soc-banner {
        padding: 1rem 1.25rem;
        border-radius: 10px;
        background: linear-gradient(90deg, #0f172a 0%, #1e293b 100%);
        color: #f8fafc;
        margin-bottom: 1rem;
        border: 1px solid #334155;
    }
    .soc-banner h1 {
        margin: 0;
        font-size: 1.55rem;
        color: #f8fafc;
    }
    .soc-banner p {
        margin: 0.25rem 0 0 0;
        color: #cbd5e1;
        font-size: 0.92rem;
    }
    .sev-badge {
        display: inline-block;
        padding: 0.25rem 0.65rem;
        border-radius: 999px;
        font-weight: 700;
        font-size: 0.8rem;
        color: #ffffff;
        letter-spacing: 0.04em;
    }
    </style>
    <div class="soc-banner">
        <h1>🛡️ SOC Incident Triage Workbench</h1>
        <p>Metadata-filtered log retrieval, incident runbook RAG, and bounded tool-calling triage.</p>
    </div>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_toolset() -> TriageToolset:
    return TriageToolset(store=SecurityVectorStore())


toolset = get_toolset()

with st.sidebar:
    st.header("Knowledge Base")
    log_total = toolset.store.logs_collection.count()
    rb_total = toolset.store.runbooks_collection.count()

    c_a, c_b = st.columns(2)
    c_a.metric("Logs", log_total)
    c_b.metric("Runbooks", rb_total)

    if st.button("Re-seed Sample Data", use_container_width=True):
        logs, runbooks = collect_documents(Path("data/sample_logs"), Path("data/playbooks"))
        toolset.store.upsert_logs(logs)
        toolset.store.upsert_runbooks(runbooks)
        st.success(f"Indexed {len(logs)} logs and {len(runbooks)} runbook chunks.")
        st.rerun()

    st.divider()
    st.header("Agent Settings")
    max_steps = st.slider("Max Tool Steps", min_value=1, max_value=8, value=6)
    show_raw_args = st.toggle("Show full tool arguments", value=True)

presets = {
    "Custom prompt...": "",
    "SSH Brute Force + Sudo on web-prod-02": (
        "Investigate failed SSH logins from 185.220.101.44 followed by sudo on web-prod-02"
    ),
    "Internal Backup Key Login on app-prod-01": (
        "Check publickey SSH login for svc_backup from 10.0.4.12 on app-prod-01"
    ),
}

chosen_preset = st.selectbox("Quick Scenarios", list(presets.keys()))
initial_prompt = (
    presets["SSH Brute Force + Sudo on web-prod-02"]
    if chosen_preset == "Custom prompt..."
    else presets[chosen_preset]
)

with st.form("triage_form"):
    prompt = st.text_area(
        "Alert or Investigation Query",
        value=initial_prompt,
        height=85,
        placeholder="e.g., Investigate repeated failed SSH logins followed by privilege escalation...",
    )
    submitted = st.form_submit_button("Run Triage Investigation", type="primary")

if submitted:
    if not prompt.strip():
        st.warning("Please enter an investigation query first.")
    else:
        with st.spinner("Running bounded investigation across logs, playbooks, and IOCs..."):
            result = run_triage_agent(prompt=prompt.strip(), toolset=toolset, max_steps=max_steps)
        st.session_state["last_triage"] = result

if "last_triage" in st.session_state:
    result = st.session_state["last_triage"]
    report = result.report
    sev_key = report.severity_assessment.lower()
    sev_color = SEVERITY_COLORS.get(sev_key, "#475569")
    total_latency_ms = round(sum(step.latency_ms for step in result.tool_trace), 2)

    st.divider()
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.markdown("**Severity**")
        st.markdown(
            f'<span class="sev-badge" style="background:{sev_color};">{report.severity_assessment.upper()}</span>',
            unsafe_allow_html=True,
        )
    m2.metric("Confidence", f"{report.confidence_score:.0%}")
    m3.metric("Tool Steps", len(result.tool_trace))
    m4.metric("Tool Latency", f"{total_latency_ms} ms")

    tab_summary, tab_evidence, tab_trace, tab_json = st.tabs(
        ["📋 Triage Summary", "🔎 Evidence & Citations", "🧭 Agent Tool Trace", "{ } Raw JSON"]
    )

    with tab_summary:
        st.markdown("### Incident Summary")
        st.info(report.incident_summary)

        col_left, col_right = st.columns([1.1, 1])
        with col_left:
            st.markdown("### Recommended Actions")
            if report.recommended_actions:
                for act in report.recommended_actions:
                    prio = act.priority.upper()
                    st.markdown(f"- **`[{prio}]`** *{act.owner}* — {act.action}")
            else:
                st.caption("No recommended actions returned.")

            if report.missing_context:
                st.markdown("### Telemetry & Context Gaps")
                for gap in report.missing_context:
                    st.markdown(f"- {gap}")

        with col_right:
            st.markdown("### Investigation Hypotheses")
            if report.hypotheses:
                for hyp in report.hypotheses:
                    with st.container(border=True):
                        st.markdown(f"**{hyp.title}**")
                        st.caption(f"MITRE Tactic: `{hyp.mitre_tactic}` • Likelihood: `{hyp.likelihood}`")
                        st.write(hyp.rationale)
            else:
                st.caption("No hypotheses generated.")

    with tab_evidence:
        source_filter = st.multiselect(
            "Filter by Source Type",
            options=["log", "runbook", "ioc"],
            default=["log", "runbook", "ioc"],
        )
        filtered_cits = [c for c in report.citations if c.source_type in source_filter]
        st.caption(f"Showing {len(filtered_cits)} of {len(report.citations)} citations")

        for cit in filtered_cits:
            with st.container(border=True):
                header_bits = [f"**`{cit.source_type.upper()}`**", f"`{cit.identifier}`"]
                if cit.timestamp:
                    header_bits.append(f"🕒 `{cit.timestamp}`")
                st.markdown(" • ".join(header_bits))
                st.code(cit.excerpt, language="text")

    with tab_trace:
        if result.tool_trace:
            table_data = [
                {
                    "Step": item.step,
                    "Tool": item.tool_name,
                    "Result": item.result_summary,
                    "Latency (ms)": item.latency_ms,
                    **({"Arguments": json.dumps(item.arguments)} if show_raw_args else {}),
                }
                for item in result.tool_trace
            ]
            st.dataframe(table_data, use_container_width=True, hide_index=True)

            for item in result.tool_trace:
                with st.expander(f"Step {item.step}: `{item.tool_name}` ({item.latency_ms} ms)"):
                    st.write("**Summary:**", item.result_summary)
                    st.json(item.arguments)
        else:
            st.caption("No tool calls recorded.")

    with tab_json:
        payload_dict = result.model_dump()
        st.download_button(
            label="Download Triage JSON",
            data=json.dumps(payload_dict, indent=2),
            file_name="triage_report.json",
            mime="application/json",
        )
        st.json(payload_dict)
