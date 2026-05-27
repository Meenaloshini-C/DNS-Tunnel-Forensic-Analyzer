#!/usr/bin/env python3

from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from scripts.toolkit_engine import run_full_pipeline, generate_comparison_report


ROOT_DIR = Path(__file__).resolve().parent
PCAP_DIR = ROOT_DIR / "pcap"
UPLOAD_DIR = ROOT_DIR / "uploaded_pcaps"


st.set_page_config(
    page_title="DNS Tunnel Forensic Analyzer",
    layout="wide"
)

st.title("DNS Tunnel Forensic Analyzer")
st.caption("Local web-based forensic toolkit for DNS tunneling and covert DNS communication analysis.")

st.markdown("""
This tool integrates **TShark, Zeek, Suricata, and Python-based custom forensic modules**.
It preserves PCAP evidence, extracts DNS artefacts, generates logs, applies DNS tunneling detection,
correlates evidence, and produces report-ready outputs.
""")

UPLOAD_DIR.mkdir(exist_ok=True)

st.sidebar.header("Tool Mode")

tool_mode = st.sidebar.radio(
    "Choose analysis mode",
    [
        "Single PCAP Analysis",
        "Default Suspicious vs Normal Comparison"
    ]
)


def show_single_case_results(results):
    st.success("Analysis completed successfully.")

    st.subheader("Evidence Preservation")
    st.write(f"**SHA-256:** `{results['evidence_hash']}`")
    st.write(f"**Case output folder:** `{results['case_dir']}`")

    st.subheader("Detection Summary")
    summary_df = pd.read_csv(results["detection_summary"])
    st.dataframe(summary_df, use_container_width=True)

    st.subheader("Detection Report Preview")
    report_df = pd.read_csv(results["detection_report"])
    st.dataframe(report_df.head(25), use_container_width=True)

    st.subheader("IOC Summary")
    ioc_path = Path(results["ioc_summary"])
    if ioc_path.exists() and ioc_path.stat().st_size > 0:
        try:
            ioc_df = pd.read_csv(ioc_path)
            if ioc_df.empty:
                st.info("No high-risk IOC summary generated for this case.")
            else:
                st.dataframe(ioc_df, use_container_width=True)
        except pd.errors.EmptyDataError:
            st.info("No high-risk IOC summary generated for this case.")
    else:
        st.info("No high-risk IOC summary generated for this case.")

    st.subheader("Evidence Timeline Preview")
    timeline_path = Path(results["timeline"])
    if timeline_path.exists() and timeline_path.stat().st_size > 0:
        timeline_df = pd.read_csv(timeline_path)
        st.dataframe(timeline_df.head(25), use_container_width=True)
    else:
        st.info("No timeline rows generated.")

    st.subheader("Final Forensic Summary")
    with open(results["final_summary"], "r", encoding="utf-8") as file:
        st.text(file.read())

    pdf_path = Path(results.get("final_pdf", ""))
    if pdf_path.exists():
        with open(pdf_path, "rb") as pdf_file:
            st.download_button(
                label="Download Final PDF Report",
                data=pdf_file,
                file_name=pdf_path.name,
                mime="application/pdf"
            )

    st.subheader("Generated Charts")
    charts_dir = Path(results["charts_dir"])
    chart_files = [
        "risk_level_distribution.png",
        "top_base_domains.png",
        "query_type_distribution.png",
        "suspicious_score_distribution.png",
        "top_detection_reasons.png",
    ]

    for chart in chart_files:
        chart_path = charts_dir / chart
        if chart_path.exists():
            st.image(str(chart_path), caption=chart, use_container_width=True)


def show_comparison_results(comparison_results):
    st.success("Default suspicious vs normal comparison completed successfully.")

    st.subheader("Comparison Output Folder")
    st.write(f"`{comparison_results['comparison_dir']}`")

    st.subheader("Comparison Summary Table")
    comparison_df = pd.read_csv(comparison_results["comparison_csv"])
    st.dataframe(comparison_df, use_container_width=True)

    st.subheader("Comparison Charts")

    chart_items = [
        ("High-Risk DNS Rows: Suspicious vs Normal", comparison_results["high_risk_chart"]),
        ("Average Suspicious Score: Suspicious vs Normal", comparison_results["average_score_chart"]),
        ("Risk Distribution Comparison", comparison_results["risk_distribution_chart"]),
    ]

    for title, chart_path in chart_items:
        chart_path = Path(chart_path)
        if chart_path.exists():
            st.image(str(chart_path), caption=title, use_container_width=True)

    st.subheader("Comparison Report")
    comparison_md = Path(comparison_results["comparison_md"])
    if comparison_md.exists():
        with open(comparison_md, "r", encoding="utf-8") as file:
            st.markdown(file.read())


if tool_mode == "Single PCAP Analysis":
    st.sidebar.header("Input PCAP Selection")

    pcap_option = st.sidebar.radio(
        "Choose input type",
        [
            "Suspicious sample PCAP",
            "Normal baseline sample PCAP",
            "Upload new PCAP"
        ]
    )

    selected_pcap = None
    dataset_label = "case"

    if pcap_option == "Suspicious sample PCAP":
        selected_pcap = PCAP_DIR / "suspicious_dnscat2_1hr.pcap"
        dataset_label = "suspicious"

    elif pcap_option == "Normal baseline sample PCAP":
        selected_pcap = PCAP_DIR / "normal_ctu_dns.pcap"
        dataset_label = "normal"

    else:
        uploaded_file = st.sidebar.file_uploader("Upload PCAP file", type=["pcap", "cap"])
        if uploaded_file is not None:
            selected_pcap = UPLOAD_DIR / uploaded_file.name
            with open(selected_pcap, "wb") as file:
                file.write(uploaded_file.read())
            dataset_label = "uploaded"

    default_case_name = f"{dataset_label}_case_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    case_name = st.sidebar.text_input("Case folder name", value=default_case_name)

    run_button = st.sidebar.button("Run Single PCAP Analysis")

    if selected_pcap is None:
        st.warning("Please select or upload a PCAP file.")
    else:
        st.subheader("Selected Evidence")
        st.write(f"**PCAP file:** `{selected_pcap}`")
        st.write(f"**Dataset label:** `{dataset_label}`")

    if run_button:
        if selected_pcap is None:
            st.error("No PCAP file selected.")
        else:
            with st.spinner("Running forensic analysis pipeline..."):
                try:
                    results = run_full_pipeline(
                        selected_pcap,
                        case_name,
                        dataset_label=dataset_label
                    )
                    show_single_case_results(results)
                except Exception as error:
                    st.error("Analysis failed.")
                    st.exception(error)


else:
    st.subheader("Default Suspicious vs Normal PCAP Comparison")

    st.markdown("""
This mode runs the full analysis pipeline on the default **suspicious DNS tunneling PCAP**
and the default **normal DNS baseline PCAP**, then generates comparison charts.

This is useful for validating the tool because it shows whether the detector can separate
DNS tunneling-style traffic from normal DNS traffic.
""")

    suspicious_pcap = PCAP_DIR / "suspicious_dnscat2_1hr.pcap"
    normal_pcap = PCAP_DIR / "normal_ctu_dns.pcap"

    st.write(f"**Suspicious PCAP:** `{suspicious_pcap}`")
    st.write(f"**Normal PCAP:** `{normal_pcap}`")

    comparison_name = st.sidebar.text_input(
        "Comparison output folder name",
        value=f"default_pcap_comparison_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    )

    run_comparison_button = st.sidebar.button("Run Default Comparison")

    if run_comparison_button:
        with st.spinner("Running suspicious and normal PCAP pipelines, then generating comparison charts..."):
            try:
                suspicious_results = run_full_pipeline(
                    suspicious_pcap,
                    f"{comparison_name}_suspicious_case",
                    dataset_label="suspicious"
                )

                normal_results = run_full_pipeline(
                    normal_pcap,
                    f"{comparison_name}_normal_case",
                    dataset_label="normal"
                )

                comparison_results = generate_comparison_report(
                    suspicious_results,
                    normal_results,
                    output_name=comparison_name
                )

                show_comparison_results(comparison_results)

            except Exception as error:
                st.error("Comparison analysis failed.")
                st.exception(error)


st.markdown("---")

st.markdown("""
### Toolkit Modules

1. **TShark Export** - Extracts packet-level DNS fields from PCAP evidence.  
2. **Zeek Logs** - Generates `dns.log` and `conn.log` for forensic network artefacts.  
3. **Suricata Events** - Generates IDS-style `eve.json` DNS and flow events.  
4. **Feature Extraction** - Calculates query length, label count, max label length, entropy, and base domain.  
5. **DNS Tunneling Detection** - Applies custom suspicious scoring logic.  
6. **Evidence Correlation** - Links detector output with Zeek and Suricata artefacts.  
7. **Final Report Generator** - Produces summaries, charts, IOC outputs, conclusions, and PDF reports.  
8. **Comparison Mode** - Compares suspicious and normal PCAPs to validate the detector and reduce false positives.
""")
