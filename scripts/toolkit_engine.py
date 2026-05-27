#!/usr/bin/env python3

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    Image,
    PageBreak,
)


ROOT_DIR = Path(__file__).resolve().parents[1]
CASE_OUTPUTS_DIR = ROOT_DIR / "case_outputs"


# ---------------------------------------------------------------------
# General helpers
# ---------------------------------------------------------------------

def make_case_dirs(case_name):
    case_dir = CASE_OUTPUTS_DIR / case_name

    dirs = {
        "case": case_dir,
        "evidence": case_dir / "evidence",
        "tshark": case_dir / "tshark",
        "zeek": case_dir / "zeek",
        "suricata": case_dir / "suricata",
        "feature": case_dir / "01_feature_extraction",
        "detection": case_dir / "02_detection",
        "correlation": case_dir / "03_correlation",
        "report": case_dir / "04_final_report",
        "charts": case_dir / "04_final_report" / "charts",
    }

    for directory in dirs.values():
        directory.mkdir(parents=True, exist_ok=True)

    return dirs


def run_command(command, cwd=None):
    result = subprocess.run(
        command,
        cwd=cwd,
        shell=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    combined_output = ""
    if result.stdout:
        combined_output += result.stdout
    if result.stderr:
        combined_output += "\n[STDERR]\n" + result.stderr
    return result.returncode, combined_output, result.stdout, result.stderr


def find_executable(name, fallback=None):
    from shutil import which

    found = which(name)
    if found:
        return found

    if fallback and Path(fallback).exists():
        return fallback

    return name


def sha256_file(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as file:
        for block in iter(lambda: file.read(65536), b""):
            sha256.update(block)
    return sha256.hexdigest()


def safe_read_csv(path):
    path = Path(path)
    if not path.exists() or path.stat().st_size == 0:
        return pd.DataFrame()

    try:
        return pd.read_csv(path).fillna("")
    except pd.errors.EmptyDataError:
        return pd.DataFrame()


# ---------------------------------------------------------------------
# Evidence preservation
# ---------------------------------------------------------------------

def preserve_evidence(pcap_path, dirs):
    pcap_path = Path(pcap_path)
    copied_pcap = dirs["evidence"] / pcap_path.name
    shutil.copy2(pcap_path, copied_pcap)

    file_hash = sha256_file(copied_pcap)

    evidence_note = dirs["evidence"] / "evidence_hash.txt"
    with open(evidence_note, "w", encoding="utf-8") as file:
        file.write("DNS Tunnel Forensic Analyzer - Evidence Preservation\n")
        file.write("=" * 70 + "\n")
        file.write(f"Evidence file: {copied_pcap.name}\n")
        file.write(f"Evidence path: {copied_pcap}\n")
        file.write(f"File size bytes: {copied_pcap.stat().st_size}\n")
        file.write(f"SHA-256: {file_hash}\n")
        file.write(f"Preserved at: {datetime.now().isoformat()}\n")

    return copied_pcap, file_hash


# ---------------------------------------------------------------------
# TShark, Zeek, Suricata
# ---------------------------------------------------------------------

def tshark_dns_export(pcap_path, dirs):
    output_file = dirs["tshark"] / "dns_fields.tsv"
    run_log = dirs["tshark"] / "tshark_run_output.txt"

    tshark_bin = find_executable("tshark")

    command = (
        f'"{tshark_bin}" -r "{pcap_path}" -Y "dns.qry.name" -T fields '
        "-e frame.time_epoch "
        "-e ip.src "
        "-e ip.dst "
        "-e dns.qry.name "
        "-e dns.qry.type "
        "-e dns.flags.rcode"
    )

    return_code, combined, stdout, stderr = run_command(command)

    with open(output_file, "w", encoding="utf-8") as file:
        file.write("timestamp\tsource_ip\tdestination_ip\tdns_query\tdns_query_type\tdns_response_code\n")
        file.write(stdout)

    with open(run_log, "w", encoding="utf-8") as file:
        file.write(f"Command: {command}\n")
        file.write(f"Return code: {return_code}\n\n")
        file.write(combined)

    return output_file


def generate_zeek_logs(pcap_path, dirs):
    zeek_bin = find_executable("zeek", fallback="/opt/zeek/bin/zeek")
    command = f'"{zeek_bin}" -Cr "{pcap_path}"'

    return_code, combined, stdout, stderr = run_command(command, cwd=dirs["zeek"])

    log_file = dirs["zeek"] / "zeek_run_output.txt"
    with open(log_file, "w", encoding="utf-8") as file:
        file.write(f"Command: {command}\n")
        file.write(f"Return code: {return_code}\n\n")
        file.write(combined)

    return dirs["zeek"]


def generate_suricata_events(pcap_path, dirs):
    suricata_bin = find_executable("suricata")
    command = f'"{suricata_bin}" -r "{pcap_path}" -l "{dirs["suricata"]}"'

    return_code, combined, stdout, stderr = run_command(command)

    log_file = dirs["suricata"] / "suricata_run_output.txt"
    with open(log_file, "w", encoding="utf-8") as file:
        file.write(f"Command: {command}\n")
        file.write(f"Return code: {return_code}\n\n")
        file.write(combined)

    return dirs["suricata"] / "eve.json"


# ---------------------------------------------------------------------
# Script 1 - DNS feature extraction
# ---------------------------------------------------------------------

def calculate_entropy(text):
    if not isinstance(text, str) or text == "":
        return 0.0

    frequency = Counter(text)
    entropy = 0.0
    text_length = len(text)

    for count in frequency.values():
        probability = count / text_length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def get_labels(query):
    if not isinstance(query, str):
        return []
    return [label for label in query.strip(".").split(".") if label]


def get_base_domain(query):
    labels = get_labels(query)
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return query


def feature_extraction(tshark_tsv, dirs, dataset_label="case"):
    input_path = Path(tshark_tsv)
    output_path = dirs["feature"] / "clean_dns_features.csv"

    df = pd.read_csv(input_path, sep="\t", dtype=str).fillna("")
    df.columns = [col.strip() for col in df.columns]

    feature_rows = []

    for _, row in df.iterrows():
        query = row.get("dns_query", "").strip()
        labels = get_labels(query)

        feature_rows.append({
            "dataset": dataset_label,
            "timestamp": row.get("timestamp", ""),
            "source_ip": row.get("source_ip", ""),
            "destination_ip": row.get("destination_ip", ""),
            "dns_query": query,
            "base_domain": get_base_domain(query),
            "dns_query_type": row.get("dns_query_type", ""),
            "dns_response_code": row.get("dns_response_code", ""),
            "query_length": len(query),
            "label_count": len(labels),
            "max_label_length": max([len(label) for label in labels], default=0),
            "entropy": calculate_entropy(query),
        })

    output_df = pd.DataFrame(feature_rows)
    output_df.to_csv(output_path, index=False)

    return output_path


# ---------------------------------------------------------------------
# Script 2 - DNS tunneling detection
# ---------------------------------------------------------------------

SUSPICIOUS_QTYPES = {
    "16": "TXT query can be abused for data transfer",
    "15": "MX query is unusual for repeated client-side tunneling patterns",
    "5": "CNAME query can be used in tunneling-style redirection patterns",
}


QTYPE_NAMES = {
    "1": "A",
    "5": "CNAME",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
}


def qtype_display(value):
    value = str(value)
    return QTYPE_NAMES.get(value, value)


def is_hex_like(text):
    if not isinstance(text, str) or len(text) < 16:
        return False

    text = text.lower()
    hex_chars = sum(1 for char in text if char in "0123456789abcdef")
    return (hex_chars / len(text)) >= 0.85


def first_label(query):
    if not isinstance(query, str) or query == "":
        return ""
    return query.strip(".").split(".")[0]


def risk_level(score):
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "NORMAL"


def score_row(row, domain_counts):
    score = 0
    reasons = []

    query = str(row.get("dns_query", ""))
    base_domain = str(row.get("base_domain", ""))
    qtype = str(row.get("dns_query_type", "")).strip()
    rcode = str(row.get("dns_response_code", "")).strip()

    query_length = int(row.get("query_length", 0))
    max_label_length = int(row.get("max_label_length", 0))
    label_count = int(row.get("label_count", 0))
    entropy = float(row.get("entropy", 0.0))

    label = first_label(query)
    repeated_count = domain_counts.get(base_domain, 0)

    if query_length >= 90:
        score += 20
        reasons.append("very long DNS query")
    elif query_length >= 60:
        score += 12
        reasons.append("long DNS query")

    if max_label_length >= 45:
        score += 25
        reasons.append("very long DNS label")
    elif max_label_length >= 30:
        score += 15
        reasons.append("long DNS label")

    if entropy >= 4.0:
        score += 20
        reasons.append("high entropy/random-looking query")
    elif entropy >= 3.5:
        score += 10
        reasons.append("moderate entropy")

    if qtype in SUSPICIOUS_QTYPES:
        score += 12
        reasons.append(SUSPICIOUS_QTYPES[qtype])

    if repeated_count >= 1000:
        score += 20
        reasons.append("very high repeated queries to same base domain")
    elif repeated_count >= 100:
        score += 12
        reasons.append("repeated queries to same base domain")
    elif repeated_count >= 20:
        score += 6
        reasons.append("multiple queries to same base domain")

    if label_count >= 5:
        score += 8
        reasons.append("many DNS labels/subdomains")

    if is_hex_like(label):
        score += 15
        reasons.append("hex-like encoded first label")

    if rcode == "3":
        score += 10
        reasons.append("NXDOMAIN response observed")

    score = min(score, 100)

    if not reasons:
        reasons.append("no strong tunneling indicator")

    return score, risk_level(score), "; ".join(reasons)


def dns_tunneling_detection(feature_csv, dirs):
    df = pd.read_csv(feature_csv).fillna("")

    domain_counts = df["base_domain"].value_counts().to_dict()

    scores = []
    levels = []
    reasons = []

    for _, row in df.iterrows():
        score, level, reason = score_row(row, domain_counts)
        scores.append(score)
        levels.append(level)
        reasons.append(reason)

    df["suspicious_score"] = scores
    df["risk_level"] = levels
    df["detection_reasons"] = reasons
    df["dns_query_type_name"] = df["dns_query_type"].astype(str).map(qtype_display)

    df = df.sort_values(
        by=["suspicious_score", "query_length", "entropy"],
        ascending=[False, False, False],
    )

    report_file = dirs["detection"] / "detection_report.csv"
    summary_file = dirs["detection"] / "detection_summary.csv"
    reasons_file = dirs["detection"] / "top_detection_reasons.csv"

    df.to_csv(report_file, index=False)

    summary = pd.DataFrame([{
        "total_dns_rows": len(df),
        "high_risk_rows": int((df["risk_level"] == "HIGH").sum()),
        "medium_risk_rows": int((df["risk_level"] == "MEDIUM").sum()),
        "low_risk_rows": int((df["risk_level"] == "LOW").sum()),
        "normal_rows": int((df["risk_level"] == "NORMAL").sum()),
        "average_score": round(df["suspicious_score"].mean(), 2) if len(df) else 0,
        "maximum_score": int(df["suspicious_score"].max()) if len(df) else 0,
        "top_base_domain": df["base_domain"].mode().iloc[0] if len(df) else "",
        "top_source_ip": df["source_ip"].mode().iloc[0] if len(df) else "",
        "top_destination_ip": df["destination_ip"].mode().iloc[0] if len(df) else "",
    }])

    summary.to_csv(summary_file, index=False)

    reason_counter = Counter()
    for reason_text in df["detection_reasons"].astype(str):
        for reason in [r.strip() for r in reason_text.split(";") if r.strip()]:
            reason_counter[reason] += 1

    reason_df = pd.DataFrame(
        [{"reason": reason, "count": count} for reason, count in reason_counter.most_common()]
    )
    reason_df.to_csv(reasons_file, index=False)

    return report_file, summary_file


# ---------------------------------------------------------------------
# Script 3 - Evidence correlation
# ---------------------------------------------------------------------

def read_zeek_log(path):
    path = Path(path)
    if not path.exists():
        return pd.DataFrame()

    fields = None
    rows = []

    with open(path, "r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            line = line.rstrip("\n")

            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue

            if line.startswith("#"):
                continue

            if fields:
                values = line.split("\t")
                if len(values) < len(fields):
                    values += [""] * (len(fields) - len(values))
                rows.append(values[:len(fields)])

    if not fields:
        return pd.DataFrame()

    return pd.DataFrame(rows, columns=fields)


def normalise_query(query):
    if not isinstance(query, str):
        return ""
    return query.strip().strip(".")


def extract_suricata_dns_queries(eve_path):
    eve_path = Path(eve_path)
    dns_queries = set()
    event_counts = Counter()

    if not eve_path.exists():
        return dns_queries, event_counts

    with open(eve_path, "r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            event_type = event.get("event_type", "")
            event_counts[event_type] += 1

            if event_type == "dns":
                dns_data = event.get("dns", {})
                possible_names = []

                if isinstance(dns_data, dict):
                    for key in ["rrname", "query"]:
                        if key in dns_data:
                            possible_names.append(dns_data.get(key))

                    if isinstance(dns_data.get("queries"), list):
                        for q in dns_data["queries"]:
                            if isinstance(q, dict):
                                possible_names.append(q.get("rrname"))
                                possible_names.append(q.get("query"))

                    if isinstance(dns_data.get("answers"), list):
                        for ans in dns_data["answers"]:
                            if isinstance(ans, dict):
                                possible_names.append(ans.get("rrname"))

                for name in possible_names:
                    if name:
                        dns_queries.add(normalise_query(str(name)))

    return dns_queries, event_counts


def evidence_correlation(detection_report, dirs):
    detection_df = pd.read_csv(detection_report).fillna("")

    zeek_dns = read_zeek_log(dirs["zeek"] / "dns.log")
    zeek_conn = read_zeek_log(dirs["zeek"] / "conn.log")
    suricata_queries, event_counts = extract_suricata_dns_queries(dirs["suricata"] / "eve.json")

    zeek_queries = set()
    if not zeek_dns.empty and "query" in zeek_dns.columns:
        zeek_queries = set(zeek_dns["query"].astype(str).map(normalise_query).tolist())

    useful_rows = detection_df[
        detection_df["risk_level"].isin(["HIGH", "MEDIUM"])
    ].copy()

    useful_rows = useful_rows.sort_values(
        by=["risk_level", "suspicious_score", "query_length", "entropy"],
        ascending=[True, False, False, False],
    ).head(500)

    timeline_rows = []

    for _, row in useful_rows.iterrows():
        query = normalise_query(row.get("dns_query", ""))
        base_domain = str(row.get("base_domain", ""))

        zeek_match = "YES" if query in zeek_queries else "NO"

        suricata_match = "NO"
        if query in suricata_queries:
            suricata_match = "YES"
        elif base_domain and any(base_domain in q for q in suricata_queries):
            suricata_match = "YES_BASE_DOMAIN"

        evidence_sources = ["Python detector", "TShark export"]
        if zeek_match == "YES":
            evidence_sources.append("Zeek dns.log")
        if suricata_match in ["YES", "YES_BASE_DOMAIN"]:
            evidence_sources.append("Suricata eve.json")

        timeline_rows.append({
            "timestamp": row.get("timestamp", ""),
            "source_ip": row.get("source_ip", ""),
            "destination_ip": row.get("destination_ip", ""),
            "dns_query": query,
            "base_domain": base_domain,
            "dns_query_type": row.get("dns_query_type", ""),
            "dns_query_type_name": row.get("dns_query_type_name", qtype_display(row.get("dns_query_type", ""))),
            "risk_level": row.get("risk_level", ""),
            "suspicious_score": row.get("suspicious_score", ""),
            "detection_reasons": row.get("detection_reasons", ""),
            "zeek_dns_match": zeek_match,
            "suricata_dns_match": suricata_match,
            "evidence_sources": " | ".join(evidence_sources),
        })

    timeline_df = pd.DataFrame(timeline_rows)
    timeline_file = dirs["correlation"] / "evidence_timeline.csv"
    timeline_df.to_csv(timeline_file, index=False)

    high_df = detection_df[detection_df["risk_level"] == "HIGH"].copy()
    ioc_rows = []

    if not high_df.empty:
        grouped = high_df.groupby(["base_domain", "source_ip", "destination_ip"])

        for (base_domain, source_ip, destination_ip), group in grouped:
            query_type_counts = Counter(group["dns_query_type"].astype(str))
            readable_qtypes = []
            for qtype, count in query_type_counts.items():
                readable_qtypes.append(f"{qtype_display(qtype)}({qtype}):{count}")

            ioc_rows.append({
                "base_domain": base_domain,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "high_risk_count": len(group),
                "average_score": round(group["suspicious_score"].astype(float).mean(), 2),
                "maximum_score": int(group["suspicious_score"].astype(float).max()),
                "query_types_observed": "; ".join(readable_qtypes),
                "example_query": group["dns_query"].iloc[0],
                "forensic_interpretation": "High-risk DNS tunneling indicator group",
            })

    ioc_df = pd.DataFrame(ioc_rows)
    if not ioc_df.empty:
        ioc_df = ioc_df.sort_values(
            by=["high_risk_count", "maximum_score"],
            ascending=[False, False],
        )

    ioc_file = dirs["correlation"] / "ioc_summary.csv"
    ioc_df.to_csv(ioc_file, index=False)

    correlation_summary = pd.DataFrame([{
        "timeline_rows": len(timeline_df),
        "ioc_rows": len(ioc_df),
        "zeek_dns_queries": len(zeek_queries),
        "zeek_conn_rows": len(zeek_conn),
        "suricata_dns_events": event_counts.get("dns", 0),
        "suricata_flow_events": event_counts.get("flow", 0),
        "suricata_alert_events": event_counts.get("alert", 0),
    }])

    correlation_summary_file = dirs["correlation"] / "correlation_summary.csv"
    correlation_summary.to_csv(correlation_summary_file, index=False)

    return timeline_file, ioc_file, correlation_summary_file


# ---------------------------------------------------------------------
# Script 4 - Enhanced forensic report generator
# ---------------------------------------------------------------------

def extract_reason_counts(detection_df):
    counter = Counter()

    if "detection_reasons" not in detection_df.columns:
        return pd.DataFrame()

    for reason_text in detection_df["detection_reasons"].astype(str):
        for reason in [r.strip() for r in reason_text.split(";") if r.strip()]:
            counter[reason] += 1

    return pd.DataFrame(
        [{"reason": reason, "count": count} for reason, count in counter.most_common()]
    )


def save_chart_risk_distribution(detection_df, chart_path):
    risk_order = ["HIGH", "MEDIUM", "LOW", "NORMAL"]
    counts = detection_df["risk_level"].value_counts().reindex(risk_order, fill_value=0)

    plt.figure(figsize=(8, 4.5))
    counts.plot(kind="bar")
    plt.title("Risk Level Distribution")
    plt.xlabel("Risk Level")
    plt.ylabel("Number of DNS Records")
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()


def save_chart_top_domains(detection_df, chart_path):
    top_domains = detection_df["base_domain"].value_counts().head(10)

    plt.figure(figsize=(9, 4.8))
    top_domains.plot(kind="bar")
    plt.title("Top Base Domains")
    plt.xlabel("Base Domain")
    plt.ylabel("DNS Query Count")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()


def save_chart_query_types(detection_df, chart_path):
    qtypes = detection_df["dns_query_type"].astype(str).map(qtype_display)
    counts = qtypes.value_counts().head(10)

    plt.figure(figsize=(8, 4.5))
    counts.plot(kind="bar")
    plt.title("DNS Query Type Distribution")
    plt.xlabel("DNS Query Type")
    plt.ylabel("Count")
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()


def save_chart_score_distribution(detection_df, chart_path):
    plt.figure(figsize=(8, 4.5))
    detection_df["suspicious_score"].astype(float).plot(kind="hist", bins=20)
    plt.title("Suspicious Score Distribution")
    plt.xlabel("Suspicious Score")
    plt.ylabel("Frequency")
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()


def save_chart_top_reasons(reason_df, chart_path):
    if reason_df.empty:
        return

    top_reasons = reason_df.head(8).set_index("reason")["count"]

    plt.figure(figsize=(10, 5))
    top_reasons.plot(kind="bar")
    plt.title("Top Detection Reasons")
    plt.xlabel("Detection Reason")
    plt.ylabel("Count")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close()


def create_markdown_report(
    final_md,
    case_name,
    evidence_hash,
    pcap_name,
    detection_summary_df,
    correlation_summary_df,
    ioc_df,
    reason_df,
):
    summary = detection_summary_df.iloc[0].to_dict() if not detection_summary_df.empty else {}
    corr = correlation_summary_df.iloc[0].to_dict() if not correlation_summary_df.empty else {}

    high_risk = int(summary.get("high_risk_rows", 0) or 0)

    if high_risk > 0:
        conclusion = (
            "The analysed PCAP shows behaviour consistent with DNS tunneling or covert DNS communication. "
            "This conclusion is based on high-risk DNS records, repeated base-domain activity, "
            "long/random-looking DNS labels, suspicious query types, and multi-source artefact correlation."
        )
    else:
        conclusion = (
            "The analysed PCAP does not show strong DNS tunneling behaviour based on the current rule-based scoring logic. "
            "The result should still be interpreted with the dataset scope and false-positive limitations in mind."
        )

    with open(final_md, "w", encoding="utf-8") as file:
        file.write("# DNS Tunnel Forensic Analyzer - Final Report\n\n")

        file.write("## 1. Case Information\n\n")
        file.write(f"- Case name: `{case_name}`\n")
        file.write(f"- Evidence file: `{pcap_name}`\n")
        file.write(f"- SHA-256: `{evidence_hash}`\n")
        file.write(f"- Report generated: `{datetime.now().isoformat()}`\n\n")

        file.write("## 2. Detection Summary\n\n")
        for key, value in summary.items():
            file.write(f"- {key}: {value}\n")
        file.write("\n")

        file.write("## 3. Correlation Summary\n\n")
        for key, value in corr.items():
            file.write(f"- {key}: {value}\n")
        file.write("\n")

        file.write("## 4. Top IOC Summary\n\n")
        if ioc_df.empty:
            file.write("No high-risk IOC groups were generated.\n\n")
        else:
            file.write("| Base Domain | Source IP | Destination IP | High Risk Count | Average Score | Query Types |\n")
            file.write("|---|---|---|---:|---:|---|\n")
            for _, row in ioc_df.head(10).iterrows():
                file.write(
                    f"| {row.get('base_domain', '')} | {row.get('source_ip', '')} | "
                    f"{row.get('destination_ip', '')} | {row.get('high_risk_count', '')} | "
                    f"{row.get('average_score', '')} | {row.get('query_types_observed', '')} |\n"
                )
            file.write("\n")

        file.write("## 5. Top Detection Reasons\n\n")
        if reason_df.empty:
            file.write("No detection reason summary available.\n\n")
        else:
            for _, row in reason_df.head(10).iterrows():
                file.write(f"- {row['reason']}: {row['count']}\n")
            file.write("\n")

        file.write("## 6. Forensic Conclusion\n\n")
        file.write(conclusion + "\n\n")

        file.write("## 7. Recommended Countermeasures\n\n")
        file.write("- Monitor long and high-entropy DNS queries.\n")
        file.write("- Alert on repeated TXT, MX, and CNAME query patterns.\n")
        file.write("- Restrict direct external DNS access from endpoints.\n")
        file.write("- Force clients to use monitored internal DNS resolvers.\n")
        file.write("- Use Zeek and Suricata for DNS visibility and correlation.\n")
        file.write("- Add custom detection rules for DNS tunneling indicators.\n")
        file.write("- Investigate hosts generating repeated suspicious DNS patterns.\n\n")

        file.write("## 8. Limitations\n\n")
        file.write("- This is offline PCAP analysis, not live enterprise monitoring.\n")
        file.write("- Encrypted DNS such as DoH or DoT would reduce DNS query visibility.\n")
        file.write("- Some legitimate services may generate unusual DNS patterns, so baseline comparison is important.\n")
        file.write("- The current scoring approach is rule-based and should be tuned for each environment.\n")


def pdf_header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.drawString(1.5 * cm, 1.0 * cm, "DNS Tunnel Forensic Analyzer")
    canvas.drawRightString(19.5 * cm, 1.0 * cm, f"Page {doc.page}")
    canvas.restoreState()


def create_pdf_report(
    pdf_path,
    case_name,
    evidence_hash,
    pcap_name,
    detection_summary_df,
    correlation_summary_df,
    ioc_df,
    reason_df,
    chart_paths,
):
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "CustomTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=18,
        leading=22,
        spaceAfter=14,
    )

    heading_style = ParagraphStyle(
        "CustomHeading",
        parent=styles["Heading1"],
        fontSize=13,
        leading=16,
        spaceBefore=12,
        spaceAfter=8,
    )

    body_style = ParagraphStyle(
        "CustomBody",
        parent=styles["BodyText"],
        alignment=TA_LEFT,
        fontSize=9.5,
        leading=13,
        spaceAfter=6,
    )

    small_style = ParagraphStyle(
        "Small",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
    )

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        rightMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
    )

    story = []

    story.append(Paragraph("DNS Tunnel Forensic Analyzer", title_style))
    story.append(Paragraph("Final Forensic Analysis Report", styles["Heading2"]))
    story.append(Spacer(1, 8))

    summary = detection_summary_df.iloc[0].to_dict() if not detection_summary_df.empty else {}
    corr = correlation_summary_df.iloc[0].to_dict() if not correlation_summary_df.empty else {}

    high_risk = int(summary.get("high_risk_rows", 0) or 0)

    if high_risk > 0:
        conclusion = (
            "The analysed PCAP shows behaviour consistent with DNS tunneling or covert DNS communication. "
            "This conclusion is based on high-risk DNS records, repeated base-domain activity, long/random-looking "
            "DNS labels, suspicious query types, and multi-source artefact correlation."
        )
    else:
        conclusion = (
            "The analysed PCAP does not show strong DNS tunneling behaviour based on the current rule-based scoring logic."
        )

    case_table_data = [
        ["Case name", str(case_name)],
        ["Evidence file", str(pcap_name)],
        ["SHA-256", str(evidence_hash)],
        ["Report generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
    ]

    story.append(Paragraph("1. Case Information", heading_style))
    story.append(make_key_value_table(case_table_data))
    story.append(Spacer(1, 8))

    story.append(Paragraph("2. Detection Summary", heading_style))
    detection_table_data = [["Metric", "Value"]]
    for key, value in summary.items():
        detection_table_data.append([str(key), str(value)])
    story.append(make_key_value_table(detection_table_data, has_header=True))
    story.append(Spacer(1, 8))

    story.append(Paragraph("3. Correlation Summary", heading_style))
    corr_table_data = [["Metric", "Value"]]
    for key, value in corr.items():
        corr_table_data.append([str(key), str(value)])
    story.append(make_key_value_table(corr_table_data, has_header=True))
    story.append(Spacer(1, 8))

    story.append(Paragraph("4. IOC Summary", heading_style))
    if ioc_df.empty:
        story.append(Paragraph("No high-risk IOC groups were generated.", body_style))
    else:
        ioc_display = [["Base Domain", "Source IP", "Destination IP", "High Risk", "Avg Score", "Query Types"]]
        for _, row in ioc_df.head(8).iterrows():
            ioc_display.append([
                str(row.get("base_domain", "")),
                str(row.get("source_ip", "")),
                str(row.get("destination_ip", "")),
                str(row.get("high_risk_count", "")),
                str(row.get("average_score", "")),
                str(row.get("query_types_observed", ""))[:60],
            ])
        story.append(make_wide_table(ioc_display))
    story.append(Spacer(1, 8))

    story.append(Paragraph("5. Top Detection Reasons", heading_style))
    if reason_df.empty:
        story.append(Paragraph("No detection reason summary available.", body_style))
    else:
        reason_table = [["Reason", "Count"]]
        for _, row in reason_df.head(10).iterrows():
            reason_table.append([str(row["reason"]), str(row["count"])])
        story.append(make_key_value_table(reason_table, has_header=True))
    story.append(Spacer(1, 8))

    story.append(Paragraph("6. Forensic Conclusion", heading_style))
    story.append(Paragraph(conclusion, body_style))

    story.append(Paragraph("7. Recommended Countermeasures", heading_style))
    countermeasures = [
        "Monitor long and high-entropy DNS queries.",
        "Alert on repeated TXT, MX, and CNAME query patterns.",
        "Restrict direct external DNS access from endpoints.",
        "Force clients to use monitored internal DNS resolvers.",
        "Use Zeek and Suricata for DNS visibility and correlation.",
        "Create custom detection rules for DNS tunneling indicators.",
        "Investigate hosts generating repeated suspicious DNS patterns.",
    ]
    for item in countermeasures:
        story.append(Paragraph(f"- {item}", body_style))

    story.append(Paragraph("8. Limitations", heading_style))
    limitations = [
        "This is offline PCAP analysis, not live enterprise monitoring.",
        "Encrypted DNS such as DoH or DoT would reduce DNS query visibility.",
        "Some legitimate services may generate unusual DNS patterns, so baseline comparison is important.",
        "The scoring approach is rule-based and should be tuned for each environment.",
    ]
    for item in limitations:
        story.append(Paragraph(f"- {item}", body_style))

    story.append(PageBreak())
    story.append(Paragraph("9. Generated Charts", heading_style))

    for chart_title, chart_path in chart_paths:
        chart_path = Path(chart_path)
        if chart_path.exists():
            story.append(Paragraph(chart_title, styles["Heading2"]))
            story.append(Image(str(chart_path), width=16 * cm, height=9 * cm))
            story.append(Spacer(1, 10))

    doc.build(story, onFirstPage=pdf_header_footer, onLaterPages=pdf_header_footer)


def make_key_value_table(data, has_header=False):
    table = Table(data, colWidths=[5.2 * cm, 11.2 * cm])
    style = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]
    if has_header:
        style += [
            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ]
    table.setStyle(TableStyle(style))
    return table


def make_wide_table(data):
    table = Table(data, colWidths=[3.0 * cm, 2.4 * cm, 2.4 * cm, 1.8 * cm, 1.8 * cm, 5.2 * cm])
    style = [
        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    table.setStyle(TableStyle(style))
    return table


def generate_final_report(
    detection_report,
    detection_summary,
    ioc_summary,
    timeline_file,
    dirs,
    evidence_hash="",
    pcap_name="",
    case_name="",
):
    detection_df = safe_read_csv(detection_report)
    detection_summary_df = safe_read_csv(detection_summary)
    ioc_df = safe_read_csv(ioc_summary)
    timeline_df = safe_read_csv(timeline_file)
    correlation_summary_df = safe_read_csv(dirs["correlation"] / "correlation_summary.csv")

    reason_df = extract_reason_counts(detection_df)
    reason_file = dirs["report"] / "top_detection_reasons.csv"
    reason_df.to_csv(reason_file, index=False)

    chart_paths = []

    risk_chart = dirs["charts"] / "risk_level_distribution.png"
    save_chart_risk_distribution(detection_df, risk_chart)
    chart_paths.append(("Risk Level Distribution", risk_chart))

    domain_chart = dirs["charts"] / "top_base_domains.png"
    save_chart_top_domains(detection_df, domain_chart)
    chart_paths.append(("Top Base Domains", domain_chart))

    qtype_chart = dirs["charts"] / "query_type_distribution.png"
    save_chart_query_types(detection_df, qtype_chart)
    chart_paths.append(("DNS Query Type Distribution", qtype_chart))

    score_chart = dirs["charts"] / "suspicious_score_distribution.png"
    save_chart_score_distribution(detection_df, score_chart)
    chart_paths.append(("Suspicious Score Distribution", score_chart))

    reasons_chart = dirs["charts"] / "top_detection_reasons.png"
    save_chart_top_reasons(reason_df, reasons_chart)
    if reasons_chart.exists():
        chart_paths.append(("Top Detection Reasons", reasons_chart))

    final_txt = dirs["report"] / "final_summary.txt"
    final_md = dirs["report"] / "final_summary.md"
    final_pdf = dirs["report"] / "final_report.pdf"

    create_markdown_report(
        final_md=final_md,
        case_name=case_name,
        evidence_hash=evidence_hash,
        pcap_name=pcap_name,
        detection_summary_df=detection_summary_df,
        correlation_summary_df=correlation_summary_df,
        ioc_df=ioc_df,
        reason_df=reason_df,
    )

    with open(final_md, "r", encoding="utf-8") as src, open(final_txt, "w", encoding="utf-8") as dst:
        dst.write(src.read())

    create_pdf_report(
        pdf_path=final_pdf,
        case_name=case_name,
        evidence_hash=evidence_hash,
        pcap_name=pcap_name,
        detection_summary_df=detection_summary_df,
        correlation_summary_df=correlation_summary_df,
        ioc_df=ioc_df,
        reason_df=reason_df,
        chart_paths=chart_paths,
    )

    return final_txt, final_md, final_pdf


# ---------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------

def run_full_pipeline(pcap_path, case_name, dataset_label="case"):
    dirs = make_case_dirs(case_name)

    copied_pcap, evidence_hash = preserve_evidence(pcap_path, dirs)

    tshark_file = tshark_dns_export(copied_pcap, dirs)
    generate_zeek_logs(copied_pcap, dirs)
    generate_suricata_events(copied_pcap, dirs)

    feature_csv = feature_extraction(tshark_file, dirs, dataset_label)
    detection_report, detection_summary = dns_tunneling_detection(feature_csv, dirs)
    timeline, ioc, correlation_summary = evidence_correlation(detection_report, dirs)

    final_txt, final_md, final_pdf = generate_final_report(
        detection_report=detection_report,
        detection_summary=detection_summary,
        ioc_summary=ioc,
        timeline_file=timeline,
        dirs=dirs,
        evidence_hash=evidence_hash,
        pcap_name=Path(copied_pcap).name,
        case_name=case_name,
    )

    return {
        "case_dir": str(dirs["case"]),
        "evidence_hash": evidence_hash,
        "tshark_file": str(tshark_file),
        "feature_csv": str(feature_csv),
        "detection_report": str(detection_report),
        "detection_summary": str(detection_summary),
        "timeline": str(timeline),
        "ioc_summary": str(ioc),
        "correlation_summary": str(correlation_summary),
        "final_summary": str(final_txt),
        "final_markdown": str(final_md),
        "final_pdf": str(final_pdf),
        "charts_dir": str(dirs["charts"]),
    }


# ---------------------------------------------------------------------
# Optional comparison report for default suspicious vs normal cases
# This can be called later from app.py if you add a comparison button.
# ---------------------------------------------------------------------

def generate_comparison_report(suspicious_results, normal_results, output_name="comparison_report"):
    comparison_dir = CASE_OUTPUTS_DIR / output_name
    charts_dir = comparison_dir / "charts"
    comparison_dir.mkdir(parents=True, exist_ok=True)
    charts_dir.mkdir(parents=True, exist_ok=True)

    suspicious_summary = safe_read_csv(suspicious_results["detection_summary"])
    normal_summary = safe_read_csv(normal_results["detection_summary"])

    if suspicious_summary.empty or normal_summary.empty:
        raise ValueError("Missing detection summaries for comparison report.")

    s = suspicious_summary.iloc[0].to_dict()
    n = normal_summary.iloc[0].to_dict()

    comparison_df = pd.DataFrame([
        {
            "dataset": "suspicious",
            "total_dns_rows": s.get("total_dns_rows", 0),
            "high_risk_rows": s.get("high_risk_rows", 0),
            "medium_risk_rows": s.get("medium_risk_rows", 0),
            "low_risk_rows": s.get("low_risk_rows", 0),
            "normal_rows": s.get("normal_rows", 0),
            "average_score": s.get("average_score", 0),
            "maximum_score": s.get("maximum_score", 0),
            "top_base_domain": s.get("top_base_domain", ""),
        },
        {
            "dataset": "normal",
            "total_dns_rows": n.get("total_dns_rows", 0),
            "high_risk_rows": n.get("high_risk_rows", 0),
            "medium_risk_rows": n.get("medium_risk_rows", 0),
            "low_risk_rows": n.get("low_risk_rows", 0),
            "normal_rows": n.get("normal_rows", 0),
            "average_score": n.get("average_score", 0),
            "maximum_score": n.get("maximum_score", 0),
            "top_base_domain": n.get("top_base_domain", ""),
        },
    ])

    comparison_csv = comparison_dir / "comparison_summary.csv"
    comparison_df.to_csv(comparison_csv, index=False)

    # High-risk comparison chart
    plt.figure(figsize=(7, 4.5))
    comparison_df.set_index("dataset")["high_risk_rows"].plot(kind="bar")
    plt.title("High-Risk DNS Rows: Suspicious vs Normal")
    plt.xlabel("Dataset")
    plt.ylabel("High-Risk Rows")
    plt.tight_layout()
    high_risk_chart = charts_dir / "comparison_high_risk_rows.png"
    plt.savefig(high_risk_chart)
    plt.close()

    # Average score comparison chart
    plt.figure(figsize=(7, 4.5))
    comparison_df.set_index("dataset")["average_score"].astype(float).plot(kind="bar")
    plt.title("Average Suspicious Score: Suspicious vs Normal")
    plt.xlabel("Dataset")
    plt.ylabel("Average Score")
    plt.tight_layout()
    avg_score_chart = charts_dir / "comparison_average_score.png"
    plt.savefig(avg_score_chart)
    plt.close()

    # Risk distribution grouped chart
    risk_columns = ["high_risk_rows", "medium_risk_rows", "low_risk_rows", "normal_rows"]
    plt.figure(figsize=(8, 5))
    comparison_df.set_index("dataset")[risk_columns].plot(kind="bar")
    plt.title("Risk Distribution Comparison")
    plt.xlabel("Dataset")
    plt.ylabel("DNS Rows")
    plt.tight_layout()
    risk_distribution_chart = charts_dir / "comparison_risk_distribution.png"
    plt.savefig(risk_distribution_chart)
    plt.close()

    comparison_md = comparison_dir / "comparison_report.md"
    with open(comparison_md, "w", encoding="utf-8") as file:
        file.write("# Suspicious vs Normal PCAP Comparison Report\n\n")
        file.write("This report compares the DNS tunneling detection results for the default suspicious and normal baseline PCAPs.\n\n")
        file.write("## Summary Table\n\n")
        file.write(comparison_df.to_markdown(index=False))
        file.write("\n\n")
        file.write("## Interpretation\n\n")
        file.write(
            "The comparison report is used to validate the toolkit. A stronger suspicious dataset should produce "
            "higher risk scores and more high-risk rows than the normal baseline. If the normal baseline produces "
            "zero or very few high-risk rows, this supports false-positive reduction.\n"
        )

    return {
        "comparison_dir": str(comparison_dir),
        "comparison_csv": str(comparison_csv),
        "comparison_md": str(comparison_md),
        "charts_dir": str(charts_dir),
        "high_risk_chart": str(high_risk_chart),
        "average_score_chart": str(avg_score_chart),
        "risk_distribution_chart": str(risk_distribution_chart),
    }
