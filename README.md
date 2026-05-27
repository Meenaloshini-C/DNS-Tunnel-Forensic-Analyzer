# DNS Tunnel Forensic Analyzer

## 1. Project Title

**DNS Tunnel Forensic Analyzer: A Local Web-Based Forensic Toolkit for DNS Tunneling Detection and Evidence Correlation**

---

## 2. Project Overview

DNS Tunnel Forensic Analyzer is a local web-based digital forensic toolkit developed to investigate DNS tunneling and covert DNS communication from PCAP evidence.

The tool integrates existing forensic tools and custom Python modules into one automated workflow. It allows an investigator to select a sample suspicious PCAP, select a normal baseline PCAP, or upload a new PCAP file. The backend preserves the evidence, extracts DNS artefacts, generates forensic logs, applies custom DNS tunneling detection logic, correlates evidence, and generates final reports and charts.

The project was developed as a practical forensic investigation tool. It does not only use existing tools separately; it enhances their usefulness by combining TShark, Zeek, Suricata, and Python-based analysis inside a local Streamlit interface.

---

## 3. Project Scenario

An internal workstation is suspected of using DNS traffic for covert communication. DNS traffic is commonly allowed through firewalls and security gateways, so attackers may abuse DNS to hide command-and-control communication or data exfiltration inside DNS queries.

The investigation focuses on identifying DNS tunneling indicators such as:

- Long DNS query names
- Long subdomain labels
- High entropy or random-looking subdomains
- Repeated communication with the same base domain
- Suspicious query types such as TXT, MX, and CNAME
- Hex-like encoded labels
- Repeated DNS activity between the same source and destination hosts

The tool analyses both suspicious and normal DNS traffic so the investigator can compare tunneling-style behaviour against normal baseline DNS behaviour.

---

## 4. Purpose of the Tool

The purpose of the tool is to support digital forensic investigation of DNS tunneling by automating the workflow from PCAP evidence to report-ready findings.

The tool helps the investigator answer:

1. Does the PCAP contain DNS traffic?
2. Which hosts are generating DNS queries?
3. Are the DNS queries normal or suspicious?
4. Are there long or random-looking subdomains?
5. Are TXT, MX, or CNAME records being used suspiciously?
6. Is one base domain repeatedly contacted?
7. Do Zeek and Suricata support the same evidence?
8. What are the main Indicators of Compromise?
9. What is the final forensic conclusion?
10. What countermeasures should be recommended?

---

## 5. Target Users

The tool is intended for:

- Digital forensic investigators
- SOC analysts
- Incident responders
- Network security analysts
- Cybersecurity students
- Researchers studying DNS tunneling and network forensic methods

---

## 6. Main Features

The toolkit provides the following features:

- Local Streamlit web interface
- Sample suspicious PCAP analysis
- Sample normal baseline PCAP analysis
- Upload option for new PCAP files
- SHA-256 evidence hashing
- TShark DNS field extraction
- Zeek log generation
- Suricata EVE JSON event generation
- DNS feature extraction
- DNS tunneling risk scoring
- Detection report generation
- IOC summary generation
- Evidence timeline generation
- Final TXT report generation
- Final Markdown report generation
- Final PDF report generation
- Charts for risk levels, DNS query types, top domains, suspicious scores, and detection reasons
- Suspicious vs normal comparison mode
- Local case output folder creation for each run

---

## 7. Folder Structure

The final project folder should be organised as follows:

```text
HD_DNS_Tunneling_Forensics_Final/
├── app.py
├── requirements.txt
├── README.md
├── scripts/
│   └── toolkit_engine.py
├── pcap/
│   ├── suspicious_dnscat2_1hr.pcap
│   └── normal_ctu_dns.pcap
├── notes/
│   ├── dataset_source_notes.txt
│   ├── evidence_hashes.txt
│   ├── normal_capinfos.txt
│   └── suspicious_capinfos.txt
├── case_outputs/
├── screenshots/
├── report_assets/
└── docs/
    ├── tool_description.txt
    ├── sample_commands.txt
    ├── code_usage_guide.txt
    ├── dependencies_and_environment.txt
    └── project_reflection.txt
```

---

## 8. Main Code Files

### 8.1 `app.py`

`app.py` is the Streamlit web interface.

It allows the user to:

- Select tool mode
- Select a sample suspicious PCAP
- Select a sample normal baseline PCAP
- Upload a new PCAP file
- Run single-PCAP analysis
- Run suspicious vs normal comparison
- View detection summaries
- View detection reports
- View IOC summaries
- View evidence timelines
- View generated charts
- Download/view final PDF reports

The frontend does not contain the main forensic logic. It calls the backend functions from `scripts/toolkit_engine.py`.

### 8.2 `scripts/toolkit_engine.py`

`toolkit_engine.py` is the backend forensic engine.

It contains the complete forensic workflow:

1. Evidence preservation
2. TShark DNS export
3. Zeek log generation
4. Suricata event generation
5. DNS feature extraction
6. DNS tunneling detection
7. Evidence correlation
8. Final report generation
9. Suspicious vs normal comparison report generation

The main backend functions are:

```python
run_full_pipeline()
generate_comparison_report()
preserve_evidence()
tshark_dns_export()
generate_zeek_logs()
generate_suricata_events()
feature_extraction()
dns_tunneling_detection()
evidence_correlation()
generate_final_report()
```

---

## 9. Backend Workflow

When the user clicks **Run Analysis**, the backend follows this workflow:

```text
Selected PCAP
→ Evidence preservation using SHA-256
→ TShark DNS field extraction
→ Zeek log generation
→ Suricata EVE JSON generation
→ DNS feature extraction
→ DNS tunneling detection
→ Evidence correlation
→ Final report and chart generation
```

---

## 10. Backend Module Explanation

### 10.1 Evidence Preservation

Function:

```python
preserve_evidence()
```

This function copies the selected PCAP into a new case folder and calculates its SHA-256 hash.

Output:

```text
case_outputs/<case_name>/evidence/evidence_hash.txt
```

Purpose:

Evidence preservation is important in digital forensics because the hash value can be used to verify that the evidence file has not changed during analysis.

### 10.2 TShark DNS Export

Function:

```python
tshark_dns_export()
```

This function runs TShark and extracts DNS packet fields from the selected PCAP.

Extracted fields:

- Timestamp
- Source IP
- Destination IP
- DNS query
- DNS query type
- DNS response code

Output:

```text
case_outputs/<case_name>/tshark/dns_fields.tsv
```

Purpose:

The TShark output converts packet-level DNS evidence into a structured TSV file that can be processed by Python.

### 10.3 Zeek Log Generation

Function:

```python
generate_zeek_logs()
```

This function runs Zeek on the selected PCAP.

Expected output files include:

```text
dns.log
conn.log
packet_filter.log
```

Output folder:

```text
case_outputs/<case_name>/zeek/
```

Purpose:

Zeek provides structured forensic network logs. `dns.log` helps review DNS queries, query types, and responses. `conn.log` helps confirm source and destination communication.

### 10.4 Suricata Event Generation

Function:

```python
generate_suricata_events()
```

This function runs Suricata on the selected PCAP.

Main output:

```text
case_outputs/<case_name>/suricata/eve.json
```

Purpose:

Suricata provides IDS-style event data, including DNS events, flow events, and alerts if any are generated. Even when default alerts are not generated, Suricata DNS and flow metadata still supports forensic correlation.

### 10.5 DNS Feature Extraction

Function:

```python
feature_extraction()
```

This module reads the TShark TSV file and calculates DNS features.

Features generated:

| Feature | Meaning |
|---|---|
| `query_length` | Length of the full DNS query |
| `label_count` | Number of labels in the domain |
| `max_label_length` | Length of the longest label |
| `entropy` | Randomness score of the query |
| `base_domain` | Main domain extracted from the query |
| `source_ip` | Host sending the DNS query |
| `destination_ip` | Host receiving the DNS query |
| `dns_query_type` | DNS record type |
| `dns_response_code` | DNS response status if available |

Output:

```text
case_outputs/<case_name>/01_feature_extraction/clean_dns_features.csv
```

Purpose:

This module prepares raw DNS evidence for automated detection by converting each DNS query into measurable forensic features.

### 10.6 DNS Tunneling Detection

Function:

```python
dns_tunneling_detection()
```

This module applies custom DNS tunneling scoring logic.

The detector checks:

- Long DNS query
- Long DNS label
- High entropy/random-looking query
- TXT query usage
- MX query usage
- CNAME query usage
- Repeated base domain
- Hex-like encoded first label
- NXDOMAIN response code

Risk levels:

| Score Range | Risk Level |
|---|---|
| 70 and above | HIGH |
| 40 to 69 | MEDIUM |
| 20 to 39 | LOW |
| Below 20 | NORMAL |

Outputs:

```text
case_outputs/<case_name>/02_detection/detection_report.csv
case_outputs/<case_name>/02_detection/detection_summary.csv
case_outputs/<case_name>/02_detection/top_detection_reasons.csv
```

Purpose:

This module identifies DNS records that show behaviour consistent with DNS tunneling or covert DNS communication.

### 10.7 Evidence Correlation

Function:

```python
evidence_correlation()
```

This module connects the Python detection results with Zeek and Suricata outputs.

Outputs:

```text
case_outputs/<case_name>/03_correlation/evidence_timeline.csv
case_outputs/<case_name>/03_correlation/ioc_summary.csv
case_outputs/<case_name>/03_correlation/correlation_summary.csv
```

Purpose:

The evidence correlation module helps prove that suspicious findings are supported by multiple forensic artefacts, not only by one Python script.

The evidence timeline includes:

- Timestamp
- Source IP
- Destination IP
- DNS query
- Base domain
- DNS query type
- Risk level
- Suspicious score
- Detection reasons
- Zeek match
- Suricata match
- Evidence sources

The IOC summary includes:

- Base domain
- Source IP
- Destination IP
- High-risk count
- Average score
- Maximum score
- Query types observed
- Example query
- Forensic interpretation

### 10.8 Final Report Generation

Function:

```python
generate_final_report()
```

This module generates investigator-ready outputs.

Outputs:

```text
case_outputs/<case_name>/04_final_report/final_summary.txt
case_outputs/<case_name>/04_final_report/final_summary.md
case_outputs/<case_name>/04_final_report/final_report.pdf
case_outputs/<case_name>/04_final_report/charts/
```

Charts generated:

- Risk level distribution
- Top base domains
- DNS query type distribution
- Suspicious score distribution
- Top detection reasons

Purpose:

This module converts technical evidence into final report material. It includes case information, detection results, correlation results, IOC summary, charts, forensic conclusion, limitations, and countermeasures.

### 10.9 Suspicious vs Normal Comparison

Function:

```python
generate_comparison_report()
```

This module compares the default suspicious PCAP and normal baseline PCAP.

Outputs:

```text
case_outputs/<comparison_name>/comparison_summary.csv
case_outputs/<comparison_name>/comparison_report.md
case_outputs/<comparison_name>/charts/comparison_high_risk_rows.png
case_outputs/<comparison_name>/charts/comparison_average_score.png
case_outputs/<comparison_name>/charts/comparison_risk_distribution.png
```

Purpose:

The comparison mode validates the detector by checking whether suspicious DNS tunneling traffic produces higher risk scores than normal DNS traffic.

---

## 11. Input PCAP Files

The project includes two sample PCAP files.

### 11.1 Suspicious PCAP

```text
pcap/suspicious_dnscat2_1hr.pcap
```

Purpose:

This is used as the suspicious DNS tunneling dataset.

### 11.2 Normal Baseline PCAP

```text
pcap/normal_ctu_dns.pcap
```

Purpose:

This is used as the normal DNS baseline dataset.

The tool also allows the user to upload a new PCAP file through the Streamlit interface.

---

## 12. Requirements

### 12.1 Operating System

Recommended:

```text
Ubuntu Desktop 22.04 LTS or Ubuntu Desktop 24.04 LTS
```

### 12.2 System Tools

Required system tools:

- Python 3
- TShark
- Zeek
- Suricata
- jq
- tree

Install common tools:

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv tshark wireshark suricata jq tree
```

Zeek may need separate installation depending on the Ubuntu version. In this project environment, Zeek was installed under:

```text
/opt/zeek/bin/zeek
```

The backend can use this path as a fallback.

### 12.3 Python Packages

Python packages are listed in `requirements.txt`:

```text
streamlit
pandas
matplotlib
reportlab
tabulate
```

Install them using:

```bash
pip install -r requirements.txt
```

---

## 13. Installation Instructions

Open terminal and go to the project folder:

```bash
cd HD_DNS_Tunneling_Forensics_Final
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate the virtual environment:

```bash
source venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Run the Streamlit tool:

```bash
streamlit run app.py
```

Open the browser link:

```text
http://localhost:8501
```

---

## 14. Usage Instructions

### 14.1 Single PCAP Analysis

1. Open the Streamlit interface.
2. Select **Single PCAP Analysis** from the sidebar.
3. Choose one of the following:
   - Suspicious sample PCAP
   - Normal baseline sample PCAP
   - Upload new PCAP
4. Enter or keep the default case folder name.
5. Click **Run Single PCAP Analysis**.
6. Review the results displayed in the browser.

Displayed results include:

- SHA-256 evidence hash
- Detection summary
- Detection report preview
- IOC summary
- Evidence timeline preview
- Final forensic summary
- PDF report download
- Generated charts

### 14.2 Default Suspicious vs Normal Comparison

1. Open the Streamlit interface.
2. Select **Default Suspicious vs Normal Comparison** from the sidebar.
3. Click **Run Default Comparison**.
4. Review the comparison outputs.

Displayed results include:

- Comparison summary table
- High-risk DNS row comparison chart
- Average suspicious score comparison chart
- Risk distribution comparison chart
- Comparison report

Purpose:

This mode helps validate the tool by showing whether the suspicious PCAP produces higher risk scores than the normal baseline PCAP.

---

## 15. Output File Explanation

Each analysis run creates a new folder under:

```text
case_outputs/
```

Example:

```text
case_outputs/suspicious_case_20260527_120000/
```

### 15.1 Evidence Folder

```text
evidence/evidence_hash.txt
```

Contains:

- Evidence file name
- Evidence file path
- File size
- SHA-256 hash
- Preservation timestamp

### 15.2 TShark Folder

```text
tshark/dns_fields.tsv
```

Contains extracted DNS packet fields.

### 15.3 Zeek Folder

```text
zeek/dns.log
zeek/conn.log
```

Contains structured forensic network logs.

### 15.4 Suricata Folder

```text
suricata/eve.json
```

Contains IDS-style DNS and flow event data.

### 15.5 Feature Extraction Folder

```text
01_feature_extraction/clean_dns_features.csv
```

Contains DNS features calculated from TShark output.

### 15.6 Detection Folder

```text
02_detection/detection_report.csv
02_detection/detection_summary.csv
02_detection/top_detection_reasons.csv
```

Contains DNS tunneling detection results.

### 15.7 Correlation Folder

```text
03_correlation/evidence_timeline.csv
03_correlation/ioc_summary.csv
03_correlation/correlation_summary.csv
```

Contains correlated evidence, IOC summary, and correlation summary.

### 15.8 Final Report Folder

```text
04_final_report/final_summary.txt
04_final_report/final_summary.md
04_final_report/final_report.pdf
04_final_report/charts/
```

Contains final report outputs and charts.

---

## 16. How to Interpret Key Outputs

### 16.1 Detection Summary

The detection summary provides:

- Total DNS rows analysed
- Number of HIGH risk rows
- Number of MEDIUM risk rows
- Number of LOW risk rows
- Number of NORMAL rows
- Average suspicious score
- Maximum suspicious score
- Top base domain
- Top source IP
- Top destination IP

### 16.2 Detection Report

The detection report gives row-level details for each DNS query, including:

- DNS query
- Base domain
- Query type
- Query length
- Label count
- Max label length
- Entropy
- Suspicious score
- Risk level
- Detection reasons

### 16.3 IOC Summary

IOC means Indicator of Compromise.

The IOC summary groups high-risk findings by:

- Base domain
- Source IP
- Destination IP

It also shows:

- High-risk count
- Average score
- Maximum score
- Query types observed
- Example query
- Forensic interpretation

The `example_query` field gives a representative suspicious query from the IOC group. It helps the investigator quickly understand the DNS pattern without reviewing thousands of rows.

### 16.4 Evidence Timeline

The evidence timeline prioritises HIGH and MEDIUM risk DNS events. It records:

- Timestamp
- Source IP
- Destination IP
- DNS query
- Risk score
- Detection reason
- Zeek match
- Suricata match
- Evidence source

Purpose:

The timeline supports forensic interpretation by showing when suspicious activity occurred and whether the same evidence appears in multiple tools.

### 16.5 Final PDF Report

The PDF report contains:

- Case information
- Evidence hash
- Detection summary
- Correlation summary
- IOC summary
- Top detection reasons
- Forensic conclusion
- Countermeasures
- Limitations
- Charts

---

## 17. Example Interpretation

For the suspicious DNS tunneling PCAP, the tool may identify:

- High number of high-risk DNS rows
- Repeated base domain such as `cisco-update.com`
- Long random-looking subdomains
- TXT, MX, and CNAME query usage
- High entropy values
- Repeated communication between the same source and destination hosts

For the normal baseline PCAP, the tool should produce fewer or zero high-risk rows and show more common DNS behaviour such as standard A/AAAA queries to normal domains.

---

## 18. Limitations

The tool has the following limitations:

- It focuses only on DNS traffic inside PCAP files.
- It is designed for offline forensic analysis, not live network monitoring.
- Encrypted DNS such as DNS over HTTPS or DNS over TLS would reduce visibility.
- The scoring method is rule-based and may require tuning for different environments.
- Some legitimate applications can generate unusual DNS patterns, so baseline comparison is important.
- The tool identifies behaviour consistent with DNS tunneling; it does not claim malware attribution by itself.

---

## 19. Countermeasures Recommended by the Tool

Recommended countermeasures include:

- Monitor long DNS queries.
- Monitor high-entropy subdomains.
- Alert on repeated TXT, MX, and CNAME query patterns.
- Restrict direct external DNS access from endpoints.
- Force clients to use monitored internal DNS resolvers.
- Use Zeek and Suricata for DNS visibility.
- Add custom DNS tunneling detection rules.
- Investigate hosts generating repeated suspicious DNS activity.
- Review DNS logs regularly.
- Consider monitoring for DNS over HTTPS and DNS over TLS usage.

---

## 20. How to Demonstrate the Tool

Recommended demonstration steps:

1. Open terminal.
2. Run:

```bash
cd HD_DNS_Tunneling_Forensics_Final
source venv/bin/activate
streamlit run app.py
```

3. Open:

```text
http://localhost:8501
```

4. Select **Single PCAP Analysis**.
5. Select **Suspicious sample PCAP**.
6. Click **Run Single PCAP Analysis**.
7. Show:
   - Evidence hash
   - Detection summary
   - IOC summary
   - Evidence timeline
   - Final PDF report
   - Charts

8. Select **Default Suspicious vs Normal Comparison**.
9. Click **Run Default Comparison**.
10. Show:
   - Comparison summary table
   - High-risk row comparison chart
   - Average suspicious score comparison chart
   - Risk distribution comparison chart

---

## 21. How to Zip for Submission

Do not include the virtual environment folder.

From the parent directory, run:

```bash
zip -r HD_DNS_Tunneling_Forensics_Final.zip HD_DNS_Tunneling_Forensics_Final \
-x "HD_DNS_Tunneling_Forensics_Final/venv/*" \
-x "HD_DNS_Tunneling_Forensics_Final/__pycache__/*" \
-x "HD_DNS_Tunneling_Forensics_Final/*/__pycache__/*" \
-x "HD_DNS_Tunneling_Forensics_Final/*/*/__pycache__/*"
```

The final upload file should be:

```text
HD_DNS_Tunneling_Forensics_Final.zip
```

---

## 22. Project Contribution Summary

This project creates a local forensic-support toolkit rather than only performing manual PCAP analysis.

The contribution includes:

- A Streamlit web interface
- Automated forensic pipeline
- Integration of TShark, Zeek, and Suricata
- Custom DNS feature extraction
- Custom DNS tunneling detection logic
- Evidence correlation
- IOC summary generation
- PDF report generation
- Chart generation
- Suspicious vs normal comparison mode

This makes the project a practical forensic tool that supports investigation, evidence interpretation, and defensive recommendations.

---

## 23. Conclusion

DNS Tunnel Forensic Analyzer provides a practical and reusable local tool for DNS tunneling investigation. It preserves PCAP evidence, extracts DNS artefacts, applies custom detection logic, correlates evidence with Zeek and Suricata, generates reports and charts, and compares suspicious traffic with normal baseline traffic.

The tool supports digital forensic methodology by combining evidence preservation, multi-tool artefact analysis, custom automation, evidence correlation, reporting, and countermeasure recommendations.
