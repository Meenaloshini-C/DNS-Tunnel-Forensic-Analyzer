# DNS Tunnel Forensic Analyzer - Final Report

## 1. Case Information

- Case name: `suspicious_case_20260527_132013`
- Evidence file: `suspicious_dnscat2_1hr.pcap`
- SHA-256: `b1056baaa15c441aa9fadd23885818db069f3cc5b560dc4f8a184d3494f3d3bd`
- Report generated: `2026-05-27T13:20:20.565440`

## 2. Detection Summary

- total_dns_rows: 14489
- high_risk_rows: 13783
- medium_risk_rows: 0
- low_risk_rows: 126
- normal_rows: 580
- average_score: 78.74
- maximum_score: 82
- top_base_domain: cisco-update.com
- top_source_ip: 10.20.57.3
- top_destination_ip: 10.20.57.3

## 3. Correlation Summary

- timeline_rows: 500
- ioc_rows: 4
- zeek_dns_queries: 6905
- zeek_conn_rows: 7109
- suricata_dns_events: 14487
- suricata_flow_events: 6985
- suricata_alert_events: 0

## 4. Top IOC Summary

| Base Domain | Source IP | Destination IP | High Risk Count | Average Score | Query Types |
|---|---|---|---:|---:|---|
| cisco-update.com | 10.20.57.3 | 10.10.2.22 | 4112 | 81.96 | MX(15):1368; TXT(16):1396; CNAME(5):1348 |
| cisco-update.com | 10.10.2.22 | 10.20.57.3 | 4110 | 81.96 | MX(15):1367; TXT(16):1395; CNAME(5):1348 |
| cisco-update.com | 10.20.57.3 | 10.10.2.21 | 2781 | 81.99 | CNAME(5):884; MX(15):946; TXT(16):951 |
| cisco-update.com | 10.10.2.21 | 10.20.57.3 | 2780 | 81.99 | CNAME(5):883; MX(15):946; TXT(16):951 |

## 5. Top Detection Reasons

- long DNS label: 13783
- very high repeated queries to same base domain: 13783
- hex-like encoded first label: 13783
- high entropy/random-looking query: 13745
- TXT query can be abused for data transfer: 4693
- MX query is unusual for repeated client-side tunneling patterns: 4627
- CNAME query can be used in tunneling-style redirection patterns: 4463
- repeated queries to same base domain: 568
- moderate entropy: 238
- many DNS labels/subdomains: 140

## 6. Forensic Conclusion

The analysed PCAP shows behaviour consistent with DNS tunneling or covert DNS communication. This conclusion is based on high-risk DNS records, repeated base-domain activity, long/random-looking DNS labels, suspicious query types, and multi-source artefact correlation.

## 7. Recommended Countermeasures

- Monitor long and high-entropy DNS queries.
- Alert on repeated TXT, MX, and CNAME query patterns.
- Restrict direct external DNS access from endpoints.
- Force clients to use monitored internal DNS resolvers.
- Use Zeek and Suricata for DNS visibility and correlation.
- Add custom detection rules for DNS tunneling indicators.
- Investigate hosts generating repeated suspicious DNS patterns.

## 8. Limitations

- This is offline PCAP analysis, not live enterprise monitoring.
- Encrypted DNS such as DoH or DoT would reduce DNS query visibility.
- Some legitimate services may generate unusual DNS patterns, so baseline comparison is important.
- The current scoring approach is rule-based and should be tuned for each environment.
