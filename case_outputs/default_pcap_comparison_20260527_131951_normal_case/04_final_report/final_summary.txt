# DNS Tunnel Forensic Analyzer - Final Report

## 1. Case Information

- Case name: `default_pcap_comparison_20260527_131951_normal_case`
- Evidence file: `normal_ctu_dns.pcap`
- SHA-256: `7fbefbe1a18867bc683f59890cbc0124e5f6166e5aa13035fcf1ccf2f06f7ae4`
- Report generated: `2026-05-27T13:20:04.809533`

## 2. Detection Summary

- total_dns_rows: 5966
- high_risk_rows: 0
- medium_risk_rows: 6
- low_risk_rows: 3334
- normal_rows: 2626
- average_score: 16.08
- maximum_score: 40
- top_base_domain: google.com
- top_source_ip: 10.0.0.34
- top_destination_ip: 10.0.0.34

## 3. Correlation Summary

- timeline_rows: 6
- ioc_rows: 0
- zeek_dns_queries: 212
- zeek_conn_rows: 1796
- suricata_dns_events: 5966
- suricata_flow_events: 1785
- suricata_alert_events: 0

## 4. Top IOC Summary

No high-risk IOC groups were generated.

## 5. Top Detection Reasons

- very high repeated queries to same base domain: 3173
- repeated queries to same base domain: 1316
- moderate entropy: 961
- multiple queries to same base domain: 890
- no strong tunneling indicator: 382
- high entropy/random-looking query: 76
- long DNS label: 6
- hex-like encoded first label: 6
- many DNS labels/subdomains: 4

## 6. Forensic Conclusion

The analysed PCAP does not show strong DNS tunneling behaviour based on the current rule-based scoring logic. The result should still be interpreted with the dataset scope and false-positive limitations in mind.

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
