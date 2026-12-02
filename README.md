# Java Packet Analyzer

A Java-based network packet analyzer that reads PCAP files, parses network packets, classifies application traffic, applies filtering rules, detects suspicious connection patterns, and generates CSV reports.

## Features

- **PCAP File Processing:** Reads classic PCAP capture files.
- **Packet Parsing:** Parses Ethernet, IPv4, TCP, and UDP packet information.
- **Multithreading:** Uses Java ExecutorService for parallel packet parsing while preserving packet output order.
- **Traffic Classification:** Classifies traffic using known ports and extracted domains.
- **Domain Extraction:** Extracts DNS queries, HTTP Host values, and TLS Server Name Indication (SNI) where available.
- **Packet Filtering:** Filters packets based on source/destination IP addresses, ports, and domains.
- **Suspicious Traffic Detection:** Identifies potential port scans and repeated TCP connection attempts using SYN-packet heuristics.
- **CSV Reporting:** Exports packet statistics, application counts, detected domains, and structured security alerts.

## Technology Stack

- Java 21
- Java ExecutorService
- PCAP file processing
- CSV file generation
- Git and GitHub

## Project Structure

```text
Java-Packet-Analyzer/
│
├── src/
│   └── main/
│       └── java/
│           └── com/
│               └── packetanalyzer/
│                   ├── Main.java
│                   ├── Analyzer.java
│                   ├── PacketInfo.java
│                   ├── PacketParser.java
│                   ├── PcapReader.java
│                   ├── Classifier.java
│                   ├── Extractors.java
│                   ├── SuspiciousDetector.java
│                   ├── CsvReportWriter.java
│                   ├── SuspiciousDetectorTest.java
│                   └── CsvReportWriterTest.java
│
├── test-captures/
│   └── test_dpi.pcap
│
├── pom.xml
├── README.md
└── .gitignore
```

## Requirements

- Java Development Kit (JDK) 21 or later
- Windows PowerShell or another terminal

## Compilation

From the project root directory, run:

```bash
javac -d out src/main/java/com/packetanalyzer/*.java
```

## Running the Application

Analyze a sample PCAP file:

```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap
```

Specify an output PCAP file:

```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap output.pcap
```

Enable multithreaded processing:

```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap output.pcap --threads 4
```

## Traffic Filtering

Block traffic by IP address:

```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap filtered.pcap --block-ip 142.250.185.206
```

Block traffic by port:

```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap filtered.pcap --block-port 443
```

Block traffic by domain:

```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap filtered.pcap --block-domain facebook.com
```

Multiple filtering rules can also be combined.

## Suspicious Traffic Detection

The application uses TCP SYN flags to identify two potential patterns:

1. **Possible Port Scan:** Multiple connection attempts to different destination ports between the same source and destination IP addresses.
2. **Repeated Connection Attempts:** Multiple SYN connection attempts to the same destination port.

Alerts are assigned severity levels based on configurable thresholds implemented in the detector.

These are heuristic detections, not proof of malicious activity. The current implementation counts activity across the capture rather than using a time-based detection window.

## CSV Reports

The application generates `analysis_report.csv` containing:

- Total packets and bytes processed
- TCP and UDP packet counts
- Unique flow counts
- Dropped packet counts
- Application statistics
- Detected domain statistics
- Structured suspicious traffic alerts, when present

The report is generated alongside the output file.

## Testing

The project includes standalone test classes:

- `SuspiciousDetectorTest.java` – tests simulated port-scan and repeated connection-attempt scenarios.
- `CsvReportWriterTest.java` – tests CSV report generation with simulated security alerts.

The application was also tested with:

- IP-based filtering
- Port-based filtering
- Domain-based filtering
- Single-threaded and multithreaded processing
- Re-reading generated filtered PCAP files

A sample validation processed 77 packets initially. Blocking one IP removed 4 packets, and the resulting PCAP was successfully read again with 73 packets.

## Current Limitations

- Supports classic PCAP files, not PCAPNG.
- Parses Ethernet, IPv4, TCP, and UDP; IPv6 parsing is not implemented.
- Domain extraction depends on protocol information being available in the capture. Encrypted traffic may not expose domain information.
- Application classification is rule-based.
- Suspicious traffic detection uses simple heuristics and may produce false positives.
- Processes offline capture files; it does not block live network traffic.

## Future Improvements

- Add IPv6 support.
- Add PCAPNG support.
- Introduce time-window-based suspicious traffic detection.
- Add more advanced traffic classification.
- Improve automated testing and reporting.

## Author

Developed as a Java networking and packet-analysis project.
 traffic.
