# Packet Analyzer - Java

Java conversion of a reference C++ Deep Packet Inspection / packet analyzer.

## Requirements
- Java 21+

## Compile
```bash
javac -d out src/main/java/com/packetanalyzer/*.java
```

## Run
```bash
java -cp out com.packetanalyzer.Main test-captures/test_dpi.pcap
```

Set output:
```bash
java -cp out com.packetanalyzer.Main input.pcap filtered.pcap
```

Enable multithreaded parsing:
```bash
java -cp out com.packetanalyzer.Main input.pcap filtered.pcap --threads 4
```

Filter traffic:
```bash
java -cp out com.packetanalyzer.Main input.pcap filtered.pcap --block-domain example.com --block-ip 192.168.1.10 --block-port 443
```

## Implemented
- Classic PCAP reader (endianness and micro/nanosecond timestamps)
- Ethernet and IPv4 parsing
- TCP/UDP parsing
- Five-tuple flow counting
- TLS SNI, HTTP Host, and DNS query extraction
- Basic application classification
- IP/domain/port filtering in both directions
- Filtered PCAP output
- Packet, byte, protocol, flow, application, and domain statistics
- Parallel packet parsing with Java worker pool; packet output order preserved

This analyzes offline capture files; it does not block live network traffic.
