
package com.packetanalyzer;

import java.nio.file.Path;
import java.util.*;

public class CsvReportWriterTest {

    public static void main(String[] args) throws Exception {

        SuspiciousDetector detector = new SuspiciousDetector();

        // Simulate port scanning
        for (int port = 20; port < 32; port++) {
            PacketInfo p = new PacketInfo();
            p.srcIp = "192.168.1.10";
            p.dstIp = "192.168.1.20";
            p.srcPort = 50000;
            p.dstPort = port;
            p.tcp = true;
            p.syn = true;
            detector.analyze(p);
        }

        // Simulate repeated connection attempts
        for (int i = 0; i < 12; i++) {
            PacketInfo p = new PacketInfo();
            p.srcIp = "10.0.0.5";
            p.dstIp = "10.0.0.9";
            p.srcPort = 50001;
            p.dstPort = 443;
            p.tcp = true;
            p.syn = true;
            detector.analyze(p);
        }

        CsvReportWriter writer = new CsvReportWriter();

        writer.writeReport(
            Path.of("security_test_report.csv"),
            24, 1440, 24, 0, 2, 0,
            Map.of("HTTPS", 12L),
            Map.of("example.com", 12L),
            detector.getAlertRecords()
        );

        System.out.println("Security test CSV generated successfully!");
    }
}
