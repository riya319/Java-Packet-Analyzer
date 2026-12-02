
package com.packetanalyzer;

public class SuspiciousDetectorTest {

    public static void main(String[] args) {

        SuspiciousDetector detector = new SuspiciousDetector();

        // Test 1: Simulate a port scan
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

        // Test 2: Simulate repeated connection attempts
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

        // Display detection results
        System.out.println("===== DETECTION TEST RESULTS =====");

        for (String alert : detector.getAlerts()) {
            System.out.println("\n" + alert);
        }
    }
}
