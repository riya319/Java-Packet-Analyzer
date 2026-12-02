
package com.packetanalyzer;

import java.util.*;

public class SuspiciousDetector {

    private final Map<String, Set<Integer>> scannedPorts = new HashMap<>();
    private final Map<String, Integer> connectionAttempts = new HashMap<>();

    // Structured alert information
    public static class Alert {
        public String severity;
        public String activity;
        public String sourceIp;
        public String destinationIp;
        public int destinationPort;
        public int count;

        public Alert(String severity, String activity,
                     String sourceIp, String destinationIp,
                     int destinationPort, int count) {

            this.severity = severity;
            this.activity = activity;
            this.sourceIp = sourceIp;
            this.destinationIp = destinationIp;
            this.destinationPort = destinationPort;
            this.count = count;
        }

        @Override
        public String toString() {
            return "[" + severity + "] " + activity
                    + " | Source: " + sourceIp
                    + " | Destination: " + destinationIp
                    + " | Count: " + count;
        }
    }

    // Analyze each packet
    public void analyze(PacketInfo p) {

        if (!p.tcp || !p.syn || p.ack) {
            return;
        }

        if (p.srcIp.isBlank() || p.dstIp.isBlank() || p.dstPort < 0) {
            return;
        }

        String scanKey = p.srcIp + "|" + p.dstIp;

        scannedPorts
                .computeIfAbsent(scanKey, k -> new HashSet<>())
                .add(p.dstPort);

        String attemptKey = scanKey + "|" + p.dstPort;

        connectionAttempts.merge(attemptKey, 1, Integer::sum);
    }

    // Generate structured alerts
    public List<Alert> getAlertRecords() {

        List<Alert> alerts = new ArrayList<>();

        // Port scan detection
        for (Map.Entry<String, Set<Integer>> entry : scannedPorts.entrySet()) {

            int portCount = entry.getValue().size();

            if (portCount >= 10) {

                String[] ips = entry.getKey().split("\\|", 2);
                String severity = portCount >= 25 ? "HIGH" : "MEDIUM";

                alerts.add(new Alert(
                        severity,
                        "Possible Port Scan",
                        ips[0],
                        ips[1],
                        -1,
                        portCount
                ));
            }
        }

        // Repeated connection attempt detection
        for (Map.Entry<String, Integer> entry : connectionAttempts.entrySet()) {

            int attempts = entry.getValue();

            if (attempts >= 10) {

                String[] details = entry.getKey().split("\\|", 3);
                String severity = attempts >= 25 ? "HIGH" : "MEDIUM";

                alerts.add(new Alert(
                        severity,
                        "Repeated Connection Attempts",
                        details[0],
                        details[1],
                        Integer.parseInt(details[2]),
                        attempts
                ));
            }
        }

        return alerts;
    }

    // Keep the existing text-based alerts for terminal output
    public List<String> getAlerts() {

        List<String> alerts = new ArrayList<>();

        for (Alert alert : getAlertRecords()) {
            alerts.add(alert.toString());
        }

        return alerts;
    }
}
