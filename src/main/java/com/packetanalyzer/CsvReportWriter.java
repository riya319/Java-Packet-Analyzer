
package com.packetanalyzer;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

public class CsvReportWriter {

    public void writeReport(
            Path output,
            long packets,
            long bytes,
            long tcp,
            long udp,
            int uniqueFlows,
            long dropped,
            Map<String, Long> apps,
            Map<String, Long> domains,
            List<SuspiciousDetector.Alert> alerts) throws IOException {

        try (BufferedWriter writer = Files.newBufferedWriter(output)) {

            writer.write("Section,Name,Value,Severity,Activity,Source IP,Destination IP,Destination Port,Count");
            writer.newLine();

            // Packet statistics
            writeRow(writer, "Packet Statistics", "Total Packets", packets);
            writeRow(writer, "Packet Statistics", "Total Bytes", bytes);
            writeRow(writer, "Protocol Statistics", "TCP Packets", tcp);
            writeRow(writer, "Protocol Statistics", "UDP Packets", udp);
            writeRow(writer, "Network Statistics", "Unique Flows", uniqueFlows);
            writeRow(writer, "Filtering", "Packets Dropped", dropped);

            // Application counts
            for (Map.Entry<String, Long> entry : apps.entrySet()) {
                writeRow(writer, "Applications", entry.getKey(), entry.getValue());
            }

            // Domain counts
            for (Map.Entry<String, Long> entry : domains.entrySet()) {
                writeRow(writer, "Domains", entry.getKey(), entry.getValue());
            }

            // Structured security alerts
            for (SuspiciousDetector.Alert alert : alerts) {

                writeFields(writer,
                        "Security Alerts",
                        "",
                        "",
                        alert.severity,
                        alert.activity,
                        alert.sourceIp,
                        alert.destinationIp,
                        alert.destinationPort == -1 ? "" : alert.destinationPort,
                        alert.count
                );
            }
        }
    }

    private void writeRow(
            BufferedWriter writer,
            String section,
            String name,
            Object value) throws IOException {

        writeFields(writer, section, name, value, "", "", "", "", "", "");
    }

    private void writeFields(
            BufferedWriter writer,
            Object... values) throws IOException {

        for (int i = 0; i < values.length; i++) {
            if (i > 0) writer.write(",");
            writer.write(escape(String.valueOf(values[i])));
        }

        writer.newLine();
    }

    private String escape(String value) {
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
}
