package com.packetanalyzer;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

public class Analyzer {
    private final Set<String> blockedDomains, blockedIps;
    private final Set<Integer> blockedPorts;
    private final PacketParser parser = new PacketParser();
    private final SuspiciousDetector suspiciousDetector = new SuspiciousDetector();
    private final Map<String,Long> flows = new HashMap<>();
    private final Map<String,Long> apps = new TreeMap<>();
    private final Map<String,Long> domains = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    private long packets=0, bytes=0, dropped=0, tcp=0, udp=0;
    private final int threadCount;

    Analyzer(Set<String> domains, Set<String> ips, Set<Integer> ports, int threadCount) {
        blockedDomains = Set.copyOf(domains);
        blockedIps = Set.copyOf(ips);
        blockedPorts = Set.copyOf(ports);
        this.threadCount = Math.max(1, threadCount);
    }

    public void process(Path input, Path output) throws IOException {
        ExecutorService pool = threadCount > 1 ? Executors.newFixedThreadPool(threadCount) : null;
        try (PcapReader reader = new PcapReader(input);
             DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(output)))) {
            out.write(reader.getGlobalHeader());
            if (pool == null) {
                PcapReader.Packet raw;
                while ((raw = reader.next()) != null) consume(raw, parser.parse(raw.bytes()), out, reader);
            } else {
                int batchSize = Math.max(32, threadCount * 16);
                List<PcapReader.Packet> batch = new ArrayList<>(batchSize);
                PcapReader.Packet raw;
                while ((raw = reader.next()) != null) {
                    batch.add(raw);
                    if (batch.size() >= batchSize) { processBatch(batch, pool, out, reader); batch.clear(); }
                }
                if (!batch.isEmpty()) processBatch(batch, pool, out, reader);
            }
        } finally {
            if (pool != null) {
                pool.shutdown();
                try { if (!pool.awaitTermination(30, TimeUnit.SECONDS)) pool.shutdownNow(); }
                catch (InterruptedException e) { pool.shutdownNow(); Thread.currentThread().interrupt(); }
            }
        }
        printSummary(input, output);
    }

    private void processBatch(List<PcapReader.Packet> batch, ExecutorService pool,
                              DataOutputStream out, PcapReader reader) throws IOException {
        List<Future<PacketInfo>> futures = new ArrayList<>(batch.size());
        for (PcapReader.Packet raw : batch) futures.add(pool.submit(() -> parser.parse(raw.bytes())));
        // Consume parsed packets in capture order to preserve PCAP ordering.
        for (int i=0; i<batch.size(); i++) {
            try { consume(batch.get(i), futures.get(i).get(), out, reader); }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("Packet processing interrupted", e); }
            catch (ExecutionException e) { throw new IOException("Packet parsing failed", e.getCause()); }
        }
    }

    private void consume(PcapReader.Packet raw, PacketInfo p, DataOutputStream out, PcapReader reader) throws IOException {
        packets++; bytes += raw.bytes().length;
        if (p.tcp) tcp++; if (p.udp) udp++;
        suspiciousDetector.analyze(p);
        if (p.ipv4 && p.srcPort >= 0) flows.merge(p.flowKey(), 1L, Long::sum);
        apps.merge(p.app, 1L, Long::sum);
        if (p.domain != null && !p.domain.isBlank()) domains.merge(p.domain, 1L, Long::sum);
        boolean block = blockedIps.contains(p.srcIp) || blockedIps.contains(p.dstIp)
                || blockedPorts.contains(p.srcPort) || blockedPorts.contains(p.dstPort)
                || (p.domain != null && blockedDomains.stream().anyMatch(d ->
                    p.domain.equalsIgnoreCase(d) || p.domain.toLowerCase(Locale.ROOT).endsWith("." + d.toLowerCase(Locale.ROOT))));
        if (block) { dropped++; return; }
        writePacket(out, reader, raw);
    }

    private void printSummary(Path input, Path output) {
        System.out.println("\n===== Packet Analyzer Java - Summary =====");
        System.out.println("Input: " + input); System.out.println("Output: " + output);
        System.out.println("Processing mode: " + (threadCount == 1 ? "Single-threaded" : "Multithreaded (" + threadCount + " workers)"));
        System.out.println("Packets read: " + packets); System.out.println("Bytes read: " + bytes);
        System.out.println("TCP packets: " + tcp); System.out.println("UDP packets: " + udp);
        System.out.println("Unique flows: " + flows.size()); System.out.println("Packets dropped by rules: " + dropped);
        System.out.println("\nApplication counts:"); apps.forEach((k,v) -> System.out.println("  " + k + ": " + v));
        System.out.println("\nTop detected domains:");
        domains.entrySet().stream().sorted(Map.Entry.<String,Long>comparingByValue().reversed())
                .limit(10).forEach(e -> System.out.println("  " + e.getKey() + ": " + e.getValue()));
        System.out.println("\n===== Suspicious Traffic Detection =====");

        List<String> alerts = suspiciousDetector.getAlerts();

        if (alerts.isEmpty()) {
          System.out.println("No suspicious activity detected.");
        } else {
          for (String alert : alerts) {
            System.out.println("\n" + alert);
          }
        }

        System.out.println("\nTotal suspicious alerts: " + alerts.size());
        // Generate CSV report
        Path csvPath = output.resolveSibling("analysis_report.csv");

        try {
        CsvReportWriter writer = new CsvReportWriter();

          writer.writeReport(
          csvPath,
          packets,
          bytes,
          tcp,
          udp,
          flows.size(),
          dropped,
          apps,
          domains,
          suspiciousDetector.getAlertRecords()
        );

        System.out.println("\nCSV report generated: " + csvPath);

        } catch (IOException e) {
        System.out.println("Failed to generate CSV report: " + e.getMessage());
        }
        }

    private void writePacket(DataOutputStream out, PcapReader r, PcapReader.Packet p) throws IOException {
        int magicByte = r.getGlobalHeader()[0] & 255;
        boolean le = magicByte == 0xd4 || magicByte == 0x4d;
        write32(out, p.seconds(), le); write32(out, p.fraction(), le);
        write32(out, p.bytes().length, le); write32(out, p.originalLength(), le); out.write(p.bytes());
    }
    private static void write32(DataOutputStream out, long v, boolean le) throws IOException {
        if (le) { out.writeByte((int)v); out.writeByte((int)(v>>>8)); out.writeByte((int)(v>>>16)); out.writeByte((int)(v>>>24)); }
        else { out.writeByte((int)(v>>>24)); out.writeByte((int)(v>>>16)); out.writeByte((int)(v>>>8)); out.writeByte((int)v); }
    }
}
