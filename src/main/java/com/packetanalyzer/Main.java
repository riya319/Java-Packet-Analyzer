package com.packetanalyzer;

import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

public class Main {
    public static void main(String[] args) {
        if (args.length == 0) { usage(); return; }
        Path input = Path.of(args[0]);
        Path output = Path.of(args.length > 1 && !args[1].startsWith("--") ? args[1] : "filtered.pcap");
        Set<String> blockedDomains = new HashSet<>(), blockedIps = new HashSet<>();
        Set<Integer> blockedPorts = new HashSet<>();
        int threads = 1;
        for (int i=1; i<args.length; i++) {
            switch (args[i]) {
                case "--block-domain" -> { if (i+1<args.length) blockedDomains.add(args[++i].toLowerCase(Locale.ROOT)); }
                case "--block-ip" -> { if (i+1<args.length) blockedIps.add(args[++i]); }
                case "--block-port" -> { if (i+1<args.length) blockedPorts.add(Integer.parseInt(args[++i])); }
                case "--threads" -> { if (i+1<args.length) threads = Math.max(1, Integer.parseInt(args[++i])); }
                case "--help", "-h" -> { usage(); return; }
            }
        }
        try { new Analyzer(blockedDomains, blockedIps, blockedPorts, threads).process(input, output); }
        catch (IOException e) { System.err.println("Error: " + e.getMessage()); System.exit(1); }
        catch (NumberFormatException e) { System.err.println("Invalid numeric argument: " + e.getMessage()); System.exit(1); }
    }
    private static void usage() {
        System.out.println("Usage: java com.packetanalyzer.Main input.pcap [output.pcap] [options]");
        System.out.println("  --threads N        Parse packets using N worker threads");
        System.out.println("  --block-domain D   Block a domain and its subdomains");
        System.out.println("  --block-ip IP      Block packets to/from an IP address");
        System.out.println("  --block-port P     Block packets to/from a port");
    }
}
