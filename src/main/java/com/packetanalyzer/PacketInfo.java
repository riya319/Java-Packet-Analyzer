package com.packetanalyzer;

public class PacketInfo {
    public String srcIp = "", dstIp = "", app = "Unknown", domain = "";

    public int srcPort = -1, dstPort = -1, protocol = -1,
            payloadOffset = -1, payloadLength = 0;

    public boolean ipv4 = false, tcp = false, udp = false;

    // TCP flags
    public boolean syn = false, ack = false, fin = false, rst = false;

    public byte[] packet;

    public String flowKey() {
        return srcIp + ":" + srcPort + " -> " + dstIp + ":" + dstPort + "/" + protocol;
    }
}