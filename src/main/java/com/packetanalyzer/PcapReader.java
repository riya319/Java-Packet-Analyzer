package com.packetanalyzer;

import java.io.*;
import java.nio.file.*;
import java.util.*;

public class PcapReader implements AutoCloseable {
    public record Packet(long seconds, long fraction, byte[] bytes, long originalLength) {}
    private final DataInputStream in;
    private final boolean littleEndian;
    private final boolean nano;
    private final byte[] globalHeader;

    public PcapReader(Path path) throws IOException {
        in = new DataInputStream(new BufferedInputStream(Files.newInputStream(path)));
        globalHeader = in.readNBytes(24);
        if (globalHeader.length != 24) throw new EOFException("Incomplete PCAP header");
        int magic = ((globalHeader[0]&255)<<24)|((globalHeader[1]&255)<<16)|((globalHeader[2]&255)<<8)|(globalHeader[3]&255);
        littleEndian = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
        nano = magic == 0xa1b23c4d || magic == 0x4d3cb2a1;
        if (!(magic==0xa1b2c3d4 || magic==0xd4c3b2a1 || magic==0xa1b23c4d || magic==0x4d3cb2a1))
            throw new IOException("Unsupported PCAP magic number (file may be PCAPNG)");
    }
    public byte[] getGlobalHeader(){ return globalHeader.clone(); }
    private long u32(byte[] b,int o) {
        if(littleEndian) return (b[o]&255L)|((b[o+1]&255L)<<8)|((b[o+2]&255L)<<16)|((b[o+3]&255L)<<24);
        return ((b[o]&255L)<<24)|((b[o+1]&255L)<<16)|((b[o+2]&255L)<<8)|(b[o+3]&255L);
    }
    public Packet next() throws IOException {
        byte[] h=in.readNBytes(16);
        if(h.length==0)return null;
        if(h.length!=16)throw new EOFException("Truncated packet header");
        long sec=u32(h,0), frac=u32(h,4), cap=u32(h,8), orig=u32(h,12);
        if(cap>64*1024*1024)throw new IOException("Unreasonable captured packet size: "+cap);
        byte[] data=in.readNBytes((int)cap);
        if(data.length!=cap)throw new EOFException("Truncated packet data");
        return new Packet(sec,frac,data,orig);
    }
    public boolean isNano(){return nano;}
    @Override public void close() throws IOException {in.close();}
}
