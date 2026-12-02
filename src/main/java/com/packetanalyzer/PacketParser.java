package com.packetanalyzer;

import java.util.Arrays;

public class PacketParser {
    public PacketInfo parse(byte[] b) {
        PacketInfo p=new PacketInfo(); p.packet=b;
        if(b.length<14)return p;
        int etherType=u16(b,12);
        int off=14;
        // Handle one VLAN tag
        if(etherType==0x8100 && b.length>=18){etherType=u16(b,16);off=18;}
        if(etherType!=0x0800 || b.length<off+20)return p;
        int ver=(b[off]>>4)&15, ihl=(b[off]&15)*4;
        if(ver!=4 || ihl<20 || b.length<off+ihl)return p;
        p.ipv4=true;
        p.srcIp=ip(b,off+12); p.dstIp=ip(b,off+16);
        p.protocol=b[off+9]&255;
        int trans=off+ihl;
        if(p.protocol==6 && b.length>=trans+20){
            p.tcp=true;p.srcPort=u16(b,trans);p.dstPort=u16(b,trans+2);
            int tcpH = ((b[trans + 12] >> 4) & 15) * 4;

        // Extract TCP flags
        int flags = b[trans + 13] & 255;
        p.syn = (flags & 0x02) != 0;
        p.ack = (flags & 0x10) != 0;
        p.fin = (flags & 0x01) != 0;
        p.rst = (flags & 0x04) != 0;

        if (tcpH >= 20 && b.length >= trans + tcpH) {
        p.payloadOffset = trans + tcpH;
        p.payloadLength = b.length - p.payloadOffset;
        }
        } else if(p.protocol==17 && b.length>=trans+8){
            p.udp=true;p.srcPort=u16(b,trans);p.dstPort=u16(b,trans+2);
            p.payloadOffset=trans+8;p.payloadLength=b.length-p.payloadOffset;
        }
        if(p.payloadOffset>=0 && p.payloadLength>0){
            byte[] payload=Arrays.copyOfRange(b,p.payloadOffset,b.length);
            String host=Extractors.httpHost(payload);
            if(host==null)host=Extractors.tlsSni(payload);
            if(host==null && p.udp && (p.srcPort==53||p.dstPort==53))host=Extractors.dnsName(payload);
            if(host!=null)p.domain=host;
        }
        p.app=Classifier.classify(p.domain,p.protocol,p.srcPort,p.dstPort);
        return p;
    }
    static int u16(byte[] b,int o){return ((b[o]&255)<<8)|(b[o+1]&255);}
    static String ip(byte[] b,int o){return (b[o]&255)+"."+(b[o+1]&255)+"."+(b[o+2]&255)+"."+(b[o+3]&255);}
}
