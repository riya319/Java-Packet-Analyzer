package com.packetanalyzer;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

public class Extractors {
    static String httpHost(byte[] p) {
        String s=new String(p,StandardCharsets.ISO_8859_1);
        if(!(s.startsWith("GET ")||s.startsWith("POST")||s.startsWith("PUT ")||s.startsWith("HEAD")||s.startsWith("DELETE")||s.startsWith("OPTIONS")))return null;
        for(String line:s.split("\\r?\\n")) {
            if(line.toLowerCase(Locale.ROOT).startsWith("host:")) {
                String host=line.substring(5).trim();
                int colon=host.lastIndexOf(':'); if(colon>0)host=host.substring(0,colon);
                return host;
            }
        }
        return null;
    }
    static String tlsSni(byte[] p) {
        try {
            if(p.length<9 || (p[0]&255)!=22 || (p[5]&255)!=1)return null;
            int off=9; off+=2+32;
            int sid=p[off++]&255;off+=sid;
            int cs=PacketParser.u16(p,off);off+=2+cs;
            int cm=p[off++]&255;off+=cm;
            int extLen=PacketParser.u16(p,off);off+=2;
            int end=Math.min(p.length,off+extLen);
            while(off+4<=end) {
                int type=PacketParser.u16(p,off), len=PacketParser.u16(p,off+2);off+=4;
                if(off+len>end)return null;
                if(type==0 && len>=5) {
                    int nameLen=PacketParser.u16(p,off+3);
                    if(off+5+nameLen<=off+len)return new String(p,off+5,nameLen,StandardCharsets.US_ASCII);
                }
                off+=len;
            }
        } catch(Exception ignored) {}
        return null;
    }
    static String dnsName(byte[] p) {
        try {
            if(p.length<13 || (p[2]&0x80)!=0)return null;
            int qd=((p[4]&255)<<8)|(p[5]&255); if(qd==0)return null;
            int off=12;StringBuilder s=new StringBuilder();
            while(off<p.length){int len=p[off++]&255;if(len==0)break;if(len>63||off+len>p.length)return null;if(s.length()>0)s.append('.');s.append(new String(p,off,len,StandardCharsets.US_ASCII));off+=len;}
            return s.length()==0?null:s.toString();
        }catch(Exception e){return null;}
    }
}
