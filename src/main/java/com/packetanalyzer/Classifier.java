package com.packetanalyzer;

import java.util.Locale;

public class Classifier {
    static String classify(String domain,int proto,int src,int dst) {
        if(domain!=null&&!domain.isBlank()) {
            String d=domain.toLowerCase(Locale.ROOT);
            if(d.contains("youtube")||d.contains("ytimg"))return "YouTube";
            if(d.contains("google"))return "Google";
            if(d.contains("facebook")||d.contains("fbcdn")||d.contains("meta"))return "Facebook";
            if(d.contains("instagram"))return "Instagram";
            if(d.contains("whatsapp"))return "WhatsApp";
            if(d.contains("twitter")||d.contains("x.com")||d.contains("twimg"))return "Twitter/X";
            if(d.contains("netflix")||d.contains("nflx"))return "Netflix";
            if(d.contains("amazon")||d.contains("cloudfront"))return "Amazon";
            if(d.contains("microsoft")||d.contains("office")||d.contains("outlook")||d.contains("bing"))return "Microsoft";
            if(d.contains("apple")||d.contains("icloud"))return "Apple";
            if(d.contains("telegram"))return "Telegram";
            if(d.contains("tiktok")||d.contains("bytedance"))return "TikTok";
            if(d.contains("spotify"))return "Spotify";
            if(d.contains("zoom"))return "Zoom";
            if(d.contains("discord"))return "Discord";
            if(d.contains("github"))return "GitHub";
            return "HTTPS";
        }
        if(src==53||dst==53)return "DNS";
        if(src==80||dst==80)return "HTTP";
        if(src==443||dst==443)return "HTTPS";
        if(proto==17&&(src==443||dst==443))return "QUIC";
        return "Unknown";
    }
}
