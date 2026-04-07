from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def packet_callback(packet):
    if packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        
        proto_name = "Other"
        if packet.haslayer(TCP): proto_name = "TCP"
        elif packet.haslayer(UDP): proto_name = "UDP"
        elif packet.haslayer(ICMP): proto_name = "ICMP"
        
        print(f"[+] Source: {ip_src} | Destination: {ip_dst} | Protocol: {proto_name}")

        if packet.haslayer(TCP) or packet.haslayer(UDP):
            if packet.payload:
                print(f"    Raw Data: {str(packet.payload)[:50]}")

print("="*40)
print("  CODEALPHA NETWORK SNIFFER STARTING... ")
print("="*40)

sniff(prn=packet_callback, store=False)
