from scapy.all import rdpcap, IP, TCP, UDP
from os.path import exists

#from icecream import ic

def read_packets(file):
    """
    Extract network packets from a pcap or pcapng file with traffic.
    :param file: .pcap or pcapng file that contains network traffic.
    :return packet_list: a python list of tuples.
        Each member(tuple) represents data for one packet.
        Each member(tuple) has the following structure:
            1st member -> packet data (contains IP layer and TCP/UDP protocols)
            2nd member -> tuple of (source_ip, source_port) for packet
            3rd member -> tuple of (destination_ip, destination_port) for packet
            4th member -> protocol for packet
            packet_list = [packet_data, (source_ip, source_port), (destination_ip, destination_port), protocol]
    """
    if not exists(file):
        raise FileNotFoundError(f'File not found {file}')
    print(f'Started reading packets from {file}')
    split_file = file.split('/')
    pcap_name = split_file[-1]
    is_netflix_traffic = 0 # False
    if 'netflix' in pcap_name:
        is_netflix_traffic = 1 # True
    # Read .pcap or pcapng file
    packet_list = []
    packets = rdpcap(file)
    print(f"File {file} has {len(packets)} packets.")
    for i, packet in enumerate(packets):
        if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
            # Packet Source IP, Destination IP, Protocol
            # source ip
            src_ip = packet[IP].src

            # destination ip
            dst_ip = packet[IP].dst

            # protocol
            # 6 is TCP
            if packet[IP].proto == 6:
                proto = 0 # TCP protocol
            # 17 is UDP
            elif packet[IP].proto == 17:
                proto = 1 # UDP protocol
            else:
                proto = 0 # I will consider any other protocol as being asimilated to the TCP Protocol. While studying the resulting .csv file, there is no other protocol listed.
            # source port
            # 6 is TCP
            # 17 is UDP
            src_port = packet.sport

            # destination port
            # 6 is TCP
            # 17 is UDP
            dst_port = packet.dport

            packet_list.append((packet, (src_ip, src_port), (dst_ip, dst_port), proto))
    print(f'Finished reading packets from {file}')
    return packet_list, is_netflix_traffic

if __name__ == "__main__":
    pass
