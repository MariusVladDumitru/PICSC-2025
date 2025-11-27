import pandas as pd
import numpy as np
from os.path import exists
from collections import defaultdict

class extract_flows():
    """
    Extracts network flows from a provided packet_list.
    packet_list is intended to be provided by read_packets.read_packets(file).
    NOTE: packet_list contains the packet data extracted from A SINGLE pcap/pcapng file
          A single pcap/pcang file is considered a single capture.
          Avoids error of type: last packet of capture file x, first packet of capture file x+1
    """

    def __init__(self, packet_list):
        """
        Class constructor.
        :param packet_list: a list of touples.
            Each member(tuple) represents data for one packet.
            Each member(tuple) has the following structure:
                1st member -> packet data (IP Layer + TCP/UDP protocol)
                2nd member -> tuple of (source_ip, source_port) for packet
                3rd member -> tuple of (destination_ip, destination_port) for packet
                4th member -> protocol for packet.
                packet_list = [packet_data, (source_ip, source_port), (destination_ip, destination_port), protocol]
        NOTE: packet_list contains the packet data extracted from A SINGLE pcap/pcapng file
        :return : Does not have a return type
        """
        self.__packet_list = packet_list
        self.__extract_flows()

    def __reset_flows(self):
        """
        @self.flows -> data structure that contains information about network flows extracted from a single pcap/pcapng file.
                       This will be retured by self.get_flows()
        Resets self.flows to it's default value.
        :param self.flows: Contains network flows extracted from a single pcap/pcapng file.
        : return: Does not have a return type
        """
        self.__flows = defaultdict(lambda: {
        'packets': 0,
        'bytes': 0,
        'start_time': None,
        'end_time': None,
        'packet_sizes': [],
        'inter_arrival_times': []
    })

    def get_flows(self):
        """
        Returns the network flows extracted from a single pcap/pcapng file.
        Getter for self.__flows
        :param : no input parameters.
        :return self.flows: Contains network flows extracted from a single pcap/pcapng file.
        """
        return self.__flows

    def __extract_flows(self):
        self.__reset_flows()
        for packet in self.__packet_list:
            # Creăm o cheie canonică pentru flux (sursă/destinație sunt interschimbabile)
            # Asta asigură că pachetele de la A->B și B->A ajung în același flux
            # flow key
            #                               source_ip     source_port     dest_ip       dest_port
            flow_key_part1 = tuple(sorted(((packet[1][0], packet[1][1]), (packet[2][0], packet[2][1]))))
            #                            packet_protocol(TCP/UDP)
            flow_key = flow_key_part1 + (packet[3],)

            # Packet Timestamp
            timestamp = float(packet[0].time)
            packet_size = len(packet[0])

            # Actualizăm trăsăturile pentru acest flux
            flow = self.__flows[flow_key]

            if flow['start_time'] is None:
                flow['start_time'] = timestamp

            # Calculăm timpul dintre pachete (inter-arrival time)
            if flow['end_time'] is not None:
                inter_arrival_time = timestamp - flow['end_time']
                flow['inter_arrival_times'].append(inter_arrival_time)

            flow['end_time'] = timestamp
            flow['packets'] += 1
            flow['bytes'] += packet_size
            flow['packet_sizes'].append(packet_size)
        print(f"[*] {len(self.__flows)} unique network fluxed identified.")

class extract_features():
    """
    Extracts model features and writes the into a csv file.
    """
    def __init__(self, flows, csv_file):
        """

        :param flows: Network flows extracted from a single pcap/pcapng file(a single moment of capture).
        :param csv_file: path and name of the csv file where the features will be written.
        """
        self.__flows = flows
        self.__csv_file = csv_file

        # unpack self.__flows and extract fetures
        for key, data in flows.items():
            # reset the features for a single PCAP/PCAPNG file to their default values
            self.__reset_features()

            # Extract flow ip, port, protocol
            self.__extract_flow_ip_port_proto(key)

            # Extract flow direction
            self.__extract_flow_duration(data)

            # extract total packets and total bytes.
            self.__features['total_packets'] = data['packets']
            self.__features['total_bytes'] =  data['bytes']

            # Extract flow packet statistics
            self.__extract_flow_packet_statistics(data)

            # Extract flow iat
            self.__extract_flow_iat(data)

            # Write features, for a single PCAP/PCAPNG file to csv.
            self.__write_to_csv()

    def __reset_features(self):
        self.__features = {
            'src_ip': '',
            'src_port': 0,
            'dst_ip': '',
            'dst_port': 0,
            'protocol': '',
            'flow_duration_sec': 0,
            'total_packets': 0,
            'total_bytes': 0,
            'avg_pkt_size': 0,
            'std_pkt_size': 0,
            'min_pkt_size': 0,
            'max_pkt_size': 0,
            'avg_inter_arrival_time': 0.0,
            'std_inter_arrival_time': 0.0,
            'min_inter_arrival_time': 0.0,
            'max_inter_arrival_time': 0.0
       }

    def __write_to_csv(self):
        df = pd.DataFrame([self.__features])
        if not exists(self.__csv_file):
            df.to_csv(self.__csv_file, index=False)
        else:
            # csv file has no header
            df.to_csv(self.__csv_file, mode='a', header=False, index=False)
        print(f"[*] Features where successfully saved in file: {self.__csv_file}")

    def __extract_flow_ip_port_proto(self, key):
        (source, destination, protocol) = key
        (src_ip, src_port) = source
        (dst_ip, dst_port) = destination
        self.__features['src_ip'] = src_ip # source[0]
        self.__features['src_port'] = src_port # source[1]
        self.__features['dst_ip'] = dst_ip # destination[0]
        self.__features['dst_port'] = dst_port # destination[1]
        self.__features['protocol'] = protocol # flow protocol

    def __extract_flow_duration(self, data):
        self.__features['flow_duration_sec'] = data['end_time'] - data['start_time'] if data['packets'] > 1 else 0

    def __extract_flow_packet_statistics(self, data):
        # Calculăm statisticile pentru dimensiunea pachetelor
        avg_pkt_size = np.mean(data['packet_sizes']) if data['packet_sizes'] else 0
        std_pkt_size = np.std(data['packet_sizes']) if len(data['packet_sizes']) > 1 else 0
        min_pkt_size = np.min(data['packet_sizes']) if data['packet_sizes'] else 0
        max_pkt_size = np.max(data['packet_sizes']) if data['packet_sizes'] else 0

        self.__features['avg_pkt_size'] = avg_pkt_size
        self.__features['std_pkt_size'] = std_pkt_size
        self.__features['min_pkt_size'] = min_pkt_size
        self.__features['max_pkt_size'] = max_pkt_size

    def __extract_flow_iat(self, data):
        # Calculăm statisticile pentru timpii dintre pachete (IAT)
        avg_iat = np.mean(data['inter_arrival_times']) if data['inter_arrival_times'] else 0
        std_iat = np.std(data['inter_arrival_times']) if len(data['inter_arrival_times']) > 1 else 0
        min_iat = np.min(data['inter_arrival_times']) if data['inter_arrival_times'] else 0
        max_iat = np.max(data['inter_arrival_times']) if data['inter_arrival_times'] else 0

        self.__features['avg_inter_arrival_time'] = avg_iat
        self.__features['std_inter_arrival_time'] = std_iat
        self.__features['min_inter_arrival_time'] = min_iat
        self.__features['max_inter_arrival_time'] = max_iat

# def extract_flow_features(file):
#     """
#     Extracts flow features from file.
#     @param file: the pcap
#     """
#     print(f"[*] Procesare fișier PCAP: {pcap_file}")
#
#     # Folosim un defaultdict pentru a stoca informațiile despre fluxuri
#     # Cheia va fi 5-tuple-ul, iar valoarea va fi un dicționar cu trăsăturile
#     flows = defaultdict(lambda: {
#         'packets': 0,
#         'bytes': 0,
#         'start_time': None,
#         'end_time': None,
#         'packet_sizes': [],
#         'inter_arrival_times': []
#     })
#
#     # Citim pachetele din fișierul PCAP
#     packets = scapy.rdpcap(pcap_file)
#
#     # procesari pentru un singur packet
#     for packet in packets:
#         # Verificăm dacă pachetul are stratul IP și TCP/UDP
#         if packet.haslayer(scapy.IP) and (packet.haslayer(scapy.TCP) or packet.haslayer(scapy.UDP)):
#
#             # Extragem informațiile de bază
#             src_ip = packet[scapy.IP].src
#             dst_ip = packet[scapy.IP].dst
#             proto = packet[scapy.IP].proto
#
#             if proto == 6: # TCP
#                 src_port = packet[scapy.TCP].sport
#                 dst_port = packet[scapy.TCP].dport
#             elif proto == 17: # UDP
#                 src_port = packet[scapy.UDP].sport
#                 dst_port = packet[scapy.UDP].dport
#             else:
#                 continue
#
#            # ----- pana aici am implementat in read_packets.py
#
#
#             # Creăm o cheie canonică pentru flux (sursă/destinație sunt interschimbabile)
#             # Asta asigură că pachetele de la A->B și B->A ajung în același flux
#             flow_key_part1 = tuple(sorted(((src_ip, src_port), (dst_ip, dst_port))))
#             flow_key = flow_key_part1 + (proto,)
#
#             # Timestamp-ul pachetului
#             timestamp = float(packet.time)
#             packet_size = len(packet)
#
#             # Actualizăm trăsăturile pentru acest flux
#             flow = flows[flow_key]
#
#             if flow['start_time'] is None:
#                 flow['start_time'] = timestamp
#
#             # Calculăm timpul dintre pachete (inter-arrival time)
#             if flow['end_time'] is not None:
#                 inter_arrival_time = timestamp - flow['end_time']
#                 flow['inter_arrival_times'].append(inter_arrival_time)
#
#             flow['end_time'] = timestamp
#             flow['packets'] += 1
#             flow['bytes'] += packet_size
#             flow['packet_sizes'].append(packet_size)
#     # sfarsit procesari pentru unsingur packet
#     print(f"[*] Am identificat {len(flows)} fluxuri unice.")
#
#     # Procesăm fluxurile pentru a calcula trăsăturile finale
#     # Fluxurile de date sunt asociate pachetelor DINTR-UN SINGUR FISIER PCAP/PCAPNG.
#     # SA NU AMESTECI FLUXURILE DE DATE DIN FISIERE PCAP DIFERITE.
#     feature_list = []
#     for key, data in flows.items():
#         # Extragem cheia pentru a o adăuga în CSV
#         (ip_tuple1, ip_tuple2, proto) = key
#         (ip1, port1) = ip_tuple1
#         (ip2, port2) = ip_tuple2
#
#         # Calculăm durata fluxului
#         duration = data['end_time'] - data['start_time'] if data['packets'] > 1 else 0
#
#         # Calculăm statisticile pentru dimensiunea pachetelor
#         avg_pkt_size = np.mean(data['packet_sizes']) if data['packet_sizes'] else 0
#         std_pkt_size = np.std(data['packet_sizes']) if len(data['packet_sizes']) > 1 else 0
#         min_pkt_size = np.min(data['packet_sizes']) if data['packet_sizes'] else 0
#         max_pkt_size = np.max(data['packet_sizes']) if data['packet_sizes'] else 0
#
#         # Calculăm statisticile pentru timpii dintre pachete (IAT)
#         avg_iat = np.mean(data['inter_arrival_times']) if data['inter_arrival_times'] else 0
#         std_iat = np.std(data['inter_arrival_times']) if len(data['inter_arrival_times']) > 1 else 0
#         min_iat = np.min(data['inter_arrival_times']) if data['inter_arrival_times'] else 0
#         max_iat = np.max(data['inter_arrival_times']) if data['inter_arrival_times'] else 0
#
#         feature_list.append({
#             'src_ip': ip1,
#             'src_port': port1,
#             'dst_ip': ip2,
#             'dst_port': port2,
#             'protocol': proto,
#             'flow_duration_sec': duration,
#             'total_packets': data['packets'],
#             'total_bytes': data['bytes'],
#             'avg_pkt_size': avg_pkt_size,
#             'std_pkt_size': std_pkt_size,
#             'min_pkt_size': min_pkt_size,
#             'max_pkt_size': max_pkt_size,
#             'avg_inter_arrival_time': avg_iat,
#             'std_inter_arrival_time': std_iat,
#             'min_inter_arrival_time': min_iat,
#             'max_inter_arrival_time': max_iat
#         })
#
#     # Creăm un DataFrame pandas și îl salvăm ca CSV
#     df = pd.DataFrame(feature_list)
#     output_csv = "youtube_flow_features.csv"
#     df.to_csv(output_csv, index=False)
#     print(f"[*] Trăsăturile au fost salvate cu succes în fișierul: {output_csv}")

# --- Execuția scriptului ---
if __name__ == "__main__":
    pass