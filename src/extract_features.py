import pandas as pd
import numpy as np
from os.path import exists
from collections import defaultdict
from scipy.stats import kurtosis, skew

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

        # Keys to this are: ((ip, port), (ip, port), protocol) where (ip, port) are source/destination
        self.__flows = defaultdict(lambda: {
        'total_packets': 0,
        'total_bytes': 0,
        'forward_packets': 0,
        'forward_bytes': 0,
        'reverse_packets': 0,
        'reverse_bytes': 0,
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
        """
        Performs the network flows extraction.
        All network flows from a single pcap/pcapng file are in self.__flows
        """

        self.__reset_flows()
        for packet in self.__packet_list:
            #             source_ip     source_port
            src_tuple = (packet[1][0], packet[1][1])

            #             dest_ip       dest_port
            dst_tuple = (packet[2][0], packet[2][1])
            # canonical key creating min_max
            if src_tuple < dst_tuple:
                endpoint_A = src_tuple
                endpoint_B = dst_tuple
            else:
                endpoint_A = dst_tuple
                endpoint_B = src_tuple
            canonical_key = (endpoint_A, endpoint_B)
            flow_key = canonical_key + (packet[3],)

            # endpoint_A -> endpoint_B: direction forward
            # endpoint_B -> endpoint_A: direction revered
            if src_tuple == endpoint_A and dst_tuple == endpoint_B:
                direction = 'forward'
            elif src_tuple == endpoint_B and dst_tuple == endpoint_A:
                direction = 'reversed'

            packet_timestamp = float(packet[0].time)
            packet_size = len(packet[0])
            current_flow = self.__flows[flow_key]

            if current_flow['start_time'] is None:
                current_flow['start_time'] = packet_timestamp

            if current_flow['end_time'] is not None:
                inter_arrival_time = packet_timestamp - current_flow['end_time']
                current_flow['inter_arrival_times'].append(inter_arrival_time)

            current_flow['end_time'] = packet_timestamp
            current_flow['total_packets'] += 1
            current_flow['total_bytes'] += packet_size
            current_flow['packet_sizes'].append(packet_size)
            if direction == 'forward':
                current_flow['forward_packets'] += 1
                current_flow['forward_bytes'] += packet_size
            elif direction == 'reversed':
                current_flow['reverse_packets'] += 1
                current_flow['reverse_bytes'] += packet_size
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

        # unpack self.__flows and extract features.
        # self.__flows contains network flows extracted from a SINGLE pcap/pcapng file.
        # each flow_data instance in self.__flows is one network flow, a communication(connection) between 2 ip addresses, on a source and destination port via a certain protocol.
        for key, flow_data in flows.items():
            # reset the features for a single PCAP/PCAPNG file to their default values
            self.__reset_features()

            # Extract flow ip, port, protocol
            self.__extract_flow_ip_port_proto(key)

            # Extract flow duratioj
            self.__extract_flow_duration(flow_data)

            # extract flow total packets
            self.__features['total_packets'] = flow_data['total_packets']

            # extract flow total bytes
            self.__features['total_bytes'] =  flow_data['total_bytes']

            # Extract flow packet statistics
            self.__extract_flow_packet_statistics(flow_data)

            # Extract flow interarrival time statistics
            self.__extract_flow_iat(flow_data)

            # Write model features to csv (for a single network flow)
            # One data instance(one line) in the csv represents features extracted from a single network flow.
            self.__write_to_csv()

    def __reset_features(self):
        """
        Sets the internal variable self.__features default values.
        self.features holds the model features for one flow.
        self.features reprezents a data instance, a line in csv_file.
        """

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
        """
        Writes data to self.__csv_file.
        If self.__csv_file does not exist then it will create it and add csv header.
        If self.__csv_file exists then it will append data to it.
        """

        df = pd.DataFrame([self.__features])
        if not exists(self.__csv_file):
            df.to_csv(self.__csv_file, index=False)
        else:
            # csv file has no header
            df.to_csv(self.__csv_file, mode='a', header=False, index=False)
        print(f"[*] Features where successfully saved in file: {self.__csv_file}")

    def __extract_flow_ip_port_proto(self, key):
        """
        Extract the following model features from network flow(only one flow):
            - source ip
            - source port
            - destination ip
            - destination port
            - flow protocol

        :param : key -> key of self.__flows dictionary
        :return: does not have
        """

        (source, destination, protocol) = key
        (src_ip, src_port) = source
        (dst_ip, dst_port) = destination
        self.__features['src_ip'] = src_ip # source[0]
        self.__features['src_port'] = src_port # source[1]
        self.__features['dst_ip'] = dst_ip # destination[0]
        self.__features['dst_port'] = dst_port # destination[1]
        self.__features['protocol'] = protocol # flow protocol

    def __extract_flow_duration(self, flow_data):
        """
        Extract the following model features from network flow(only one flow):
            - flow duration (in seconds)

        :param flow_data: value for self.__flows dictionary.
        """

        self.__features['flow_duration_sec'] = flow_data['end_time'] - flow_data['start_time'] if flow_data['total_packets'] > 1 else 0

    def __extract_flow_packet_statistics(self, flow_data):
        """
        Extract the following model features from network flow(only one flow):
            - average packet size
            - standard packet size
            - minimum packet size
            - maximum packet size

        :param flow_data: value for self.__flows dictionary.
        """

        # Calculăm statisticile pentru dimensiunea pachetelor
        avg_pkt_size = np.mean(flow_data['packet_sizes']) if flow_data['packet_sizes'] else 0
        std_pkt_size = np.std(flow_data['packet_sizes']) if len(flow_data['packet_sizes']) > 1 else 0
        min_pkt_size = np.min(flow_data['packet_sizes']) if flow_data['packet_sizes'] else 0
        max_pkt_size = np.max(flow_data['packet_sizes']) if flow_data['packet_sizes'] else 0

        self.__features['avg_pkt_size'] = avg_pkt_size
        self.__features['std_pkt_size'] = std_pkt_size
        self.__features['min_pkt_size'] = min_pkt_size
        self.__features['max_pkt_size'] = max_pkt_size

    def __extract_flow_iat(self, flow_data):
        """
        Extract the following model features from network flow(only one flow):
            - average packet interarrival time
            - standard packet interarrival time
            - minimum packet interarrival time
            - maximum packet interarrival time

        :param flow_data: value for self.__flows dictionary.
        """

        # Calculăm statisticile pentru timpii dintre pachete (IAT)
        avg_iat = np.mean(flow_data['inter_arrival_times']) if flow_data['inter_arrival_times'] else 0
        std_iat = np.std(flow_data['inter_arrival_times']) if len(flow_data['inter_arrival_times']) > 1 else 0
        min_iat = np.min(flow_data['inter_arrival_times']) if flow_data['inter_arrival_times'] else 0
        max_iat = np.max(flow_data['inter_arrival_times']) if flow_data['inter_arrival_times'] else 0

        self.__features['avg_inter_arrival_time'] = avg_iat
        self.__features['std_inter_arrival_time'] = std_iat
        self.__features['min_inter_arrival_time'] = min_iat
        self.__features['max_inter_arrival_time'] = max_iat

        def __extract_kurtosis(self, flow_data):
            """
            De implementat
            :param self:
            :param data:
            :return:
            """
            pass

        def __extract_skew(self, flow_data):
            """
            De implementat
            :param self:
            :param data:
            :return:
            """
            pass
