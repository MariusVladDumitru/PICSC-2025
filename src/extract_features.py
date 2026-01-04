import pandas as pd
import numpy as np
from os.path import exists
from collections import defaultdict
from scipy.stats import kurtosis, skew
from icecream import ic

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
        'flow_total_packets': 0, # total number of packets inside a flow
        'flow_total_bytes': 0, # size of the whole flow (in bytes) (sum of all package sizes)
        'flow_forward_packets': 0, # number of forward packets
        'flow_forward_bytes': 0, # number of forward byes
        'flow_forward_packets_percentage': 0, # (flow_forward_packets/flow_total_packets) * 100. How much % from the flow_total_packets are flow_forward_packages.
        'flow_forward_bytes_percentage': 0, # (flow_forward_bytes/flow_total_bytes) * 100. How much % from the flow_total_bytes are flow_forward_bytes.
        'flow_reversed_packets': 0, # number of reversed packets
        'flow_reversed_bytes': 0, # number of reversed bytes
        'flow_reversed_packets_percentage': 0, # (flow_reverse_packets/flow_total_packets) * 100. How much % from the flow_total_packets are flow_reverse_packets.
        'flow_reversed_bytes_percentage': 0, # (flow_reverse_bytes / flow_total_bytes) * 100. How much % from the flow_total_bytes are flow_reverse_bytes.
        'flow_start_time': None, # the start time of the flow aka the timestamp of the first packet in the flow
        'flow_end_time': 0, # the end time of the flow aka the timestamp of the last packet in the flow
        'flow_duration': 0, # measured in seconds, this is the duration of the flow aka flow_end_time - flow_start_time
        'flow_payload_switches': 0, # number of payload switches between consecutive packets. When the payload length between two consecutive packets is not the same, then a switch is counted.
        'flow_payload_switch_ratio': 0, # ratio between (current_flow['flow_packet_sizes][-1]) / (flow_total_packets - 1). When the payload length between two consecutive packets is not the same, that is counted as a switch.
        'flow_packet_sizes': [], # list that holds all packet sizes ( in bytes)
        'flow_zero_count_ratio_packet_sizes': 0, # number of zeros in flow_packet_sizes / len(flow_packet_sizes)
        'flow_relative_times': [], # list that hold the time difference between the current packet and the first packet(beginning of the flow).
        'flow_zero_count_ratio_relative_times': 0, # number of zeros in flow_relative_times / len(flow_relative_times).
        'flow_inter_arrival_times': [], # list that holds all flow inter arrival times.
        'flow_zero_count_ratio_inter_arrival_times': 0, # number of zeros in flow_inter_arrival_times / len(flow_inter_arrival_times)
        'flow_active_times': [], # the periods of time where network activity exists, based on a threshold
        'flow_zero_count_ratio_active_times': 0, # number of zeros in flow_active_times / len(flow_active_times)
        'flow_idle_times': [], # the periods of time where there is no network activity/very low network activity, based on a threshold
        'flow_zero_count_ratio_idle_times': 0, # number of zeros in flow_idle_times / len(flow_idle_times).
        'flow_threshold': 1, # threshold, in seconds, for calculating active and idle times. POSIBIL ACEST PRAG SA TREBUIASCA MODIFICAT.
        'flow_active_times_percentage': 0, # (sum of all flow_active_times) / flow_duration) * 100
        'flow_idle_times_percentage': 0, # ((sum of all flow_idle_times) / flow_duration) * 100
        'flow_switch_active-inactive': 0, # the number of passes from active to inactive periods of time
        'flow_switch_inactive-active': 0, # the number of passes from inactive to active periods of time
        'flow_switch_ratio_active-inactive': 0, # ration between flow_switch_active-inactive / flow_switch_inactive-active.
        'flow_switch_ratio_inactive-active': 0 # ration between flow_switch_inactive-active / flow_switch_active-inactive.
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
            # packet protocol, size, timestamp.
            packet_protocol = packet[3]
            packet_size = len(packet[0])
            packet_timestamp = float(packet[0].time)

            # canonical key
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
            current_canonical_key = (endpoint_A, endpoint_B)

            # packet direction
            # endpoint_A -> endpoint_B: direction forward
            # endpoint_B -> endpoint_A: direction revered
            if src_tuple == endpoint_A and dst_tuple == endpoint_B:
                packet_direction = 'forward'
            elif src_tuple == endpoint_B and dst_tuple == endpoint_A:
                packet_direction = 'reversed'

            # current_flow_key
            # ((ip, port) = Endpoint_A, (ip, port) = Endpoint_B, direction, Transport_Protocol)
            current_flow_key = current_canonical_key + (packet_direction, packet_protocol)
            # current_flow
            current_flow = self.__flows[current_flow_key]

            # current flow features
            # flow total packets and total bytes
            current_flow['flow_total_packets'] += 1
            current_flow['flow_total_bytes'] += packet_size



            # flow forward/reversed packets and bytes
            if packet_direction == 'forward':
                current_flow['flow_forward_packets'] += 1
                current_flow['flow_forward_bytes'] += packet_size
            elif packet_direction == 'reversed':
                current_flow['flow_reversed_packets'] += 1
                current_flow['flow_reversed_bytes'] += packet_size
            else:
                raise Exception("Packet direction is not forward/reversed. This should not happen!")

            # flow start time and inter_arrival_times.
            # Current packet IS the first packet of the flow, found the beginning of the flow.
            if current_flow['flow_start_time'] is None:
                current_flow['flow_start_time'] = packet_timestamp
            else:
                # current packet IS NOT the first one in the flow(NOT the beginning of the flow).
                # Calculate relative time from the beginning of the flow(first packet) to the current packet
                relative_time = packet_timestamp - current_flow['flow_start_time']
                current_flow['flow_relative_times'].append(relative_time)

                # Calculate inter arrival time between the current packet and the previous one(there is a previous one because the current packet is not the first packet).
                #                    time_of_current_packet       time_of_previous_packet
                inter_arrival_time = packet_timestamp - current_flow['flow_end_time'] # here, current_flow[flow_end_time] is the timestamp of the previous packet of current_flow. At next step current_flow['flow_end_time] will be updated with the timestamp of the current packet.
                current_flow['flow_inter_arrival_times'].append(inter_arrival_time)

                # Is there a switch between current packet and previous packet
                if current_flow['flow_packet_sizes'][-1] != packet_size:
                    current_flow['flow_payload_switches'] += 1

            # leave this here so that IAT's can be calculated correctly.
            # For the first packet in the flow, the flow_start_time and flow_end_time are the same.
            # For the second packet in the flow, only flow_end_time modifies.
            # And so on.
            # A new packet in the current flow is found based on current_flow_key.
            # The current packet is the last packet found belonging to the current flow.
            current_flow['flow_end_time'] = packet_timestamp
            # flow packets sizes
            current_flow['flow_packet_sizes'].append(packet_size)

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
        # internal variables
        self.__flows = flows
        self.__csv_file = csv_file

        # unpack self.__flows and extract features.
        # self.__flows contains network flows extracted from a SINGLE pcap/pcapng file.
        # each flow_data instance in self.__flows is one network flow, a communication(connection) between 2 ip addresses, on a source and destination port via a certain protocol.
        for key, flow_data in self.__flows.items():
            # Calculate stuff that still needs to be calculated for the current flow.
            current_flow= self.__flows[key]
            current_flow_direction = key[2] # key = ((ip1, port1), (ip2, port2), direction, protocol)

            # stuff that still needs to be calculated for the current flow. I put them here because there is less compute effort that to calculate in extract_flows.
            # flow forward/reversed packets percentage and bytes percentage.
            if current_flow_direction == "forward":
                current_flow['flow_forward_packets_percentage'] = (current_flow['flow_forward_packets'] / current_flow['flow_total_packets']) * 100
                current_flow['flow_forward_bytes_percentage'] = (current_flow['flow_forward_bytes'] / current_flow['flow_total_bytes']) * 100
            elif current_flow_direction == "reversed":
                current_flow['flow_reversed_packets_percentage'] = (current_flow['flow_reversed_packets'] / current_flow['flow_total_packets']) * 100
                current_flow['flow_reversed_bytes_percentage'] = (current_flow['flow_reversed_bytes'] / current_flow['flow_total_bytes']) * 100
            else:
                raise Exception("Flow direction is not forward/reversed. This should not happen!")

            # flow duration
            current_flow['flow_duration'] = current_flow['flow_end_time'] - current_flow['flow_start_time']

            # active/inactive times and ratios
            switches_active_inactive = 0
            switches_inactive_active = 0
            if len(current_flow['flow_inter_arrival_times']) != 0:
                # current flow active/ide times
                # At the beginning, no packet was sent.
                current_time_period = 'inactive' # active / inactive.
                current_active_time = 0
                current_inactive_time = 0
                for current_IAT in current_flow['flow_inter_arrival_times']:
                    if current_IAT <= current_flow['flow_threshold']: # active period.
                        if current_time_period == 'active':
                            # Still in an active time period.
                            current_active_time += current_IAT
                        elif current_time_period == 'inactive':
                            # Switched from an inactive to an active period.
                            switches_inactive_active += 1
                            current_flow['flow_idle_times'].append(current_inactive_time)
                            current_inactive_time = 0
                            current_time_period = 'active'
                            current_active_time += current_IAT
                    elif current_IAT > current_flow['flow_threshold']: # inactive time
                        if current_time_period == 'active':
                            # Switched from an active to an inactive period
                            switches_active_inactive += 1
                            current_flow['flow_active_times'].append(current_active_time)
                            current_active_time = 0
                            current_time_period = 'inactive'
                            current_inactive_time += current_IAT
                        elif current_time_period == 'inactive':
                            # Still in an inactive time period
                            current_inactive_time += current_IAT
                    else:
                        raise Exception("current_IAT is not <= and not > current flow threshold. This should not happen.!")

                # flow active/idle times percentage
                # Need to handle division by zero corner case
                if current_flow['flow_duration'] != 0:
                    current_flow['flow_active_times_percentage'] = (sum(current_flow['flow_active_times']) / current_flow['flow_duration']) * 100
                    current_flow['flow_idle_times_percentage'] = (sum(current_flow['flow_idle_times']) / current_flow['flow_duration']) * 100
                else:
                    current_flow['flow_active_times_percentage'] = 0
                    current_flow['flow_idle_times_percentage'] = 0
            else:
                current_flow['flow_active_times_percentage'] = 0
                current_flow['flow_idle_times_percentage'] = 0

                # flow switches active - inactive / inactive - active and ration
                current_flow['flow_switch_active-inactive'] = 0
                current_flow['flow_switch_inactive-active'] = 0
                current_flow['flow_switch_ration'] = 0

            # flow switches active - inactive / inactive - active and ration
            current_flow['flow_switch_active-inactive'] = switches_active_inactive
            current_flow['flow_switch_inactive-active'] = switches_inactive_active
            # ratio
            if current_flow['flow_switch_active-inactive'] != 0 and current_flow['flow_switch_inactive-active'] != 0:
                current_flow['flow_switch_ratio_active-inactive'] = current_flow['flow_switch_active-inactive'] / current_flow['flow_switch_inactive-active']
                current_flow['flow_switch_ratio_inactive-active'] = current_flow['flow_switch_inactive-active'] / current_flow['flow_switch_active-inactive']
            else:
                current_flow['flow_switch_ratio_active-inactive'] = 0
                current_flow['flow_switch_ratio_inactive-active'] = 0

            # flow payload switch ration
            if current_flow['flow_total_packets'] == 1:
                current_flow['flow_payload_switch_ratio'] = 0
            else:
                current_flow['flow_payload_switch_ratio'] = current_flow['flow_payload_switches'] / (current_flow['flow_total_packets'] - 1)

            # zero count rations
            current_flow['flow_zero_count_ratio_packet_sizes'] = self.__zero_count_ratio(current_flow['flow_packet_sizes'])
            current_flow['flow_zero_count_ratio_relative_times'] = self.__zero_count_ratio(current_flow['flow_relative_times'])
            current_flow['flow_zero_count_ratio_inter_arrival_times'] = self.__zero_count_ratio(current_flow['flow_inter_arrival_times'])
            current_flow['flow_zero_count_ratio_active_times'] = self.__zero_count_ratio(current_flow['flow_active_times'])
            current_flow['flow_zero_count_ratio_idle_times'] = self.__zero_count_ratio(current_flow['flow_idle_times'])
            # --- END calculating stuff for the current flow that still needs to be calculated.
            
            # reset the features for a single PCAP/PCAPNG file to their default values
            self.__reset_features()

            # # Extract flow ip, port, protocol
            # self.__extract_flow_ip_port_proto(key)
            #
            # # Extract flow duratioj
            # self.__extract_flow_duration(flow_data)
            #
            # # extract flow total packets
            # self.__features['total_packets'] = flow_data['total_packets']
            #
            # # extract flow total bytes
            # self.__features['total_bytes'] =  flow_data['total_bytes']
            #
            # # Extract flow packet statistics
            # self.__extract_flow_packet_statistics(flow_data)
            #
            # # Extract flow interarrival time statistics
            # self.__extract_flow_iat(flow_data)
            #
            # # Write model features to csv (for a single network flow)
            # # One data instance(one line) in the csv represents features extracted from a single network flow.
            # self.__write_to_csv()

    def __zero_count_ratio(self, values):
        """
        Counts the number of zeros in values and divides by number of elements in values.
        :param values: this is always a list of values.
        :return: number of zeros in values / number of elements in values
        """
        if not values:
            return 0.0  # avoid division by zero for an empty list
        zero_count = values.count(0)
        return zero_count / len(values)

    def __reset_features(self):
        """
        Sets the internal variable self.__features default values.
        self.features holds the model features for one flow.
        self.features reprezents a data instance, a line in csv_file.
        """

       #  self.__features = {
       #      'src_ip': '',
       #      'src_port': 0,
       #      'dst_ip': '',
       #      'dst_port': 0,
       #      'protocol': '',
       #      'flow_duration_sec': 0,
       #      'total_packets': 0,
       #      'total_bytes': 0,
       #      'avg_pkt_size': 0,
       #      'std_pkt_size': 0,
       #      'min_pkt_size': 0,
       #      'max_pkt_size': 0,
       #      'avg_inter_arrival_time': 0.0,
       #      'std_inter_arrival_time': 0.0,
       #      'min_inter_arrival_time': 0.0,
       #      'max_inter_arrival_time': 0.0
       # }
        self.__features = {
            'flow_id': 0,
            'ip1': None,
            'port1': None,
            'ip2': None,
            'port2': None,
            'flow_protocol': None,
            'flow_duration': 0,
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
