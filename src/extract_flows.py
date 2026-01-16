# extract flows from pcapcs
from collections import defaultdict
from tqdm import tqdm

class ExtractFlows():
    """
    Extracts network flows from a provided packet_list.
    packet_list is intended to be provided by read_packets.read_packets(file).
    NOTE: packet_list contains the packet data extracted from A SINGLE pcap/pcapng file
          A single pcap/pcang file is considered a single capture.
          Avoids error of type: last packet of capture file x, first packet of capture file x+1
    """

    def __init__(self, packet_list, is_netflix_traffic):
        """
        Class constructor.
        :param packet_list: a list of tuples.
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
        self.__is_netflix_traffic = is_netflix_traffic
        self.__extract_flows()

    def __reset_flows(self):
        """
        @self.flows -> data structure that contains information about network flows extracted from a single pcap/pcapng file.
                       This will be retuned by self.get_flows()
        Resets self.flows to it's default value.
        :param self.flows: Contains network flows extracted from a single pcap/pcapng file.
        : return: Does not have a return type
        """

        # Keys to this are: ((ip, port), (ip, port), protocol) where (ip, port) are source/destination
        self.__flows = defaultdict(lambda: {
            'flow_total_packets': 0, # OK total number of packets inside a flow
            'flow_total_bytes': 0, # OK size of the whole flow (in bytes) (sum of all package sizes)
            'flow_forward_packets': 0, # OK number of forward packets
            'flow_forward_bytes': 0, # OK number of forward byes
            'flow_forward_packets_percentage': 0, # OK (flow_forward_packets/flow_total_packets) * 100. How much % from the flow_total_packets are flow_forward_packages.
            'flow_forward_bytes_percentage': 0, # OK (flow_forward_bytes/flow_total_bytes) * 100. How much % from the flow_total_bytes are flow_forward_bytes.
            'flow_reversed_packets': 0, # OK number of reversed packets
            'flow_reversed_bytes': 0, # OK number of reversed bytes
            'flow_reversed_packets_percentage': 0, # OK (flow_reverse_packets/flow_total_packets) * 100. How much % from the flow_total_packets are flow_reverse_packets.
            'flow_reversed_bytes_percentage': 0, # OK (flow_reverse_bytes / flow_total_bytes) * 100. How much % from the flow_total_bytes are flow_reverse_bytes.
            'flow_start_time': None, # the start time of the flow aka the timestamp of the first packet in the flow
            'flow_end_time': 0, # the end time of the flow aka the timestamp of the last packet in the flow
            'flow_duration': 0, # OK measured in seconds, this is the duration of the flow aka flow_end_time - flow_start_time
            'flow_payload_switches': 0, # OK number of payload switches between consecutive packets. When the payload length between two consecutive packets is not the same, then a switch is counted.
            'flow_payload_switch_ratio': 0, # OK ratio between (current_flow['flow_packet_sizes][-1]) / (flow_total_packets - 1). When the payload length between two consecutive packets is not the same, that is counted as a switch.
            'flow_packet_sizes': [], # OK list that holds all flow packet sizes ( in bytes)
            'flow_packet_timestamps': [], # lists that holds all flow packet timestamps
            'flow_zero_count_ratio_packet_sizes': 0, # OK number of zeros in flow_packet_sizes / len(flow_packet_sizes)
            'flow_relative_times': [], # OK list that hold the time difference between the current packet and the first packet(beginning of the flow).
            'flow_zero_count_ratio_relative_times': 0, # OK number of zeros in flow_relative_times / len(flow_relative_times).
            'flow_inter_arrival_times': [], # OK list that holds all flow inter arrival times.
            'flow_zero_count_ratio_inter_arrival_times': 0, # OK number of zeros in flow_inter_arrival_times / len(flow_inter_arrival_times)
            'flow_active_times': [], # OK the periods of time where network activity exists, based on a threshold
            'flow_zero_count_ratio_active_times': 0, # OK number of zeros in flow_active_times / len(flow_active_times)
            'flow_idle_times': [], # OK the periods of time where there is no network activity/very low network activity, based on a threshold
            'flow_zero_count_ratio_idle_times': 0, # OK number of zeros in flow_idle_times / len(flow_idle_times).
            'flow_threshold': 1, # threshold, in seconds, for calculating active and idle times.
            'flow_active_times_percentage': 0, # OK (sum of all flow_active_times) / flow_duration) * 100
            'flow_idle_times_percentage': 0, # OK ((sum of all flow_idle_times) / flow_duration) * 100
            'flow_switch_active-idle': 0, # OK the number of passes from active to idle periods of time
            'flow_switch_idle-active': 0, # OK the number of passes from idle to active periods of time
            'flow_switch_ratio_active-idle': 0, # OK ration between flow_switch_active-idle / flow_switch_idle-active.
            'flow_switch_ratio_idle-active': 0, # OK ration between flow_switch_idle-active / flow_switch_active-idle.
            'flow_lomb_scargle_valid_features': 1, # Boolean Flag. Are the frequency features extracted from the Lomb-Scargle periodgram valid for this flow ? 1 -> True -> yes, they are, 0 -> False -> No, they are not.
            'flow_traffic_label': -1 # This is the label of the data instance. Coding: 1 -> Netflix traffic. 0 -> Other type of traffic.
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
        for packet in tqdm(self.__packet_list):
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
            # flow total packets, flow total bytes, flow packet timestamps
            current_flow['flow_total_packets'] += 1
            current_flow['flow_total_bytes'] += packet_size
            current_flow['flow_packet_timestamps'].append(packet_timestamp)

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

                # traffic type label
                current_flow['flow_traffic_label'] = self.__is_netflix_traffic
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
