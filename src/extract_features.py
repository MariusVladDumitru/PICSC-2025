import pandas as pd
import numpy as np
from os.path import exists
from collections import defaultdict
from astropy.timeseries import LombScargle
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
        'flow_duration': 0, # OK measured in seconds, this is the duration of the flow aka flow_end_time - flow_start_time
        'flow_payload_switches': 0, # number of payload switches between consecutive packets. When the payload length between two consecutive packets is not the same, then a switch is counted.
        'flow_payload_switch_ratio': 0, # ratio between (current_flow['flow_packet_sizes][-1]) / (flow_total_packets - 1). When the payload length between two consecutive packets is not the same, that is counted as a switch.
        'flow_packet_sizes': [], # OK list that holds all flow packet sizes ( in bytes)
        'flow_packet_timestamps': [], # lists that holds all flow packet timestamps
        'flow_zero_count_ratio_packet_sizes': 0, # number of zeros in flow_packet_sizes / len(flow_packet_sizes)
        'flow_relative_times': [], # OK list that hold the time difference between the current packet and the first packet(beginning of the flow).
        'flow_zero_count_ratio_relative_times': 0, # number of zeros in flow_relative_times / len(flow_relative_times).
        'flow_inter_arrival_times': [], # OK list that holds all flow inter arrival times.
        'flow_zero_count_ratio_inter_arrival_times': 0, # number of zeros in flow_inter_arrival_times / len(flow_inter_arrival_times)
        'flow_active_times': [], # OK the periods of time where network activity exists, based on a threshold
        'flow_zero_count_ratio_active_times': 0, # number of zeros in flow_active_times / len(flow_active_times)
        'flow_idle_times': [], # OK the periods of time where there is no network activity/very low network activity, based on a threshold
        'flow_zero_count_ratio_idle_times': 0, # number of zeros in flow_idle_times / len(flow_idle_times).
        'flow_threshold': 1, # threshold, in seconds, for calculating active and idle times.
        'flow_active_times_percentage': 0, # OK (sum of all flow_active_times) / flow_duration) * 100
        'flow_idle_times_percentage': 0, # OK ((sum of all flow_idle_times) / flow_duration) * 100
        'flow_switch_active-idle': 0, # OK the number of passes from active to idle periods of time
        'flow_switch_idle-active': 0, # OK the number of passes from idle to active periods of time
        'flow_switch_ratio_active-idle': 0, # OK ration between flow_switch_active-idle / flow_switch_idle-active.
        'flow_switch_ratio_idle-active': 0, # ration between flow_switch_idle-active / flow_switch_active-idle.
        'flow_lomb_scargle_valid_features': True # Boolean Flag. Are the frequency features extracted from the Lomb-Scargle periodgram valid for this flow ? True -> yes, they are, False -> No, they are not.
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
    def __init__(self, flows, csv_name):
        """

        :param flows: Network flows extracted from a single pcap/pcapng file(a single moment of capture).
        :param csv_file: path and name of the csv file where the features will be written.
        """
        # internal variables
        self.__flows = flows
        self.__csv_name= csv_name
        self.__model_features_list = []

        # each current_flow instance in self.__flows is one network flow, a communication(connection) between 2 ip addresses, on a source and destination port via a certain protocol.
        # extracts only intra-flow features.
        for key, current_flow in self.__flows.items():
            # Calculate stuff that still needs to be calculated for the current flow.
            # Because this for takes each flow individually, more intra-flow stuff can be calculated here.
            current_flow_direction = key[2] # key = ((ip1, port1), (ip2, port2), direction, protocol)

            # START stuff that still needs to be calculated for the current flow. I put them here because there is less compute effort that to calculate in extract_flows.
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

            # active/idle times and ratios
            switches_active_idle = 0
            switches_idle_active = 0
            if len(current_flow['flow_inter_arrival_times']) != 0:
                # current flow active/ide times
                # At the beginning, no packet was sent.
                current_time_period = 'idle' # active / idle.
                current_active_time = 0
                current_idle_time = 0
                for current_IAT in current_flow['flow_inter_arrival_times']:
                    if current_IAT <= current_flow['flow_threshold']: # active period.
                        if current_time_period == 'active':
                            # Still in an active time period.
                            current_active_time += current_IAT
                        elif current_time_period == 'idle':
                            # Switched from an idle to an active period.
                            switches_idle_active += 1
                            current_flow['flow_idle_times'].append(current_idle_time)
                            current_idle_time = 0
                            current_time_period = 'active'
                            current_active_time += current_IAT
                    elif current_IAT > current_flow['flow_threshold']: # idle time
                        if current_time_period == 'active':
                            # Switched from an active to an idle period
                            switches_active_idle += 1
                            current_flow['flow_active_times'].append(current_active_time)
                            current_active_time = 0
                            current_time_period = 'idle'
                            current_idle_time += current_IAT
                        elif current_time_period == 'idle':
                            # Still in an idle time period
                            current_idle_time += current_IAT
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

                # flow switches active - idle / idle - active and ration
                current_flow['flow_switch_active-idle'] = 0
                current_flow['flow_switch_idle-active'] = 0
                current_flow['flow_switch_ration'] = 0

            # flow switches active - idle / idle - active and ration
            current_flow['flow_switch_active-idle'] = switches_active_idle
            current_flow['flow_switch_idle-active'] = switches_idle_active
            # ratio
            if current_flow['flow_switch_active-idle'] != 0 and current_flow['flow_switch_idle-active'] != 0:
                current_flow['flow_switch_ratio_active-idle'] = current_flow['flow_switch_active-idle'] / current_flow['flow_switch_idle-active']
                current_flow['flow_switch_ratio_idle-active'] = current_flow['flow_switch_idle-active'] / current_flow['flow_switch_active-idle']
            else:
                current_flow['flow_switch_ratio_active-idle'] = 0
                current_flow['flow_switch_ratio_idle-active'] = 0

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

            # Lomb-Scargle Periodgram for current flow
            # Need at least 2 packets in the current flow to calculate Lomb-Scargle Periodgram features
            if current_flow['flow_total_packets'] > 8: # the value here may need to be adjusted. This is so that the Lomb-Scargle features can be calculated
                # frequency features extracted from the Lomb-Scargle Periodgram can be calculated
                current_flow['flow_lomb_scargle_valid_features'] = True # set the flag to true
                current_flow_LSP = LombScargle(current_flow['flow_packet_timestamps'], current_flow['flow_packet_sizes'])
            else:
                current_flow['flow_lomb_scargle_valid_features'] = False # set the flag to true
            # --- END calculating stuff for the current flow that still needs to be calculated.
            
            # reset features for the current flow
            self.__reset_features()

            # extract loose features
            self.__extract_loose_features(key, current_flow)

            # extract statistical features
            self.__extract_statistical_features(current_flow)

            # extract frequency features
            # Extract Lomb-Scargle periodgram features only if flag is true
            if current_flow['flow_lomb_scargle_valid_features']:
                self.__features['flow_lomb_scargle_valid_features'] = True
                self.__extract_lomb_scargle_features(current_flow_LSP)

            # extract temporal kurtosis and skewness
            self.__extract_temporal_kurtosis_skewness(current_flow)

            # At the end append features to feature list and write to csv
            self.__model_features_list.append(self.__features)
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

        self.__features = {
            # START Loose features
            'ip_A': None, # ip for endpoint A. can be source/destination
            'port_A': None, # prot for endpoint A.
            'ip_B': None, # ip for endpoint B. can be source/destination.
            'port_B': None, # port for endpoint B.
            'flow_direction': None, # flow direction. can be forward/reversed
            'flow_protocol': None, # For Netflix, mostly, is TCP or udp
            'flow_total_packets': 0, # Number of total packets from a flow.
            'flow_total_bytes': 0, # Number of total bytes of a flow.
            'flow_packet_sizes': None, # the packet sizes of the flow.
            # END loose features

            # START time based features
            'flow_duration':0, # total duration of the flux
            'flow_inter_arrival_times': None, # list that holds all flow inter arrival times.
            'flow_relative_times': None, # list that hold the time difference between the current packet and the first packet(beginning of the flow).
            'flow_active_times': None, # the periods of time where network activity exists, based on a threshold
            'flow_idle_times': None, # the periods of time where there is no network activity/very low network activity, based on a threshold
            'flow_active_times_percentage': 0, # (sum of all flow_active_times) / flow_duration) * 100
            'flow_idle_times_percentage': 0, # ((sum of all flow_idle_times) / flow_duration) * 100
            'flow_switch_active-idle': 0, # the number of passes from active to idle periods of time
            'flow_switch_idle-active': 0, # the number of passes from idle to active periods of time
            'flow_switch_ratio_active-idle': 0, # ration between flow_switch_active-idle / flow_switch_idle-active.
            'flow_switch_ratio_idle-active': 0, # ration between flow_switch_idle-active / flow_switch_active-idle.
            # END time based features

            # START Statistical features
            'flow_packet_sizes_avg': 0, # flow packet sizes average
            'flow_packet_sizes_std': 0, # flow packet sizes standard
            'flow_packet_sizes_min': 0, # flow packet sizes minimum
            'flow_packet_sizes_max': 0, # flow packet sizes maximum
            'flow_relative_times_avg': 0, # flow relative times average
            'flow_relative_times_std': 0, # flow relative times standard
            'flow_relative_times_min': 0, # flow relative times minimum
            'flow_relative_times_max': 0, # flow relative times maximum
            'flow_inter_arrival_times_avg': 0, # flow inter arrival times average
            'flow_inter_arrival_times_std': 0, # flow inter arrival times standard
            'flow_inter_arrival_times_min': 0, # flow inter arrival times minimum
            'flow_inter_arrival_times_max': 0, # flow inter arrival times maximum
            'flow_active_times_avg': 0, # flow active times average
            'flow_active_times_std': 0, # flow active times standard
            'flow_active_times_min': 0, # flow active times minimum
            'flow_active_times_max': 0, # flow active times maximum
            'flow_idle_times_avg': 0, # flow idle times average
            'flow_idle_times_std': 0, # flow idle times standard
            'flow_idle_times_min': 0, # flow idle times minimum
            'flow_idle_times_max': 0, # flow idle times maximum
            # END Statistical features

            # START Lomb-Scargle periodgram features
            'flow_lomb_scargle_valid_features': False, # Boolean Flag. Are the frequency features extracted from the Lomb-Scargle periodgram valid for this flow ? True -> yes, they are, False -> No, they are not.
            'flow_lomb_scargle_power_avg': 0, # Lomb-Scargle power avg value
            'flow_lomb_scargle_power_std': 0, # Lomb-Scargle power std value
            'flow_lomb_scargle_power_min': 0, # Lomb-Scargle power min value
            'flow_lomb_scargle_power_max': 0, # Lomb-Scargle power max value
            'flow_lomb_scargle_freq_min_power': 0, # Lomb-Scargle frequency where power is minimum
            'flow_lomb_scargle_freq_max_power': 0, # Lomb-Scargle frequency where power is maximum
            'flow_lomb_scargle_bandwidth': 0, # Lomb-Scargle bandwith
            'flow_lomb_scargle_energy': 0, # Lomb-Scargle total energy
            'flow_lomb_scargle_centroid': 0, # Lomb-Scargle centroid
            'flow_lomb_scargle_periodicity': 0, # Lomb-Scargle periodicity
            'flow_lomb_scargle_rolloff_freq': 0, # Lomb-Scargle rolloff frequency
            'flow_lomb_scargle_skewness': 0, # Lomb-Scargle skewness
            'flow_lomb_scargle_kurtosis': 0, # Lomb-Scargle kurtosis
            'flow_lomb_scargle_slope': 0, # Lomb-Scargle slope
            'flow_lomb_scargle_zcr': 0, # Lomb-Scargle zero crossing rate
            # END Lomb-Scargle periodgram features

            # START kurtosis and skewness extracted from packet_sizes, IAT's, active times, idle times.
            # kurtosis
            'flow_kurtosis_packet_sizes': 0, # kurtosis calculated with scipy package from packet_sizes sequence.
            'flow_kurtosis_inter_arrival_times': 0, # kurtosis calculated with scipy package from inter_arrival_times sequence.
            'flow_kurtosis_active_times': 0, # kurtosis calculated with scipy package from active_times sequence.
            'flow_kurtosis_idle_times': 0, # kurtosis calculated with scipy package from idle_times sequence.

            # skewness
            'flow_skewness_packet_sizes': 0, # skewness calculated with scipy package from packet_sizes sequence.
            'flow_skewness_inter_arrival_times': 0, # skewness calculated with scipy package from inter_arrival_times sequence.
            'flow_skewness_active_times': 0, # skewness calculated with scipy package from active_times sequence.
            'flow_skewness_idle_times': 0, # skewness calculated with scipy package from idle_times sequence.
            # END kurtosis and skewness extracted from packet_sizes, IAT's, active times, idle times.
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


    def __calculate_statistics(self, data):
        """
        Extract statistical features from data:
            - average
            - standard
            - minimum
            - maximum

        where data is a list that can be: packet sizes, relative times, IAT's, active times, idle times
        """
        if not isinstance(data, np.ndarray):
            data = np.array(data)
        data_avg = float(np.mean(data)) if data.any() else 0
        data_std = float(np.std(data)) if len(data) > 1 else 0
        data_min = float(np.min(data)) if data.any() else 0
        data_max = float(np.max(data)) if data.any() else 0

        return data_avg, data_std, data_min, data_max

    def __extract_statistical_features(self, current_flow):
        """
        Extract statistical features(avg, std, min, max) for:
            - flow_packet_sizes
            - flow_relative_times
            - flow_inter_arrival_times
            - flow_active_times
            - flow_idle_times
        """
        # statistics for flow packet sizes
        self.__features['flow_packet_sizes_avg'], self.__features['flow_packet_sizes_std'], self.__features['flow_packet_sizes_min'], self.__features['flow_packet_sizes_max'] = self.__calculate_statistics(current_flow['flow_packet_sizes'])
        # statistics for flow relative times
        self.__features['flow_relative_times_avg'], self.__features['flow_relative_times_std'], self.__features['flow_relative_times_min'], self.__features['flow_relative_times_max'] = self.__calculate_statistics(current_flow['flow_relative_times'])
        # statistics for flow inter arrival times
        self.__features['flow_inter_arrival_times_avg'], self.__features['flow_inter_arrival_times_std'], self.__features['flow_inter_arrival_times_min'], self.__features['flow_inter_arrival_times_max']= self.__calculate_statistics(current_flow['flow_inter_arrival_times'])
        # statistics for flow active times
        self.__features['flow_active_times_avg'], self.__features['flow_active_times_std'], self.__features['flow_active_times_min'], self.__features['flow_active_times_max'] = self.__calculate_statistics(current_flow['flow_active_times'])
        #statistic for flow idle times
        self.__features['flow_idle_times_avg'], self.__features['flow_idle_times_std'], self.__features['flow_idle_times_min'], self.__features['flow_idle_times_max'] = self.__calculate_statistics(current_flow['flow_idle_times'])

    def __extract_lomb_scargle_features(self, current_flow_LSP):
        # Frequency features extracted from Lomb-Scargle Periodgram
        frequency, power = current_flow_LSP.autopower(normalization="psd") # normalization ="psd" makes power additive, prevents bias from arbitrary scaling.

        # eliminate 0 frequency
        mask = frequency > 0
        frequency = frequency[mask]
        power = power[mask]
        power[np.isnan(power)] = 0 # power may have NaN's inside because of too few packets, so i replaced NaN's with zeros.

        # spectral rolloff requency
        cum_energy = np.cumsum(power)
        total_energy = cum_energy[-1]
        alpha = 0.85
        if total_energy == 0:
            self.__features['flow_lomb_scargle_valid_features'] = False
            return
        else:
            idx = np.searchsorted(cum_energy / total_energy, alpha)
            spectral_rolloff_freq = frequency[idx]
            self.__features['flow_lomb_scargle_rolloff_freq'] = spectral_rolloff_freq

        # statistical features for power
        # Lomb-Scargle minimum and maximum of power
        spectral_power_avg, spectral_power_std, spectral_power_min, spectral_power_max = self.__calculate_statistics(power)
        self.__features['flow_lomb_scargle_power_avg'] = spectral_power_avg
        self.__features['flow_lomb_scargle_power_std'] = spectral_power_std
        self.__features['flow_lomb_scargle_power_min'] = spectral_power_min
        self.__features['flow_lomb_scargle_power_max'] = spectral_power_max

        # Lomb-Scargle frequency's of min_power and max_power
        arg_min_power = np.argmin(power)
        arg_max_power = np.argmax(power)
        spectral_freq_min_power = frequency[arg_min_power]
        spectral_freq_max_power = frequency[arg_max_power]
        self.__features['flow_lomb_scargle_freq_min_power'] = spectral_freq_min_power
        self.__features['flow_lomb_scargle_freq_max_power'] = spectral_freq_max_power

        # spectral bandwidth
        spectral_bandwidth= np.max(frequency) - np.min(frequency)
        self.__features['flow_lomb_scargle_bandwidth'] = spectral_bandwidth

        # spectral energy
        spectral_energy = np.sum(power)
        self.__features['flow_lomb_scargle_energy'] = spectral_energy

        # spectral centroid
        if spectral_energy == 0: # avoid division by zero
            spectral_centroid = 0
        else:
            spectral_centroid = np.sum(frequency * power) / spectral_energy
        self.__features['flow_lomb_scargle_centroid'] = spectral_centroid

        # spectral periodicity
        if spectral_energy == 0: # avoid division by 0
            spectral_periodicity = 0
        else:
            spectral_periodicity = spectral_power_max / spectral_energy
        self.__features['flow_lomb_scargle_periodicity'] = spectral_periodicity

        # spectral skewness
        # normalize to a probability distribution
        p = power / (np.sum(power) + 1e-12)
        f = frequency
        mu = np.sum(p * f)
        sigma = np.sqrt(np.sum(p * (f - mu)**2) + 1e-12)
        spectral_skewness = np.sum(p * (f - mu)**3) / (sigma**3)
        self.__features['flow_lomb_scargle_skewness'] = spectral_skewness

        # spectral kurtosis
        p = power / (np.sum(power) + 1e-12)
        f = frequency
        mu = np.sum(p * f)
        var = np.sum(p * (f - mu)**2)
        spectral_kurtosis = np.sum(p * (f - mu)**4) / (var**2 + 1e-12)
        self.__features['flow_lomb_scargle_kurtosis'] = spectral_kurtosis

        # spectral slope
        # calculating spectral slope for the full frequency range.
        valid = (np.isfinite(frequency) & np.isfinite(power) & (frequency > 0) &(power >= 0))
        spectral_slope, _ = np.polyfit(np.log10(frequency[valid]), np.log10(power[valid] + 1e-12), 1)
        self.__features['flow_lomb_scargle_slope'] = spectral_slope

        # number of zero crossing rate.
        reference = np.mean(power)
        S = power - reference
        sign_changes = np.sign(S[:-1]) * np.sign(S[1:]) < 0
        zero_crossings = np.sum(sign_changes)
        spectral_zcr = zero_crossings / (len(power) - 1)
        self.__features['flow_lomb_scargle_zcr'] = spectral_zcr

    def __extract_temporal_kurtosis_skewness(self, current_flow):
        """
        Extract kurtosis and skewness for:
        - IAT's
        - Active Times
        - Idle Times
        - packet sizez
        using scipy package
        """
        len_packet_sizes = len(current_flow['flow_packet_sizes'])
        len_inter_arrival_times = len(current_flow['flow_inter_arrival_times'])
        len_active_times = len(current_flow['flow_active_times'])
        len_idle_times = len(current_flow['flow_idle_times'])
        prag_len_kurtosis = 4
        prag_len_skewness = 3
        # kurtosis
        if len_packet_sizes >= prag_len_kurtosis and len_inter_arrival_times >= prag_len_kurtosis and len_active_times >= prag_len_kurtosis and len_idle_times >= prag_len_kurtosis:
            packet_sizes_kurtosis = float(kurtosis(current_flow['flow_packet_sizes']))
            inter_arrival_times_kurtosis = float(kurtosis(current_flow['flow_inter_arrival_times']))
            active_times_kurtosis = float(kurtosis(current_flow['flow_active_times']))
            idle_times_kurtosis = float(kurtosis(current_flow['flow_idle_times']))
        else:
            packet_sizes_kurtosis = 0
            inter_arrival_times_kurtosis = 0
            active_times_kurtosis = 0
            idle_times_kurtosis = 0

        # skewness
        if len_packet_sizes >= prag_len_skewness and len_inter_arrival_times >= prag_len_skewness and len_active_times >= prag_len_skewness and len_idle_times >= prag_len_skewness:
            packet_sizes_skewness = float(skew(current_flow['flow_packet_sizes']))
            inter_arrival_times_skewness = float(skew(current_flow['flow_inter_arrival_times']))
            active_times_skewness = float(skew(current_flow['flow_active_times']))
            idle_times_skewness = float(skew(current_flow['flow_idle_times']))
        else:
            packet_sizes_skewness = 0
            inter_arrival_times_skewness = 0
            active_times_skewness = 0
            idle_times_skewness = 0
        self.__features['flow_kurtosis_packet_sizes'] = packet_sizes_kurtosis
        self.__features['flow_kurtosis_inter_arrival_times'] = inter_arrival_times_kurtosis
        self.__features['flow_kurtosis_active_times'] = active_times_kurtosis
        self.__features['flow_kurtosis_idle_times'] = idle_times_kurtosis
        self.__features['flow_skewness_packet_sizes'] = packet_sizes_skewness
        self.__features['flow_skewness_inter_arrival_times'] = inter_arrival_times_skewness
        self.__features['flow_skewness_active_times'] = active_times_skewness
        self.__features['flow_skewness_idle_times'] = idle_times_skewness

    def __extract_loose_features(self, key, current_flow):
        # key = ((ip1, port1), (ip2, port2), direction, protocol)
        self.__features['ip_A'] = key[0][0]
        self.__features['port_A'] = key[0][1]
        self.__features['ip_B'] = key[1][0]
        self.__features['port_B'] = key[1][1]
        self.__features['flow_direction'] = key[2]
        self.__features['flow_protocol'] = key[3]
        self.__features['flow_total_packets'] = current_flow['flow_total_packets']
        self.__features['flow_total_bytes'] = current_flow['flow_total_bytes']