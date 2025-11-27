from os import listdir, remove
from os.path import exists
from icecream import ic

from read_packets import read_packets
from extract_features import extract_flows, extract_features

def create_csv(dataset_type):
    """
    Creates csv file that contains the instances of data for the AI model.
    NONVPN_dataset.csv: instances of data extracted from NONVPN traffic.
    VPN_dataset.csv: instances of data extracted from VPN traffic.
    Each instance of data is on a single line.
    Each instance of data(each line) contains extracted features from network packets (NONVPN or VPN).
    Network packets are extracted from .pcap or pcapng files (NONVPN or VPN).
    Each line inside dataset/dataset.csv represent and instance of

    :param dataset_type: for what type of traffic the csv file is generated. Valid values are 'NonVPN' and 'VPN'.
    :return: Does not have a return type.
    """
    match dataset_type:
        case 'NonVPN':
            dataset = 'dataset/NonVPN/'
            csv_file = 'NONVPN_dataset.csv'

        case 'VPN':
            dataset = 'dataset/VPN/'
            csv_file = 'VPN_dataset.csv'

        case _:
            raise ValueError('Dataset Type can only be NonVPN or VPN')

    # delete old csv file.
    if exists('dataset/' + csv_file):
        remove('dataset/' + csv_file)
        print(f'Deleted dataset/ + {csv_file}')

    # go over each pcap/pcapng file and extract features
    for file in listdir(dataset):
        # Extracting network flows just for a single pcap file.
        # Because, if you want to extract network flows for all pcap files in one go.
        # Error occur when calculating the packets interarrival time between the last packet of a pcap file and the first packet of the next pcap file.
        # This is because of the way packet interarrival time is calculated.
        # Two separate pcap's files means two separate moments of capture with (maybe) different conditions.
        # I want to calculate the network flux from just one moment of capture.
        print(f'[*] Extacting network flows from file {file}')
        file_flows = extract_flows(read_packets(dataset + file)) # read_packets(dataset + file) => all packets extracted from A SINGLE pcap/pcapng file.
        #ic(file_flows.get_flows())
        print(f'[*] Extacting model features from file {file}')
        extract_features(file_flows.get_flows(), 'dataset/' + csv_file)
        print(f'[*] Finished extacting model features from file {file}')
        print('\n')

# execute this only if main is run directly (not imported)
if __name__ == "__main__":
    create_csv('NonVPN')