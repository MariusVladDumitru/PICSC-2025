from os import listdir, remove
from os.path import exists
import pandas as pd
import gc
from icecream import ic

from read_packets import read_packets
from extract_flows import ExtractFlows
from extract_ml_features import ExtractMLFeatures

def create_dataset(dataset_type):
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
        # reading pcaps
        pcaps_packets, is_netflix_traffic = read_packets(dataset + file) # read_packets(dataset + file) => all packets extracted from A SINGLE pcap/pcapng file.

        # Extracting network flows
        print(f'[*] Extacting network flows from file {file}')
        flows = ExtractFlows(pcaps_packets, is_netflix_traffic)
        print(f'[*] Finished extracting network flows from file {file}')

        # Extracting model features
        print(f'[*] Extacting model features from file {file}')
        ExtractMLFeatures(flows.get_flows(), 'dataset/' + csv_file)
        print(f'[*] Finished extacting model features from file {file}')
        gc.collect()
        print('\n')

def read_csv(dataset_type):
    match dataset_type:
        case 'NonVPN':
            csv_file = 'NONVPN_dataset.csv'

        case 'VPN':
            csv_file = 'VPN_dataset.csv'
        case _:
            raise ValueError('Dataset Type can only be NonVPN or VPN')

    df = pd.read_csv('dataset/' + csv_file)
    return df

# execute this only if main is run directly (not imported)
if __name__ == "__main__":
    dataset_type = 'NonVPN'
    create_dataset(dataset_type)
    dataset = read_csv(dataset_type)
    # 80% train / 20 % validation split
    train_dataset = dataset.sample(frac=0.8, random_state=42) # training dataset
    val_dataset = dataset.drop(train_dataset.index) # validation dataset