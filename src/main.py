from gc import collect
from os import listdir, remove
from os.path import exists

from read_packets import read_packets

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
    if exists(dataset + csv_file):
        remove(dataset + csv_file)
    for file in listdir(dataset):
        print(f'Extracting features from file {file}\n')
        # all packets extracted from file
        packets = read_packets(dataset + file)
        print('\n')
        for packet in packets:
            # extract the features from each packet and save them inside a csv
            pass

        # do some garbage collection
        del packets
        collect() # gc.collect() -> execute the garbage collector collect()

# execute this only if main is run directly (not imported)
if __name__ == "__main__":
    create_csv('NonVPN')