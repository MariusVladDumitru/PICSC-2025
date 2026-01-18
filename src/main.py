from os import listdir, remove
from os.path import exists
import pandas as pd
import numpy as np
import gc
from icecream import ic

from read_packets import read_packets
from extract_flows import ExtractFlows
from extract_ml_features import ExtractMLFeatures
from model_training import (
    train_random_forest,
    evaluate_binary_classifier,
    train_torch_mlp,
    evaluate_torch_mlp,
    torch,
)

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

def cross_validation_split(X_dataset, Y_dataset, val_ratio=0.2, seed=None):
    """
    Randomly splits X_dataset/Y_dataset into train/validation sets while
    preserving label alignment. Also normalizes X_train and X_val to [0, 1]
    using training-set min/max only.
    """
    if len(X_dataset) != len(Y_dataset):
        raise ValueError('X_dataset and Y_dataset must have the same length')
    if not (0.0 < val_ratio < 1.0):
        raise ValueError('val_ratio must be between 0 and 1 (exclusive)')

    rng = np.random.default_rng(seed)
    indices = np.arange(len(X_dataset))
    rng.shuffle(indices)

    # 80 % training set, 20 % validation set
    split_index = int(len(indices) * (1.0 - val_ratio))
    train_idx = indices[:split_index] # 80%
    val_idx = indices[split_index:] # 20 %

    X_train = X_dataset[train_idx]
    Y_train = Y_dataset[train_idx]
    X_val = X_dataset[val_idx]
    Y_val = Y_dataset[val_idx]

    # Normalize features to [0, 1] using training-set min/max only.
    train_min = X_train.min(axis=0)
    train_max = X_train.max(axis=0)
    denom = train_max - train_min
    denom[denom == 0] = 1.0  # avoid division by zero for constant columns
    X_train = (X_train - train_min) / denom
    X_val = (X_val - train_min) / denom
    X_train = X_train.clip(0.0, 1.0)
    X_val = X_val.clip(0.0, 1.0)

    return X_train, Y_train, X_val, Y_val

# execute this only if main is run directly (not imported)
if __name__ == "__main__":
    dataset_type = 'NonVPN'
    #create_dataset(dataset_type)
    dataset = read_csv(dataset_type)
    # Split features/labels while preserving CSV row order (no headers).
    Y_dataset = dataset['traffic_label'].to_numpy()
    X_dataset = dataset.drop(columns=['traffic_label']).to_numpy()

    X_train, Y_train, X_val, Y_val = cross_validation_split(X_dataset, Y_dataset)
    ic(X_train, Y_train, X_val, Y_val)


    # # Train and evaluate a baseline model.
    # model = train_random_forest(X_train, Y_train, seed=42)
    # metrics = evaluate_binary_classifier(model, X_val, Y_val)
    # ic(metrics)
    #
    # # Train and evaluate the PyTorch MLP model if PyTorch is available.
    # if torch is None:
    #     ic("PyTorch not installed; skipping MLP training/evaluation.")
    # else:
    #     torch_model, torch_history = train_torch_mlp(
    #         X_train,
    #         Y_train,
    #         seed=42,
    #         epochs=30,
    #     )
    #     torch_metrics = evaluate_torch_mlp(torch_model, X_val, Y_val)
    #     ic(torch_metrics)

    # Example: loop over all folds and collect metrics (commented out for now).
    # metrics = []
    # for fold_idx, (X_train, Y_train, X_val, Y_val) in enumerate(folds):
    #     # TODO: replace with real training/evaluation code.
    #     # model = train_random_forest(X_train, Y_train, seed=42)
    #     # fold_metrics = evaluate_binary_classifier(model, X_val, Y_val)
    #     # fold_metrics["fold"] = fold_idx
    #     metrics.append(fold_metrics)
    # ic(metrics)

    #If you’re training once:
    #X_train, Y_train, X_val, Y_val = cross_validation_split(X_dataset, Y_dataset, val_ratio=0.2, seed=42)
