from os import listdir, remove
from os.path import exists
import pandas as pd
import numpy as np
import gc
import matplotlib.pyplot as plt
from icecream import ic

from read_packets import read_packets
from extract_flows import ExtractFlows
from extract_ml_features import ExtractMLFeatures
from model_training import (
    train_random_forest,
    evaluate_binary_classifier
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

def plot_confusion_matrix(confusion_matrix, current_experiment, subset):
    if confusion_matrix is not None:
            cm = np.array(confusion_matrix)
            fig, ax = plt.subplots()
            im = ax.imshow(cm, cmap=plt.cm.Blues)
            ax.figure.colorbar(im, ax=ax)
            ax.set(
                title=f"Confusion Matrix plot for experiment {current_experiment}, {subset}",
                xlabel="Predicted label",
                ylabel="True label",
            )
            ax.set_xticks(np.arange(cm.shape[1]))
            ax.set_yticks(np.arange(cm.shape[0]))
            ax.set_xticklabels([str(i) for i in range(cm.shape[1])])
            ax.set_yticklabels([str(i) for i in range(cm.shape[0])])

            thresh = cm.max() / 2.0 if cm.size else 0.0
            for i in range(cm.shape[0]):
                for j in range(cm.shape[1]):
                    ax.text(
                        j,
                        i,
                        format(cm[i, j], "d"),
                        ha="center",
                        va="center",
                        color="white" if cm[i, j] > thresh else "black",
                    )
            fig.tight_layout()
            plt.show()

def run_experiments(X_dataset, Y_dataset, num_experiments=5):
    current_experiment = 1
    while current_experiment <= num_experiments:
        print(f'Experiment {current_experiment}')
        X_train, Y_train, X_val, Y_val = cross_validation_split(X_dataset, Y_dataset)
        model = train_random_forest(X_train, Y_train, seed=42)

        # Performance on training subset
        ic('Performance on training subset')
        metrics = evaluate_binary_classifier(model, X_train, Y_train)
        ic(metrics)
        confusion_matrix = metrics.get("confusion_matrix")
        plot_confusion_matrix(confusion_matrix, current_experiment, 'training subset')

        # Performance on validation subset.
        ic('Performance on validation subset')
        metrics = evaluate_binary_classifier(model, X_val, Y_val)
        ic(metrics)
        confusion_matrix = metrics.get("confusion_matrix")
        plot_confusion_matrix(confusion_matrix, current_experiment, 'validation subset')

        current_experiment += 1
        print('\n')

# execute this only if main is run directly (not imported)
if __name__ == "__main__":
    dataset_type = 'NonVPN'
    create_dataset(dataset_type)
    dataset = read_csv(dataset_type)
    # Split features/labels while preserving CSV row order (no headers).
    Y_dataset = dataset['traffic_label'].to_numpy()
    X_dataset = dataset.drop(columns=['traffic_label']).to_numpy()

    #num_experiments = 6
    run_experiments(X_dataset, Y_dataset)