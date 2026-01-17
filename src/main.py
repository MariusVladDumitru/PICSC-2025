from os import listdir, remove
from os.path import exists
import pandas as pd
import numpy as np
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

    split_index = int(len(indices) * (1.0 - val_ratio))
    train_idx = indices[:split_index]
    val_idx = indices[split_index:]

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

def k_fold_splits(X_dataset, Y_dataset, k=5, seed=None, shuffle=True, stratify=False):
    """
    Returns a list of k folds. Each fold is a tuple:
    (X_train, Y_train, X_val, Y_val) with X normalized to [0, 1]
    using training-set min/max only.
    """
    if len(X_dataset) != len(Y_dataset):
        raise ValueError('X_dataset and Y_dataset must have the same length')
    if k < 2:
        raise ValueError('k must be >= 2')
    if len(X_dataset) < k:
        raise ValueError('k cannot exceed dataset size')

    rng = np.random.default_rng(seed)
    indices = np.arange(len(X_dataset))
    folds = []
    if stratify:
        y = np.asarray(Y_dataset)
        if y.ndim == 2 and y.shape[1] == 1:
            y = y.ravel()
        fold_buckets = [[] for _ in range(k)]
        classes, y_indices = np.unique(y, return_inverse=True)
        for class_id in range(len(classes)):
            class_mask = (y_indices == class_id)
            class_idx = indices[class_mask]
            if shuffle:
                rng.shuffle(class_idx)
            for i, idx in enumerate(class_idx):
                fold_buckets[i % k].append(idx)
        fold_indices = [np.array(bucket, dtype=int) for bucket in fold_buckets]
    else:
        if shuffle:
            rng.shuffle(indices)
        fold_sizes = np.full(k, len(indices) // k, dtype=int)
        fold_sizes[:len(indices) % k] += 1
        fold_indices = []
        start = 0
        for fold_size in fold_sizes:
            stop = start + fold_size
            fold_indices.append(indices[start:stop])
            start = stop

    for val_idx in fold_indices:
        train_idx = np.setdiff1d(indices, val_idx, assume_unique=False)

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

        folds.append((X_train, Y_train, X_val, Y_val))

    return folds

# execute this only if main is run directly (not imported)
if __name__ == "__main__":
    dataset_type = 'NonVPN'
    create_dataset(dataset_type)
    dataset = read_csv(dataset_type)
    # Split features/labels while preserving CSV row order (no headers).
    Y_dataset = dataset['traffic_label'].to_numpy()
    X_dataset = dataset.drop(columns=['traffic_label']).to_numpy()
    folds = k_fold_splits(
        X_dataset,
        Y_dataset,
        k=5,
        seed=42,
        shuffle=True,
    )
    # Example: use the first fold for a single train/val run.
    X_train, Y_train, X_val, Y_val = folds[0]

    # Example: loop over all folds and collect metrics (commented out for now).
    # metrics = []
    # for fold_idx, (X_train, Y_train, X_val, Y_val) in enumerate(folds):
    #     # TODO: replace with real training/evaluation code.
    #     # model = train_model(X_train, Y_train)
    #     # fold_metrics = evaluate_model(model, X_val, Y_val)
    #     fold_metrics = {'fold': fold_idx, 'accuracy': 0.0}
    #     metrics.append(fold_metrics)
    # ic(metrics)

    #If you’re training once:
    #X_train, Y_train, X_val, Y_val = cross_validation_split(X_dataset, Y_dataset, val_ratio=0.2, seed=42)

#- If you’re evaluating with cross‑validation:
    #folds = k_fold_splits(X_dataset, Y_dataset, k=5, seed=42, stratify=True)
    #for X_train, Y_train, X_val, Y_val in folds:
    #    # train/eval here
    #    pass
