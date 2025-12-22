# src/feature_extractor.py

import numpy as np
from scipy.stats import kurtosis, skew
import hashlib
from typing import Dict, Any, Iterator
from.flow_aggregator import CompleteFlow

# Tipul de date pentru feature-uri extrase
ExtractedFeatures = Dict[str, Any]

def calculate_statistical_features(flow: CompleteFlow) -> ExtractedFeatures:
    """
    Funcție pură care calculează setul de feature-uri solicitate, asigurând
    că Flow_ID devine numeric (prin hashing) pentru coerența CSV. [6, 1]
    """
    packets = flow['packets']
    init_ip, init_port = flow['init_dir']
    
    if len(packets) < 1:
        return {}
    
    # --- Pregătirea Datelor ---
    timestamps = np.array([p['timestamp'] for p in packets], dtype=float)
    pkt_lengths = np.array([p['pkt_len'] for p in packets], dtype=float)
    
    if timestamps.size > 1:
        # duration of the flow = last timestamp - first timestamp (scalar)
        duration = float(timestamps[-1] - timestamps[0])
        iat_sequence = np.diff(timestamps)  # Timpi Între Sosiri (IAT)
    else:
        duration = 0.0
        iat_sequence = np.array([], dtype=float)
    
    # --- Feature-uri Volumetrice și Direcționale [1] ---
    bytes_ab, bytes_ba, packets_ab = 0, 0, 0
    for p in packets:
        if p['ip_src'] == init_ip and p.get('sport', p.get('port')) == init_port:
            bytes_ab += p['pkt_len']
            packets_ab += 1
        else:
            bytes_ba += p['pkt_len']
    
    total_packets = len(packets)
    direction_ratio = packets_ab / total_packets if total_packets > 0 else 0.0
    
    # --- Feature-uri Statistice (Lungimi Pachete & IAT) [6] ---
    mean_pkt_len = float(np.mean(pkt_lengths)) if pkt_lengths.size > 0 else 0.0
    skewness_pkt_len = float(skew(pkt_lengths)) if pkt_lengths.size >= 3 else 0.0
    
    std_iat = float(np.std(iat_sequence)) if iat_sequence.size > 0 else 0.0
    kurtosis_iat = float(kurtosis(iat_sequence, fisher=True)) if iat_sequence.size >= 4 else 0.0
    
    # --- Agregarea rezultatelor și HASHING-UL CHEII (pentru coerență numerică) ---
    
    flow_id_string = "_".join(flow['flow_key'])

    # Hashing (Conversie în Numeric): Folosim SHA1 și modularea pentru a obține un întreg mare. 
    # Acest lucru asigură că Flow_ID este numeric, nu un string complex.
    flow_id_hash = int(hashlib.sha1(flow_id_string.encode('utf-8')).hexdigest(), 16) % (10**16)

    features = {
        'Flow_ID': int(flow_id_hash),
        'Duration_s': float(duration),
        'Total_Packets': int(total_packets),
        'Bytes_AB': int(bytes_ab),
        'Bytes_BA': int(bytes_ba),
        'Mean_Pkt_Len': mean_pkt_len,
        'STD_IAT': std_iat,
        'Kurtosis_IAT': kurtosis_iat,
        'Skewness_Pkt_Len': skewness_pkt_len,
        'Direction_Ratio': float(direction_ratio),
        'Label': 'Streaming-YouTube-Trafic' # Rămâne string pentru ML Label Encoding
    }
    
    return features

def extract_all_features(flows_generator: Iterator[CompleteFlow]) -> Iterator[ExtractedFeatures]:
    """
    Generator care aplică funcția de calcul feature pentru fiecare flux complet.
    """
    for flow in flows_generator:
        yield calculate_statistical_features(flow)