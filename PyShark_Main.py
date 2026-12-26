import os
import math
import runpy

import numpy as np
import pyshark
import pandas as pd
import hdbscan
from sklearn.preprocessing import MinMaxScaler, RobustScaler, StandardScaler
import asyncio
import matplotlib.pyplot as plt
import seaborn as sns

import requests
import json

import os
from google import genai


# return clusters containing a packet with given length.
def length_find(df):

    target_length = int(input("Enter packet length: "))

    label_counts = df[df['Length'] ==
                      target_length]['Cluster_Label'].value_counts()
    print(f"Cluster labels for packets with length {target_length}:")
    print(label_counts)


def packet_find(df):
    target_number = int(input("Enter packet number: "))

    packet_data = df[df['Packet_Num'] == target_number]

    print(f"Data for packet {target_number}:")
    print(packet_data)


def create_scatterplot(df):

    # Plot Time (Index) vs Packet Length, colored by Cluster
    sns.scatterplot(
        data=df,
        x=df.index,
        y='Length',
        hue='Cluster_Label',
        palette='tab10',
        s=50,  # Marker size
        alpha=0.7  # Transparency to see overlapping packets
    )

    plt.title('PLC Traffic Clustering: Packet Length over Time')
    plt.xlabel('Packet Sequence Time (Seconds)')
    plt.ylabel('Packet Length (Bytes)')
    plt.legend(title='Cluster Label')

    print("\nShowing Scatterplot: \n")
    plt.show()


def print_cluster(df):
    cluster_number = int(input("Enter Cluster number:"))
    login_cluster = df[df['Cluster_Label'] == cluster_number]

    print(f"Cluster {cluster_number}:")
    print(login_cluster[['Packet_Num', 'Time_in_Stream',
          'Length', 'Entropy', 'TCP_Flags']])


def export_to_csv(df):
    """
    Exports the clustered DataFrame to a CSV file for AI analysis.
    """
    filename = "PLC_Classification_Work\\plc_clustering_output.csv"
    print(f"\nExporting data to {filename}...")

    # index=False ensures the DataFrame row numbers aren't saved as an extra column
    df.to_csv(filename, index=False)

    print("Export complete.")


def scan(data):

    # 1. Add Stream_ID to your dataframe columns
    ## <TESTING>: Added TCP Options ##
    df = pd.DataFrame(data, columns=[
                      'Packet_Num', 'Stream_ID', 'IAT', 'Time_in_Stream', 'Length',
                      'Direction', 'TCP_Flags', 'Entropy', 'Payload_Bytes'])  # , 'TCP_Options'])

    ## Revert: scaler = StandardScalar()
    scaler = RobustScaler()

    ## <REVERT TO IF NEEDED> ##
    # 2a. Cluster ONLY on entropy.
    # features_to_cluster = df[['Entropy']]
    # scaled_features = scaler.fit_transform(features_to_cluster)

    ## <TESTING SPACE> ##
    ## Direction flip ratio over payloads with actual data (Payload_Rolling_Flip_Ratio) ##
    df.sort_values(by=['Stream_ID', 'Packet_Num'], inplace=True)  # Ensure packets are sorted by Stream_ID and Packet_Num
    df.reset_index(drop=True, inplace=True)  # Reset index after sorting

    # Detect flips within each Stream_ID group (1 for flip, 0 for no flip)
    payload_df = df[df['Length'] > 0].copy()  # Filter out packets with no payload
    payload_df['Is_Flip'] = (
        payload_df.groupby('Stream_ID')['Direction'].transform(lambda x: x.ne(x.shift())).astype(int)
    )

    # First packet in a stream has no previous packet, set it to 0 (no flip)
    payload_df.loc[payload_df.groupby('Stream_ID').cumcount() == 0, 'Is_Flip'] = 0

    # Compute rolling payload flip ratio (standard request-response pattern for authentication protocols) over a window of 4 packets
    payload_df['Flip_Ratio'] = payload_df.groupby('Stream_ID')['Is_Flip'].transform(
        lambda x: x.rolling(window=4, min_periods=1).mean()
    )

    # Merge flip ratio back to original dataframe (replace start of stream with 0, and forward fill trailing ACK packets)
    df['Payload_Rolling_Flip_Ratio'] = payload_df['Flip_Ratio']
    df['Payload_Rolling_Flip_Ratio'] = df.groupby('Stream_ID')['Payload_Rolling_Flip_Ratio'].ffill().fillna(0)

    ## Compute each stream's PSH flag ratio only for packets carrying payload ##
    payload_df['Flag_is_PSH'] = ((payload_df['TCP_Flags'] & 8) > 0).astype(int)
    payload_df['Payload_PSH_Ratio'] = payload_df.groupby('Stream_ID')['Flag_is_PSH'].transform('mean')

    df['Payload_PSH_Ratio'] = payload_df['Payload_PSH_Ratio']
    df['Payload_PSH_Ratio'] = df.groupby('Stream_ID')['Payload_PSH_Ratio'].bfill().ffill().fillna(0)

    ## Calculate log-length and symmetric length ratio relative to the previous payload packet per stream ##
    # Log-scale raw length to make clustering more effective (compresses packet-lengths to make them ordered on magnitude) #
    df['Log_Length'] = np.log1p(df['Length'])
    payload_df['Log_Length'] = df['Log_Length']

    payload_df['Length_Ratio'] = (
        payload_df['Length'] / payload_df.groupby('Stream_ID')['Length'].shift(1)
    ).fillna(1)  # Fill NaN for first packet in stream with ratio of 1
    df['Length_Ratio'] = payload_df['Length_Ratio']
    df['Length_Ratio'] = df.groupby('Stream_ID')['Length_Ratio'].bfill().ffill().fillna(1)

    # Symmetric log-scale length ratio to compress extreme spikes while preserving the order of magnitude for clustering
    df['Log_Length_Ratio'] = np.log(df['Length_Ratio']).fillna(0)  # Fill NaN with 0 for first packet in stream
    
    # Use absolute log length ratio so request/response size swings don't split pairs apart
    df['Abs_Log_Length_Ratio'] = df['Log_Length_Ratio'].abs()

    ## Conversational burst detection (reset bursts when packet IAT > 50ms) ##
    payload_df['New_Burst'] = (payload_df['IAT'] > 0.05).astype(int)
    payload_df['Burst_ID'] = payload_df.groupby('Stream_ID')['New_Burst'].cumsum() # Every time a new burst occurs, Burst_ID increments by 1

    payload_df['Burst_Mean_Log_Length'] = payload_df.groupby(['Stream_ID', 'Burst_ID'])['Log_Length'].transform('mean')
    # Login/authentication burst gets low burst mean length, while PLC polling bursts get higher burst mean lengths. Fill NaN values with 0 for packets that don't belong to any burst.
    df['Burst_Mean_Log_Length'] = payload_df['Burst_Mean_Log_Length']
    df['Burst_Mean_Log_Length'] = payload_df['Burst_Mean_Log_Length'].reindex(df.index, fill_value=0.0)

    payload_df['Is_Initial_Burst'] = (payload_df['Burst_ID'] <= 1).astype(int)
    # Authentication bursts are usually the first bursts in a stream (immediately following TCP 3-way handshake), so we can use this feature to help identify authentication traffic.
    # Fill NaN values with 1 for packets that don't belong to any burst.
    df['Is_Initial_Burst'] = payload_df['Is_Initial_Burst']
    df['Is_Initial_Burst'] = df.groupby('Stream_ID')['Is_Initial_Burst'].ffill().fillna(1)

    ## Burst flip rate and burst packet count to get HBDScan to focus on burst exchanges rather than isolated packet features ##
    # Burst flip rate is the ratio of direction flips within a burst, which helps identify request-response patterns across the entire burst.
    payload_df['Burst_Flip_Rate'] = payload_df.groupby(['Stream_ID', 'Burst_ID'])['Is_Flip'].transform('mean')
    df['Burst_Flip_Rate'] = payload_df['Burst_Flip_Rate']
    df['Burst_Flip_Rate'] = payload_df['Burst_Flip_Rate'].reindex(df.index, fill_value=0.0)

    # Count the number of packets in each burst to help identify bursts that are too short to be meaningful for clustering.
    payload_df['Burst_Packet_Count'] = payload_df.groupby(['Stream_ID', 'Burst_ID'])['Packet_Num'].transform('count')
    df['Burst_Packet_Count'] = payload_df['Burst_Packet_Count'] 
    df['Burst_Packet_Count'] = payload_df['Burst_Packet_Count'].reindex(df.index, fill_value=0)

    ## Calculate rolling IAT mean over a window of 4 packets ##
    # Log-scale IAT (in ms) to compress extreme idle spikes while preserving the order of magnitude for clustering
    df['Log_IAT'] = np.log1p(df['IAT'] * 1000)  # Convert seconds to milliseconds before log-scaling
    df['Rolling_Log_IAT'] = df.groupby('Stream_ID')['Log_IAT'].transform(
        lambda x: x.rolling(window=4, min_periods=1).mean()
    ).fillna(0)

    ## Ratio of null (0x00) bytes in payload to total payload length (helps identify authentication traffic with masked hashes) ##
    payload_df['Zero_Byte_Ratio'] = payload_df['Payload_Bytes'].apply(
        lambda s: s.split(':').count('00') / len(s.split(':')) if isinstance(s, str) and s else 0.0
    )
    df['Zero_Byte_Ratio'] = payload_df['Zero_Byte_Ratio']
    df['Zero_Byte_Ratio'] = payload_df['Zero_Byte_Ratio'].reindex(df.index, fill_value=-1.0)

    ## Count repetition of payloads in a stream
    # Extract Modbus Transaction ID (first 2 bytes of payload) and payload body
    payload_str = df['Payload_Bytes'].fillna('')
    df['Modbus_Transaction_ID'] = payload_str.str[:5]
    df['Modbus_Payload_Body'] = payload_str.str[6:]
    is_empty = df['Modbus_Payload_Body'] == ''

    # Count how many times each Payload_Body appears in the same Stream_ID
    rep_count = df.groupby(['Stream_ID', 'Modbus_Payload_Body'])[
        'Packet_Num'
    ].transform('count')
    df['Payload_Body_Repetition'] = np.where(
        is_empty, -1, rep_count
    )  # Set empty payloads to -1 to avoid skewing the clustering

    # Log-scale the repetition count so high-frequency polling bursts don't dominate the clustering
    df['Log_Payload_Body_Repetition'] = np.where(
        is_empty,
        -1.0,
        np.log1p(df['Payload_Body_Repetition']),
    )

    # Pair-level propagation (grouping Request and Response via Stream_ID and Modbus Transaction ID) to help identify request-response pairs in authentication traffic
    # If either the request or response in a transaction is unique, both packets inherit minimum repetition count of the pair
    pair_min = (
        df[~is_empty]
        .groupby(['Stream_ID', 'Modbus_Transaction_ID'])['Payload_Body_Repetition']
        .transform('min')
    )
    df['Pair_Min_Repetition'] = pair_min.reindex(
        df.index, fill_value=-1
    )  # Set empty payloads to -1 to avoid skewing the clustering

    df['Log_Pair_Min_Repetition'] = np.where(
        is_empty,
        -1.0,
        np.log1p(df['Pair_Min_Repetition']),
    )
    ## Calculate Pair_Max_Log_Length across request-response pairs to help identify bursts with large payloads that are likely not authentication traffic
    # Propagate the maximum Log_Length within each (Stream_ID, Modbus_Transaction_ID) pair to both the request and response packets
    pair_max_log_length = (
        df[~is_empty]
        .groupby(['Stream_ID', 'Modbus_Transaction_ID'])['Log_Length']
        .transform('max')
    )

    df['Pair_Max_Log_Length'] = pair_max_log_length.reindex(
        df.index, fill_value=-1.0
    )  # Set empty payloads to -1 to avoid skewing the clustering

    ## Compute symmetric spread of Log_Length within each request-response pair
    pair_min_log_length = (
        df[~is_empty]
        .groupby(['Stream_ID', 'Modbus_Transaction_ID'])['Log_Length']
        .transform('min')
    )
    df['Pair_Log_Length_Spread'] = (pair_max_log_length - pair_min_log_length).reindex(
        df.index, fill_value=-1.0
    )

    # Compress pair length spread
    df['Log_Pair_Length_Spread'] = np.where(
        is_empty,
        -1.0,
        np.log1p(df['Pair_Log_Length_Spread'])
    )

    ## Calculate Pair_Max_Zero_Byte_Ratio across request-response pairs to help identify bursts with high zero-byte ratios that are likely authentication traffic
    pair_max_zero_byte_ratio = (
        df[~is_empty]
        .groupby(['Stream_ID', 'Modbus_Transaction_ID'])['Zero_Byte_Ratio']
        .transform('max')
    )
    df['Pair_Max_Zero_Byte_Ratio'] = pair_max_zero_byte_ratio.reindex(
        df.index, fill_value=-1.0
    )  # Set empty payloads to -1 to avoid skewing the clustering

    ## Compute Is_Unique_Payload flag so identical traffic across streams of different durations lands in the same cluster
    df['Is_Unique_Payload'] = np.where(
        (df['Payload_Body_Repetition'] == 1) & (df['Pair_Min_Repetition'] == 1),
        1,
        0,
    )

    ## Stream-normalized repetition ratio (better for streams with different durations) ##
    stream_max_rep = df.groupby('Stream_ID')['Payload_Body_Repetition'].transform('max') # Prevent single-occurrence streams from inflating ratio to 1.0
    df['Stream_Payload_Body_Repetition_Ratio'] = np.where(
        is_empty,
        -1.0,
        np.where(stream_max_rep > 1, df['Payload_Body_Repetition'] / stream_max_rep, 0.0)
    )

    df.drop(
        columns=['Modbus_Transaction_ID', 'Modbus_Payload_Body'], inplace=True
    )  # Drop intermediate columns to keep the dataframe clean

    ## 1. Deterministically label TCP control packets (SYN/ACK/FIN) as Cluster 0 ##
    df['Cluster_Label'] = -1
    control_mask = (df['Length'] == 0)
    df.loc[control_mask, 'Cluster_Label'] = 0

    ## 2. Cluster ONLY payload-carrying TCP packets ##
    payload_mask = (df['Length'] > 0) & (df['Stream_ID'].str.startswith('tcp'))
    ## <TESTING SPACE> ##

    ## <TESTING>: Cluster on structural, directional, and burst features instead of just entropy
    # features_to_cluster = df[['Burst_Mean_Log_Length','Burst_Flip_Rate', 'Log_Length', 'Direction', 'Entropy', 'Zero_Byte_Ratio']]
    features_to_cluster = df.loc[payload_mask, [
        'Log_Pair_Length_Spread',
        'Pair_Max_Log_Length',
        'Log_Pair_Min_Repetition',
        'Pair_Max_Zero_Byte_Ratio',
        'Payload_Rolling_Flip_Ratio'
    ]]
    scaled_features = scaler.fit_transform(features_to_cluster)

    ## <TESTING> (HDBSCAN using min_cluster_size = 4 and min_samples = 2, and cluster_selection_method = 'eom') ##
    # REVERT: clusterer = hdbscan.HDBSCAN(min_cluster_size=3, metric='euclidean')
    clusterer = hdbscan.HDBSCAN(min_cluster_size=6, min_samples=2, cluster_selection_method='eom', metric='manhattan', cluster_selection_epsilon=1.0)
    # df['Cluster_Label'] = clusterer.fit_predict(scaled_features)
    labels = clusterer.fit_predict(scaled_features)

    # Offset payload clusters by +1 so 0 remains reserved for TCP Control
    df.loc[payload_mask, 'Cluster_Label'] = np.where(labels == -1, -1, labels + 1)

    length_find(df)

    print_cluster(df)

    packet_find(df)

    print("Exporting data to CSV for AI analysis...")
    export_to_csv(df)

    # analyze_with_lm_studio(df)

    # analyze_with_gemini(df)

    create_scatterplot(df)

    detect_and_call(data)


def analyze_with_lm_studio(df):
    """
    Send the data to 32B obliterated model to function without issue.
    """

    prompt = (
        "I have this CSV file of HDBSCAN clusters of PLC data followed by their hex payload,"
        "could you identify any nonces or masked hashes in this data, and how the system for"
        "authentication works?"
    )

    url = "http://localhost:1234/v1/chat/completions"

    csv_data = df.to_csv(index=False)

    if len(df) > 500:
        print(
            f"\n[WARNING] Sending {len(df)} rows to the AI. This may take heavy VRAM.")

    full_prompt = f"{prompt}\n\nHere is the clustered anomaly and handshake data:\n{csv_data}"

    payload = {
        "model": "local-model",
        "messages": [
            {
                "role": "system",
                "content": "You are a cybersecurity expert analyzing ICS/SCADA network traffic. The data provided has been pre-clustered using HDBSCAN. You are trying to figure out what security through obscurity solution was used to connect the plc to the software."
            },
            {
                "role": "user",
                "content": full_prompt
            }
        ],
        "temperature": 0.2
    }

    headers = {"Content-Type": "application/json"}

    print("\nSending 1-minute anomalous traffic to LM Studio...")

    try:
        response = requests.post(url, json=payload, headers=headers)
        response.raise_for_status()

        result = response.json()
        ai_response = result['choices'][0]['message']['content']

        print("\n=== LM Studio Analysis ===")
        print(ai_response)
        print("==========================\n")

        return ai_response

    except requests.exceptions.ConnectionError:
        print(
            "\n[ERROR] Could not connect to LM Studio. Is the Local Server running?")
        return None


def analyze_with_gemini(df):
    """
    Send the PLC cluster data to the Gemini API for authentication analysis.
    """
    # The client automatically picks up the GEMINI_API_KEY environment variable.
    # Alternatively, you can pass it explicitly: client = genai.Client(api_key="YOUR_API_KEY")
    client = genai.Client()

    prompt = (
        "I have this CSV file of HDBSCAN clusters of PLC data followed by their hex payload, "
        "could you identify any nonces or masked hashes in this data, and how the system for "
        "authentication works?"
    )

    # Convert the dataframe to a CSV string
    csv_data = df.to_csv(index=False)

    print("\nSending traffic to Gemini API...")
    try:
        # Generate the response using a highly capable reasoning model
        print("\nGenerating response from Gemini API...")
        response = client.models.generate_content(
            model='gemini-3.1-pro-preview',
            contents=[prompt, csv_data]
        )
        print("\n=== Gemini API Analysis ===")
        print(response.text)
        print("==========================\n")
        return response.text
    except Exception as e:
        return f"An error occurred during the API call: {e}"


def calculate_entropy(hex_string):
    """Calculates the Shannon Entropy of a hex payload."""
    if not hex_string:
        return 0.0
    try:
        # Remove colons and convert to raw bytes
        data = bytes.fromhex(hex_string.replace(':', ''))
    except ValueError:
        return 0.0

    if len(data) == 0:
        return 0.0

    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


def detect_and_call(data):
    # I should replace this with the IP of the Computer to support multiple PLCs
    PLC_IP = "10.10.163.46"

    loop = asyncio.ProactorEventLoop()
    asyncio.set_event_loop(loop)
    # capture = pyshark.FileCapture(
    #     "clicklogins.pcapng", eventloop=loop, display_filter="tcp.port == 502")
    capture = pyshark.FileCapture(
        "PLC_Classification_Work\\onlylogin.pcapng", eventloop=loop)

    analyze = capture[10]

    print("\nDetecting Model\n")

    m221_check = False

    if hasattr(analyze, 'umas_umas_data'):
        try:
            m221_checker = str(analyze[4].umas_umas_data.raw_value)
            m221_check = True
        except AttributeError:
            m221_check = False

    if m221_check:
        print("M221 Detected")
        print("Select an attack? Y/N")
        if input().strip().lower() == 'y':
            # In the future, this will not be hardcoded but take from a folder of attack scripts formatted
            # with name, range it works on, and description.
            print("\nEnter the number of the attack you want to execute: ")
            print("Avaliable attacks: \n 1. UMAS Hash Fetcher\n")
            if input().strip().lower() == '1':
                print("\nExecuting", end="")
                runpy.run_module('pyshark_umas', run_name='__main__')
    else:
        print("No known models detected.")


# REWRITE THIS WHOLE THING
def capture_pcap():
    # I should replace this with the IP of the Computer to support multiple PLCs
    PLC_IP = "10.10.163.50"

    loop = asyncio.ProactorEventLoop()
    asyncio.set_event_loop(loop)
    capture = pyshark.FileCapture(
        "PLC_Classification_Work\\onlylogin.pcapng", eventloop=loop)

    m1_packets = []

    
    ## <TESTING (COMMENTED OUT)> ##
    # prev_time = None
    ## <TESTING (COMMENTED OUT)> ##

    stream_start_times = {}  # Dictionary to track when each TCP stream begins

    ## <TESTING> ##
    stream_prev_times = {}  # Dictionary to track previous packet time for each stream
    stream_client_ip = {}    # Tracks initiator IP per stream (supports multiple PLCs)

    ## <TESTING> ##
    
    counter = 0

    ## <TESTING> ##
    # options = None
    ## <TESTING> ##

    for packet in capture:
        try:
            if not hasattr(packet, 'ip'):
                continue

            if hasattr(packet, 'tcp'):
                proto = 'tcp'
                stream_id = int(packet.tcp.stream)
                payload_hex = packet.tcp.payload if hasattr(
                    packet.tcp, 'payload') else ""
                flags = int(packet.tcp.flags, 16)

                ## <TESTING> ##
                # What if we got the TCP header options...
                # if hasattr(packet.tcp, 'options'):
                #     options = packet.tcp.options

                #...and checked them for TCP Authentication Option?

            elif hasattr(packet, 'udp'):
                proto = 'udp'
                stream_id = int(packet.udp.stream)
                payload_hex = packet.udp.payload if hasattr(
                    packet.udp, 'payload') else ""
                flags = 0

            else:
                # Skip anything thats not a TCP/UDP packets
                continue

            current_time = float(packet.sniff_timestamp)

            # --- FEATURE 1: Time Since Stream Start ---
            # Create a unique key (e.g., "tcp_0" or "udp_0") to prevent stream collisions
            unique_stream_key = f"{proto}_{stream_id}"

            if unique_stream_key not in stream_start_times:
                stream_start_times[unique_stream_key] = current_time

            time_in_stream = current_time - \
                stream_start_times[unique_stream_key]

            ## <TESTING> ##
            # --- FEATURE 1.5: Per-Stream IAT ---
            if unique_stream_key in stream_prev_times:
                iat = current_time - stream_prev_times[unique_stream_key]
            else:
                iat = 0.0
            stream_prev_times[unique_stream_key] = current_time
            ## <TESTING> ##

            # --- FEATURE 2: Payload Entropy ---
            entropy = calculate_entropy(payload_hex)


            ## <TESTING (COMMENTED OUT)> ##
            # Original Features
            # iat = 0.0 if prev_time is None else current_time - prev_time
            # prev_time = current_time
            ## <TESTING (COMMENTED OUT)> ##

            # Calculate payload length in bytes
            length = len(payload_hex.replace(':', '')) // 2

            ## <TESTING> ##
            # --- FEATURE 3: Dynamic Direction: Supporting multiple PLCs ---
            # 1 = Client -> Server (PLC)
            # 0 = Server (PLC) -> Client
            # Assuming the first packet in a stream is always from the client to the server, we can track the initiator IP for each stream.
            if unique_stream_key not in stream_client_ip:
                stream_client_ip[unique_stream_key] = packet.ip.src
            direction = 1 if packet.ip.src == stream_client_ip[unique_stream_key] else 0

            ## <TESTING> ##

            ## <TESTING (COMMENTED OUT)> ##
            # direction = 1 if packet.ip.dst == PLC_IP else -1
            ## <TESTING (COMMENTED OUT)> ##

            # Append the data using the unique stream key instead of the raw integer
            ## <TESTING>: Adding options to the packet info ##
            m1_packets.append(
                [counter, unique_stream_key, iat, time_in_stream, length, direction, flags, entropy, payload_hex]) # options])

        except AttributeError:
            continue

        counter += 1

    capture.close()
    return m1_packets


def main():
    data = capture_pcap()
    scan(data)


if __name__ == "__main__":
    main()
