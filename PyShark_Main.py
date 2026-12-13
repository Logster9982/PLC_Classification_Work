import os
import math
import runpy

import pyshark
import pandas as pd
import hdbscan
from sklearn.preprocessing import StandardScaler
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
                      'Direction', 'TCP_Flags', 'Entropy', 'Payload_Bytes', 'TCP_Options'])

    scaler = StandardScaler()

    ## <REVERT TO IF NEEDED> ##
    # 2a. Cluster ONLY on entropy.
    # features_to_cluster = df[['Entropy']]
    # scaled_features = scaler.fit_transform(features_to_cluster)

    ## <TESTING SPACE> ##
    # TO-DO: (1) Add TCP flags as feature for clustering, (2) Add payload length (or ratio) as feature for clustering

    ## Direction flip ratio over payloads with actual data (Payload_Rolling_Flip_Ratio) ##
    df.sort_values(by=['Stream_ID', 'Packet_Num'], inplace=True)  # Ensure packets are sorted by Stream_ID and Packet_Num
    df.reset_index(drop=True, inplace=True)  # Reset index after sorting

    # Detect flips within each Stream_ID group (1 for flip, 0 for no flip)
    payload_df = df[df['Payload_Bytes'] > 0].copy()  # Filter out packets with no payload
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

    # Group by TCP flags

    # Group by packet length

    ## <TESTING SPACE> ##


    # # TESTING: What if we cluster on direction flip rate in stream, TCP Flags? #
    # features_to_cluster = df[['Length', 'Direction', 'IAT']]
    # scaled_features = scaler.fit_transform(features_to_cluster)

    clusterer = hdbscan.HDBSCAN(min_cluster_size=3, metric='euclidean')
    df['Cluster_Label'] = clusterer.fit_predict(scaled_features)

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
    prev_time = None
    stream_start_times = {}  # Dictionary to track when each TCP stream begins
    counter = 0

    ## <TESTING> ##
    options = None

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
                if hasattr(packet.tcp, 'options'):
                    options = packet.tcp.options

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

            # --- FEATURE 2: Payload Entropy ---
            entropy = calculate_entropy(payload_hex)

            # Original Features
            iat = 0.0 if prev_time is None else current_time - prev_time
            prev_time = current_time

            # Calculate payload length in bytes
            length = len(payload_hex.replace(':', '')) // 2

            direction = 1 if packet.ip.dst == PLC_IP else -1

            # Append the data using the unique stream key instead of the raw integer
            ## <TESTING>: Adding options to the packet info ##
            m1_packets.append(
                [counter, unique_stream_key, iat, time_in_stream, length, direction, flags, entropy, payload_hex]) # options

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
