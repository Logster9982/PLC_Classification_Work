# Prerequisets

- Wireshark with TShark installed
- Custom Wireshark plugin to allow parsing Modbus Traffic (`%APPDATA%\Wireshark\plugins` on Windows, `~/.local/lib/wireshark/plugins` on Linux, `/Applications/Wireshark.app/Contents/PlugIns/wireshark` on MacOS)
- Python requirements.txt, run `pip install -r requirements.txt` in a .venv to run the program
- Network traffic from a PLC


# How to Run

1. Estabilish a python 3.14 or greater Venv 
2. Run pip install -r requirements.txt
3. Add the Wireshark plugin to 
4. Edit the two filepath locations in PyShark_Main.py to point to your network traffic
5. Run the PyShark_Main.py

(File paths from a file picker will arrive at a later date)

# Outputs

1. A human-readable graph showing locations of packets
2. A machine-readable CSV with header info and the payload info
3. Output from either the AI sources Gemini or LMStudio.
4. Results of pentests on the PLC (This output is currently not functioning with the latest version)

(Future versions will use the OpenAI API instead of generic html requests to support multiple local model applications)

