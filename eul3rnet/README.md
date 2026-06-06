# Eul3rNet

A small Python toolkit for common network and developer tasks.

## Run It

Requirements:

- Python 3.10 or newer
- No third-party packages

Run the GUI from a terminal:

```bash
python gui.py
```

To use the command-line version:

```bash
python toolkit.py --help
```

## Tools

- TCP port scanner for targets you are authorized to test
- IP address lookup and validation
- MD5 and SHA256 hash generator
- Password strength checker
- Base64 encoder and decoder
- JSON output and JSON file export

## Examples

```bash
python toolkit.py scan 127.0.0.1 --ports 80,443
python toolkit.py ip 8.8.8.8
python toolkit.py hash "hello"
python toolkit.py password-check "MyPassword123"
python toolkit.py base64 encode "test"
```


# Disclaimer

- Eul3rNet is intended for educational, research, and authorized network administration purposes only.

- Do not use this tool to scan, monitor, or analyze networks or systems without explicit permission from the owner. Unauthorized use may violate applicable laws, regulations, or organizational policies.

- The developers and contributors of Eul3rNet are not responsible for any misuse, damage, service disruption, data loss, or legal consequences resulting from the use of this software.

- By using Eul3rNet, you agree to use it ethically, responsibly, and only on networks and systems for which you have proper authorization.