# 🔐 Secure Chat System

An encrypted client–server chat application in Python. Messages are protected **twice**: the whole connection runs over **TLS**, and each message is additionally encrypted with **AES-GCM**.

## Features

- **TLS transport** — the server uses an SSL certificate; all traffic is encrypted in transit
- **Per-message AES-GCM** — authenticated encryption on top of TLS, with a session key derived from the user's password (PBKDF2)
- **Accounts** — passwords stored as PBKDF2 hashes (`users.json`), not plaintext
- **Replay protection** — a nonce cache rejects repeated messages
- **Rate limiting** — basic protection against connection spam
- **GUI client** — built with Tkinter

## Files

| File | What it is |
|---|---|
| `server.py` | TLS chat server with the rule/auth logic |
| `Client.py` | Tkinter GUI chat client |

## Requirements

```bash
pip install cryptography
```

## Setup & run

**1. Generate a TLS certificate for the server:**

```bash
openssl req -x509 -newkey rsa:2048 -keyout server_key.pem -out server_cert.pem -days 365 -nodes
```

**2. Start the server:**

```bash
python server.py        # listens on 0.0.0.0:5050
```

**3. Start one or more clients:**

```bash
python Client.py
```

## What it demonstrates

- TLS sockets in Python (`ssl`)
- Authenticated encryption with AES-GCM
- Password-based key derivation (PBKDF2)
- Nonce / replay handling and rate limiting

## License

[MIT](LICENSE)
