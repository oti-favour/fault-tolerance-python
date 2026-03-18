"""
  EGEN5202 - Secure Fault-Tolerant Distributed System
  Based on starting code by Dr. Rami Sabouni
  EGEN5202 - Winter 2026

  This file implements a 3-node distributed system with:
    - SSL/TLS encrypted communication
    - RSA key exchange at the application level
    - AES (Fernet) symmetric encryption on all messages
    - SHA-256 hashing and RSA digital signatures on every message
    - Heartbeat-based failure detection (5s interval, 10s timeout)
    - Primary-backup replication of sensor data
    - Automatic failover (Node 2 takes over if Node 1 fails)
    - State synchronization on recovery
    - Crash simulation
    - Fake sensor data generation (temperature + energy)
    - Timestamped logging of all events
"""

# ──────────────────────────────────────────────
# Section 1: Imports and Constants
# ──────────────────────────────────────────────

import socket
import ssl
import threading
import time
import random
import logging
import json

# cryptography sub-modules for RSA, AES (Fernet), hashing, and signatures
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

import base64
import hashlib

# Heartbeat timing constants
HEARTBEAT_INTERVAL = 5   # seconds between heartbeat pings
HEARTBEAT_TIMEOUT = 10   # seconds before a peer is declared failed

# Sensor data generation interval
SENSOR_INTERVAL = 10     # seconds between sensor readings on primary

# Network configuration for the three nodes
NODE_CONFIGS = {
    1: ("127.0.0.1", 10001),
    2: ("127.0.0.1", 10002),
    3: ("127.0.0.1", 10003),
}

# ──────────────────────────────────────────────
# Section 2: SSL Context Factory (from professor's code)
# ──────────────────────────────────────────────


def create_ssl_context(certfile, keyfile, server_side=True):
    """
    Create an SSL context for secure communication between nodes.
    SSL ensures that communication between nodes is encrypted and secure.
    For server-side we use CLIENT_AUTH purpose; for client-side we disable
    hostname checking so self-signed certificates work.
    """
    if server_side:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(certfile=certfile, keyfile=keyfile)
    else:
        # Client-side context: trust self-signed certs
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


# ──────────────────────────────────────────────
# Section 3: Node Class
# ──────────────────────────────────────────────


class Node:
    """
    Represents a single node in the distributed system.
    Each node can act as both a server (accepting connections) and
    a client (connecting to peers).  The first node (node_id == 1) starts
    as the primary; the others are backups.
    """

    def __init__(self, node_id, host, port, certfile, keyfile):
        # ── Basic identity ──
        self.node_id = node_id          # Unique identifier for this node
        self.host = host                # Host address (127.0.0.1 for local)
        self.port = port                # Port this node listens on
        self.certfile = certfile        # Path to SSL certificate
        self.keyfile = keyfile          # Path to SSL private key

        # ── SSL context for the server side ──
        self.ssl_context = create_ssl_context(self.certfile, self.keyfile, server_side=True)

        # ── Fernet symmetric key (AES encryption) ──
        # This key is shared with peers via RSA-encrypted key exchange
        self.fernet_key = Fernet.generate_key()
        self.cipher_suite = Fernet(self.fernet_key)

        # ── RSA key pair for digital signatures & key exchange ──
        self.rsa_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )
        self.rsa_public_key = self.rsa_private_key.public_key()

        # ── Peer bookkeeping ──
        self.peers = {}              # peer_id -> SSL socket connection
        self.peer_public_keys = {}   # peer_id -> RSA public key object
        self.peer_fernet = {}        # peer_id -> Fernet cipher for that peer's key
        self.peer_status = {}        # peer_id -> "alive" | "failed"
        self.last_heartbeat = {}     # peer_id -> last time a heartbeat was received

        # ── Replication / failover state ──
        self.is_primary = (node_id == 1)   # Node 1 starts as primary
        self.sensor_data = {}              # Replicated sensor state dict
        self.crashed = False               # Crash simulation flag
        self.running = True                # Master run flag

        # ── Thread lock for shared state ──
        self.lock = threading.Lock()

        # ── Logger ──
        self.logger = logging.getLogger(f"Node-{self.node_id}")

    # ──────────────────────────────────────────
    # 3a. RSA helpers — serialize / deserialize
    # ──────────────────────────────────────────

    def _get_public_key_bytes(self):
        """Serialize own RSA public key to PEM bytes for transmission."""
        return self.rsa_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @staticmethod
    def _load_public_key(pem_bytes):
        """Deserialize a PEM-encoded RSA public key."""
        return serialization.load_pem_public_key(pem_bytes, backend=default_backend())

    # ──────────────────────────────────────────
    # 3b. Secure message send / receive
    # ──────────────────────────────────────────

    def _sign_data(self, data_bytes):
        """
        RSA-sign the given bytes using SHA-256.
        Returns the signature as base64-encoded string.
        """
        signature = self.rsa_private_key.sign(
            data_bytes,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode("utf-8")

    @staticmethod
    def _verify_signature(public_key, data_bytes, signature_b64):
        """
        Verify an RSA signature.  Returns True on success, False on failure.
        """
        try:
            signature = base64.b64decode(signature_b64)
            public_key.verify(
                signature,
                data_bytes,
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False

    def _build_secure_envelope(self, message_dict):
        """
        Build a secure envelope from a plain message dict:
          1. Serialize to JSON
          2. SHA-256 hash the JSON payload
          3. RSA-sign the hash
          4. Pack into an envelope dict
          5. Fernet-encrypt the whole envelope
        Returns encrypted bytes ready to send.
        """
        # Step 1 – JSON payload
        payload_json = json.dumps(message_dict)
        payload_bytes = payload_json.encode("utf-8")

        # Step 2 – SHA-256 hash
        sha256_hash = hashlib.sha256(payload_bytes).hexdigest()

        # Step 3 – RSA digital signature of the hash
        signature = self._sign_data(payload_bytes)

        # Step 4 – Envelope (still plaintext)
        envelope = json.dumps({
            "payload": payload_json,
            "hash": sha256_hash,
            "signature": signature,
            "sender": self.node_id,
        }).encode("utf-8")

        # Step 5 – Fernet AES encryption
        encrypted = self.cipher_suite.encrypt(envelope)
        return encrypted

    def _open_secure_envelope(self, encrypted_bytes, peer_fernet, sender_id=None):
        """
        Reverse of _build_secure_envelope:
          1. Fernet-decrypt using the *peer's* Fernet cipher
          2. Parse the envelope JSON
          3. Verify SHA-256 hash
          4. Verify RSA signature using the sender's public key
        Returns the message dict on success, or None on failure.
        """
        try:
            # Step 1 – Decrypt with the peer's Fernet key
            decrypted = peer_fernet.decrypt(encrypted_bytes)
            envelope = json.loads(decrypted.decode("utf-8"))

            payload_json = envelope["payload"]
            expected_hash = envelope["hash"]
            signature_b64 = envelope["signature"]
            sender = envelope.get("sender", sender_id)

            payload_bytes = payload_json.encode("utf-8")

            # Step 2 – Verify SHA-256 hash
            actual_hash = hashlib.sha256(payload_bytes).hexdigest()
            if actual_hash != expected_hash:
                self.logger.warning("Hash mismatch from sender %s — message dropped", sender)
                return None

            # Step 3 – Verify RSA digital signature
            peer_pub = self.peer_public_keys.get(sender)
            if peer_pub and not self._verify_signature(peer_pub, payload_bytes, signature_b64):
                self.logger.warning("Invalid RSA signature from sender %s — message dropped", sender)
                return None

            # Signature and hash OK — parse the inner payload
            message = json.loads(payload_json)
            return message

        except Exception as e:
            self.logger.error("Failed to open secure envelope: %s", e)
            return None

    def _send_to_peer(self, peer_id, message_dict):
        """
        Encrypt and send a message dict to a specific peer.
        Uses a 4-byte length prefix so the receiver knows how many bytes to read.
        """
        if self.crashed:
            return  # Crashed nodes do not send anything

        conn = self.peers.get(peer_id)
        if conn is None:
            return

        try:
            encrypted = self._build_secure_envelope(message_dict)
            # Length-prefix framing: 4 bytes big-endian length + data
            length = len(encrypted)
            conn.sendall(length.to_bytes(4, "big") + encrypted)
        except Exception as e:
            self.logger.error("Send to Node %s failed: %s", peer_id, e)

    def _recv_all(self, conn, n):
        """Helper: receive exactly n bytes from a socket."""
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def _recv_message(self, conn, peer_fernet, sender_id=None):
        """
        Receive one length-prefixed encrypted message, decrypt, verify, return dict.
        Returns None on connection close or verification failure.
        """
        # Read 4-byte length header
        header = self._recv_all(conn, 4)
        if header is None:
            return None
        length = int.from_bytes(header, "big")

        # Read the encrypted payload
        encrypted = self._recv_all(conn, length)
        if encrypted is None:
            return None

        return self._open_secure_envelope(encrypted, peer_fernet, sender_id)

    # ──────────────────────────────────────────
    # 3c. RSA Key Exchange & Fernet Key Sharing
    # ──────────────────────────────────────────

    def _send_raw(self, conn, data):
        """Send raw bytes with a 4-byte length prefix (used during handshake)."""
        conn.sendall(len(data).to_bytes(4, "big") + data)

    def _recv_raw(self, conn):
        """Receive raw length-prefixed bytes (used during handshake)."""
        header = self._recv_all(conn, 4)
        if header is None:
            return None
        length = int.from_bytes(header, "big")
        return self._recv_all(conn, length)

    def _perform_handshake_server(self, conn):
        """
        Server-side handshake (called when we accept a connection):
          1. Receive the peer's node_id
          2. Exchange RSA public keys
          3. Receive the peer's Fernet key (RSA-encrypted with our public key)
          4. Send our Fernet key (RSA-encrypted with the peer's public key)
        Returns the peer_id on success, None on failure.
        """
        try:
            # Step 1 – Peer announces its node_id
            id_data = self._recv_raw(conn)
            if id_data is None:
                return None
            peer_id = int(id_data.decode("utf-8"))

            # Step 2a – Receive peer's RSA public key
            peer_pub_pem = self._recv_raw(conn)
            if peer_pub_pem is None:
                return None
            peer_public_key = self._load_public_key(peer_pub_pem)

            # Step 2b – Send our RSA public key
            self._send_raw(conn, self._get_public_key_bytes())

            # Step 3 – Receive peer's Fernet key encrypted with OUR RSA public key
            enc_peer_fernet = self._recv_raw(conn)
            if enc_peer_fernet is None:
                return None
            peer_fernet_key = self.rsa_private_key.decrypt(
                enc_peer_fernet,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            # Step 4 – Send our Fernet key encrypted with the PEER's RSA public key
            enc_our_fernet = peer_public_key.encrypt(
                self.fernet_key,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            self._send_raw(conn, enc_our_fernet)

            # Store peer info
            with self.lock:
                self.peer_public_keys[peer_id] = peer_public_key
                self.peer_fernet[peer_id] = Fernet(peer_fernet_key)
                self.peers[peer_id] = conn
                self.peer_status[peer_id] = "alive"
                self.last_heartbeat[peer_id] = time.time()

            self.logger.info(
                "Handshake complete (server side) with Node %s — RSA keys exchanged, Fernet keys shared",
                peer_id,
            )
            return peer_id

        except Exception as e:
            self.logger.error("Server-side handshake failed: %s", e)
            return None

    def _perform_handshake_client(self, conn, peer_id):
        """
        Client-side handshake (called when we connect to a peer):
          1. Send our node_id
          2. Exchange RSA public keys
          3. Send our Fernet key (RSA-encrypted with the peer's public key)
          4. Receive the peer's Fernet key (RSA-encrypted with our public key)
        """
        try:
            # Step 1 – Announce our node_id
            self._send_raw(conn, str(self.node_id).encode("utf-8"))

            # Step 2a – Send our RSA public key
            self._send_raw(conn, self._get_public_key_bytes())

            # Step 2b – Receive peer's RSA public key
            peer_pub_pem = self._recv_raw(conn)
            if peer_pub_pem is None:
                return False
            peer_public_key = self._load_public_key(peer_pub_pem)

            # Step 3 – Send our Fernet key encrypted with the PEER's RSA public key
            enc_our_fernet = peer_public_key.encrypt(
                self.fernet_key,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            self._send_raw(conn, enc_our_fernet)

            # Step 4 – Receive peer's Fernet key encrypted with OUR RSA public key
            enc_peer_fernet = self._recv_raw(conn)
            if enc_peer_fernet is None:
                return False
            peer_fernet_key = self.rsa_private_key.decrypt(
                enc_peer_fernet,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            # Store peer info
            with self.lock:
                self.peer_public_keys[peer_id] = peer_public_key
                self.peer_fernet[peer_id] = Fernet(peer_fernet_key)
                self.peers[peer_id] = conn
                self.peer_status[peer_id] = "alive"
                self.last_heartbeat[peer_id] = time.time()

            self.logger.info(
                "Handshake complete (client side) with Node %s — RSA keys exchanged, Fernet keys shared",
                peer_id,
            )
            return True

        except Exception as e:
            self.logger.error("Client-side handshake failed: %s", e)
            return False

    # ──────────────────────────────────────────
    # 3d. Server — accept incoming connections
    # ──────────────────────────────────────────

    def start_server(self):
        """
        Start the node's server socket to accept incoming peer connections.
        Each accepted connection goes through an RSA/Fernet handshake,
        then is handled in its own thread.
        """
        bindsocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        bindsocket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bindsocket.bind((self.host, self.port))
        bindsocket.listen(5)
        bindsocket.settimeout(1.0)  # 1-second timeout so we can check self.running
        self.logger.info("Listening on %s:%s", self.host, self.port)

        while self.running:
            # If the node is crashed, just keep looping without accepting
            if self.crashed:
                time.sleep(0.5)
                continue
            try:
                newsocket, fromaddr = bindsocket.accept()
                # Wrap with SSL (server side)
                conn = self.ssl_context.wrap_socket(newsocket, server_side=True)
                # Start a thread to do the handshake and then handle messages
                threading.Thread(
                    target=self._accept_peer, args=(conn, fromaddr), daemon=True
                ).start()
            except socket.timeout:
                continue  # No connection within 1s — loop and check flags
            except Exception as e:
                if self.running:
                    self.logger.error("Server accept error: %s", e)

        bindsocket.close()

    def _accept_peer(self, conn, addr):
        """Accept a single peer: handshake then message loop."""
        self.logger.info("Accepted raw connection from %s", addr)
        peer_id = self._perform_handshake_server(conn)
        if peer_id is None:
            conn.close()
            return
        self._message_loop(conn, peer_id)

    # ──────────────────────────────────────────
    # 3e. Client — connect to a peer
    # ──────────────────────────────────────────

    def connect_to_peer(self, peer_host, peer_port, peer_id):
        """
        Connect to a peer node, perform the RSA/Fernet handshake, and
        start a background thread to receive messages from that peer.
        """
        try:
            client_ctx = create_ssl_context(self.certfile, self.keyfile, server_side=False)
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            conn = client_ctx.wrap_socket(raw_sock)
            conn.connect((peer_host, peer_port))
            self.logger.info("Connected to Node %s at %s:%s", peer_id, peer_host, peer_port)

            if not self._perform_handshake_client(conn, peer_id):
                conn.close()
                return

            # Start receiving messages from this peer in the background
            threading.Thread(
                target=self._message_loop, args=(conn, peer_id), daemon=True
            ).start()

        except Exception as e:
            self.logger.error("Could not connect to Node %s: %s", peer_id, e)

    # ──────────────────────────────────────────
    # 3f. Message loop — dispatch incoming messages
    # ──────────────────────────────────────────

    def _message_loop(self, conn, peer_id):
        """
        Continuously receive messages from a peer and dispatch based on type.
        Runs in its own thread for each peer connection.
        """
        peer_fernet = self.peer_fernet.get(peer_id)
        if peer_fernet is None:
            self.logger.error("No Fernet key for Node %s — cannot receive", peer_id)
            return

        try:
            while self.running:
                if self.crashed:
                    time.sleep(0.5)
                    continue

                msg = self._recv_message(conn, peer_fernet, sender_id=peer_id)
                if msg is None:
                    # Connection closed or bad message
                    break

                msg_type = msg.get("type", "unknown")

                # ── Heartbeat request ──
                if msg_type == "heartbeat":
                    # Reply immediately with a heartbeat_ack
                    self._send_to_peer(peer_id, {"type": "heartbeat_ack"})
                    with self.lock:
                        self.last_heartbeat[peer_id] = time.time()
                        self.peer_status[peer_id] = "alive"

                # ── Heartbeat acknowledgement ──
                elif msg_type == "heartbeat_ack":
                    with self.lock:
                        self.last_heartbeat[peer_id] = time.time()
                        self.peer_status[peer_id] = "alive"

                # ── Replicated sensor data from primary ──
                elif msg_type == "replicate":
                    with self.lock:
                        self.sensor_data = msg.get("data", {})
                    self.logger.info(
                        "Received replicated sensor data from Node %s: %s",
                        peer_id, self.sensor_data,
                    )

                # ── State sync request (from a recovering node) ──
                elif msg_type == "sync_request":
                    self.logger.info("Node %s requested state sync", peer_id)
                    with self.lock:
                        data_copy = dict(self.sensor_data)
                    self._send_to_peer(peer_id, {"type": "sync_response", "data": data_copy})

                # ── State sync response ──
                elif msg_type == "sync_response":
                    with self.lock:
                        self.sensor_data = msg.get("data", {})
                    self.logger.info(
                        "State synchronized from Node %s: %s", peer_id, self.sensor_data
                    )

                else:
                    self.logger.info("Received message of type '%s' from Node %s", msg_type, peer_id)

        except Exception as e:
            if self.running and not self.crashed:
                self.logger.error("Message loop error with Node %s: %s", peer_id, e)
        finally:
            self.logger.info("Connection with Node %s closed", peer_id)

    # ──────────────────────────────────────────
    # 3g. Broadcast — send a message to all peers
    # ──────────────────────────────────────────

    def broadcast(self, message_dict):
        """Encrypt and send a message dict to every connected peer."""
        for peer_id in list(self.peers.keys()):
            self._send_to_peer(peer_id, message_dict)

    # ──────────────────────────────────────────
    # 3h. Heartbeat loop
    # ──────────────────────────────────────────

    def heartbeat_loop(self):
        """
        Periodically ping all peers with a heartbeat message.
        If a peer has not responded within HEARTBEAT_TIMEOUT seconds,
        mark it as failed.  Also triggers failover logic.
        """
        while self.running:
            if not self.crashed:
                # Send heartbeat to every peer
                for peer_id in list(self.peers.keys()):
                    self._send_to_peer(peer_id, {"type": "heartbeat"})

                # Check for timed-out peers
                now = time.time()
                with self.lock:
                    for peer_id, last_ts in list(self.last_heartbeat.items()):
                        if now - last_ts > HEARTBEAT_TIMEOUT:
                            if self.peer_status.get(peer_id) != "failed":
                                self.peer_status[peer_id] = "failed"
                                self.logger.warning(
                                    "Node %s detected as FAILED (no heartbeat for %.1fs)",
                                    peer_id, now - last_ts,
                                )

                # Check failover conditions
                self._check_failover()

            time.sleep(HEARTBEAT_INTERVAL)

    # ──────────────────────────────────────────
    # 3i. Failover logic
    # ──────────────────────────────────────────

    def _check_failover(self):
        """
        If this is Node 2 and the current primary (Node 1) is marked as
        failed, promote this node to primary and begin generating sensor data.
        """
        with self.lock:
            primary_failed = self.peer_status.get(1) == "failed"

        if self.node_id == 2 and not self.is_primary and primary_failed:
            self.is_primary = True
            self.logger.info(
                "FAILOVER: Node %s is now the PRIMARY (Node 1 has failed)", self.node_id
            )
            # Start generating sensor data on this node
            threading.Thread(target=self.sensor_data_loop, daemon=True).start()

    # ──────────────────────────────────────────
    # 3j. Sensor data generation & replication
    # ──────────────────────────────────────────

    def sensor_data_loop(self):
        """
        Only runs on the primary node.  Every SENSOR_INTERVAL seconds,
        generate fake sensor readings, store them locally, and replicate
        to all live backup peers.
        """
        self.logger.info("Sensor data loop STARTED on Node %s (primary)", self.node_id)
        while self.running and self.is_primary and not self.crashed:
            # Generate random sensor data
            temperature_c = round(random.uniform(18.0, 30.0), 2)
            energy_kwh = round(random.uniform(0.5, 5.0), 2)
            timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

            reading = {
                "temperature_c": temperature_c,
                "energy_kwh": energy_kwh,
                "timestamp": timestamp,
                "source_node": self.node_id,
            }

            with self.lock:
                self.sensor_data = reading

            self.logger.info("Generated sensor data: %s", reading)

            # Replicate to every alive peer
            for peer_id in list(self.peers.keys()):
                with self.lock:
                    status = self.peer_status.get(peer_id, "alive")
                if status == "alive":
                    self._send_to_peer(peer_id, {"type": "replicate", "data": reading})
                    self.logger.info("Replicated sensor data to Node %s", peer_id)

            time.sleep(SENSOR_INTERVAL)

        self.logger.info("Sensor data loop STOPPED on Node %s", self.node_id)

    # ──────────────────────────────────────────
    # 3k. Crash simulation
    # ──────────────────────────────────────────

    def simulate_crash(self):
        """
        Simulate a node crash: stop responding to all peers, close
        outgoing connections, and stop generating sensor data.
        The server socket stays open but refuses to process messages.
        """
        self.logger.info("*** SIMULATING CRASH on Node %s ***", self.node_id)
        self.crashed = True
        self.is_primary = False

        # Close all peer sockets so peers detect the failure quickly
        with self.lock:
            for peer_id, conn in list(self.peers.items()):
                try:
                    conn.close()
                except Exception:
                    pass
            self.peers.clear()
            self.peer_fernet.clear()
            self.peer_public_keys.clear()

    # ──────────────────────────────────────────
    # 3l. Recovery and state synchronization
    # ──────────────────────────────────────────

    def recover(self):
        """
        Recover from a simulated crash:
          1. Clear the crashed flag
          2. Re-connect to all peers
          3. Request state synchronization from the current primary
        """
        self.logger.info("*** RECOVERING Node %s ***", self.node_id)
        self.crashed = False

        # Re-connect to all other nodes
        for nid, (host, port) in NODE_CONFIGS.items():
            if nid != self.node_id:
                self.logger.info("Re-connecting to Node %s ...", nid)
                self.connect_to_peer(host, port, nid)

        # Give connections a moment to establish
        time.sleep(2)

        # Request state from the current primary
        self._request_state_sync()

    def _request_state_sync(self):
        """
        Send a sync_request to every connected peer.  Whichever peer is
        currently primary will respond with the latest sensor data.
        """
        self.logger.info("Requesting state synchronization from peers ...")
        for peer_id in list(self.peers.keys()):
            self._send_to_peer(peer_id, {"type": "sync_request"})


# ──────────────────────────────────────────────
# Section 4: Main — wire up 3 nodes and demo
# ──────────────────────────────────────────────

if __name__ == "__main__":
    # ── Configure logging with timestamps ──
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  [%(name)s]  %(levelname)s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # ── Certificate files (must be pre-generated with OpenSSL) ──
    certfile = "node_cert.pem"
    keyfile = "node_key.pem"

    # ── Create the three nodes ──
    node1 = Node(node_id=1, host="127.0.0.1", port=10001, certfile=certfile, keyfile=keyfile)
    node2 = Node(node_id=2, host="127.0.0.1", port=10002, certfile=certfile, keyfile=keyfile)
    node3 = Node(node_id=3, host="127.0.0.1", port=10003, certfile=certfile, keyfile=keyfile)

    # ── Start each node's server in a daemon thread ──
    for node in (node1, node2, node3):
        threading.Thread(target=node.start_server, daemon=True).start()

    # Wait for all servers to be ready
    time.sleep(2)

    # ── Establish peer connections (full mesh) ──
    # Node 1 connects to Node 2 and Node 3
    node1.connect_to_peer("127.0.0.1", 10002, peer_id=2)
    node1.connect_to_peer("127.0.0.1", 10003, peer_id=3)
    time.sleep(1)

    # Node 2 connects to Node 3 (Node 2 already has a connection from Node 1)
    node2.connect_to_peer("127.0.0.1", 10003, peer_id=3)
    time.sleep(1)

    # ── Start heartbeat threads ──
    for node in (node1, node2, node3):
        threading.Thread(target=node.heartbeat_loop, daemon=True).start()

    # ── Start sensor data generation on the primary (Node 1) ──
    threading.Thread(target=node1.sensor_data_loop, daemon=True).start()

    # ── Demo scenario ──
    logging.info("System is running. Will simulate crash in 30 seconds ...")

    try:
        # Let the system run normally for 30 seconds
        time.sleep(30)

        # Simulate Node 1 crashing
        logging.info("=== TRIGGERING CRASH ON NODE 1 ===")
        node1.simulate_crash()

        # Wait 20 seconds for failover to happen and Node 2 to take over
        logging.info("Waiting 20 seconds for failover ...")
        time.sleep(20)

        # Recover Node 1
        logging.info("=== RECOVERING NODE 1 ===")
        node1.recover()

        # Let the recovered system run
        logging.info("System recovered. Running until Ctrl+C ...")
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        logging.info("Shutting down ...")
        for node in (node1, node2, node3):
            node.running = False
        time.sleep(2)
        logging.info("All nodes stopped.")
