"""
  EGEN5202 - Project Starting Code
  @author Dr.Rami Sabouni - Systems and Computer Engineering
  EGEN5202 - Winter 2026
"""

import socket
import threading
import ssl
from cryptography.fernet import Fernet

# Function to create an SSL context for secure communication between nodes
# SSL ensures that communication between nodes is encrypted and secure


def create_ssl_context(certfile, keyfile):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    # Load the certificate and private key for the node
    context.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return context

# Node class representing each node in the distributed system
# Each node can act as both a server and a client


class Node:
    def __init__(self, node_id, host, port, certfile, keyfile):
        self.node_id = node_id  # Unique identifier for each node
        self.host = host  # Host address (usually 127.0.0.1 for local testing)
        self.port = port  # Port number where the node will listen for connections
        self.certfile = certfile  # SSL certificate file for secure communication
        self.keyfile = keyfile  # Private key file for secure communication
        self.ssl_context = create_ssl_context(
            self.certfile, self.keyfile)  # SSL context for the node
        self.peers = {}  # Dictionary to store peer connections
        # Symmetric encryption for secure data exchange
        self.cipher_suite = Fernet(Fernet.generate_key())

    # Function to start the node server to accept incoming connections from peers
    def start_server(self):
        bindsocket = socket.socket()  # Create a regular TCP socket
        # Bind the socket to the host and port
        bindsocket.bind((self.host, self.port))
        # Listen for incoming connections (max 5 connections in the queue)
        bindsocket.listen(5)
        print(f"Node {self.node_id} listening on {self.host}:{self.port}")

        # Accept incoming connections in an infinite loop
        while True:
            newsocket, fromaddr = bindsocket.accept()  # Accept a new connection
            # Wrap the socket with SSL for secure communication
            conn = self.ssl_context.wrap_socket(newsocket, server_side=True)
            # Start a new thread to handle communication with the connected peer
            threading.Thread(target=self.handle_client,
                             args=(conn, fromaddr)).start()

    # Function to handle communication with a connected peer (client)
    def handle_client(self, conn, addr):
        print(f"Node {self.node_id} accepted connection from {addr}")
        try:
            while True:
                # Receive data from the peer (up to 4096 bytes)
                data = conn.recv(4096)
                if data:
                    # Decrypt received data using the cipher suite
                    decrypted_data = self.cipher_suite.decrypt(data)
                    print(
                        f"Node {self.node_id} received: {decrypted_data.decode()}")
                    # Acknowledge receipt by sending a confirmation message (encrypted)
                    ack_message = f"ACK from Node {self.node_id}".encode()
                    encrypted_ack = self.cipher_suite.encrypt(ack_message)
                    # Send the acknowledgment back to the peer
                    conn.send(encrypted_ack)
                else:
                    break  # If no data is received, exit the loop
        except Exception as e:
            print(f"Error: {e}")
        finally:
            conn.shutdown(socket.SHUT_RDWR)  # Close the connection gracefully
            conn.close()

    # Function to connect to a peer node
    def connect_to_peer(self, peer_host, peer_port):
        sock = socket.socket()  # Create a socket for the connection
        # Wrap the socket with SSL for secure communication
        conn = self.ssl_context.wrap_socket(sock)
        # Connect to the peer at the specified host and port
        conn.connect((peer_host, peer_port))
        print(
            f"Node {self.node_id} connected to peer at {peer_host}:{peer_port}")
        # Store the connection in the peers dictionary
        self.peers[(peer_host, peer_port)] = conn

        # Send an initial message to the peer (encrypted)
        message = f"Hello from Node {self.node_id}".encode()
        encrypted_message = self.cipher_suite.encrypt(message)
        conn.send(encrypted_message)  # Send the encrypted message to the peer

    # Function to broadcast a message to all connected peers
    def broadcast(self, message):
        # Encrypt the message before sending to peers
        encrypted_message = self.cipher_suite.encrypt(message.encode())
        # Send the encrypted message to all connected peers
        for conn in self.peers.values():
            conn.send(encrypted_message)


# Example usage
if __name__ == "__main__":
    # Node certificates (students should generate their own certificates using OpenSSL)
    certfile = "node_cert.pem"  # SSL certificate file
    keyfile = "node_key.pem"  # SSL private key file

    # Start Node 1
    # Node 1 will listen for connections on 127.0.0.1:10001
    node1 = Node(node_id=1, host='127.0.0.1', port=10001,
                 certfile=certfile, keyfile=keyfile)
    # Start the server in a new thread so that Node 1 can both accept connections and initiate connections
    threading.Thread(target=node1.start_server).start()

    # Start Node 2
    # Node 2 will listen for connections on 127.0.0.1:10002
    node2 = Node(node_id=2, host='127.0.0.1', port=10002,
                 certfile=certfile, keyfile=keyfile)
    threading.Thread(target=node2.start_server).start()

    # Connect Node 1 to Node 2 after a short delay
    import time
    time.sleep(2)  # Wait 2 seconds to ensure both nodes are ready
    node1.connect_to_peer('127.0.0.1', 10002)  # Node 1 connects to Node 2

    # Node 1 broadcasts a message to Node 2
    node1.broadcast("This is a broadcast message from Node 1")
