import socket
import threading
from task1 import AES, pad_data, unpad_data, bytes_to_hex
from task2 import ECDH
import time
import sys
import random
class CryptosystemServer:
    def __init__(self, host='localhost', port=12345, key_size=128):
        self.host = host
        self.port = port
        self.key_size = key_size
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.shared_secret = None
        self.aes_key = None

    def start(self):
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(1)
        print(f"Server listening on {self.host}:{self.port}")

        while True:
            client_socket, addr = self.server_socket.accept()
            print(f"Connection from {addr}")
            threading.Thread(target=self.handle_client, args=(client_socket,)).start()

    def handle_client(self, client_socket):
        try:
          
            print("\nStarting ECDH key exchange...")
            
           
            ecdh = ECDH(self.key_size)
            print(f"Generated curve parameters: a={ecdh.a}, b={ecdh.b}, p={ecdh.p}")
            print(f"Base point G: {ecdh.G}")
            
           
            server_private, server_public = ecdh.generate_key_pair()
            print(f"Server public key: {server_public}")
            
           
            params_msg = f"{ecdh.a},{ecdh.b},{ecdh.p},{ecdh.G[0]},{ecdh.G[1]},{server_public[0]},{server_public[1]}"
            client_socket.send(params_msg.encode())
            
           
            client_public_msg = client_socket.recv(1024).decode()
            client_x, client_y = map(int, client_public_msg.split(','))
            client_public = (client_x, client_y)
            print(f"Received client public key: {client_public}")
            
            shared_secret = ecdh.compute_shared_secret(server_private, client_public)
            print(f"Shared secret: {shared_secret}")
            
            self.shared_secret = shared_secret
            self.aes_key = str(shared_secret)[:16].ljust(16, '0') 
            print(f"AES key derived from shared secret: {self.aes_key}")
            
            client_socket.send(b"READY")
            
            print("\nWaiting for encrypted message...")
            iv_and_ciphertext = client_socket.recv(1024)
            
            iv = iv_and_ciphertext[:16]
            ciphertext = iv_and_ciphertext[16:]
            
            print(f"Received IV: {bytes_to_hex(iv)}")
            print(f"Received ciphertext: {bytes_to_hex(ciphertext)}")
            
            decrypted_msg, _, _ = self.aes_cbc_decrypt(ciphertext, iv)
            print(f"\nDecrypted message: {decrypted_msg.decode()}")
            
        except Exception as e:
            print(f"Error handling client: {e}")
        finally:
            client_socket.close()

    def aes_cbc_decrypt(self, ciphertext, iv):
        aes = AES(self.aes_key)
        key_schedule_time = aes.key_expansion()
        
        blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
        
        decrypted_blocks = []
        prev_block = iv
        
        start_time = time.time()
        
        for block in blocks:
            decrypted_block = aes.decrypt_block(list(block))
            
            xor_block = bytes([decrypted_block[i] ^ prev_block[i] for i in range(16)])
            
            decrypted_blocks.extend(xor_block)
            prev_block = block
        
        decryption_time = (time.time() - start_time) * 1000
        
        unpadded_data = unpad_data(bytes(decrypted_blocks))
        
        return unpadded_data, key_schedule_time, decryption_time

class CryptosystemClient:
    def __init__(self, host='localhost', port=12345, key_size=128):
        self.host = host
        self.port = port
        self.key_size = key_size
        self.shared_secret = None
        self.aes_key = None

    def start(self, message):
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((self.host, self.port))
            print(f"Connected to server at {self.host}:{self.port}")
            
            print("\nStarting ECDH key exchange...")
            
            params_msg = client_socket.recv(1024).decode()
            a, b, p, gx, gy, server_x, server_y = map(int, params_msg.split(','))
            
            ecdh = ECDH(self.key_size)
            ecdh.a = a
            ecdh.b = b
            ecdh.p = p
            ecdh.G = (gx, gy)
            
            print(f"Received curve parameters: a={a}, b={b}, p={p}")
            print(f"Received base point G: {ecdh.G}")
            print(f"Received server public key: {(server_x, server_y)}")
            
            client_private, client_public = ecdh.generate_key_pair()
            print(f"Client public key: {client_public}")
            
            client_socket.send(f"{client_public[0]},{client_public[1]}".encode())
            
            server_public = (server_x, server_y)
            shared_secret = ecdh.compute_shared_secret(client_private, server_public)
            print(f"Shared secret: {shared_secret}")
            
            self.shared_secret = shared_secret
            self.aes_key = str(shared_secret)[:16].ljust(16, '0') 
            print(f"AES key derived from shared secret: {self.aes_key}")
            
            ready_msg = client_socket.recv(1024)
            if ready_msg != b"READY":
                raise ValueError("Did not receive READY signal from server")
            
            print("\nEncrypting and sending message...")
            iv, ciphertext, _, _ = self.aes_cbc_encrypt(message)
            
            client_socket.send(iv + ciphertext)
            print("Message sent successfully!")
            
        except Exception as e:
            print(f"Error in client: {e}")
        finally:
            client_socket.close()

    def aes_cbc_encrypt(self, plaintext):
        aes = AES(self.aes_key)
        key_schedule_time = aes.key_expansion()
        
        iv = bytes([random.randint(0, 255) for _ in range(16)])
        
        padded_plaintext = pad_data(plaintext.encode())
        
        blocks = [padded_plaintext[i:i+16] for i in range(0, len(padded_plaintext), 16)]
        
        ciphertext = b''
        prev_block = iv
        
        start_time = time.time()
        
        for block in blocks:
            xor_block = bytes([block[i] ^ prev_block[i] for i in range(16)])
            
            encrypted_block = bytes(aes.encrypt_block(list(xor_block)))
            
            ciphertext += encrypted_block
            prev_block = encrypted_block
        
        encryption_time = (time.time() - start_time) * 1000
        
        return iv, ciphertext, key_schedule_time, encryption_time

def main():
    import sys
    import time
    
    if len(sys.argv) < 2:
        print("Usage: python cryptosystem.py [server|client] [message]")
        return
    
    mode = sys.argv[1]
    
    if mode == "server":
        server = CryptosystemServer()
        print("Starting server...")
        server.start()
    elif mode == "client":
        if len(sys.argv) < 3:
            print("Please provide a message to send")
            return
        message = ' '.join(sys.argv[2:])
        client = CryptosystemClient()
        print(f"Starting client with message: {message}")
        client.start(message)
    else:
        print("Invalid mode. Use 'server' or 'client'")

if __name__ == "__main__":
    main()