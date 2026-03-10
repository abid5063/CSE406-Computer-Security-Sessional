import os
import time
from BitVector import *

class AES:
    sbox = (
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
    )


    inv_sbox = (
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
        0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
        0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
        0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
        0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
        0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
        0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
        0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
        0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
        0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
        0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
        0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
        0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
        0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
        0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D
    )

    Rcon = (
        0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
        0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
        0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A,
        0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91, 0x39,
    )

    def __init__(self, key):
        self.key = key
        self.key_schedule = []
        self.n_rounds = 10
        self.block_size = 16  

    def key_expansion(self):
        start_time = time.time()
        
        key_bytes = [ord(c) for c in self.key]
        key_size = len(key_bytes)
        
        if key_size == 16:
            self.n_rounds = 10
        elif key_size == 24:
            self.n_rounds = 12
        elif key_size == 32:
            self.n_rounds = 14
        else:
            raise ValueError("Key size must be 16, 24, or 32 bytes")
        
        key_schedule = [key_bytes[i] for i in range(len(key_bytes))]
        
        n_key_words = key_size // 4
        
        total_words = 4 * (self.n_rounds + 1)
        
        for i in range(n_key_words, total_words):
            temp = key_schedule[(i-1)*4 : i*4]
            
            if i % n_key_words == 0:
                temp = temp[1:] + temp[:1]
                
                temp = [self.sbox[b] for b in temp]
                
                temp[0] ^= self.Rcon[i // n_key_words]
            elif n_key_words > 6 and i % n_key_words == 4:
                temp = [self.sbox[b] for b in temp]
            
            new_word = [key_schedule[(i-n_key_words)*4 + j] ^ temp[j] for j in range(4)]
            key_schedule.extend(new_word)
        
        self.key_schedule = key_schedule
        
        end_time = time.time()
        return (end_time - start_time) * 1000  

    def get_round_key(self, round_num):
        start = round_num * 16
        return self.key_schedule[start:start+16]

    def sub_bytes(self, state, inverse=False):
        box = self.inv_sbox if inverse else self.sbox
        for i in range(len(state)):
            state[i] = box[state[i]]
        return state

    def shift_rows(self, state, inverse=False):
        shifted = [0] * 16
        
        shifted[0] = state[0]
        shifted[4] = state[4]
        shifted[8] = state[8]
        shifted[12] = state[12]
        
        if not inverse:
            shifted[1] = state[5]
            shifted[5] = state[9]
            shifted[9] = state[13]
            shifted[13] = state[1]
            
            shifted[2] = state[10]
            shifted[6] = state[14]
            shifted[10] = state[2]
            shifted[14] = state[6]
            
            shifted[3] = state[15]
            shifted[7] = state[3]
            shifted[11] = state[7]
            shifted[15] = state[11]
        else:
            shifted[1] = state[13]
            shifted[5] = state[1]
            shifted[9] = state[5]
            shifted[13] = state[9]
            
            shifted[2] = state[10]
            shifted[6] = state[14]
            shifted[10] = state[2]
            shifted[14] = state[6]
            
            shifted[3] = state[7]
            shifted[7] = state[11]
            shifted[11] = state[15]
            shifted[15] = state[3]
        
        return shifted

    def mix_columns(self, state, inverse=False):
        new_state = [0] * 16
        
        for i in range(4):
            col = state[i*4:i*4+4]
            
            if not inverse:
                new_state[i*4] = self.galois_mult(col[0], 2) ^ self.galois_mult(col[1], 3) ^ col[2] ^ col[3]
                new_state[i*4+1] = col[0] ^ self.galois_mult(col[1], 2) ^ self.galois_mult(col[2], 3) ^ col[3]
                new_state[i*4+2] = col[0] ^ col[1] ^ self.galois_mult(col[2], 2) ^ self.galois_mult(col[3], 3)
                new_state[i*4+3] = self.galois_mult(col[0], 3) ^ col[1] ^ col[2] ^ self.galois_mult(col[3], 2)
            else:
                new_state[i*4] = self.galois_mult(col[0], 0x0e) ^ self.galois_mult(col[1], 0x0b) ^ self.galois_mult(col[2], 0x0d) ^ self.galois_mult(col[3], 0x09)
                new_state[i*4+1] = self.galois_mult(col[0], 0x09) ^ self.galois_mult(col[1], 0x0e) ^ self.galois_mult(col[2], 0x0b) ^ self.galois_mult(col[3], 0x0d)
                new_state[i*4+2] = self.galois_mult(col[0], 0x0d) ^ self.galois_mult(col[1], 0x09) ^ self.galois_mult(col[2], 0x0e) ^ self.galois_mult(col[3], 0x0b)
                new_state[i*4+3] = self.galois_mult(col[0], 0x0b) ^ self.galois_mult(col[1], 0x0d) ^ self.galois_mult(col[2], 0x09) ^ self.galois_mult(col[3], 0x0e)
        
        return new_state

    def galois_mult(self, a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi_bit_set = a & 0x80
            a <<= 1
            if hi_bit_set:
                a ^= 0x1b  
            b >>= 1
        return p % 256

    def add_round_key(self, state, round_key):
        return [state[i] ^ round_key[i] for i in range(len(state))]

    def encrypt_block(self, plaintext, verbose=False, round_prefix=""):
        state = plaintext.copy()
        
        if verbose:
            print(f"\n{round_prefix}Initial State:")
            self.print_state(state)
        
        round_key = self.get_round_key(0)
        if verbose:
            print(f"{round_prefix}Round 0 Key:")
            self.print_state(round_key)
        state = self.add_round_key(state, round_key)
        if verbose:
            print(f"{round_prefix}After AddRoundKey:")
            self.print_state(state)
        
        for round_num in range(1, self.n_rounds):
            if verbose:
                print(f"\n{round_prefix}Round {round_num}:")
            
            state = self.sub_bytes(state)
            if verbose:
                print(f"{round_prefix}After SubBytes:")
                self.print_state(state)
            
            state = self.shift_rows(state)
            if verbose:
                print(f"{round_prefix}After ShiftRows:")
                self.print_state(state)
            
            state = self.mix_columns(state)
            if verbose:
                print(f"{round_prefix}After MixColumns:")
                self.print_state(state)
            
            round_key = self.get_round_key(round_num)
            if verbose:
                print(f"{round_prefix}Round {round_num} Key:")
                self.print_state(round_key)
            
            state = self.add_round_key(state, round_key)
            if verbose:
                print(f"{round_prefix}After AddRoundKey:")
                self.print_state(state)
        
        if verbose:
            print(f"\n{round_prefix}Final Round:")
        
        state = self.sub_bytes(state)
        if verbose:
            print(f"{round_prefix}After SubBytes:")
            self.print_state(state)
        
        state = self.shift_rows(state)
        if verbose:
            print(f"{round_prefix}After ShiftRows:")
            self.print_state(state)
        
        round_key = self.get_round_key(self.n_rounds)
        if verbose:
            print(f"{round_prefix}Round {self.n_rounds} Key:")
            self.print_state(round_key)
        
        state = self.add_round_key(state, round_key)
        if verbose:
            print(f"{round_prefix}Final State:")
            self.print_state(state)
        
        return state

    def decrypt_block(self, ciphertext, verbose=False, round_prefix=""):
        state = ciphertext.copy()
        
        if verbose:
            print(f"\n{round_prefix}Initial State (Ciphertext):")
            self.print_state(state)
        
        round_key = self.get_round_key(self.n_rounds)
        if verbose:
            print(f"{round_prefix}Round {self.n_rounds} Key:")
            self.print_state(round_key)
        state = self.add_round_key(state, round_key)
        if verbose:
            print(f"{round_prefix}After AddRoundKey:")
            self.print_state(state)
        
        for round_num in range(self.n_rounds-1, 0, -1):
            if verbose:
                print(f"\n{round_prefix}Round {round_num}:")
            
            state = self.shift_rows(state, inverse=True)
            if verbose:
                print(f"{round_prefix}After InvShiftRows:")
                self.print_state(state)
            
            state = self.sub_bytes(state, inverse=True)
            if verbose:
                print(f"{round_prefix}After InvSubBytes:")
                self.print_state(state)
            
            round_key = self.get_round_key(round_num)
            if verbose:
                print(f"{round_prefix}Round {round_num} Key:")
                self.print_state(round_key)
            
            state = self.add_round_key(state, round_key)
            if verbose:
                print(f"{round_prefix}After AddRoundKey:")
                self.print_state(state)
            
            state = self.mix_columns(state, inverse=True)
            if verbose:
                print(f"{round_prefix}After InvMixColumns:")
                self.print_state(state)
        
        if verbose:
            print(f"\n{round_prefix}Final Round:")
        
        state = self.shift_rows(state, inverse=True)
        if verbose:
            print(f"{round_prefix}After InvShiftRows:")
            self.print_state(state)
        
        state = self.sub_bytes(state, inverse=True)
        if verbose:
            print(f"{round_prefix}After InvSubBytes:")
            self.print_state(state)
        
        round_key = self.get_round_key(0)
        if verbose:
            print(f"{round_prefix}Round 0 Key:")
            self.print_state(round_key)
        
        state = self.add_round_key(state, round_key)
        if verbose:
            print(f"{round_prefix}Final State (Plaintext):")
            self.print_state(state)
        
        return state

    def print_state(self, state, label=""):
        """Helper method to print state matrix in hex"""
        if label:
            print(label)
        for i in range(4):
            print(' '.join(f'{state[i*4 + j]:02X}' for j in range(4)))
        print()

    def print_round_keys(self):
        """Print all round keys in hex format"""
        print("\nAll Round Keys:")
        for i in range(self.n_rounds + 1):
            round_key = self.get_round_key(i)
            print(f"Round {i:2d}: {' '.join(f'{b:02X}' for b in round_key)}")

def pad_data(data):
    pad_len = 16 - (len(data) % 16)
    padding = bytes([pad_len] * pad_len)
    return data + padding

def unpad_data(data):
    pad_len = data[-1]
    return data[:-pad_len]

def bytes_to_hex(byte_list):
    return ' '.join(f'{b:02x}' for b in byte_list)

def hex_to_bytes(hex_str):
    return bytes.fromhex(hex_str.replace(' ', ''))

def aes_ecb_encrypt(plaintext, key, verbose=False):
    aes = AES(key)
    
    key_schedule_time = aes.key_expansion()
    
    if verbose:
        aes.print_round_keys()
    
    padded_plaintext = pad_data(plaintext.encode())
    
    blocks = [padded_plaintext[i:i+16] for i in range(0, len(padded_plaintext), 16)]
    
    ciphertext = []
    
    start_time = time.time()
    
    for i, block in enumerate(blocks):
        if verbose:
            print(f"\n\n=== Processing Block {i+1}/{len(blocks)} ===")
        
        block_bytes = list(block)
        if verbose:
            print("Plaintext Block:")
            aes.print_state(block_bytes)
        
        encrypted_block = aes.encrypt_block(block_bytes, verbose, f"Block {i+1} - ")
        ciphertext.extend(encrypted_block)
        
        if verbose:
            print(f"\nBlock {i+1} Final Ciphertext:")
            aes.print_state(encrypted_block)
    
    encryption_time = (time.time() - start_time) * 1000
    
    return ciphertext, key_schedule_time, encryption_time

def aes_ecb_decrypt(ciphertext, key, verbose=False):
    aes = AES(key)
    
    key_schedule_time = aes.key_expansion()
    
    blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
    
    decrypted_blocks = []
    
    start_time = time.time()
    
    for i, block in enumerate(blocks):
        if verbose:
            print(f"\n\n=== Processing Block {i+1}/{len(blocks)} ===")
            print("Ciphertext Block:")
            aes.print_state(block)
        
        decrypted_block = aes.decrypt_block(block, verbose, f"Block {i+1} - ")
        decrypted_blocks.extend(decrypted_block)
        
        if verbose:
            print(f"\nBlock {i+1} Decrypted Plaintext:")
            aes.print_state(decrypted_block)
    
    decryption_time = (time.time() - start_time) * 1000
    
    unpadded_data = unpad_data(bytes(decrypted_blocks))
    
    return unpadded_data, key_schedule_time, decryption_time

def aes_cbc_encrypt(plaintext, key, verbose=False):
    aes = AES(key)
    
    key_schedule_time = aes.key_expansion()
    
    if verbose:
        aes.print_round_keys()
    
    iv = [os.urandom(1)[0] for _ in range(16)]
    
    padded_plaintext = pad_data(plaintext.encode())
    
    blocks = [padded_plaintext[i:i+16] for i in range(0, len(padded_plaintext), 16)]
    
    ciphertext = iv.copy()
    prev_block = iv
    
    start_time = time.time()
    
    for i, block in enumerate(blocks):
        if verbose:
            print(f"\n\n=== Processing Block {i+1}/{len(blocks)} ===")
            print("Plaintext Block:")
            aes.print_state(list(block))
            print("IV/Previous Ciphertext Block:")
            aes.print_state(prev_block)
        
        xor_block = [block[i] ^ prev_block[i] for i in range(16)]
        if verbose:
            print("\nAfter XOR with IV/Previous Block:")
            aes.print_state(xor_block)
        
        encrypted_block = aes.encrypt_block(xor_block, verbose, f"Block {i+1} - ")
        if verbose:
            print(f"\nBlock {i+1} Final Ciphertext:")
            aes.print_state(encrypted_block)
        
        ciphertext.extend(encrypted_block)
        prev_block = encrypted_block
    
    encryption_time = (time.time() - start_time) * 1000
    
    return ciphertext, key_schedule_time, encryption_time

def aes_cbc_decrypt(ciphertext, key, verbose=False):
    aes = AES(key)
    
    key_schedule_time = aes.key_expansion()
    
    iv = ciphertext[:16]
    ciphertext_blocks = ciphertext[16:]
    
    blocks = [ciphertext_blocks[i:i+16] for i in range(0, len(ciphertext_blocks), 16)]
    
    decrypted_blocks = []
    prev_block = iv
    
    start_time = time.time()
    
    for i, block in enumerate(blocks):
        if verbose:
            print(f"\n\n=== Processing Block {i+1}/{len(blocks)} ===")
            print("Ciphertext Block:")
            aes.print_state(block)
        
        decrypted_block = aes.decrypt_block(block, verbose, f"Block {i+1} - ")
        if verbose:
            print("\nAfter Decryption:")
            aes.print_state(decrypted_block)
            print("IV/Previous Ciphertext Block:")
            aes.print_state(prev_block)
        
        xor_block = [decrypted_block[i] ^ prev_block[i] for i in range(16)]
        if verbose:
            print("\nAfter XOR with IV/Previous Block:")
            aes.print_state(xor_block)
        
        decrypted_blocks.extend(xor_block)
        prev_block = block
    
    decryption_time = (time.time() - start_time) * 1000
    
    unpadded_data = unpad_data(bytes(decrypted_blocks))
    
    return unpadded_data, key_schedule_time, decryption_time

def get_user_input():
    print("AES Encryption/Decryption System")
    print("--------------------------------")
    
    while True:
        key = input("Enter the encryption key (16, 24, or 32 characters): ")
        if len(key) in [16, 24, 32]:
            break
        print("Error: Key must be exactly 16, 24, or 32 characters long.")
    
    plaintext = input("Enter the plaintext to encrypt: ")
    
    while True:
        mode="CBC"
        if mode in ["ECB", "CBC"]:
            break
        print("Error: Please enter either ECB or CBC")
    
    verbose = input("Show detailed encryption steps? (y/n): ").lower() == 'y'
    
    return key, plaintext, mode, verbose

def main():
    key, plaintext, mode, verbose = get_user_input()
    
    print("\nKey:")
    print(f"In ASCII: {key}")
    print(f"In HEX: {bytes_to_hex(key.encode())}")
    print()
    
    print("Plain Text:")
    print(f"In ASCII: {plaintext}")
    print(f"In HEX: {bytes_to_hex(plaintext.encode())}")
    
    padded_plaintext = pad_data(plaintext.encode())
    print(f"\nIn ASCII (After Padding): {padded_plaintext.decode('latin-1')}")
    print(f"In HEX (After Padding): {bytes_to_hex(padded_plaintext)}")
    
    print("\nStarting encryption process...")
    if mode == "ECB":
        ciphertext, key_schedule_time, encryption_time = aes_ecb_encrypt(plaintext, key, verbose)
    else:  
        ciphertext, key_schedule_time, encryption_time = aes_cbc_encrypt(plaintext, key, verbose)
    
    print("\nFinal Ciphered Text:")
    print(f"In HEX: {bytes_to_hex(ciphertext)}")
    print(f"In ASCII: {bytes(ciphertext).decode('latin-1', errors='replace')}")
    
    print("\nStarting decryption process...")
    if mode == "ECB":
        decrypted_text, _, decryption_time = aes_ecb_decrypt(ciphertext, key, verbose)
    else:  
        decrypted_text, _, decryption_time = aes_cbc_decrypt(ciphertext, key, verbose)
    
    print("\nDeciphered Text:")
    print("Before Unpadding:")
    print(f"In HEX: {bytes_to_hex(decrypted_text)}")
    print(f"In ASCII: {decrypted_text.decode('latin-1', errors='replace')}")
    print("\nAfter Unpadding:")
    print(f"In ASCII: {decrypted_text.decode('latin-1', errors='replace')}")
    print(f"In HEX: {bytes_to_hex(decrypted_text)}")
    
    print("\nExecution Time Details:")
    print(f"Key Schedule Time: {key_schedule_time:.6f} ms")
    print(f"Encryption Time: {encryption_time:.6f} ms")
    print(f"Decryption Time: {decryption_time:.6f} ms")

if __name__ == "__main__":
    main()