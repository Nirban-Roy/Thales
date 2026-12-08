import os
import sys
from typing import List, Tuple

# AES Constants
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

INV_SBOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
]

RCON = [
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1B, 0x36,
    0x6C, 0xD8, 0xAB, 0x4D, 0x9A
]

# Helper functions
def bytes_to_matrix(text: bytes) -> List[List[int]]:
    """Converts a 16-byte array into a 4x4 matrix (state[row][column], filled column by column)."""
    return [[text[row + 4 * col] for col in range(4)] for row in range(4)]

def matrix_to_bytes(matrix: List[List[int]]) -> bytes:
    """Converts a 4x4 matrix back into a 16-byte array, column by column."""
    return bytes(matrix[row][col] for col in range(4) for row in range(4))

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Returns a new byte array with the elements xor'ed."""
    return bytes(x ^ y for x, y in zip(a, b))

def pad(data: bytes) -> bytes:
    """Pads the data to be a multiple of 16 bytes using PKCS#7 padding."""
    padding_len = 16 - (len(data) % 16)
    return data + bytes([padding_len] * padding_len)

def unpad(data: bytes) -> bytes:
    """Removes PKCS#7 padding."""
    padding_len = data[-1] if data else 0
    if not 1 <= padding_len <= 16 or data[-padding_len:] != bytes([padding_len] * padding_len):
        raise ValueError("Wrong key, IV or ciphertext (bad padding)")
    return data[:-padding_len]

def rot_word(word: List[int]) -> List[int]:
    """Rotates a word (4-byte array) left by one byte."""
    return word[1:] + word[:1]

def sub_word(word: List[int]) -> List[int]:
    """Applies the S-box to each byte in a word."""
    return [SBOX[b] for b in word]

def bytes_to_hex(b: bytes) -> str:
    """Converts bytes to hex string."""
    return ''.join(f'{x:02x}' for x in b)

# AES Core Functions
def add_round_key(state: List[List[int]], round_key: List[List[int]]) -> List[List[int]]:
    """XORs the state with the round key."""
    for i in range(4):
        for j in range(4):
            state[i][j] ^= round_key[j][i]
    return state

def sub_bytes(state: List[List[int]]) -> List[List[int]]:
    """Substitutes each byte in the state using the S-box."""
    for i in range(4):
        for j in range(4):
            state[i][j] = SBOX[state[i][j]]
    return state

def inv_sub_bytes(state: List[List[int]]) -> List[List[int]]:
    """Inverse substitutes each byte in the state using the inverse S-box."""
    for i in range(4):
        for j in range(4):
            state[i][j] = INV_SBOX[state[i][j]]
    return state

def shift_rows(state: List[List[int]]) -> List[List[int]]:
    """Shifts the rows of the state matrix."""
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]
    return state

def inv_shift_rows(state: List[List[int]]) -> List[List[int]]:
    """Inverse shifts the rows of the state matrix."""
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]
    return state

def mix_columns(state: List[List[int]]) -> List[List[int]]:
    """Mixes the columns of the state matrix."""
    for i in range(4):
        s0 = state[0][i]
        s1 = state[1][i]
        s2 = state[2][i]
        s3 = state[3][i]
        
        state[0][i] = (mul_by_02(s0) ^ mul_by_03(s1) ^ s2 ^ s3)
        state[1][i] = (s0 ^ mul_by_02(s1) ^ mul_by_03(s2) ^ s3)
        state[2][i] = (s0 ^ s1 ^ mul_by_02(s2) ^ mul_by_03(s3))
        state[3][i] = (mul_by_03(s0) ^ s1 ^ s2 ^ mul_by_02(s3))
    return state

def inv_mix_columns(state: List[List[int]]) -> List[List[int]]:
    """Inverse mixes the columns of the state matrix."""
    for i in range(4):
        s0 = state[0][i]
        s1 = state[1][i]
        s2 = state[2][i]
        s3 = state[3][i]
        
        state[0][i] = (mul_by_0e(s0) ^ mul_by_0b(s1) ^ mul_by_0d(s2) ^ mul_by_09(s3))
        state[1][i] = (mul_by_09(s0) ^ mul_by_0e(s1) ^ mul_by_0b(s2) ^ mul_by_0d(s3))
        state[2][i] = (mul_by_0d(s0) ^ mul_by_09(s1) ^ mul_by_0e(s2) ^ mul_by_0b(s3))
        state[3][i] = (mul_by_0b(s0) ^ mul_by_0d(s1) ^ mul_by_09(s2) ^ mul_by_0e(s3))
    return state

# Galois Field multiplication functions
def mul_by_02(num: int) -> int:
    """Multiplies by 2 in GF(2^8)."""
    if num < 0x80:
        res = (num << 1)
    else:
        res = (num << 1) ^ 0x1b
    return res % 0x100

def mul_by_03(num: int) -> int:
    """Multiplies by 3 in GF(2^8)."""
    return mul_by_02(num) ^ num

def mul_by_09(num: int) -> int:
    """Multiplies by 9 in GF(2^8)."""
    return mul_by_02(mul_by_02(mul_by_02(num))) ^ num

def mul_by_0b(num: int) -> int:
    """Multiplies by 11 in GF(2^8)."""
    return mul_by_02(mul_by_02(mul_by_02(num))) ^ mul_by_02(num) ^ num

def mul_by_0d(num: int) -> int:
    """Multiplies by 13 in GF(2^8)."""
    return mul_by_02(mul_by_02(mul_by_02(num))) ^ mul_by_02(mul_by_02(num)) ^ num

def mul_by_0e(num: int) -> int:
    """Multiplies by 14 in GF(2^8)."""
    return mul_by_02(mul_by_02(mul_by_02(num))) ^ mul_by_02(mul_by_02(num)) ^ mul_by_02(num)

# Key Expansion
def key_expansion(key: bytes, key_size: int) -> List[List[List[int]]]:
    """Expands the key into round keys."""
    nk = key_size // 4  # Number of 32-bit words in the key
    nr = nk + 6         # Number of rounds
    
    # Convert key to 4-byte words
    key_words = [list(key[i:i+4]) for i in range(0, len(key), 4)]
    
    # Generate the expanded key
    for i in range(nk, 4 * (nr + 1)):
        temp = key_words[i-1]
        if i % nk == 0:
            temp = xor_bytes(sub_word(rot_word(temp)), [RCON[i // nk - 1], 0, 0, 0])
        elif nk > 6 and i % nk == 4:
            temp = sub_word(temp)
        key_words.append(xor_bytes(key_words[i - nk], temp))
    
    # Group the key words into round keys
    round_keys = [key_words[i*4:(i+1)*4] for i in range(len(key_words) // 4)]
    return round_keys

# AES Encryption and Decryption
def aes_encrypt_block(plaintext: bytes, round_keys: List[List[List[int]]]) -> bytes:
    """Encrypts a single 16-byte block."""
    state = bytes_to_matrix(plaintext)
    nr = len(round_keys) - 1
    
    state = add_round_key(state, round_keys[0])
    
    for i in range(1, nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[i])
    
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[nr])
    
    return matrix_to_bytes(state)

def aes_decrypt_block(ciphertext: bytes, round_keys: List[List[List[int]]]) -> bytes:
    """Decrypts a single 16-byte block."""
    state = bytes_to_matrix(ciphertext)
    nr = len(round_keys) - 1
    
    state = add_round_key(state, round_keys[nr])
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    
    for i in range(nr - 1, 0, -1):
        state = add_round_key(state, round_keys[i])
        state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
    
    state = add_round_key(state, round_keys[0])
    return matrix_to_bytes(state)

# CBC Mode
def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes, key_size: int) -> bytes:
    """Encrypts plaintext using AES in CBC mode."""
    round_keys = key_expansion(key, key_size)
    padded = pad(plaintext)
    ciphertext = b''
    prev_block = iv
    
    for i in range(0, len(padded), 16):
        block = padded[i:i+16]
        xored = xor_bytes(block, prev_block)
        encrypted = aes_encrypt_block(xored, round_keys)
        ciphertext += encrypted
        prev_block = encrypted
    
    return ciphertext

def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes, key_size: int) -> bytes:
    """Decrypts ciphertext using AES in CBC mode."""
    round_keys = key_expansion(key, key_size)
    plaintext = b''
    prev_block = iv
    
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        decrypted = aes_decrypt_block(block, round_keys)
        plaintext += xor_bytes(decrypted, prev_block)
        prev_block = block
    
    return unpad(plaintext)

# Main Program
def main():
    print("Choose AES Key Size:")
    print("1. AES-128 (16 bytes)")
    print("2. AES-192 (24 bytes)")
    print("3. AES-256 (32 bytes)")
    
    choice = input("Enter choice (1/2/3): ")
    
    if choice == '1':
        key_size = 16
    elif choice == '2':
        key_size = 24
    elif choice == '3':
        key_size = 32
    else:
        print("Invalid choice!")
        sys.exit(1)
    
    # Generate random key and IV
    key = os.urandom(key_size)
    iv = os.urandom(16)
    
    print(f"[INFO] Generated Key (hex): {bytes_to_hex(key)}")
    print(f"[INFO] Generated IV  (hex): {bytes_to_hex(iv)}")
    
    message = input("Enter message to encrypt: ").encode('utf-8')
    
    # Encrypt
    ciphertext = aes_cbc_encrypt(message, key, iv, key_size)
    print(f"\n[ENCRYPTED] Ciphertext (hex): {bytes_to_hex(ciphertext)}")
    
    #Decrypt (for verification)
    decrypted = aes_cbc_decrypt(ciphertext, key, iv, key_size)
    print(f"[DECRYPTED] Plaintext: {decrypted.decode('utf-8')}")

if __name__ == "__main__":
    main()