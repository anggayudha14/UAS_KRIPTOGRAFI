# -*- coding: utf-8 -*-
"""
AES-128 implementation with step-by-step logging (educational simulation).
State represented as 4x4 matrix of bytes, column-major (standard AES convention).
"""

SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
INV_SBOX = [0]*256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]


def xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p & 0xFF


def bytes_to_state(b):
    """16 bytes -> 4x4 state matrix, column-major."""
    state = [[0]*4 for _ in range(4)]
    for c in range(4):
        for r in range(4):
            state[r][c] = b[c*4 + r]
    return state


def state_to_bytes(state):
    b = [0]*16
    for c in range(4):
        for r in range(4):
            b[c*4 + r] = state[r][c]
    return b


def state_hex(state):
    return [[f"{state[r][c]:02X}" for c in range(4)] for r in range(4)]


def sub_bytes(state, inv=False):
    box = INV_SBOX if inv else SBOX
    return [[box[state[r][c]] for c in range(4)] for r in range(4)]


def shift_rows(state, inv=False):
    new = [row[:] for row in state]
    for r in range(1, 4):
        if not inv:
            new[r] = state[r][r:] + state[r][:r]
        else:
            new[r] = state[r][-r:] + state[r][:-r]
    return new


def mix_columns(state, inv=False):
    new = [[0]*4 for _ in range(4)]
    if not inv:
        mat = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    else:
        mat = [[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        for r in range(4):
            new[r][c] = gmul(mat[r][0], col[0]) ^ gmul(mat[r][1], col[1]) ^ gmul(mat[r][2], col[2]) ^ gmul(mat[r][3], col[3])
    return new


def add_round_key(state, round_key_state):
    return [[state[r][c] ^ round_key_state[r][c] for c in range(4)] for r in range(4)]


def hex_to_bytes(h):
    h = h.strip().replace(" ", "")
    return [int(h[i:i+2], 16) for i in range(0, len(h), 2)]


def bytes_to_hex(b):
    return "".join(f"{x:02X}" for x in b)


def key_expansion(key_bytes):
    steps = []
    words = [key_bytes[4*i:4*i+4] for i in range(4)]
    for i in range(4, 44):
        temp = list(words[i-1])
        detail = ""
        if i % 4 == 0:
            rotated = temp[1:] + temp[:1]
            subbed = [SBOX[b] for b in rotated]
            rcon = [RCON[i//4 - 1], 0, 0, 0]
            temp = [subbed[j] ^ rcon[j] for j in range(4)]
            detail = f"RotWord({bytes_to_hex(words[i-1])})={bytes_to_hex(rotated)}, SubWord={bytes_to_hex(subbed)}, XOR Rcon={bytes_to_hex(rcon)}"
        new_word = [words[i-4][j] ^ temp[j] for j in range(4)]
        words.append(new_word)
        steps.append({"title": f"w{i} = w{i-4} XOR {'g(w'+str(i-1)+')' if i%4==0 else 'w'+str(i-1)}",
                      "detail": detail, "bits": bytes_to_hex(new_word)})
    round_keys = []
    for rnd in range(11):
        rk_words = words[rnd*4:rnd*4+4]
        rk_bytes = [b for w in rk_words for b in w]
        round_keys.append(bytes_to_state(rk_bytes))
    return round_keys, steps


def process(pt_bytes, key_bytes, mode="encrypt"):
    round_keys, key_steps = key_expansion(key_bytes)
    main_steps = []
    state = bytes_to_state(pt_bytes)

    if mode == "encrypt":
        state = add_round_key(state, round_keys[0])
        main_steps.append({"title": "Initial Round: AddRoundKey (K0)", "detail": "State awal di-XOR dengan round key ke-0.",
                           "matrix": state_hex(state)})
        for rnd in range(1, 10):
            state = sub_bytes(state)
            main_steps.append({"title": f"Ronde {rnd}: SubBytes", "detail": "Substitusi tiap byte menggunakan S-Box AES.", "matrix": state_hex(state)})
            state = shift_rows(state)
            main_steps.append({"title": f"Ronde {rnd}: ShiftRows", "detail": "Baris ke-r digeser kiri sebanyak r posisi.", "matrix": state_hex(state)})
            state = mix_columns(state)
            main_steps.append({"title": f"Ronde {rnd}: MixColumns", "detail": "Setiap kolom dikalikan matriks tetap di GF(2^8).", "matrix": state_hex(state)})
            state = add_round_key(state, round_keys[rnd])
            main_steps.append({"title": f"Ronde {rnd}: AddRoundKey (K{rnd})", "detail": f"State di-XOR dengan round key ke-{rnd}.", "matrix": state_hex(state)})
        state = sub_bytes(state)
        main_steps.append({"title": "Ronde 10: SubBytes", "detail": "Substitusi byte ronde terakhir.", "matrix": state_hex(state)})
        state = shift_rows(state)
        main_steps.append({"title": "Ronde 10: ShiftRows", "detail": "Pergeseran baris ronde terakhir.", "matrix": state_hex(state)})
        state = add_round_key(state, round_keys[10])
        main_steps.append({"title": "Ronde 10: AddRoundKey (K10)", "detail": "Ronde terakhir TANPA MixColumns.", "matrix": state_hex(state)})
    else:
        state = add_round_key(state, round_keys[10])
        main_steps.append({"title": "Initial Round: AddRoundKey (K10)", "detail": "State cipher di-XOR dengan round key terakhir.", "matrix": state_hex(state)})
        for rnd in range(9, 0, -1):
            state = shift_rows(state, inv=True)
            main_steps.append({"title": f"Ronde {10-rnd}: InvShiftRows", "detail": "Baris ke-r digeser kanan sebanyak r posisi.", "matrix": state_hex(state)})
            state = sub_bytes(state, inv=True)
            main_steps.append({"title": f"Ronde {10-rnd}: InvSubBytes", "detail": "Substitusi menggunakan invers S-Box.", "matrix": state_hex(state)})
            state = add_round_key(state, round_keys[rnd])
            main_steps.append({"title": f"Ronde {10-rnd}: AddRoundKey (K{rnd})", "detail": f"State di-XOR dengan round key ke-{rnd}.", "matrix": state_hex(state)})
            state = mix_columns(state, inv=True)
            main_steps.append({"title": f"Ronde {10-rnd}: InvMixColumns", "detail": "Invers MixColumns di GF(2^8).", "matrix": state_hex(state)})
        state = shift_rows(state, inv=True)
        main_steps.append({"title": "Ronde 10: InvShiftRows", "detail": "Pergeseran baris terakhir (invers).", "matrix": state_hex(state)})
        state = sub_bytes(state, inv=True)
        main_steps.append({"title": "Ronde 10: InvSubBytes", "detail": "Substitusi byte terakhir (invers).", "matrix": state_hex(state)})
        state = add_round_key(state, round_keys[0])
        main_steps.append({"title": "Ronde 10: AddRoundKey (K0)", "detail": "Ronde terakhir TANPA InvMixColumns.", "matrix": state_hex(state)})

    result_bytes = state_to_bytes(state)
    return {
        "mode": mode,
        "input_text": bytes_to_hex(pt_bytes),
        "input_key": bytes_to_hex(key_bytes),
        "key_steps": key_steps,
        "main_steps": main_steps,
        "result": bytes_to_hex(result_bytes),
    }


def run(plaintext_hex, key_hex, mode):
    pt = hex_to_bytes(plaintext_hex)
    key = hex_to_bytes(key_hex)
    if len(pt) != 16:
        raise ValueError("Plaintext/ciphertext harus 128-bit (32 digit hex).")
    if len(key) != 16:
        raise ValueError("Key harus 128-bit (32 digit hex).")
    return process(pt, key, mode)
