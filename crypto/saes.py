# -*- coding: utf-8 -*-
"""
Simplified AES (S-AES) implementation with step-by-step logging.
16-bit block, 2x2 nibble state, GF(2^4) arithmetic with modulus x^4+x+1 (0b10011).
"""

SBOX = {
    0x0:0x9, 0x1:0x4, 0x2:0xA, 0x3:0xB, 0x4:0xD, 0x5:0x1, 0x6:0x8, 0x7:0x5,
    0x8:0x6, 0x9:0x2, 0xA:0x0, 0xB:0x3, 0xC:0xC, 0xD:0xE, 0xE:0xF, 0xF:0x7,
}
INV_SBOX = {v: k for k, v in SBOX.items()}

RCON1 = 0x80  # 1000 0000
RCON2 = 0x30  # 0011 0000


def gmul4(a, b):
    """Multiply two 4-bit numbers in GF(2^4) mod x^4+x+1 (0b10011)."""
    p = 0
    for _ in range(4):
        if b & 1:
            p ^= a
        carry = a & 0x8
        a = (a << 1) & 0xF
        if carry:
            a ^= 0x3  # x^4 = x+1 -> reduce: 0b10011 & 0xF pattern -> 0011
        b >>= 1
    return p & 0xF


def nib_to_str(n):
    return format(n, "04b")


def byte_to_str(b):
    return format(b, "08b")


def bits_to_int(s):
    return int(s, 2)


def hex_to_nibbles(s, count):
    s = s.strip()
    if all(c in "01" for c in s) and len(s) == count * 4:
        return [int(s[i*4:(i+1)*4], 2) for i in range(count)]
    hexs = s.replace("0x", "")
    if len(hexs) == count:
        return [int(c, 16) for c in hexs]
    raise ValueError(f"Input harus {count*4}-bit biner atau {count} digit hex.")


def nibbles_to_hex(nibs):
    return "".join(f"{n:X}" for n in nibs)


def nibbles_to_bin(nibs):
    return "".join(nib_to_str(n) for n in nibs)


def nibs_to_state(nibs):
    """4 nibbles [n0,n1,n2,n3] -> state [[n0,n2],[n1,n3]]"""
    return [[nibs[0], nibs[2]], [nibs[1], nibs[3]]]


def state_to_nibs(state):
    return [state[0][0], state[1][0], state[0][1], state[1][1]]


def state_hex(state):
    return [[f"{state[r][c]:X}" for c in range(2)] for r in range(2)]


def key_expansion(key_nibs):
    steps = []
    w = [None]*6
    w[0] = (key_nibs[0] << 4) | key_nibs[1]
    w[1] = (key_nibs[2] << 4) | key_nibs[3]
    steps.append({"title": "w0, w1", "detail": "w0 dan w1 diambil langsung dari key 16-bit.",
                  "bits": f"w0={byte_to_str(w[0])}  w1={byte_to_str(w[1])}"})

    def g(word, rcon, rcon_label):
        rot = ((word & 0x0F) << 4) | ((word & 0xF0) >> 4)
        n1, n0 = (rot >> 4) & 0xF, rot & 0xF
        sub = (SBOX[n1] << 4) | SBOX[n0]
        out = sub ^ rcon
        return out, rot, sub

    g1, rot1, sub1 = g(w[1], RCON1, "RCON1")
    w[2] = w[0] ^ g1
    steps.append({"title": "g(w1) untuk w2", "detail": f"RotNib(w1)={byte_to_str(rot1)}, SubNib={byte_to_str(sub1)}, XOR RCON1({byte_to_str(RCON1)})={byte_to_str(g1)}",
                  "bits": f"w2 = w0 XOR g(w1) = {byte_to_str(w[2])}"})

    w[3] = w[2] ^ w[1]
    steps.append({"title": "w3 = w2 XOR w1", "detail": "", "bits": byte_to_str(w[3])})

    g2, rot2, sub2 = g(w[3], RCON2, "RCON2")
    w[4] = w[2] ^ g2
    steps.append({"title": "g(w3) untuk w4", "detail": f"RotNib(w3)={byte_to_str(rot2)}, SubNib={byte_to_str(sub2)}, XOR RCON2({byte_to_str(RCON2)})={byte_to_str(g2)}",
                  "bits": f"w4 = w2 XOR g(w3) = {byte_to_str(w[4])}"})

    w[5] = w[4] ^ w[3]
    steps.append({"title": "w5 = w4 XOR w3", "detail": "", "bits": byte_to_str(w[5])})

    def word_to_nibs(word):
        return [(word >> 4) & 0xF, word & 0xF]

    k0 = word_to_nibs(w[0]) + word_to_nibs(w[1])
    k1 = word_to_nibs(w[2]) + word_to_nibs(w[3])
    k2 = word_to_nibs(w[4]) + word_to_nibs(w[5])
    return nibs_to_state(k0), nibs_to_state(k1), nibs_to_state(k2), steps


def add_round_key(state, key_state):
    return [[state[r][c] ^ key_state[r][c] for c in range(2)] for r in range(2)]


def nibble_sub(state, inv=False):
    box = INV_SBOX if inv else SBOX
    return [[box[state[r][c]] for c in range(2)] for r in range(2)]


def shift_rows(state):
    # swap the two entries of row 1
    return [[state[0][0], state[0][1]], [state[1][1], state[1][0]]]


def mix_columns(state, inv=False):
    if not inv:
        mat = [[1, 4], [4, 1]]
    else:
        mat = [[9, 2], [2, 9]]
    new = [[0, 0], [0, 0]]
    for c in range(2):
        col = [state[0][c], state[1][c]]
        new[0][c] = gmul4(mat[0][0], col[0]) ^ gmul4(mat[0][1], col[1])
        new[1][c] = gmul4(mat[1][0], col[0]) ^ gmul4(mat[1][1], col[1])
    return new


def process(pt_nibs, key_nibs, mode="encrypt"):
    k0, k1, k2, key_steps = key_expansion(key_nibs)
    main_steps = []
    state = nibs_to_state(pt_nibs)

    if mode == "encrypt":
        state = add_round_key(state, k0)
        main_steps.append({"title": "Initial Round: AddRoundKey (K0)", "detail": "State awal di-XOR dengan K0.", "matrix": state_hex(state)})

        state = nibble_sub(state)
        main_steps.append({"title": "Ronde 1: Nibble Substitution", "detail": "Substitusi tiap nibble menggunakan S-Box S-AES.", "matrix": state_hex(state)})
        state = shift_rows(state)
        main_steps.append({"title": "Ronde 1: Shift Rows", "detail": "Baris kedua ditukar posisinya.", "matrix": state_hex(state)})
        state = mix_columns(state)
        main_steps.append({"title": "Ronde 1: Mix Columns", "detail": "Setiap kolom dikalikan matriks [[1,4],[4,1]] di GF(2^4).", "matrix": state_hex(state)})
        state = add_round_key(state, k1)
        main_steps.append({"title": "Ronde 1: Add Round Key (K1)", "detail": "State di-XOR dengan K1.", "matrix": state_hex(state)})

        state = nibble_sub(state)
        main_steps.append({"title": "Ronde 2: Nibble Substitution", "detail": "Substitusi nibble ronde terakhir.", "matrix": state_hex(state)})
        state = shift_rows(state)
        main_steps.append({"title": "Ronde 2: Shift Rows", "detail": "Baris kedua ditukar posisinya.", "matrix": state_hex(state)})
        state = add_round_key(state, k2)
        main_steps.append({"title": "Ronde 2: Add Round Key (K2)", "detail": "Ronde terakhir TANPA Mix Columns.", "matrix": state_hex(state)})
    else:
        state = add_round_key(state, k2)
        main_steps.append({"title": "Initial Round: AddRoundKey (K2)", "detail": "State cipher di-XOR dengan K2.", "matrix": state_hex(state)})
        state = shift_rows(state)
        main_steps.append({"title": "Ronde 1: Inverse Shift Rows", "detail": "Baris kedua ditukar posisinya.", "matrix": state_hex(state)})
        state = nibble_sub(state, inv=True)
        main_steps.append({"title": "Ronde 1: Inverse Nibble Substitution", "detail": "Substitusi menggunakan invers S-Box.", "matrix": state_hex(state)})
        state = add_round_key(state, k1)
        main_steps.append({"title": "Ronde 1: Add Round Key (K1)", "detail": "State di-XOR dengan K1.", "matrix": state_hex(state)})
        state = mix_columns(state, inv=True)
        main_steps.append({"title": "Ronde 1: Inverse Mix Columns", "detail": "Kolom dikalikan matriks invers [[9,2],[2,9]].", "matrix": state_hex(state)})

        state = shift_rows(state)
        main_steps.append({"title": "Ronde 2: Inverse Shift Rows", "detail": "Baris kedua ditukar posisinya.", "matrix": state_hex(state)})
        state = nibble_sub(state, inv=True)
        main_steps.append({"title": "Ronde 2: Inverse Nibble Substitution", "detail": "Substitusi menggunakan invers S-Box.", "matrix": state_hex(state)})
        state = add_round_key(state, k0)
        main_steps.append({"title": "Ronde 2: Add Round Key (K0)", "detail": "Ronde terakhir TANPA Inverse Mix Columns.", "matrix": state_hex(state)})

    result_nibs = state_to_nibs(state)
    return {
        "mode": mode,
        "input_text": nibbles_to_hex(pt_nibs),
        "input_key": nibbles_to_hex(key_nibs),
        "k0": nibbles_to_hex(state_to_nibs(k0)),
        "k1": nibbles_to_hex(state_to_nibs(k1)),
        "k2": nibbles_to_hex(state_to_nibs(k2)),
        "key_steps": key_steps,
        "main_steps": main_steps,
        "result": nibbles_to_hex(result_nibs),
    }


def run(plaintext_str, key_str, mode):
    pt_nibs = hex_to_nibbles(plaintext_str, 4)
    key_nibs = hex_to_nibbles(key_str, 4)
    return process(pt_nibs, key_nibs, mode)
