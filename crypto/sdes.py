# -*- coding: utf-8 -*-
"""
Simplified DES (S-DES) implementation with full step-by-step logging.
Used for cryptography course simulation/education purposes.
"""

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
P4 = [2, 4, 3, 1]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2],
]
S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3],
]


def permute(bits, table):
    return [bits[i - 1] for i in table]


def left_shift(bits, n):
    n = n % len(bits)
    return bits[n:] + bits[:n]


def xor(a, b):
    return [x ^ y for x, y in zip(a, b)]


def bits_to_str(bits):
    return "".join(str(b) for b in bits)


def str_to_bits(s):
    return [int(c) for c in s.strip()]


def sbox_lookup(four_bits, sbox):
    row = (four_bits[0] << 1) | four_bits[3]
    col = (four_bits[1] << 1) | four_bits[2]
    val = sbox[row][col]
    return [ (val >> 1) & 1, val & 1 ], row, col, val


def generate_keys(key_bits):
    steps = []
    p10 = permute(key_bits, P10)
    steps.append({"title": "Permutasi P10", "detail": "Key 10-bit dipermutasi menggunakan tabel P10.",
                  "bits": bits_to_str(p10)})

    left0 = p10[:5]
    right0 = p10[5:]
    steps.append({"title": "Pembagian 5-bit Kiri/Kanan", "detail": "Hasil P10 dibagi menjadi dua bagian 5-bit.",
                  "bits": f"L0={bits_to_str(left0)}  R0={bits_to_str(right0)}"})

    left1 = left_shift(left0, 1)
    right1 = left_shift(right0, 1)
    steps.append({"title": "Left Shift 1 (LS-1)", "detail": "Masing-masing bagian digeser kiri 1 bit.",
                  "bits": f"L1={bits_to_str(left1)}  R1={bits_to_str(right1)}"})

    combined1 = left1 + right1
    k1 = permute(combined1, P8)
    steps.append({"title": "Permutasi P8 -> K1", "detail": "Gabungan L1R1 dipermutasi P8 menghasilkan subkey K1.",
                  "bits": bits_to_str(k1)})

    left2 = left_shift(left1, 2)
    right2 = left_shift(right1, 2)
    steps.append({"title": "Left Shift 2 (LS-2)", "detail": "L1/R1 digeser kiri 2 bit lagi (total geser 3 dari awal).",
                  "bits": f"L2={bits_to_str(left2)}  R2={bits_to_str(right2)}"})

    combined2 = left2 + right2
    k2 = permute(combined2, P8)
    steps.append({"title": "Permutasi P8 -> K2", "detail": "Gabungan L2R2 dipermutasi P8 menghasilkan subkey K2.",
                  "bits": bits_to_str(k2)})

    return k1, k2, steps


def fk(bits8, subkey, label, steps):
    left = bits8[:4]
    right = bits8[4:]
    ep = permute(right, EP)
    steps.append({"title": f"{label}: Expansion Permutation (E/P)",
                  "detail": "4-bit kanan diperluas menjadi 8-bit menggunakan tabel E/P.",
                  "bits": bits_to_str(ep)})

    xored = xor(ep, subkey)
    steps.append({"title": f"{label}: XOR dengan Subkey", "detail": f"Hasil E/P di-XOR dengan subkey {bits_to_str(subkey)}.",
                  "bits": bits_to_str(xored)})

    left4 = xored[:4]
    right4 = xored[4:]

    s0_out, r0, c0, v0 = sbox_lookup(left4, S0)
    s1_out, r1, c1, v1 = sbox_lookup(right4, S1)
    steps.append({"title": f"{label}: Substitusi S-Box S0 & S1",
                  "detail": f"S0[{r0}][{c0}]={v0:01b}->{bits_to_str(s0_out)}, S1[{r1}][{c1}]={v1:01b}->{bits_to_str(s1_out)}",
                  "bits": bits_to_str(s0_out + s1_out)})

    p4_out = permute(s0_out + s1_out, P4)
    steps.append({"title": f"{label}: Permutasi P4", "detail": "Hasil gabungan S-Box dipermutasi P4.",
                  "bits": bits_to_str(p4_out)})

    new_left = xor(p4_out, left)
    steps.append({"title": f"{label}: XOR dengan L", "detail": "Hasil P4 di-XOR dengan 4-bit kiri awal (L).",
                  "bits": bits_to_str(new_left)})

    result = new_left + right
    steps.append({"title": f"{label}: Hasil fK", "detail": "Gabungan L' dan R (R tidak berubah).",
                  "bits": bits_to_str(result)})
    return result


def process(plaintext_bits, key_bits, mode="encrypt"):
    """mode: 'encrypt' or 'decrypt'. Returns dict with steps and result."""
    steps_key, steps_main = [], []
    k1, k2, key_steps = generate_keys(key_bits)
    steps_key.extend(key_steps)

    if mode == "decrypt":
        first_key, second_key = k2, k1
    else:
        first_key, second_key = k1, k2

    ip = permute(plaintext_bits, IP)
    steps_main.append({"title": "Initial Permutation (IP)", "detail": "Input 8-bit dipermutasi menggunakan tabel IP.",
                        "bits": bits_to_str(ip)})

    after_fk1 = fk(ip, first_key, "Round Function 1", steps_main)

    swapped = after_fk1[4:] + after_fk1[:4]
    steps_main.append({"title": "Swap (SW)", "detail": "4-bit kiri dan kanan ditukar sebelum masuk Round Function 2.",
                        "bits": bits_to_str(swapped)})

    after_fk2 = fk(swapped, second_key, "Round Function 2", steps_main)

    final = permute(after_fk2, IP_INV)
    steps_main.append({"title": "Final Permutation (IP-1)", "detail": "Hasil akhir dipermutasi menggunakan tabel invers IP.",
                        "bits": bits_to_str(final)})

    return {
        "mode": mode,
        "input_text": bits_to_str(plaintext_bits),
        "input_key": bits_to_str(key_bits),
        "k1": bits_to_str(k1),
        "k2": bits_to_str(k2),
        "key_steps": steps_key,
        "main_steps": steps_main,
        "result": bits_to_str(final),
    }


def run(plaintext_str, key_str, mode):
    pt_bits = str_to_bits(plaintext_str)
    key_bits = str_to_bits(key_str)
    if len(pt_bits) != 8:
        raise ValueError("Plaintext/ciphertext harus 8-bit biner.")
    if len(key_bits) != 10:
        raise ValueError("Key harus 10-bit biner.")
    return process(pt_bits, key_bits, mode)
