# -*- coding: utf-8 -*-
"""
Data Encryption Standard (DES) implementation with step-by-step logging.
Educational simulation for cryptography coursework.
"""

IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

IP_INV = [40, 8, 48, 16, 56, 24, 64, 32,
          39, 7, 47, 15, 55, 23, 63, 31,
          38, 6, 46, 14, 54, 22, 62, 30,
          37, 5, 45, 13, 53, 21, 61, 29,
          36, 4, 44, 12, 52, 20, 60, 28,
          35, 3, 43, 11, 51, 19, 59, 27,
          34, 2, 42, 10, 50, 18, 58, 26,
          33, 1, 41, 9, 49, 17, 57, 25]

PC1 = [57, 49, 41, 33, 25, 17, 9,
       1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27,
       19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15,
       7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29,
       21, 13, 5, 28, 20, 12, 4]

PC2 = [14, 17, 11, 24, 1, 5,
       3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8,
       16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55,
       30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53,
       46, 42, 50, 36, 29, 32]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

P = [16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9,
     19, 13, 30, 6, 22, 11, 4, 25]

SBOXES = [
    # S1
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    # S2
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    # S3
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    # S4
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    # S5
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    # S6
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    # S7
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    # S8
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


def hex_to_bits(h, length):
    val = int(h, 16)
    return [int(b) for b in format(val, f"0{length}b")]


def bits_to_hex(bits):
    val = int("".join(str(b) for b in bits), 2)
    return format(val, f"0{len(bits)//4}X")


def bits_to_str(bits):
    return "".join(str(b) for b in bits)


def str_to_bits(s):
    return [int(c) for c in s.strip()]


def permute(bits, table):
    return [bits[i - 1] for i in table]


def left_shift(bits, n):
    n = n % len(bits)
    return bits[n:] + bits[:n]


def xor(a, b):
    return [x ^ y for x, y in zip(a, b)]


def parse_input(s, expected_bits):
    s = s.strip()
    if all(c in "01" for c in s) and len(s) == expected_bits:
        return str_to_bits(s)
    # try hex
    hexstr = s.replace("0x", "").replace(" ", "")
    if len(hexstr) == expected_bits // 4:
        return hex_to_bits(hexstr, expected_bits)
    raise ValueError(f"Input harus {expected_bits}-bit biner atau {expected_bits//4} digit hex.")


def generate_subkeys(key_bits):
    steps = []
    pc1 = permute(key_bits, PC1)
    steps.append({"title": "Permutation Choice 1 (PC-1)", "detail": "64-bit key (termasuk parity) dipermutasi & dipersempit menjadi 56-bit.",
                  "bits": bits_to_str(pc1)})

    c, d = pc1[:28], pc1[28:]
    steps.append({"title": "Pembagian 28-bit Kiri (C0) / Kanan (D0)", "detail": "Hasil PC-1 dibagi dua bagian 28-bit.",
                  "bits": f"C0={bits_to_str(c)}  D0={bits_to_str(d)}"})

    subkeys = []
    for i, shift in enumerate(SHIFTS, start=1):
        c = left_shift(c, shift)
        d = left_shift(d, shift)
        cd = c + d
        k = permute(cd, PC2)
        subkeys.append(k)
        steps.append({"title": f"Round {i}: Left Shift {shift} & PC-2 -> K{i}",
                      "detail": f"C{i}={bits_to_str(c)}  D{i}={bits_to_str(d)}",
                      "bits": bits_to_str(k)})
    return subkeys, steps


def feistel_round(l, r, subkey, round_no, steps):
    e = permute(r, E)
    steps.append({"title": f"Ronde {round_no}: Expansion (E)", "detail": "R diperluas dari 32-bit menjadi 48-bit.",
                  "bits": bits_to_str(e)})

    xored = xor(e, subkey)
    steps.append({"title": f"Ronde {round_no}: XOR dengan K{round_no}", "detail": "Hasil E di-XOR dengan subkey ronde.",
                  "bits": bits_to_str(xored)})

    sbox_out = []
    detail_parts = []
    for i in range(8):
        block = xored[i*6:(i+1)*6]
        row = (block[0] << 1) | block[5]
        col = (block[1] << 3) | (block[2] << 2) | (block[3] << 1) | block[4]
        val = SBOXES[i][row][col]
        four = [int(b) for b in format(val, "04b")]
        sbox_out.extend(four)
        detail_parts.append(f"S{i+1}[{row}][{col}]={val}")
    steps.append({"title": f"Ronde {round_no}: Substitusi 8 S-Box", "detail": ", ".join(detail_parts),
                  "bits": bits_to_str(sbox_out)})

    p_out = permute(sbox_out, P)
    steps.append({"title": f"Ronde {round_no}: Permutasi P", "detail": "Hasil S-Box dipermutasi menggunakan tabel P.",
                  "bits": bits_to_str(p_out)})

    new_r = xor(p_out, l)
    steps.append({"title": f"Ronde {round_no}: XOR dengan L{round_no-1}", "detail": "Hasil permutasi P di-XOR dengan L ronde sebelumnya.",
                  "bits": bits_to_str(new_r)})

    if round_no != 16:
        steps.append({"title": f"Ronde {round_no}: Swap L/R", "detail": f"L{round_no}=R{round_no-1}, R{round_no}=hasil XOR di atas.",
                      "bits": f"L{round_no}={bits_to_str(r)}  R{round_no}={bits_to_str(new_r)}"})
        return r, new_r
    else:
        steps.append({"title": "Ronde 16: L16 & R16", "detail": "Nilai L16 dan R16 disimpan; swap akhir dilakukan saat penggabungan sebelum IP-1.",
                      "bits": f"L16={bits_to_str(r)}  R16={bits_to_str(new_r)}"})
        return r, new_r


def process(pt_bits, key_bits, mode="encrypt"):
    subkeys, key_steps = generate_subkeys(key_bits)
    if mode == "decrypt":
        subkeys = list(reversed(subkeys))

    main_steps = []
    ip = permute(pt_bits, IP)
    main_steps.append({"title": "Initial Permutation (IP)", "detail": "64-bit input dipermutasi menggunakan tabel IP.",
                       "bits": bits_to_str(ip)})

    l, r = ip[:32], ip[32:]
    main_steps.append({"title": "Pembagian L0 / R0", "detail": "Hasil IP dibagi menjadi dua bagian 32-bit.",
                       "bits": f"L0={bits_to_str(l)}  R0={bits_to_str(r)}"})

    for i in range(1, 17):
        l, r = feistel_round(l, r, subkeys[i-1], i, main_steps)

    # l, r here hold L16, R16. DES combines them as R16||L16 (swapped) before the final permutation.
    final_bits = r + l
    main_steps.append({"title": "Gabungan R16L16 (swap terakhir)", "detail": "R16 dan L16 digabungkan (urutan ditukar) sebelum permutasi akhir.",
                       "bits": bits_to_str(final_bits)})

    final = permute(final_bits, IP_INV)
    main_steps.append({"title": "Final Permutation (IP-1)", "detail": "Hasil digabung dipermutasi dengan invers IP.",
                       "bits": bits_to_str(final)})

    return {
        "mode": mode,
        "input_text": bits_to_str(pt_bits),
        "input_text_hex": bits_to_hex(pt_bits),
        "input_key": bits_to_str(key_bits),
        "input_key_hex": bits_to_hex(key_bits),
        "key_steps": key_steps,
        "main_steps": main_steps,
        "result": bits_to_str(final),
        "result_hex": bits_to_hex(final),
    }


def run(plaintext_str, key_str, mode):
    pt_bits = parse_input(plaintext_str, 64)
    key_bits = parse_input(key_str, 64)
    return process(pt_bits, key_bits, mode)
