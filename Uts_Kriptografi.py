"""
============================================================
  PERBANDINGAN KRIPTOGRAFI SIMETRIS DAN ASIMETRIS
  Simetris  : AES (via Fernet)
  Asimetris : RSA (2048-bit)
============================================================
"""

import time
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# ============================================================
# INPUT PESAN
# ============================================================
print("============================================================")
print("   PROGRAM KRIPTOGRAFI SIMETRIS & ASIMETRIS")
print("============================================================")
pesan = input("\nMasukkan pesan yang akan dienkripsi: ")
pesan_bytes = pesan.encode('utf-8')

print(f"\nPesan Asli : {pesan}")
print(f"Panjang    : {len(pesan_bytes)} bytes")

# ============================================================
# 1. KRIPTOGRAFI SIMETRIS — AES via FERNET
# ============================================================
print("\n------------------------------------------------------------")
print("  [1] KRIPTOGRAFI SIMETRIS — AES (Fernet)")
print("------------------------------------------------------------")

# Pembuatan Kunci
start = time.perf_counter()
kunci = Fernet.generate_key()
waktu_buat_kunci_sym = (time.perf_counter() - start) * 1000
cipher_sym = Fernet(kunci)

print(f"\nKunci AES          : {kunci.decode()}")
print(f"Waktu Buat Kunci   : {waktu_buat_kunci_sym:.4f} ms")

# Proses Enkripsi
start = time.perf_counter()
pesan_terenkripsi = cipher_sym.encrypt(pesan_bytes)
waktu_enkripsi_sym = (time.perf_counter() - start) * 1000

print(f"\nHasil Enkripsi     : {pesan_terenkripsi.decode()}")
print(f"Ukuran Ciphertext  : {len(pesan_terenkripsi)} bytes")
print(f"Waktu Enkripsi     : {waktu_enkripsi_sym:.4f} ms")

# Proses Dekripsi
start = time.perf_counter()
pesan_terdekripsi = cipher_sym.decrypt(pesan_terenkripsi)
waktu_dekripsi_sym = (time.perf_counter() - start) * 1000

print(f"\nHasil Dekripsi     : {pesan_terdekripsi.decode()}")
print(f"Waktu Dekripsi     : {waktu_dekripsi_sym:.4f} ms")
print(f"Status             : {'BERHASIL' if pesan_terdekripsi == pesan_bytes else 'GAGAL'}")

# ============================================================
# 2. KRIPTOGRAFI ASIMETRIS — RSA 2048-bit
# ============================================================
print("\n------------------------------------------------------------")
print("  [2] KRIPTOGRAFI ASIMETRIS — RSA (2048-bit)")
print("------------------------------------------------------------")

# Pembuatan Pasangan Kunci
start = time.perf_counter()
kunci_privat = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)
kunci_publik = kunci_privat.public_key()
waktu_buat_kunci_asym = (time.perf_counter() - start) * 1000

print(f"\nPasangan Kunci RSA 2048-bit berhasil dibuat")
print(f"Waktu Buat Kunci   : {waktu_buat_kunci_asym:.4f} ms")
print(f"Kunci Publik       : digunakan untuk enkripsi")
print(f"Kunci Privat       : digunakan untuk dekripsi")

# Proses Enkripsi
start = time.perf_counter()
pesan_terenkripsi_rsa = kunci_publik.encrypt(
    pesan_bytes,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
waktu_enkripsi_asym = (time.perf_counter() - start) * 1000

print(f"\nHasil Enkripsi (hex) : {pesan_terenkripsi_rsa.hex()[:72]}...")
print(f"Ukuran Ciphertext    : {len(pesan_terenkripsi_rsa)} bytes")
print(f"Waktu Enkripsi       : {waktu_enkripsi_asym:.4f} ms")

# Proses Dekripsi
start = time.perf_counter()
pesan_terdekripsi_rsa = kunci_privat.decrypt(
    pesan_terenkripsi_rsa,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
waktu_dekripsi_asym = (time.perf_counter() - start) * 1000

print(f"\nHasil Dekripsi     : {pesan_terdekripsi_rsa.decode()}")
print(f"Waktu Dekripsi     : {waktu_dekripsi_asym:.4f} ms")
print(f"Status             : {'BERHASIL' if pesan_terdekripsi_rsa == pesan_bytes else 'GAGAL'}")

print("\n============================================================")
print("  SELESAI")
print("============================================================\n")