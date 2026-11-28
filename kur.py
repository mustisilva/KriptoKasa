import tkinter as tk
from tkinter import messagebox
import hashlib
import base64
import secrets


def anahtar_uret(parola, tuz):
    return hashlib.pbkdf2_hmac("sha256", parola.encode("utf-8"), tuz, 150000, dklen=32)


def akis_uret(anahtar, tuz, uzunluk):
    cikti = bytearray()
    sayac = 0
    while len(cikti) < uzunluk:
        blok = hashlib.sha256(anahtar + tuz + sayac.to_bytes(4, "big")).digest()
        cikti.extend(blok)
        sayac += 1
    return bytes(cikti[:uzunluk])


def sifrele_metin(metin, parola):
    tuz = secrets.token_bytes(16)
    anahtar = anahtar_uret(parola, tuz)
    veri = metin.encode("utf-8")
    akis = akis_uret(anahtar, tuz, len(veri))
    sifreli = bytes(a ^ b for a, b in zip(veri, akis))
    imza = hashlib.sha256(anahtar + tuz + sifreli).digest()[:16]
    return "KK2:" + base64.urlsafe_b64encode(tuz + imza + sifreli).decode("ascii")


def coz_metin(kod, parola):
    if not kod.startswith("KK2:"):
        raise ValueError("Gecersiz format! Metin KK2: ile baslamali.")
    paket = base64.urlsafe_b64decode(kod[4:].encode("ascii"))
    if len(paket) < 32:
        raise ValueError("Bozuk sifreli metin.")
    tuz = paket[:16]
    imza = paket[16:32]
    sifreli = paket[32:]
    anahtar = anahtar_uret(parola, tuz)
    beklenen = hashlib.sha256(anahtar + tuz + sifreli).digest()[:16]
    if not secrets.compare_digest(imza, beklenen):
        raise ValueError("Sifre yanlis veya metin degistirilmis!")
    akis = akis_uret(anahtar, tuz, len(sifreli))
    return bytes(a ^ b for a, b in zip(sifreli, akis)).decode("utf-8")


def rastgele_sifre():
    alfabe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*"
    sifre = "".join(secrets.choice(alfabe) for _ in range(16))
    sifre_giris.delete(0, tk.END)
    sifre_giris.insert(0, sifre)
    sifre_giris.config(show="")
    goz_buton.config(text="Gizle")
    durum_yaz("Guclu rastgele sifre uretildi.", "#4ade80")


def sifre_gorunum_degistir():
    if sifre_giris.cget("show") == "*":
        sifre_giris.config(show="")
        goz_buton.config(text="Gizle")
    else:
        sifre_giris.config(show="*")
        goz_buton.config(text="Goster")


def durum_yaz(mesaj, renk="#94a3b8"):
    durum_etiket.config(text=mesaj, fg=renk)


def sayac_guncelle(event=None):
    uzunluk = len(giris_kutusu.get("1.0", "end-1c"))
    sayac_etiket.config(text=str(uzunluk) + " karakter")


def islem_sifrele():
    metin = giris_kutusu.get("1.0", "end-1c").strip()
    parola = sifre_giris.get().strip()
    if not metin or not parola:
        messagebox.showwarning("Eksik Bilgi", "Lutfen hem metni hem de sifreyi girin.")
        durum_yaz("Metin veya sifre eksik.", "#facc15")
        return
    cikis_kutusu.delete("1.0", tk.END)
    cikis_kutusu.insert("1.0", sifrele_metin(metin, parola))
    durum_yaz("Metin basariyla sifrelendi (KK2).", "#4ade80")


def islem_coz():
    kod = giris_kutusu.get("1.0", "end-1c").strip()
    parola = sifre_giris.get().strip()
    if not kod or not parola:
        messagebox.showwarning("Eksik Bilgi", "Lutfen sifreli metni ve sifreyi girin.")
        durum_yaz("Sifreli metin veya sifre eksik.", "#facc15")
        return
    try:
        sonuc = coz_metin(kod, parola)
        cikis_kutusu.delete("1.0", tk.END)
        cikis_kutusu.insert("1.0", sonuc)
        durum_yaz("Sifre basariyla cozuldu.", "#60a5fa")
    except Exception as e:
        messagebox.showerror("Hata", str(e))
        durum_yaz("Cozme hatasi: sifre veya metin hatali.", "#f87171")


def kopyala():
    sonuc = cikis_kutusu.get("1.0", "end-1c").strip()
    if sonuc:
        pencere.clipboard_clear()
        pencere.clipboard_append(sonuc)
        durum_yaz("Sonuc panoya kopyalandi.", "#4ade80")


def temizle_hepsi():
    giris_kutusu.delete("1.0", tk.END)
    cikis_kutusu.delete("1.0", tk.END)
    sayac_guncelle()
    durum_yaz("Alanlar temizlendi.", "#94a3b8")


pencere = tk.Tk()
pencere.title("KriptoKasa")
pencere.geometry("600x560")
pencere.configure(bg="#0b0f17")
pencere.resizable(False, False)

ust = tk.Frame(pencere, bg="#111827", padx=20, pady=14)
ust.pack(fill="x")
tk.Label(ust, text="KriptoKasa", font=("Segoe UI", 17, "bold"), fg="#4ade80", bg="#111827").pack(anchor="w")
tk.Label(ust, text="PBKDF2-HMAC-SHA256 Masaustu Uygulamasi", font=("Segoe UI", 9), fg="#94a3b8", bg="#111827").pack(anchor="w")

sifre_kart = tk.Frame(pencere, bg="#111827", padx=16, pady=12)
sifre_kart.pack(fill="x", padx=18, pady=(14, 8))
tk.Label(sifre_kart, text="Anahtar Sifre", font=("Segoe UI", 10, "bold"), fg="#e2e8f0", bg="#111827").pack(anchor="w", pady=(0, 6))

sifre_satir = tk.Frame(sifre_kart, bg="#111827")
sifre_satir.pack(fill="x")
sifre_giris = tk.Entry(sifre_satir, font=("Consolas", 11), bg="#1e293b", fg="#f8fafc", insertbackground="#4ade80", relief="flat", show="*")
sifre_giris.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
goz_buton = tk.Button(sifre_satir, text="Goster", command=sifre_gorunum_degistir, font=("Segoe UI", 9, "bold"), bg="#334155", fg="#f8fafc", relief="flat", padx=10, pady=5, cursor="hand2")
goz_buton.pack(side="left", padx=(0, 6))
tk.Button(sifre_satir, text="Rastgele Uret", command=rastgele_sifre, font=("Segoe UI", 9, "bold"), bg="#0f766e", fg="#ecfdf5", relief="flat", padx=12, pady=5, cursor="hand2").pack(side="left")

giris_kart = tk.Frame(pencere, bg="#111827", padx=16, pady=10)
giris_kart.pack(fill="x", padx=18, pady=6)
giris_ust = tk.Frame(giris_kart, bg="#111827")
giris_ust.pack(fill="x", pady=(0, 6))
tk.Label(giris_ust, text="Acik Metin veya Sifreli Kod (KK2:...)", font=("Segoe UI", 10, "bold"), fg="#e2e8f0", bg="#111827").pack(side="left")
sayac_etiket = tk.Label(giris_ust, text="0 karakter", font=("Segoe UI", 9), fg="#64748b", bg="#111827")
sayac_etiket.pack(side="right")
giris_kutusu = tk.Text(giris_kart, height=5, font=("Consolas", 10), bg="#1e293b", fg="#f8fafc", insertbackground="#4ade80", relief="flat", padx=10, pady=8, wrap="word")
giris_kutusu.pack(fill="x")
giris_kutusu.bind("<KeyRelease>", sayac_guncelle)

buton_satir = tk.Frame(pencere, bg="#0b0f17")
buton_satir.pack(pady=10)
tk.Button(buton_satir, text="Sifrele", command=islem_sifrele, font=("Segoe UI", 10, "bold"), bg="#22c55e", fg="#052e16", relief="flat", padx=16, pady=7, cursor="hand2").pack(side="left", padx=5)
tk.Button(buton_satir, text="Sifreyi Coz", command=islem_coz, font=("Segoe UI", 10, "bold"), bg="#3b82f6", fg="#eff6ff", relief="flat", padx=16, pady=7, cursor="hand2").pack(side="left", padx=5)
tk.Button(buton_satir, text="Kopyala", command=kopyala, font=("Segoe UI", 10, "bold"), bg="#334155", fg="#f8fafc", relief="flat", padx=14, pady=7, cursor="hand2").pack(side="left", padx=5)
tk.Button(buton_satir, text="Temizle", command=temizle_hepsi, font=("Segoe UI", 10), bg="#1e293b", fg="#cbd5e1", relief="flat", padx=12, pady=7, cursor="hand2").pack(side="left", padx=5)

cikis_kart = tk.Frame(pencere, bg="#111827", padx=16, pady=10)
cikis_kart.pack(fill="x", padx=18, pady=(4, 8))
tk.Label(cikis_kart, text="Sonuc", font=("Segoe UI", 10, "bold"), fg="#e2e8f0", bg="#111827").pack(anchor="w", pady=(0, 6))
cikis_kutusu = tk.Text(cikis_kart, height=5, font=("Consolas", 10), bg="#1e293b", fg="#4ade80", insertbackground="#4ade80", relief="flat", padx=10, pady=8, wrap="word")
cikis_kutusu.pack(fill="x")

alt = tk.Frame(pencere, bg="#111827", padx=18, pady=8)
alt.pack(fill="x", side="bottom")
durum_etiket = tk.Label(alt, text="Hazir.", font=("Segoe UI", 9), fg="#94a3b8", bg="#111827")
durum_etiket.pack(anchor="w")

pencere.mainloop()