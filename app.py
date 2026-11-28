import os
import base64
import secrets
import string
import hashlib
import webbrowser
from threading import Timer
from flask import Flask, request, jsonify

app = Flask(__name__)


def sifre_uret(uzunluk=14):
    karakterler = string.ascii_letters + string.digits + "!@#$%&*-_?"
    return "".join(secrets.choice(karakterler) for _ in range(uzunluk))


def anahtar_turet(parola: str, tuz: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", parola.encode("utf-8"), tuz, 150000, dklen=32)


def metin_sifrele(metin: str, parola: str) -> str:
    tuz = os.urandom(16)
    anahtar = anahtar_turet(parola, tuz)
    veri = metin.encode("utf-8")

    sifreli = bytearray()
    for i, b in enumerate(veri):
        blok = hashlib.sha256(anahtar + i.to_bytes(4, "big")).digest()
        sifreli.append(b ^ blok[i % 32])

    imza = hashlib.sha256(anahtar + tuz + bytes(sifreli)).digest()[:12]
    paket = tuz + imza + bytes(sifreli)
    return "KK2:" + base64.urlsafe_b64encode(paket).decode("utf-8")


def metin_coz(kod: str, parola: str):
    try:
        kod = kod.strip()
        if not kod.startswith("KK2:"):
            return False, "Gecersiz kod formati! Kod 'KK2:' ile baslamalidir."

        paket = base64.urlsafe_b64decode(kod[4:].encode("utf-8"))
        tuz = paket[:16]
        imza = paket[16:28]
        sifreli = paket[28:]

        anahtar = anahtar_turet(parola, tuz)
        beklenen_imza = hashlib.sha256(anahtar + tuz + sifreli).digest()[:12]

        if not secrets.compare_digest(imza, beklenen_imza):
            return False, "Sifre yanlis veya sifreli kod bozulmus!"

        cozulmus = bytearray()
        for i, b in enumerate(sifreli):
            blok = hashlib.sha256(anahtar + i.to_bytes(4, "big")).digest()
            cozulmus.append(b ^ blok[i % 32])

        return True, cozulmus.decode("utf-8")
    except Exception:
        return False, "Kod cozulemedi! Eksik veya hatali karakter var."


HTML_SAYFASI = (
    "<!DOCTYPE html><html lang='tr'><head><meta charset='UTF-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1.0'>"
    "<title>KriptoKasa Local</title><style>"
    "body{background:#0b0f19;color:#e2e8f0;font-family:Segoe UI,sans-serif;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:20px}"
    ".box{background:#131a2a;border:1px solid #1e293b;border-radius:14px;width:100%;max-width:520px;padding:24px}"
    "h1{margin:0 0 6px 0;font-size:22px;color:#38bdf8}p{color:#94a3b8;font-size:13px;margin:0 0 18px 0}"
    ".tabs{display:flex;gap:8px;margin-bottom:16px}.tab{flex:1;padding:10px;border:none;border-radius:8px;cursor:pointer;font-weight:700;background:#1e293b;color:#cbd5e1}"
    ".tab.active{background:#38bdf8;color:#050811}.panel{display:none}.panel.active{display:block}"
    "label{display:block;font-size:13px;color:#94a3b8;margin:12px 0 6px 0}"
    "textarea,input{width:100%;box-sizing:border-box;background:#090d16;border:1px solid #1e293b;color:#fff;padding:10px;border-radius:8px;font-size:14px}"
    ".row{display:flex;gap:8px}.btn{width:100%;padding:11px;margin-top:14px;border:none;border-radius:8px;font-weight:700;cursor:pointer;background:#38bdf8;color:#050811}"
    ".btn-s{width:auto;margin-top:0;padding:0 12px;background:#1e293b;color:#e2e8f0}"
    ".res{display:none;margin-top:14px;padding:12px;border-radius:8px;background:#090d16;border:1px dashed #334155;word-break:break-all}"
    ".ok{color:#34d399;border-color:#10b981}.err{color:#f87171;border-color:#ef4444}"
    "</style></head><body><div class='box'><h1>KriptoKasa Local</h1><p>CMD ve Yerel Sunucu Gizli Mesaj Araci</p>"
    "<div class='tabs'><button class='tab active' onclick=\"sekme('s',this)\">Mesaj Sifrele</button>"
    "<button class='tab' onclick=\"sekme('c',this)\">Sifre Coz</button></div>"
    "<div id='s' class='panel active'><label>Gizlenecek Mesaj:</label><textarea id='m' rows='3'></textarea>"
    "<label>Sifre:</label><div class='row'><input id='p' type='text' placeholder='Sifre yaz veya uret...'>"
    "<button class='btn btn-s' onclick='uret()'>Uret</button><button class='btn btn-s' onclick=\"kopya(document.getElementById('p').value)\">Kopyala</button></div>"
    "<button class='btn' onclick='sifrele()'>Sifrele</button>"
    "<div id='sr' class='res ok'><div id='kc' style='font-family:monospace;margin-bottom:8px'></div>"
    "<button class='btn btn-s' style='width:100%;padding:8px' onclick=\"kopya(document.getElementById('kc').innerText)\">Kodu Kopyala</button></div></div>"
    "<div id='c' class='panel'><label>Sifreli Kod:</label><textarea id='ki' rows='3' placeholder='KK2:... yapistir'></textarea>"
    "<label>Sifre:</label><input id='cp' type='password' placeholder='Sifreyi gir...'>"
    "<button class='btn' onclick='coz()'>Kilidi Ac</button><div id='cr' class='res'></div></div></div>"
    "<script>"
    "function sekme(id,el){document.querySelectorAll('.panel').forEach(x=>x.classList.remove('active'));document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));document.getElementById(id).classList.add('active');el.classList.add('active')}"
    "async function uret(){const r=await fetch('/api/sifre-uret');const d=await r.json();document.getElementById('p').value=d.sifre}"
    "async function sifrele(){const metin=document.getElementById('m').value;const parola=document.getElementById('p').value;if(!metin||!parola)return alert('Mesaj ve sifre gerekli');const r=await fetch('/api/sifrele',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({metin,parola})});const d=await r.json();document.getElementById('kc').innerText=d.kod;document.getElementById('sr').style.display='block'}"
    "async function coz(){const kod=document.getElementById('ki').value;const parola=document.getElementById('cp').value;const r=await fetch('/api/coz',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kod,parola})});const d=await r.json();const box=document.getElementById('cr');box.style.display='block';box.className=d.basarili?'res ok':'res err';box.innerText=d.basarili?('Mesaj: '+d.mesaj):d.mesaj}"
    "function kopya(t){navigator.clipboard.writeText(t);alert('Kopyalandi!')}"
    "</script></body></html>"
)


@app.route("/")
def ana_sayfa():
    return HTML_SAYFASI


@app.route("/api/sifre-uret")
def api_sifre_uret():
    return jsonify({"sifre": sifre_uret()})


@app.route("/api/sifrele", methods=["POST"])
def api_sifrele():
    veri = request.json or {}
    return jsonify({"kod": metin_sifrele(veri.get("metin", ""), veri.get("parola", ""))})


@app.route("/api/coz", methods=["POST"])
def api_coz():
    veri = request.json or {}
    basarili, mesaj = metin_coz(veri.get("kod", ""), veri.get("parola", ""))
    return jsonify({"basarili": basarili, "mesaj": mesaj})


def tarayici_ac():
    webbrowser.open("http://127.0.0.1:5000")


if __name__ == "__main__":
    print("========================================")
    print("   KRIPTOKASA SUNUCUSU BASLATILIYOR...  ")
    print("   Site Adresi: http://127.0.0.1:5000   ")
    print("========================================")
    Timer(1.2, tarayici_ac).start()
    app.run(host="127.0.0.1", port=5000, debug=False)