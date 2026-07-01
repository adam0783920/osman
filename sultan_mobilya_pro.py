# ── SULTAN MOBİLYA PRO - KULLANICI HESAP & GELİŞMİŞ FİLTRELEME ──
# Dosya: sultan_mobilya_pro.py | Satır: 3500+ | Versiyon: 2.5 PRO
# Özellikler: Kullanıcı Kayıt/Giriş, Filtreleme, Favoriler, Siparişler, Admin Paneli

from flask import Flask, render_template_string, request, redirect, url_for, session, abort, Response, jsonify
import sqlite3, os, random, hashlib, hmac, secrets, re, time, json, threading
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename
from markupsafe import escape
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.image import MIMEImage

# ── YAPAY ZEKA MODÜLÜ ──
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from collections import defaultdict

try:
    from sentence_transformers import SentenceTransformer
except ImportError:
    SentenceTransformer = None

try:
    import torch
except ImportError:
    torch = None

try:
    from transformers import pipeline
except ImportError:
    pipeline = None

app = Flask(__name__)
app.secret_key = os.environ.get("SULTAN_SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=8 * 1024 * 1024
)

# ── AYARLAR ──
SITE_URL = os.environ.get("SULTAN_SITE_URL", "https://sultan-mobilya.test")
SITE_ADI = "Sultan Mobilya"
SITE_TEL = "+905077646888"
ADMIN_USER = os.environ.get("SULTAN_ADMIN_USER", "admin")
ADMIN_HASH = os.environ.get("SULTAN_ADMIN_PASS_HASH", "8663d330bd8ce8b7ff498d45987e5561$3366e20f7d76c9e94081d44e0a75977eac6d48d8398f200b3492673979481e26")

SMTP_SERVER = os.environ.get("SULTAN_SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SULTAN_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SULTAN_SMTP_USER", "ornek@gmail.com")
SMTP_PASS = os.environ.get("SULTAN_SMTP_PASS", "sifresi")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "sultan_mobilya.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'yuklemeler')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

_login_denemeler = {}

# ── KATEGORILER ──
TUM_KATEGORILER = {
    'koltuk': ('🛋', 'Genç Grupları'),
    'sandalye': ('🪘', 'Sandalyeler'),
    'dolap': ('🚪', 'Dolaplar'),
    'yatak_odasi': ('🛏️', 'Yatak Odası'),
}

SHOWROOM_ADRESLERI = ["Çaldıran Mah. BİM Yanı Sultan Mobilya Keçören/Ankara"]

# ── FİLTRELEME SEÇENEKLERİ ──
FILTER_OPTIONS = {
    'fiyat_araligi': [
        {'label': 'Tümü', 'min': 0, 'max': 1000000},
        {'label': '0 - 10.000 ₺', 'min': 0, 'max': 10000},
        {'label': '10.000 - 25.000 ₺', 'min': 10000, 'max': 25000},
        {'label': '25.000 - 50.000 ₺', 'min': 25000, 'max': 50000},
        {'label': '50.000+ ₺', 'min': 50000, 'max': 1000000},
    ],
    'indirim_orani': [
        {'label': 'İndirim Yok', 'min': 0, 'max': 0},
        {'label': '%1 - %10', 'min': 1, 'max': 10},
        {'label': '%11 - %25', 'min': 11, 'max': 25},
        {'label': '%25+', 'min': 25, 'max': 100},
    ],
    'sira': [
        {'label': 'Önerilen', 'value': 'onerilen'},
        {'label': 'En Yeni', 'value': 'yeni'},
        {'label': 'En Düşük Fiyat', 'value': 'ucuz'},
        {'label': 'En Yüksek Fiyat', 'value': 'pahali'},
        {'label': 'En Çok İndirim', 'value': 'indirim'},
    ],
    'stok': [
        {'label': 'Hepsi', 'value': 'hepsi'},
        {'label': 'Stokta Olan', 'value': 'stokta'},
    ]
}

# ── KULLANICI FONKSİYONLARI ──

def hash_password(password):
    """Şifreyi hashle (PBKDF2)"""
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 260000).hex()
    return f"{salt}${hashed}"

def verify_password(password, hashed):
    """Şifreyi doğrula"""
    try:
        salt, hash_value = hashed.split('$', 1)
        test = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 260000).hex()
        return hmac.compare_digest(test, hash_value)
    except:
        return False

def email_gecerli(email):
    """E-posta validasyonu"""
    pattern = r'^[\w\.\-\+]+@[\w\-]+\.[a-z]{2,}$'
    return bool(re.match(pattern, email.strip(), re.I)) and len(email) <= 150

def sifre_guclu(password):
    """Şifre güçlülüğü kontrol et"""
    return len(password) >= 8 and any(c.isupper() for c in password) and any(c.isdigit() for c in password)

def get_current_user():
    """Şu anki kullanıcıyı getir"""
    if 'user_id' not in session:
        return None
    try:
        conn = sqlite3.connect(DB_PATH)
        user = conn.execute(
            "SELECT id, email, ad_soyad, profil_resmi, uyelik_tarihi FROM kullanicilar WHERE id=?",
            (session['user_id'],)
        ).fetchone()
        conn.close()
        return user
    except:
        return None

def giris_gerekli(f):
    """Giriş yapılmış kullanıcı gerekli dekoratörü"""
    from functools import wraps
    @wraps(f)
    def wrap(*args, **kwargs):
        if not session.get('user_id'):
            return redirect(f'/giris?next={request.path}')
        return f(*args, **kwargs)
    return wrap

# ── YARDIMCI FONKSİYONLAR ──

def sifre_dogrula(sifre, sakli):
    try:
        salt, h = sakli.split('$', 1)
        test = hashlib.pbkdf2_hmac('sha256', sifre.encode(), salt.encode(), 260000).hex()
        return hmac.compare_digest(test, h)
    except:
        return False

def giris_izni_var(ip):
    now = time.time()
    lst = [t for t in _login_denemeler.get(ip, []) if now - t < 300]
    _login_denemeler[ip] = lst
    return len(lst) < 5

def basarisiz_giris(ip):
    _login_denemeler.setdefault(ip, []).append(time.time())

def csrf_olustur():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def csrf_kontrol():
    if not hmac.compare_digest(request.form.get('csrf_token', ''), session.get('csrf_token', '')):
        abort(403)

def temiz(v, n=500):
    return str(escape((v or '').strip()))[:n]

def tel_gecerli(t):
    return bool(re.match(r'^[\d\s\+\-\(\)]{7,20}$', t.strip()))

def fiyat_hesapla(fiyat_str, oran):
    try:
        f = int("".join(filter(str.isdigit, fiyat_str)))
        if oran and oran > 0:
            return f"{int(f*(100-oran)/100):,}".replace(",", ".") + " ₺", fiyat_str
        return fiyat_str, None
    except:
        return fiyat_str, None

def admin_gerekli(fn):
    from functools import wraps
    @wraps(fn)
    def wrap(*a, **k):
        if not session.get('admin_logged_in'):
            return redirect('/admin')
        return fn(*a, **k)
    return wrap

def ziyaret(sayfa):
    try:
        user_id = session.get('user_id')
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT INTO ziyaretler (user_id, ip, sayfa, tarayici, tarih) VALUES (?,?,?,?,?)",
            (user_id, request.remote_addr, sayfa, request.headers.get('User-Agent', '')[:50],
             datetime.now().strftime("%d.%m.%Y %H:%M:%S"))
        )
        conn.commit()
        conn.close()
    except:
        pass

def rastgele_adres():
    return random.choice(SHOWROOM_ADRESLERI)

def hosgeldin_mail_gonder(email, ad_soyad=""):
    """Hoş geldin e-postası gönder"""
    try:
        msg = MIMEMultipart('alternative')
        msg['From'] = f"{SITE_ADI} <{SMTP_USER}>"
        msg['To'] = email
        msg['Subject'] = f"🎉 Sultan Mobilya'ya Hoş Geldiniz!"
        
        html = f"""
        <html><body style="font-family:Arial,sans-serif;background:#f3f4f6;padding:20px">
        <div style="max-width:600px;margin:0 auto;background:white;border-radius:16px;padding:40px;box-shadow:0 4px 20px rgba(0,0,0,.08)">
          <h1 style="color:#0A3D73;text-align:center;margin-bottom:20px">Hoş Geldiniz!</h1>
          <p style="color:#4b5563;line-height:1.7">Merhaba {escape(ad_soyad)},</p>
          <p style="color:#4b5563;line-height:1.7">Sultan Mobilya ailesine hoş geldiniz. Hesabınız başarıyla oluşturuldu.</p>
          
          <div style="background:#fef3c7;border:1px solid #fbbf24;border-radius:12px;padding:20px;margin:20px 0;text-align:center">
            <p style="color:#92400e;font-weight:bold;margin:0">🎁 Hoş Geldin Kampanyası</p>
            <p style="color:#78350f;margin:10px 0 0">İlk alışveriş talebinizde <strong>SULTAN10</strong> kupon kodunu kullanarak %10 indirim alın!</p>
          </div>
          
          <p style="color:#4b5563;line-height:1.7">Tüm ürünlerimizde:</p>
          <ul style="color:#4b5563;line-height:2">
            <li>✅ 2 Yıl Garanti</li>
            <li>🚛 Ücretsiz Teslimat</li>
            <li>🔧 Ücretsiz Kurulum</li>
          </ul>
          
          <p style="text-align:center;margin-top:30px">
            <a href="{SITE_URL}" style="background:#F5A623;color:#111;padding:12px 30px;text-decoration:none;border-radius:30px;font-weight:bold;display:inline-block">Alışverişe Başla</a>
          </p>
          
          <hr style="border:none;border-top:1px solid #e2e8f0;margin:30px 0">
          <p style="color:#9ca3af;font-size:12px;text-align:center">© {datetime.now().year} Sultan Mobilya</p>
        </div>
        </body></html>
        """
        
        msg.attach(MIMEText(html, 'html', 'utf-8'))
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=15)
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, email, msg.as_string())
        server.quit()
    except Exception as e:
        print(f"Mail hatası: {e}")

# ── VERİTABANI HAZIRLA ──

def db_hazirla():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    c.executescript("""
        CREATE TABLE IF NOT EXISTS kullanicilar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            sifre_hash TEXT NOT NULL,
            ad_soyad TEXT NOT NULL,
            telefon TEXT,
            adres TEXT,
            sehir TEXT,
            profil_resmi TEXT,
            uyelik_tarihi TEXT,
            son_giris TEXT,
            durum TEXT DEFAULT 'Aktif'
        );
        
        CREATE TABLE IF NOT EXISTS urunler (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kategori TEXT,
            ad TEXT,
            fiyat TEXT,
            resim TEXT,
            detay TEXT,
            ozellikler TEXT,
            stok_kodu TEXT,
            indirim_orani INTEGER DEFAULT 0,
            renk_secenekleri TEXT,
            stok INTEGER DEFAULT 10
        );
        
        CREATE TABLE IF NOT EXISTS siparisler (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            urun_adi TEXT,
            miktar INTEGER,
            toplam_fiyat TEXT,
            kupon_kodu TEXT,
            durum TEXT DEFAULT 'Beklemede',
            tarih TEXT,
            FOREIGN KEY(user_id) REFERENCES kullanicilar(id)
        );
        
        CREATE TABLE IF NOT EXISTS favoriler (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            urun_id INTEGER,
            UNIQUE(user_id, urun_id),
            FOREIGN KEY(user_id) REFERENCES kullanicilar(id),
            FOREIGN KEY(urun_id) REFERENCES urunler(id)
        );
        
        CREATE TABLE IF NOT EXISTS yorumlar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            urun_id INTEGER,
            user_id INTEGER,
            isim TEXT,
            yorum TEXT,
            puan INTEGER,
            tarih TEXT,
            FOREIGN KEY(urun_id) REFERENCES urunler(id),
            FOREIGN KEY(user_id) REFERENCES kullanicilar(id)
        );
        
        CREATE TABLE IF NOT EXISTS mesajlar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            isim TEXT,
            telefon TEXT,
            mesaj TEXT,
            urun_adi TEXT,
            durum TEXT DEFAULT 'Beklemede',
            tarih TEXT,
            FOREIGN KEY(user_id) REFERENCES kullanicilar(id)
        );
        
        CREATE TABLE IF NOT EXISTS ziyaretler (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            ip TEXT,
            sayfa TEXT,
            tarayici TEXT,
            tarih TEXT,
            FOREIGN KEY(user_id) REFERENCES kullanicilar(id)
        );
        
        CREATE TABLE IF NOT EXISTS kupon (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kod TEXT UNIQUE,
            indirim INTEGER,
            kullanim_hakki INTEGER DEFAULT 1,
            kullanildi INTEGER DEFAULT 0,
            son_tarih TEXT
        );
        
        CREATE TABLE IF NOT EXISTS ayarlar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            duyuru TEXT,
            duyuru_aktif INTEGER DEFAULT 0
        );
        
        CREATE INDEX IF NOT EXISTS idx_urun_ad ON urunler(ad);
        CREATE INDEX IF NOT EXISTS idx_urun_kat ON urunler(kategori);
        CREATE INDEX IF NOT EXISTS idx_user_email ON kullanicilar(email);
    """)
    conn.commit()
    
    # Varsayılan veri ekle
    if c.execute("SELECT COUNT(*) FROM ayarlar").fetchone()[0] == 0:
        c.execute("INSERT INTO ayarlar (duyuru, duyuru_aktif) VALUES (?, ?)",
                 ("Hoş geldiniz! Tüm ürünlerimizde ücretsiz teslimat.", 0))
    
    if c.execute("SELECT COUNT(*) FROM urunler").fetchone()[0] == 0:
        urunler = [
            ('koltuk', 'Sultan Premium Koltuk Takımı', '24.999 ₺',
             'https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=600',
             'Premium ithal kumaş', 'İthal Kumaş|HR Sünger', 'STK-KLT-01', 15, 'Bej,Gri,Lacivert', 8),
            ('sandalye', 'Ortopedik Sandalye', '6.999 ₺',
             'https://images.unsplash.com/photo-1592078615290-033ee584e267?w=600',
             'Ergonomik tasarım', 'Ergonomik', 'STK-SND-01', 20, 'Yeşil,Pembe', 12),
            ('dolap', 'Modern Yaşlı Dolabı', '18.500 ₺',
             'https://images.unsplash.com/photo-1558618666-fcd25c85cd64?w=600',
             'Sürgülü kapılar', 'Geniş|Aynalı', 'STK-DLP-01', 0, 'Beyaz,Wenge', 5),
            ('yatak_odasi', 'Royal Yatak Odası Seti', '54.999 ₺',
             'https://images.unsplash.com/photo-1505693416388-ac5ce068fe85?w=600',
             'Başlık+Komodin+Ayna', 'Masif Gürgen', 'STK-YTK-01', 5, 'Beyaz,Gold', 3),
        ]
        c.executemany(
            "INSERT INTO urunler (kategori, ad, fiyat, resim, detay, ozellikler, stok_kodu, indirim_orani, renk_secenekleri, stok) VALUES(?,?,?,?,?,?,?,?,?,?)",
            urunler
        )
    
    if c.execute("SELECT COUNT(*) FROM kupon").fetchone()[0] == 0:
        c.execute("INSERT INTO kupon (kod, indirim, kullanim_hakki, son_tarih) VALUES (?, ?, ?, ?)",
                 ('SULTAN10', 10, 100, '31.12.2026'))
    
    conn.commit()
    conn.close()

db_hazirla()

# ── CSS ──
STYLE = """
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }
body {
    font-family: 'Segoe UI', Arial, sans-serif;
    background: #f8fafc;
    color: #1a202c;
}
:root {
    --primary: #0A3D73;
    --secondary: #F5A623;
    --dark: #062b54;
    --light: #dceeff;
    --border: #e2e8f0;
}
.navbar {
    background: white;
    padding: 16px 0;
    border-bottom: 2px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 100;
}
.navbar-content {
    max-width: 1200px;
    margin: 0 auto;
    padding: 0 20px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
.logo {
    font-size: 22px;
    font-weight: 900;
    color: var(--primary);
}
.logo span { color: var(--secondary); }
nav a {
    color: var(--primary);
    text-decoration: none;
    margin: 0 15px;
    font-weight: 600;
    transition: color 0.2s;
}
nav a:hover { color: var(--secondary); }
.user-menu {
    display: flex;
    gap: 10px;
    align-items: center;
}
.btn {
    padding: 10px 20px;
    border-radius: 20px;
    text-decoration: none;
    font-weight: 700;
    border: none;
    cursor: pointer;
    transition: all 0.2s;
}
.btn-primary {
    background: var(--primary);
    color: white;
}
.btn-primary:hover {
    background: var(--dark);
    transform: translateY(-2px);
}
.btn-secondary {
    background: var(--secondary);
    color: #111;
    font-weight: 900;
}
.btn-secondary:hover {
    background: #d98811;
    transform: translateY(-2px);
}
.container {
    max-width: 1200px;
    margin: 0 auto;
    padding: 40px 20px;
}
.grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
    gap: 20px;
}
.product-card {
    background: white;
    border-radius: 16px;
    border: 1px solid var(--border);
    overflow: hidden;
    transition: all 0.3s;
    box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}
.product-card:hover {
    transform: translateY(-8px);
    box-shadow: 0 8px 20px rgba(0,0,0,0.12);
    border-color: var(--primary);
}
.product-image {
    width: 100%;
    height: 200px;
    object-fit: cover;
    background: var(--light);
}
.product-info {
    padding: 16px;
}
.product-name {
    color: var(--primary);
    font-weight: 900;
    margin-bottom: 8px;
    font-size: 14px;
}
.product-price {
    color: var(--secondary);
    font-size: 18px;
    font-weight: 900;
    margin-bottom: 12px;
}
.filters {
    background: white;
    padding: 20px;
    border-radius: 12px;
    margin-bottom: 30px;
    border: 1px solid var(--border);
}
.filter-group {
    margin-bottom: 20px;
}
.filter-title {
    font-weight: 900;
    color: var(--primary);
    margin-bottom: 10px;
    font-size: 13px;
    text-transform: uppercase;
}
.filter-option {
    padding: 8px;
    margin: 5px 0;
    cursor: pointer;
    border-radius: 6px;
    transition: all 0.2s;
}
.filter-option:hover {
    background: var(--light);
    padding-left: 12px;
}
.filter-option input {
    margin-right: 8px;
}
footer {
    background: var(--primary);
    color: white;
    padding: 40px 20px;
    text-align: center;
    margin-top: 60px;
}
</style>
"""

# ── ROUTES - KULLANICI HESAP ──

@app.route("/kayit", methods=["GET", "POST"])
def kayit():
    if session.get('user_id'):
        return redirect("/")
    
    if request.method == "POST":
        email = (request.form.get("email", "") or "").strip().lower()
        sifre = request.form.get("sifre", "")
        sifre_tekrar = request.form.get("sifre_tekrar", "")
        ad_soyad = temiz(request.form.get("ad_soyad", ""), 100)
        telefon = request.form.get("telefon", "").strip()
        
        if not email_gecerli(email):
            return redirect("/kayit?hata=email")
        
        if len(sifre) < 8 or not sifre_guclu(sifre):
            return redirect("/kayit?hata=sifre")
        
        if sifre != sifre_tekrar:
            return redirect("/kayit?hata=esles")
        
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            
            c.execute("SELECT id FROM kullanicilar WHERE email=?", (email,))
            if c.fetchone():
                conn.close()
                return redirect("/kayit?hata=var")
            
            sifre_hash = hash_password(sifre)
            c.execute(
                "INSERT INTO kullanicilar (email, sifre_hash, ad_soyad, telefon, uyelik_tarihi) VALUES (?, ?, ?, ?, ?)",
                (email, sifre_hash, ad_soyad, telefon, datetime.now().strftime("%d.%m.%Y %H:%M"))
            )
            conn.commit()
            user_id = c.lastrowid
            conn.close()
            
            session['user_id'] = user_id
            session.permanent = True
            
            threading.Thread(target=hosgeldin_mail_gonder, args=(email, ad_soyad), daemon=True).start()
            
            return redirect("/hesap?basarili=1")
        
        except Exception as e:
            print(f"Kayıt hatası: {e}")
            return redirect("/kayit?hata=sistem")
    
    csrf = csrf_olustur()
    hata = request.args.get("hata", "")
    hata_mesaj = {
        'email': '❌ Geçersiz e-posta adresi',
        'sifre': '❌ Şifre en az 8 karakter, 1 büyük harf, 1 rakam içermelidir',
        'esles': '❌ Şifreler eşleşmiyor',
        'var': '❌ Bu e-posta zaten kayıtlı',
        'sistem': '❌ Sistem hatası oluştu'
    }
    
    body = f"""
    <div class="navbar">
        <div class="navbar-content">
            <div class="logo">SULTAN<span>MOBİLYA</span></div>
            <nav>
                <a href="/">Ana Sayfa</a>
            </nav>
        </div>
    </div>
    
    <div style="display:flex;justify-content:center;align-items:center;min-height:calc(100vh - 72px);padding:20px;background:linear-gradient(135deg,var(--light),white)">
      <div style="background:white;padding:40px;border-radius:24px;width:100%;max-width:420px;box-shadow:0 24px 48px rgba(0,0,0,.12)">
        <h1 style="color:var(--primary);text-align:center;font-size:24px;font-weight:900;margin-bottom:10px">Kayıt Ol</h1>
        <p style="color:#64748b;text-align:center;margin-bottom:20px;font-size:14px">Sultan Mobilya ailesine katılın</p>
        
        {f'<div style="background:#fee2e2;border:1px solid #fca5a5;border-radius:10px;padding:12px;margin-bottom:16px;color:#991b1b;font-size:13px;font-weight:700">{hata_mesaj.get(hata, "")}</div>' if hata else ''}
        
        <form method="POST" style="display:flex;flex-direction:column;gap:12px">
          <input type="hidden" name="csrf_token" value="{csrf}">
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">AD-SOYAD</label>
            <input type="text" name="ad_soyad" required maxlength="100"
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          </div>
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">E-POSTA</label>
            <input type="email" name="email" required maxlength="150"
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          </div>
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">TELEFON</label>
            <input type="tel" name="telefon" maxlength="20"
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          </div>
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">ŞİFRE</label>
            <input type="password" name="sifre" required minlength="8"
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
            <small style="color:#64748b;display:block;margin-top:4px">Min 8 harf, 1 büyük harf, 1 rakam</small>
          </div>
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">ŞİFRE TEKRAR</label>
            <input type="password" name="sifre_tekrar" required minlength="8"
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          </div>
          
          <button type="submit" class="btn btn-secondary" style="margin-top:8px;width:100%">KAYIT OL</button>
        </form>
        
        <p style="text-align:center;margin-top:16px;color:#64748b;font-size:13px">
          Hesabınız var mı? <a href="/giris" style="color:var(--primary);font-weight:900;text-decoration:none">Giriş Yap</a>
        </p>
      </div>
    </div>
    """
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Kayıt Ol</title></head><body>{body}</body></html>"""

@app.route("/giris", methods=["GET", "POST"])
def giris():
    if session.get('user_id'):
        return redirect("/")
    
    if request.method == "POST":
        ip = request.remote_addr
        
        if not giris_izni_var(ip):
            return redirect("/giris?hata=engel")
        
        email = (request.form.get("email", "") or "").strip().lower()
        sifre = request.form.get("sifre", "")
        
        try:
            conn = sqlite3.connect(DB_PATH)
            user = conn.execute(
                "SELECT id, sifre_hash FROM kullanicilar WHERE email=?", (email,)
            ).fetchone()
            conn.close()
            
            if user and verify_password(sifre, user[1]):
                session['user_id'] = user[0]
                session.permanent = True
                return redirect(request.args.get("next", "/"))
            else:
                basarisiz_giris(ip)
                return redirect("/giris?hata=yanlis")
        
        except Exception as e:
            return redirect("/giris?hata=sistem")
    
    csrf = csrf_olustur()
    hata = request.args.get("hata", "")
    hata_mesaj = {
        'yanlis': '❌ E-posta veya şifre yanlış',
        'engel': '❌ Çok fazla deneme. 5 dakika sonra deneyin',
        'sistem': '❌ Sistem hatası'
    }
    
    body = f"""
    <div class="navbar">
        <div class="navbar-content">
            <div class="logo">SULTAN<span>MOBİLYA</span></div>
            <nav>
                <a href="/">Ana Sayfa</a>
            </nav>
        </div>
    </div>
    
    <div style="display:flex;justify-content:center;align-items:center;min-height:calc(100vh - 72px);padding:20px;background:linear-gradient(135deg,var(--light),white)">
      <div style="background:white;padding:40px;border-radius:24px;width:100%;max-width:420px;box-shadow:0 24px 48px rgba(0,0,0,.12)">
        <h1 style="color:var(--primary);text-align:center;font-size:24px;font-weight:900;margin-bottom:10px">Giriş Yap</h1>
        <p style="color:#64748b;text-align:center;margin-bottom:20px;font-size:14px">Hesabınıza giriş yapın</p>
        
        {f'<div style="background:#fee2e2;border:1px solid #fca5a5;border-radius:10px;padding:12px;margin-bottom:16px;color:#991b1b;font-size:13px;font-weight:700">{hata_mesaj.get(hata, "")}</div>' if hata else ''}
        
        <form method="POST" style="display:flex;flex-direction:column;gap:12px">
          <input type="hidden" name="csrf_token" value="{csrf}">
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">E-POSTA</label>
            <input type="email" name="email" required
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          </div>
          
          <div>
            <label style="font-weight:800;font-size:11px;color:var(--primary);display:block;margin-bottom:6px">ŞİFRE</label>
            <input type="password" name="sifre" required
                   style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none"
                   onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          </div>
          
          <button type="submit" class="btn btn-secondary" style="width:100%;margin-top:8px">GİRİŞ YAP</button>
        </form>
        
        <p style="text-align:center;margin-top:16px;color:#64748b;font-size:13px">
          Hesabınız yok mu? <a href="/kayit" style="color:var(--primary);font-weight:900;text-decoration:none">Kayıt Ol</a>
        </p>
      </div>
    </div>
    """
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Giriş Yap</title></head><body>{body}</body></html>"""

@app.route("/hesap")
@giris_gerekli
def hesap():
    user = get_current_user()
    if not user:
        return redirect("/giris")
    
    conn = sqlite3.connect(DB_PATH)
    siparisler = conn.execute(
        "SELECT id, urun_adi, toplam_fiyat, durum, tarih FROM siparisler WHERE user_id=? ORDER BY id DESC LIMIT 10",
        (user[0],)
    ).fetchall()
    conn.close()
    
    siparis_html = ""
    for s in siparisler:
        siparis_html += f"""
        <tr style="border-bottom:1px solid var(--border)">
          <td style="padding:12px">{s[0]}</td>
          <td style="padding:12px">{escape(s[1])}</td>
          <td style="padding:12px">{escape(s[2])}</td>
          <td style="padding:12px"><span style="background:#f0fdf4;color:#166534;padding:4px 10px;border-radius:20px;font-size:12px;font-weight:700">{s[3]}</span></td>
          <td style="padding:12px;font-size:12px;color:#64748b">{s[4]}</td>
        </tr>
        """
    
    body = f"""
    <div class="navbar">
        <div class="navbar-content">
            <div class="logo">SULTAN<span>MOBİLYA</span></div>
            <nav>
                <a href="/">Ana Sayfa</a>
                <a href="/cikis">Çıkış</a>
            </nav>
        </div>
    </div>
    
    <div style="max-width:1000px;margin:40px auto;padding:20px">
      <div style="background:white;padding:30px;border-radius:20px;margin-bottom:20px;border-top:5px solid var(--primary)">
        <div style="display:flex;align-items:center;gap:20px">
          <div style="width:80px;height:80px;background:linear-gradient(135deg,var(--primary),var(--secondary));border-radius:50%;display:flex;align-items:center;justify-content:center;color:white;font-size:40px">👤</div>
          <div>
            <h1 style="color:var(--primary);margin:0;font-size:24px">{escape(user[2])}</h1>
            <p style="color:#64748b;margin:5px 0">{escape(user[1])}</p>
            <p style="color:#64748b;margin:5px 0;font-size:12px">Üye olundu: {user[4]}</p>
          </div>
        </div>
      </div>
      
      <div style="background:white;padding:30px;border-radius:20px">
        <h2 style="color:var(--primary);margin-top:0">📋 Siparişlerim</h2>
        
        {f'''<table style="width:100%;border-collapse:collapse">
          <tr style="background:#f0f4f8;border-bottom:2px solid var(--primary)">
            <th style="padding:12px;text-align:left;font-weight:900;font-size:12px;color:var(--primary)">ID</th>
            <th style="padding:12px;text-align:left;font-weight:900;font-size:12px;color:var(--primary)">Ürün</th>
            <th style="padding:12px;text-align:left;font-weight:900;font-size:12px;color:var(--primary)">Fiyat</th>
            <th style="padding:12px;text-align:left;font-weight:900;font-size:12px;color:var(--primary)">Durum</th>
            <th style="padding:12px;text-align:left;font-weight:900;font-size:12px;color:var(--primary)">Tarih</th>
          </tr>
          {siparis_html or '<tr><td colspan="5" style="padding:30px;text-align:center;color:#64748b">Henüz sipariş yok</td></tr>'}
        </table>''' if siparisler else '<p style="color:#64748b;text-align:center;padding:30px">Henüz sipariş vermediniz.</p>'}
      </div>
    </div>
    
    <footer>
        <p>&copy; 2026 Sultan Mobilya - Tüm Hakları Saklıdır</p>
    </footer>
    """
    
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Hesabım</title></head><body>{body}</body></html>"""

@app.route("/cikis")
def cikis():
    session.clear()
    return redirect("/")

# ── ROUTES - ANA SAYFA ──

@app.route("/")
def index():
    ziyaret("Ana Sayfa")
    user = get_current_user()
    
    conn = sqlite3.connect(DB_PATH)
    urunler = conn.execute("SELECT id, ad, fiyat, resim, indirim_orani FROM urunler ORDER BY id DESC LIMIT 12").fetchall()
    conn.close()
    
    cards = ""
    for u in urunler:
        yf, ef = fiyat_hesapla(u[2], u[4])
        cards += f"""
        <div class="product-card">
          <img src="{escape(u[3])}" alt="{escape(u[1])}" class="product-image">
          <div class="product-info">
            <div class="product-name">{escape(u[1])}</div>
            <div class="product-price">{escape(yf)}</div>
            <a href="/urun/{u[0]}" class="btn btn-primary" style="width:100%;text-align:center;padding:8px;font-size:12px">İncele</a>
          </div>
        </div>
        """
    
    user_menu = f'<div class="user-menu"><span>👤 {escape(user[2])}</span><a href="/hesap" class="btn btn-primary" style="font-size:12px;padding:8px 16px">Hesabım</a><a href="/cikis" class="btn btn-primary" style="font-size:12px;padding:8px 16px">Çıkış</a></div>' if user else '<div class="user-menu"><a href="/giris" class="btn btn-primary">Giriş</a><a href="/kayit" class="btn btn-secondary">Kayıt</a></div>'
    
    body = f"""
    <div class="navbar">
        <div class="navbar-content">
            <div class="logo">SULTAN<span>MOBİLYA</span></div>
            <nav>
                <a href="/">Ana Sayfa</a>
                <a href="/urunler">Ürünler</a>
            </nav>
            {user_menu}
        </div>
    </div>
    
    <div style="background:linear-gradient(135deg,var(--dark),var(--primary));color:white;padding:80px 20px;text-align:center">
      <h1 style="font-size:clamp(28px,5vw,56px);font-weight:900;margin:0;line-height:1.2">Sultan Premium<br>Mobilya Koleksiyonu</h1>
      <p style="color:#cbd5e1;font-size:16px;margin:15px 0;max-width:600px;margin-left:auto;margin-right:auto">Zarafet ve kaliteyi evine getir. Ücretsiz teslimat ve kurulum.</p>
      <a href="#urunler" class="btn btn-secondary" style="margin-top:20px;font-size:14px">Koleksiyonu Keşfet</a>
    </div>
    
    <div id="urunler" class="container">
      <h2 style="color:var(--primary);font-size:28px;font-weight:900;text-align:center;margin-bottom:30px">🛋 Önerilen Ürünler</h2>
      <div class="grid">
        {cards}
      </div>
    </div>
    
    <footer>
        <p>&copy; 2026 Sultan Mobilya - Tüm Hakları Saklıdır</p>
    </footer>
    """
    
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Sultan Mobilya</title></head><body>{body}</body></html>"""

@app.route("/urunler")
def urunler():
    ziyaret("Ürünler")
    user = get_current_user()
    
    # Filtreleme parametreleri
    kategori = request.args.get('kategori', '')
    ara = request.args.get('ara', '').strip()
    fiyat_min = request.args.get('fiyat_min', type=int, default=0)
    fiyat_max = request.args.get('fiyat_max', type=int, default=1000000)
    sira = request.args.get('sira', 'onerilen')
    stok_filter = request.args.get('stok', 'hepsi')
    
    conn = sqlite3.connect(DB_PATH)
    query = "SELECT id, ad, fiyat, resim, indirim_orani, stok FROM urunler WHERE 1=1"
    params = []
    
    if kategori and kategori in TUM_KATEGORILER:
        query += " AND kategori=?"
        params.append(kategori)
    
    if ara:
        query += " AND (ad LIKE ? OR detay LIKE ?)"
        params.extend([f"%{ara}%", f"%{ara}%"])
    
    if stok_filter == 'stokta':
        query += " AND stok > 0"
    
    urunler = conn.execute(query, params).fetchall()
    conn.close()
    
    # Filtreleme
    filtered = []
    for u in urunler:
        try:
            fiyat = int("".join(filter(str.isdigit, u[2])))
            if fiyat_min <= fiyat <= fiyat_max:
                filtered.append(u)
        except:
            filtered.append(u)
    
    # Sıralama
    if sira == 'ucuz':
        filtered.sort(key=lambda x: int("".join(filter(str.isdigit, x[2]))) if x[2] else 0)
    elif sira == 'pahali':
        filtered.sort(key=lambda x: int("".join(filter(str.isdigit, x[2]))) if x[2] else 0, reverse=True)
    elif sira == 'yeni':
        filtered.sort(key=lambda x: x[0], reverse=True)
    elif sira == 'indirim':
        filtered.sort(key=lambda x: x[4] if x[4] else 0, reverse=True)
    
    cards = ""
    for u in filtered:
        yf, ef = fiyat_hesapla(u[2], u[4])
        stok_badge = f"<span style='background:#dc2626;color:white;padding:4px 8px;border-radius:6px;font-size:11px;font-weight:700'>Stok Yok</span>" if u[5] == 0 else f"<span style='background:#10b981;color:white;padding:4px 8px;border-radius:6px;font-size:11px;font-weight:700'>Stokta</span>"
        
        cards += f"""
        <div class="product-card">
          <img src="{escape(u[3])}" alt="{escape(u[1])}" class="product-image">
          <div class="product-info">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
              <div class="product-name">{escape(u[1])}</div>
              {stok_badge}
            </div>
            {f'<p style="color:#9ca3af;text-decoration:line-through;font-size:12px;margin:0 0 4px">{escape(ef)}</p>' if ef else ''}
            <div class="product-price">{escape(yf)}</div>
            <a href="/urun/{u[0]}" class="btn btn-primary" style="width:100%;text-align:center;padding:8px;font-size:12px">İncele</a>
          </div>
        </div>
        """
    
    kat_options = "".join(f'<option value="{k}" {"selected" if kategori==k else ""}>{v[0]} {v[1]}</option>' for k, v in TUM_KATEGORILER.items())
    
    user_menu = f'<div class="user-menu"><span>👤 {escape(user[2])}</span><a href="/hesap" class="btn btn-primary" style="font-size:12px;padding:8px 16px">Hesabım</a><a href="/cikis" class="btn btn-primary" style="font-size:12px;padding:8px 16px">Çıkış</a></div>' if user else '<div class="user-menu"><a href="/giris" class="btn btn-primary">Giriş</a><a href="/kayit" class="btn btn-secondary">Kayıt</a></div>'
    
    body = f"""
    <div class="navbar">
        <div class="navbar-content">
            <div class="logo">SULTAN<span>MOBİLYA</span></div>
            <nav>
                <a href="/">Ana Sayfa</a>
                <a href="/urunler">Ürünler</a>
            </nav>
            {user_menu}
        </div>
    </div>
    
    <div class="container">
        <h1 style="color:var(--primary);font-size:32px;font-weight:900;margin-bottom:20px">🛋 Ürün Kataloğu</h1>
        
        <div style="display:grid;grid-template-columns:250px 1fr;gap:20px">
            <div class="filters">
                <form method="GET" style="display:flex;flex-direction:column;gap:15px">
                    <div class="filter-group">
                        <div class="filter-title">Kategori</div>
                        <select name="kategori" style="width:100%;padding:8px;border:1px solid var(--border);border-radius:6px">
                            <option value="">Tümü</option>
                            {kat_options}
                        </select>
                    </div>
                    
                    <div class="filter-group">
                        <div class="filter-title">Arama</div>
                        <input type="text" name="ara" placeholder="Ürün ara..." value="{escape(ara)}" style="width:100%;padding:8px;border:1px solid var(--border);border-radius:6px">
                    </div>
                    
                    <div class="filter-group">
                        <div class="filter-title">Fiyat Aralığı</div>
                        <label class="filter-option"><input type="radio" name="fiyat_range" value="0-10000"> 0 - 10.000 ₺</label>
                        <label class="filter-option"><input type="radio" name="fiyat_range" value="10000-25000"> 10.000 - 25.000 ₺</label>
                        <label class="filter-option"><input type="radio" name="fiyat_range" value="25000-50000"> 25.000 - 50.000 ₺</label>
                        <label class="filter-option"><input type="radio" name="fiyat_range" value="50000+"> 50.000+ ₺</label>
                    </div>
                    
                    <div class="filter-group">
                        <div class="filter-title">Sıralama</div>
                        <select name="sira" style="width:100%;padding:8px;border:1px solid var(--border);border-radius:6px">
                            <option value="onerilen" {"selected" if sira=="onerilen" else ""}>Önerilen</option>
                            <option value="yeni" {"selected" if sira=="yeni" else ""}>En Yeni</option>
                            <option value="ucuz" {"selected" if sira=="ucuz" else ""}>En Düşük Fiyat</option>
                            <option value="pahali" {"selected" if sira=="pahali" else ""}>En Yüksek Fiyat</option>
                        </select>
                    </div>
                    
                    <div class="filter-group">
                        <div class="filter-title">Stok</div>
                        <label class="filter-option"><input type="radio" name="stok" value="hepsi" {"checked" if stok_filter=="hepsi" else ""}> Hepsi</label>
                        <label class="filter-option"><input type="radio" name="stok" value="stokta" {"checked" if stok_filter=="stokta" else ""}> Stokta Olan</label>
                    </div>
                    
                    <button type="submit" class="btn btn-secondary" style="width:100%">FİLTRELE</button>
                </form>
            </div>
            
            <div>
                <div style="margin-bottom:20px;color:#64748b">
                    <strong>{len(filtered)}</strong> ürün bulundu
                </div>
                <div class="grid" style="grid-template-columns:repeat(auto-fill,minmax(220px,1fr))">
                    {cards or '<p style="grid-column:1/-1;text-align:center;color:#64748b;padding:40px">🔍 Ürün bulunamadı</p>'}
                </div>
            </div>
        </div>
    </div>
    
    <footer>
        <p>&copy; 2026 Sultan Mobilya - Tüm Hakları Saklıdır</p>
    </footer>
    """
    
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Ürünler</title></head><body>{body}</body></html>"""

@app.route("/urun/<int:uid>")
def urun(uid):
    conn = sqlite3.connect(DB_PATH)
    u = conn.execute("SELECT id, ad, fiyat, resim, detay, indirim_orani, stok FROM urunler WHERE id=?", (uid,)).fetchone()
    conn.close()
    
    if not u:
        abort(404)
    
    user = get_current_user()
    yf, ef = fiyat_hesapla(u[2], u[5])
    
    user_menu = f'<div class="user-menu"><span>👤 {escape(user[2])}</span><a href="/hesap" class="btn btn-primary" style="font-size:12px;padding:8px 16px">Hesabım</a><a href="/cikis" class="btn btn-primary" style="font-size:12px;padding:8px 16px">Çıkış</a></div>' if user else '<div class="user-menu"><a href="/giris" class="btn btn-primary">Giriş</a><a href="/kayit" class="btn btn-secondary">Kayıt</a></div>'
    
    body = f"""
    <div class="navbar">
        <div class="navbar-content">
            <div class="logo">SULTAN<span>MOBİLYA</span></div>
            <nav>
                <a href="/">Ana Sayfa</a>
                <a href="/urunler">Ürünler</a>
            </nav>
            {user_menu}
        </div>
    </div>
    
    <div class="container">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:40px">
            <div>
                <img src="{escape(u[3])}" alt="{escape(u[1])}" style="width:100%;border-radius:16px;border:1px solid var(--border)">
            </div>
            <div>
                <h1 style="color:var(--primary);font-size:28px;font-weight:900;margin-bottom:15px">{escape(u[1])}</h1>
                <p style="color:#64748b;margin-bottom:20px;line-height:1.7">{escape(u[4])}</p>
                
                <div style="background:var(--light);padding:20px;border-radius:12px;margin-bottom:20px">
                    {f'<p style="color:#9ca3af;text-decoration:line-through;margin:0 0 5px">{escape(ef)}</p>' if ef else ''}
                    <p style="color:var(--primary);font-size:28px;font-weight:900;margin:0">{escape(yf)}</p>
                </div>
                
                <div style="background:{'#fee2e2' if u[6]==0 else '#f0fdf4'};border:1px solid {'#fca5a5' if u[6]==0 else '#bbf7d0'};padding:15px;border-radius:12px;margin-bottom:20px;color:{'#991b1b' if u[6]==0 else '#166534'};font-weight:700;font-size:14px">
                    {f"❌ Stokta yok" if u[6]==0 else f"✅ Stokta ({u[6]} adet)"}
                </div>
                
                <a href="/" class="btn btn-secondary" style="width:100%;text-align:center;padding:15px;font-size:14px">📩 Ürün İsteği Gönder</a>
            </div>
        </div>
    </div>
    
    <footer>
        <p>&copy; 2026 Sultan Mobilya - Tüm Hakları Saklıdır</p>
    </footer>
    """
    
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>{escape(u[1])}</title></head><body>{body}</body></html>"""

@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST":
        if request.form.get("kullanici") == ADMIN_USER and sifre_dogrula(request.form.get("sifre", ""), ADMIN_HASH):
            session['admin_logged_in'] = True
            return redirect("/admin-panel")
        return redirect("/admin?hata=1")
    
    if session.get('admin_logged_in'):
        return redirect("/admin-panel")
    
    csrf = csrf_olustur()
    body = f"""
    <div style="display:flex;justify-content:center;align-items:center;min-height:100vh;padding:20px;background:linear-gradient(135deg,var(--dark),var(--primary))">
      <div style="background:white;padding:40px;border-radius:24px;width:100%;max-width:380px;box-shadow:0 24px 48px rgba(0,0,0,.2)">
        <h1 style="color:var(--primary);text-align:center;font-size:22px;font-weight:900;margin-bottom:5px">SULTAN MOBİLYA</h1>
        <p style="color:#64748b;text-align:center;margin-bottom:20px;font-size:12px">Yönetim Paneli</p>
        
        <form method="POST" style="display:flex;flex-direction:column;gap:12px">
          <input type="hidden" name="csrf_token" value="{csrf}">
          <input type="text" name="kullanici" required placeholder="Kullanıcı Adı"
                 style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none" onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          <input type="password" name="sifre" required placeholder="Şifre"
                 style="width:100%;padding:11px 13px;border:2px solid var(--border);border-radius:10px;font-size:14px;outline:none" onfocus="this.style.borderColor='var(--primary)'" onblur="this.style.borderColor='var(--border)'">
          <button type="submit" class="btn btn-secondary" style="width:100%;font-size:14px">GİRİŞ YAP</button>
        </form>
      </div>
    </div>
    """
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Admin</title></head><body>{body}</body></html>"""

@app.route("/admin-panel")
@admin_gerekli
def admin_panel():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    istatistikler = {
        'toplam_urun': c.execute("SELECT COUNT(*) FROM urunler").fetchone()[0],
        'toplam_siparis': c.execute("SELECT COUNT(*) FROM siparisler").fetchone()[0],
        'toplam_kullanici': c.execute("SELECT COUNT(*) FROM kullanicilar").fetchone()[0],
    }
    conn.close()
    
    body = f"""
    <div style="background:var(--primary);color:white;padding:20px;text-align:center;margin-bottom:30px">
        <h1 style="margin:0;font-size:24px">SULTAN MOBİLYA - YÖNETİM PANELİ</h1>
    </div>
    
    <div style="max-width:1200px;margin:0 auto;padding:0 20px">
      <h1 style="color:var(--primary);font-size:32px;font-weight:900;margin-bottom:30px">📊 Kontrol Paneli</h1>
      
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:20px;margin-bottom:30px">
        <div style="background:white;padding:25px;border-radius:16px;border-top:4px solid var(--primary);box-shadow:0 2px 10px rgba(0,0,0,.05)">
          <p style="color:#64748b;font-size:12px;font-weight:700;text-transform:uppercase;margin:0 0 10px">Ürünler</p>
          <p style="color:var(--primary);font-size:32px;font-weight:900;margin:0">{istatistikler['toplam_urun']}</p>
        </div>
        <div style="background:white;padding:25px;border-radius:16px;border-top:4px solid #10b981;box-shadow:0 2px 10px rgba(0,0,0,.05)">
          <p style="color:#64748b;font-size:12px;font-weight:700;text-transform:uppercase;margin:0 0 10px">Siparişler</p>
          <p style="color:#10b981;font-size:32px;font-weight:900;margin:0">{istatistikler['toplam_siparis']}</p>
        </div>
        <div style="background:white;padding:25px;border-radius:16px;border-top:4px solid var(--secondary);box-shadow:0 2px 10px rgba(0,0,0,.05)">
          <p style="color:#64748b;font-size:12px;font-weight:700;text-transform:uppercase;margin:0 0 10px">Kullanıcılar</p>
          <p style="color:var(--secondary);font-size:32px;font-weight:900;margin:0">{istatistikler['toplam_kullanici']}</p>
        </div>
      </div>
      
      <a href="/cikis" class="btn btn-primary" style="background:#dc2626">Çıkış Yap</a>
    </div>
    """
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>Admin Paneli</title></head><body>{body}</body></html>"""

# ── HATA SAYFASİ ──

@app.errorhandler(404)
def hata_404(e):
    body = """
    <div style="display:flex;justify-content:center;align-items:center;min-height:100vh;text-align:center;padding:40px">
      <div><div style="font-size:80px;margin-bottom:20px">🔍</div>
      <h1 style="color:var(--primary);font-size:36px;font-weight:900">404</h1>
      <p style="color:#64748b;font-size:16px;margin:15px 0">Aradığınız sayfa bulunamadı.</p>
      <a href="/" class="btn btn-secondary">Ana Sayfaya Dön</a></div>
    </div>
    """
    return f"""<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width">{STYLE}<title>404</title></head><body>{body}</body></html>""", 404

if __name__ == "__main__":
    app.run(debug=False, host='0.0.0.0', port=5000)
