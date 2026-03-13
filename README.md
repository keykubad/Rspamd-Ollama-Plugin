# Ollama AI Spam Check Plugin for Rspamd / Rspamd için Ollama AI Spam Kontrol Eklentisi

[English](#english) | [Türkçe](#türkçe)

---

## 🇬🇧 English

### Overview
Advanced AI-powered spam detection plugin for Rspamd using Ollama LLM models. Features smart scanning, rate limiting, MIME filtering, and prompt injection protection.

### Features
- **AI-Powered Detection**: Uses Ollama LLM models (phi3, llama3, etc.) for intelligent spam analysis
- **Smart Scanning**: Only scans emails with score 4-10 AND (links OR attachments)
- **Rate Limiting**: Redis/Valkey-based IP/domain rate limiting (10 requests/minute default)
- **MIME Filtering**: Scans only risky attachment types (exe, doc, pdf, js, etc.)
- **Attachment Size Control**: Max 1MB attachment scanning
- **Prompt Injection Protection**: Delimiter-based user content separation
- **Multi-Model Consensus**: Supports multiple models for higher accuracy
- **Redis/Valkey Cache**: Caches results to avoid repeated scans
- **Detailed Logging**: Comprehensive debug and info logs
- **Category Detection**: Identifies spam types (phishing, scam, malware, etc.)

### Requirements
- Rspamd 3.12.1 or higher
- Ollama server with LLM models (phi3:mini recommended)
- Redis or Valkey server (optional but recommended)

### Installation

#### 1. Redis Configuration
```bash
# Create Redis configuration
nano /etc/rspamd/local.d/redis.conf
Add the following:

lua
# Redis/Valkey connection settings
servers = "127.0.0.1:6379";
timeout = 5s;
db = 0;
2. Plugin Installation
bash
# Copy plugin to Rspamd lua directory
cp ollama_ai.lua /etc/rspamd/lua.local.d/

# Set proper permissions
chmod 644 /etc/rspamd/lua.local.d/ollama_ai.lua
3. Plugin Configuration
bash
# Create plugin configuration
nano /etc/rspamd/local.d/ollama_ai.conf
Basic configuration:

lua
ollama_ai {
  # Ollama API
  url = "http://192.168.105.35:11434/api/generate";
  model = "phi3:mini";
  
  # Redis/Valkey (optional)
  redis = "127.0.0.1:6379";
  cache_prefix = "rsollama";
  
  # Smart scan settings
  scan_score_range = {4.0, 10.0};
  scan_if_has_links = true;
  scan_if_has_attachments = true;
  
  # Rate limiting
  rate_limit_enabled = true;
  rate_limit_requests = 10;
  rate_limit_window = 60;
  rate_limit_key = "ip";
  
  # Timeout
  timeout = 10s;
}
4. Restart Rspamd
bash
systemctl restart rspamd
Configuration Options
Option	Description	Default
url	Ollama API URL	http://192.168.105.35:11434/api/generate
model	LLM model(s) to use	phi3:mini
max_tokens	Max tokens for response	150
temperature	Model temperature (0.0 = deterministic)	0.0
timeout	HTTP request timeout	30s
cache_prefix	Redis cache prefix	rsollama
scan_score_range	Score range to scan	{4.0, 10.0}
scan_if_has_links	Scan if email has links	true
scan_if_has_attachments	Scan if email has attachments	true
rate_limit_enabled	Enable rate limiting	true
rate_limit_requests	Max requests per window	10
rate_limit_window	Time window in seconds	60
rate_limit_key	Rate limit key type (ip or domain)	ip
max_attachment_size_kb	Max attachment size to scan	1024
spam_threshold	Spam probability threshold	0.6
min_words	Minimum words to scan	5
max_content_words	Maximum words to send to AI	100
Advanced Configuration
Multi-Model Consensus
lua
model = {"phi3:mini", "llama3.2:3b", "mistral:7b"};
consensus_spam_boost = 0.15;
consensus_ham_reduce = 0.15;
no_consensus_action = "none";  # none, spam, ham, lowest_prob, highest_prob
Category Detection
lua
extra_symbols = {
  OLLAMA_PHISHING = { score = 3.0, category = "phishing" },
  OLLAMA_SCAM = { score = 3.0, category = "scam" },
  OLLAMA_MALWARE = { score = 3.0, category = "malware" },
}
Monitoring
Check Logs
bash
tail -f /var/log/rspamd/rspamd.log | grep OLLAMA
Check Redis/Valkey Keys
bash
valkey-cli -h 127.0.0.1 -p 6379 KEYS "rsollama*"
valkey-cli -h 127.0.0.1 -p 6379 KEYS "rl_ollama*"
Check Plugin Status
bash
rspamc symbols | grep OLLAMA
Troubleshooting
Redis Connection Issues
If you see Cannot get Redis connection:

bash
# Check Redis is running
systemctl status valkey-server

# Test connection
sudo -u _rspamd valkey-cli -h 127.0.0.1 -p 6379 ping

# Check Redis config
cat /etc/rspamd/local.d/redis.conf
Plugin Not Scanning
If emails are skipped with "score not in range":

Check email's spam score with rspamc symbols

Adjust scan_score_range if needed

Rate Limit Issues
Check rate limit counters: valkey-cli KEYS "rl_ollama*"

Adjust rate_limit_requests and rate_limit_window

Performance Impact
Without Redis: ~2-3 seconds per email

With Redis: <1 second for cached emails

Rate limiting: Prevents Ollama overload

Smart scanning: Reduces AI calls by 70-90%

Security Features
Prompt Injection Protection: Delimiters separate user content

MIME Filtering: Only scans risky attachments

Size Limits: Prevents DoS via large attachments

Rate Limiting: Prevents API abuse

Timeout Controls: Prevents hanging requests

🇹🇷 Türkçe
Genel Bakış
Rspamd için gelişmiş AI tabanlı spam tespit eklentisi. Ollama LLM modelleri kullanarak akıllı tarama, hız sınırlama, MIME filtreleme ve prompt injection koruması sağlar.

Özellikler
AI Tabanlı Tespit: Ollama LLM modelleri (phi3, llama3, vb.) ile akıllı spam analizi

Akıllı Tarama: Sadece skoru 4-10 arası VE (link VEYA ek) içeren emailleri tara

Hız Sınırlama: Redis/Valkey tabanlı IP/domain hız sınırlama (varsayılan 10 istek/dakika)

MIME Filtreleme: Sadece riskli ek tiplerini tara (exe, doc, pdf, js, vb.)

Ek Boyut Kontrolü: Maksimum 1MB ek taraması

Prompt Injection Koruması: Delimiter tabanlı kullanıcı içeriği ayırma

Çoklu Model Konsensus: Yüksek doğruluk için birden fazla model desteği

Redis/Valkey Önbellek: Tekrar eden taramaları önlemek için sonuçları önbellekleme

Detaylı Loglama: Kapsamlı debug ve info logları

Kategori Tespiti: Spam türlerini belirleme (phishing, scam, malware, vb.)

Gereksinimler
Rspamd 3.12.1 veya üzeri

Ollama sunucusu ve LLM modelleri (phi3:mini önerilir)

Redis veya Valkey sunucusu (opsiyonel ama önerilir)

Kurulum
1. Redis Konfigürasyonu
bash
# Redis konfigürasyon dosyasını oluştur
nano /etc/rspamd/local.d/redis.conf
Aşağıdaki satırları ekleyin:

lua
# Redis/Valkey bağlantı ayarları
servers = "127.0.0.1:6379";
timeout = 5s;
db = 0;
2. Eklenti Kurulumu
bash
# Eklentiyi Rspamd lua dizinine kopyala
cp ollama_ai.lua /etc/rspamd/lua.local.d/

# İzinleri ayarla
chmod 644 /etc/rspamd/lua.local.d/ollama_ai.lua
3. Eklenti Konfigürasyonu
bash
# Eklenti konfigürasyon dosyasını oluştur
nano /etc/rspamd/local.d/ollama_ai.conf
Temel konfigürasyon:

lua
ollama_ai {
  # Ollama API
  url = "http://192.168.105.35:11434/api/generate";
  model = "phi3:mini";
  
  # Redis/Valkey (opsiyonel)
  redis = "127.0.0.1:6379";
  cache_prefix = "rsollama";
  
  # Akıllı tarama ayarları
  scan_score_range = {4.0, 10.0};
  scan_if_has_links = true;
  scan_if_has_attachments = true;
  
  # Hız sınırlama
  rate_limit_enabled = true;
  rate_limit_requests = 10;
  rate_limit_window = 60;
  rate_limit_key = "ip";
  
  # Zaman aşımı
  timeout = 10s;
}
4. Rspamd'ı Yeniden Başlat
bash
systemctl restart rspamd
Konfigürasyon Seçenekleri
Seçenek	Açıklama	Varsayılan
url	Ollama API URL	http://192.168.105.35:11434/api/generate
model	Kullanılacak LLM model(ler)i	phi3:mini
max_tokens	Yanıt için maksimum token	150
temperature	Model sıcaklığı (0.0 = deterministik)	0.0
timeout	HTTP istek zaman aşımı	30s
cache_prefix	Redis önbellek öneki	rsollama
scan_score_range	Taranacak skor aralığı	{4.0, 10.0}
scan_if_has_links	Link varsa tara	true
scan_if_has_attachments	Ek varsa tara	true
rate_limit_enabled	Hız sınırlamayı aktif et	true
rate_limit_requests	Pencere başına maksimum istek	10
rate_limit_window	Zaman penceresi (saniye)	60
rate_limit_key	Hız sınırlama anahtar tipi (ip veya domain)	ip
max_attachment_size_kb	Taranacak maksimum ek boyutu	1024
spam_threshold	Spam olasılık eşiği	0.6
min_words	Taranacak minimum kelime	5
max_content_words	AI'ya gönderilecek maksimum kelime	100
Gelişmiş Konfigürasyon
Çoklu Model Konsensus
lua
model = {"phi3:mini", "llama3.2:3b", "mistral:7b"};
consensus_spam_boost = 0.15;
consensus_ham_reduce = 0.15;
no_consensus_action = "none";  # none, spam, ham, lowest_prob, highest_prob
Kategori Tespiti
lua
extra_symbols = {
  OLLAMA_PHISHING = { score = 3.0, category = "phishing" },
  OLLAMA_SCAM = { score = 3.0, category = "scam" },
  OLLAMA_MALWARE = { score = 3.0, category = "malware" },
}
İzleme
Logları Kontrol Et
bash
tail -f /var/log/rspamd/rspamd.log | grep OLLAMA
Redis/Valkey Anahtarlarını Kontrol Et
bash
valkey-cli -h 127.0.0.1 -p 6379 KEYS "rsollama*"
valkey-cli -h 127.0.0.1 -p 6379 KEYS "rl_ollama*"
Eklenti Durumunu Kontrol Et
bash
rspamc symbols | grep OLLAMA
Sorun Giderme
Redis Bağlantı Sorunları
Eğer Cannot get Redis connection hatası görüyorsanız:

bash
# Redis çalışıyor mu kontrol et
systemctl status valkey-server

# Bağlantı test et
sudo -u _rspamd valkey-cli -h 127.0.0.1 -p 6379 ping

# Redis konfigürasyonunu kontrol et
cat /etc/rspamd/local.d/redis.conf
Eklenti Tarama Yapmıyorsa
Eğer emailler "score not in range" ile atlanıyorsa:

rspamc symbols ile email'in spam skorunu kontrol edin

Gerekirse scan_score_range değerini ayarlayın

Hız Sınırlama Sorunları
Hız sınırlama sayaçlarını kontrol edin: valkey-cli KEYS "rl_ollama*"

rate_limit_requests ve rate_limit_window değerlerini ayarlayın

Performans Etkisi
Redis OLMADAN: Email başına ~2-3 saniye

Redis İLE: Önbelleklenmiş emailler için <1 saniye

Hız sınırlama: Ollama aşırı yüklenmesini önler

Akıllı tarama: AI çağrılarını %70-90 azaltır

Güvenlik Özellikleri
Prompt Injection Koruması: Delimiter'larla kullanıcı içeriğini ayırma

MIME Filtreleme: Sadece riskli ekleri tara

Boyut Limitleri: Büyük eklerle DoS saldırılarını önleme

Hız Sınırlama: API kötüye kullanımını önleme

Zaman Aşımı Kontrolleri: Asılı kalan istekleri önleme
