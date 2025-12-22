# 🛡️ WireGuard VPN Yönetim Paneli (High-Performance Tunneling)

![Python](https://img.shields.io/badge/Python-3.9-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-Backend-green?style=for-the-badge&logo=flask)
![Docker](https://img.shields.io/badge/Docker-Containerized-blue?style=for-the-badge&logo=docker)
![WireGuard](https://img.shields.io/badge/Protocol-WireGuard-red?style=for-the-badge&logo=wireguard)
![SQLite](https://img.shields.io/badge/Database-SQLite-lightgrey?style=for-the-badge&logo=sqlite)

**Modern, güvenli ve web tabanlı bir VPN otomasyon ve yönetim altyapısı.**

Bu proje, geleneksel VPN protokollerinin (OpenVPN vb.) aksine, Linux çekirdeği (Kernel) seviyesinde çalışan yeni nesil **WireGuard** protokolünü temel alır. Kullanıcılar, terminal komutlarıyla uğraşmadan modern bir **Web Arayüzü** üzerinden güvenli ağ tünelleri oluşturabilir.

---

## 🚀 Projenin Amacı ve Teknik Vizyonu

VPN projelerinde genellikle yaşanan **"TCP Meltdown"** (aşırı gecikme) sorununu çözmek ve maksimum veri bütünlüğü sağlamak amacıyla bu projede **UDP Protokolü (Port 51820)** tercih edilmiştir.

Sistem, **"Control Plane" (Kontrol Düzlemi)** ve **"Data Plane" (Veri Düzlemi)** ayrımı prensibiyle tasarlanmıştır:
* **Python (Flask):** Sadece orkestrasyonu yapar (Kullanıcı ekle/sil, Anahtar üret).
* **Linux Kernel (WireGuard):** Gerçek veri trafiğini taşır.

Bu sayede, Python'un işlem hızı ağ trafiğinde bir darboğaz (bottleneck) oluşturmaz.

---

## ⚡ Temel Özellikler

- **🔒 Yüksek Güvenlik:** `Curve25519` ile asimetrik şifreleme ve güvenli el sıkışma (Handshake).
- **📱 QR Kod Entegrasyonu:** Mobil cihazlar (iOS/Android) için konfigürasyon dosyası yerine anında QR ile bağlanma.
- **🏎️ Kernel Seviyesi Performans:** User-space yerine Kernel-space'de çalışan WireGuard modülü.
- **📊 Canlı İzleme:** Sunucu kaynakları (CPU/RAM) ve ağ trafiğinin AJAX ile anlık takibi.
- **🐳 Dockerize Yapı:** Tüm bağımlılıkları (iptables, wireguard-tools) içeren izole konteyner yapısı.
- **🔄 Kesintisiz Roaming:** Kullanıcı IP adresi değişse bile (Wi-Fi'dan 4G'ye geçiş) bağlantı kopmaz.

---

## 🛠️ Kullanılan Teknolojiler ve Mimari

| Bileşen | Teknoloji | Açıklama |
| :--- | :--- | :--- |
| **Protokol** | **WireGuard (UDP)** | TCP yerine UDP kullanılarak düşük gecikme (Low Latency) sağlanmıştır. |
| **Backend** | **Python & Flask** | Web sunucusu ve API yönetimi. `subprocess` kütüphanesi ile sistem çağrıları yapılır. |
| **Ağ Yönetimi** | **IPtables & NAT** | Kullanıcı trafiğini sunucu IP'si arkasına gizlemek için `MASQUERADE` uygulanır. |
| **Veritabanı** | **SQLite & SQLAlchemy** | Kullanıcı ve anahtar yönetimi için hafif, dosya tabanlı veritabanı. |
| **DevOps** | **Docker Compose** | Proje, `privileged` modunda çalışarak sanal ağ arayüzü (`wg0`) oluşturur. |

---

## 📸 Ekran Görüntüleri

| Dashboard Genel Bakış | Kullanıcı & QR Yönetimi |
| :---: | :---: |
| *[Buraya Dashboard ekran görüntüsü ekleyebilirsiniz]* | *[Buraya QR Kod ekran görüntüsü ekleyebilirsiniz]* |

---

## ⚙️ Kurulum ve Çalıştırma

Proje Docker tabanlıdır. Tek komutla ayağa kaldırılabilir.

### 1. Projeyi Klonlayın
```bash
git clone [https://github.com/atakancetli/vpn-project.git](https://github.com/atakancetli/vpn-project.git)
cd vpn-project


docker-compose up -d --build

Tarayıcınızdan panele erişebilirsiniz:

URL: http://localhost:5000

Varsayılan Kullanıcı: admin

Varsayılan Şifre: admin123 (İlk kurulumda main.py içinde tanımlıdır)


Kullanıcı VPN'e bağlandığında şu adımlar gerçekleşir:

Handshake: İstemci ve Sunucu, Curve25519 anahtarlarıyla birbirini doğrular.

Tünelleme: Trafik şifrelenir ve UDP 51820 portundan sunucuya iletilir.

NAT (Masquerading): Sunucu, gelen paketi iptables NAT tablosu üzerinden geçirir.

📝 Lisans
Bu proje MIT Lisansı ile lisanslanmıştır. Eğitim ve geliştirme amaçlı özgürce kullanılabilir.
