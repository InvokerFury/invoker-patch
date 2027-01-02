# Tutorial instalasi

[English](install.md)

Panduan ini dimulai dari mesin kosong sampai server berjalan, host pertama
terdaftar, dan patch job pertama selesai. Instalasinya memakai satu script, bisa
dengan Docker atau systemd. Untuk memasang secara manual, lihat
[panduan deployment](README.md).

1. [Pilih metode](#1-pilih-metode)
2. [Periksa kebutuhan](#2-periksa-kebutuhan)
3. [Pasang server](#3-pasang-server)
4. [Login](#4-login)
5. [Daftarkan host pertama](#5-daftarkan-host-pertama)
6. [Jalankan patch job pertama](#6-jalankan-patch-job-pertama)
7. [Upgrade, backup, hapus](#7-upgrade-backup-hapus)
8. [Kalau ada masalah](#8-kalau-ada-masalah)

## 1. Pilih metode

| | Docker | systemd |
|---|---|---|
| Bentuknya | Tiga container: PostgreSQL, API, worker | Dua service dan PostgreSQL dari sistem |
| Sistem server | Ubuntu, Debian, keluarga RHEL dengan Docker Engine | Ubuntu 24.04, Debian 12 dan 13, keluarga RHEL 9 dan 10 |
| Cocok kalau | Sudah terbiasa dengan container, atau sistemnya lebih lama | Ingin service biasa dan PostgreSQL sendiri |

Keduanya memakai nginx dengan TLS yang dipasang di mesin itu juga. Pakai satu
metode per mesin. Untuk mencoba keduanya, pakai dua VM, atau
[hapus](#hapus) yang pertama dengan `--purge` sebelum memasang yang kedua.

## 2. Periksa kebutuhan

### Server

| | Minimum (uji coba) | Sampai 100 host | Sampai 1.000 host |
|---|---|---|---|
| CPU, x86_64 | 2 core | 2 core | 4 core |
| Memori | 2 GB | 4 GB | 8 GB |
| Disk kosong (SSD) | 20 GB | 40 GB | 80 GB |

Ukuran ini rekomendasi yang sudah dilebihkan, berdasarkan pengukuran berikut:

- Memori worker paling tinggi 254 MB saat pertama kali mengunduh advisory
  vendor. Datanya lalu memakan 0,9 GB di database. Pengunduhan juga butuh
  sekitar 1 GB disk sementara.
- Host dengan banyak temuan terbuka menambah sekitar 7 MB di database. Dengan
  1.000 host seperti itu, database berukuran 8,6 GB dan API memakai kurang dari
  100 MB memori. Lihat [capacity](../operations/capacity.md).

### Host yang dikelola

Semua sistem yang didukung (keluarga RHEL 8 sampai 10, Debian, Ubuntu LTS)
dengan systemd, di x86_64 atau ARM 64-bit. Agent memakai sekitar 8 MB memori,
dibatasi 512 MB (untuk query package manager yang dijalankannya) dan seperempat core.

### Jaringan

| Dari | Ke | Port | Untuk |
|---|---|---|---|
| Browser, host | Server | TCP 443 | Dashboard dan pendaftaran host |
| Host | Server | TCP 8443 | Jalur agent (mutual TLS, tidak boleh lewat proxy TLS) |
| Server | Internet | TCP 443 | Data CVE, unduhan dari GitHub. Bisa juga lewat [outbound proxy](../operations/proxy.md) |
| Server | Server waktu (NTP) | UDP 123 | Membandingkan jam server, lihat [Time](../operations/time.md#time-servers-ntp) |
| Host | Repository paketnya | | Update |

Port 80 hanya mengalihkan ke HTTPS. Jam semua mesin harus sinkron: server
menolak agent yang jamnya berbeda lebih dari lima menit.

### Nama server

Browser dan agent memakai satu nama untuk server, misalnya
`patch.example.com`. Kalau tidak ada DNS, pakai IPv4 server yang tetap, atau
tambahkan nama itu ke `/etc/hosts` di setiap mesin. Nama ini tidak bisa diganti
nanti tanpa mengubah semua agent.

## 3. Pasang server

Ambil installer:

```bash
sudo apt install -y git        # keluarga RHEL: sudo dnf install -y git
git clone https://github.com/InvokerFury/invoker-patch.git
cd invoker-patch
```

Lalu jalankan **salah satu**, dengan nama atau IP servermu:

```bash
# Docker. Hapus --install-docker kalau Docker Engine sudah terpasang.
sudo ./deploy/scripts/install-server.sh docker --domain patch.example.com --install-docker

# systemd
sudo ./deploy/scripts/install-server.sh systemd --domain patch.example.com
```

Prosesnya beberapa menit. Yang dilakukan script:

1. memeriksa memori, disk, port dan sistem operasi sebelum mengubah apa pun;
2. mengambil rilis terbaru (untuk systemd, checksum SHA-256 diperiksa, juga
   tanda tangannya kalau `cosign` terpasang);
3. membuat database dengan password acak;
4. menjalankan API dan worker, lalu menunggu sampai keduanya sehat;
5. membuat administrator `admin` dengan password acak;
6. memasang nginx dengan sertifikat dari CA privat yang baru dibuat.

Kalau berhenti karena error, perbaiki penyebabnya lalu jalankan perintah yang
sama lagi.

### Opsi

| Opsi | Kegunaan |
|---|---|
| `--version X.Y.Z` | Memasang rilis ini, bukan yang terbaru |
| `--tls-cert FILE --tls-key FILE` | Memakai sertifikat sendiri, lihat di bawah |
| `--open-firewall` | Membuka 80, 443 dan 8443 di ufw atau firewalld yang aktif |
| `--no-nginx` | Memakai proxy TLS sendiri di depan `127.0.0.1:8080` |
| `--admin-user`, `--admin-password-file` | Menentukan sendiri administrator pertama |
| `--artifacts DIR` | systemd tanpa internet: ambil `SHA256SUMS`, `invoker-server-*.tar.gz` dan `invoker-web-*.tar.gz` dari sebuah folder |
| `INVOKER_DATABASE_URL=postgres://...` | systemd: environment variable untuk database PostgreSQL 15+ yang sudah ada |

### Sertifikat yang dipercaya browser

CA privat cukup untuk uji coba, tetapi browser akan memberi peringatan. Kalau
namanya publik, ambil sertifikat dulu, misalnya dari Let's Encrypt selagi port 80
masih kosong, lalu berikan filenya ke script:

```bash
sudo certbot certonly --standalone -d patch.example.com
sudo ./deploy/scripts/install-server.sh systemd --domain patch.example.com \
  --tls-cert /etc/letsencrypt/live/patch.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/patch.example.com/privkey.pem
```

nginx membaca file itu langsung dari tempatnya. Setelah sertifikat diperpanjang,
jalankan `systemctl reload nginx`. Perpanjangan dengan `--standalone` butuh
port 80 lagi; metode `--webroot` atau DNS dari certbot tidak.

### Letak file

| | Docker | systemd |
|---|---|---|
| Pengaturan | `/opt/invoker-patch/deploy/docker/.env` | `/etc/invoker/config.toml`, rahasia di `invoker.env` |
| Data | Volume Docker `invoker-patch_*` | Database PostgreSQL `invoker`, `/var/lib/invoker` |
| Menerapkan perubahan | `sudo docker compose up -d --no-build` | `sudo systemctl restart invoker-api invoker-worker` |
| Status | `sudo docker compose ps` | `systemctl status invoker-api invoker-worker` |
| Log | `sudo docker compose logs -f api worker` | `sudo journalctl -fu invoker-api -u invoker-worker` |

Jalankan perintah `docker compose` di `/opt/invoker-patch/deploy/docker`.
Sertifikat ada di `/etc/ssl/invoker`, CA privat di `/etc/invoker/tls`, dan
konfigurasi nginx di `/etc/nginx/conf.d/invoker-patch.conf`.

## 4. Login

1. Lihat passwordnya: `sudo cat /root/invoker-admin-password.txt`
2. Buka `https://patch.example.com`. Dengan CA privat, browser memberi
   peringatan; lanjutkan, atau impor `/etc/invoker/tls/ca.pem` ke browser.
3. Login sebagai `admin`, ganti password, lalu hapus filenya:
   `sudo rm /root/invoker-admin-password.txt`
4. Buka **Users → Add user** dan buat administrator kedua, misalnya `approver`.
   Pembuat patch job tidak bisa menyetujui job-nya sendiri.
5. Buka **CVE Intelligence** dan tunggu sumber datanya. Di pengujian kami,
   advisory vendor selesai dalam sekitar 5 menit. NVD butuh sekitar 20 menit
   saat pertama kali.

## 5. Daftarkan host pertama

1. Di dashboard, buka **Enroll Hosts**, isi nama token dan jumlah host, lalu klik
   **Create token**. Salin secret dan fingerprint CA: keduanya hanya tampil
   sekali.
2. Kalau memakai CA privat, salin `/etc/invoker/tls/ca.pem` dari server ke host,
   misalnya dengan `scp`. Jangan pernah menyalin `ca.key`.
3. Di host:

   ```bash
   V=0.11.0
   AGENT=invoker-agent-$V-$(uname -m)-linux-musl
   BASE=https://github.com/InvokerFury/invoker-patch/releases/download/v$V
   curl -fLO $BASE/$AGENT -fLO $BASE/invoker-deploy-$V.tar.gz -fLO $BASE/SHA256SUMS
   sha256sum --check --ignore-missing SHA256SUMS
   chmod +x $AGENT && tar xzf invoker-deploy-$V.tar.gz

   sudo INVOKER_ENROLL_TOKEN='ipe_...' ./deploy/scripts/install-agent.sh \
     --binary ./$AGENT \
     --server https://patch.example.com \
     --ca-fingerprint '<fingerprint dari dashboard>' \
     --api-ca-file ./ca.pem
   ```

   Hapus `--api-ca-file` kalau sertifikat server sudah dipercaya publik.

Dalam satu menit host tampil online di **Hosts**, lengkap dengan paket dan
servicenya. Rincian agent ada di [agent.md](agent.md).

## 6. Jalankan patch job pertama

Pakai host non-produksi yang VM-nya baru di-snapshot. Rollback tidak otomatis.

1. Sebagai `admin`, buka **Patch Jobs → New patch job**, pilih **Security updates
   only** dan host-nya, lalu klik **Plan job**. Tahap ini hanya dry-run.
2. Periksa daftar paket yang akan berubah.
3. Sebagai `approver`, di browser lain, buka job itu dan setujui.
4. Klik **Start rollout**. Job selesai kalau host berstatus **verified**, artinya
   inventaris baru sudah memastikan versi yang terpasang.

Maintenance window, canary, update kernel dan reboot dijelaskan di
[patching](../operations/patching.md). Cara memakai semua halaman ada di
[panduan penggunaan](../guide/README.id.md).

## 7. Upgrade, backup, hapus

### Upgrade

```bash
cd invoker-patch && git pull
sudo ./deploy/scripts/install-server.sh docker --version X.Y.Z      # atau systemd
```

Script membackup database dan kunci ke `/var/backups/invoker` lebih dulu.
Pengaturan dan data tetap ada. Versi lama tidak bisa dipasang di atas versi yang
lebih baru, karena migrasi database hanya berjalan maju. Tanpa `--version`,
perintah ini memperbaiki versi yang terpasang. Upgrade server dulu, baru agent.

### Backup

Untuk systemd, sebagai root di folder repo:

```bash
(set -a; . /etc/invoker/invoker.env; set +a
 DATABASE_URL=$INVOKER_DATABASE__URL deploy/scripts/backup.sh --state /var/lib/invoker /var/backups/invoker)
```

Untuk Docker, sebagai root di `/opt/invoker-patch/deploy/docker`:

```bash
umask 077; mkdir -p /var/backups/invoker
docker compose exec -T db pg_dump -U invoker -Fc --no-owner invoker > /var/backups/invoker/invoker.dump
docker compose exec -T api tar -C /var/lib/invoker -czf - pki secrets > /var/backups/invoker/invoker-state.tar.gz
```

Simpan salinannya di mesin lain. Cara memulihkan ada di
[disaster recovery](../operations/disaster-recovery.md).

### Hapus

```bash
sudo ./deploy/scripts/install-server.sh uninstall                 # pengaturan dan data tetap ada
sudo ./deploy/scripts/install-server.sh uninstall --purge --yes   # semuanya dihapus permanen
```

Backup serta paket nginx, PostgreSQL dan Docker tidak dihapus. Untuk menghapus
agent, lihat [agent.md](agent.md#uninstall).

## 8. Kalau ada masalah

| Masalah | Yang perlu dilakukan |
|---|---|
| `port ... is already in use` | Port dipakai service lain. Hentikan service itu, atau pakai `--no-nginx` kalau itu proxy-mu sendiri di 80 dan 443. |
| `offers PostgreSQL 14` (Ubuntu 22.04) | Pakai metode Docker, atau isi `INVOKER_DATABASE_URL`. |
| Dashboard tidak terbuka dari mesin lain | Periksa namanya dengan `ping`, dan TCP 443 di firewall atau security group. |
| Agent gagal mendaftar karena sertifikat | Berikan `ca.pem` yang benar lewat `--api-ca-file`, dan pakai nama yang persis sama dengan `--domain`. |
| Host terdaftar tetapi tetap offline | TCP 8443 terblokir atau lewat proxy TLS. Uji dengan `nc -vz patch.example.com 8443`, lalu baca `journalctl -u invoker-agent`. |
| Sumber CVE berstatus `failed` | Worker mencoba lagi sendiri, pertama setelah 5 menit. Sampai versi 0.2.0 dua sumber bisa saling mengunci saat pemuatan pertama, jadi satu kegagalan di awal itu wajar. Kalau terus gagal, periksa akses HTTPS ke internet dan log worker. |
| Sumber vendor gagal dengan `Read-only file system` | Instalasi Docker 0.2.0 yang dibuat tanpa script ini. Perbarui `docker-compose.yml` dari repo, supaya worker punya volume sementara. |
| Lupa password administrator | Administrator lain bisa membuat password sementara lewat [API](../guide/README.id.md#20-api). Kalau tidak ada, buat administrator baru dengan `create-admin`, lihat [panduan deployment](README.md). |

Saat melaporkan masalah, sertakan keluaran script, log dari
[Letak file](#letak-file), dan `cat /etc/os-release`. Hapus dulu token dan
password.
