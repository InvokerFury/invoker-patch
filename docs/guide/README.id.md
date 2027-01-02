# Panduan penggunaan

[English](README.md)

Cara memakai Invoker Unified Platform sehari-hari, halaman demi halaman. Panduan ini
dimulai setelah instalasi. Kalau server belum ada, mulai dari
[tutorial instalasi](../deployment/install.id.md).

Tampilan dashboard berbahasa Inggris, jadi nama menu dan tombol di sini ditulis
persis seperti di layar. Gambarnya berasal dari demo dengan data contoh.

**Mulai**
1. [Cara kerja](#1-cara-kerja)
2. [Pengaturan awal](#2-pengaturan-awal)
3. [Mengenal dashboard](#3-mengenal-dashboard)

**Pekerjaan harian**

4. [Host](#4-host)
5. [Paket, repository dan container](#5-paket-repository-dan-container)
6. [Kerentanan dan CVE](#6-kerentanan-dan-cve)
7. [Menerima risiko CVE](#7-menerima-risiko-cve)
8. [Patch job](#8-patch-job)
9. [Health check setelah patch](#9-health-check-setelah-patch)
10. [Restart service](#10-restart-service)
11. [Maintenance window dan jadwal](#11-maintenance-window-dan-jadwal)

**Bukti dan pemberitahuan**

12. [Compliance dan laporan](#12-compliance-dan-laporan)
13. [CIS benchmark](#13-cis-benchmark)
14. [Notifikasi dan tiket](#14-notifikasi-dan-tiket)

**Administrasi**

15. [User, role dan akses host](#15-user-role-dan-akses-host)
16. [Akun sendiri](#16-akun-sendiri)
17. [Audit log dan SIEM](#17-audit-log-dan-siem)
18. [Pengaturan, proxy dan integrasi](#18-pengaturan-proxy-dan-integrasi)
19. [Update agent](#19-update-agent)
20. [API](#20-api)

**Referensi**

21. [Rutinitas](#21-rutinitas)
22. [Pertanyaan dan masalah](#22-pertanyaan-dan-masalah)
23. [Istilah](#23-istilah)

## 1. Cara kerja

1. **Agent** di setiap server Linux melaporkan paket, service dan kebutuhan reboot.
2. Server membandingkannya dengan **data keamanan** dari distribusi, lalu menampilkan CVE yang masih terbuka.
3. Anda merencanakan **patch job**. Setiap host menjalankan dry-run dulu, yang tidak mengubah apa pun.
4. **Orang kedua** menyetujui rencana itu, persis seperti yang ditampilkan.
5. Host memasangnya dalam kelompok kecil. Inventaris baru lalu membuktikan bahwa versi barunya sudah terpasang.

Tiga aturan menjelaskan sebagian besar yang Anda lihat:

- **Tidak ada yang melakukan patch sendirian.** Pembuat patch job, restart service atau pengecualian CVE tidak bisa menyetujuinya sendiri.
- **Yang tidak diketahui ditampilkan sebagai tidak diketahui.** Host tanpa data berstatus "Not assessed", bukan "aman".
- **Tidak ada remote shell.** Dashboard hanya bisa menjalankan tindakan yang dijelaskan di sini.

## 2. Pengaturan awal

Lakukan sekali, dengan urutan ini.

| Langkah | Di mana | Alasannya |
|---|---|---|
| 1. Ganti password pertama | *My Account* | Password itu dibuat oleh installer |
| 2. Aktifkan login dua faktor | *My Account > Two-factor login* | Password yang dicuri saja jadi tidak cukup |
| 3. Tambah administrator kedua | *Users > Add user* | Patch job harus disetujui orang lain |
| 4. Periksa zona waktu | *Settings > Time* | Awalnya Asia/Jakarta (WIB) |
| 5. Tunggu data keamanan | *CVE Intelligence* | Sumber harus *Current* supaya hasilnya lengkap |
| 6. Daftarkan host pertama | *Enroll Hosts* | Lihat [Menambah host](#menambah-host) |
| 7. Buat grup | *Hosts > Groups* | Untuk filter, laporan, alert dan jadwal |
| 8. Tentukan tingkat kepentingan setiap host | Host > *Vulnerabilities* > *Host context* | Memengaruhi skor risiko dan urutan patch |
| 9. Buat channel | *Notifications > Channels* | Channel menerima semua alert. Tanpa channel, alert hanya tampil di dashboard |
| 10. Jalankan patch job kecil di host uji | *Patch Jobs* | Kenali alurnya sebelum produksi |

## 3. Mengenal dashboard

![Dashboard dengan angka monitoring, CVE menurut tingkat keparahan dan tabel server](../images/dashboard.png)

| Menu | Halaman |
|---|---|
| Overview | Dashboard, Approvals, Notifications |
| Monitoring | Resource usage, Applications, Hosts, Containers, Service checks, Websites & domains, Availability (SLA), Network devices, Maintenance |
| AIOps | Ask AI, Runbooks |
| Vulnerabilities & patching | Vulnerabilities (termasuk Accepted CVEs), CVE Intelligence, Patch Jobs (termasuk Service restarts, Schedules, Maintenance windows), Packages, Repositories |
| Compliance | Patch compliance, PCI DSS & ISO 27001 (termasuk Evidence, Findings), Risk register, CIS Benchmarks, Reports |
| Platform | Enroll Hosts, Agent Updates, Integrations, AI Settings, Customers (hanya operator), Users, Roles, Audit Log, My Account, Settings |

*Overview* dan *Monitoring* selalu terbuka. Klik nama grup lain untuk membukanya; grup yang tadinya terbuka akan tertutup.

Dashboard diawali satu kalimat: *Everything is running*, atau berapa masalah yang perlu diperhatikan, beserta daftarnya. Di bawahnya ada angka monitoring, lalu update dan vulnerability beserta CVE yang masih terbuka menurut tingkat keparahannya, tabel server beserta pemakaian server yang Anda klik, dan grafik riwayat. Klik sebuah angka untuk membuka halamannya. *Not available* berarti belum ada yang dipasang atau diukur di sana, jadi bukan berarti tidak ada masalah.

Klik **How to fix** di samping sebuah masalah. Anda melihat artinya, langkah untuk memperbaikinya, dan tombol untuk yang bisa dilakukan dari sini, misalnya **Read its log** (baca log), **Restart it** (restart), atau **Turn it off** (matikan). Yang hanya membaca langsung jalan dengan satu klik. Untuk perubahan, Anda melihat dulu apa yang akan dilakukan server, lalu klik **Ask for approval**, dan orang kedua menyetujuinya. Hasilnya muncul di panel yang sama. Kalau Anda mengelola platform ini sendirian, isi `allow_self_approval = true` di bawah `[patching]` pada konfigurasi: tombolnya menjadi **Run now**. Dengan itu Anda juga bisa menyetujui patch job Anda sendiri.

![Masalah dengan langkahnya, dan apa yang akan dilakukan server sebelum perubahan dimulai](../images/guide/how-to-fix.png)

**History** menampilkan CPU dan memori, load, jaringan, disk, atau jumlah host yang melapor, dari 24 jam sampai 90 hari. **Problem history** menghitung masalah per hari dan menunjukkan berapa lama masalah terakhir berlangsung.

- Anda hanya melihat halaman dan tombol yang diizinkan oleh role Anda.
- **Ctrl K** mencari host, paket, CVE dan patch job.
- Ikon **✦** di bagian atas membuka *Ask AI* di samping halaman yang sedang Anda buka. Di halaman sebuah host, AI langsung mendiagnosis host itu.
- **Live** di bagian atas berarti halaman diperbarui sendiri. **Timed** berarti halaman dimuat ulang secara berkala.
- Ikon matahari, bulan atau tetes air memilih tema: **Dark**, **Light** atau **Blue**.
- Menu di samping **Refresh** di dashboard mengatur seberapa sering datanya dimuat ulang sendiri: **Live** (begitu ada perubahan, dan setiap menit), setiap 30 detik sampai setiap jam, atau **Off**. Hanya untuk browser Anda.
- Di bawah nama Anda di kiri bawah ada versi server. Tanda **!** kuning di sampingnya berarti ada rilis yang lebih baru; klik untuk membaca isinya. Hanya administrator yang melihatnya, dan tidak ada yang dipasang otomatis.
- **Customize** di dashboard mengatur panel yang tampil, hanya untuk browser Anda.
- Waktu tampil menurut zona waktu di *Settings > Time*, awalnya WIB. Hari yang dihitung, misalnya di *Availability (SLA)*, bertanda *UTC*.

## 4. Host

![Daftar host dengan status, update dan risiko](../images/guide/hosts.png)

### Menambah host

![Formulir token pendaftaran](../images/guide/enroll.png)

1. Buka **Enroll Hosts**. Isi nama, jumlah host yang boleh memakai token, dan masa berlakunya dalam jam. Klik **Create token**.
2. Salin perintah yang tampil. Secret hanya muncul **sekali**.
3. Jalankan sebagai administrator di setiap host Linux. Kalau server memakai CA privat, salin dulu `ca.pem` ke host seperti dijelaskan di halaman itu. Jangan pernah menyalin `ca.key`.
4. Dalam satu menit host tampil di **Hosts**.

Host harus bisa menjangkau server di TCP 443 dan 8443. Klik **Revoke** pada token yang tidak dipakai lagi; host yang sudah terdaftar tetap bekerja. Setiap clone dari satu template VM menjadi host sendiri. Pasang agent di template tanpa mendaftarkannya, lihat [Identity](../deployment/agent.md#identity). Kalau lewat proxy, lihat [Outbound proxy](../operations/proxy.md#agents).

### Membaca halaman host

Klik nama host untuk membukanya.

| Tab | Isinya |
|---|---|
| Overview | Sistem, akhir masa dukungan, kondisi agent, service yang perlu di-restart |
| Updates | Update yang tersedia; *Security only* hanya menampilkan update keamanan |
| Metrics | Pemakaian CPU, memori, disk dan jaringan saat ini dan dari waktu ke waktu, serta proses dengan pemakaian tertinggi |
| Vulnerabilities | Temuan terbuka di host ini, serta kepentingan, environment dan grupnya |
| Packages, Package history | Paket yang terpasang, serta apa yang berubah dan kapan |
| Repositories | Asal paketnya |
| Services | Hasil service check; service yang berjalan, gagal, atau masih memakai file lama |
| Docker | Container dan image, hanya baca |
| CIS benchmark | Hasil scan terakhir |
| System | Hardware, disk dan jaringan |
| Identity | Yang membuat mesin ini dikenali sebagai satu host, dan mesin lain yang memakai identitasnya |
| Monitoring & security | Data dari Wazuh, kalau terhubung |

**Refresh** memuat ulang halaman. **Plan patch job** membuat job untuk host ini.

### Pemakaian resource

![Tabel server dengan resource server yang dipilih](../images/guide/infrastructure.png)

**Resource usage** di menu *Monitoring* menampilkan daftar server dengan alamat IP, uptime, memori, load, CPU, memori bebas, partisi terpenuh dan status; partisi yang paling penuh ada di atas. Klik judul kolom untuk mengurutkan, atau pilih aplikasi untuk melihat server miliknya saja. Klik sebuah server untuk melihat pemakaiannya di bawah tabel. Server berstatus *Critical* mulai 90 % dan *Warning* mulai 80 %; untuk CPU dipakai rata-rata 15 menit. **All figures** membuka halaman server itu, dengan grafik dari satu jam sampai 90 hari, filesystem, disk, antarmuka jaringan, dan masalah yang pernah terjadi.

Di tab *Metrics* sebuah host, klik nama filesystem, disk, atau kartu jaringan untuk melihat history-nya sendiri.

**Filesystems that will be full** menampilkan filesystem yang diperkirakan penuh dalam 90 hari, beserta rentang tanggal kemungkinannya. Host perlu riwayat 8 hari penuh lebih dulu. Alert muncul saat CPU atau memori bertahan di 90 % selama 15 menit, saat load bertahan di 2 per core prosesor, saat filesystem mencapai 90 %, dan saat filesystem diperkirakan penuh dalam 7 hari. Administrator dapat mengubah batas ini; lihat [host metrics](../operations/host-metrics.md).

Halaman host juga menampilkan sudah berapa lama host menyala, jumlah proses, file yang terbuka, user yang login, dan apakah jamnya tepat. Alert dikirim untuk swap, inode, disk yang lambat, filesystem yang berubah menjadi read-only, kartu jaringan yang kehilangan koneksi, dan jam yang salah. Kalau host di-reboot atau daftar akunnya berubah, Anda diberi tahu satu kali. Fitur ini butuh agent versi 0.8 atau lebih baru.

*Not reporting* berarti host memakai agent yang lebih lama dari 0.7. *No recent data* berarti host mati atau agent-nya tidak bisa terhubung. Kalau host tidak terdengar selama 3 menit, statusnya menjadi *Offline* dan alert dikirim; alert itu selesai sendiri saat host kembali. Server yang dipasang sebelum 0.11 mungkin masih memakai 5 menit. Selengkapnya: [Host metrics](../operations/host-metrics.md).

### Service check

![Service check dan hasilnya](../images/guide/service-checks.png)

Service check menentukan apa yang harus berfungsi, dan mengirim alert kalau tidak. Tanpa check, hanya service yang crash yang mengirim alert, bukan service yang dihentikan.

1. Buka **Monitoring > Service checks > Add check**.
2. Isi nama dan pilih yang diperiksa: service, proses, port, halaman web, sertifikat TLS, atau teks di file log.
3. Pilih grup host atau environment, atau kosongkan keduanya untuk semua host. Klik **Save**.

Host mengambil check itu dalam satu sampai dua menit. Alert muncul setelah dua kali gagal berturut-turut dan selesai sendiri. *Agent too old* berarti agent di host belum mengenal check ini; perbarui agent-nya. Untuk file log, misalnya `Out of memory` di `/var/log/messages`, hanya baris baru yang dihitung, dan alert selesai kalau teks itu tidak ditulis lagi selama jumlah menit yang Anda tentukan. Selengkapnya: [Service checks](../operations/service-checks.md).

### Websites & domains

![Website, port, sertifikat, dan domain](../images/guide/websites-domains.png)

Di sini server Invoker sendiri yang memeriksa apa yang dilihat pengguna Anda dari luar: website, port, sertifikat SSL, dan pendaftaran domain.

1. Buka **Monitoring > Websites & domains > Add check**.
2. Pilih yang diperiksa, lalu isi nama dan alamatnya. Untuk domain, isi sesuai pendaftarannya, misalnya `example.co.id`, tanpa `www`.
3. Untuk sertifikat atau domain, tentukan berapa hari sebelum berakhir alert dikirim. Klik **Save**.

Hasil pertama muncul dalam satu menit. Alert muncul setelah dua kali gagal berturut-turut dan selesai sendiri. **History** menampilkan uptime dan waktu respons website atau port. *Unknown* berarti registry domain tidak menjawab atau tidak memberi tanggal berakhir; status ini tidak mengirim alert. Selengkapnya: [External checks](../operations/external-checks.md).

### Applications

![Aplikasi dengan server, alamat IP dan statusnya](../images/guide/applications.png)

Beri satu nama untuk server, website dan domain yang saling terkait, misalnya *Toko online*.

1. Buka **Monitoring > Applications**, lalu klik **Add application**.
2. Isi nama, cari dan centang servernya, lalu centang website dan domainnya.
3. Klik **Save**.

Halaman itu menampilkan status seluruh aplikasi, alamat IP setiap server, dan uptime bulan ini. Menghapus aplikasi hanya menghapus pengelompokannya. Selengkapnya: [Applications](../operations/applications.md).

### Availability (SLA)

**Monitoring > Availability (SLA)** menunjukkan berapa lama setiap server, website dan port aktif. Masing-masing punya tab sendiri; tab ketiga menampilkan aplikasi Anda.

1. Pilih bulan dan target Anda, misalnya 99.9%.
2. Baca daftarnya: yang paling buruk ada di atas. *Met* dan *Missed* membandingkan downtime dengan batas dari target. Setiap garis di *By day* adalah satu hari.
3. Klik **Download PDF** untuk laporan, atau **CSV** untuk spreadsheet.

Supaya terkirim setiap bulan, buka **Reports**, klik **New schedule**, lalu pilih *Availability (SLA)*. Downtime selama maintenance atau saat Invoker melakukan patching ditampilkan sebagai *planned* dan tidak menurunkan uptime. Host diukur sejak versi yang punya halaman ini; waktu yang tidak terukur tidak pernah dihitung sebagai uptime. Selengkapnya: [Availability](../operations/availability.md).

### Maintenance

Jadwalkan maintenance sebelum mengerjakan sebuah host, supaya tidak ada notifikasi yang tidak perlu.

1. Buka **Monitoring > Maintenance**, lalu klik **Plan maintenance**. Untuk satu host, tombol yang sama ada di menu halaman host itu.
2. Isi nama, pilih **Once** (sekali) atau **Every week** (setiap minggu), lalu atur waktunya.
3. Pilih host, grup, environment, website atau perangkat jaringan, atau **Everything** untuk semuanya.

Selama waktu itu, masalah tampil dengan tanda *in maintenance* dan notifikasinya ditahan. Setelah selesai, Anda diberi tahu apa yang masih bermasalah. Selesai lebih cepat? Klik **End now**. Alert tentang akun, kerentanan dan patch job selalu dikirim. Selengkapnya: [Maintenance periods](../operations/maintenance.md).

### Satu gangguan, satu notifikasi

Kalau sebuah switch mati, semua yang ada di belakangnya ikut tidak terjangkau. Buka **Notifications > Dependencies**, klik **Add dependency**, pilih switch itu sebagai *In front*, lalu pilih server, grup dan website yang dijangkau lewat switch itu. Selama switch mati, Anda hanya diberi tahu tentang switch itu. Alert lain tetap terlihat dengan tanda *message waits*, dan dikirim kalau masalahnya masih ada 5 menit setelah switch hidup lagi. Pastikan ada alert rule yang mencakup switch itu. Selengkapnya: [Alert dependencies](../operations/alert-dependencies.md).

### Network devices

![Sebuah switch dengan port-portnya](../images/guide/network-devices.png)

Server Invoker membaca switch, router, firewall, dan access point lewat SNMP. Tidak ada yang diubah di perangkat.

1. Di perangkat, aktifkan SNMP dengan login yang hanya bisa membaca, dan izinkan alamat server Invoker.
2. Buka **Monitoring > Network devices > Add device**. Isi nama, alamat, dan login. Pakai versi 3 jika perangkat mendukungnya. Klik **Save**.
3. Buka perangkat itu dan klik **Watch** pada port yang penting, misalnya uplink. **Watch all ports that are up** memilih semuanya sekaligus.

Alert muncul jika perangkat tidak menjawab dua kali berturut-turut, dan jika port yang dipantau mati atau punya banyak error. Port lain tidak mengirim alert. **Traffic** menampilkan trafik sebuah port sampai 30 hari ke belakang; perlu dua kali pembacaan dulu. Perangkat tidak menjawab? Lihat [Network devices](../operations/network-devices.md#no-answer).

### Ask AI

![Pertanyaan ke AI dan jawabannya](../images/guide/ask-ai.png)

Tanyakan apa saja tentang host Anda dalam bahasa Anda sendiri. AI hanya membaca, dan hanya data yang boleh Anda lihat. Fitur ini mati sampai administrator mengaktifkannya:

1. Buka **Platform > AI Settings > Add provider**. Pilih penyedia, isi nama model dan API key, lalu klik **Save** dan **Test**.
2. Klik **Turn on and limits**, centang **AI is on**, dan tentukan batas token dan biaya.

Setelah itu buka **AIOps > Ask AI**, tulis pertanyaan, lalu klik **Ask**. Jawaban muncul dalam beberapa detik sampai beberapa menit, lengkap dengan link ke data yang menjadi dasarnya. Periksa jawaban penting di sana, karena AI bisa salah.

Pertanyaan dan data yang dicari untuk menjawabnya, misalnya nama dan alamat host, dikirim ke penyedia AI. Password, token, alamat email, dan nomor kartu dalam bentuk yang dikenal dihapus lebih dulu. Selengkapnya: [AI](../operations/ai.md).

### Diagnosis host

![Diagnosis dengan fakta, dugaan penyebab dan langkah berikutnya](../images/guide/diagnosis.png)

Kalau sebuah host bermasalah, klik **Diagnose** di halamannya, atau buka alert di **Notifications** lalu klik **Diagnose** di sana. Tulis apa yang Anda lihat kalau mau, lalu klik **Diagnose** lagi. Hasilnya memakai bahasa yang Anda tulis.

Hasilnya terdiri dari empat bagian: apa yang terlihat di data, dugaan penyebab, apa yang belum diketahui, dan apa yang bisa Anda lakukan. Penyebab adalah dugaan AI, jadi periksa data pendukungnya sebelum bertindak. AI tidak mengubah apa pun. AI bisa menyarankan runbook: **Prepare** membuka formulir yang sudah terisi, dan Anda yang memutuskan. Selengkapnya: [AI](../operations/ai.md#diagnosis).

### Runbook

![Hasil setiap langkah sebuah runbook](../images/guide/runbook-run.png)

Runbook adalah daftar langkah tetap yang dijalankan host, misalnya membaca log, menguji konfigurasi, me-restart service, atau mematikan service yang gagal. Buka **AIOps > Runbooks**.

1. Klik **Run runbook** di sana atau di halaman host. Pilih host, runbook, dan service kalau diminta.
2. Baca langkah-langkahnya di **What the host will do**, lalu klik **Run** atau **Request**.
3. Runbook yang hanya membaca langsung berjalan. Runbook yang me-restart atau mematikan service menunggu sampai orang kedua mengklik **Approve** di detailnya.
4. Hasil setiap langkah muncul di panel. Semua run ada di **Runs**.

**Add runbook** atau **Make a copy** membuat runbook Anda sendiri. Output bisa berisi baris log, jadi dihapus setelah 30 hari. Selengkapnya: [Runbook](../operations/runbooks.md).

### Kepentingan, environment dan grup

Buka tab *Vulnerabilities* di host. Di bagian **Host context**, tentukan kepentingan bisnis (criticality), apakah host bisa dijangkau dari internet, environment (misalnya `production`) dan grupnya, lalu klik **Save**. Skor risiko temuannya langsung dihitung ulang.

Untuk mengelola grup, buka **Hosts > Groups**: **New group**, lalu **Members**. Satu host boleh masuk beberapa grup.

### Beberapa host sekaligus

Centang host di daftar, lalu pilih **Plan patch job** atau **Reassess**. Filter mempersempit daftar menurut status, update, sistem, grup dan environment. **Export CSV** menyimpan daftarnya.

### Mesin clone dan identitas

Tab *Identity* sebuah host menunjukkan apakah ada mesin lain yang mengganggunya. **Identity problem** di atas daftar host hanya menampilkan host seperti itu.

| Status | Artinya | Yang perlu dilakukan |
|---|---|---|
| Healthy | Satu mesin, satu host | Tidak ada |
| Shared identity | Beberapa clone punya machine-id atau VM UUID yang sama. Tetap dihitung sebagai host terpisah | **Mark as reviewed**, atau beri setiap clone machine-id sendiri |
| Identity conflict | Ada mesin lain yang di-clone bersama file agent milik host ini. Laporannya ditolak | Daftarkan mesin itu sebagai host sendiri |
| Agent too old to tell | Agent lebih lama dari 0.11 | Upgrade agent-nya |

- **Ada mesin yang tidak muncul di daftar?** Ikuti [Machines that are missing from the list](../deployment/agent.md#machines-that-are-missing-from-the-list).
- **Nama host berubah?** Nama baru tampil sendiri setelah heartbeat berikutnya.
- **Disk diganti, atau agent terhapus?** Klik **Create recovery token** lebih dulu dan jalankan perintah yang tampil, supaya riwayat host tetap ada.

### Mengeluarkan host

Buka host, lalu menu **⋯** > **Revoke agent**. Host langsung terputus. Host itu tidak bisa melapor atau di-patch sampai didaftarkan lagi dengan token baru dan `--reenroll`. Setelah itu ia kembali sebagai host yang sama. Program agent tetap ada di host; [hapus di sana](../deployment/agent.md#uninstall).

## 5. Paket, repository dan container

- **Packages** menampilkan semua paket di semua host. Klik satu paket untuk melihat host dan versinya, lalu **Plan an update for this package** untuk memperbarui paket itu saja. Paket yang dibutuhkannya bisa ikut masuk rencana.
- **Repositories** menampilkan sumber paket yang dipakai, yang dimatikan, dan yang masih memakai HTTP biasa.
- **Containers** menampilkan container Docker di semua host. Pakai filter *With a problem* untuk mencari yang tidak sehat atau terus restart. Kolom CPU dan Memory menunjukkan pemakaian saat ini; klik nama container untuk melihat history, atau pakai *Order* untuk mengurutkan dari pemakaian tertinggi. Halaman ini hanya baca: tidak ada yang dijalankan, dihentikan atau diunduh. Paket di dalam image tidak dipindai. Selengkapnya: [Docker monitoring](../operations/docker.md).

## 6. Kerentanan dan CVE

![Kerentanan menurut severity dan risiko](../images/guide/vulnerabilities.png)

**Vulnerabilities** menampilkan yang terbuka di host *Anda*. **CVE Intelligence** adalah katalog semua CVE yang dikenal, beserta kondisi sumber datanya.

### Menentukan yang diperbaiki lebih dulu

1. Pakai filter **Known exploited**. CVE ini sudah dipakai penyerang.
2. Lalu urutkan menurut **Risk**: critical (80–100), high (60–79), medium (35–59), low (0–34).
3. Centang **Fix available** untuk melihat yang bisa dikerjakan sekarang.
4. Klik **Why?** di tab *Vulnerabilities* sebuah host untuk melihat asal skornya.

| Nilai | Artinya |
|---|---|
| Severity, CVSS | Tingkat bahaya celah secara umum, sesuai publikasi |
| EPSS | Perkiraan peluang celah dieksploitasi dalam 30 hari ke depan |
| KEV | CISA memastikan celah ini sedang dieksploitasi |
| Risk | Peringkat dari kami, gabungan semuanya dengan kepentingan dan keterbukaan host |

### Memperbaiki satu CVE

1. Klik CVE-nya. Halamannya menampilkan host yang terdampak, versi perbaikan dan referensi.
2. Klik **Plan a patch job for this CVE**, pilih host, lalu klik **Plan job**.
3. Lanjutkan ke [Patch job](#8-patch-job).

### Arti statusnya

| Status | Artinya | Yang perlu dilakukan |
|---|---|---|
| Fix available | Vendor sudah merilis perbaikan | Buat patch job |
| Not in repositories | Perbaikan ada, tetapi mirror host belum menyediakannya | Coba lagi nanti, atau periksa mirror |
| Fix needs a subscription | Hanya ada di repository berbayar, misalnya Ubuntu Pro | Ambil langganan, atau terima risikonya |
| No fix yet | Vendor belum merilis perbaikan | Lindungi host dengan cara lain |
| Potentially affected | Dinilai dengan data distribusi yang serumpun | Periksa manual |
| Not assessed | Belum ada hasil untuk host ini | Buka tab *Vulnerabilities* untuk melihat alasannya |

Temuan baru ditutup setelah inventaris baru menunjukkan versi yang sudah diperbaiki. **Reassess now** langsung menilai ulang host.

### Menjaga data tetap baru

**CVE Intelligence** menampilkan setiap sumber dan waktu berhasil terakhirnya. *Stale* atau *Failed* berarti CVE baru mungkin belum terlihat. **Sync now** langsung menjalankan satu sumber. Daftar sumber: [CVE intelligence](../operations/cve-intelligence.md).

## 7. Menerima risiko CVE

Pakai ini kalau sebuah CVE sengaja tidak di-patch untuk sementara.

![Formulir untuk menerima risiko CVE](../images/guide/accept-cve.png)

1. Buka **Vulnerabilities > Accepted CVEs > Request**, atau **Accept this CVE** di halaman CVE-nya.
2. Pilih cakupan (satu host, satu grup atau semua host), alasannya, jumlah hari (1 sampai 365), dan tulis penjelasan yang bisa dipahami auditor.
3. Klik **Request approval**.
4. Orang kedua membuka halaman yang sama, klik **Review**, lalu **Approve** atau **Reject**.

Temuan yang diterima tetap terlihat di bawah *Accepted*, tetapi tidak lagi dihitung sebagai terbuka atau terlambat, dan tidak memicu alert. Temuan dihitung lagi kalau waktunya habis, kalau seseorang mengklik **End now**, atau kalau CVE-nya diketahui dieksploitasi. Rincian: [Accepted CVEs](../operations/exceptions.md).

## 8. Patch job

> Coba dulu di host uji, dan buat snapshot untuk mesin penting. Rollback tidak otomatis.

### Membuat

![Formulir patch job baru](../images/guide/new-patch-job.png)

1. Buka **Patch Jobs > New patch job** dan isi namanya.
2. Pilih operasinya:

| Operasi | Yang dipasang |
|---|---|
| Security updates only | Yang ditandai repository sebagai update keamanan |
| All available updates | Semuanya |
| Specific packages | Hanya paket yang Anda sebut, dan yang dibutuhkannya |
| Fix specific CVEs | Paket yang memperbaiki CVE itu di setiap host |
| Vendor advisories | Paket dari advisory seperti `RHSA-2024:1234` |
| Kernel only | Kernel; baru dipakai setelah reboot |
| Install packages, Remove packages | Paket baru, atau penghapusan. Menghapus butuh *Allow plans that remove packages* |

3. Pilih host dan, kalau perlu, maintenance window.
4. Periksa pengaturan rollout:

| Pengaturan | Artinya | Nilai awal |
|---|---|---|
| Canary hosts | Di-patch pertama; harus berhasil sebelum yang lain mulai | 1 |
| Batch size | Jumlah host di setiap kelompok berikutnya | 10 |
| Hosts at once | Jumlah host yang memasang bersamaan | 5 |
| Failures allowed | Kalau yang gagal lebih dari ini, job berhenti | 0 |
| Minutes per host | Batas waktu setiap host | 120 |

5. Centang *Reboot hosts that need it* kalau boleh reboot. Penyetuju juga harus mengizinkannya.
6. Klik **Plan job**. Setiap host menjalankan dry-run; **belum ada yang dipasang**.

### Menyetujui

![Job yang menunggu persetujuan](../images/guide/approve-patch-job.png)

Orang kedua yang berhak menyetujui membuka job itu:

1. Periksa **Package changes**, penghapusan, dan **Rollback**. **Details** pada sebuah host menampilkan semua paketnya.
2. Tulis nomor tiket perubahan di kolom komentar.
3. Kalau job boleh reboot, centang izinnya.
4. Klik **Approve plans** atau **Reject**.

Menu **Approvals** menampilkan semua yang menunggu keputusan dan keputusan sebelumnya. Di **Approvals > Policies**, administrator bisa menghentikan patching untuk sementara (*Nothing is carried out*). Lihat [Approvals dan policies](../operations/approvals.md).

Host hanya memasang yang sudah disetujui. Kalau update-nya berubah setelah itu, host menolak; klik **Plan again** dan minta persetujuan untuk rencana barunya.

### Menjalankan dan memantau

1. Pembuat job atau operator lain mengklik **Start rollout**. Kalau ada maintenance window, host menunggu sampai window terbuka.
2. Halaman diperbarui sendiri. Host canary lebih dulu, lalu kelompok berikutnya.
3. Job selesai kalau host berstatus **Verified**.

![Patch job yang selesai](../images/patch-job.png)

| Status host | Artinya |
|---|---|
| Verified | Inventaris baru memastikan versinya, dan health check lulus |
| Failed | Package manager melaporkan error; lihat log di **Details** |
| Health failed | Terpasang, tetapi service atau port yang tadinya jalan sekarang mati, atau host tidak kembali |
| Verification failed | Versinya berbeda dari rencana |
| Timed out | Tidak ada jawaban sampai batas waktu; hasil yang terlambat tetap dihitung |

- **Cancel job** tidak memulai host lain. Host yang sedang memasang akan menyelesaikannya, karena berhenti di tengah bisa merusaknya.
- **Retry failed hosts** membuat job baru untuk host yang gagal. Job itu direncanakan dan disetujui lagi.

Semua pengamannya: [Patch jobs](../operations/patching.md).

## 9. Health check setelah patch

Health check menghentikan rollout kalau update merusak sesuatu.

![Formulir health check sebuah grup](../images/guide/health-checks.png)

1. Buka **Hosts > Groups**, lalu klik **Health checks** pada sebuah grup.
2. Isi service, misalnya `nginx, php-fpm`, dan port TCP, misalnya `80, 443`, lalu klik **Save checks**.

Setiap patch job memeriksa host di grup itu sebelum dan sesudah update. Pemeriksaan yang memang sudah gagal sebelumnya tidak menghentikan apa pun. Host butuh agent 0.6 atau lebih baru dengan systemd. Rincian: [Health checks](../operations/health-checks.md).

## 10. Restart service

Setelah update, service yang sedang berjalan bisa masih memakai file lama. Tab *Services* di host itu menampilkan **Restart needed**.

1. Buka host > **Services > Request restart**, lalu pilih service-nya.
2. Orang kedua membuka **Patch Jobs > Service restarts > Review** dan menyetujui. Di luar production, sebuah [policy](../operations/approvals.md) bisa menggantikannya.
3. Host me-restart service itu, biasanya dalam satu menit, dan halaman menampilkan hasil setiap service.

Hanya service yang masih memakai file lama yang bisa di-restart. Layanan inti seperti D-Bus, jaringan dan Docker tidak pernah di-restart dari sini: reboot host-nya. Tidak ada start atau stop. Host butuh agent 0.6 atau lebih baru. Rincian: [Service restarts](../operations/service-restarts.md).

## 11. Maintenance window dan jadwal

**Maintenance window** menentukan kapan host boleh memasang update. Buka **Patch Jobs > Maintenance windows > New window**, pilih hari, jam mulai, durasi dalam jam, dan selisih UTC dalam menit (420 untuk WIB).

**Jadwal** membuat job untuk sebuah grup secara rutin. Jadwal tidak pernah memasang apa pun tanpa persetujuan.

![Formulir jadwal patch](../images/guide/schedule.png)

1. Buka **Patch Jobs > Schedules > New schedule**.
2. Pilih grup, jenis update, hari, jam dan zona waktu, misalnya `Asia/Jakarta`.
3. Pilih maintenance window. Rencanakan beberapa jam sampai sehari sebelumnya, supaya ada waktu untuk menyetujui dan rencananya masih berlaku.
4. Opsional: dengan *Start when approved*, tombol **Start rollout** tidak perlu diklik lagi. Ini butuh maintenance window.

Contoh: rencana dibuat Jumat pukul 09.00, disetujui hari itu juga, dipasang Sabtu pukul 22.00.

Kalau tidak ada yang menyetujui, tidak ada yang dipasang, dan job itu diganti pada jadwal berikutnya. Alert rule untuk *Patch: approval needed* mengingatkan penyetuju.

## 12. Compliance dan laporan

![Halaman compliance](../images/compliance-light.png)

**Compliance** mengukur apakah temuan diperbaiki tepat waktu. Targetnya 24 jam untuk risiko critical, 7 hari untuk high, 30 hari untuk medium dan 90 hari untuk low. Administrator bisa mengubahnya di [konfigurasi server](../operations/compliance.md).

- Host disebut **compliant** kalau sudah dinilai dan tidak ada temuan yang lewat target.
- Host **Not assessed** dihitung terpisah, tidak pernah dianggap compliant.
- Temuan **Accepted** tidak ikut dihitung, dan jumlahnya ditampilkan.

**Reports** mengekspor datanya:

1. Pilih laporannya: kerentanan, compliance, CIS benchmark, availability (SLA), PCI DSS, ISO 27001, register risiko, inventaris host atau hasil patch.
2. Tentukan tanggal, grup, environment atau severity.
3. Klik **Export CSV** (semua baris, untuk Excel) atau **Export PDF** (sampai 2.000 baris, untuk dibaca).

Untuk mengirim laporan secara rutin, klik **New schedule** di bagian *Scheduled reports*. Ini butuh channel email. **Send now** untuk mencobanya.

### PCI DSS dan ISO 27001

![Halaman satu standar dengan status setiap kontrol](../images/guide/frameworks.png)

**Compliance > PCI DSS & ISO 27001** membantu Anda menyiapkan asesmen. Ini **bukan sertifikasi**, dan Anda tetap memerlukan teks standarnya.

1. Buka salah satu standar, lalu sebuah kontrol.
2. Tambahkan bukti: file, tautan atau catatan, dan tanggal terakhir bukti itu berlaku. Angka yang diukur Invoker sendiri sudah ada di sana; **Collect now** memperbaruinya.
3. Nilai kontrol itu. **Implemented** membutuhkan bukti yang masih berlaku. **Not applicable** membutuhkan alasan dan persetujuan orang kedua.
4. Ada yang kurang? Klik **Add finding**, lalu tentukan penanggung jawab dan tenggatnya.

Kalau bukti sebuah kontrol habis masa berlakunya, kontrol itu perlu ditinjau lagi. Hasilnya diekspor di **Reports**: *PCI DSS assessment* atau *ISO 27001 assessment*. Jangan pernah mengunggah nomor kartu atau kata sandi. Selengkapnya: [PCI DSS and ISO 27001](../operations/frameworks.md).

### Register risiko

![Register risiko dengan matriks kemungkinan dan dampak](../images/guide/risks.png)

Tab **Risks** di halaman yang sama berisi hal yang bisa salah dan apa yang dilakukan untuk mengatasinya.

1. Klik **Add risk**. Tulis apa yang akan dirugikan dan apa yang bisa terjadi, lalu pilih kemungkinan (*likelihood*) dan dampak (*impact*) dari 1 sampai 5.
2. Tulis langkah pengaman yang sudah ada, lalu nilai risiko yang tersisa.
3. Pilih penanganannya: *mitigate* (dikurangi), *avoid* (dihindari), *transfer* (dialihkan) atau *accept* (diterima). Tentukan penanggung jawab dan tanggal tinjauannya.
4. **Accept** juga membutuhkan alasan dan tinjauan dalam satu tahun. Risiko baru dianggap diterima setelah orang kedua membukanya dan mengklik **Agree**.

Klik angka di matriks untuk melihat risiko di kotak itu saja. Risiko yang sudah tidak ada ditutup dengan alasan, tidak pernah dihapus. Selengkapnya: [Risk register](../operations/risks.md).

## 13. CIS benchmark

Memeriksa seberapa jauh host mengikuti rekomendasi CIS. **Scan tidak pernah mengubah host.**

1. Pasang OpenSCAP di host. [Perintah untuk setiap sistem](../operations/benchmarks.md#prepare-a-host) juga bisa dijalankan lewat patch job jenis *Install packages*.
2. Buka **CIS Benchmarks**, pilih *Level 1 Server* (dasar yang wajar) atau *Level 2 Server* (lebih ketat), lalu klik **Scan all hosts**. Untuk satu host, klik **Scan now** di tab *CIS benchmark*.
3. Baca aturan yang gagal, perbaiki yang Anda putuskan langsung di host, lalu scan lagi.

*Automatic scans* mengulangnya setiap hari, minggu, 30 atau 90 hari. Skornya adalah pemeriksaan teknis, bukan sertifikat.

## 14. Notifikasi dan tiket

Alert selalu tampil di **Notifications**. Supaya terkirim ke tempat lain, Anda butuh **channel** (ke mana). Channel langsung menerima semua alert; **rule** hanya perlu kalau Anda ingin memilih apa yang dikirim.

### Membuat channel

![Formulir channel yang menerima semua alert](../images/guide/channel.png)

1. Buka **Notifications > Channels > New channel** dan pilih jenisnya.
2. Isi kolomnya. Password dan token disimpan terenkripsi dan tidak pernah ditampilkan lagi.
3. Biarkan **Send every alert to this channel** aktif, kecuali Anda ingin memilih sendiri. Untuk Jira dan ServiceNow pilihan ini mati, karena setiap alert akan membuka tiket.
4. Klik **Test** di daftar. *Gets no alerts* di samping channel berarti tidak ada rule yang mengirim ke sana: test sampai, tetapi alert tidak.

Buat dua channel yang berbeda jenis: kalau satu gagal, yang lain memberi tahu Anda.

| Jenis | Yang dibutuhkan |
|---|---|
| Telegram | Token bot dari @BotFather dan chat id |
| Email | Server SMTP, pengirim dan penerima |
| Slack, Microsoft Teams, Discord | URL webhook dari aplikasi itu |
| ntfy | Topic dan, untuk topic yang dilindungi, access token |
| Webhook | URL Anda sendiri, bisa ditandatangani |
| Jira | Alamat, project key, serta email dengan API token |
| ServiceNow | Alamat, tabel, serta user dengan password atau API key |

### Memilih apa yang dikirim

![Formulir alert rule](../images/guide/alert-rule.png)

Matikan dulu **Send every alert to this channel** di formulir channel; selama itu aktif, rule tidak mengurangi apa pun. Lalu buka **Alert rules > New rule**. Rule yang baik untuk memulai:

| Rule | Jenis alert | Severity terendah |
|---|---|---|
| Risiko mendesak | Vulnerability: KEV, Vulnerability: critical | Critical |
| Tugas penyetuju | Patch: approval needed, Exception: approval needed, Service restart: approval needed | Info |
| Host dan service yang berhenti | Host: offline, Host: check failed, Host: service failed | Low |
| Website, SSL, dan domain | External: unavailable, External: certificate, External: domain | Low |
| Perangkat jaringan | Network: device down, Network: port down, Network: port errors | Low |
| Masalah saat patch | Patch: failed, Patch: health failed, Patch: schedule missed | Medium |

**Edit** mengubah rule atau mematikannya. Alert yang masih terbuka dan belum terkirim ke siapa pun langsung dikirim begitu ada rule yang cocok. Dengan *Vulnerabilities only when known to be exploited (CISA KEV)* dan tanpa jenis yang dicentang, rule hanya mengirim kerentanan itu; centang *Host: offline* dan lainnya supaya ikut terkirim.

Pilihan yang dikosongkan berarti semuanya. *Also send recoveries* memberi tahu kalau masalah sudah selesai. *Escalate* memberi tahu channel lain kalau tidak ada yang menanggapi.

### Mengubah batas alert

**Alert limits** menunjukkan mulai angka berapa sebuah host memicu alert, misalnya CPU 90%.

- **Change** mengubah nilainya untuk semua host. Kolom yang dikosongkan memakai nilai dari server, dan 0 mematikan alert itu.
- **Limits for a group** untuk host yang butuh batas berbeda, misalnya server database yang memang memakai hampir semua memorinya.

Perubahan berlaku dalam satu menit.

### Menangani alert

- **Acknowledge** berarti ada yang menangani, dan eskalasi berhenti. Masalahnya tetap terbuka sampai benar-benar selesai.
- **Mute 4 h** menghentikan sebuah rule sementara. Alert tetap dicatat.
- **Way to the channels** di alert yang masih terbuka menunjukkan rule mana yang mengirimnya, jawaban dari layanan tujuan, atau di mana pesannya berhenti.
- **Delivery history** menampilkan setiap pesan. **Queue again** mengirim ulang pesan yang gagal setelah channel diperbaiki.

Dengan **Jira** atau **ServiceNow**, setiap masalah atau patch job mendapat satu tiket; kabar berikutnya menjadi komentar. Invoker Patch tidak pernah menutup tiket. **Test** membuka tiket sungguhan. Rincian dan semua jenis alert: [Notifications](../operations/notifications.md).

## 15. User, role dan akses host

![Formulir user baru](../images/guide/new-user.png)

Buka **Users > Add user**, isi password sementara dan pilih role. User harus mengganti password saat pertama kali login.

| Role | Boleh | Tidak boleh |
|---|---|---|
| Administrator | Semuanya | Menyetujui permintaannya sendiri |
| Patch operator | Merencanakan dan menjalankan patch job, scan | Menyetujui, melihat laporan |
| Security analyst | Menilai kerentanan, menerima risiko CVE (dengan orang kedua), merencanakan job, scan, laporan | Menyetujui atau menjalankan patch job |
| Auditor | Membaca semuanya kecuali runbook, termasuk audit log | Mengubah apa pun |

**Awalnya hanya administrator yang bisa menyetujui patch job.** Untuk penyetuju tanpa hak penuh, buka **Roles > Add role** dan centang minimal: melihat host, inventaris paket, kerentanan dan patch job; *Approve patch jobs*; serta *Authorize host reboots* kalau ia boleh mengizinkan reboot. Anda hanya bisa memberi hak yang Anda miliki sendiri.

| Keperluan | Caranya |
|---|---|
| Membatasi user ke host tertentu | *Host access* > *Only the hosts of these groups*, lihat [Akses per grup host](../security/host-access.md) |
| Seseorang keluar dari tim | **Disable**. Riwayatnya tetap ada |
| HP hilang | **Reset 2FA**, setelah Anda memastikan siapa yang meminta |
| Login mencurigakan | **Sign out** mengakhiri semua sesi user itu |
| Mengganti role atau membuat password baru | Lewat [API](#20-api); dashboard belum punya tombolnya |

Single sign-on dengan OpenID Connect dan kewajiban login dua faktor diatur di server: [Panduan deployment](../deployment/README.md).

## 16. Akun sendiri

**My Account** berisi pengaturan Anda sendiri:

- **Password**: minimal 12 karakter, bukan password yang umum, dan bukan variasi nama produk ini. Kalau diganti, sesi Anda yang lain keluar.
- **Two-factor login**: klik **Set up**, pindai kodenya dengan aplikasi authenticator, masukkan kode, lalu simpan recovery code di tempat aman, terpisah dari komputer ini.
- **Active sessions**: tempat Anda sedang login. **End** mengakhiri satu sesi.
- **API tokens**: untuk script, lihat [API](#20-api).

## 17. Audit log dan SIEM

**Audit Log** mencatat siapa melakukan apa, dari mana, dan apakah diizinkan. Catatannya tidak bisa diubah siapa pun. Saring menurut tindakan (misalnya `patch_job.`), hasil dan tanggal; **Export CSV** menyimpan hasilnya.

**Send to a SIEM** meneruskan setiap catatan baru ke server syslog, sebaiknya lewat TLS. Klik **Send a test message** sebelum menyimpan. Rincian: [Audit log ke SIEM](../operations/audit-forwarding.md).

## 18. Pengaturan, proxy dan integrasi

![Pengaturan tema, zona waktu dan jam, serta outbound proxy](../images/guide/time.png)

- **Theme**: gelap, terang atau biru, untuk browser Anda.
- **Time**: zona waktu, format tanggal, dan 12 atau 24 jam, berlaku untuk semua: dashboard, alert, email dan laporan PDF. Di bawahnya terlihat apakah jam server tepat, dibandingkan dengan server waktu (NTP) dari sistem atau pilihan Anda. Invoker memberi peringatan kalau jamnya salah, tetapi tidak mengubahnya. File CSV dan API tetap UTC. Selengkapnya: [Time](../operations/time.md).
- **Outbound proxy**: untuk server tanpa akses internet langsung. Isi alamatnya, daftarkan nama internal di *Reached without the proxy*, simpan, lalu klik **Test the saved setting**. Host punya pengaturan sendiri: [Outbound proxy](../operations/proxy.md).
- **Branding**: nama dan logo organisasi Anda di menu, halaman login dan laporan PDF.
- **Customers**: layani beberapa pelanggan dari satu instalasi, masing-masing dengan user dan host sendiri. Hanya user dari pelanggan pertama yang melihatnya. Lihat [Customers](../operations/tenants.md).
- **Integrations**: hubungkan Wazuh untuk melihat datanya di samping setiap host. Datanya hanya dibaca. [Integrations](../operations/integrations.md) menjelaskan detailnya, juga untuk OpenBao.

## 19. Update agent

Upgrade server dulu, baru agent. Agent lama tetap bekerja, tetapi tanpa fitur terbaru.

| Cara | Kapan |
|---|---|
| `install-agent.sh --upgrade` di host | Selalu bisa, lihat [Agent](../deployment/agent.md) |
| **Agent Updates > Roll out** | Untuk banyak host. Butuh rilis yang ditandatangani dengan kunci Anda sendiri, lihat [Agent updates](../operations/agent-updates.md) |

Agent baru yang tidak bisa menghubungi server dalam 10 menit dikembalikan ke versi sebelumnya.

## 20. API

Semua yang ada di dashboard juga tersedia di `/api/v1`. Penjelasannya ada di server Anda, di `/api/v1/openapi.json`.

1. Buka **My Account > New API token**, centang hanya hak yang dibutuhkan script, lalu salin tokennya. Token hanya tampil sekali dan berlaku 90 hari.
2. Kirim token itu di setiap permintaan:

```bash
export URL=https://patch.example.com/api/v1
export TOKEN='ipt_...'

# Daftar host
curl -s -H "Authorization: Bearer $TOKEN" "$URL/hosts?limit=50"

# Angka compliance
curl -s -H "Authorization: Bearer $TOKEN" "$URL/compliance/summary"

# Laporan kerentanan sebagai CSV
curl -s -H "Authorization: Bearer $TOKEN" -o report.csv "$URL/reports/vulnerabilities?format=csv"
```

Dengan CA privat, tambahkan `--cacert ca.pem`. Jangan pernah mematikan pemeriksaan sertifikat.

Dua keperluan hanya bisa lewat API. Tokennya harus memiliki semua hak yang dimiliki atau akan diterima user itu. Jadi, buat satu token dengan semua hak dicentang khusus untuk ini, dan klik **Revoke** setelah selesai:

```bash
# Cari id-nya
curl -s -H "Authorization: Bearer $TOKEN" "$URL/users"
curl -s -H "Authorization: Bearer $TOKEN" "$URL/roles"

# Ganti role seorang user
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"role_ids": ["<id role>"]}' "$URL/users/<id user>/roles"

# Buat password sementara; user harus menggantinya. Dibaca dari file, tidak diketik di perintah
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d @password.json "$URL/users/<id user>/reset-password"      # {"new_password": "..."}
```

## 21. Rutinitas

| Kapan | Lakukan |
|---|---|
| Setiap hari | Lihat **Notifications**, host yang offline, dan *Known exploited* |
| Setiap minggu | Setujui dan pantau patch job terjadwal; restart service yang memakai file lama |
| Setiap bulan | Periksa **Compliance** dan CVE yang masa penerimaannya hampir habis, lalu kirim laporan |
| Setiap tiga bulan | Tinjau user, role dan API token; uji pemulihan [backup](../operations/disaster-recovery.md); upgrade Invoker Patch |

## 22. Pertanyaan dan masalah

| Pertanyaan | Jawaban |
|---|---|
| Saya tidak bisa menyetujui job sendiri | Memang begitu. Orang lain yang harus menyetujui. |
| Halaman atau tombol tidak ada | Role Anda tidak memilikinya. |
| Host *Offline* | Di host: `systemctl status invoker-agent` dan `journalctl -u invoker-agent`. Periksa TCP 8443 ke server. |
| Host *Not assessed* | Buka tab *Vulnerabilities*-nya. Sering kali sumber data untuk distribusinya belum dimuat. |
| Waktunya salah, atau zona waktunya lain | *Settings > Time* |
| Dry-run tidak menemukan apa pun untuk sebuah CVE | Mirror host belum punya perbaikannya. |
| `plan_changed` | Update berubah setelah disetujui. Klik **Plan again**. |
| *Restart needed* tetap ada setelah patch | Service masih memakai file lama. Lihat [Restart service](#10-restart-service). |
| CVE masih terbuka setelah patch | Tunggu inventaris berikutnya, atau klik **Reassess now**. Pastikan host memasang versi yang sudah diperbaiki. |
| Pesan tidak sampai | Buka alert di **Notifications** dan baca *Way to the channels*. *Delivered* berarti layanan tujuan sudah menerimanya: untuk email, periksa juga folder spam. Selengkapnya: [An alert did not arrive](../operations/notifications.md#an-alert-did-not-arrive). |
| Siapa yang memberi tahu kalau server Invoker sendiri mati? | Layanan di luar server itu. Isi `watchdog_url`, lihat [Notifications](../operations/notifications.md#is-alerting-itself-working). |
| Dua mesin tampil sebagai satu host | Lihat [Mesin clone dan identitas](#mesin-clone-dan-identitas). |
| Bisakah patch dibatalkan? | Tidak otomatis. Job menampilkan yang mungkin dilakukan sebelum disetujui. Pakai snapshot. |
| HP hilang dan tidak ada administrator lain | Di server: [reset login dua faktor](../deployment/README.md#two-factor-login). |
| *the database cannot be reached* | PostgreSQL mati atau sedang dijalankan ulang. Tidak ada yang hilang: halaman berfungsi lagi setelah PostgreSQL kembali, dan host mengirim ulang laporannya. |
| Server tidak mau jalan setelah dipindah atau di-restore | Kuncinya tidak ada. Restore juga arsip state-nya, lihat [cara restore](../operations/disaster-recovery.md#restoring-onto-a-new-host). |
| Masalah instalasi | [Tutorial instalasi](../deployment/install.id.md#8-kalau-ada-masalah) |

## 23. Istilah

| Istilah | Artinya |
|---|---|
| Agent | Program kecil di setiap host yang dikelola |
| Advisory | Pengumuman vendor tentang perbaikan, misalnya RHSA atau USN |
| Batch, canary | Kelompok host yang di-patch bersama; kelompok pertama sebagai uji coba |
| CVE | Nomor publik sebuah celah keamanan |
| Dry-run | Simulasi yang menampilkan rencana tanpa mengubah apa pun |
| Finding (temuan) | Satu CVE di satu paket pada satu host |
| Inventory (inventaris) | Laporan host tentang dirinya, biasanya setiap jam |
| Verified | Dipastikan oleh inventaris baru, bukan hanya oleh installer |
