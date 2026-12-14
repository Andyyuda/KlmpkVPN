package com.klmpk.vpn

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Html
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {

    private val reqVpn = 42
    private val reqBatt = 43
    // Mode lengkap ala NS Tunnel Pro: protokol × transport × SSL.
    // Path = path ws/xhttp/httpupgrade atau serviceName grpc;
    // Host header = host fronting ws/xhttp.
    private class ModeSpec(val label: String, val proto: String, val net: String, val tls: Boolean)

    private val MODE_SPECS = listOf(
        ModeSpec("SSH", "ssh", "tcp", false),
        ModeSpec("SSH SSL / SNI", "ssl", "tcp", false),
        // Jalur khusus gaya HTTP Custom (mode baru; jalur SlowDNS tidak disentuh)
        ModeSpec("SSH WS", "ssh-ws", "ws", false),
        ModeSpec("SSH WSS (WS + TLS)", "ssh-ws", "ws", true),
        ModeSpec("SSH via VLESS WS", "ssh-xray-vless", "ws", false),
        ModeSpec("SSH via VLESS WS SSL", "ssh-xray-vless", "ws", true),
        ModeSpec("SSH via VMess WS", "ssh-xray-vmess", "ws", false),
        ModeSpec("SSH via VMess WS SSL", "ssh-xray-vmess", "ws", true),
        ModeSpec("SSH via Trojan WS SSL", "ssh-xray-trojan", "ws", true),
        ModeSpec("VMess WS", "vmess", "ws", false),
        ModeSpec("VMess WS SSL", "vmess", "ws", true),
        ModeSpec("VMess gRPC", "vmess", "grpc", false),
        ModeSpec("VMess gRPC SSL", "vmess", "grpc", true),
        ModeSpec("VMess HTTPUpgrade", "vmess", "httpupgrade", false),
        ModeSpec("VMess HTTPUpgrade SSL", "vmess", "httpupgrade", true),
        ModeSpec("VMess XHTTP", "vmess", "xhttp", false),
        ModeSpec("VMess XHTTP SSL", "vmess", "xhttp", true),
        ModeSpec("VLESS WS", "vless", "ws", false),
        ModeSpec("VLESS WS SSL", "vless", "ws", true),
        ModeSpec("VLESS gRPC", "vless", "grpc", false),
        ModeSpec("VLESS gRPC SSL", "vless", "grpc", true),
        ModeSpec("VLESS HTTPUpgrade", "vless", "httpupgrade", false),
        ModeSpec("VLESS HTTPUpgrade SSL", "vless", "httpupgrade", true),
        ModeSpec("VLESS XHTTP", "vless", "xhttp", false),
        ModeSpec("VLESS XHTTP SSL", "vless", "xhttp", true),
        ModeSpec("VLESS TCP", "vless", "tcp", false),
        ModeSpec("Trojan WS SSL", "trojan", "ws", true),
        ModeSpec("Trojan gRPC SSL", "trojan", "grpc", true),
        ModeSpec("Trojan TCP SSL", "trojan", "tcp", true)
    )

    private var configs: MutableList<ConfigStore.UserConfig> = mutableListOf()
    private var selectedIndex = 0
    private var pendingIndex = -1
    private var editingId = -1L // id config yang sedang diedit di dialog, -1 = baru

    private lateinit var spServer: Spinner
    private lateinit var btnAdd: Button
    private lateinit var btnEdit: Button
    private lateinit var btnImport: Button
    private lateinit var btnShare: Button
    private lateinit var btnDelete: Button
    private lateinit var btnConnect: Button
    private lateinit var btnDisconnect: Button
    private lateinit var dotStatus: View
    private lateinit var cbPing: CheckBox
    private lateinit var btnPingNow: Button
    private lateinit var btnClear: Button
    private lateinit var txtStatus: TextView
    private lateinit var txtDurasi: TextView
    private lateinit var txtPing: TextView
    private lateinit var txtDl: TextView
    private lateinit var txtUl: TextView
    private lateinit var txtLog: TextView
    private lateinit var scLog: ScrollView

    // Drawer samping + tema
    private lateinit var btnMenu: TextView
    private lateinit var txtTitle: TextView
    private lateinit var rootBg: View
    private lateinit var cardServer: View
    private lateinit var cardStatus: View
    private lateinit var cardLog: View
    private lateinit var scrim: View
    private lateinit var drawer: View
    private lateinit var themeList: LinearLayout
    private lateinit var txtVersion: TextView
    private lateinit var txtSub: TextView
    private lateinit var lblServer: TextView
    private lateinit var lblDurasi: TextView
    private lateinit var lblPing: TextView
    private lateinit var lblDl: TextView
    private lateinit var lblUl: TextView
    private lateinit var lblLog: TextView
    private var themeIndex = 0

    // statistik sesi: counter RX/TX detik lalu + ping manual terakhir
    private var lastRx = 0L
    private var lastTx = 0L
    private var manualPingMs = -1L

    // field dialog config
    private lateinit var dlgName: EditText
    private lateinit var dlgHost: EditText
    private lateinit var dlgPort: EditText
    private lateinit var dlgUser: EditText
    private lateinit var dlgPass: EditText
    private lateinit var dlgSni: EditText
    private lateinit var dlgPath: EditText
    private lateinit var dlgPayload: EditText
    private lateinit var dlgProxyIP: EditText
    private lateinit var dlgProxyPort: EditText
    private lateinit var dlgMode: Spinner
    private lateinit var dlgCustom: CheckBox
    private lateinit var boxCustom: LinearLayout
    private lateinit var boxSni: LinearLayout
    private lateinit var lblPass: TextView
    private lateinit var lblPath: TextView
    private lateinit var dlgHostHeader: EditText
    private lateinit var lblHostHeader: TextView
    private lateinit var dlgSlowdns: CheckBox
    private lateinit var boxSlowdns: LinearLayout
    private lateinit var dlgNs: EditText
    private lateinit var dlgPub: EditText
    private lateinit var dlgRes: EditText
    // Dual profil SlowDNS (1 libdnstt): 1FTunnel / VPN Custom & HTTP Custom
    private lateinit var dlgSdnsStyle: Spinner
    private lateinit var boxSdns1ft: LinearLayout
    private lateinit var boxSdnsHc: LinearLayout
    private lateinit var dlgHcNs: EditText
    private lateinit var dlgHcPub: EditText
    private lateinit var dlgHcRes: EditText
    // Jalur khusus HC "SSH via Xray": UUID/password Xray terpisah dari akun SSH
    private lateinit var boxXUser: LinearLayout
    private lateinit var dlgXUser: EditText

    private val handler = Handler(Looper.getMainLooper())
    private val uiTick = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Paling awal: tangkap crash apa pun agar Android 8.x yang gagal
        // tidak mati gelap — stacktrace tampil di log saat dibuka lagi.
        installCrashGuard()
        setContentView(R.layout.activity_main)

        spServer = findViewById(R.id.spServer)
        btnAdd = findViewById(R.id.btnAdd)
        btnEdit = findViewById(R.id.btnEdit)
        btnImport = findViewById(R.id.btnImport)
        btnShare = findViewById(R.id.btnShare)
        btnDelete = findViewById(R.id.btnDelete)
        btnConnect = findViewById(R.id.btnConnect)
        btnDisconnect = findViewById(R.id.btnDisconnect)
        dotStatus = findViewById(R.id.dotStatus)
        cbPing = findViewById(R.id.cbPing)
        btnPingNow = findViewById(R.id.btnPingNow)
        btnClear = findViewById(R.id.btnClear)
        txtStatus = findViewById(R.id.txtStatus)
        txtDurasi = findViewById(R.id.txtDurasi)
        txtPing = findViewById(R.id.txtPing)
        txtDl = findViewById(R.id.txtDl)
        txtUl = findViewById(R.id.txtUl)
        txtLog = findViewById(R.id.txtLog)
        scLog = findViewById(R.id.scLog)
        btnMenu = findViewById(R.id.btnMenu)
        txtTitle = findViewById(R.id.txtTitle)
        rootBg = findViewById(R.id.rootBg)
        cardServer = findViewById(R.id.cardServer)
        cardStatus = findViewById(R.id.cardStatus)
        cardLog = findViewById(R.id.cardLog)
        scrim = findViewById(R.id.scrim)
        drawer = findViewById(R.id.drawer)
        themeList = findViewById(R.id.themeList)
        txtVersion = findViewById(R.id.txtVersion)
        txtSub = findViewById(R.id.txtSub)
        lblServer = findViewById(R.id.lblServer)
        lblDurasi = findViewById(R.id.lblDurasi)
        lblPing = findViewById(R.id.lblPing)
        lblDl = findViewById(R.id.lblDl)
        lblUl = findViewById(R.id.lblUl)
        lblLog = findViewById(R.id.lblLog)
        lblDrawerConfig = findViewById(R.id.lblDrawerConfig)
        lblDrawerTools = findViewById(R.id.lblDrawerTools)
        lblDrawerTheme = findViewById(R.id.lblDrawerTheme)
        txtDrawerSub = findViewById(R.id.txtDrawerSub)

        btnAdd.setOnClickListener { openConfigDialog(-1) }
        btnEdit.setOnClickListener {
            if (configs.isEmpty()) {
                Toast.makeText(this, "Belum ada config untuk diedit", Toast.LENGTH_SHORT).show()
            } else {
                openConfigDialog(selectedIndex)
            }
        }
        btnDelete.setOnClickListener { confirmDelete() }
        btnImport.setOnClickListener { openImportDialog() }
        btnShare.setOnClickListener { openShareDialog() }
        // Dua tombol: CONNECT menyambung, DISCONNECT memutus — bisa ditekan
        // kapan saja (juga saat masih menyambungkan engine/probing SlowDNS).
        btnConnect.setOnClickListener { onStartClicked() }
        btnDisconnect.setOnClickListener {
            if (TunnelService.isRunning) {
                TunnelService.requestStop()
                Toast.makeText(this, "Memutus koneksi…", Toast.LENGTH_SHORT).show()
            }
        }
        // Auto ping on/off — persist agar ikut kondisi sebelumnya saat reconnect.
        val prefsPing = getSharedPreferences("klmpk_state", MODE_PRIVATE)
        cbPing.isChecked = prefsPing.getBoolean("auto_ping", true)
        cbPing.setOnCheckedChangeListener { _, checked ->
            TunnelService.autoPing = checked
            prefsPing.edit().putBoolean("auto_ping", checked).apply()
            LogBus.post(if (checked) "Auto ping dinyalakan (tiap 5 detik)." else "Auto ping dimatikan.")
        }
        // Ping sekali langsung ke server config terpilih — bisa sebelum connect.
        btnPingNow.setOnClickListener { pingNow() }
        btnClear.setOnClickListener {
            LogBus.clear()
            txtLog.text = "Log dibersihkan.\n"
        }

        // ===== Drawer samping: menu & ganti tema =====
        btnMenu.setOnClickListener { openDrawer() }
        scrim.setOnClickListener { closeDrawer() }

        // Tema tersimpan — terapkan sebelum UI tampil.
        themeIndex = getSharedPreferences("klmpk_state", MODE_PRIVATE)
            .getInt("ui_theme", 0)
        applyTheme()

        // Info device + IP lokal + versi app di awal log.
        logDeviceInfo()
        showLastCrash()

        loadConfigs()

        txtLog.text = ""
        for (ln in LogBus.snapshot().lines()) appendLogLine(ln)
        LogBus.listener = { line ->
            runOnUiThread {
                appendLogLine(line)
                scLog.fullScroll(View.FOCUS_DOWN)
            }
        }
        handler.post(uiTick)
    }

    /** Info perangkat, IP lokal, dan versi app — tampil di awal log. */
    private fun logDeviceInfo() {
        val model = listOf(Build.MANUFACTURER, Build.MODEL).distinct().joinToString(" ")
        val android = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
        LogBus.post("Device: $model — $android")
        LogBus.post("IP lokal: ${localIp()}")
        val ver = try {
            val pi = packageManager.getPackageInfo(packageName, 0)
            // longVersionCode hanya ada di API 28+ (Android 9). Di 8.1 akses
            // itu melempar NoSuchFieldError — Error, TIDAK tertangkap
            // catch(Exception) — dan inilah force close saat launch di
            // Android 8.1 (dilaporkan user). Pakai versionCode di bawah 28.
            val code = if (Build.VERSION.SDK_INT >= 28)
                pi.longVersionCode
            else
                @Suppress("DEPRECATION") pi.versionCode.toLong()
            "v${pi.versionName} ($code)"
        } catch (_: Throwable) {
            "?"
        }
        LogBus.post("App version: $ver")
    }

    /** Simpan stacktrace crash ke filesDir/crash.txt — laporan user bisa
     *  dibaca di buka berikutnya tanpa perlu logcat (tangkap SEMUA Throwable). */
    private fun installCrashGuard() {
        val def = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                java.io.File(filesDir, "crash.txt").writeText(
                    "${Build.MANUFACTURER} ${Build.MODEL} — " +
                        "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})\n" +
                        android.util.Log.getStackTraceString(e)
                )
            } catch (_: Throwable) {
            }
            def?.uncaughtException(t, e)
        }
    }

    /** Tampilkan crash terakhir di panel log lalu hapus filenya. */
    private fun showLastCrash() {
        val f = java.io.File(filesDir, "crash.txt")
        if (!f.exists()) return
        try {
            LogBus.post("=== CRASH terakhir (perbaiki lalu konek lagi) ===")
            f.readText().take(700).lines().forEach { LogBus.post(it) }
        } catch (_: Throwable) {
        }
        try {
            f.delete()
        } catch (_: Throwable) {
        }
    }

    /** IP lokal (IPv4) antarmuka aktif (Wi-Fi/data) — tanpa akses internet. */
    private fun localIp(): String = try {
        val nifs = java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())
        val ips = nifs.flatMap { nif ->
            try {
                java.util.Collections.list(nif.inetAddresses)
            } catch (_: Exception) {
                emptyList()
            }
        }.filter { it is java.net.Inet4Address && !it.isLoopbackAddress }
            .map { it.hostAddress ?: "" }
            .filter { it.isNotBlank() }
        if (ips.isNotEmpty()) ips.joinToString(", ") else "belum ada (WiFi/data mati)"
    } catch (_: Exception) {
        "tidak terbaca"
    }

    private fun loadConfigs() {
        configs = ConfigStore.load(this)
        val prefs = getSharedPreferences("klmpk_state", MODE_PRIVATE)
        val last = prefs.getInt("last_entry", 0)
        selectedIndex = if (last in configs.indices) last else 0
        refreshSpinner()
    }

    private fun refreshSpinner() {
        val labels = if (configs.isEmpty())
            listOf("— belum ada config, tekan BUAT CONFIG —")
        else
            configs.map { "${it.name}  [${ConfigStore.modeLabel(it)}]" }
        spServer.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        spServer.setSelection(if (selectedIndex < labels.size) selectedIndex else 0, false)
        spServer.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (configs.isNotEmpty()) {
                    selectedIndex = pos
                    refreshUi()
                }
            }

            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
        val has = configs.isNotEmpty()
        btnEdit.isEnabled = has
        btnDelete.isEnabled = has
        btnEdit.alpha = if (has) 1f else 0.4f
        btnDelete.alpha = if (has) 1f else 0.4f
        refreshUi()
    }

    private fun confirmDelete() {
        if (configs.isEmpty()) return
        val c = configs[selectedIndex]
        AlertDialog.Builder(this)
            .setTitle("Hapus config")
            .setMessage("Hapus \"${c.name}\"?")
            .setPositiveButton("Hapus") { _, _ ->
                configs.removeAt(selectedIndex)
                ConfigStore.save(this, configs)
                selectedIndex = selectedIndex.coerceAtMost(configs.size - 1).coerceAtLeast(0)
                refreshSpinner()
                Toast.makeText(this, "Config dihapus", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    // ---------- Dialog Buat/Edit Config (semua field kosong saat baru) ----------

    private fun openConfigDialog(editIndex: Int) {
        val isEdit = editIndex in configs.indices
        editingId = if (isEdit) configs[editIndex].id else -1L
        val view = layoutInflater.inflate(R.layout.dialog_config, null)
        dlgName = view.findViewById(R.id.edCfgName)
        dlgHost = view.findViewById(R.id.edCfgHost)
        dlgPort = view.findViewById(R.id.edCfgPort)
        dlgUser = view.findViewById(R.id.edCfgUser)
        dlgPass = view.findViewById(R.id.edCfgPass)
        dlgSni = view.findViewById(R.id.edCfgSni)
        dlgPath = view.findViewById(R.id.edCfgPath)
        dlgPayload = view.findViewById(R.id.edCfgPayload)
        dlgProxyIP = view.findViewById(R.id.edCfgProxyIP)
        dlgProxyPort = view.findViewById(R.id.edCfgProxyPort)
        dlgMode = view.findViewById(R.id.spCfgMode)
        dlgCustom = view.findViewById(R.id.cbCfgCustom)
        boxCustom = view.findViewById(R.id.boxCustom)
        boxSni = view.findViewById(R.id.boxSni)
        lblPass = view.findViewById(R.id.lblPass)
        lblPath = view.findViewById(R.id.lblPath)
        dlgHostHeader = view.findViewById(R.id.edCfgHostHeader)
        lblHostHeader = view.findViewById(R.id.lblHostHeader)
        dlgSlowdns = view.findViewById(R.id.cbCfgSlowdns)
        boxSlowdns = view.findViewById(R.id.boxSlowdns)
        dlgNs = view.findViewById(R.id.edCfgNsDomain)
        dlgPub = view.findViewById(R.id.edCfgPubKey)
        dlgRes = view.findViewById(R.id.edCfgResolver)
        dlgSdnsStyle = view.findViewById(R.id.spCfgSdnsStyle)
        boxSdns1ft = view.findViewById(R.id.boxSdns1ft)
        boxSdnsHc = view.findViewById(R.id.boxSdnsHc)
        dlgHcNs = view.findViewById(R.id.edCfgHcNs)
        dlgHcPub = view.findViewById(R.id.edCfgHcPub)
        dlgHcRes = view.findViewById(R.id.edCfgHcRes)
        boxXUser = view.findViewById(R.id.boxXUser)
        dlgXUser = view.findViewById(R.id.edCfgXUser)

        dlgMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, MODE_SPECS.map { it.label })
        dlgMode.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                toggleSections(MODE_SPECS[pos])
            }

            override fun onNothingSelected(p: AdapterView<*>) {}
        }
        // Dual profil SlowDNS: pilih field yang tampil — keduanya jalan di
        // libdnstt yang sama, profil aktif saja yang dikirim ke engine.
        dlgSdnsStyle.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            listOf("1FTunnel / VPN Custom (ns-* / nsx-*)", "HTTP Custom (slow-*)")
        )
        dlgSdnsStyle.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                updateSdnsBoxes()
            }

            override fun onNothingSelected(p: AdapterView<*>) {}
        }
        dlgCustom.setOnCheckedChangeListener { _, checked ->
            boxCustom.visibility = if (checked) View.VISIBLE else View.GONE
        }
        dlgSlowdns.setOnCheckedChangeListener { _, _ ->
            toggleSections(MODE_SPECS[dlgMode.selectedItemPosition.coerceAtLeast(0)])
        }

        if (isEdit) {
            val c = configs[editIndex]
            val specIdx = MODE_SPECS.indexOfFirst {
                it.proto == c.proto && it.net == c.net && it.tls == c.tls
            }
            dlgMode.setSelection(specIdx.coerceAtLeast(0), false)
            dlgName.setText(c.name)
            dlgHost.setText(c.host)
            dlgPort.setText(c.port)
            dlgUser.setText(c.user)
            dlgPass.setText(c.pass)
            dlgSni.setText(c.sni)
            dlgPath.setText(c.v2Path)
            dlgHostHeader.setText(c.hostHeader)
            dlgPayload.setText(c.payload)
            dlgProxyIP.setText(c.proxyIP)
            dlgProxyPort.setText(c.proxyPort)
            dlgCustom.isChecked = c.useCustom
            dlgSlowdns.isChecked = c.slowDns
            dlgNs.setText(c.nsDomain)
            dlgPub.setText(c.pubKey)
            dlgRes.setText(c.dnsResolver)
            dlgSdnsStyle.setSelection(if (c.sdnsStyle == "hc") 1 else 0, false)
            dlgHcNs.setText(c.hcNs)
            dlgHcPub.setText(c.hcPub)
            dlgHcRes.setText(c.hcRes)
            dlgXUser.setText(c.xUser)
        } else {
            // jangan langsung diisi — semua kosong, user mengetik sendiri
            dlgMode.setSelection(0, false)
            dlgName.text.clear()
            dlgHost.text.clear()
            dlgPort.text.clear()
            dlgUser.text.clear()
            dlgPass.text.clear()
            dlgSni.text.clear()
            dlgPath.text.clear()
            dlgHostHeader.text.clear()
            dlgPayload.text.clear()
            dlgProxyIP.text.clear()
            dlgProxyPort.text.clear()
            dlgCustom.isChecked = false
            dlgSlowdns.isChecked = false
            dlgNs.text.clear()
            dlgPub.text.clear()
            dlgRes.text.clear()
            dlgSdnsStyle.setSelection(0, false)
            dlgHcNs.text.clear()
            dlgHcPub.text.clear()
            dlgHcRes.text.clear()
            dlgXUser.text.clear()
        }
        toggleSections(if (isEdit) MODE_SPECS[dlgMode.selectedItemPosition.coerceAtLeast(0)] else MODE_SPECS[0])

        AlertDialog.Builder(this)
            .setTitle(if (isEdit) "Edit Config" else "Buat Config")
            .setView(view)
            .setPositiveButton("Simpan") { _, _ -> saveFromDialog(editIndex) }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun toggleSections(spec: ModeSpec) {
        val proto = spec.proto
        val isSshFamily = proto == "ssh" || proto == "ssl"
        val isSshXray = proto.startsWith("ssh-xray-")
        val isSshKind = isSshFamily || proto == "ssh-ws" || isSshXray
        val sdns = dlgSlowdns.isChecked
        // SNI dipakai SSH SSL, semua mode TLS (ws/gRPC/XHTTP/HTTPUpgrade SSL),
        // VLESS Reality, dan Trojan (semua transportnya TLS).
        boxSni.visibility =
            if (proto == "ssl" || spec.tls || proto == "vless" || proto == "trojan") View.VISIBLE
            else View.GONE
        lblPass.visibility = if (isSshKind) View.VISIBLE else View.GONE
        dlgPass.visibility = if (isSshKind) View.VISIBLE else View.GONE
        // UUID/password Xray hanya untuk jalur HC "SSH via Xray"
        boxXUser.visibility = if (isSshXray) View.VISIBLE else View.GONE
        // Path WS & Host header: hidden hanya untuk SSH/SSH SSL murni;
        // SSH WS (path endpoint WS) dan SSH via Xray (path ws outbound) butuh
        // keduanya, sama seperti mode VMess/VLESS.
        lblPath.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        dlgPath.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        lblHostHeader.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        dlgHostHeader.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        // Payload/bug: SSH, SSH SSL, SSH WS (injek sebelum WS upgrade). Untuk
        // SSH via Xray tidak berlaku — transport ditangani Xray (diabaikan).
        val payloadUsable = isSshFamily || proto == "ssh-ws"
        dlgCustom.visibility = if (payloadUsable && !sdns) View.VISIBLE else View.GONE
        boxCustom.visibility =
            if (payloadUsable && !sdns && dlgCustom.isChecked) View.VISIBLE else View.GONE
        boxSlowdns.visibility = if (sdns) View.VISIBLE else View.GONE
        // Pemilih profil SlowDNS hanya relevan saat SlowDNS aktif
        dlgSdnsStyle.visibility = if (sdns) View.VISIBLE else View.GONE
        updateSdnsBoxes()
        // Jalur SlowDNS dan jalur HC tidak boleh digabung di UI — jalur HC
        // (SSH WS / SSH via Xray) diberi catatan agar user tidak mengaktifkan
        // SlowDNS bersamaan (SlowDNS tetap berjalan utuh di mode lama).
        if (sdns && (proto == "ssh-ws" || isSshXray)) {
            LogBus.post("Catatan: SlowDNS + jalur HC tidak digabung — jalur HC diabaikan saat SlowDNS aktif.")
        }
    }

    /** Tampilkan field profil SlowDNS aktif saja — keduanya jalan di 1 libdnstt. */
    private fun updateSdnsBoxes() {
        val hc = dlgSdnsStyle.selectedItemPosition == 1
        boxSdns1ft.visibility = if (hc) View.GONE else View.VISIBLE
        boxSdnsHc.visibility = if (hc) View.VISIBLE else View.GONE
    }

    private fun validateDialog(proto: String): String? {
        if (dlgHost.text.toString().trim().isEmpty()) return "Host harus diisi"
        val port = dlgPort.text.toString().trim().toIntOrNull()
        if (port == null || port < 1 || port > 65535) return "Port tidak valid (1-65535)"
        if (dlgUser.text.toString().trim().isEmpty())
            return if (proto == "vmess" || proto == "vless") "UUID harus diisi" else "Username harus diisi"
        val isSshKind = proto == "ssh" || proto == "ssl" ||
            proto == "ssh-ws" || proto.startsWith("ssh-xray-")
        if (isSshKind) {
            if (dlgPass.text.toString().isEmpty()) return "Password harus diisi"
            val payloadUsable = proto == "ssh" || proto == "ssl" || proto == "ssh-ws"
            if (payloadUsable && dlgCustom.isChecked &&
                dlgPayload.text.toString().trim().isEmpty() &&
                dlgProxyIP.text.toString().trim().isEmpty()
            ) return "Payload atau proxy minimal satu yang diisi"
        }
        if (dlgSlowdns.isChecked) {
            // Validasi per profil aktif — dua profil, satu libdnstt
            if (dlgSdnsStyle.selectedItemPosition == 1) {
                if (dlgHcNs.text.toString().trim().isEmpty())
                    return "Host NS HTTP Custom wajib diisi (domain slow-* dari autoscript)"
                if (dlgHcPub.text.toString().trim().isEmpty())
                    return "Public Key HC wajib diisi (64 hex blok HC — beda dari blok 1FT)"
            } else {
                if (dlgNs.text.toString().trim().isEmpty())
                    return "Nameserver SlowDNS wajib diisi (domain ns-*/nsx-* dari autoscript)"
                if (dlgPub.text.toString().trim().isEmpty())
                    return "Public Key SlowDNS wajib diisi (64 hex dari autoscript)"
            }
        }
        return null
    }

    private fun saveFromDialog(editIndex: Int) {
        val spec = MODE_SPECS[dlgMode.selectedItemPosition.coerceAtLeast(0)]
        val proto = spec.proto
        val err = validateDialog(proto)
        if (err != null) {
            Toast.makeText(this, err, Toast.LENGTH_LONG).show()
            return
        }
        val isEdit = editIndex in configs.indices
        val c = ConfigStore.UserConfig(
            id = if (isEdit) editingId else System.currentTimeMillis(),
            name = dlgName.text.toString().trim()
                .ifEmpty { "Config ${configs.size + 1}" },
            proto = proto,
            host = dlgHost.text.toString().trim(),
            port = dlgPort.text.toString().trim(),
            user = dlgUser.text.toString().trim(),
            pass = dlgPass.text.toString(),
            sni = dlgSni.text.toString().trim(),
            useCustom = dlgCustom.isChecked,
            payload = dlgPayload.text.toString().trim(),
            proxyIP = dlgProxyIP.text.toString().trim(),
            proxyPort = dlgProxyPort.text.toString().trim(),
            v2Path = dlgPath.text.toString().trim(),
            hostHeader = dlgHostHeader.text.toString().trim(),
            net = spec.net,
            tls = spec.tls,
            xUser = dlgXUser.text.toString().trim(),
            slowDns = dlgSlowdns.isChecked,
            sdnsStyle = if (dlgSdnsStyle.selectedItemPosition == 1) "hc" else "1ft",
            hcNs = dlgHcNs.text.toString().trim(),
            hcPub = dlgHcPub.text.toString().trim(),
            hcRes = dlgHcRes.text.toString().trim(),
            nsDomain = dlgNs.text.toString().trim(),
            pubKey = dlgPub.text.toString().trim(),
            dnsResolver = dlgRes.text.toString().trim()
        )
        if (isEdit) configs[editIndex] = c else configs.add(c)
        ConfigStore.save(this, configs)
        selectedIndex = configs.indexOf(c)
        refreshSpinner()
        Toast.makeText(this, "Config \"${c.name}\" disimpan", Toast.LENGTH_SHORT).show()
    }

    // ---------- Import link vmess:// vless:// trojan:// ss:// ssh:// ----------

    private fun openImportDialog() {
        val input = EditText(this)
        input.setSingleLine(false)
        input.minLines = 5
        input.gravity = android.view.Gravity.TOP
        input.textSize = 13f
        input.typeface = android.graphics.Typeface.MONOSPACE
        val pad = (14 * resources.displayMetrics.density).toInt()
        input.setPadding(pad, pad, pad, pad)
        input.hint = "klmpk://... (share dari app KLMPK — data lengkap)\nvmess://... atau vless://... atau trojan://...\nss://... atau ssh://user:pass@host:port\n(bisa banyak link, satu per baris)"
        AlertDialog.Builder(this)
            .setTitle("Import config")
            .setMessage("Tempel link dari provider/seller (vmess, vless, trojan, ss, ssh). Satu link per baris.")
            .setView(input)
            .setPositiveButton("Import") { _, _ -> importLinks(input.text.toString()) }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun importLinks(text: String) {
        var ok = 0
        var firstIdx = -1
        val errors = mutableListOf<String>()
        for (line in text.lines()) {
            val l = line.trim()
            if (l.isEmpty()) continue
            // klmpk:// = data lengkap buatan app ini (share config KLMPK → KLMPK).
            // Isi bisa object tunggal ATAU array (share semua config).
            if (l.startsWith("klmpk://", true)) {
                val json = b64(l.substring(8))
                if (json == null) {
                    errors.add(l.take(28) + "…")
                    continue
                }
                try {
                    val trimmed = json.trim()
                    if (trimmed.startsWith("[")) {
                        val arr = org.json.JSONArray(trimmed)
                        for (i in 0 until arr.length()) {
                            configs.add(ConfigStore.fromJson(arr.getJSONObject(i)))
                            ok++
                        }
                    } else {
                        configs.add(ConfigStore.fromJson(org.json.JSONObject(trimmed)))
                        ok++
                    }
                    if (firstIdx < 0) firstIdx = configs.size - 1
                } catch (t: Throwable) {
                    errors.add(l.take(28) + "…")
                }
                continue
            }
            val c = parseLink(l)
            if (c == null) errors.add(l.take(28) + "…")
            else {
                configs.add(c)
                if (firstIdx < 0) firstIdx = configs.size - 1
                ok++
            }
        }
        if (ok > 0) {
            ConfigStore.save(this, configs)
            selectedIndex = firstIdx
            refreshSpinner()
        }
        val msg = buildString {
            append("$ok config diimpor.")
            if (errors.isNotEmpty()) append(" ${errors.size} link gagal dibaca.")
        }
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
    }

    private fun nextId(): Long = System.nanoTime()

    private fun parseLink(link: String): ConfigStore.UserConfig? {
        val l = link.trim()
        return try {
            when {
                l.startsWith("vmess://", true) -> parseVmess(l.substring(8))
                l.startsWith("vless://", true) -> parseUserPassUri(l.substring(8), "vless")
                l.startsWith("trojan://", true) -> parseUserPassUri(l.substring(9), "trojan")
                l.startsWith("ss://", true) -> parseSs(l.substring(5))
                l.startsWith("ssh://", true) -> parseSsh(l.substring(6))
                else -> null
            }
        } catch (t: Throwable) {
            LogBus.post("Import gagal: ${t.message}")
            null
        }
    }

    private fun b64(s: String): String? {
        var b = s.trim().replace('-', '+').replace('_', '/')
            .replace("\r", "").replace("\n", "").replace(" ", "")
        if (b.isEmpty()) return null
        b += "=".repeat((4 - b.length % 4) % 4)
        return try {
            String(android.util.Base64.decode(b, android.util.Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: Throwable) {
            null
        }
    }

    // vmess://base64(JSON) — JSON: ps(add nama), add(host), port, id(UUID),
    // aid, net(ws/grpc/xhttp/tcp), path, host(header ws), tls, sni, alpn.
    // Link slowdns dari autoscript KLMPK membawa field ekstra:
    // "slowdns" (domain NS nsx-*) dan "slowdnskey" (public key dnstt).
    private fun parseVmess(b64Part: String): ConfigStore.UserConfig? {
        val json = b64(b64Part) ?: return null
        val o = org.json.JSONObject(json)
        val host = o.optString("add")
        val port = o.opt("port")?.toString() ?: ""
        val uuid = o.optString("id")
        if (host.isEmpty() || port.isEmpty() || uuid.isEmpty()) return null
        val net = o.optString("net").ifEmpty { "ws" }.lowercase()
        val sdnsNs = o.optString("slowdns")
        return ConfigStore.UserConfig(
            id = nextId(),
            name = o.optString("ps").ifEmpty { "vmess-$host" },
            proto = "vmess",
            host = host,
            port = port,
            user = uuid,
            sni = o.optString("sni"),
            v2Path = o.optString("path"),
            hostHeader = o.optString("host"),
            net = net,
            aid = o.opt("aid")?.toString() ?: "0",
            tls = o.optString("tls").equals("tls", true),
            slowDns = sdnsNs.isNotEmpty(),
            nsDomain = sdnsNs,
            pubKey = o.optString("slowdnskey")
        )
    }

    // vless://uuid@host:port?params#nama — trojan://password@host:port?params#nama
    private fun parseUserPassUri(rest: String, proto: String): ConfigStore.UserConfig? {
        val body = rest.substringBefore('#')
        val nameRaw = rest.substringAfter('#', "")
        val name = if (nameRaw.isEmpty()) "" else java.net.URLDecoder.decode(nameRaw, "UTF-8")
        val main = body.substringBefore('?')
        val query = body.substringAfter('?', "")
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val user = main.substring(0, at)
        val hostPort = main.substring(at + 1)
        val colon = hostPort.lastIndexOf(':')
        if (colon <= 0) return null
        val host = hostPort.substring(0, colon).removeSurrounding("[", "]")
        val port = hostPort.substring(colon + 1).substringBefore('/')
        if (host.isEmpty() || port.toIntOrNull() == null || user.isEmpty()) return null
        val p = HashMap<String, String>()
        for (kv in query.split('&')) {
            val i = kv.indexOf('=')
            if (i > 0) {
                val k = kv.substring(0, i).lowercase()
                p[k] = try {
                    java.net.URLDecoder.decode(kv.substring(i + 1), "UTF-8")
                } catch (_: Throwable) {
                    kv.substring(i + 1)
                }
            }
        }
        val security = (p["security"] ?: if (proto == "trojan") "tls" else "none").lowercase()
        val type = (p["type"] ?: "tcp").lowercase()
        val sdnsNs = p["slowdns"] ?: ""
        return ConfigStore.UserConfig(
            id = nextId(),
            name = name.ifEmpty { "$proto-$host" },
            proto = proto,
            host = host,
            port = port,
            user = user,
            sni = p["sni"] ?: p["peer"] ?: "",
            v2Path = p["path"] ?: "",
            hostHeader = p["host"] ?: "",
            net = type,
            tls = security == "tls" || security == "reality",
            flow = p["flow"] ?: "",
            pbk = p["pbk"] ?: "",
            sid = p["sid"] ?: "",
            fp = p["fp"] ?: "",
            alpn = p["alpn"] ?: "",
            slowDns = sdnsNs.isNotEmpty(),
            nsDomain = sdnsNs,
            pubKey = p["slowdnskey"] ?: ""
        )
    }

    // ss://base64(method:password)@host:port#nama  atau
    // ss://base64(method:password@host:port)#nama
    private fun parseSs(rest: String): ConfigStore.UserConfig? {
        val body = rest.substringBefore('#')
        val nameRaw = rest.substringAfter('#', "")
        val name = if (nameRaw.isEmpty()) "" else java.net.URLDecoder.decode(nameRaw, "UTF-8")
        val at = body.lastIndexOf('@')
        val cred: String
        val hostPort: String
        if (at > 0) {
            val dec = b64(body.substring(0, at))
            cred = if (dec != null && dec.contains(':')) dec
            else java.net.URLDecoder.decode(body.substring(0, at), "UTF-8")
            hostPort = body.substring(at + 1).substringBefore('/')
        } else {
            val dec = b64(body) ?: return null
            val at2 = dec.lastIndexOf('@')
            if (at2 <= 0) return null
            cred = dec.substring(0, at2)
            hostPort = dec.substring(at2 + 1).substringBefore('/')
        }
        val c1 = cred.indexOf(':')
        if (c1 < 0) return null
        val method = cred.substring(0, c1)
        val pass = cred.substring(c1 + 1)
        val c2 = hostPort.lastIndexOf(':')
        if (c2 <= 0) return null
        val host = hostPort.substring(0, c2).removeSurrounding("[", "]")
        val port = hostPort.substring(c2 + 1)
        if (host.isEmpty() || port.toIntOrNull() == null || pass.isEmpty()) return null
        return ConfigStore.UserConfig(
            id = nextId(),
            name = name.ifEmpty { "ss-$host" },
            proto = "ss",
            host = host,
            port = port,
            user = pass,
            method = method,
            net = "tcp"
        )
    }

    // ssh://user:pass@host:port#nama (pass & port opsional, default 22)
    private fun parseSsh(rest: String): ConfigStore.UserConfig? {
        val body = rest.substringBefore('#')
        val nameRaw = rest.substringAfter('#', "")
        val name = if (nameRaw.isEmpty()) "" else java.net.URLDecoder.decode(nameRaw, "UTF-8")
        val main = body.substringBefore('?')
        val at = main.lastIndexOf('@')
        if (at <= 0) return null
        val userPass = main.substring(0, at)
        val hostPort = main.substring(at + 1)
        val c = hostPort.lastIndexOf(':')
        if (c <= 0) return null
        val host = hostPort.substring(0, c).removeSurrounding("[", "]")
        val port = hostPort.substring(c + 1).ifEmpty { "22" }
        if (host.isEmpty() || port.toIntOrNull() == null) return null
        val uc = userPass.indexOf(':')
        val user = if (uc >= 0) userPass.substring(0, uc) else userPass
        val pass = if (uc >= 0) userPass.substring(uc + 1) else ""
        if (user.isEmpty()) return null
        return ConfigStore.UserConfig(
            id = nextId(),
            name = name.ifEmpty { "ssh-$host" },
            proto = "ssh",
            host = host,
            port = port,
            user = java.net.URLDecoder.decode(user, "UTF-8"),
            pass = try {
                java.net.URLDecoder.decode(pass, "UTF-8")
            } catch (_: Throwable) {
                pass
            },
            net = "tcp"
        )
    }

    // ---------- Share config ----------

    private fun openShareDialog() {
        if (configs.isEmpty()) {
            Toast.makeText(this, "Belum ada config untuk dibagikan", Toast.LENGTH_SHORT).show()
            return
        }
        val c = configs[selectedIndex]
        val items = arrayOf(
            "Config terpilih \"${c.name}\" — link standar (vmess/vless/trojan/ss/ssh)",
            "Config terpilih \"${c.name}\" — data lengkap KLMPK (klmpk://)",
            "SEMUA config (${configs.size}) — data lengkap KLMPK (klmpk://)"
        )
        AlertDialog.Builder(this)
            .setTitle("Share config")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> {
                        val link = stdLink(c)
                        if (link == null) {
                            Toast.makeText(
                                this,
                                "Mode \"${ConfigStore.modeLabel(c)}\" tidak punya link standar — pakai opsi klmpk://",
                                Toast.LENGTH_LONG
                            ).show()
                        } else {
                            shareText(
                                "Config KLMPK VPN — ${c.name} [${ConfigStore.modeLabel(c)}]\n$link",
                                "Bagikan link"
                            )
                        }
                    }
                    1 -> shareText(
                        "Config KLMPK VPN — ${c.name} [${ConfigStore.modeLabel(c)}]\n" +
                            "Import di app KLMPK VPN: IMPORT → tempel link di bawah:\n${klmpkLink(listOf(c))}",
                        "Bagikan config"
                    )
                    else -> shareText(
                        "Config KLMPK VPN — ${configs.size} config\n" +
                            "Import di app KLMPK VPN: IMPORT → tempel link di bawah:\n${klmpkLink(configs)}",
                        "Bagikan semua config"
                    )
                }
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun shareText(text: String, title: String) {
        try {
            val i = Intent(Intent.ACTION_SEND)
            i.type = "text/plain"
            i.putExtra(Intent.EXTRA_SUBJECT, "Config KLMPK VPN")
            i.putExtra(Intent.EXTRA_TEXT, text)
            startActivity(Intent.createChooser(i, title))
        } catch (t: Throwable) {
            Toast.makeText(this, "Tidak ada app untuk membagikan", Toast.LENGTH_SHORT).show()
        }
    }

    /** Link standar per protokol — bisa diimport oleh app tunnel lain juga. */
    private fun stdLink(c: ConfigStore.UserConfig): String? = try {
        val frag = if (c.name.isNotEmpty())
            "#" + java.net.URLEncoder.encode(c.name, "UTF-8") else ""
        when (c.proto) {
            "vmess" -> {
                val o = org.json.JSONObject()
                o.put("ps", c.name)
                o.put("add", c.host)
                o.put("port", c.port)
                o.put("id", c.user)
                o.put("aid", c.aid.ifEmpty { "0" })
                o.put("net", c.net.ifEmpty { "ws" })
                o.put("path", c.v2Path)
                o.put("host", c.hostHeader)
                o.put("tls", if (c.tls) "tls" else "")
                if (c.sni.isNotEmpty()) o.put("sni", c.sni)
                if (c.slowDns) {
                    o.put("slowdns", c.nsDomain)
                    o.put("slowdnskey", c.pubKey)
                }
                "vmess://" + b64e(o.toString())
            }
            "vless", "trojan" -> {
                val q = StringBuilder()
                q.append("type=").append(c.net.ifEmpty { "tcp" })
                q.append("&security=").append(
                    when {
                        c.pbk.isNotEmpty() -> "reality"
                        c.tls -> "tls"
                        else -> "none"
                    }
                )
                if (c.sni.isNotEmpty()) q.append("&sni=").append(urlEncode(c.sni))
                if (c.v2Path.isNotEmpty()) q.append("&path=").append(urlEncode(c.v2Path))
                if (c.hostHeader.isNotEmpty()) q.append("&host=").append(urlEncode(c.hostHeader))
                if (c.flow.isNotEmpty()) q.append("&flow=").append(urlEncode(c.flow))
                if (c.pbk.isNotEmpty()) q.append("&pbk=").append(urlEncode(c.pbk))
                if (c.sid.isNotEmpty()) q.append("&sid=").append(urlEncode(c.sid))
                if (c.fp.isNotEmpty()) q.append("&fp=").append(urlEncode(c.fp))
                if (c.alpn.isNotEmpty()) q.append("&alpn=").append(urlEncode(c.alpn))
                if (c.slowDns) {
                    q.append("&slowdns=").append(urlEncode(c.nsDomain))
                    q.append("&slowdnskey=").append(urlEncode(c.pubKey))
                }
                "${c.proto}://${urlEncode(c.user)}@${c.host}:${c.port}?$q$frag"
            }
            "ss" -> "ss://${b64e("${c.method}:${c.user}")}@${c.host}:${c.port}$frag"
            // ssh & ssl diexport sebagai ssh:// — mode SSL/SNI perlu diatur ulang
            // manual di klien lain (link ssh:// standar tidak menyimpan flag SSL).
            "ssh", "ssl" ->
                "ssh://${urlEncode(c.user)}:${urlEncode(c.pass)}@${c.host}:${c.port}$frag"
            // SSH WS/WSS & SSH via Xray: format khusus app ini — klmpk:// saja.
            else -> null
        }
    } catch (t: Throwable) {
        null
    }

    /** klmpk:// = base64(JSON) semua field — share KLMPK → KLMPK, tidak ada field hilang. */
    private fun klmpkLink(list: List<ConfigStore.UserConfig>): String {
        val arr = org.json.JSONArray()
        for (c in list) arr.put(ConfigStore.toJson(c))
        return "klmpk://" + b64e(arr.toString())
    }

    private fun b64e(s: String): String =
        android.util.Base64.encodeToString(
            s.toByteArray(Charsets.UTF_8),
            android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP
        )

    private fun urlEncode(s: String): String = java.net.URLEncoder.encode(s, "UTF-8")

    // ---------- Drawer samping: buka/tutup + ganti tema ----------

    private fun openDrawer() {
        drawer.visibility = View.VISIBLE
        scrim.visibility = View.VISIBLE
        drawer.animate().translationX(0f).setDuration(180).start()
    }

    private fun closeDrawer() {
        drawer.animate()
            .translationX(-drawer.width.toFloat())
            .setDuration(180)
            .withEndAction {
                drawer.visibility = View.GONE
                scrim.visibility = View.GONE
            }.start()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (drawer.visibility == View.VISIBLE) closeDrawer() else super.onBackPressed()
    }

    /** Definisi tema: warna aksen + latar + teks. 5 gelap + 1 terang. */
    private class ThemeDef(
        val name: String,
        val accent: Int,     // judul, tombol CONNECT, status, ping
        val accentAlt: Int,  // nilai download/upload
        val pageBg: Int,     // latar halaman
        val cardBg: Int,     // kartu + drawer
        val textMain: Int,   // teks utama
        val textSub: Int,    // label kecil
        val logText: Int     // teks log
    )

    private val THEMES = listOf(
        ThemeDef(
            "Hijau Klasik", 0xFF38C172.toInt(), 0xFF7BC96F.toInt(),
            0xFF0E1116.toInt(), 0xFF161C26.toInt(),
            0xFFE6E9EF.toInt(), 0xFF8A93A5.toInt(), 0xFFC7CFDD.toInt()
        ),
        ThemeDef(
            "Biru Laut", 0xFF2D9CDB.toInt(), 0xFF5BA8D0.toInt(),
            0xFF0B1420.toInt(), 0xFF14202E.toInt(),
            0xFFE6E9EF.toInt(), 0xFF8A93A5.toInt(), 0xFFC7CFDD.toInt()
        ),
        ThemeDef(
            "Ungu Neon", 0xFFA78BFA.toInt(), 0xFFC084FC.toInt(),
            0xFF120B1E.toInt(), 0xFF1C1430.toInt(),
            0xFFEDE9F8.toInt(), 0xFF9A8FB0.toInt(), 0xFFD9D2EE.toInt()
        ),
        ThemeDef(
            "Merah Mars", 0xFFEF5350.toInt(), 0xFFE8A0A0.toInt(),
            0xFF160C0C.toInt(), 0xFF241414.toInt(),
            0xFFF6E8E8.toInt(), 0xFFA58C8C.toInt(), 0xFFE3CFCF.toInt()
        ),
        ThemeDef(
            "Cyan Listrik", 0xFF00E5FF.toInt(), 0xFF38B2AC.toInt(),
            0xFF0A1416.toInt(), 0xFF102024.toInt(),
            0xFFE4F3F5.toInt(), 0xFF7FA0A6.toInt(), 0xFFC4DFE3.toInt()
        ),
        ThemeDef(
            "Terang Bersih", 0xFF1E9E55.toInt(), 0xFF2D9CDB.toInt(),
            0xFFF2F5F9.toInt(), 0xFFFFFFFF.toInt(),
            0xFF17202A.toInt(), 0xFF5A6472.toInt(), 0xFF2A3340.toInt()
        )
    )

    /** Terapkan tema ke semua warna UI (dipanggil saat pilih tema di drawer). */
    private fun applyTheme() {
        val t = THEMES[themeIndex]
        rootBg.background.mutate().setTint(t.pageBg)
        cardServer.background.mutate().setTint(t.cardBg)
        cardStatus.background.mutate().setTint(t.cardBg)
        cardLog.background.mutate().setTint(t.cardBg)
        drawer.background.mutate().setTint(t.cardBg)
        txtTitle.setTextColor(t.accent)
        txtSub.setTextColor(t.textSub)
        txtVersion.setTextColor(t.accent)
        btnMenu.setTextColor(t.textMain)
        txtStatus.setTextColor(t.accent)
        txtDurasi.setTextColor(t.textMain)
        txtPing.setTextColor(t.accent)
        txtDl.setTextColor(t.accentAlt)
        txtUl.setTextColor(t.accentAlt)
        txtLog.setTextColor(t.logText)
        lblServer.setTextColor(t.textSub)
        lblDurasi.setTextColor(t.textSub)
        lblPing.setTextColor(t.textSub)
        lblDl.setTextColor(t.textSub)
        lblUl.setTextColor(t.textSub)
        lblLog.setTextColor(t.textSub)
        lblDrawerConfig.setTextColor(t.textSub)
        lblDrawerTools.setTextColor(t.textSub)
        lblDrawerTheme.setTextColor(t.textSub)
        txtDrawerSub.setTextColor(t.textSub)
        btnConnect.background.mutate().setTint(t.accent)
        btnConnect.setTextColor(0xFFFFFFFF.toInt())
        buildThemeMenu()
    }

    private lateinit var lblDrawerConfig: TextView
    private lateinit var lblDrawerTools: TextView
    private lateinit var lblDrawerTheme: TextView
    private lateinit var txtDrawerSub: TextView

    /** Baris pilihan tema di drawer: titik warna + nama + tanda ✓ tema aktif. */
    private fun buildThemeMenu() {
        val selected = themeIndex
        themeList.removeAllViews()
        THEMES.forEachIndexed { i, t ->
            val row = LinearLayout(this)
            row.orientation = LinearLayout.HORIZONTAL
            row.gravity = android.view.Gravity.CENTER_VERTICAL
            row.setPadding(dp(6), dp(10), dp(6), dp(10))
            row.setOnClickListener {
                themeIndex = i
                getSharedPreferences("klmpk_state", MODE_PRIVATE)
                    .edit().putInt("ui_theme", i).apply()
                applyTheme()
            }
            val dot = View(this)
            dot.layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).also {
                it.marginEnd = dp(10)
            }
            dot.background = drawable(R.drawable.bg_dot)
            dot.background.mutate().setTint(t.accent)
            row.addView(dot)
            val label = TextView(this)
            label.text = (if (i == selected) "✓  " else "     ") + t.name
            label.textSize = 14f
            label.setTextColor(THEMES[themeIndex].textMain)
            row.addView(label)
            themeList.addView(row)
        }
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun drawable(id: Int): android.graphics.drawable.Drawable =
        getDrawable(id) ?: android.graphics.drawable.ColorDrawable(0)

    // ---------- Log berwarna (ala app inject) ----------

    private fun appendLogLine(line: String) {
        txtLog.append(Html.fromHtml(colorize(line), Html.FROM_HTML_MODE_LEGACY))
        txtLog.append("\n")
    }

    private fun wrap(s: String, color: String, bold: Boolean = false): String =
        (if (bold) "<b>" else "") + "<font color=\"$color\">$s</font>" + (if (bold) "</b>" else "")

    /** Baris log → HTML berwarna: timestamp abu, banner VPS mengikuti kode
     *  warna ANSI dari server (cyan/kuning/merah — seperti punya temen),
     *  status konek/putus, dan ping bergradasi hijau/kuning/merah. */
    private fun colorize(raw: String): String {
        // Banner VPS berisi HTML (<font color='green'>, <b>, <br>, &#…;) —
        // render APA ADANYA supaya warna/tebal/ikon dari server tampil rapi
        // seperti app inject, bukan tampil mentah sebagai teks.
        val hasHtml = raw.contains("<font") || raw.contains("<b>") ||
            raw.contains("<br") || raw.contains("<p") ||
            raw.contains("<span") || raw.contains("<div") ||
            raw.contains("<center") || raw.contains("&#")
        if (hasHtml) {
            val m = Regex("^\\[\\d{2}:\\d{2}:\\d{2}]\\s*").find(raw)
            val head = m?.value?.let { "<font color=\"#8A93A5\">${it.trim()}</font> " } ?: ""
            val body = raw.substring(m?.value?.length ?: 0)
                .replace(Regex("\u001B\\[[0-9;]*m"), "")  // buang ANSI kalau campur
                .replace(Regex("(?i)</?p[^>]*>"), "")     // <p…> bikin baris kosong
                .replace(Regex("(?i)</?center[^>]*>"), "")
            return colorizePing(head + body, raw)
        }
        val esc = raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        val hasAnsi = esc.contains('\u001B')
        val body = if (hasAnsi) ansiToHtml(esc) else esc
        // Timestamp abu-abu.
        val ts = Regex("^\\[(\\d{2}:\\d{2}:\\d{2})]").replace(body) { m ->
            "<font color=\"#8A93A5\">[${m.groupValues[1]}]</font>"
        }
        // Teks polos (tanpa kode ANSI) untuk menentukan warna kategori.
        val plain = raw.replace(Regex("\u001B\\[[0-9;]*m"), "")
        val html = when {
            hasAnsi -> ts // banner berwarna dari VPS — warnanya sudah dikonversi
            plain.contains("Banner server:") || plain.contains("Banner VPS:") ->
                wrap(ts, "#00E5FF", bold = true)
            plain.contains("DISCONNECT") || plain.contains("gagal") ||
                plain.contains("Gagal") || plain.contains("error") ||
                plain.contains("Error") || plain.contains("tidak hidup") ->
                wrap(ts, "#FF5252")
            plain.contains("Menghubungkan") || plain.contains("Menyambung") ||
                plain.contains("menyambung") || plain.contains("menunggu") ||
                plain.contains("menghubungkan") ->
                wrap(ts, "#FFD54F")
            plain.contains("AKTIF") || plain.contains("berhasil") ||
                plain.contains("tersambung") || plain.contains("terhubung") ||
                plain.contains("handshake ok") || plain.contains("Terhubung") ->
                wrap(ts, "#38C172")
            else -> ts
        }
        return colorizePing(html, plain)
    }

    /** Nilai "…ms" di baris Ping diberi warna: hijau <150, kuning <500, merah ≥500. */
    private fun colorizePing(html: String, plain: String): String {
        if (!plain.contains("Ping") && !plain.contains("ping")) return html
        val m = Regex("(\\d+)\\s*ms").find(plain) ?: return html
        val ms = m.groupValues[1].toLongOrNull() ?: return html
        val color = when {
            ms < 150 -> "#38C172"
            ms < 500 -> "#FFD54F"
            else -> "#FF5252"
        }
        val re = Regex(Regex.escape(m.groupValues[1] + " ms"))
        return re.replaceFirst(
            html,
            "<b><font color=\"$color\">${m.groupValues[1]} ms</font></b>"
        )
    }

    /** Kode warna ANSI (ESC[…m) dari banner VPS → <font color> HTML, transparan. */
    private fun ansiToHtml(s: String): String {
        // Buang escape non-warna (OSC/title) kalau ada.
        var t = s.replace(Regex("\u001B\\][^\u0007\u001B]*(\u0007|\u001B\\\\)?"), "")
        val colors = mapOf(
            "30" to "#6B7280", "31" to "#FF5252", "32" to "#38C172", "33" to "#FFD54F",
            "34" to "#4FC3F7", "35" to "#BA68C8", "36" to "#00E5FF", "37" to "#E6E9EF",
            "90" to "#8A93A5", "91" to "#FF5252", "92" to "#38C172", "93" to "#FFD54F",
            "94" to "#4FC3F7", "95" to "#BA68C8", "96" to "#00E5FF", "97" to "#E6E9EF"
        )
        val sb = StringBuilder()
        var open = false
        var last = 0
        val re = Regex("\u001B\\[([0-9;]*)m")
        for (m in re.findAll(t)) {
            sb.append(t.substring(last, m.range.first))
            if (open) { sb.append("</font>"); open = false }
            for (c in m.groupValues[1].split(';').filter { it.isNotEmpty() }) {
                when {
                    c == "1" || c == "5" -> sb.append("<b>")
                    colors.containsKey(c) -> { sb.append("<font color=\"${colors[c]}\">"); open = true }
                }
            }
            last = m.range.last + 1
        }
        sb.append(t.substring(last))
        if (open) sb.append("</font>")
        return sb.toString()
    }

    // ---------- Start / Stop ----------

    private fun onStartClicked() {
        if (configs.isEmpty()) {
            Toast.makeText(this, "Buat config dulu — tekan BUAT CONFIG", Toast.LENGTH_LONG).show()
            openConfigDialog(-1)
            return
        }
        if (TunnelService.isRunning) {
            Toast.makeText(this, "Sudah berjalan — tekan STOP dulu", Toast.LENGTH_SHORT).show()
            return
        }
        pendingIndex = selectedIndex
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 9)
        }
        maybeIgnoreBatteryOptimizations()
    }

    // Pola 1FTunnel: minta whitelist battery optimization supaya tunnel tidak dibunuh
    // killer bawaan OEM (MIUI/ColorOS dkk) saat app ditutup dari recents.
    private fun maybeIgnoreBatteryOptimizations() {
        if (Build.VERSION.SDK_INT >= 23) {
            val pm = getSystemService(POWER_SERVICE) as android.os.PowerManager
            if (!pm.isIgnoringBatteryOptimizations(packageName)) {
                try {
                    @Suppress("BatteryLife")
                    val i = Intent(
                        android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS
                    ).setData(android.net.Uri.parse("package:$packageName"))
                    startActivityForResult(i, reqBatt)
                    return
                } catch (t: Throwable) {
                    // Device tidak mendukung dialog itu — lanjut tanpa whitelist.
                }
            }
        }
        vpnPrepare()
    }

    private fun vpnPrepare() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            startActivityForResult(intent, reqVpn)
        } else {
            launchTunnel()
        }
    }

    private fun launchTunnel() {
        val i = Intent(this, TunnelService::class.java)
            .putExtra(TunnelService.EXTRA_ENTRY, pendingIndex)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i) else startService(i)
        Toast.makeText(this, "Menghubungkan…", Toast.LENGTH_SHORT).show()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == reqBatt) {
            // Ditolak pun tetap lanjut; hanya berarti OS boleh agresif mematikan proses.
            vpnPrepare()
        } else if (requestCode == reqVpn) {
            if (resultCode == RESULT_OK) launchTunnel()
            else Toast.makeText(this, "Izin VPN ditolak", Toast.LENGTH_LONG).show()
        }
    }

    private fun refreshUi() {
        val c = configs.getOrNull(selectedIndex)
        val running = TunnelService.isRunning
        val connecting = running && !TunnelService.engineReady
        val status = when {
            connecting -> "TERHUBUNG — menyambungkan engine…"
            running && c != null ->
                "AKTIF — ${ConfigStore.modeLabel(c)} (${c.host}:${c.port})"
            running -> "AKTIF"
            else -> "DISCONNECTED"
        }
        txtStatus.text = status
        // Titik status + tombol ikut kondisi tunnel. Warna tombol CONNECT
        // diatur oleh tema (applyTheme) — jangan di-reset di sini.
        if (connecting) {
            dotStatus.background.mutate().setTint(0xFFE6B34C.toInt())
        } else if (running) {
            dotStatus.background.mutate().setTint(0xFF38C172.toInt())
        } else {
            dotStatus.background.mutate().setTint(0xFFE23D3D.toInt())
        }
        btnConnect.isEnabled = !running
        btnDisconnect.isEnabled = running
        btnDisconnect.alpha = if (running) 1f else 0.55f
        updateStats()
    }

    /**
     * Timer durasi pemakaian + statistik download/upload realtime.
     * Counter per-UID TrafficStats — trafik TUN dihitung ke UID app ini.
     */
    private fun updateStats() {
        if (!TunnelService.isRunning || TunnelService.startedAt == 0L) {
            txtDurasi.text = "—"
            txtPing.text = if (manualPingMs >= 0) "$manualPingMs ms" else "—"
            txtDl.text = "—"
            txtUl.text = "—"
            lastRx = 0L
            lastTx = 0L
            return
        }
        val el = System.currentTimeMillis() - TunnelService.startedAt
        txtDurasi.text = String.format(
            "%02d:%02d:%02d", el / 3600000, (el / 60000) % 60, (el / 1000) % 60
        )
        txtPing.text = if (TunnelService.lastPingMs >= 0)
            "${TunnelService.lastPingMs} ms" else "…"
        val rx = if (TunnelService.uid >= 0)
            (android.net.TrafficStats.getUidRxBytes(TunnelService.uid) - TunnelService.baseRx).coerceAtLeast(0)
        else
            (android.net.TrafficStats.getTotalRxBytes() - TunnelService.baseRx).coerceAtLeast(0)
        val tx = if (TunnelService.uid >= 0)
            (android.net.TrafficStats.getUidTxBytes(TunnelService.uid) - TunnelService.baseTx).coerceAtLeast(0)
        else
            (android.net.TrafficStats.getTotalTxBytes() - TunnelService.baseTx).coerceAtLeast(0)
        var rxSpeed = 0L
        var txSpeed = 0L
        if (lastRx > 0 || lastTx > 0) {
            rxSpeed = (rx - lastRx).coerceAtLeast(0)
            txSpeed = (tx - lastTx).coerceAtLeast(0)
        }
        lastRx = rx
        lastTx = tx
        txtDl.text = "${fmtBytes(rx)} (${fmtBytes(rxSpeed)}/s)"
        txtUl.text = "${fmtBytes(tx)} (${fmtBytes(txSpeed)}/s)"
    }

    private fun fmtBytes(b: Long): String = when {
        b >= 1_073_741_824L -> String.format("%.2fGB", b / 1_073_741_824.0)
        b >= 1_048_576L -> String.format("%.1fMB", b / 1_048_576.0)
        b >= 1024L -> String.format("%.1fKB", b / 1024.0)
        else -> "${b}B"
    }

    /**
     * Ping manual sekali langsung ke server config terpilih (bisa sebelum
     * tunnel aktif) — SSH/SSL/Xray → TCP host:port, SlowDNS → NS:53.
     */
    private fun pingNow() {
        val c = configs.getOrNull(selectedIndex)
        if (c == null) {
            Toast.makeText(this, "Belum ada config — buat config dulu", Toast.LENGTH_SHORT).show()
            return
        }
        val entry = ConfigStore.toServerEntry(c)
        if (entry == null || !entry.usable) {
            Toast.makeText(this, "Config tidak valid", Toast.LENGTH_SHORT).show()
            return
        }
        val target = if (entry.sdns) entry.sdnsNs.ifEmpty { entry.serverIP } else entry.serverIP
        val port = if (entry.sdns) 53 else entry.connectPort
        LogBus.post("Ping manual $target:$port …")
        btnPingNow.isEnabled = false
        Thread {
            val ms = pingTcpNow(target, port)
            runOnUiThread {
                btnPingNow.isEnabled = true
                if (ms >= 0) {
                    manualPingMs = ms
                    if (!TunnelService.isRunning) txtPing.text = "$ms ms"
                    LogBus.post("Ping $target:$port: $ms ms")
                } else {
                    LogBus.post("Ping $target:$port: gagal (timeout 4s)")
                    Toast.makeText(this, "Ping gagal — server tidak merespon", Toast.LENGTH_SHORT).show()
                }
            }
        }.start()
    }

    private fun pingTcpNow(host: String, port: Int): Long = try {
        val t0 = android.os.SystemClock.elapsedRealtime()
        java.net.Socket().use {
            it.connect(java.net.InetSocketAddress(host, port), 4000)
        }
        android.os.SystemClock.elapsedRealtime() - t0
    } catch (_: Throwable) {
        -1
    }

    override fun onDestroy() {
        LogBus.listener = null
        handler.removeCallbacks(uiTick)
        super.onDestroy()
    }
}
