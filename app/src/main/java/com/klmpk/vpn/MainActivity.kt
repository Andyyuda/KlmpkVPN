package com.klmpk.vpn

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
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
    private val MODES = listOf("SSH", "SSH SSL / SNI", "VMess WS", "VLESS WS-TLS")
    private val PROTOS = listOf("ssh", "ssl", "vmess", "vless")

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
    private lateinit var btnStart: Button
    private lateinit var btnStop: Button
    private lateinit var btnPing: Button
    private lateinit var btnClear: Button
    private lateinit var btnCopy: Button
    private lateinit var txtStatus: TextView
    private lateinit var txtLog: TextView
    private lateinit var scLog: ScrollView
    private lateinit var cbPing: CheckBox
    private lateinit var txtStats: TextView
    private var lastRx = 0L
    private var lastTx = 0L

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

    private val handler = Handler(Looper.getMainLooper())
    private val uiTick = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        spServer = findViewById(R.id.spServer)
        btnAdd = findViewById(R.id.btnAdd)
        btnEdit = findViewById(R.id.btnEdit)
        btnImport = findViewById(R.id.btnImport)
        btnShare = findViewById(R.id.btnShare)
        btnDelete = findViewById(R.id.btnDelete)
        btnStart = findViewById(R.id.btnStart)
        btnStop = findViewById(R.id.btnStop)
        btnPing = findViewById(R.id.btnPing)
        btnClear = findViewById(R.id.btnClear)
        btnCopy = findViewById(R.id.btnCopy)
        txtStatus = findViewById(R.id.txtStatus)
        txtLog = findViewById(R.id.txtLog)
        scLog = findViewById(R.id.scLog)
        cbPing = findViewById(R.id.cbPing)
        txtStats = findViewById(R.id.txtStats)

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
        btnStart.setOnClickListener { onStartClicked() }
        btnStop.setOnClickListener {
            TunnelService.requestStop()
            Toast.makeText(this, "Menghentikan tunnel…", Toast.LENGTH_SHORT).show()
        }
        btnPing.setOnClickListener { runPing() }
        btnClear.setOnClickListener {
            LogBus.clear()
            txtLog.text = "Log dibersihkan.\n"
        }
        // COPY LOG: salin seluruh isi log ke clipboard — supaya saat gagal
        // konek/diskonek, log bisa langsung ditempel ke chat untuk dianalisa
        // (mis. membandingkan config SlowDNS dengan 1FTunnel).
        btnCopy.setOnClickListener {
            val text = LogBus.snapshot()
            val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
            cm.setPrimaryClip(android.content.ClipData.newPlainText("KLMPK VPN log", text))
            Toast.makeText(
                this,
                "Log tersalin (${text.lines().size} baris) — tempel ke chat/WhatsApp",
                Toast.LENGTH_SHORT
            ).show()
        }
        val prefsPing = getSharedPreferences("klmpk_state", MODE_PRIVATE)
        cbPing.isChecked = prefsPing.getBoolean("auto_ping", true)
        cbPing.setOnCheckedChangeListener { _, checked ->
            TunnelService.autoPing = checked
            prefsPing.edit().putBoolean("auto_ping", checked).apply()
            LogBus.post(if (checked) "Auto ping dinyalakan (tiap 5 detik)." else "Auto ping dimatikan.")
        }

        loadConfigs()

        txtLog.text = LogBus.snapshot()
        LogBus.listener = { line ->
            runOnUiThread {
                txtLog.append(line + "\n")
                scLog.fullScroll(View.FOCUS_DOWN)
            }
        }
        handler.post(uiTick)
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

        dlgMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, MODES)
        dlgMode.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                toggleSections(PROTOS[pos])
            }

            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
        dlgCustom.setOnCheckedChangeListener { _, checked ->
            boxCustom.visibility = if (checked) View.VISIBLE else View.GONE
        }
        dlgSlowdns.setOnCheckedChangeListener { _, _ ->
            toggleSections(PROTOS[dlgMode.selectedItemPosition.coerceAtLeast(0)])
        }

        if (isEdit) {
            val c = configs[editIndex]
            dlgMode.setSelection(PROTOS.indexOf(c.proto).coerceAtLeast(0), false)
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
        }
        toggleSections(if (isEdit) configs[editIndex].proto else "ssh")

        AlertDialog.Builder(this)
            .setTitle(if (isEdit) "Edit Config" else "Buat Config")
            .setView(view)
            .setPositiveButton("Simpan") { _, _ -> saveFromDialog(editIndex) }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun toggleSections(proto: String) {
        val isSshFamily = proto == "ssh" || proto == "ssl"
        val sdns = dlgSlowdns.isChecked
        boxSni.visibility = if (proto == "ssl" || proto == "vless") View.VISIBLE else View.GONE
        lblPass.visibility = if (isSshFamily) View.VISIBLE else View.GONE
        dlgPass.visibility = if (isSshFamily) View.VISIBLE else View.GONE
        lblPath.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        dlgPath.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        // Host header ala 1FTunnel: tampil untuk mode Xray (VMess/VLESS)
        lblHostHeader.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        dlgHostHeader.visibility = if (isSshFamily) View.GONE else View.VISIBLE
        // SlowDNS bisa untuk semua mode; SSH+SlowDNS tidak pakai payload/bug
        dlgCustom.visibility = if (isSshFamily && !sdns) View.VISIBLE else View.GONE
        boxCustom.visibility =
            if (isSshFamily && !sdns && dlgCustom.isChecked) View.VISIBLE else View.GONE
        boxSlowdns.visibility = if (sdns) View.VISIBLE else View.GONE
    }

    private fun validateDialog(proto: String): String? {
        if (dlgHost.text.toString().trim().isEmpty()) return "Host harus diisi"
        val port = dlgPort.text.toString().trim().toIntOrNull()
        if (port == null || port < 1 || port > 65535) return "Port tidak valid (1-65535)"
        if (dlgUser.text.toString().trim().isEmpty())
            return if (proto == "vmess" || proto == "vless") "UUID harus diisi" else "Username harus diisi"
        if (proto == "ssh" || proto == "ssl") {
            if (dlgPass.text.toString().isEmpty()) return "Password harus diisi"
            if (dlgCustom.isChecked &&
                dlgPayload.text.toString().trim().isEmpty() &&
                dlgProxyIP.text.toString().trim().isEmpty()
            ) return "Payload atau proxy minimal satu yang diisi"
        }
        if (dlgSlowdns.isChecked) {
            if (dlgNs.text.toString().trim().isEmpty())
                return "Nameserver SlowDNS wajib diisi (domain ns-*/nsx-* dari autoscript)"
            if (dlgPub.text.toString().trim().isEmpty())
                return "Public Key SlowDNS wajib diisi (64 hex dari autoscript)"
        }
        return null
    }

    private fun saveFromDialog(editIndex: Int) {
        val proto = PROTOS[dlgMode.selectedItemPosition.coerceAtLeast(0)]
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
            net = "ws",
            tls = proto == "vless",
            slowDns = dlgSlowdns.isChecked,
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
            "Config terpilih \"${c.name}\" — link standar (vmess/vless/ss/ssh)",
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
                            Toast.makeText(this, "Format config ini tidak punya link standar", Toast.LENGTH_SHORT).show()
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
            "ss" -> {
                val cred = b64e("${c.method}:${c.user}")
                "ss://$cred@${c.host}:${c.port}$frag"
            }
            // ssh & ssl diexport sebagai ssh:// — mode SSL/SNI perlu diatur ulang
            // manual di klien lain (link ssh:// standar tidak menyimpan flag SSL).
            "ssh", "ssl" ->
                "ssh://${urlEncode(c.user)}:${urlEncode(c.pass)}@${c.host}:${c.port}$frag"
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

    // ---------- Ping (ala 1FTunnel) ----------

    // Tunnel jalan → ping lewat jalur penuh VPN (SOCKS → engine → tunnel → server
    // → 1.1.1.1:53) supaya terlihat RTT asli koneksi. Tunnel mati → TCP langsung
    // ke server (SlowDNS: ke NS domain port 53, jalur yang dipakai tunnel).
    private fun runPing() {
        val c = configs.getOrNull(selectedIndex)
        if (c == null) {
            Toast.makeText(this, "Belum ada config — buat dulu", Toast.LENGTH_SHORT).show()
            return
        }
        Thread {
            val viaTunnel = TunnelService.isRunning
            val target: String
            val port: Int
            if (viaTunnel) {
                target = "1.1.1.1"; port = 53
                LogBus.post("PING via tunnel → $target:$port (jalur penuh VPN)…")
            } else if (c.slowDns) {
                target = c.nsDomain.ifEmpty { c.host }; port = 53
                LogBus.post("PING Server (TCP) $target:$port (langsung, tanpa tunnel)…")
            } else {
                target = c.host
                port = c.port.toIntOrNull() ?: 22
                LogBus.post("PING Server (TCP) $target:$port (langsung, tanpa tunnel)…")
            }
            val ok = mutableListOf<Long>()
            for (i in 1..3) {
                val ms = if (viaTunnel) pingSocks(target, port) else pingTcp(target, port)
                if (ms >= 0) {
                    ok.add(ms)
                    LogBus.post("Ping $i: $ms ms")
                } else {
                    LogBus.post("Ping $i: timeout / gagal")
                }
                Thread.sleep(300)
            }
            if (ok.isNotEmpty()) {
                LogBus.post(
                    "PING $target: rata-rata ${ok.sum() / ok.size} ms " +
                        "(terbaik ${ok.min()} ms, ${ok.size}/3 sukses)"
                )
            } else {
                LogBus.post("PING gagal — server tidak merespons (diblokir carrier atau server mati)")
            }
        }.start()
    }

    private fun pingTcp(host: String, port: Int): Long = try {
        val t0 = android.os.SystemClock.elapsedRealtime()
        java.net.Socket().use {
            it.connect(java.net.InetSocketAddress(host, port), 5000)
        }
        android.os.SystemClock.elapsedRealtime() - t0
    } catch (_: Throwable) {
        -1
    }

    private fun pingSocks(host: String, port: Int): Long = try {
        val proxy = java.net.Proxy(
            java.net.Proxy.Type.SOCKS,
            java.net.InetSocketAddress("127.0.0.1", TunnelService.SOCKS_PORT)
        )
        val t0 = android.os.SystemClock.elapsedRealtime()
        java.net.Socket(proxy).use {
            it.connect(java.net.InetSocketAddress.createUnresolved(host, port), 15000)
        }
        android.os.SystemClock.elapsedRealtime() - t0
    } catch (_: Throwable) {
        -1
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
        val status = when {
            TunnelService.isRunning && c != null ->
                "Status: AKTIF — ${ConfigStore.modeLabel(c)} (${c.host}:${c.port})"
            TunnelService.isRunning -> "Status: AKTIF"
            else -> "Status: DISCONNECTED"
        }
        txtStatus.text = status
        updateStats()
    }

    /**
     * Timer durasi pemakaian + statistik download/upload realtime.
     * Counter per-UID TrafficStats — trafik TUN dihitung ke UID app ini.
     */
    private fun updateStats() {
        if (!TunnelService.isRunning || TunnelService.startedAt == 0L) {
            txtStats.text = ""
            lastRx = 0L
            lastTx = 0L
            return
        }
        val el = System.currentTimeMillis() - TunnelService.startedAt
        val dur = String.format(
            "%02d:%02d:%02d", el / 3600000, (el / 60000) % 60, (el / 1000) % 60
        )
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
        txtStats.text = "Durasi $dur  |  DL ${fmtBytes(rx)} (${fmtBytes(rxSpeed)}/s)  |  " +
            "UP ${fmtBytes(tx)} (${fmtBytes(txSpeed)}/s)"
    }

    private fun fmtBytes(b: Long): String = when {
        b >= 1_073_741_824L -> String.format("%.2f GB", b / 1_073_741_824.0)
        b >= 1_048_576L -> String.format("%.1f MB", b / 1_048_576.0)
        b >= 1024L -> String.format("%.1f KB", b / 1024.0)
        else -> "$b B"
    }

    override fun onDestroy() {
        LogBus.listener = null
        handler.removeCallbacks(uiTick)
        super.onDestroy()
    }
}
