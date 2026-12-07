package com.klmpk.vpn

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText

class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var timeText: TextView
    private lateinit var serverText: TextView
    private lateinit var accountEdit: EditText
    private lateinit var btnStart: Button
    private lateinit var btnStop: Button
    private lateinit var logText: TextView
    private lateinit var logScroll: ScrollView

    private val uiHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var ticker: Runnable? = null

    private val vpnPermission = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == RESULT_OK) reallyStart()
        else Toast.makeText(this, "Izin VPN ditolak", Toast.LENGTH_SHORT).show()
    }

    private val notifPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { startVpnIntent() }

    private val exportConfig = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            contentResolver.openOutputStream(uri)?.use {
                it.write(ConfigStore.exportJson().toByteArray(Charsets.UTF_8))
            }
            Toast.makeText(this, "Config diekspor", Toast.LENGTH_SHORT).show()
        }
    }

    private val importConfig = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val json = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            val err = json?.let { ConfigStore.importJson(it) } ?: "file kosong"
            if (err == null) {
                accountEdit.setText(ConfigStore.accountString())
                Toast.makeText(this, "Config diimpor ✓", Toast.LENGTH_SHORT).show()
                LogBus.line("config diimpor (${ConfigStore.profile().name})")
            } else {
                Toast.makeText(this, err, Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.statusText)
        timeText = findViewById(R.id.timeText)
        serverText = findViewById(R.id.serverText)
        accountEdit = findViewById(R.id.accountEdit)
        btnStart = findViewById(R.id.btnStart)
        btnStop = findViewById(R.id.btnStop)
        logText = findViewById(R.id.logText)
        logScroll = findViewById(R.id.logScroll)

        accountEdit.setText(ConfigStore.accountString())
        accountEdit.setOnFocusChangeListener { _, hasFocus ->
            if (!hasFocus) applyAccount()
        }

        btnStart.setOnClickListener { onStartClick() }
        btnStop.setOnClickListener {
            startService(Intent(this, SshVpnService::class.java).setAction(SshVpnService.ACTION_STOP))
        }
        findViewById<View>(R.id.btnProfile).setOnClickListener { showProfileDialog() }
        findViewById<View>(R.id.btnConfig).setOnClickListener { showConfigDialog() }
        findViewById<View>(R.id.btnInfo).setOnClickListener { showInfoDialog() }

        logText.text = LogBus.dump()
        logText.post { logScroll.fullScroll(View.FOCUS_DOWN) }
        val logCb: (String) -> Unit = { line ->
            uiHandler.post {
                logText.append("\n$line")
                logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
            }
        }
        LogBus.listen(logCb)
        VpnState.listen { uiHandler.post { refreshStatus() } }

        startTicker()
        refreshStatus()
    }

    override fun onDestroy() {
        ticker?.let { uiHandler.removeCallbacks(it) }
        VpnState.unlisten { refreshStatus() }
        super.onDestroy()
    }

    private fun startTicker() {
        val t = object : Runnable {
            override fun run() {
                refreshTime()
                uiHandler.postDelayed(this, 1000)
            }
        }
        ticker = t
        uiHandler.post(t)
    }

    private fun applyAccount() {
        val err = ConfigStore.parseAccount(accountEdit.text.toString())
        if (err != null && accountEdit.text.isNotBlank()) {
            LogBus.line("akun: $err")
        } else if (accountEdit.text.isNotBlank()) {
            refreshStatus()
        }
    }

    private fun onStartClick() {
        applyAccount()
        val p = ConfigStore.profile()
        if (!p.isReady()) {
            Toast.makeText(this, "Isi akun SSH dulu: Host:Port@Username:Password", Toast.LENGTH_LONG).show()
            return
        }
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermission.launch(intent)
            return
        }
        reallyStart()
    }

    private fun reallyStart() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ActivityCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 7)
            return
        }
        startVpnIntent()
    }

    private fun startVpnIntent() {
        LogBus.line("menyalakan KlmpkVPN (${ConfigStore.mode()})…")
        startForegroundService(
            Intent(this, SshVpnService::class.java).setAction(SshVpnService.ACTION_START)
        )
    }

    private fun refreshStatus() {
        val p = ConfigStore.profile()
        when (VpnState.st) {
            VpnState.St.CONNECTED -> {
                statusText.text = "TERHUBUNG ✓"
                statusText.setTextColor(0xFF2EA043.toInt())
            }
            VpnState.St.CONNECTING -> {
                statusText.text = "MENYAMBUNG…"
                statusText.setTextColor(0xFFF2C94C.toInt())
            }
            VpnState.St.STOPPING -> {
                statusText.text = "MEMUTUS…"
                statusText.setTextColor(0xFFF2C94C.toInt())
            }
            else -> {
                statusText.text = "TERPUTUS"
                statusText.setTextColor(0xFFF85149.toInt())
            }
        }
        serverText.text = if (p.serverIP.isNotBlank())
            "${p.serverIP}:${p.serverPort.ifBlank { "22" }}  •  mode: ${p.mode}"
        else "Belum ada akun SSH"
    }

    private fun refreshTime() {
        if (VpnState.st == VpnState.St.CONNECTED && VpnState.connectedAt > 0) {
            val sec = (System.currentTimeMillis() - VpnState.connectedAt) / 1000
            timeText.text = String.format("%02d:%02d:%02d", sec / 3600, sec / 60 % 60, sec % 60)
        } else {
            timeText.text = "00:00:00"
        }
    }

    // ===== dialog profil manual =====

    private fun showProfileDialog() {
        val view = layoutInflater.inflate(R.layout.dialog_profile, null)
        val spinner = view.findViewById<Spinner>(R.id.modeSpinner)
        val modes = listOf("direct", "payload", "ssl", "payload_ssl")
        val labels = listOf("SSH Direct", "SSH Payload (Inject)", "SSH SSL", "SSH SSL + Payload")
        spinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
        val current = ConfigStore.mode()
        spinner.setSelection(modes.indexOf(current).coerceAtLeast(0))

        val fields = mapOf(
            R.id.etHost to "ServerIP", R.id.etPort to "ServerPort",
            R.id.etSSLPort to "SSLPort", R.id.etProxy to "ProxyIP",
            R.id.etProxyPort to "ProxyPort", R.id.etPayload to "Payload",
            R.id.etSNI to "SNI"
        )
        for ((id, key) in fields) {
            view.findViewById<TextInputEditText>(id).setText(
                ConfigStore.getField(key)
            )
        }
        view.findViewById<TextInputEditText>(R.id.etPayload).inputType =
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE

        MaterialAlertDialogBuilder(this)
            .setTitle("Profil Manual (Payload/SNI)")
            .setView(view)
            .setPositiveButton("Simpan") { _, _ ->
                for ((id, key) in fields) {
                    val v = view.findViewById<TextInputEditText>(id).text?.toString()?.trim() ?: ""
                    ConfigStore.putField(key, v)
                }
                ConfigStore.setMode(modes[spinner.selectedItemPosition])
                refreshStatus()
                LogBus.line("profil disimpan — mode: ${ConfigStore.mode()}")
                Toast.makeText(this, "Profil disimpan ✓", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    // ===== dialog config =====

    private fun showConfigDialog() {
        val items = arrayOf("📤 Ekspor config (file JSON)", "📥 Impor config (file JSON)")
        MaterialAlertDialogBuilder(this)
            .setTitle("Config")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> exportConfig.launch("klmpkvpn-config.json")
                    1 -> importConfig.launch(arrayOf("application/json", "text/*", "*/*"))
                }
            }
            .setNegativeButton("Tutup", null)
            .show()
    }

    // ===== dialog info =====

    private fun showInfoDialog() {
        val notes = ConfigStore.releaseNotes.ifBlank { "KLMPK VPN\nOwner: Andyyuda" }
        MaterialAlertDialogBuilder(this)
            .setTitle("Tentang KlmpkVPN")
            .setMessage(notes)
            .setPositiveButton("OK", null)
            .show()
    }
}
