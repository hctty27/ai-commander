package cc.hcsi.aicommander

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.*
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val store by lazy { CredentialStore(this) }
    private var paired by mutableStateOf<JSONObject?>(null)
    private var pairing: Job? = null
    private var pairingCode by mutableStateOf("")
    private var pairingStatus by mutableStateOf("")
    private var origin by mutableStateOf("https://ai-commander.hcsi.cc")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        paired = store.read()
        setContent {
            MaterialTheme {
                val status by ControlService.state.collectAsState()
                var consent by remember { mutableStateOf(false) }
                var showConsent by remember { mutableStateOf(false) }
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)) {
                        Text("AI Commander", style=MaterialTheme.typography.headlineLarge)
                        Text("Android Agent · Preview",style=MaterialTheme.typography.labelLarge)
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement=Arrangement.spacedBy(10.dp)) {
                                Text(status,style=MaterialTheme.typography.titleMedium)
                                Text("Remote access is off by default. You must start each session here. Stop it from the ongoing notification at any time.")
                                OutlinedButton(onClick={ startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }) { Text("Accessibility settings") }
                                if(Build.VERSION.SDK_INT>=33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)
                                    OutlinedButton(onClick={ notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS) }){Text("Allow session notification")}
                            }
                        }
                        if(paired == null) {
                            OutlinedTextField(origin,{origin=it},label={Text("Cloud HTTPS origin")},singleLine=true,modifier=Modifier.fillMaxWidth())
                            Text("Pair only with a Cloud server you trust. Your AI may see visible app content and act while remote access is enabled.")
                            Button(onClick={ startPair() }, enabled=pairing?.isActive!=true,modifier=Modifier.fillMaxWidth()){Text("Generate pairing code")}
                            if(pairingCode.isNotEmpty()) {
                                Text("Enter this code in your Cloud account",style=MaterialTheme.typography.labelLarge)
                                Text(pairingCode,style=MaterialTheme.typography.headlineMedium)
                            }
                            if(pairing?.isActive==true) OutlinedButton(onClick={pairing?.cancel();pairingCode="";pairingStatus="Pairing cancelled"}){Text("Cancel")}
                        } else {
                            Text("Paired with ${paired?.optString("origin")}",style=MaterialTheme.typography.titleMedium)
                            Button(onClick={consent=false;showConsent=true},enabled=status.startsWith("Ready"),modifier=Modifier.fillMaxWidth()) { Text("Start remote control") }
                            FilledTonalButton(onClick={ControlService.instance?.stop()},modifier=Modifier.fillMaxWidth()){Text("Stop remote control")}
                            OutlinedButton(onClick={ControlService.instance?.stop();store.clear();paired=null;pairingStatus="Local credentials removed. Revoke the device in Cloud as well."}){Text("Forget pairing")}
                        }
                        if(pairingStatus.isNotEmpty()) Text(pairingStatus)
                        Text("No local screen recording, password capture, root, shell or file access. Some apps and device system screens may block control. Keep payment and verification steps under your own control.",
                            style=MaterialTheme.typography.bodySmall)
                    }
                }
                if(showConsent) AlertDialog(onDismissRequest={showConsent=false},title={Text("Allow remote control?")},
                    text={Column { Text("The selected Cloud account will be able to view and control supported foreground apps until you stop the session. Do not expose private accounts or payment screens."); Row {Checkbox(consent,{consent=it});Text("I authorize this session",Modifier.padding(top=14.dp))} }},
                    confirmButton={Button(enabled=consent,onClick={showConsent=false;paired?.let {ControlService.instance?.start(it)}}){Text("Start")}},
                    dismissButton={TextButton(onClick={showConsent=false}){Text("Cancel")}})
            }
        }
    }
    private fun startPair() {
        val endpoint = runCatching { Wire.origin(origin) }.getOrElse { pairingStatus="Enter a valid HTTPS origin";return }
        pairingCode=""; pairingStatus="Requesting pairing…"
        pairing = lifecycleScope.launch {
            try {
                val client=RelayClient()
                val record=client.pair(endpoint){code->pairingCode=code;pairingStatus="Waiting for approval in Cloud"}
                pairingStatus="Verifying Cloud authorization…"
                client.verify(record)
                store.save(record)
                paired=record
                pairingStatus="Paired. Remote control remains off."
                pairingCode=""
            } catch(e: CancellationException){throw e}
            catch(_:Exception){pairingStatus="Pairing failed or expired. Check the Cloud version and try again.";pairingCode=""}
        }
    }
}
