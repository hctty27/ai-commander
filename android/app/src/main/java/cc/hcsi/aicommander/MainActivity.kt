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
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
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
            MaterialTheme(colorScheme=if(isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                val status by ControlService.state.collectAsState()
                var consent by remember { mutableStateOf(false) }
                var showConsent by remember { mutableStateOf(false) }
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)) {
                        Text("AI Commander", style=MaterialTheme.typography.headlineLarge)
                        Text(stringResource(R.string.preview),style=MaterialTheme.typography.labelLarge)
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement=Arrangement.spacedBy(10.dp)) {
                                Text(stringResource(when(status) {
                                    "Ready — remote access stopped" -> R.string.state_ready
                                    "Connecting…" -> R.string.state_connecting
                                    "Connected — remote access active" -> R.string.state_connected
                                    "Disconnected — reconnecting" -> R.string.state_retry
                                    else -> R.string.state_disabled
                                }),style=MaterialTheme.typography.titleMedium)
                                Text(stringResource(R.string.remote_default))
                                OutlinedButton(onClick={ startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }) { Text(stringResource(R.string.accessibility_settings)) }
                                if(Build.VERSION.SDK_INT>=33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)
                                    OutlinedButton(onClick={ notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS) }){Text(stringResource(R.string.notification_permission))}
                            }
                        }
                        if(paired == null) {
                            OutlinedTextField(origin,{origin=it},label={Text(stringResource(R.string.origin))},singleLine=true,modifier=Modifier.fillMaxWidth())
                            Text(stringResource(R.string.pair_trust))
                            Button(onClick={ startPair() }, enabled=pairing?.isActive!=true,modifier=Modifier.fillMaxWidth()){Text(stringResource(R.string.generate_code))}
                            if(pairingCode.isNotEmpty()) {
                                Text(stringResource(R.string.enter_code),style=MaterialTheme.typography.labelLarge)
                                Text(pairingCode,style=MaterialTheme.typography.headlineMedium)
                            }
                            if(pairing?.isActive==true) OutlinedButton(onClick={pairing?.cancel();pairingCode="";pairingStatus=getString(R.string.pair_cancelled)}){Text(stringResource(R.string.cancel))}
                        } else {
                            Text(stringResource(R.string.paired_with,paired?.optString("origin").orEmpty()),style=MaterialTheme.typography.titleMedium)
                            Button(onClick={consent=false;showConsent=true},enabled=status.startsWith("Ready"),modifier=Modifier.fillMaxWidth()) { Text(stringResource(R.string.start_control)) }
                            FilledTonalButton(onClick={ControlService.instance?.stop()},modifier=Modifier.fillMaxWidth()){Text(stringResource(R.string.stop_control))}
                            OutlinedButton(onClick={ControlService.instance?.stop();store.clear();paired=null;pairingStatus=getString(R.string.pair_forget)}){Text(stringResource(R.string.forget_pair))}
                        }
                        if(pairingStatus.isNotEmpty()) Text(pairingStatus)
                        Text(stringResource(R.string.safety),
                            style=MaterialTheme.typography.bodySmall)
                    }
                }
                if(showConsent) AlertDialog(onDismissRequest={showConsent=false},title={Text(stringResource(R.string.consent_title))},
                    text={Column { Text(stringResource(R.string.consent_body)); Row {Checkbox(consent,{consent=it});Text(stringResource(R.string.consent_check),Modifier.padding(top=14.dp))} }},
                    confirmButton={Button(enabled=consent,onClick={showConsent=false;paired?.let {ControlService.instance?.start(it)}}){Text(stringResource(R.string.start))}},
                    dismissButton={TextButton(onClick={showConsent=false}){Text(stringResource(R.string.cancel))}})
            }
        }
    }
    private fun startPair() {
        val endpoint = runCatching { Wire.origin(origin) }.getOrElse { pairingStatus=getString(R.string.invalid_origin);return }
        pairingCode=""; pairingStatus=getString(R.string.pair_request)
        pairing = lifecycleScope.launch {
            try {
                val client=RelayClient()
                val record=client.pair(endpoint){code->pairingCode=code;pairingStatus=getString(R.string.pair_wait)}
                pairingStatus=getString(R.string.pair_verify)
                client.verify(record)
                store.save(record)
                paired=record
                pairingStatus=getString(R.string.pair_complete)
                pairingCode=""
            } catch(e: CancellationException){throw e}
            catch(_:Exception){pairingStatus=getString(R.string.pair_fail);pairingCode=""}
        }
    }
}
