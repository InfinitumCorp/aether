package com.infinitum.aether.ui

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.infinitum.aether.AetherApp

private val Live = Color(0xFFB3261E)

/**
 * ÆTHER Voice™ push-to-talk bar for a chat: "Hold to talk" while the net is clear, the talker's
 * name while someone else is transmitting. Hidden when this device may not transmit here (a unit
 * channel for a non-admin still shows who is talking).
 */
@Composable
internal fun PttBar(convo: String, canTalk: Boolean) {
    val app = LocalContext.current.applicationContext as AetherApp
    val ptt = app.ptt ?: return
    val talking by ptt.talking.collectAsState()
    val transmitting by ptt.transmitting.collectAsState()
    val speaker = talking[convo]
    val mine = transmitting == convo
    var denied by remember { mutableStateOf(false) }
    val askMic = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted -> denied = !granted }

    if (!canTalk && speaker == null) return
    val label = when {
        mine -> "● Transmitting · release to stop"
        speaker != null -> "● $speaker is talking"
        denied -> "Microphone not allowed · hold to ask again"
        else -> "Hold to talk"
    }
    val busy = speaker != null && !mine
    Box(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = GUTTER.dp)
            .padding(top = 8.dp)
            .height(44.dp)
            .border(BorderStroke(1.dp, if (mine || busy) Live else RuleStrong), MaterialTheme.shapes.small)
            .background(if (mine) Live else Paper, MaterialTheme.shapes.small)
            .testTag("ptt_button")
            .semantics { contentDescription = "Push to talk" }
            .pointerInput(convo, canTalk, busy) {
                if (!canTalk) return@pointerInput
                detectTapGestures(onPress = {
                    if (busy) return@detectTapGestures
                    if (!ptt.hasMic()) { askMic.launch(Manifest.permission.RECORD_AUDIO); return@detectTapGestures }
                    if (ptt.press(convo)) {
                        try { tryAwaitRelease() } finally { ptt.release() }
                    }
                })
            },
        contentAlignment = Alignment.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                label,
                style = MaterialTheme.typography.labelLarge,
                color = if (mine) Paper else if (busy) Live else Ink,
            )
        }
    }
}
