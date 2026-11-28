package com.infinitum.aether.net

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import uniffi.aether_core.VoiceFrame
import java.security.SecureRandom

/**
 * ÆTHER Voice™ push-to-talk: hold to transmit to a chat (a contact, a group or a unit channel),
 * release to stop. Half duplex like a radio net: frames of 100 ms, 16 kHz mono, end-to-end
 * encrypted inside the Talk sessions. Received bursts play as they arrive; nothing is recorded
 * or stored on either side.
 */
class PushToTalk(context: Context, private val node: AetherNode) {
    private val app = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val rng = SecureRandom()

    /** Conversation this device is transmitting to, or null. */
    private val _transmitting = MutableStateFlow<String?>(null)
    val transmitting: StateFlow<String?> = _transmitting

    /** Who is talking where: conversation → speaker name. */
    private val _talking = MutableStateFlow<Map<String, String>>(emptyMap())
    val talking: StateFlow<Map<String, String>> = _talking

    private var tx: Job? = null

    fun hasMic() = ContextCompat.checkSelfPermission(app, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    /** Keys up on [convo]. Returns false when the microphone is not granted or another burst is live. */
    @SuppressLint("MissingPermission") // checked by hasMic()
    fun press(convo: String): Boolean {
        if (!hasMic() || tx?.isActive == true) return false
        val burst = "p" + ByteArray(8).also { rng.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        _transmitting.value = convo
        tx = scope.launch {
            val minBuf = AudioRecord.getMinBufferSize(RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            val rec = runCatching {
                AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION, RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, maxOf(minBuf, FRAME_BYTES * 4))
            }.getOrNull()
            if (rec == null || rec.state != AudioRecord.STATE_INITIALIZED) {
                rec?.release(); _transmitting.value = null; return@launch
            }
            var seq = 0
            try {
                rec.startRecording()
                val buf = ByteArray(FRAME_BYTES)
                while (isActive && seq < MAX_FRAMES - 1) {
                    var n = 0
                    while (n < FRAME_BYTES && isActive) {
                        val r = rec.read(buf, n, FRAME_BYTES - n)
                        if (r <= 0) break
                        n += r
                    }
                    if (n <= 0) break
                    if (!node.sendVoice(convo, VoiceFrame(burst, seq.toUInt(), false, RATE.toUInt(), "", buf.copyOf(n - n % 2)))) break
                    seq++
                }
            } catch (e: Exception) {
                Log.w(TAG, "transmit stopped: ${e.javaClass.simpleName}")
            } finally {
                runCatching { rec.stop() }
                rec.release()
                node.sendVoice(convo, VoiceFrame(burst, seq.toUInt(), true, RATE.toUInt(), "", ByteArray(0)))
                _transmitting.value = null
            }
        }
        return true
    }

    /** Releases the key. */
    fun release() { tx?.cancel() }

    // ---- Receiving --------------------------------------------------------------------------

    private class Rx(val convo: String, val track: AudioTrack, var lastSeq: Int, var heard: Long)
    private val bursts = HashMap<String, Rx>()

    /** Plays a frame from [speaker] on [convo]. Frames out of order or from a stale burst are dropped. */
    fun onFrame(convo: String, speakerKey: String, speaker: String, f: VoiceFrame) {
        val id = "$speakerKey/${f.burstId}"
        synchronized(bursts) {
            var rx = bursts[id]
            if (rx == null) {
                if (f.last) return
                // One burst per conversation at a time: a second talker waits (no mixing).
                if (bursts.values.any { it.convo == convo }) return
                val track = newTrack(f.sampleRate.toInt()) ?: return
                track.play()
                rx = Rx(convo, track, -1, SystemClock.elapsedRealtime())
                bursts[id] = rx
                _talking.update { it + (convo to speaker) }
                watch(id)
            }
            if (f.seq.toInt() <= rx.lastSeq) return
            rx.lastSeq = f.seq.toInt()
            rx.heard = SystemClock.elapsedRealtime()
            if (f.pcm.isNotEmpty()) runCatching { rx.track.write(f.pcm, 0, f.pcm.size, AudioTrack.WRITE_NON_BLOCKING) }
            if (f.last) end(id)
        }
    }

    /** Ends a burst whose final frame never came (link lost, key stuck elsewhere). */
    private fun watch(id: String) = scope.launch {
        while (isActive) {
            delay(500)
            val idle = synchronized(bursts) { bursts[id]?.let { SystemClock.elapsedRealtime() - it.heard > SILENCE_MS } ?: return@launch }
            if (idle) { synchronized(bursts) { end(id) }; return@launch }
        }
    }

    private fun end(id: String) {
        val rx = bursts.remove(id) ?: return
        scope.launch {
            delay(300) // let the last buffered audio play out
            runCatching { rx.track.stop() }
            rx.track.release()
        }
        _talking.update { it - rx.convo }
    }

    private fun newTrack(rate: Int): AudioTrack? = runCatching {
        val min = AudioTrack.getMinBufferSize(rate, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT)
        AudioTrack.Builder()
            .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build())
            .setAudioFormat(AudioFormat.Builder().setSampleRate(rate).setChannelMask(AudioFormat.CHANNEL_OUT_MONO).setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
            .setBufferSizeInBytes(maxOf(min, rate * 2 / 2)) // about 500 ms of jitter room
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()
    }.getOrNull()

    companion object {
        private const val TAG = "AetherPTT"
        const val RATE = 16_000
        private const val FRAME_BYTES = RATE / 10 * 2 // 100 ms of 16-bit mono
        private const val MAX_FRAMES = 3000 // core VOICE_MAX_BURST_FRAMES: 5 minutes
        private const val SILENCE_MS = 1500L
    }
}
