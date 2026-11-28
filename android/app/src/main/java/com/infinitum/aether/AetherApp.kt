package com.infinitum.aether

import android.app.Application
import com.infinitum.aether.data.Features
import com.infinitum.aether.data.Store
import com.infinitum.aether.net.AetherNode
import com.infinitum.aether.net.PushToTalk
import kotlinx.coroutines.launch

class AetherApp : Application() {
    val store: Store by lazy { Store(this) }
    val features: Features by lazy { Features(this, store) }

    @Volatile
    var node: AetherNode? = null
        private set

    /** Push-to-talk for the running node; null until the node starts. */
    @Volatile
    var ptt: PushToTalk? = null
        private set

    /** Starts the node once a profile exists. Idempotent. */
    @Synchronized
    fun ensureNode(): AetherNode? {
        node?.let { return it }
        val profile = store.loadProfile() ?: return null
        return AetherNode(this, store, profile).also {
            it.start(); node = it; NodeService.start(this)
            // Group files for members who were offline are rebuilt from the sealed local copy.
            it.fileSource = { id -> features.media.resend(id) }
            // Photos, files and voice messages: hand every received offer/chunk to the media store.
            mediaScope.launch { it.incomingFiles.collect { (convo, e) -> runCatching { features.media.onIncoming(convo, e) } } }
            // Wipe for everyone: erase the files of the wiped messages too.
            mediaScope.launch { it.wipedFiles.collect { (_, id) -> runCatching { features.media.delete(id) } } }
            // Push-to-talk: received frames play at once and are never stored.
            val talk = PushToTalk(this, it).also { p -> ptt = p }
            mediaScope.launch { it.voiceFrames.collect { v -> runCatching { talk.onFrame(v.convo, v.speakerKey, v.speaker, v.frame) } } }
        }
    }

    private val mediaScope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO)

    @Synchronized
    fun createProfile(name: String): AetherNode {
        store.createProfile(name)
        return ensureNode()!!
    }
}
