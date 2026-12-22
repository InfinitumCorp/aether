package com.infinitum.aether.ontology

import org.json.JSONException
import org.json.JSONObject
import uniffi.aether_core.OntologyAgent

/**
 * Thin Kotlin wrapper over the Rust ontology agent surface. The principal is fixed at
 * construction; all policy, validation and audit happen in the Rust core.
 * Never pass message plaintext or key material: the ontology stores only metadata.
 */
class OntologyClient private constructor(private val agent: OntologyAgent) {

    /** Result of a tool call: `ok` plus the raw JSON object returned by the core. */
    data class Result(val ok: Boolean, val json: JSONObject)

    fun toolsJson(): String = agent.toolsJson()

    fun call(tool: String, args: JSONObject = JSONObject(), atMs: Long = System.currentTimeMillis()): Result {
        val text = agent.call(tool, args.toString(), atMs)
        return try {
            val obj = JSONObject(text)
            Result(obj.optBoolean("ok", false), obj)
        } catch (e: JSONException) {
            Result(false, JSONObject().put("ok", false).put("error", "malformed response"))
        }
    }

    fun save(path: String) = agent.save(path)

    companion object {
        fun create(principalId: String, roles: List<String>, atMs: Long = System.currentTimeMillis()) =
            OntologyClient(OntologyAgent(principalId, roles, atMs))

        fun open(principalId: String, roles: List<String>, path: String) =
            OntologyClient(OntologyAgent.open(principalId, roles, path))
    }
}
