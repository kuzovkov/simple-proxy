package com.example.simpleproxyvpn

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * One saved tunnel configuration. Port / XOR key are kept as the raw
 * strings the user typed (same as the old single-config form), so saving
 * never normalises or drops user input.
 */
data class Profile(
    val id: String = UUID.randomUUID().toString(),
    var name: String = "",
    var serverIp: String = "",
    var serverPort: String = "",
    var xorKey: String = "",
    var password: String = "",
    var localProxyPort: String = "",
    var dns: String = ""
) {
    /** Display name: explicit name, falling back to the host (per spec). */
    fun displayName(): String = name.ifBlank { serverIp.ifBlank { "Unnamed profile" } }

    /** True when the required tunnel fields are present and parseable. */
    fun isComplete(): Boolean =
        serverIp.isNotBlank() &&
            serverPort.toIntOrNull()?.let { it in 1..65535 } == true &&
            xorKey.toIntOrNull(16)?.let { it in 0..255 } == true &&
            password.isNotBlank()

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("serverIp", serverIp)
        put("serverPort", serverPort)
        put("xorKey", xorKey)
        put("password", password)
        put("localProxyPort", localProxyPort)
        put("dns", dns)
    }

    companion object {
        fun fromJson(obj: JSONObject): Profile = Profile(
            id = obj.optString("id", UUID.randomUUID().toString()),
            name = obj.optString("name"),
            serverIp = obj.optString("serverIp"),
            serverPort = obj.optString("serverPort"),
            xorKey = obj.optString("xorKey"),
            password = obj.optString("password"),
            localProxyPort = obj.optString("localProxyPort"),
            dns = obj.optString("dns")
        )

        fun fromJsonArray(json: String): MutableList<Profile> {
            val result = mutableListOf<Profile>()
            return try {
                val array = JSONArray(json)
                for (i in 0 until array.length()) {
                    result.add(fromJson(array.getJSONObject(i)))
                }
                result
            } catch (_: Exception) {
                result
            }
        }
    }
}
