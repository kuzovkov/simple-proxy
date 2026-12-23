package com.example.simpleproxyvpn

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray

/**
 * Persists the profile list in the existing "SimpleProxyPrefs"
 * SharedPreferences file, under a single JSON array. No network code.
 *
 * On first run after the profiles UI was introduced, the legacy
 * single-config keys (SERVER_IP / SERVER_PORT / ...) are migrated into
 * one profile so an existing installation keeps its configuration.
 */
class ProfileStore(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadAll(): MutableList<Profile> {
        val json = prefs.getString(KEY_PROFILES, null)
        if (json != null) return Profile.fromJsonArray(json)
        return migrateLegacyConfig()
    }

    fun saveAll(profiles: List<Profile>) {
        val array = JSONArray()
        for (profile in profiles) array.put(profile.toJson())
        prefs.edit().putString(KEY_PROFILES, array.toString()).apply()
    }

    fun activeProfileId(): String? = prefs.getString(KEY_ACTIVE_ID, null)

    fun setActiveProfileId(id: String?) {
        prefs.edit().apply {
            if (id == null) remove(KEY_ACTIVE_ID) else putString(KEY_ACTIVE_ID, id)
            apply()
        }
    }

    private fun migrateLegacyConfig(): MutableList<Profile> {
        // Nothing saved before -> empty list (the old form only showed
        // hardcoded defaults without writing them).
        if (prefs.getString(LEGACY_SERVER_IP, null) == null) return mutableListOf()

        val ip = prefs.getString(LEGACY_SERVER_IP, "127.0.0.1") ?: "127.0.0.1"
        val profile = Profile(
            name = ip,
            serverIp = ip,
            serverPort = prefs.getString(LEGACY_SERVER_PORT, "7000") ?: "7000",
            xorKey = prefs.getString(LEGACY_XOR_KEY, "AB") ?: "AB",
            password = prefs.getString(LEGACY_PASSWORD, "P@ssw0rd") ?: "P@ssw0rd",
            localProxyPort = prefs.getString(LEGACY_LOCAL_PORT, "9000") ?: "9000",
            dns = prefs.getString(LEGACY_DNS, "1.1.1.1") ?: "1.1.1.1"
        )
        val profiles = mutableListOf(profile)
        saveAll(profiles)
        return profiles
    }

    companion object {
        const val PREFS_NAME = "SimpleProxyPrefs"
        private const val KEY_PROFILES = "PROFILES_JSON"
        private const val KEY_ACTIVE_ID = "ACTIVE_PROFILE_ID"

        private const val LEGACY_SERVER_IP = "SERVER_IP"
        private const val LEGACY_SERVER_PORT = "SERVER_PORT"
        private const val LEGACY_XOR_KEY = "XOR_KEY"
        private const val LEGACY_PASSWORD = "PASSWORD"
        private const val LEGACY_LOCAL_PORT = "LOCAL_PROXY_PORT"
        private const val LEGACY_DNS = "DNS"
    }
}
