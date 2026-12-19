package com.kaao.security.core.locale

import android.content.Context
import android.content.res.Configuration
import com.kaao.security.domain.model.AppLanguage
import java.util.Locale

/**
 * Synchronous, crash-safe locale wrapper for API 26–36+ supporting instant English / French switching.
 * Persists a lightweight mirror key in standard SharedPreferences for synchronous access inside
 * `Activity.attachBaseContext()` before DataStore asynchronously loads.
 */
object LocaleHelper {

    private const val PREFS_NAME = "kaao_locale_mirror"
    private const val KEY_LANG = "lang_code"

    fun saveLanguageSync(context: Context, language: AppLanguage) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LANG, language.code)
            .apply()
    }

    fun getSavedLanguageSync(context: Context): AppLanguage {
        val code = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_LANG, AppLanguage.SYSTEM.code)
        return AppLanguage.fromCode(code)
    }

    fun wrapContext(base: Context): Context {
        val language = getSavedLanguageSync(base)
        if (language == AppLanguage.SYSTEM) return base

        val locale = Locale.forLanguageTag(language.code)
        Locale.setDefault(locale)
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        config.setLayoutDirection(locale)
        return base.createConfigurationContext(config)
    }
}
