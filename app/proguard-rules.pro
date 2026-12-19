# KAAO ProGuard / R8 hardening rules
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod, SourceFile, LineNumberTable, Exceptions

# SQLCipher 4.6.1
-keep class net.zetetic.** { *; }
-keep class net.sqlcipher.** { *; }

# Room & Hilt / WorkManager
-keep class * extends androidx.room.RoomDatabase { *; }
-keep @androidx.room.Entity class * { *; }
-keep class * extends androidx.work.CoroutineWorker { <init>(...); }

# Kotlinx Serialization (API DTOs & Signed Threat Bundles)
-keepattributes RuntimeVisibleAnnotations, AnnotationDefault
-dontwarn kotlinx.serialization.json.**
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.kaao.security.**$$serializer { *; }
-keepclassmembers class com.kaao.security.** {
    *** Companion;
}
-keepclasseswithmembers class com.kaao.security.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Retrofit, OkHttp & Biometric
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.codehaus.mojo.animal_sniffer.IgnoreJRERequirement
-keep class com.kaao.security.data.remote.** { *; }
-keep class com.kaao.security.core.crypto.Signed* { *; }
-keep class androidx.biometric.** { *; }
