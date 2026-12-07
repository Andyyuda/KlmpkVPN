# libcore (gomobile) menggunakan refleksi JNI — jangan di-minify
-keep class libcore.** { *; }
-keep class go.** { *; }
-keep class moe.matsuri.nb4a.** { *; }
# callback JNI dari Go ke implementasi interface app
-keep class com.klmpk.vpn.** { *; }
-keepclassmembers class com.klmpk.vpn.** { *; }
# jsch
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**
-dontwarn org.slf4j.**
-dontwarn com.github.mwiede.jsch.**
