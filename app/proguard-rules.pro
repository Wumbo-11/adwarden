# Combus Release R8 rules — preserve JNI callbacks, native methods, Room & Hilt.
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers class * {
    @androidx.annotation.Keep *;
}
-keep class io.github.sylirre.adwarden.core.NativeCore { *; }
-keep class io.github.sylirre.adwarden.core.NativeBridge { *; }
-keepclassmembers class * {
    native <methods>;
}
-dontwarn okhttp3.**
-dontwarn okio.**
