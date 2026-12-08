# Keep hev-socks5-tunnel JNI entrypoints
-keep class hev.htproxy.TProxyService { *; }

# Keep JSch reflection-loaded crypto/kex/cipher classes
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**

# Keep Tink / EncryptedSharedPreferences protobuf & crypto classes
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**
-dontwarn javax.annotation.**
-dontwarn org.bouncycastle.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**

-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
