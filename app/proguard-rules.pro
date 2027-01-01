-keep class io.elftrace.app.core.JNIBridge { *; }
-keep class io.elftrace.app.core.DexSurgery { *; }

-keepclasseswithmembernames class * {
    native <methods>;
}

-keepclassmembers class io.elftrace.app.core.models.** {
    <fields>;
    <init>(...);
}
-keepattributes *Annotation*
-keepattributes Signature
-dontwarn com.google.gson.**

-dontwarn kotlinx.coroutines.**
-keepclassmembers class * extends androidx.lifecycle.ViewModel {
    <init>(...);
}

-repackageclasses 'io.elftrace.app.internal'
-allowaccessmodification
-dontusemixedcaseclassnames

# apksig reads its certificate structures through annotations on their fields.
-keep class com.android.apksig.internal.** { *; }
