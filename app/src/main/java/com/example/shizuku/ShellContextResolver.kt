package com.example.shizuku

import android.annotation.SuppressLint
import android.content.AttributionSource
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.os.Process
import android.util.Log

data class ResolvedExecutionContext(
  val context: Context?,
  val uid: Int,
  val pid: Int,
  val rawContextPackage: String,
  val rawContextOpPackage: String,
  val resolvedPackage: String,
  val resolvedOpPackage: String,
  val attributionPackage: String,
  val attributionUid: Int?,
  val resolutionNote: String,
)

object ShellContextResolver {

  @SuppressLint("PrivateApi")
  fun resolve(rawContext: Context?): ResolvedExecutionContext {
    val uid = Process.myUid()
    val pid = Process.myPid()
    val rawPkg = rawContext?.packageName ?: "null"
    val rawOpPkg = rawContext?.opPackageName ?: "null"

    val baseContext =
      rawContext
        ?: runCatching {
          val at = Class.forName("android.app.ActivityThread")
          val current = at.getMethod("currentActivityThread").invoke(null)
          at.getMethod("getSystemContext").invoke(current) as? Context
        }.getOrNull()

    if (baseContext == null) {
      return ResolvedExecutionContext(
        context = null,
        uid = uid,
        pid = pid,
        rawContextPackage = rawPkg,
        rawContextOpPackage = rawOpPkg,
        resolvedPackage = "null",
        resolvedOpPackage = "null",
        attributionPackage = "null",
        attributionUid = null,
        resolutionNote = "No Context available from Shizuku or ActivityThread",
      )
    }

    if (uid != 2000) {
      val attrPkg = extractAttributionPackage(baseContext)
      val attrUid = extractAttributionUid(baseContext)
      return ResolvedExecutionContext(
        context = baseContext,
        uid = uid,
        pid = pid,
        rawContextPackage = rawPkg,
        rawContextOpPackage = rawOpPkg,
        resolvedPackage = baseContext.packageName,
        resolvedOpPackage = baseContext.opPackageName,
        attributionPackage = attrPkg,
        attributionUid = attrUid,
        resolutionNote = "Direct context used for uid=$uid",
      )
    }

    // Running under shell UID 2000: NEVER attribute calls to the client app package!
    val notes = mutableListOf<String>()
    var candidate: Context? = null

    try {
      val shellPkgCtx =
        baseContext.createPackageContext("com.android.shell", Context.CONTEXT_IGNORE_SECURITY)
      notes.add("createPackageContext(com.android.shell)->op=${shellPkgCtx.opPackageName}")
      candidate = shellPkgCtx
    } catch (t: Throwable) {
      notes.add("base.createPackageContext(com.android.shell) failed: ${t.javaClass.simpleName}: ${t.message}")
    }

    if (candidate == null) {
      try {
        val at = Class.forName("android.app.ActivityThread")
        val current = at.getMethod("currentActivityThread").invoke(null)
        val sysCtx = at.getMethod("getSystemContext").invoke(current) as? Context
        if (sysCtx != null) {
          val shellPkgCtx =
            sysCtx.createPackageContext("com.android.shell", Context.CONTEXT_IGNORE_SECURITY)
          notes.add("sysCtx.createPackageContext(com.android.shell)->op=${shellPkgCtx.opPackageName}")
          candidate = shellPkgCtx
        }
      } catch (t: Throwable) {
        notes.add(
          "sysCtx.createPackageContext(com.android.shell) failed: ${t.javaClass.simpleName}: ${t.message} (${Log.getStackTraceString(t).lineSequence().firstOrNull().orEmpty()})"
        )
      }
    }

    val chosenBase = candidate ?: baseContext
    val wrapped = ShellAttributedContextWrapper(chosenBase, uid, "com.android.shell")
    val attrPkg = extractAttributionPackage(wrapped)
    val attrUid = extractAttributionUid(wrapped)
    notes.add("finalWrapper(op=${wrapped.opPackageName}, attr=$attrPkg:$attrUid)")

    return ResolvedExecutionContext(
      context = wrapped,
      uid = uid,
      pid = pid,
      rawContextPackage = rawPkg,
      rawContextOpPackage = rawOpPkg,
      resolvedPackage = wrapped.packageName,
      resolvedOpPackage = wrapped.opPackageName,
      attributionPackage = attrPkg,
      attributionUid = attrUid,
      resolutionNote = notes.joinToString(" | "),
    )
  }

  @SuppressLint("PrivateApi", "DiscouragedPrivateApi")
  fun resolveWifiManager(execCtx: ResolvedExecutionContext): Pair<android.net.wifi.WifiManager?, String> {
    val ctx = execCtx.context ?: return null to "No Context available"
    val directWm =
      runCatching { ctx.getSystemService(Context.WIFI_SERVICE) as? android.net.wifi.WifiManager }
        .getOrNull()
    val directOpPkg = extractWifiManagerOpPackage(directWm)

    if (execCtx.uid != 2000 || directOpPkg == "com.android.shell") {
      return directWm to "getSystemService(wifi) mContext.opPackage=$directOpPkg"
    }

    // Defensive repair for UID 2000 if SystemServiceRegistry cached/bound WifiManager with the app package:
    val reconstructed =
      runCatching {
        val smClass = Class.forName("android.os.ServiceManager")
        val binder = smClass.getMethod("getService", String::class.java).invoke(null, "wifi") as? android.os.IBinder
          ?: return@runCatching null
        val stubClass = Class.forName("android.net.wifi.IWifiManager\$Stub")
        val iWifiManagerClass = Class.forName("android.net.wifi.IWifiManager")
        val iWifiManager = stubClass.getMethod("asInterface", android.os.IBinder::class.java).invoke(null, binder)
          ?: return@runCatching null
        val ctor =
          android.net.wifi.WifiManager::class.java.getDeclaredConstructor(
            Context::class.java,
            iWifiManagerClass,
            android.os.Looper::class.java,
          )
        ctor.isAccessible = true
        ctor.newInstance(ctx, iWifiManager, android.os.Looper.getMainLooper())
      }.getOrNull()

    if (reconstructed != null) {
      val rebuiltOpPkg = extractWifiManagerOpPackage(reconstructed)
      return reconstructed to
        "Rebuilt WifiManager via ServiceManager(wifi) (directOp=$directOpPkg -> rebuiltOp=$rebuiltOpPkg)"
    }

    return directWm to "Fallback direct WifiManager (mContext.opPackage=$directOpPkg)"
  }

  @SuppressLint("PrivateApi", "DiscouragedPrivateApi")
  fun resolveConnectivityManager(
    execCtx: ResolvedExecutionContext
  ): Pair<android.net.ConnectivityManager?, String> {
    val ctx = execCtx.context ?: return null to "No Context available"
    val directCm =
      runCatching {
        ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
      }.getOrNull()
    val directOpPkg =
      extractFieldOpPackage(android.net.ConnectivityManager::class.java, directCm, "mContext")

    if (execCtx.uid != 2000 || directOpPkg == "com.android.shell") {
      return directCm to "getSystemService(connectivity) mContext.opPackage=$directOpPkg"
    }

    val reconstructed =
      runCatching {
        val smClass = Class.forName("android.os.ServiceManager")
        val binder =
          smClass.getMethod("getService", String::class.java).invoke(null, Context.CONNECTIVITY_SERVICE)
            as? android.os.IBinder ?: return@runCatching null
        val stubClass = Class.forName("android.net.IConnectivityManager\$Stub")
        val iCmClass = Class.forName("android.net.IConnectivityManager")
        val iCm =
          stubClass.getMethod("asInterface", android.os.IBinder::class.java).invoke(null, binder)
            ?: return@runCatching null
        val ctor =
          android.net.ConnectivityManager::class.java.getDeclaredConstructor(
            Context::class.java,
            iCmClass,
          )
        ctor.isAccessible = true
        ctor.newInstance(ctx, iCm)
      }.getOrNull()

    if (reconstructed != null) {
      val rebuiltOpPkg =
        extractFieldOpPackage(
          android.net.ConnectivityManager::class.java,
          reconstructed,
          "mContext",
        )
      return reconstructed to
        "Rebuilt ConnectivityManager via ServiceManager(connectivity) (directOp=$directOpPkg -> rebuiltOp=$rebuiltOpPkg)"
    }

    return directCm to "Fallback direct ConnectivityManager (mContext.opPackage=$directOpPkg)"
  }

  @SuppressLint("PrivateApi")
  fun queryNetworkCapabilitiesDirect(
    network: android.net.Network,
    callingPackage: String,
  ): android.net.NetworkCapabilities? {
    val smClass = Class.forName("android.os.ServiceManager")
    val binder =
      smClass.getMethod("getService", String::class.java).invoke(null, Context.CONNECTIVITY_SERVICE)
        as? android.os.IBinder ?: return null
    val stubClass = Class.forName("android.net.IConnectivityManager\$Stub")
    val iCmClass = Class.forName("android.net.IConnectivityManager")
    val iCm = stubClass.getMethod("asInterface", android.os.IBinder::class.java).invoke(null, binder)
      ?: return null
    val m =
      iCmClass.getMethod(
        "getNetworkCapabilities",
        android.net.Network::class.java,
        String::class.java,
        String::class.java,
      )
    return m.invoke(iCm, network, callingPackage, null) as? android.net.NetworkCapabilities
  }

  @SuppressLint("DiscouragedPrivateApi")
  fun extractWifiManagerOpPackage(wm: android.net.wifi.WifiManager?): String =
    extractFieldOpPackage(android.net.wifi.WifiManager::class.java, wm, "mContext")

  @SuppressLint("DiscouragedPrivateApi")
  fun extractFieldOpPackage(clazz: Class<*>, target: Any?, fieldName: String): String {
    if (target == null) return "null"
    return runCatching {
      val field = clazz.getDeclaredField(fieldName)
      field.isAccessible = true
      val innerCtx = field.get(target) as? Context
      innerCtx?.opPackageName ?: "null"
    }.getOrElse { "unreadable(${it.javaClass.simpleName})" }
  }

  private fun extractAttributionPackage(ctx: Context): String =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      runCatching { ctx.attributionSource.packageName ?: "null" }.getOrElse { "err" }
    } else {
      ctx.opPackageName
    }

  private fun extractAttributionUid(ctx: Context): Int? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      runCatching { ctx.attributionSource.uid }.getOrNull()
    } else {
      Process.myUid()
    }

  private class ShellAttributedContextWrapper(
    base: Context,
    private val shellUid: Int,
    private val shellPackage: String,
  ) : ContextWrapper(base) {

    override fun getPackageName(): String = shellPackage

    override fun getOpPackageName(): String = shellPackage

    override fun getAttributionTag(): String? = null

    override fun getApplicationContext(): Context = this

    @androidx.annotation.RequiresApi(Build.VERSION_CODES.S)
    override fun getAttributionSource(): AttributionSource {
      return AttributionSource.Builder(shellUid).setPackageName(shellPackage).build()
    }
  }
}
