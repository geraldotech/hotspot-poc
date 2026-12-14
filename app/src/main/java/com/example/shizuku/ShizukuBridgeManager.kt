package com.example.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import com.example.BuildConfig
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.UserServiceState
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import rikka.shizuku.Shizuku

class ShizukuBridgeManager(private val context: Context) {

  private val _status = MutableStateFlow(ShizukuStatus.STOPPED_OR_UNAVAILABLE)
  val status: StateFlow<ShizukuStatus> = _status.asStateFlow()

  private val _shizukuVersion = MutableStateFlow<Int?>(null)
  val shizukuVersion: StateFlow<Int?> = _shizukuVersion.asStateFlow()

  private val _shizukuModeLabel = MutableStateFlow("Unavailable")
  val shizukuModeLabel: StateFlow<String> = _shizukuModeLabel.asStateFlow()

  private val _diagnostics =
    MutableStateFlow(
      ShizukuDiagnostics(
        providerAuthority = "${BuildConfig.APPLICATION_ID}.shizuku",
      )
    )
  val diagnostics: StateFlow<ShizukuDiagnostics> = _diagnostics.asStateFlow()

  @Volatile
  var service: ISoftApPrivilegedService? = null
    private set

  private val isBindingInFlight = AtomicBoolean(false)
  private var onStateInvalidated: (() -> Unit)? = null
  private val permissionRequestCode = 4101

  private val userServiceArgs: Shizuku.UserServiceArgs by lazy {
    Shizuku.UserServiceArgs(
      ComponentName(BuildConfig.APPLICATION_ID, SoftApPrivilegedService::class.java.name)
    )
      .daemon(false)
      .processNameSuffix("softap_probe")
      .tag("SoftApPrivilegedService")
      .version(BuildConfig.VERSION_CODE)
  }

  private val serviceConnection =
    object : ServiceConnection {
      override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
        isBindingInFlight.set(false)
        val iface = ISoftApPrivilegedService.Stub.asInterface(binder)
        service = iface
        if (iface != null && binder?.isBinderAlive == true) {
          _status.value = ShizukuStatus.AUTHORIZED_CONNECTED
          _diagnostics.value =
            _diagnostics.value.copy(
              userServiceState = UserServiceState.BOUND,
              userServiceError = null,
              executionPath = "Shizuku UserService (SoftApPrivilegedService)",
            )
        } else {
          _status.value = ShizukuStatus.ERROR
          _diagnostics.value =
            _diagnostics.value.copy(
              userServiceState = UserServiceState.FAILED,
              userServiceError = "UserService binder returned null or dead on connect",
              executionPath = "UserService bind failed",
            )
        }
        onStateInvalidated?.invoke()
      }

      override fun onServiceDisconnected(name: ComponentName?) {
        isBindingInFlight.set(false)
        service = null
        _diagnostics.value =
          _diagnostics.value.copy(
            userServiceState = UserServiceState.DISCONNECTED,
            userServiceError = "UserService disconnected (component=${name?.shortClassName ?: "unknown"})",
            executionPath = "UserService disconnected",
          )
        refreshShizukuAvailability()
        onStateInvalidated?.invoke()
      }
    }

  private val binderReceivedListener =
    Shizuku.OnBinderReceivedListener {
      refreshShizukuAvailability()
      onStateInvalidated?.invoke()
    }

  private val binderDeadListener =
    Shizuku.OnBinderDeadListener {
      isBindingInFlight.set(false)
      service = null
      _status.value = ShizukuStatus.STOPPED_OR_UNAVAILABLE
      _shizukuModeLabel.value = "Binder dead / Shizuku stopped"
      _diagnostics.value =
        _diagnostics.value.copy(
          binderAlive = false,
          userServiceState = UserServiceState.DISCONNECTED,
          userServiceError = "Shizuku binder died",
          executionPath = "Not executed (Shizuku binder dead)",
        )
      onStateInvalidated?.invoke()
    }

  private val permissionResultListener =
    Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
      if (requestCode == permissionRequestCode) {
        if (grantResult == PackageManager.PERMISSION_GRANTED) {
          _diagnostics.value =
            _diagnostics.value.copy(permissionGranted = true, userServiceError = null)
          bindUserServiceIfPermitted()
        } else {
          _status.value = ShizukuStatus.PERMISSION_REQUIRED
          _diagnostics.value =
            _diagnostics.value.copy(
              permissionGranted = false,
              userServiceState = UserServiceState.NOT_BOUND,
              executionPath = "Blocked (Shizuku permission denied)",
            )
        }
        onStateInvalidated?.invoke()
      }
    }

  fun start(onInvalidated: () -> Unit) {
    onStateInvalidated = onInvalidated
    runCatching {
      Shizuku.addBinderReceivedListenerSticky(binderReceivedListener)
      Shizuku.addBinderDeadListener(binderDeadListener)
      Shizuku.addRequestPermissionResultListener(permissionResultListener)
    }
    refreshShizukuAvailability()
  }

  fun stop() {
    runCatching {
      Shizuku.removeBinderReceivedListener(binderReceivedListener)
      Shizuku.removeBinderDeadListener(binderDeadListener)
      Shizuku.removeRequestPermissionResultListener(permissionResultListener)
      unbindUserService()
    }
  }

  fun refreshShizukuAvailability(): ShizukuStatus {
    val providerAuth = "${BuildConfig.APPLICATION_ID}.shizuku"
    val providerRegistered = isShizukuProviderRegistered(providerAuth)
    val installed = isShizukuAppInstalled()
    val binderAlive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    if (!binderAlive) {
      isBindingInFlight.set(false)
      service = null
      val next =
        if (installed) ShizukuStatus.STOPPED_OR_UNAVAILABLE else ShizukuStatus.NOT_INSTALLED
      _status.value = next
      _shizukuVersion.value = null
      _shizukuModeLabel.value =
        when {
          !providerRegistered -> "Manifest ShizukuProvider missing"
          installed -> "Shizuku installed, binder unavailable"
          else -> "Shizuku not installed"
        }
      _diagnostics.value =
        ShizukuDiagnostics(
          providerRegistered = providerRegistered,
          providerAuthority = providerAuth,
          shizukuAppInstalled = installed,
          binderAlive = false,
          shizukuVersion = null,
          shizukuServerUid = null,
          permissionGranted = false,
          userServiceState = UserServiceState.NOT_BOUND,
          userServiceError =
            if (!providerRegistered) "ShizukuProvider not found in PackageManager" else null,
          executionPath = "Not executed (Shizuku binder unavailable)",
        )
      return next
    }

    val version = runCatching { Shizuku.getVersion() }.getOrNull()
    _shizukuVersion.value = version
    val uid = runCatching { Shizuku.getUid() }.getOrNull()
    _shizukuModeLabel.value =
      when (uid) {
        0 -> "Root (uid=0)"
        2000 -> "ADB / Wireless Debugging (uid=2000)"
        null -> "Unknown UID"
        else -> "UID $uid"
      }

    if (runCatching { Shizuku.isPreV11() }.getOrDefault(true)) {
      _status.value = ShizukuStatus.ERROR
      _shizukuModeLabel.value = "Shizuku pre-v11 unsupported"
      _diagnostics.value =
        ShizukuDiagnostics(
          providerRegistered = providerRegistered,
          providerAuthority = providerAuth,
          shizukuAppInstalled = installed,
          binderAlive = true,
          shizukuVersion = version,
          shizukuServerUid = uid,
          permissionGranted = false,
          userServiceState = UserServiceState.FAILED,
          userServiceError = "Shizuku version < 11 is unsupported",
          executionPath = "Unsupported Shizuku version",
        )
      return _status.value
    }

    val permGranted =
      runCatching { Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED }
        .getOrDefault(false)

    if (!permGranted) {
      isBindingInFlight.set(false)
      service = null
      _status.value = ShizukuStatus.PERMISSION_REQUIRED
      _diagnostics.value =
        ShizukuDiagnostics(
          providerRegistered = providerRegistered,
          providerAuthority = providerAuth,
          shizukuAppInstalled = installed,
          binderAlive = true,
          shizukuVersion = version,
          shizukuServerUid = uid,
          permissionGranted = false,
          userServiceState = UserServiceState.NOT_BOUND,
          userServiceError = null,
          executionPath = "Waiting for Shizuku authorization",
        )
      return ShizukuStatus.PERMISSION_REQUIRED
    }

    val currentlyBound = service != null && service?.asBinder()?.isBinderAlive == true
    _diagnostics.value =
      _diagnostics.value.copy(
        providerRegistered = providerRegistered,
        providerAuthority = providerAuth,
        shizukuAppInstalled = installed,
        binderAlive = true,
        shizukuVersion = version,
        shizukuServerUid = uid,
        permissionGranted = true,
      )

    if (currentlyBound) {
      _status.value = ShizukuStatus.AUTHORIZED_CONNECTED
      _diagnostics.value =
        _diagnostics.value.copy(
          userServiceState = UserServiceState.BOUND,
          executionPath = "Shizuku UserService (SoftApPrivilegedService)",
        )
    } else {
      bindUserServiceIfPermitted()
    }
    return _status.value
  }

  fun requestShizukuPermission() {
    val binderAlive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
    if (!binderAlive) {
      refreshShizukuAvailability()
      return
    }
    runCatching {
      if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
        bindUserServiceIfPermitted()
      } else {
        Shizuku.requestPermission(permissionRequestCode)
      }
    }.onFailure { t ->
      _status.value = ShizukuStatus.ERROR
      _diagnostics.value =
        _diagnostics.value.copy(
          userServiceState = UserServiceState.FAILED,
          userServiceError = "requestPermission failed: ${t.javaClass.simpleName}: ${t.message}",
        )
    }
  }

  fun bindUserServiceIfPermitted() {
    val binderAlive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
    if (!binderAlive) {
      refreshShizukuAvailability()
      return
    }
    if (service?.asBinder()?.isBinderAlive == true) {
      isBindingInFlight.set(false)
      _status.value = ShizukuStatus.AUTHORIZED_CONNECTED
      _diagnostics.value =
        _diagnostics.value.copy(userServiceState = UserServiceState.BOUND, userServiceError = null)
      return
    }
    if (!isBindingInFlight.compareAndSet(false, true)) {
      return
    }
    _status.value = ShizukuStatus.AUTHORIZED_BINDING
    _diagnostics.value =
      _diagnostics.value.copy(
        userServiceState = UserServiceState.BINDING,
        userServiceError = null,
        executionPath = "Binding Shizuku UserService...",
      )
    runCatching {
      Shizuku.bindUserService(userServiceArgs, serviceConnection)
    }.onFailure { t ->
      isBindingInFlight.set(false)
      _status.value = ShizukuStatus.ERROR
      _diagnostics.value =
        _diagnostics.value.copy(
          userServiceState = UserServiceState.FAILED,
          userServiceError = "bindUserService failed: ${t.javaClass.simpleName}: ${t.message}",
          executionPath = "UserService bind failed",
        )
    }
  }

  fun updateUserServiceIdentity(
    uid: Int?,
    pid: Int?,
    rawContextPackage: String,
    attributionPackage: String,
    attributionUid: Int?,
    resolutionNote: String,
  ) {
    _diagnostics.value =
      _diagnostics.value.copy(
        userServiceState = UserServiceState.BOUND,
        userServiceUid = uid,
        userServicePid = pid,
        rawContextPackage = rawContextPackage,
        attributionPackage = attributionPackage,
        attributionUid = attributionUid,
        contextResolutionNote = resolutionNote,
        userServiceError = null,
        executionPath = "Shizuku UserService (uid=${uid ?: "?"}, pkg=$attributionPackage)",
      )
  }

  fun markUserServiceFailure(error: String) {
    _diagnostics.value =
      _diagnostics.value.copy(
        userServiceState = UserServiceState.FAILED,
        userServiceError = error,
      )
  }

  fun recordRemoteProbeError(error: String, identityVerified: Boolean) {
    _diagnostics.value =
      _diagnostics.value.copy(
        userServiceState =
          if (identityVerified && service?.asBinder()?.isBinderAlive == true) UserServiceState.BOUND
          else UserServiceState.FAILED,
        userServiceError = error,
      )
  }

  fun unbindUserService() {
    isBindingInFlight.set(false)
    runCatching {
      service?.destroy()
      Shizuku.unbindUserService(userServiceArgs, serviceConnection, false)
    }
    service = null
  }

  private fun isShizukuAppInstalled(): Boolean =
    runCatching {
      context.packageManager.getPackageInfo("moe.shizuku.privileged.api", 0)
      true
    }.getOrDefault(false)

  private fun isShizukuProviderRegistered(authority: String): Boolean =
    runCatching {
      context.packageManager.resolveContentProvider(authority, 0) != null
    }.getOrDefault(false)
}
