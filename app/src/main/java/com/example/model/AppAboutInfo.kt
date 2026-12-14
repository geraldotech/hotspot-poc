package com.example.model

import android.os.Build
import com.example.BuildConfig
import org.json.JSONArray
import org.json.JSONObject

data class OpenSourceNotice(
  val name: String,
  val license: String,
  val purpose: String,
)

data class AppAboutInfo(
  val appName: String,
  val versionName: String,
  val versionCode: Int,
  val buildType: String,
  val applicationId: String,
  val apiVersion: String,
  val androidRelease: String,
  val androidSdk: Int,
  val minSdk: Int,
  val targetSdk: Int,
  val shizukuStatus: String,
  val shizukuUid: Int?,
  val shizukuVersionNote: String,
  val openSourceNotices: List<OpenSourceNotice>,
)

object AppAboutInfoProvider {
  private val defaultNotices =
    listOf(
      OpenSourceNotice("Jetpack Compose & Material 3", "Apache-2.0", "Android UI & design system"),
      OpenSourceNotice("AndroidX Room & KSP", "Apache-2.0", "Local SQLite 30-day usage reports"),
      OpenSourceNotice("AndroidX DataStore", "Apache-2.0", "Policy & credential preferences"),
      OpenSourceNotice("Shizuku API", "Apache-2.0", "Privileged UID 2000 Binder bridge"),
      OpenSourceNotice("Kotlin Coroutines", "Apache-2.0", "Async polling, HTTP server & concurrency"),
    )

  fun snapshot(
    shizukuStatus: ShizukuStatus,
    shizukuDiagnostics: ShizukuDiagnostics,
  ): AppAboutInfo =
    AppAboutInfo(
      appName = "Galaxy Hotspot Manager",
      versionName = BuildConfig.VERSION_NAME,
      versionCode = BuildConfig.VERSION_CODE,
      buildType = BuildConfig.BUILD_TYPE,
      applicationId = BuildConfig.APPLICATION_ID,
      apiVersion = "v1",
      androidRelease = Build.VERSION.RELEASE ?: "14",
      androidSdk = Build.VERSION.SDK_INT,
      minSdk = 24,
      targetSdk = 36,
      shizukuStatus = shizukuStatus.label,
      shizukuUid = shizukuDiagnostics.userServiceUid,
      shizukuVersionNote =
        if (shizukuDiagnostics.userServiceUid != null) {
          "UserService ${shizukuDiagnostics.userServiceState.label} (UID ${shizukuDiagnostics.userServiceUid}, pkg ${shizukuDiagnostics.attributionPackage})"
        } else {
          "UserService ${shizukuDiagnostics.userServiceState.label} (${shizukuDiagnostics.attributionPackage})"
        },
      openSourceNotices = defaultNotices,
    )

  fun toJson(info: AppAboutInfo): JSONObject =
    JSONObject().apply {
      put("app_name", info.appName)
      put("version_name", info.versionName)
      put("version_code", info.versionCode)
      put("build_type", info.buildType)
      put("application_id", info.applicationId)
      put("api_version", info.apiVersion)
      put("android_release", info.androidRelease)
      put("android_sdk", info.androidSdk)
      put("min_sdk", info.minSdk)
      put("target_sdk", info.targetSdk)
      put("shizuku_status", info.shizukuStatus)
      put("shizuku_uid", info.shizukuUid ?: JSONObject.NULL)
      put("shizuku_version_note", info.shizukuVersionNote)
      put(
        "open_source_notices",
        JSONArray().apply {
          info.openSourceNotices.forEach { notice ->
            put(
              JSONObject()
                .put("name", notice.name)
                .put("license", notice.license)
                .put("purpose", notice.purpose)
            )
          }
        },
      )
    }
}
