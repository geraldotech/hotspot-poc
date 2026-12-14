package com.example

import android.app.Application
import com.example.data.HotspotAppContainer

class HotspotApplication : Application() {
  val container: HotspotAppContainer by lazy { HotspotAppContainer(this) }
}
