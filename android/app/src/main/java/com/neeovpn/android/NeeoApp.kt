package com.neeovpn.android

import android.app.Application
import com.neeovpn.android.core.CoreRuntime

class NeeoApp : Application() {
    lateinit var runtime: CoreRuntime
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        runtime = CoreRuntime(applicationContext)
    }

    companion object {
        @Volatile
        lateinit var instance: NeeoApp
            private set
    }
}
