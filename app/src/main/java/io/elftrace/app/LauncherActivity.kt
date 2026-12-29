package io.elftrace.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * What the launcher entries ([io.elftrace.app.core.AppLogo]) start. It opens
 * [AppActivity] and is gone. Choosing another logo switches an entry off, and then
 * Android closes the task that entry started, with everything in it. So this has a
 * task of its own and the app runs in another.
 */
class LauncherActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // One that is running comes back with the file that is open in it.
        startActivity(
            Intent(intent).setClass(this, AppActivity::class.java).setFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NO_ANIMATION
            )
        )
        finish()
    }
}
