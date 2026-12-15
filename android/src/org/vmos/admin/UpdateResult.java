package org.vmos.admin;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.widget.Toast;

/**
 * Android reports here what happened to the update the app handed to its installer. It cannot be started by any other app (it is not exported), and it only does two things:
 * it opens Android's own "do you want to update this app?" screen, and it tells the person when the install did not happen.
 */
public class UpdateResult extends BroadcastReceiver {
    @Override
    public void onReceive(Context ctx, Intent in) {
        int status = in.getIntExtra(PackageInstaller.EXTRA_STATUS, -1);
        String why = in.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = (Intent) in.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm != null) {
                try {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    ctx.startActivity(confirm);
                    Diag.log("update: Android is asking to confirm the install");
                } catch (RuntimeException e) {
                    Diag.log("update: could not show Android's install screen: " + e.getMessage());
                    Toast.makeText(ctx, "Android did not show its install screen. Open the app again to retry.", Toast.LENGTH_LONG).show();
                }
            }
            return;
        }
        Diag.log("update: installer says " + status + (why == null ? "" : " (" + why + ")"));
        if (status != PackageInstaller.STATUS_SUCCESS && status != 3 /* STATUS_FAILURE_ABORTED: the person said no */) {
            Toast.makeText(ctx, "The update was not installed" + (why == null ? "." : ": " + why), Toast.LENGTH_LONG).show();
        }
    }
}
