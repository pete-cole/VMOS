package org.vmos.admin;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** After the phone starts, or after this app was updated, the listener for fingerprint approval is started again if it was on. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        String a = i == null ? null : i.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) return;
        try {
            if (new ApprovalStore(c).on()) ApprovalService.start(c);
        } catch (Exception e) {
            Diag.log("could not start the approval listener after boot: " + e);
        }
    }
}
