package org.vmos.admin;

import org.json.JSONObject;

/** The three calls of fingerprint approval to VMOS, made over the app's signed-in connection (the pass is the cookie the sign-in returned). Plain Java. */
final class ApprovalApi {
    private ApprovalApi() {}

    /** op: "enable" (chan_pub, s_vol, s_adm), "state", or "disable". */
    static Client.Result call(String base, String pass, String pin, String op, JSONObject body) {
        Client.Result r = new Client.Result();
        try {
            Http.Reply rep = Http.post(base, "/app/api/approvals/" + op, body, pin, 4000, 12000, pass);
            r.reached = true;
            r.base = base;
            r.data = rep.json();
            r.ok = rep.code >= 200 && rep.code < 300;
            if (!r.ok) r.error = rep.error();
            Diag.log("approvals " + op + " at " + base + " -> " + rep.code + (r.ok ? "" : " " + r.error));
        } catch (Exception e) {
            r.error = "Could not reach Yado One (" + e.getMessage() + ")";
            Diag.log("approvals " + op + " failed: " + e.getMessage());
        }
        return r;
    }
}
