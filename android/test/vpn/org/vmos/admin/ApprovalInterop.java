package org.vmos.admin;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.vmos.wg.B64;
import org.vmos.wg.Crypto;

/**
 * The phone's approval code (Seal, Mailbox, Approver) run on a desktop against the server's own Python (vmos/sealed.py, vmos/approvals.py and the real hub relay).
 * Two modes, both driven line by line from the Python test:
 *   vectors                       lines "open pp PP VP msg" and "reply pp PP VP rid RE json" (hex); prints OK/ERR lines
 *   phone host port vmosPub VP sVol sAdm   a pretend phone: makes its pairing key (prints PP=...), listens through the hub's mailbox, and answers each request as told on stdin
 *                                (right, wrong, deny, ignore). Prints ASK ... and SENT ... lines.
 */
public class ApprovalInterop {
    public static void main(String[] a) throws Exception {
        if (a[0].equals("vectors")) vectors();
        else phone(a);
    }

    static byte[] unhex(String s) {
        return Crypto.hex(s);
    }

    static void vectors() throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        SecureRandom rnd = new SecureRandom();
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            String[] w = line.split(" ");
            try {
                if (w[0].equals("open")) {
                    Approver.Ask k = Approver.parse(unhex(w[4]), unhex(w[1]), unhex(w[2]), unhex(w[3]));
                    System.out.println("OK rid=" + Crypto.hex(k.rid) + " re=" + Crypto.hex(k.re) + " p=" + k.purpose + " code=" + k.code + " choices=" + String.join(",", k.choices) + " min=" + k.minutes + " ip=" + k.ip + " host=" + k.host + " ttl=" + k.ttl + " admin=" + k.usesAdminSecret());
                } else if (w[0].equals("reply")) {
                    String json = new String(unhex(w[6]), "UTF-8");
                    System.out.println("OK " + Crypto.hex(Seal.sealReply(unhex(w[4]), json, unhex(w[1]), unhex(w[2]), unhex(w[3]), unhex(w[5]), rnd)));
                } else if (w[0].equals("pack")) {
                    System.out.println("OK " + Crypto.hex(Mailbox.pack(Integer.parseInt(w[1]), w[2].equals("-") ? new byte[0] : unhex(w[2]), Mailbox.key(unhex(w[3])))));
                } else if (w[0].equals("tag")) {
                    System.out.println("OK " + Crypto.hex(Mailbox.tag(unhex(w[1]))));
                } else {
                    System.out.println("ERR unknown command");
                }
            } catch (Seal.SealException e) {
                System.out.println("ERR " + e.getMessage());
            }
        }
    }

    static void phone(String[] a) throws Exception {
        final String host = a[1];
        final int port = Integer.parseInt(a[2]);
        final byte[] vmosPub = unhex(a[3]);
        final byte[] VP = B64.decode(a[4]);
        final byte[] sVol = unhex(a[5]), sAdm = unhex(a[6]);
        final SecureRandom rnd = new SecureRandom();
        final byte[] pp = Crypto.newPrivateKey(rnd), PP = Crypto.publicKey(pp);
        final LinkedBlockingQueue<byte[]> inbox = new LinkedBlockingQueue<byte[]>();
        Mailbox.helloEveryMs = 600;
        final Mailbox mb = new Mailbox(host, port, vmosPub, new Mailbox.Listener() {
            public void onMessage(byte[] m) {
                inbox.offer(m);
            }
        });
        System.out.println("PP=" + B64.encode(PP));
        System.out.flush();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        in.readLine();                                                    // "go": the server side now knows PP
        mb.start();
        System.out.println("READY");
        System.out.flush();
        Set<String> seen = new HashSet<String>();
        while (true) {
            byte[] msg = inbox.poll(60, TimeUnit.SECONDS);
            if (msg == null) {
                System.out.println("IDLE");
                System.out.flush();
                String l = in.readLine();
                if (l == null || l.equals("quit")) break;
                continue;
            }
            Approver.Ask k;
            try {
                k = Approver.parse(msg, pp, PP, VP);
            } catch (Seal.SealException e) {
                System.out.println("REFUSED " + e.getMessage());
                System.out.flush();
                mb.drop(msg);
                continue;
            }
            if (!seen.add(Crypto.hex(k.rid))) continue;                    // handed over again at the next hello: already known
            if (Approver.UPDATE.equals(k.purpose)) {                         // a notice: no question to the person, the app only says it heard (and which version it runs)
                System.out.println("NOTICE v=" + k.newCode + " name=" + k.newName + " ttl=" + k.ttl);
                System.out.flush();
                mb.send(Approver.replyNotice(k, pp, PP, VP, 3, rnd));
                mb.drop(msg);
                System.out.println("SENT notice");
                System.out.flush();
                continue;
            }
            System.out.println("ASK p=" + k.purpose + " code=" + k.code + " choices=" + String.join(",", k.choices) + " min=" + k.minutes + " ip=" + k.ip + " host=" + k.host);
            System.out.flush();
            String cmd = in.readLine();
            if (cmd == null || cmd.equals("quit")) break;
            byte[] reply;
            String what;
            if (cmd.equals("ignore")) {
                continue;
            } else if (cmd.equals("right")) {
                reply = Approver.reply(k, pp, PP, VP, true, "", k.usesAdminSecret() ? sAdm : sVol, rnd);
                what = "approved";
            } else if (cmd.equals("wrong")) {
                reply = Approver.reply(k, pp, PP, VP, false, "wrong", null, rnd);
                what = "wrong";
            } else if (cmd.equals("wrongsecret")) {
                reply = Approver.reply(k, pp, PP, VP, true, "", k.usesAdminSecret() ? sVol : sAdm, rnd);
                what = "approved-with-the-other-secret";
            } else {
                reply = Approver.reply(k, pp, PP, VP, false, "denied", null, rnd);
                what = "denied";
            }
            mb.send(reply);
            mb.drop(msg);
            System.out.println("SENT " + what);
            System.out.flush();
        }
        mb.stop();
    }
}
