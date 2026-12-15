// wgpeer: one end of a WireGuard tunnel made from the reference implementation (wireguard-go), with a test channel instead of a network interface,
// so that the VPN phone app's own WireGuard code (android/wg) can be tried against the real thing on a desktop. Only used by tests; see build.sh.
//
// Talk to it on standard input, one command per line:
//   SEND <hex>      an IP packet to send through the tunnel to the other end
//   LOAD <seconds>  behave as if overloaded: answer handshakes with a cookie reply first (needs the hook file)
//   STATUS          print the tunnel's own account of the other end (handshake time, bytes, endpoint)
//   QUIT
// It answers on standard output:
//   READY <udp port> <own public key, hex>
//   RX <hex>        an IP packet that came out of the tunnel
//   STATUS <key>=<value> ...
package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

var out sync.Mutex

func say(format string, args ...any) {
	out.Lock()
	defer out.Unlock()
	fmt.Printf(format+"\n", args...)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "wgpeer:", err)
		os.Exit(2)
	}
}

func main() {
	priv := flag.String("priv", "", "own private key, hex")
	peer := flag.String("peer", "", "the other end's public key, hex")
	psk := flag.String("psk", "", "pre-shared key, hex (none if empty)")
	listen := flag.Int("listen", 0, "UDP port to listen on (the caller picks a free one: wireguard-go does not report a port it was left to choose)")
	endpoint := flag.String("endpoint", "", "where the other end is, host:port (empty: wait for it to call)")
	allowed := flag.String("allowed", "10.78.0.2/32", "addresses the other end may send from and be sent to")
	keepalive := flag.Int("keepalive", 0, "persistent keepalive seconds")
	flag.Parse()

	p, err := hex.DecodeString(*priv)
	must(err)
	pub, err := curve25519.X25519(p, curve25519.Basepoint)
	must(err)

	t := tuntest.NewChannelTUN()
	dev := device.NewDevice(t.TUN(), conn.NewDefaultBind(), &device.Logger{
		Verbosef: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wg: "+f+"\n", a...) },
		Errorf:   func(f string, a ...any) { fmt.Fprintf(os.Stderr, "wg ERROR: "+f+"\n", a...) },
	})
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\nreplace_peers=true\npublic_key=%s\n", *priv, *listen, *peer)
	if *psk != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", *psk)
	}
	if *endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", *endpoint)
	}
	if *keepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", *keepalive)
	}
	fmt.Fprintf(&b, "allowed_ip=%s\n", *allowed)
	must(dev.IpcSet(b.String()))
	must(dev.Up())

	say("READY %d %s", *listen, hex.EncodeToString(pub))

	go func() {
		for pkt := range t.Inbound {                      // what the tunnel hands to the host
			say("RX %s", hex.EncodeToString(pkt))
		}
	}()

	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "SEND":
			pkt, err := hex.DecodeString(f[1])
			must(err)
			t.Outbound <- pkt                          // what the host hands to the tunnel
		case "LOAD":
			s, _ := strconv.Atoi(f[1])
			device.ForceUnderLoad(dev, time.Duration(s)*time.Second)
		case "STATUS":
			d, err := dev.IpcGet()
			must(err)
			var kv []string
			for _, l := range strings.Split(d, "\n") {
				for _, k := range []string{"last_handshake_time_sec", "rx_bytes", "tx_bytes", "endpoint"} {
					if strings.HasPrefix(l, k+"=") {
						kv = append(kv, l)
					}
				}
			}
			say("STATUS %s", strings.Join(kv, " "))
		case "QUIT":
			dev.Close()
			return
		}
	}
}
