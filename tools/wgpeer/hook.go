package device

import "time"

// ForceUnderLoad makes the device act as if its handshake queue were nearly full for a while, which is when WireGuard answers a handshake with a cookie reply
// instead of a response (the WireGuard paper, section 5.3). Copied into wireguard-go's device/ directory by build.sh; used only by the tests.
func ForceUnderLoad(d *Device, dur time.Duration) {
	d.rate.underLoadUntil.Store(time.Now().Add(dur).UnixNano())
}
