package cluster

import (
	"errors"
	"net"
	"time"

	"github.com/beevik/ntp"
)

// Only the NTP adapter deals with wire validation and the server-minus-client
// offset convention. The peer and bound source are supplied by the directory.
func readClock(local, address string) (sample, string) {
	res, err := ntp.QueryWithOptions(address, ntp.QueryOptions{Version: 4, LocalAddress: local, Timeout: time.Second})
	if err != nil {
		var transport *net.OpError
		if errors.As(err, &transport) {
			return sample{}, "reference_unavailable"
		}
		return sample{}, "reference_invalid"
	}
	if res.Version != 4 || res.Validate() != nil || res.ReferenceTime.IsZero() || res.Time.Sub(res.ReferenceTime) > time.Hour ||
		res.RTT < 0 || res.RootDistance < 0 || res.ClockOffset.Abs() > 24*time.Hour {
		return sample{}, "reference_invalid"
	}
	return sample{-res.ClockOffset, res.RTT, res.RootDistance, res.Stratum}, ""
}
