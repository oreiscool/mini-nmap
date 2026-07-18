// Package scanner provides tools for probing network ports and determining their status.
package scanner

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

type PortStatus int

const (
	Open PortStatus = iota
	Closed
	Filtered
	Unknown
)

func ScanPort(ipAddress netip.Addr, portNo uint16) (PortStatus, error) {
	target := net.JoinHostPort(ipAddress.String(), strconv.Itoa(int(portNo)))
	timeout := 2 * time.Second

	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		var netErr net.Error

		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			return Closed, nil
		case errors.As(err, &netErr) && netErr.Timeout():
			return Filtered, nil
		default:
			return Unknown, err
		}

	}

	defer func() {
		_ = conn.Close()
	}()

	return Open, nil
}
