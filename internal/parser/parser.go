// Package parser handles validation and parsing of target IP addresses and port ranges
package parser

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

func resolveHostname(host string) (netip.Addr, error) {
	timeout := 3 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	resolvedIPs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("failed to resolve hostname: %w", err)
	}

	if len(resolvedIPs) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP addresses found for host: %s", host)
	}

	addr, ok := netip.AddrFromSlice(resolvedIPs[0])
	if !ok {
		return netip.Addr{}, errors.New("failed to process resolved IP bytes")
	}

	return addr, nil
}

func ParseIP(ipAddr string) (netip.Addr, error) {
	parsedVal, err := netip.ParseAddr(ipAddr)
	if err != nil {
		resolvedVal, lookupErr := resolveHostname(ipAddr)
		if lookupErr != nil {
			return netip.Addr{}, lookupErr
		}

		parsedVal = resolvedVal
	}

	if !parsedVal.Is4() {
		return netip.Addr{}, errors.New("not a valid IPv4 Address")
	}

	return parsedVal, nil
}

func ParsePort(portStr string) (uint16, error) {
	parsedVal, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0, err
	}

	return uint16(parsedVal), nil
}
