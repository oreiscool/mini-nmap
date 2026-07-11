// Package parser handles validation and parsing of target IP addresses and port ranges
package parser

import (
	"errors"
	"net/netip"
	"strconv"
)

func ParseIP(ipAddr string) (netip.Addr, error) {
	parsedVal, err := netip.ParseAddr(ipAddr)
	if err != nil {
		return netip.Addr{}, err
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
