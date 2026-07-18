// Package parser handles validation and parsing of target IP addresses and port ranges.
package parser

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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

func ParsePorts(portStr string) ([]uint16, error) {
	seenPorts := make(map[uint16]bool)

	for chunk := range strings.SplitSeq(portStr, ",") {
		cleanChunk := strings.TrimSpace(chunk)

		if cleanChunk == "" {
			continue
		}

		foundPorts, err := parseChunk(cleanChunk)
		if err != nil {
			return nil, err
		}

		for _, port := range foundPorts {
			seenPorts[port] = true
		}
	}

	finalPorts := make([]uint16, 0, len(seenPorts))

	for port := range seenPorts {
		finalPorts = append(finalPorts, port)
	}

	slices.Sort(finalPorts)

	return finalPorts, nil
}

func parseChunk(chunk string) ([]uint16, error) {
	cleanChunk := strings.TrimSpace(chunk)

	if strings.Contains(chunk, "-") {
		return parseRange(chunk)
	}

	parsedVal, err := strconv.ParseUint(cleanChunk, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port format: %s", cleanChunk)
	}

	if parsedVal == 0 {
		return nil, errors.New("port 0 is reserved and invalid for scanning")
	}

	return []uint16{uint16(parsedVal)}, nil
}

func parseRange(chunk string) ([]uint16, error) {
	subParts := strings.Split(chunk, "-")

	if len(subParts) != 2 {
		return nil, fmt.Errorf("invalid range syntax (too many dashes): %s", chunk)
	}

	startStr := strings.TrimSpace(subParts[0])
	endStr := strings.TrimSpace(subParts[1])

	if startStr == "" || endStr == "" {
		return nil, fmt.Errorf("missing range boundary parametre: %s", chunk)
	}

	startPort, err1 := strconv.ParseUint(startStr, 10, 16)
	endPort, err2 := strconv.ParseUint(endStr, 10, 16)

	if err1 != nil || err2 != nil {
		return nil, errors.New("invalid port format")
	}

	if startPort > endPort {
		return nil, fmt.Errorf("inverted range: start port %d is greater than end port %d", startPort, endPort)
	}

	if startPort == 0 {
		return nil, errors.New("port 0 is reserved and invalid for scanning")
	}

	rangeSize := (endPort - startPort) + 1

	portsInRange := make([]uint16, 0, rangeSize)

	for i := startPort; i <= endPort; i++ {
		portsInRange = append(portsInRange, uint16(i))
	}

	return portsInRange, nil
}
