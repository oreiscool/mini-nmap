package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/oreiscool/mini-nmap/internal/parser"
	"github.com/oreiscool/mini-nmap/internal/scanner"
)

func main() {
	inputReader := bufio.NewScanner(os.Stdin)

	var ipAddress netip.Addr
	var targetPorts []uint16

	for {
		fmt.Print("Input IP Address/Hostname: ")
		if !inputReader.Scan() {
			fmt.Println("\nExiting...")
			return
		}

		ipAddr := inputReader.Text()
		parsedIP, err := parser.ParseIP(ipAddr)
		if err != nil {
			fmt.Println("Error parsing IP: ", err)
			continue
		}

		ipAddress = parsedIP
		break
	}

	for {
		fmt.Print("Input Port(s): ")
		if !inputReader.Scan() {
			fmt.Println("\nExiting...")
			return
		}

		portStr := inputReader.Text()
		parsedPorts, err := parser.ParsePorts(portStr)
		if err != nil {
			fmt.Println("Error parsing Port(s): ", err)
			continue
		}

		targetPorts = parsedPorts

		fmt.Printf("IPAddress: %s | Port(s): %v\n", ipAddress, portStr)

		break
	}

	if err := inputReader.Err(); err != nil {
		fmt.Println("Input error: ", err)
	}

	fmt.Println("\nScanning...")
	startTime := time.Now()

	var openPorts []uint16
	var filteredPorts []uint16
	closedPorts := 0

	for _, port := range targetPorts {
		status, err := scanner.ScanPort(ipAddress, port)
		if err != nil {
			fmt.Println("An unknow error occured: ", err)
			continue
		}

		switch status {
		case scanner.Open:
			openPorts = append(openPorts, port)
			fmt.Printf("Result: Port %d is Open!\n", port)
		case scanner.Filtered:
			filteredPorts = append(filteredPorts, port)
			fmt.Printf("Result: Port %d is Filtered!\n", port)
		case scanner.Closed:
			closedPorts++
		}
	}

	duration := time.Since(startTime)

	fmt.Println("\n---Scan Summary---")
	fmt.Printf("Open Ports:     %v\n", openPorts)
	fmt.Printf("Filtered Ports: %v\n", filteredPorts)
	fmt.Printf("Closed Ports:   %d\n", closedPorts)

	fmt.Printf("\nScan completed in: %v\n", duration)
}
