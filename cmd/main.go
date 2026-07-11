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
	var portNo uint16

	fmt.Print("Input IP Address: ")
	if inputReader.Scan() {
		ipAddr := inputReader.Text()

		parsedIP, err := parser.ParseIP(ipAddr)
		if err != nil {
			fmt.Println("Error parsing IP: ", err)
			return
		}

		ipAddress = parsedIP
	}

	fmt.Print("Input Port: ")
	if inputReader.Scan() {
		portStr := inputReader.Text()

		parsedPort, err := parser.ParsePort(portStr)
		if err != nil {
			fmt.Println("Error parsing Port: ", err)
			return
		}

		portNo = parsedPort
	}

	fmt.Printf("IPAddress and Port is: %s:%d\n", ipAddress, portNo)

	fmt.Println("\nScanning...")
	startTime := time.Now()

	status, err := scanner.ScanPort(ipAddress, portNo)
	if err != nil {
		fmt.Println("An unknown error occured: ", err)
		return
	}

	duration := time.Since(startTime)

	switch status {
	case scanner.Open:
		fmt.Printf("Result: Port %d is Open!\n", portNo)
	case scanner.Closed:
		fmt.Printf("Result: Port %d is Closed!\n", portNo)
	case scanner.Filtered:
		fmt.Printf("Result: Port %d is Filtered!\n", portNo)
	}

	fmt.Printf("\nScan completed in: %v\n", duration)
}
