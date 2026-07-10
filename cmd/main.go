package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"

	"github.com/oreiscool/mini-nmap/internal/parser"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)

	var ipAddress netip.Addr
	var portNo uint16

	if scanner.Scan() {
		ipAddr := scanner.Text()

		parsedIP, err := parser.ParseIP(ipAddr)
		if err != nil {
			fmt.Println("Error parsing IP: ", err)
			return
		}

		ipAddress = parsedIP
	}

	if scanner.Scan() {
		portStr := scanner.Text()

		parsedPort, err := parser.ParsePort(portStr)
		if err != nil {
			fmt.Println("Error parsing Port: ", err)
			return
		}

		portNo = uint16(parsedPort)
	}

	fmt.Printf("IPAddress and Port is: %s:%d\n", ipAddress, portNo)
}
