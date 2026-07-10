package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strconv"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)

	var ipAddress string
	var portNo uint16

	if scanner.Scan() {
		ipAddr := scanner.Text()

		parsedVal, err := netip.ParseAddr(ipAddr)
		if err != nil {
			fmt.Println("Error: ", err)
			return
		}

		if !parsedVal.Is4() {
			fmt.Println("Error: IPAddress should be IPv4")
			return
		}

		ipAddress = ipAddr
	}

	if scanner.Scan() {
		portStr := scanner.Text()

		parsedVal, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			fmt.Println("Error: ", err)
			return
		}
		portNo = uint16(parsedVal)
	}

	fmt.Printf("IPAddress and Port is: %s:%d\n", ipAddress, portNo)
}
