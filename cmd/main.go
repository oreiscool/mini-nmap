package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oreiscool/mini-nmap/internal/parser"
	"github.com/oreiscool/mini-nmap/internal/scanner"
)

type scanResult struct {
	port   uint16
	status scanner.PortStatus
}

func main() {
	inputReader := bufio.NewScanner(os.Stdin)

	var ipAddress netip.Addr
	var targetPorts []uint16

	const maxWorkers = 50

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

		fmt.Printf("\nScanning %s, port(s) %s (50 workers)\n", ipAddress, portStr)

		break
	}

	if err := inputReader.Err(); err != nil {
		fmt.Println("Input error: ", err)
	}

	startTime := time.Now()

	var openPorts []uint16
	var filteredPorts []uint16
	closedPorts := 0
	unknownPorts := 0

	portsChan := make(chan uint16)
	resultsChan := make(chan scanResult)

	var finalResult []scanResult

	var wg sync.WaitGroup

	for range maxWorkers {
		wg.Go(func() {
			for port := range portsChan {
				status, err := scanner.ScanPort(ipAddress, port)
				if err != nil {
					resultsChan <- scanResult{
						port:   port,
						status: scanner.Unknown,
					}
					continue
				}

				resultsChan <- scanResult{
					port: port, status: status,
				}
			}
		})
	}

	go func() {
		for _, port := range targetPorts {
			portsChan <- port
		}
		close(portsChan)
	}()

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	stopSpinner := make(chan struct{})
	go func() {
		spinner := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		frame := 0
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				fmt.Printf("\r%s Scanning...", spinner[frame%len(spinner)])
				frame++
			case <-stopSpinner:
				return
			}
		}
	}()

	for res := range resultsChan {
		finalResult = append(finalResult, res)
	}

	close(stopSpinner)
	fmt.Println()

	sort.Slice(finalResult, func(i, j int) bool {
		return finalResult[i].port < finalResult[j].port
	})

	for _, res := range finalResult {
		switch res.status {
		case scanner.Open:
			openPorts = append(openPorts, res.port)
		case scanner.Filtered:
			filteredPorts = append(filteredPorts, res.port)
		case scanner.Closed:
			closedPorts++
		case scanner.Unknown:
			unknownPorts++
		}
	}

	duration := time.Since(startTime)

	openStr := formatPorts(openPorts)
	filteredStr := formatPorts(filteredPorts)

	fmt.Println("\n---Scan Summary---")
	fmt.Printf("Open Ports:     %v\n", openStr)
	fmt.Printf("Filtered Ports: %v\n", filteredStr)
	fmt.Printf("Closed Ports:   %d port(s)\n", closedPorts)
	if unknownPorts > 0 {
		fmt.Printf("Unknown Ports: %d port(s)\n", unknownPorts)
	}

	fmt.Printf("\nScan completed in: %v\n", duration)
}

func formatPorts(ports []uint16) string {
	if len(ports) == 0 {
		return "None"
	}

	var strPorts []string
	for _, p := range ports {
		strPorts = append(strPorts, strconv.Itoa(int(p)))
	}

	return strings.Join(strPorts, ", ")
}
