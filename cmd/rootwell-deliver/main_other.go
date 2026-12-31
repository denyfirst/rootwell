//go:build !linux

// Command rootwell-deliver runs on Linux alone, on the server Rootwell runs on.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "rootwell-deliver runs on the Linux server Rootwell runs on")
	os.Exit(1)
}
