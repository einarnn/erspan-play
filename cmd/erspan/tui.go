package main

import (
	"fmt"
	"io"
)

// runTUI is replaced in plan step 9.
func runTUI(args []string, stderr io.Writer) int {
	fmt.Fprintln(stderr, "TUI not implemented yet; use 'erspan send' or 'erspan recv'")
	return 1
}
