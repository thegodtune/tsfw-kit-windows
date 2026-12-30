// egress-guard: the kit's Windows Filtering Platform rules (see
// internal/egress).
//
//	egress-guard apply    write (or replace) the rules
//	egress-guard status   are they all there?
//	egress-guard remove   delete them (an authorized uninstall)
package main

import (
	"fmt"
	"os"

	"github.com/thegodtune/tsfw-kit-windows/internal/egress"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: egress-guard apply | status | remove")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "apply":
		n, err := egress.Apply(egress.MachineDoHList(), egress.MachineAllowDNS())
		if err != nil {
			fmt.Fprintln(os.Stderr, "egress-guard:", err)
			os.Exit(1)
		}
		fmt.Printf("%d rules in place\n", n)
	case "status":
		have, err := egress.Count()
		if err != nil {
			fmt.Fprintln(os.Stderr, "egress-guard:", err)
			os.Exit(1)
		}
		want := egress.Expected(egress.MachineDoHList(), egress.MachineAllowDNS())
		fmt.Printf("%d of %d rules in place\n", have, want)
		if have != want {
			os.Exit(1)
		}
	case "remove":
		if err := egress.Remove(); err != nil {
			fmt.Fprintln(os.Stderr, "egress-guard:", err)
			os.Exit(1)
		}
		fmt.Println("rules removed")
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}
