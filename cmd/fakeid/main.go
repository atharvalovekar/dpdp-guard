// Command fakeid prints one made-up identifier of the asked type, for tests and demos.
// Values come from a fixed-seed generator and belong to no one.
package main

import (
	"fmt"
	"os"

	"github.com/atharvalovekar/dpdp-guard/synth"
)

func main() {
	g := synth.New(2027)
	kind := "aadhaar"
	if len(os.Args) > 1 {
		kind = os.Args[1]
	}
	switch kind {
	case "aadhaar":
		fmt.Print(g.Aadhaar())
	case "pan":
		fmt.Print(g.PAN())
	case "gstin":
		fmt.Print(g.GSTIN())
	case "upi":
		fmt.Print(g.UPI())
	case "card":
		fmt.Print(g.Card())
	default:
		fmt.Fprintln(os.Stderr, "kinds: aadhaar pan gstin upi card")
		os.Exit(2)
	}
}
