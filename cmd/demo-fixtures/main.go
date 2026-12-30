// demo-fixtures creates fresh synthetic metadata, not real provider resources.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/credgraph/credgraph/examples/demo"
)

func main() {
	dest := flag.String("out", "", "new directory for synthetic fixtures (must not exist)")
	flag.Parse()
	if *dest == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: demo-fixtures --out NEW_DIRECTORY")
		os.Exit(2)
	}
	if e := demo.Materialize(*dest, time.Now().UTC()); e != nil {
		fmt.Fprintln(os.Stderr, "could not create isolated demo fixtures; use a new directory with an existing parent")
		os.Exit(2)
	}
	fmt.Println("Synthetic organization created; no provider APIs were called.")
}
