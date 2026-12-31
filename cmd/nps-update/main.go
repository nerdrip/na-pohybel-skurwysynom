// nps-update is intentionally independent from the agent and its CLI.
package main

import (
	"fmt"
	"nps/internal/update"
	"os"
)

func main() {
	if len(os.Args) != 3 || os.Args[2] != "plesk" && os.Args[2] != "rules" {
		fmt.Fprintln(os.Stderr, "usage: nps-update {status|fetch|apply|recover} {plesk|rules}")
		os.Exit(2)
	}
	part := os.Args[2]
	result, e := update.Run(os.Args[1], part)
	if e != nil {
		fmt.Fprintln(os.Stderr, "NPS_UPDATE_FAILED component="+part)
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println(result)
}
