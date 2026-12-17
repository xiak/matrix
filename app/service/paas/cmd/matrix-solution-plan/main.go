// matrix-solution-plan evaluates one synthetic solution without a live account.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
)

func main() {
	var d domain.Design
	if contractjson.DecodeObject(os.Stdin, 1<<20, &d) != nil {
		fmt.Fprintln(os.Stderr, "invalid design JSON")
		os.Exit(2)
	}
	p, err := domain.Evaluate(d)
	if err != nil {
		if c, ok := err.(domain.Cycle); ok {
			_ = json.NewEncoder(os.Stderr).Encode(c)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(2)
	}
	if json.NewEncoder(os.Stdout).Encode(p) != nil {
		os.Exit(1)
	}
}
