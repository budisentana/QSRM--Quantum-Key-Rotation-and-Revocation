// Command qsrmbench runs one QSRM experiment (docs/protocol.md, Section 11).
// Use scripts/run.sh, which adds the measurement gates and the metadata.
package main

import (
	"flag"
	"log"
	"os"

	"github.com/budisentana/qsrm/experiments/lab"
	"github.com/budisentana/qsrm/experiments/qsrm1"
	"github.com/budisentana/qsrm/experiments/qsrm2"
	"github.com/budisentana/qsrm/experiments/qsrm3"
	"github.com/budisentana/qsrm/experiments/qsrm4"
	"github.com/budisentana/qsrm/experiments/qsrm5"
	"github.com/budisentana/qsrm/experiments/qsrm6"
	"github.com/budisentana/qsrm/experiments/qsrm7"
)

func main() {
	exp := flag.String("exp", "", "experiment: qsrm1 ... qsrm7, qsrm2b")
	out := flag.String("out", "", "result directory")
	reps := flag.Int("reps", 30, "repetitions per configuration")
	quick := flag.Bool("quick", false, "small grid, to test the harness")
	flag.StringVar(&lab.BinDir, "bin", "bin", "directory with qsrm-cp and the QTIM binaries")
	flag.Parse()
	run := map[string]func(*lab.Out, int, bool){
		"qsrm1":  qsrm1.Run,
		"qsrm2":  qsrm2.Run,
		"qsrm2b": qsrm2.RunPreissued,
		"qsrm3":  qsrm3.Run,
		"qsrm4":  qsrm4.Run,
		"qsrm5":  qsrm5.Run,
		"qsrm6":  qsrm6.Run,
		"qsrm7":  qsrm7.Run,
	}[*exp]
	if run == nil || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	run(lab.NewOut(*out), *reps, *quick)
	log.Print("done")
}
