// Command report turns the console log of a lab run into a JSON file, and
// prints the numbers of one or more runs side by side.
//
//	report parse -log console.log -out build/bench-lab/ubuntu2404-1cpu.json
//	report table [-md] run1.json run2.json
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: report parse|table [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	log := fs.String("log", "", "console log (parse)")
	out := fs.String("out", "", "result file (parse)")
	md := fs.Bool("md", false, "markdown output (table)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "parse":
		return parse(*log, *out)
	case "table":
		return table(fs.Args(), *md)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// parse finds the result line in the console log and writes it as indented JSON.
// When there is none it prints the log lines the runner left for diagnosis.
func parse(logPath, outPath string) error {
	if logPath == "" || outPath == "" {
		return errors.New("--log and --out are required")
	}
	f, err := os.Open(logPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var result []byte
	var diag []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if rest, ok := strings.CutPrefix(line, lab.Prefix+"RESULT all "); ok {
			result = []byte(rest)
		} else if strings.HasPrefix(line, lab.Prefix+"LOG ") || strings.Contains(line, "-failed ") {
			diag = append(diag, line)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if result == nil {
		fmt.Fprintln(os.Stderr, strings.Join(diag, "\n"))
		return errors.New("no result line in the console log")
	}
	var res lab.Result
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("result line: %w", err)
	}
	pretty, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(pretty, '\n'), 0o644)
}
