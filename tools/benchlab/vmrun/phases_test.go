package main

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

func load(rate, achieved float64, shed, dropped uint64) lab.Load {
	return lab.Load{Rate: rate, Achieved: achieved, Shed: shed, KernelDropped: dropped}
}

func TestRecordStepKeepsShedRateOfARateThatAlsoLoses(t *testing.T) {
	st := lab.Step{Ended: "limit"}
	if recordStep(&st, load(8000, 8000, 0, 0)) {
		t.Fatal("a clean rate ended the run")
	}
	if !recordStep(&st, load(12000, 12000, 700, 13000)) {
		t.Fatal("a rate with loss did not end the run")
	}
	if st.ShedRate != 12000 || st.LossRate != 12000 || st.Ended != "loss" || len(st.Points) != 2 {
		t.Fatalf("step %+v", st)
	}
}

func TestRecordStepKeepsShedRateOfARateTheGeneratorMissed(t *testing.T) {
	st := lab.Step{Ended: "limit"}
	if !recordStep(&st, load(16000, 12000, 50, 0)) {
		t.Fatal("a generator-bound rate did not end the run")
	}
	if st.ShedRate != 16000 || st.LossRate != 0 || st.Ended != "generator" {
		t.Fatalf("step %+v", st)
	}
}

func TestRecordStepShedAloneDoesNotEndTheRun(t *testing.T) {
	st := lab.Step{Ended: "limit"}
	if recordStep(&st, load(9000, 9000, 40, 0)) || st.ShedRate != 9000 {
		t.Fatalf("step %+v", st)
	}
	recordStep(&st, load(10000, 10000, 80, 0))
	if st.ShedRate != 9000 {
		t.Fatalf("the first shed rate was overwritten: %+v", st)
	}
}
