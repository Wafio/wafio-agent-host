package lab

import (
	"bytes"
	"strings"
	"testing"
)

func TestSummarize(t *testing.T) {
	var spans []int64
	for i := int64(1); i <= 100; i++ {
		spans = append(spans, i*1000)
	}
	l := Summarize(spans, 2)
	if l.N != 100 || l.Failed != 2 || l.P50Us != 50 || l.P99Us != 99 || l.MaxUs != 100 {
		t.Fatalf("unexpected summary: %+v", l)
	}
	if got := Summarize(nil, 3); got.N != 0 || got.Failed != 3 || got.P50Us != 0 {
		t.Fatalf("empty series: %+v", got)
	}
}

func TestEmitLine(t *testing.T) {
	var b bytes.Buffer
	if err := Emit(&b, Phase, "startup", Startup{AttachMs: 12.5}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "LAB-PHASE startup {") || !strings.HasSuffix(b.String(), "}\n") {
		t.Fatalf("unexpected line %q", b.String())
	}
}
