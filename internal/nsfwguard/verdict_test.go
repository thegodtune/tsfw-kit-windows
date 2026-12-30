package nsfwguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerdict(t *testing.T) {
	parse := func(s string) Verdict {
		var v Verdict
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		json                  string
		nsfw, confirmed, real bool
	}{
		{`{"nsfw": false, "stage": "screen", "frames": 12, "explicit": 0}`, false, false, true},
		{`{"nsfw": true, "stage": "careful", "confirmed": true}`, true, true, true},
		{`{"nsfw": true, "stage": "careful", "confirmed": false, "confirm": {"reason": "too short to confirm"}}`, true, false, true},
		// written before "confirmed" was recorded: judged by its evidence
		{`{"nsfw": true, "stage": "careful", "confirm": {"frames": 48, "ratio": 0.5}}`, true, true, true},
		{`{"nsfw": true, "stage": "careful", "confirm": {"frames": 30, "ratio": 0.5}}`, true, false, true},
		{`{"nsfw": true, "stage": "careful", "confirm": {"frames": 48, "ratio": 0.2}}`, true, false, true},
		{`{"nsfw": false, "stage": "probe", "reason": "no video stream"}`, false, false, false},
		{`{"nsfw": false, "error": true, "stage": "decode"}`, false, false, false},
	} {
		v := parse(c.json)
		if v.NSFW() != c.nsfw || v.Confirmed() != c.confirmed || v.Real() != c.real {
			t.Errorf("%s: nsfw %v confirmed %v real %v", c.json, v.NSFW(), v.Confirmed(), v.Real())
		}
	}
}

func TestCache(t *testing.T) {
	p := filepath.Join(t.TempDir(), "verdicts.json")
	if c, _ := LoadCache(p); len(c) != 0 {
		t.Fatal("missing file should be an empty cache")
	}
	in := map[string]Verdict{
		"a": {"nsfw": false, "stage": "screen"},
		"b": {"nsfw": true, "stage": "careful", "confirmed": true},
		"c": {"nsfw": false, "stage": "probe"},
		"d": {"nsfw": false, "error": true},
	}
	if err := SaveCache(p, in); err != nil {
		t.Fatal(err)
	}
	out, stale := LoadCache(p)
	if len(out) != 2 || stale != 2 || !out["b"].Confirmed() || out["a"].NSFW() {
		t.Fatalf("got %v (stale %d)", out, stale)
	}
	if err := os.WriteFile(p, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, _ := LoadCache(p); len(c) != 0 {
		t.Fatal("broken file should be an empty cache")
	}
}
