package nsfwguard

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
)

// Verdict: the classifier's answer about one file, with its evidence, plus
// what nsfw-guard did ("action") and where the file was ("path"). Kept as
// the classifier wrote it, so the log shows all of it.
type Verdict map[string]any

func (v Verdict) bool(k string) bool { b, _ := v[k].(bool); return b }

func (v Verdict) num(k string) float64 {
	f, _ := v[k].(float64)
	return f
}

// NSFW: the classifier flagged the file.
func (v Verdict) NSFW() bool { return v.bool("nsfw") }

// Confirm thresholds: the classifier's (classifier.py), for verdicts
// written before "confirmed" was recorded.
const (
	confirmFrames   = 48
	confirmMinRatio = 0.30
)

// Confirmed: the stricter test passed, so the file is deleted on sight.
func (v Verdict) Confirmed() bool {
	if v.bool("confirmed") {
		return true
	}
	c, _ := v["confirm"].(map[string]any)
	ratio, _ := c["ratio"].(float64)
	frames, _ := c["frames"].(float64)
	return ratio >= confirmMinRatio && frames >= confirmFrames*0.9
}

// Real: a verdict, not a failed check. "No video stream" and failed checks
// aren't kept across restarts: they're checked again.
func (v Verdict) Real() bool {
	return v["stage"] != "probe" && !v.bool("error")
}

// LoadCache reads the verdicts, dropping those that aren't real. A missing
// or broken file is an empty cache.
func LoadCache(path string) (map[string]Verdict, int) {
	cache := map[string]Verdict{}
	b, err := os.ReadFile(path)
	if err != nil {
		return cache, 0
	}
	if json.Unmarshal(b, &cache) != nil {
		return map[string]Verdict{}, 0
	}
	stale := 0
	for k, v := range cache {
		if v == nil || !v.Real() {
			delete(cache, k)
			stale++
		}
	}
	return cache, stale
}

// SaveCache writes the verdicts atomically.
func SaveCache(path string, cache map[string]Verdict) error {
	b, err := json.Marshal(cache)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
