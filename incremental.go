package main

// Incremental OSV sync using <ECOSYSTEM>/modified_id.csv.
//
// Row format (newest first, no header):
//   2026-10-09T17:28:11.349025021Z,CGA-6f8r-jj9x-cgxr
//
// Normal runs read this small CSV and fetch only the changed <ECOSYSTEM>/<ID>.json
// records, instead of downloading the full all.zip (~1 GB for Chainguard).
// all.zip is still used for the first load (no high-water mark) or when the
// backlog is larger than OSV_INCREMENTAL_MAX.
//
// Both paths process records oldest-first, checkpoint the high-water mark
// every checkpointEvery records or checkpointInterval, and stop on a time budget
// (OSV_ECO_BUDGET / OSV_RUN_BUDGET), so the next run resumes where this one
// stopped instead of restarting the ecosystem from zero.

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ortelius/ortelius/v12/util"
)

const (
	osvObjectURL    = "https://www.googleapis.com/download/storage/v1/b/osv-vulnerabilities/o/%s?alt=media"
	checkpointEvery = 100
	// Also checkpoint on time, for records that are slow to ingest.
	checkpointInterval = 30 * time.Second
)

// If more records than this changed, one zip download is cheaper than N fetches.
var incrementalMax = envInt("OSV_INCREMENTAL_MAX", 2000)

// Time budgets so a run exits cleanly before activeDeadlineSeconds (780s in the
// chart) and one huge ecosystem (e.g. Chainguard) cannot starve the others.
// Keep OSV_RUN_BUDGET comfortably below the Job deadline so lifecycle tracking
// still has time to run after the ecosystem loop.
var (
	ecoBudget = envDuration("OSV_ECO_BUDGET", 5*time.Minute)
	runBudget = envDuration("OSV_RUN_BUDGET", 9*time.Minute)
	runStart  = time.Now()
)

func runBudgetExceeded() bool { return time.Since(runStart) > runBudget }

type changedRec struct {
	id string
	ts time.Time
}

// osvObject builds the media URL for an object under an ecosystem folder.
// PathEscape turns the "/" into %2F and handles names with spaces
// (e.g. "Azure Linux").
func osvObject(platform, name string) string {
	return fmt.Sprintf(osvObjectURL, url.PathEscape(platform+"/"+name))
}

// fetchChanged returns records modified after `since`, oldest first.
// The whole file is scanned rather than stopping at the first old row, so we
// don't depend on the CSV's sort order.
func fetchChanged(client *http.Client, platform string, since time.Time) ([]changedRec, error) {
	body, err := httpGetWithRetry(client, osvObject(platform, "modified_id.csv"), platform+" modified_id.csv")
	if err != nil {
		return nil, err
	}

	var out []changedRec
	for _, line := range strings.Split(string(body), "\n") {
		ts, id, ok := strings.Cut(strings.TrimSpace(line), ",")
		if !ok || id == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if t.After(since) {
			out = append(out, changedRec{id: id, ts: t})
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ts.Before(out[j].ts) })
	return out, nil
}

// processIncremental returns (cveCount, handled). handled=false means the
// caller should fall back to the all.zip path.
func processIncremental(client *http.Client, platform string, lastRun time.Time) (int, bool) {
	start := time.Now()

	changed, err := fetchChanged(client, platform, lastRun)
	if err != nil {
		logger.Sugar().Warnf("Ecosystem: %s | modified_id.csv unavailable, falling back to all.zip: %v", platform, err)
		return 0, false
	}

	if len(changed) == 0 {
		logger.Sugar().Infof("Ecosystem: %s | No new CVEs found | incremental total=%s",
			platform, time.Since(start).Round(time.Millisecond))
		return 0, true
	}

	if len(changed) > incrementalMax {
		logger.Sugar().Warnf("Ecosystem: %s | %d changed records exceeds OSV_INCREMENTAL_MAX=%d, falling back to all.zip",
			platform, len(changed), incrementalMax)
		return 0, false
	}

	logger.Sugar().Infof("Ecosystem: %s | incremental: %d changed records since %s",
		platform, len(changed), lastRun.Format(time.RFC3339Nano))

	cveCount := processRecords(platform, changed, start, func(rec changedRec) (map[string]interface{}, error) {
		raw, err := httpGetWithRetry(client, osvObject(platform, rec.id+".json"), rec.id)
		if err != nil {
			return nil, err
		}

		var content map[string]interface{}
		if err := json.Unmarshal(raw, &content); err != nil {
			logger.Sugar().Warnf("Ecosystem: %s | %s: bad JSON, skipping: %v", platform, rec.id, err)
			return nil, nil
		}
		return content, nil
	})
	return cveCount, true
}

// processZip ingests the records in an all.zip that are newer than lastRun.
// Zip entries are in no useful order, so they are sorted by modification time
// first; that makes every checkpoint a safe place to resume from.
func processZip(platform string, files []*zip.File, lastRun time.Time) int {
	byName := make(map[string]*zip.File, len(files))
	var changed []changedRec

	for _, f := range files {
		if f.FileInfo().IsDir() || strings.Contains(f.Name, "/") {
			continue
		}

		var header struct {
			Modified string `json:"modified"`
		}
		if err := decodeZipFile(f, &header); err != nil {
			logger.Sugar().Warnf("Ecosystem: %s | %s: unreadable, skipping: %v", platform, f.Name, err)
			continue
		}

		// A record with no usable timestamp keeps the zero time: it is always
		// processed and never moves the high-water mark.
		ts, err := time.Parse(time.RFC3339Nano, header.Modified)
		if err == nil && !ts.After(lastRun) {
			continue
		}

		byName[f.Name] = f
		changed = append(changed, changedRec{id: f.Name, ts: ts})
	}

	sort.Slice(changed, func(i, j int) bool { return changed[i].ts.Before(changed[j].ts) })

	return processRecords(platform, changed, time.Now(), func(rec changedRec) (map[string]interface{}, error) {
		var content map[string]interface{}
		if err := decodeZipFile(byName[rec.id], &content); err != nil {
			logger.Sugar().Warnf("Ecosystem: %s | %s: bad JSON, skipping: %v", platform, rec.id, err)
			return nil, nil
		}
		return content, nil
	})
}

func decodeZipFile(f *zip.File, v interface{}) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	return json.NewDecoder(rc).Decode(v)
}

// processRecords ingests records that are sorted oldest first, saving the
// high-water mark as it goes and stopping when the time budget runs out.
// load returns nil content for a record to skip, and an error to stop the run.
func processRecords(platform string, changed []changedRec, start time.Time,
	load func(changedRec) (map[string]interface{}, error)) int {

	cveCount := 0
	var mark time.Time // everything up to here has been handled
	var lastSaved time.Time
	savedAt := time.Now()

	save := func() {
		savedAt = time.Now()
		if !mark.After(lastSaved) {
			return
		}
		refreshStaleStats()
		if err := util.SaveLastRun(dbconn, platform, mark); err != nil {
			logger.Sugar().Errorf("Ecosystem: %s | failed to save high water mark: %v", platform, err)
			return
		}
		lastSaved = mark
	}

	done := 0
	for i, rec := range changed {
		if time.Since(start) > ecoBudget || runBudgetExceeded() {
			logger.Sugar().Infof("Ecosystem: %s | time budget reached at %d/%d, will resume next run",
				platform, i, len(changed))
			break
		}

		content, err := load(rec)
		if err != nil {
			// Stop here: the mark stays at the last good record, so the next
			// tick retries from this one instead of skipping it.
			logger.Sugar().Errorf("Ecosystem: %s | fetch %s failed, stopping this run: %v", platform, rec.id, err)
			break
		}
		if content != nil && ingestRecord(content) {
			cveCount++
		}
		done++

		// Records sharing a timestamp must all be handled before the mark
		// reaches it, or a resume would skip the rest of them.
		if i+1 == len(changed) || changed[i+1].ts.After(rec.ts) {
			mark = rec.ts
		}

		if done%checkpointEvery == 0 || time.Since(savedAt) > checkpointInterval {
			save()
			logger.Sugar().Infof("Ecosystem: %s | progress %d/%d (CVEs updated: %d) elapsed=%s",
				platform, done, len(changed), cveCount, time.Since(start).Round(time.Second))
		}
	}

	save()
	logger.Sugar().Infof("Ecosystem: %s | done %d/%d | New CVEs: %d | total=%s",
		platform, done, len(changed), cveCount, time.Since(start).Round(time.Millisecond))
	return cveCount
}

// ingestRecord is the per-record work shared by the zip and incremental paths.
func ingestRecord(content map[string]interface{}) bool {
	util.AddCVSSScoresToContent(content)

	wasUpdated, _ := newVuln(content)
	if !wasUpdated {
		return false
	}

	if cveKey, ok := content["_key"].(string); ok {
		if err := updateReleaseEdgesForCVE(context.Background(), cveKey); err != nil {
			logger.Sugar().Errorf("Failed to update release edges for CVE %s: %v", cveKey, err)
		}
	}
	return true
}
