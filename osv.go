package main

// Loads only the CVEs of packages an SBOM references, using the OSV.dev API:
//   POST /v1/querybatch  -> IDs and modification dates per purl
//   GET  /v1/vulns/{id}  -> the full record, fetched only when new or changed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/util"
)

const (
	osvAPI    = "https://api.osv.dev/v1"
	batchSize = 1000 // querybatch limit
	// Refresh release stats every this many ingested records.
	refreshEvery = 1000
)

// Time budget so a run exits cleanly before activeDeadlineSeconds (780s in the
// chart) and lifecycle tracking still has time to run. Records already stored
// are skipped, so the next run resumes where this one stopped.
var (
	runBudget = envDuration("OSV_RUN_BUDGET", 9*time.Minute)
	runStart  = time.Now()
)

type osvQuery struct {
	Package struct {
		Purl string `json:"purl"`
	} `json:"package"`
	PageToken string `json:"page_token,omitempty"`
}

type osvResult struct {
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// queryPurl strips the version, qualifiers and subpath from a purl, keeping its
// case. OSV then returns every advisory of the package; versions are matched
// locally.
func queryPurl(purl string) string {
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		purl = purl[:i]
	}
	if i := strings.LastIndex(purl, "@"); i > strings.LastIndex(purl, "/") {
		purl = purl[:i]
	}
	return purl
}

// referencedPurls returns the distinct packages referenced by any SBOM.
func referencedPurls(ctx context.Context) ([]string, error) {
	cursor, err := dbconn.Database.Query(ctx, `
		FOR s IN sbom2purl
			FILTER s.full_purl != null AND s.full_purl != ""
			RETURN DISTINCT s.full_purl
	`, nil)
	if err != nil {
		return nil, err
	}
	defer cursor.Close()

	purls := map[string]bool{}
	for cursor.HasMore() {
		var full string
		if _, err := cursor.ReadDocument(ctx, &full); err != nil {
			return nil, err
		}
		purls[queryPurl(full)] = true
	}
	return slices.Sorted(maps.Keys(purls)), nil
}

// queryBatch adds the advisories of the queried purls to found (ID -> modified),
// following pagination. A purl OSV rejects fails its whole batch with HTTP 400,
// so such a batch is split until the bad purl is isolated and skipped.
func queryBatch(client *http.Client, queries []osvQuery, found map[string]string) error {
	for len(queries) > 0 {
		payload, err := json.Marshal(map[string]interface{}{"queries": queries})
		if err != nil {
			return err
		}

		body, err := httpDoWithRetry(client, http.MethodPost, osvAPI+"/querybatch", payload, "querybatch")
		var status httpStatusError
		if errors.As(err, &status) && status == http.StatusBadRequest {
			if len(queries) == 1 {
				logger.Sugar().Warnf("OSV rejected purl %q, skipping", queries[0].Package.Purl)
				return nil
			}
			half := len(queries) / 2
			if err := queryBatch(client, queries[:half], found); err != nil {
				return err
			}
			return queryBatch(client, queries[half:], found)
		}
		if err != nil {
			return err
		}

		var resp struct {
			Results []osvResult `json:"results"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return fmt.Errorf("querybatch: %w", err)
		}
		if len(resp.Results) != len(queries) {
			return fmt.Errorf("querybatch: got %d results for %d queries", len(resp.Results), len(queries))
		}

		var next []osvQuery
		for i, result := range resp.Results {
			for _, v := range result.Vulns {
				found[v.ID] = v.Modified
			}
			if result.NextPageToken != "" {
				q := queries[i]
				q.PageToken = result.NextPageToken
				next = append(next, q)
			}
		}
		queries = next
	}
	return nil
}

// changedIDs returns the IDs that are not stored with the same modification date.
func changedIDs(ctx context.Context, found map[string]string) ([]string, error) {
	keys := make([]string, 0, len(found))
	for id := range found {
		keys = append(keys, util.SanitizeKey(id))
	}

	cursor, err := dbconn.Database.Query(ctx, `
		FOR v IN cve
			FILTER v._key IN @keys
			RETURN { id: v.id, modified: v.modified }
	`, &arangodb.QueryOptions{BindVars: map[string]interface{}{"keys": keys}})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()

	stored := map[string]string{}
	for cursor.HasMore() {
		var row struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		}
		if _, err := cursor.ReadDocument(ctx, &row); err != nil {
			return nil, err
		}
		stored[row.ID] = row.Modified
	}

	var changed []string
	for _, id := range slices.Sorted(maps.Keys(found)) {
		if mod, ok := stored[id]; !ok || !sameModified(mod, found[id]) {
			changed = append(changed, id)
		}
	}
	return changed, nil
}

// sameModified compares modification dates to the microsecond: querybatch
// truncates them to that, while full records can carry nanoseconds.
func sameModified(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	if errA != nil || errB != nil {
		return a == b
	}
	return ta.Truncate(time.Microsecond).Equal(tb.Truncate(time.Microsecond))
}

// loadReferencedCVEs returns the number of CVEs added or updated.
func loadReferencedCVEs(client *http.Client) (int, error) {
	ctx := context.Background()

	purls, err := referencedPurls(ctx)
	if err != nil {
		return 0, fmt.Errorf("listing SBOM purls: %w", err)
	}

	found := map[string]string{}
	for chunk := range slices.Chunk(purls, batchSize) {
		queries := make([]osvQuery, len(chunk))
		for i, purl := range chunk {
			queries[i].Package.Purl = purl
		}
		// Keep what other batches returned; the next run retries this one.
		if err := queryBatch(client, queries, found); err != nil {
			logger.Sugar().Errorf("Failed to query %d purls: %v", len(chunk), err)
		}
	}

	changed, err := changedIDs(ctx, found)
	if err != nil {
		return 0, fmt.Errorf("comparing stored CVEs: %w", err)
	}
	logger.Sugar().Infof("SBOM purls: %d | CVEs referenced: %d | to fetch: %d", len(purls), len(found), len(changed))

	count := 0
	for i, id := range changed {
		if time.Since(runStart) > runBudget {
			logger.Sugar().Infof("Time budget reached at %d/%d, will resume next run", i, len(changed))
			break
		}

		raw, err := httpDoWithRetry(client, http.MethodGet, osvAPI+"/vulns/"+url.PathEscape(id), nil, id)
		var status httpStatusError
		if errors.As(err, &status) {
			logger.Sugar().Warnf("Skipping CVE: %v", err)
			continue
		}
		if err != nil {
			logger.Sugar().Errorf("Fetch failed, stopping this run: %v", err)
			break
		}

		var content map[string]interface{}
		if err := json.Unmarshal(raw, &content); err != nil {
			logger.Sugar().Warnf("%s: bad JSON, skipping: %v", id, err)
			continue
		}
		if ingestRecord(content) {
			count++
			if count%refreshEvery == 0 {
				refreshStaleStats()
			}
		}
	}

	return count, nil
}

// ingestRecord stores one CVE with its edges.
func ingestRecord(content map[string]interface{}) bool {
	util.AddCVSSScoresToContent(content)

	wasUpdated, err := newVuln(content)
	if err != nil {
		logger.Sugar().Errorf("Failed to store CVE %v: %v", content["id"], err)
	}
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
