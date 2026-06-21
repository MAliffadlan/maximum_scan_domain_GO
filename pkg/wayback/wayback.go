package wayback

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Result struct {
	Snapshots     []Snapshot `json:"snapshots"`
	FirstSnapshot string     `json:"first_snapshot"`
	LastSnapshot  string     `json:"last_snapshot"`
	TotalArchived int        `json:"total_archived"`
	YearsActive   []int      `json:"years_active"`
	Error         string     `json:"error,omitempty"`
}

type Snapshot struct {
	Timestamp string `json:"timestamp"`
	URL       string `json:"url"`
	Status    int    `json:"status"`
	MimeType  string `json:"mimetype"`
}

func Run(ctx context.Context, domain string, limit int) (*Result, error) {
	result := &Result{}
	if limit <= 0 {
		limit = 20
	}

	client := &http.Client{Timeout: 15 * time.Second}
	apiURL := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=timestamp,original,statuscode,mimetype&limit=%d&filter=statuscode:200&collapse=urlkey",
		domain, limit)

	req, _ := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	resp, err := client.Do(req)
	if err != nil {
		result.Error = fmt.Sprintf("Wayback CDX request failed: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var data [][]string
	if err := json.Unmarshal(body, &data); err != nil || len(data) < 2 {
		result.Error = "Wayback returned no data"
		return result, nil
	}

	rows := data[1:]
	years := make(map[int]bool)
	var timestamps []string

	for _, row := range rows {
		if len(row) < 4 {
			continue
		}
		ts := row[0]
		url := row[1]
		status := 0
		fmt.Sscanf(row[2], "%d", &status)
		mime := row[3]

		result.Snapshots = append(result.Snapshots, Snapshot{
			Timestamp: ts, URL: url, Status: status, MimeType: mime,
		})
		timestamps = append(timestamps, ts)
		if len(ts) >= 4 {
			year := 0
			fmt.Sscanf(ts[:4], "%d", &year)
			if year > 0 {
				years[year] = true
			}
		}
	}

	if len(timestamps) > 0 {
		result.FirstSnapshot = timestamps[0]
		result.LastSnapshot = timestamps[len(timestamps)-1]
	}
	for y := range years {
		result.YearsActive = append(result.YearsActive, y)
	}
	result.TotalArchived = len(result.Snapshots)
	sortInts(result.YearsActive)

	return result, nil
}

func sortInts(s []int) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[i] > s[j] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}
