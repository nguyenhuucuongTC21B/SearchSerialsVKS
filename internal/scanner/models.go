
package scanner

import "time"

type Severity string

const (
	SeverityInfo   Severity = "INFO"
	SeverityLow    Severity = "LOW"
	SeverityMedium Severity = "MEDIUM"
	SeverityHigh   Severity = "HIGH"
	SeverityReview Severity = "REVIEW"
)

type Finding struct {
	Category    string   `json:"category"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
}

type PageResult struct {
	URL        string    `json:"url"`
	StatusCode int       `json:"status_code"`
	Findings   []Finding `json:"findings"`
}

type ScanResult struct {
	ID         int64        `json:"id"`
	Target     string       `json:"target"`
	Status     string       `json:"status"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	Pages      []PageResult `json:"pages"`
	Findings   []Finding    `json:"findings"`
	Error      string       `json:"error,omitempty"`
}
