package main

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"
)

func init() {
	RegisterSource("zap", &ReportSource{
		DefaultTitle: "OWASP ZAP Security Report",
		Parse: func(data []byte, title string) (ReportData, error) {
			var report ZapReport
			if err := json.Unmarshal(data, &report); err != nil {
				return ReportData{}, err
			}
			return BuildZapReportData(report, title), nil
		},
	})
}

// ── Input types ──────────────────────────────────────────────────

type ZapInstance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Evidence string `json:"evidence"`
}

type ZapAlert struct {
	Name      string        `json:"name"`
	RiskCode  string        `json:"riskcode"`
	Desc      string        `json:"desc"`
	Instances []ZapInstance `json:"instances"`
	Count     string        `json:"count"`
	Solution  string        `json:"solution"`
	OtherInfo string        `json:"otherinfo"`
	Reference string        `json:"reference"`
	CWEID     string        `json:"cweid"`
	WASCID    string        `json:"wascid"`
}

type ZapSite struct {
	Host   string     `json:"@host"`
	Alerts []ZapAlert `json:"alerts"`
}

type ZapReport struct {
	Version string    `json:"@version"`
	Created string    `json:"created"`
	Sites   []ZapSite `json:"site"`
}

// ── Adapter ──────────────────────────────────────────────────────

var zapRiskOrder = []string{"3", "2", "1", "0"}

type zapSiteAlert struct {
	host  string
	alert ZapAlert
}

func BuildZapReportData(report ZapReport, title string) ReportData {
	byRisk, total := zapGroupByRisk(report.Sites)
	multiSite := len(report.Sites) > 1
	hasIssues := len(byRisk["3"])+len(byRisk["2"])+len(byRisk["1"]) > 0

	return ReportData{
		Title:       title,
		Eyebrow:     "DAST Scan",
		Subtitle:    zapSubtitle(report.Sites),
		GeneratedAt: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		Status:      statusFromBool(hasIssues),
		StatusLine:  zapStatusLine(byRisk, total),
		Meta:        zapMeta(report, total),
		Summary:     zapSummary(byRisk, total),
		Sections: []Section{
			{Kind: "table", Title: "Alerts Overview", Groups: zapOverviewGroups(byRisk, multiSite), Empty: "No alerts found."},
			{Kind: "cards", Title: "Alert Details", Groups: zapCardGroups(byRisk, multiSite), Empty: "No alerts found."},
		},
		Footer: FooterInfo{
			Total: pluralise(total, "alert", "alerts"),
			Brand: "ci-reporter · zap",
		},
	}
}

func zapGroupByRisk(sites []ZapSite) (map[string][]zapSiteAlert, int) {
	byRisk := make(map[string][]zapSiteAlert)
	total := 0
	for _, site := range sites {
		for _, alert := range site.Alerts {
			byRisk[alert.RiskCode] = append(byRisk[alert.RiskCode], zapSiteAlert{host: site.Host, alert: alert})
			total++
		}
	}
	return byRisk, total
}

func zapStatusLine(byRisk map[string][]zapSiteAlert, total int) string {
	high, medium, low := len(byRisk["3"]), len(byRisk["2"]), len(byRisk["1"])
	if high+medium+low == 0 {
		return "No significant findings"
	}
	return fmt.Sprintf("%s · %d high, %d medium, %d low",
		pluralise(total, "alert", "alerts"), high, medium, low)
}

func zapMeta(report ZapReport, total int) []KV {
	return []KV{
		{Label: "ZAP Version", Value: report.Version},
		{Label: "Scan Date", Value: zapFormatTimestamp(report.Created)},
		{Label: "Sites", Value: strconv.Itoa(len(report.Sites))},
		{Label: "Total Alerts", Value: strconv.Itoa(total)},
	}
}

func zapSummary(byRisk map[string][]zapSiteAlert, total int) []StatCard {
	return []StatCard{
		{Number: strconv.Itoa(total), Label: "Total", Variant: "primary"},
		{Number: strconv.Itoa(len(byRisk["3"])), Label: "High", Variant: "high"},
		{Number: strconv.Itoa(len(byRisk["2"])), Label: "Medium", Variant: "medium"},
		{Number: strconv.Itoa(len(byRisk["1"])), Label: "Low", Variant: "low"},
		{Number: strconv.Itoa(len(byRisk["0"])), Label: "Info", Variant: "info"},
	}
}

func zapOverviewGroups(byRisk map[string][]zapSiteAlert, multiSite bool) []SectionGroup {
	cols := []string{"Risk", "Alert", "Instances", "CWE", "WASC"}
	var groups []SectionGroup
	for _, riskCode := range zapRiskOrder {
		alerts, ok := byRisk[riskCode]
		if !ok {
			continue
		}
		cls, lbl := zapRiskCanonical(riskCode)
		sort.Slice(alerts, func(i, j int) bool { return alerts[i].alert.Name < alerts[j].alert.Name })
		rows := make([][]template.HTML, 0, len(alerts))
		for _, sa := range alerts {
			count := sa.alert.Count
			if count == "" {
				count = strconv.Itoa(len(sa.alert.Instances))
			}
			rows = append(rows, []template.HTML{
				BadgeHTML("badge "+cls, lbl),
				template.HTML(fmt.Sprintf(`<strong>%s</strong>`, template.HTMLEscapeString(zapAlertName(sa, multiSite)))),
				MonoHTML(count),
				template.HTML(template.HTMLEscapeString(zapFormatID(sa.alert.CWEID, "CWE-"))),
				template.HTML(template.HTMLEscapeString(zapFormatID(sa.alert.WASCID, "WASC-"))),
			})
		}
		groups = append(groups, SectionGroup{
			Name:    lbl,
			Count:   pluralise(len(alerts), "alert", "alerts"),
			Class:   cls,
			Columns: cols,
			Rows:    rows,
		})
	}
	return groups
}

func zapCardGroups(byRisk map[string][]zapSiteAlert, multiSite bool) []SectionGroup {
	var groups []SectionGroup
	for _, riskCode := range zapRiskOrder {
		alerts, ok := byRisk[riskCode]
		if !ok {
			continue
		}
		cls, lbl := zapRiskCanonical(riskCode)
		cards := make([]Card, 0, len(alerts))
		for _, sa := range alerts {
			cards = append(cards, zapBuildCard(sa, cls, lbl, multiSite))
		}
		groups = append(groups, SectionGroup{
			Name:  lbl,
			Count: pluralise(len(alerts), "alert", "alerts"),
			Class: cls,
			Cards: cards,
		})
	}
	return groups
}

func zapBuildCard(sa zapSiteAlert, cls, lbl string, multiSite bool) Card {
	header := template.HTML(fmt.Sprintf(`%s <strong>%s</strong>`,
		BadgeHTML("badge "+cls, lbl),
		template.HTMLEscapeString(zapAlertName(sa, multiSite)),
	))
	return Card{
		Header: header,
		Body:   zapCardBody(sa.alert),
		Tags:   zapAlertTags(sa.alert),
	}
}

func zapCardBody(alert ZapAlert) template.HTML {
	var sb strings.Builder
	writeText := func(label, raw string) {
		if text := zapStripHTML(raw); text != "" {
			sb.WriteString(fmt.Sprintf(`<p class="finding-label"><strong>%s</strong></p><p>%s</p>`,
				label, template.HTMLEscapeString(text)))
		}
	}
	writeText("Description", alert.Desc)
	writeText("Solution", alert.Solution)
	writeText("Other Info", alert.OtherInfo)

	if len(alert.Instances) > 0 {
		sb.WriteString(`<p class="finding-label"><strong>Evidence</strong></p><ul class="finding-refs">`)
		for _, inst := range alert.Instances {
			sb.WriteString(zapInstanceHTML(inst))
		}
		sb.WriteString(`</ul>`)
	}

	if refs := zapExtractURLs(alert.Reference); len(refs) > 0 {
		sb.WriteString(`<p class="finding-label"><strong>References</strong></p><ul class="finding-refs">`)
		for _, ref := range refs {
			sb.WriteString(fmt.Sprintf(`<li><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></li>`,
				template.HTMLEscapeString(ref), template.HTMLEscapeString(ref)))
		}
		sb.WriteString(`</ul>`)
	}

	return template.HTML(sb.String())
}

func zapInstanceHTML(inst ZapInstance) string {
	var sb strings.Builder
	sb.WriteString(`<li>`)
	sb.WriteString(fmt.Sprintf(`<code class="mono">%s %s</code>`,
		template.HTMLEscapeString(inst.Method),
		template.HTMLEscapeString(inst.URI),
	))
	if inst.Param != "" {
		sb.WriteString(fmt.Sprintf(` <span>(param: %s)</span>`, template.HTMLEscapeString(inst.Param)))
	}
	if inst.Evidence != "" {
		sb.WriteString(fmt.Sprintf(` <code class="mono">%s</code>`, template.HTMLEscapeString(inst.Evidence)))
	}
	sb.WriteString(`</li>`)
	return sb.String()
}

func zapAlertTags(alert ZapAlert) []string {
	var tags []string
	if cwe := zapFormatID(alert.CWEID, "CWE-"); cwe != "" {
		tags = append(tags, cwe)
	}
	if wasc := zapFormatID(alert.WASCID, "WASC-"); wasc != "" {
		tags = append(tags, wasc)
	}
	return tags
}

// ── Helpers ──────────────────────────────────────────────────────

func zapRiskCanonical(riskCode string) (cssClass, label string) {
	switch riskCode {
	case "3":
		return "sev-high", "High"
	case "2":
		return "sev-medium", "Medium"
	case "1":
		return "sev-low", "Low"
	default:
		return "sev-info", "Informational"
	}
}

func zapFormatTimestamp(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	return s
}

func zapSubtitle(sites []ZapSite) string {
	if len(sites) == 0 {
		return ""
	}
	if len(sites) == 1 {
		return sites[0].Host
	}
	const maxDisplay = 3
	hosts := make([]string, 0, min(len(sites), maxDisplay))
	for i, s := range sites {
		if i >= maxDisplay {
			break
		}
		hosts = append(hosts, s.Host)
	}
	result := strings.Join(hosts, ", ")
	if len(sites) > maxDisplay {
		result += fmt.Sprintf(" +%d more", len(sites)-maxDisplay)
	}
	return result
}

func zapAlertName(sa zapSiteAlert, multiSite bool) string {
	if multiSite {
		return sa.host + ": " + sa.alert.Name
	}
	return sa.alert.Name
}

// zapFormatID returns "PREFIX-id" for non-empty, non-negative IDs; blank otherwise.
func zapFormatID(id, prefix string) string {
	if id == "" || id == "-1" {
		return ""
	}
	return prefix + id
}

// zapStripHTML removes HTML tags and unescapes entities from ZAP field text.
func zapStripHTML(s string) string {
	s = html.UnescapeString(s)
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
			b.WriteRune('\n')
		case !inTag:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// zapExtractURLs pulls http/https URLs out of a ZAP reference HTML string.
func zapExtractURLs(s string) []string {
	text := zapStripHTML(s)
	seen := make(map[string]bool)
	var urls []string
	for _, word := range strings.Fields(text) {
		if !strings.HasPrefix(word, "http://") && !strings.HasPrefix(word, "https://") {
			continue
		}
		word = strings.TrimRight(word, ".,;:")
		if !seen[word] {
			seen[word] = true
			urls = append(urls, word)
		}
	}
	return urls
}
