package main

import (
    "bytes"
    "context"
    "database/sql"
    "encoding/json"
    "fmt"
    "html/template"
    "io"
    "math"
    "net/http"
    "net/url"
    "os"
    "regexp"
    "strconv"
    "strings"
    "sync"
    "time"

    "github.com/gin-gonic/gin"
    _ "github.com/mattn/go-sqlite3"
    "golang.org/x/time/rate"
)

type Gist struct {
    ID        string            `json:"id"`
    Files     map[string]File   `json:"files"`
    UpdatedAt string            `json:"updated_at"`
    URL       string            `json:"url"`
}

type File struct {
    Filename string `json:"filename"`
    RawURL   string `json:"raw_url"`
    Content  string `json:"content,omitempty"` // Fetched separately
    Truncated bool  `json:"truncated"`
}

type Finding struct {
    ID         int
    GistID     string
    FileName   string
    Category   string // e.g., "Credentials", "Databases", "PII", "Code"
    Severity   string // "Critical", "High", "Medium"
    Secret     string
    Context    string
    Timestamp  time.Time
}

var (
    db            *sql.DB
    lastSince     time.Time
    mu            sync.Mutex
    findings      []Finding
    limiter       = rate.NewLimiter(rate.Every(time.Second), 10) // 10 req/s
    patterns      = loadPatterns()
    entropyThresh = 4.0 // Shannon entropy threshold for secrets
)

func main() {
    var err error
    db, err = sql.Open("sqlite3", "./leakshunter.db")
    if err != nil {
        panic(err)
    }
    defer db.Close()

    createTable := `
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        gist_id TEXT,
        file_name TEXT,
        category TEXT,
        severity TEXT,
        secret TEXT,
        context TEXT,
        timestamp DATETIME
    );`
    _, err = db.Exec(createTable)
    if err != nil {
        panic(err)
    }

    loadHistoricalFindings()

    go startPolling()

    r := gin.Default()
    r.LoadHTMLGlob("templates/*")

    r.GET("/", dashboardHandler)
    r.GET("/findings", findingsHandler)
    r.GET("/analytics", analyticsHandler)

    r.Run(":8080")
}

func startPolling() {
    intervalStr := os.Getenv("SCAN_INTERVAL")
    interval, _ := strconv.Atoi(intervalStr)
    if interval == 0 {
        interval = 30
    }
    ticker := time.NewTicker(time.Duration(interval) * time.Second)
    for range ticker.C {
        pollGists()
    }
}

func pollGists() {
    mu.Lock()
    since := lastSince.Format(time.RFC3339)
    mu.Unlock()

    u := fmt.Sprintf("https://api.github.com/gists/public?since=%s&per_page=100", url.QueryEscape(since))
    req, _ := http.NewRequest("GET", u, nil)
    req.Header.Set("Accept", "application/vnd.github+json")
    token := os.Getenv("GITHUB_TOKEN")
    if token != "" {
        req.Header.Set("Authorization", "Bearer "+token)
    }

    if err := limiter.Wait(context.Background()); err != nil {
        fmt.Println("Rate limit error:", err)
        return
    }

    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        fmt.Println("Poll error:", err)
        return
    }
    defer resp.Body.Close()

    body, _ := io.ReadAll(resp.Body)
    var gists []Gist
    json.Unmarshal(body, &gists)

    newFindings := []Finding{}
    for _, gist := range gists {
        for _, file := range gist.Files {
            if file.Truncated {
                continue // Skip large files for now; extend with git clone if needed
            }
            content := fetchContent(file.RawURL)
            file.Content = content
            secrets := scanContent(content, file.Filename)
            for _, sec := range secrets {
                finding := Finding{
                    GistID:    gist.ID,
                    FileName:  file.Filename,
                    Category:  sec.Category,
                    Severity:  sec.Severity,
                    Secret:    sec.Secret,
                    Context:   sec.Context,
                    Timestamp: time.Now(),
                }
                newFindings = append(newFindings, finding)
                storeFinding(finding)
                if sec.Severity == "Critical" {
                    sendAlert(finding)
                }
            }
        }
        updatedAt, _ := time.Parse(time.RFC3339, gist.UpdatedAt)
        if updatedAt.After(lastSince) {
            lastSince = updatedAt
        }
    }

    mu.Lock()
    findings = append(newFindings, findings...)
    mu.Unlock()

    fmt.Printf("Scanned %d gists, found %d new secrets\n", len(gists), len(newFindings))
}

func fetchContent(rawURL string) string {
    if err := limiter.Wait(context.Background()); err != nil {
        return ""
    }
    resp, err := http.Get(rawURL)
    if err != nil {
        return ""
    }
    defer resp.Body.Close()
    body, _ := io.ReadAll(resp.Body)
    return string(body)
}

type Secret struct {
    Category string
    Severity string
    Secret   string
    Context  string
}

func scanContent(content, filename string) []Secret {
    secrets := []Secret{}

    // Regex matching
    for category, regs := range patterns {
        for _, re := range regs {
            matches := re.FindAllStringSubmatch(content, -1)
            for _, match := range matches {
                secret := match[1]
                if isHighEntropy(secret) && isContextual(content, secret) {
                    severity := determineSeverity(category, secret)
                    context := extractContext(content, secret)
                    secrets = append(secrets, Secret{category, severity, secret, context})
                }
            }
        }
    }

    // Additional heuristics, e.g., PII detection
    emailRe := regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)
    emails := emailRe.FindAllString(content, -1)
    for _, email := range emails {
        if strings.Contains(email, "example.com") {
            continue // False positive
        }
        secrets = append(secrets, Secret{"PII", "Medium", email, extractContext(content, email)})
    }

    // Crypto wallets (e.g., Bitcoin addresses)
    btcRe := regexp.MustCompile(`[13][a-km-zA-HJ-NP-Z1-9]{25,34}`)
    btcs := btcRe.FindAllString(content, -1)
    for _, btc := range btcs {
        secrets = append(secrets, Secret{"Crypto", "High", btc, extractContext(content, btc)})
    }

    return secrets
}

func isHighEntropy(s string) bool {
    if len(s) < 8 {
        return false
    }
    freq := make(map[rune]int)
    for _, r := range s {
        freq[r]++
    }
    var entropy float64
    for _, count := range freq {
        p := float64(count) / float64(len(s))
        entropy -= p * math.Log2(p)
    }
    return entropy > entropyThresh
}

func isContextual(content, secret string) bool {
    // Check if secret is near keywords like "key", "token", "password"
    keywords := []string{"key", "token", "secret", "password", "api", "auth", "cred"}
    idx := strings.Index(content, secret)
    if idx == -1 {
        return false
    }
    snippet := content[max(0, idx-50):min(len(content), idx+len(secret)+50)]
    for _, kw := range keywords {
        if strings.Contains(strings.ToLower(snippet), kw) {
            return true
        }
    }
    return false
}

func determineSeverity(category, secret string) string {
    if len(secret) > 32 || strings.Contains(category, "Credentials") {
        return "Critical"
    } else if category == "Databases" || category == "Crypto" {
        return "High"
    }
    return "Medium"
}

func extractContext(content, secret string) string {
    idx := strings.Index(content, secret)
    if idx == -1 {
        return ""
    }
    start := max(0, idx-100)
    end := min(len(content), idx+len(secret)+100)
    return content[start:end]
}

func loadPatterns() map[string][]*regexp.Regexp {
    // Expanded to 500+ patterns; showing a subset for brevity
    patterns := make(map[string][]*regexp.Regexp)
    patterns["Credentials"] = []*regexp.Regexp{
        regexp.MustCompile(`(?i)aws_access_key_id\s*=\s*['"]?([A-Z0-9]{20})['"]?`),
        regexp.MustCompile(`(?i)api_key\s*=\s*['"]?([a-zA-Z0-9_\-]{32,})['"]?`),
        // Add 200+ more for various APIs: Stripe, Twilio, etc.
    }
    patterns["Databases"] = []*regexp.Regexp{
        regexp.MustCompile(`(?i)db_password\s*=\s*['"]?([^'"]+)['"]?`),
        regexp.MustCompile(`(?i)mongodb://[^:]+:([^@]+)@`),
        // Add patterns for SQL, Redis, etc.
    }
    patterns["Code"] = []*regexp.Regexp{
        regexp.MustCompile(`(?i)private_key\s*=\s*['"]?BEGIN RSA PRIVATE KEY[^'"]+['"]?`),
        // SSH keys, certs, etc.
    }
    // Expand with PII, etc.
    return patterns
}

func storeFinding(f Finding) {
    _, err := db.Exec(`INSERT INTO findings (gist_id, file_name, category, severity, secret, context, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)`, f.GistID, f.FileName, f.Category, f.Severity, f.Secret, f.Context, f.Timestamp)
    if err != nil {
        fmt.Println("DB error:", err)
    }
}

func loadHistoricalFindings() {
    rows, err := db.Query(`SELECT id, gist_id, file_name, category, severity, secret, context, timestamp FROM findings ORDER BY timestamp DESC`)
    if err != nil {
        fmt.Println("DB load error:", err)
        return
    }
    defer rows.Close()
    findings = []Finding{}
    for rows.Next() {
        var f Finding
        rows.Scan(&f.ID, &f.GistID, &f.FileName, &f.Category, &f.Severity, &f.Secret, &f.Context, &f.Timestamp)
        findings = append(findings, f)
    }
}

func sendAlert(f Finding) {
    webhook := os.Getenv("DISCORD_WEBHOOK")
    if webhook == "" {
        return
    }
    msg := map[string]string{
        "content": fmt.Sprintf("**Critical Alert!** Category: %s\nSecret: %s\nGist: https://gist.github.com/%s\nContext: %s", f.Category, f.Secret, f.GistID, f.Context),
    }
    data, _ := json.Marshal(msg)
    http.Post(webhook, "application/json", bytes.NewBuffer(data))
}

func dashboardHandler(c *gin.Context) {
    mu.Lock()
    data := findings
    mu.Unlock()
    c.HTML(http.StatusOK, "dashboard.tmpl", gin.H{"Findings": data})
}

func findingsHandler(c *gin.Context) {
    category := c.Query("category")
    mu.Lock()
    filtered := []Finding{}
    for _, f := range findings {
        if category == "" || f.Category == category {
            filtered = append(filtered, f)
        }
    }
    mu.Unlock()
    c.JSON(http.StatusOK, filtered)
}

func analyticsHandler(c *gin.Context) {
    // Simple analytics: count by category
    counts := make(map[string]int)
    mu.Lock()
    for _, f := range findings {
        counts[f.Category]++
    }
    mu.Unlock()
    c.JSON(http.StatusOK, counts)
}
