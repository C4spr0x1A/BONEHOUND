// Package tui implements terminal user interface functionality
package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/cache"
	"github.com/c4spr0x1a/bonehound/internal/engine"
	"github.com/c4spr0x1a/bonehound/internal/providers"
	"github.com/c4spr0x1a/bonehound/internal/ratelimit"
	"github.com/c4spr0x1a/bonehound/internal/vault"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// App represents the TUI application
type App struct {
	app            *tview.Application
	pages          *tview.Pages
	mainMenu       *tview.List
	queryForm      *tview.Form
	resultsView    *tview.TextView
	providerList   *tview.List
	statusBar      *tview.TextView
	activeView     string
	vault          *vault.Vault
	vaultConfig    *vault.VaultConfig
	queryTypeMap   map[string]string
	lastQueryType  string
	lastQueryValue string
	lastResults    string
}

// QueryResult represents a query result for display
type QueryResult struct {
	Indicator string
	Type      string
	Verdict   string
	Score     float64
	Providers int
	Timestamp time.Time
}

// NewApp creates a new TUI application
func NewApp() *App {
	app := tview.NewApplication()

	a := &App{
		app:        app,
		activeView: "menu",
		vaultConfig: &vault.VaultConfig{
			KeyFile:        "~/.bonehound/vault.key",
			CredentialFile: "~/.bonehound/vault.db",
		},
		queryTypeMap: map[string]string{
			"Hash":           "hash",
			"Domain":         "domain",
			"IP Address":     "ip",
			"URL":            "url",
			"CVE":            "cve",
			"Malware Family": "family",
		},
	}

	// Initialize vault
	var err error
	a.vault, err = vault.NewVault(a.vaultConfig)
	if err != nil {
		// Vault not initialized yet - that's ok, queries will fail gracefully
	}

	a.setupUI()
	return a
}

// setupUI initializes the UI components
func (a *App) setupUI() {
	// Create main menu
	a.mainMenu = tview.NewList().
		ShowSecondaryText(false).
		AddItem("🔍 New Query", "Start a new threat intelligence query", 'q', a.showQueryForm).
		AddItem("📊 Provider Status", "View provider status dashboard", 'p', a.showProviderStatus).
		AddItem("📈 Recent Queries", "View recent query history", 'r', a.showRecentQueries).
		AddItem("⚙️  Settings", "Configure application settings", 's', a.showSettings).
		AddItem("❌ Quit", "Exit the application", 'x', a.quit)

	a.mainMenu.SetTitle(" BONEHOUND - Threat Intelligence Platform ").
		SetTitleAlign(tview.AlignLeft).
		SetBorder(true)

	// Create query form
	a.queryForm = tview.NewForm().
		AddDropDown("Query Type", []string{"Hash", "Domain", "IP Address", "URL", "CVE", "Malware Family"}, 0, nil).
		AddInputField("Indicator Value", "", 50, nil, nil).
		AddCheckbox("All Providers", true, nil).
		AddButton("Query", a.executeQuery).
		AddButton("Cancel", a.showMainMenu)

	a.queryForm.SetTitle(" New Query ").SetBorder(true)

	// Create results view
	a.resultsView = tview.NewTextView().
		SetDynamicColors(true).
		SetScrollable(true).
		SetWordWrap(true)

	a.resultsView.SetTitle(" Results ").SetBorder(true)

	// Create provider list
	a.providerList = tview.NewList().ShowSecondaryText(false)
	a.providerList.SetTitle(" Providers ").SetBorder(true)
	a.updateProviderList()

	// Create status bar
	a.statusBar = tview.NewTextView().
		SetDynamicColors(true).
		SetTextAlign(tview.AlignLeft)
	a.updateStatusBar()

	// Create pages
	a.pages = tview.NewPages()
	a.pages.AddPage("menu", a.createMenuPage(), true, true)
	a.pages.AddPage("query", a.createQueryPage(), false, false)
	a.pages.AddPage("results", a.createResultsPage(), false, false)
	a.pages.AddPage("providers", a.createProvidersPage(), false, false)

	// Create main layout with status bar
	mainLayout := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(a.pages, 0, 1, false).
		AddItem(a.statusBar, 1, 0, false)

	a.app.SetRoot(mainLayout, true)
}

// createMenuPage creates the main menu page
func (a *App) createMenuPage() tview.Primitive {
	return a.mainMenu
}

// createQueryPage creates the query page
func (a *App) createQueryPage() tview.Primitive {
	return a.queryForm
}

// createResultsPage creates the results page
func (a *App) createResultsPage() tview.Primitive {
	return a.resultsView
}

// createProvidersPage creates the providers page
func (a *App) createProvidersPage() tview.Primitive {
	return a.providerList
}

// updateProviderList updates the provider list display with real vault data
func (a *App) updateProviderList() {
	a.providerList.Clear()

	// Get configured providers from vault
	configuredProviders := []string{}
	if a.vault != nil {
		configuredProviders = a.vault.ListCredentials()
	}

	// Define all supported providers with their status
	allProviders := []struct {
		name       string
		configured bool
	}{
		{"VirusTotal", contains(configuredProviders, "virustotal")},
		{"Hybrid Analysis", contains(configuredProviders, "hybrid-analysis")},
		{"AlienVault OTX", contains(configuredProviders, "alienvault")},
		{"URLhaus", contains(configuredProviders, "urlhaus")},
		{"MalShare", contains(configuredProviders, "malshare")},
		{"Malware Bazaar", contains(configuredProviders, "bazaar")},
		{"ThreatFox", contains(configuredProviders, "threatfox")},
		{"PolySwarm", contains(configuredProviders, "polyswarm")},
		{"Triage", contains(configuredProviders, "triage")},
		{"Malpedia", contains(configuredProviders, "malpedia")},
		{"NIST NVD", contains(configuredProviders, "nist")},
		{"VulnCheck", contains(configuredProviders, "vulncheck")},
	}

	for _, p := range allProviders {
		status := "✗ Not configured"
		color := "red"
		if p.configured {
			status = "✓ Configured"
			color = "green"
		}
		a.providerList.AddItem(
			fmt.Sprintf("%-20s [%s]%s[-:-:-]", p.name, color, status),
			"",
			0,
			nil,
		)
	}
}

// contains checks if a string is in a slice
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// updateStatusBar updates the status bar
func (a *App) updateStatusBar() {
	now := time.Now().Format("2006-01-02 15:04:05")
	vaultStatus := "[red]Not Initialized[-]"
	if a.vault != nil {
		providers := a.vault.ListCredentials()
		if len(providers) > 0 {
			vaultStatus = fmt.Sprintf("[green]%d Providers[-]", len(providers))
		} else {
			vaultStatus = "[yellow]No Credentials[-]"
		}
	}
	a.statusBar.SetText(fmt.Sprintf(
		" [yellow]BONEHOUND v1.0.0[-] | Vault: %s | Time: %s | Press [yellow]?[-] for help",
		vaultStatus,
		now,
	))
}

// showMainMenu shows the main menu
func (a *App) showMainMenu() {
	a.pages.SwitchToPage("menu")
	a.activeView = "menu"
}

// showQueryForm shows the query form
func (a *App) showQueryForm() {
	a.pages.SwitchToPage("query")
	a.activeView = "query"
	a.app.SetFocus(a.queryForm)
}

// showProviderStatus shows the provider status page
func (a *App) showProviderStatus() {
	a.updateProviderList()
	a.pages.SwitchToPage("providers")
	a.activeView = "providers"
	a.app.SetFocus(a.providerList)
}

// showRecentQueries shows recent queries
func (a *App) showRecentQueries() {
	if a.lastQueryValue != "" {
		a.resultsView.SetText(a.lastResults)
	} else {
		a.resultsView.SetText("[yellow]Recent Queries[-]\n\nNo queries in this session.\n\nPress [yellow]Esc[-] to return to menu.")
	}
	a.pages.SwitchToPage("results")
	a.activeView = "results"
}

// showSettings shows settings
func (a *App) showSettings() {
	vaultPath := "~/.bonehound/vault.db"
	if a.vaultConfig != nil {
		vaultPath = a.vaultConfig.CredentialFile
	}

	a.resultsView.SetText(fmt.Sprintf(`[yellow]Settings[-]

[green]API Configuration[-]
  Vault: %s
  Config: ~/.bonehound/config.yaml

[green]Configure Providers[-]
  Run: bonehound vault init
  Then: bonehound vault set <provider> <api-key>
  
  Supported providers:
  • virustotal
  • hybrid-analysis
  • alienvault
  • urlhaus
  • malshare
  • bazaar
  • threatfox
  • polyswarm
  • triage
  • malpedia
  • nist
  • vulncheck

[green]Display[-]
  Theme: Default
  Colors: Enabled

Press [yellow]Esc[-] to return to menu.`, vaultPath))
	a.pages.SwitchToPage("results")
	a.activeView = "results"
}

// executeQuery executes a REAL query against configured providers
func (a *App) executeQuery() {
	// Get form values
	formIndex := a.queryForm.GetFormItem(0).(*tview.DropDown)
	queryTypeIndex, queryTypeLabel := formIndex.GetCurrentOption()
	_ = queryTypeIndex

	inputField := a.queryForm.GetFormItem(1).(*tview.InputField)
	queryValue := inputField.GetText()

	if queryValue == "" {
		a.resultsView.SetText("[red]Error:[-] Please enter an indicator value\n\nPress [yellow]Esc[-] to return to menu.")
		a.pages.SwitchToPage("results")
		return
	}

	queryType := a.queryTypeMap[queryTypeLabel]
	a.lastQueryType = queryType
	a.lastQueryValue = queryValue

	// Show loading
	a.resultsView.SetText("[yellow]Querying providers...[-]\n\nPlease wait.\n\nThis may take up to 30 seconds.")
	a.pages.SwitchToPage("results")

		// Execute real query in background
		go func() {
			ctx := context.Background()

			// Initialize worker pool with cache and rate limiter
			cfg := engine.DefaultConfig()
			rl := ratelimit.NewRateLimiter()
			cfg.RateLimiter = rl
			home, _ := os.UserHomeDir()
			cacheCfg := &cache.CacheConfig{
				DatabasePath:    filepath.Join(home, ".bonehound", "cache.db"),
				DefaultTTL:      24 * time.Hour,
				MaxEntries:      10000,
				CleanupInterval: 1 * time.Hour,
				Enabled:         true,
			}
			if c, err := cache.NewCache(cacheCfg); err == nil {
				cfg.Cache = c
				cfg.CachePolicy = "conditional"
			}
			wp := engine.NewWorkerPool(ctx, cfg)
			defer wp.Shutdown()

		// Register configured providers
		providerCount := 0

		if a.vault != nil {
			providerNames := a.vault.ListCredentials()
			for _, name := range providerNames {
				cred, err := a.vault.GetCredential(name)
				if err != nil {
					continue
				}

				provider := a.createProvider(name, cred, rl)
				if provider != nil {
					wp.RegisterProvider(name, provider)
					providerCount++
				}
			}
		}

		if providerCount == 0 {
			a.app.QueueUpdateDraw(func() {
				a.resultsView.SetText(`[red]No providers configured[-]

Please configure API credentials first:

1. Initialize vault:
   [yellow]bonehound vault init[-]

2. Add provider credentials:
   [yellow]bonehound vault set virustotal <your-api-key>[-]
   [yellow]bonehound vault set hybrid-analysis <your-api-key>[-]
   [yellow]bonehound vault set alienvault <your-api-key>[-]
   [yellow]bonehound vault set urlhaus <your-api-key>[-]
   [yellow]bonehound vault set bazaar <your-api-key>[-]

Press [yellow]Esc[-] to return to menu.`)
			})
			return
		}

		// Build query request
		req := &providers.QueryRequest{
			QueryType:   queryType,
			QueryValue:  queryValue,
			Timeout:     30 * time.Second,
			Priority:    1,
			CachePolicy: "conditional",
		}

		// Execute query
		results := wp.QueryAll(req)

		// Format and display results
		a.app.QueueUpdateDraw(func() {
			a.lastResults = a.formatResults(queryValue, queryType, results, providerCount)
			a.resultsView.SetText(a.lastResults)
		})
	}()
}

// createProvider creates a provider instance based on name
func (a *App) createProvider(name string, cred *vault.Credential, rl *ratelimit.RateLimiter) providers.Provider {
	cfg := providers.ProviderConfig{
		APIKey:     cred.APIKey,
		APISecret:  cred.APISecret,
		BaseURL:    cred.Endpoint,
		Timeout:    30 * time.Second,
		RetryCount: 3,
	}

	var provider providers.Provider

	switch name {
	case "virustotal":
		provider = &providers.VirusTotalProvider{}
	case "hybrid-analysis":
		provider = &providers.HybridAnalysisProvider{}
	case "alienvault":
		provider = &providers.AlienVaultProvider{}
	case "urlhaus":
		provider = &providers.URLHausProvider{}
	case "malshare":
		provider = &providers.MalShareProvider{}
	case "bazaar":
		provider = &providers.BazaarProvider{}
	case "polyswarm":
		provider = &providers.PolySwarmProvider{}
	case "triage":
		provider = &providers.TriageProvider{}
	default:
		return nil
	}

	if err := provider.Initialize(cfg); err != nil {
		return nil
	}

	return provider
}

// formatResults formats query results for display
func (a *App) formatResults(queryValue, queryType string, results map[string]*providers.QueryResult, providerCount int) string {
	var sb strings.Builder

	sb.WriteString("[yellow]═══════════════════════════════════════════════════════════[-]\n")
	sb.WriteString("[yellow]                    QUERY RESULTS                            [-]\n")
	sb.WriteString("[yellow]═══════════════════════════════════════════════════════════[-]\n\n")

	sb.WriteString(fmt.Sprintf("[yellow]Indicator:[-] %s (%s)\n", queryValue, queryType))
	sb.WriteString(fmt.Sprintf("[yellow]Providers Queried:[-] %d\n\n", providerCount))

	// Count results
	successCount := 0
	errorCount := 0
	maliciousCount := 0
	suspiciousCount := 0

	var providerResults []string

	for providerName, result := range results {
		var status string
		var color string

		if result.Error != nil {
			status = fmt.Sprintf("✗ Error: %v", result.Error)
			color = "red"
			errorCount++
		} else if result.Object != nil {
			successCount++
			verdict := result.Object.Verdict
			score := result.Object.AggregatedScore

			if verdict == "malicious" || score >= 70 {
				color = "red"
				status = fmt.Sprintf("MALICIOUS (score: %.0f)", score)
				maliciousCount++
			} else if verdict == "suspicious" || score >= 40 {
				color = "yellow"
				status = fmt.Sprintf("SUSPICIOUS (score: %.0f)", score)
				suspiciousCount++
			} else if verdict == "benign" {
				color = "green"
				status = "BENIGN"
			} else {
				color = "white"
				status = "NOT FOUND"
			}

			// Add detection details if available
			if len(result.Object.TelemetrySyntheses) > 0 {
				tel := result.Object.TelemetrySyntheses[0]
				if tel.Detections > 0 && tel.TotalEngines > 0 {
					status += fmt.Sprintf(" [%d/%d]", tel.Detections, tel.TotalEngines)
				}
			}
		} else {
			color = "white"
			status = "NOT FOUND"
		}

		providerResults = append(providerResults, fmt.Sprintf("  [%s]%-20s[-] %s", color, providerName, status))
	}

	sb.WriteString("[yellow]Provider Results:[-]\n")
	sb.WriteString("────────────────────────────────────────\n")
	for _, pr := range providerResults {
		sb.WriteString(pr + "\n")
	}
	sb.WriteString("\n")

	// Summary
	sb.WriteString("[yellow]Summary:[-]\n")
	sb.WriteString(fmt.Sprintf("  Successful: %d | Errors: %d | Malicious: %d | Suspicious: %d\n\n",
		successCount, errorCount, maliciousCount, suspiciousCount))

	// Recommendations
	if maliciousCount > 0 {
		sb.WriteString("[yellow]Recommendations:[-]\n")
		sb.WriteString("  • [red]HIGH THREAT:[-] Block this indicator immediately\n")
		sb.WriteString("  • Check for related IOCs\n")
		sb.WriteString("  • Review endpoint logs for activity\n")
		sb.WriteString("  • Initiate incident response if needed\n")
	} else if suspiciousCount > 0 {
		sb.WriteString("[yellow]Recommendations:[-]\n")
		sb.WriteString("  • [yellow]MEDIUM THREAT:[-] Investigate further\n")
		sb.WriteString("  • Monitor for additional indicators\n")
		sb.WriteString("  • Consider blocking if part of larger campaign\n")
	} else {
		sb.WriteString("[yellow]Recommendations:[-]\n")
		sb.WriteString("  • No immediate threat detected\n")
		sb.WriteString("  • Continue monitoring\n")
	}

	sb.WriteString("\n[yellow]═══════════════════════════════════════════════════════════[-]\n")
	sb.WriteString("Press [yellow]Esc[-] to return to menu or [yellow]R[-] for raw JSON\n")

	return sb.String()
}

// quit exits the application
func (a *App) quit() {
	if a.vault != nil {
		a.vault.Lock()
	}
	a.app.Stop()
}

// Run starts the TUI application
func (a *App) Run() error {
	// Set up keyboard shortcuts
	a.app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Key() {
		case tcell.KeyEscape:
			if a.activeView != "menu" {
				a.showMainMenu()
				return nil
			}
		case tcell.KeyF1, tcell.KeyRune:
			if event.Rune() == '?' {
				a.showHelp()
				return nil
			}
			if event.Rune() == 'r' || event.Rune() == 'R' {
				if a.activeView == "results" && a.lastResults != "" {
					a.showRawJSON()
					return nil
				}
			}
		case tcell.KeyCtrlC:
			a.quit()
			return nil
		}
		return event
	})

	// Start status bar update goroutine
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			a.app.QueueUpdateDraw(func() {
				a.updateStatusBar()
			})
		}
	}()

	return a.app.Run()
}

// showRawJSON shows raw JSON results
func (a *App) showRawJSON() {
	if a.lastQueryValue == "" {
		return
	}

	// Re-execute query and show raw JSON
	ctx := context.Background()
	cfg := engine.DefaultConfig()
	rl := ratelimit.NewRateLimiter()
	cfg.RateLimiter = rl
	home, _ := os.UserHomeDir()
	cacheCfg := &cache.CacheConfig{
		DatabasePath:    filepath.Join(home, ".bonehound", "cache.db"),
		DefaultTTL:      24 * time.Hour,
		MaxEntries:      10000,
		CleanupInterval: 1 * time.Hour,
		Enabled:         true,
	}
	if c, err := cache.NewCache(cacheCfg); err == nil {
		cfg.Cache = c
		cfg.CachePolicy = "conditional"
	}
	wp := engine.NewWorkerPool(ctx, cfg)
	defer wp.Shutdown()
	providerCount := 0

	if a.vault != nil {
		providerNames := a.vault.ListCredentials()
		for _, name := range providerNames {
			cred, err := a.vault.GetCredential(name)
			if err != nil {
				continue
			}

			provider := a.createProvider(name, cred, rl)
			if provider != nil {
				wp.RegisterProvider(name, provider)
				providerCount++
			}
		}
	}

	req := &providers.QueryRequest{
		QueryType:   a.lastQueryType,
		QueryValue:  a.lastQueryValue,
		Timeout:     30 * time.Second,
		Priority:    1,
		CachePolicy: "conditional",
	}

	results := wp.QueryAll(req)

	// Convert to JSON
	jsonData, _ := json.MarshalIndent(results, "", "  ")

	a.resultsView.SetText(fmt.Sprintf("[yellow]Raw JSON Results[-]\n\n%s\n\nPress [yellow]Esc[-] to return", string(jsonData)))
}

// showHelp shows the help screen
func (a *App) showHelp() {
	helpText := `[yellow]BONEHOUND TUI Help[-]

[yellow]Navigation:[-]
  [green]↑/↓[-] or [green]j/k[-]  - Move up/down
  [green]Enter[-]        - Select item
  [green]Esc[-]          - Go back / Cancel
  [green]q[-]            - New Query
  [green]x[-]            - Quit
  [green]R[-]            - Show raw JSON (on results page)

[yellow]Views:[-]
  [green]Menu[-]         - Main menu
  [green]Query[-]        - New query form
  [green]Results[-]      - Query results
  [green]Providers[-]    - Provider status

[yellow]General:[-]
  [green]?[-]            - Show this help
  [green]Ctrl+C[-]       - Exit application

Press [yellow]Esc[-] to close help.`

	modal := tview.NewModal().
		SetText(helpText).
		AddButtons([]string{"Close"}).
		SetDoneFunc(func(buttonIndex int, buttonLabel string) {
			// Close modal - will be handled by input capture
		})

	a.app.SetRoot(modal, true)
}

// DisplayWelcome shows the welcome screen
func DisplayWelcome() {
	welcome := `
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   ██████╗  ██████╗ ██████╗  ██████╗ ██████╗ ██╗██╗   ██╗  ║
║   ██╔══██╗██╔═══██╗██╔══██╗██╔═══██╗██╔══██╗██║╚██╗ ██╔╝  ║
║   ██████╔╝██║   ██║██████╔╝██║   ██║██████╔╝██║ ╚████╔╝   ║
║   ██╔══██╗██║   ██║██╔══██╗██║   ██║██╔══██╗██║  ╚██╔╝    ║
║   ██████╔╝╚██████╔╝██║  ██║╚██████╔╝██║  ██║██║   ██║    ║
║   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝    ║
║                                                           ║
║        Threat Intelligence Consolidation Platform         ║
║                    Version 1.0.0                          ║
║                                                           ║
╠═══════════════════════════════════════════════════════════╣
║                                                           ║
║  [yellow]REAL-TIME THREAT INTELLIGENCE[-]                             ║
║                                                           ║
║  • Query multiple threat intelligence providers           ║
║  • Real-time results from configured APIs                 ║
║  • MITRE ATT&CK mapping                                   ║
║  • YARA rule scanning                                     ║
║  • REST API for automation                                ║
║                                                           ║
║  [green]Setup:[-]                                                     ║
║  1. Run: [yellow]bonehound vault init[-]                                  ║
║  2. Add: [yellow]bonehound vault set <provider> <api-key>[-]            ║
║                                                           ║
║  Press [yellow]Enter[-] to start or [yellow]q[-] to quit                             ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
`
	fmt.Println(welcome)
}

// QuickQuery performs a quick query and displays results (CLI mode)
func QuickQuery(indicatorType, indicatorValue string) {
	fmt.Printf("\n[yellow]Querying %s: %s[-]\n", indicatorType, indicatorValue)
	fmt.Println(strings.Repeat("─", 60))
	fmt.Println("\n[red]NOTE: This is a CLI placeholder. Use the TUI for real queries.[-]")
}
