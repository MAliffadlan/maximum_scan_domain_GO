package output

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fatih/color"
)

var (
	cyanBg  = color.New(color.FgCyan, color.Bold).SprintFunc()
	greenBg = color.New(color.FgGreen, color.Bold).SprintFunc()
	yellowBg = color.New(color.FgYellow, color.Bold).SprintFunc()
	redBg   = color.New(color.FgRed, color.Bold).SprintFunc()
	whiteBg = color.New(color.FgWhite, color.Bold).SprintFunc()
	blueBg  = color.New(color.FgBlue).SprintFunc()
)

// Spinner
type Spinner struct {
	message string
	done    chan struct{}
	start   time.Time
	quiet   bool
}

var frames = []string{"⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"}

func NewSpinner(msg string, quiet bool) *Spinner {
	return &Spinner{message: msg, done: make(chan struct{}), quiet: quiet}
}

func (s *Spinner) Start() {
	if s.quiet { return }
	s.start = time.Now()
	go func() {
		i := 0
		for {
			select {
			case <-s.done:
				fmt.Print("\r" + strings.Repeat(" ", 70) + "\r")
				return
			default:
				elapsed := int(time.Since(s.start).Seconds())
				fmt.Printf("\r%s %s (%ds)", frames[i%len(frames)], s.message, elapsed)
				i++
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
}

func (s *Spinner) Stop() {
	if s.quiet { return }
	close(s.done)
	time.Sleep(30 * time.Millisecond)
}

// PrintBanner
func PrintBanner(domain string) {
	width := 70
	fmt.Println()
	fmt.Printf("╭─ %s %s\n", cyanBg("Domain Probe"), strings.Repeat("─", width-17))
	fmt.Printf("│ %s: %s\n", whiteBg("Target"), domain)
	fmt.Printf("╰%s╯\n", strings.Repeat("─", width+2))
	fmt.Println()
}

// PrintSection
func PrintSection(title string) {
	title = " " + title + " "
	pad := 60 - len(title)
	if pad < 4 { pad = 4 }
	left := pad / 2
	right := pad - left
	fmt.Printf("%s%s%s\n",
		cyanBg(strings.Repeat("─", left)),
		whiteBg(title),
		cyanBg(strings.Repeat("─", right)))
}

// PrintTable with box-drawn borders
func PrintTable(title string, headers []string, rows [][]string) {
	if title != "" {
		fmt.Printf("\n  %s\n", whiteBg(title))
	}

	if len(rows) == 0 {
		return
	}

	// Calculate column widths
	colWidths := make([]int, len(headers))
	for i, h := range headers {
		colWidths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(colWidths) && len(cell) > colWidths[i] {
				colWidths[i] = len(cell)
			}
		}
	}

	// Build border line
	borderLine := "┏"
	sepLine := "┠"
	for i, w := range colWidths {
		borderLine += strings.Repeat("━", w+2)
		sepLine += strings.Repeat("─", w+2)
		if i < len(colWidths)-1 {
			borderLine += "┳"
			sepLine += "┼"
		}
	}
	borderLine += "┓"
	sepLine += "┨"

	fmt.Println("  " + borderLine)

	// Header row
	headerLine := "┃"
	for i, h := range headers {
		headerLine += fmt.Sprintf(" %s%s ", whiteBg(h), strings.Repeat(" ", colWidths[i]-len(h)))
		headerLine += "┃"
	}
	fmt.Println("  " + headerLine)

	// Separator
	fmt.Println("  " + sepLine)

	// Data rows
	for _, row := range rows {
		line := "┃"
		for i, cell := range row {
			if i < len(colWidths) {
				line += fmt.Sprintf(" %s%s ", cell, strings.Repeat(" ", colWidths[i]-len(cell)))
			}
			line += "┃"
		}
		fmt.Println("  " + line)
	}

	// Bottom border
	bottomLine := strings.Replace(borderLine, "┏", "┗", 1)
	bottomLine = strings.Replace(bottomLine, "┳", "┻", 1)
	bottomLine = strings.Replace(bottomLine, "┓", "┛", 1)
	fmt.Println("  " + bottomLine)
}

// PrintKeyValue with nice formatting
func PrintKeyValue(data map[string]string) {
	for k, v := range data {
		if v == "" { v = "—" }
		fmt.Printf("  %s %s\n", fmt.Sprintf("%-18s", whiteBg(k+":")), v)
	}
}

// PrintWarning
func PrintWarning(msg string) {
	fmt.Printf("  %s %s\n", yellowBg("⚠"), msg)
}

// PrintError
func PrintError(msg string) {
	fmt.Printf("  %s %s\n", redBg("✖"), msg)
}

// PrintSuccess
func PrintSuccess(msg string) {
	fmt.Printf("  %s %s\n", greenBg("✔"), msg)
}

// ExportJSON
func ExportJSON(data map[string]interface{}, filepath string) error {
	j, err := json.MarshalIndent(data, "", "  ")
	if err != nil { return err }
	if err := os.WriteFile(filepath, j, 0644); err != nil { return err }
	fmt.Printf("✔  JSON exported to %s\n", filepath)
	return nil
}
