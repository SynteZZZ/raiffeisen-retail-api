package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	raiffeisen "github.com/SynteZZZ/raiffeisen-retail-api"
	"github.com/SynteZZZ/raiffeisen-retail-api/internal/credentialstore"
	"github.com/SynteZZZ/raiffeisen-retail-api/internal/securefile"
)

const (
	auditedUpstreamCommit = "1fad8f28d81bd0451935498e8ae6446f70013f8c"
	dateLayout            = "02.01.2006"
)

type bundle struct {
	SchemaVersion         int             `json:"schema_version"`
	Source                string          `json:"source"`
	AuditedUpstreamCommit string          `json:"audited_upstream_commit"`
	GeneratedAt           time.Time       `json:"generated_at"`
	From                  string          `json:"from"`
	To                    string          `json:"to"`
	Accounts              []exportAccount `json:"accounts"`
}

type exportAccount struct {
	ID           string              `json:"id"`
	LastFour     string              `json:"last_four"`
	Currency     string              `json:"currency"`
	BookedCount  int                 `json:"booked_count"`
	PendingCount int                 `json:"pending_count"`
	Transactions []exportTransaction `json:"transactions"`
}

type exportTransaction struct {
	ID          string    `json:"id"`
	Status      string    `json:"status"`
	Date        time.Time `json:"date"`
	Amount      string    `json:"amount"`
	Currency    string    `json:"currency"`
	Place       string    `json:"place"`
	Reference   string    `json:"reference,omitempty"`
	Description string    `json:"description,omitempty"`
	Type        string    `json:"type,omitempty"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("command failed", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	switch args[0] {
	case "credential-setup", "keychain-setup":
		if len(args) != 1 {
			return fmt.Errorf("credential-setup accepts no arguments")
		}
		return credentialstore.SetupInteractive()
	case "sync":
		return runSync(args[1:])
	case "version":
		fmt.Printf("audited upstream commit: %s\n", auditedUpstreamCommit)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runSync(args []string) error {
	now := time.Now()
	output, err := defaultOutputDirectory()
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet("sync", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	fromText := flags.String("from", now.AddDate(0, 0, -14).Format(dateLayout), "first bank date, DD.MM.YYYY")
	toText := flags.String("to", now.Format(dateLayout), "last bank date, DD.MM.YYYY")
	outputDirectory := flags.String("output", output, "private output directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	from, err := time.Parse(dateLayout, *fromText)
	if err != nil {
		return fmt.Errorf("invalid --from date: %w", err)
	}
	to, err := time.Parse(dateLayout, *toText)
	if err != nil {
		return fmt.Errorf("invalid --to date: %w", err)
	}
	if from.After(to) {
		return fmt.Errorf("--from must not be after --to")
	}
	if to.After(from.AddDate(1, 0, 0)) {
		return fmt.Errorf("date range must not exceed 12 months")
	}

	credentials, err := credentialstore.Read()
	if err != nil {
		return err
	}
	client, err := raiffeisen.NewClient()
	if err != nil {
		return fmt.Errorf("create bank client: %w", err)
	}
	if err := client.Login(); err != nil {
		return fmt.Errorf("initialize bank login: %w", err)
	}
	login, err := client.LoginFont(credentials.Username, credentials.Password)
	credentials.Password = ""
	if err != nil {
		return fmt.Errorf("bank login: %w", err)
	}
	if !login.ForceSecondLogin {
		return fmt.Errorf("bank did not request push 2FA; refusing a degraded authentication flow")
	}

	fmt.Fprintln(os.Stderr, "Approve the Raiffeisen Online login notification in Moja mBanka.")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	push, err := client.RequestLoginPush(ctx, login.Ticket, credentials.Username)
	cancel()
	credentials.Username = ""
	if err != nil {
		return fmt.Errorf("push 2FA: %w", err)
	}
	if !strings.EqualFold(push.Status, "APPROVED") {
		return fmt.Errorf("push 2FA was not approved")
	}
	if err := client.LoginUPPush(login.Ticket, push.PushRequestContent, login.GeneratedSessionID); err != nil {
		return fmt.Errorf("complete push 2FA: %w", err)
	}

	accounts, err := client.AllAccountBalance()
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}
	exportAccounts := make([]exportAccount, 0, len(accounts))
	for _, account := range accounts {
		turnover, err := client.TransactionalAccountTurnover(account.ProductCoreID, account.Number, &raiffeisen.TransactionalAccountTurnoverFilter{
			CurrencyCodeNumeric: account.CurrencyCodeNumeric,
			FromDate:            *fromText,
			ToDate:              *toText,
		})
		if err != nil {
			return fmt.Errorf("fetch booked transactions for account …%s: %w", lastFour(account.Number), err)
		}
		pending, err := client.TransactionalAccountReservedFunds(account.Number)
		if err != nil {
			return fmt.Errorf("fetch pending transactions for account …%s: %w", lastFour(account.Number), err)
		}
		exportAccounts = append(exportAccounts, buildAccountExport(account, turnover.Transactions, pending))
	}
	sort.Slice(exportAccounts, func(i, j int) bool { return exportAccounts[i].ID < exportAccounts[j].ID })

	result := bundle{
		SchemaVersion:         1,
		Source:                "Raiffeisen banka a.d. Beograd / Raiffeisen Online",
		AuditedUpstreamCommit: auditedUpstreamCommit,
		GeneratedAt:           time.Now(),
		From:                  *fromText,
		To:                    *toText,
		Accounts:              exportAccounts,
	}
	if err := securefile.WriteJSON(*outputDirectory, "transactions.json", result); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Wrote a private snapshot for %d account(s) to %s\n", len(exportAccounts), filepath.Join(*outputDirectory, "transactions.json"))
	return nil
}

func buildAccountExport(account *raiffeisen.AccountBalance, booked raiffeisen.Transactions, pending raiffeisen.ReservedTransactions) exportAccount {
	accountID := opaqueID("account", account.Number)
	transactions := make([]exportTransaction, 0, len(booked)+len(pending))
	for _, transaction := range booked {
		transactions = append(transactions, exportTransaction{
			ID:          opaqueID("booked", accountID, transaction.ID),
			Status:      "booked",
			Date:        transaction.Date,
			Amount:      transaction.Amount.String(),
			Currency:    transaction.CurrencyCode,
			Place:       transaction.Place,
			Reference:   transaction.Reference,
			Description: transaction.Description,
			Type:        string(transaction.Type),
		})
	}
	pendingOccurrences := make(map[string]int)
	for _, transaction := range pending {
		fingerprint := opaqueID("pending", accountID, transaction.Date.Format(time.RFC3339), transaction.Amount.String(), transaction.CurrencyCode, normalized(transaction.Place))
		pendingOccurrences[fingerprint]++
		transactions = append(transactions, exportTransaction{
			ID:       fmt.Sprintf("%s-%d", fingerprint, pendingOccurrences[fingerprint]),
			Status:   "pending",
			Date:     transaction.Date,
			Amount:   transaction.Amount.String(),
			Currency: transaction.CurrencyCode,
			Place:    transaction.Place,
		})
	}
	sort.SliceStable(transactions, func(i, j int) bool {
		if transactions[i].Date.Equal(transactions[j].Date) {
			return transactions[i].ID < transactions[j].ID
		}
		return transactions[i].Date.Before(transactions[j].Date)
	})
	return exportAccount{
		ID:           accountID,
		LastFour:     lastFour(account.Number),
		Currency:     account.CurrencyCode,
		BookedCount:  len(booked),
		PendingCount: len(pending),
		Transactions: transactions,
	}
}

func opaqueID(parts ...string) string {
	hash := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", hash[:16])
}

func normalized(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(value), " "))
}

func lastFour(value string) string {
	if len(value) <= 4 {
		return value
	}
	return value[len(value)-4:]
}

func defaultOutputDirectory() (string, error) {
	if runtime.GOOS == "linux" {
		state := os.Getenv("XDG_STATE_HOME")
		if state == "" || !filepath.IsAbs(state) {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve user home directory: %w", err)
			}
			state = filepath.Join(home, ".local", "state")
		}
		return filepath.Join(state, "raiffeisen-sync"), nil
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(config, "raiffeisen-sync"), nil
}

func usageError() error {
	printUsage()
	return fmt.Errorf("a command is required")
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  raiffeisen-sync credential-setup")
	fmt.Fprintln(os.Stderr, "  raiffeisen-sync sync [--from DD.MM.YYYY] [--to DD.MM.YYYY] [--output DIR]")
	fmt.Fprintln(os.Stderr, "  raiffeisen-sync version")
}
