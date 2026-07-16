package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	raiffeisen "github.com/SynteZZZ/raiffeisen-retail-api"
	"github.com/shopspring/decimal"
)

func TestBuildAccountExportDoesNotExposeAccountOrBankTransactionIDs(t *testing.T) {
	accountNumber := "265000000000001234"
	bankTransactionID := "internal-bank-id"
	account := &raiffeisen.AccountBalance{Number: accountNumber, CurrencyCode: "RSD"}
	booked := raiffeisen.Transactions{&raiffeisen.Transaction{
		ID:           bankTransactionID,
		Date:         time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC),
		Amount:       decimal.RequireFromString("-100.25"),
		CurrencyCode: "RSD",
		Place:        "SHOP",
	}}
	result := buildAccountExport(account, booked, nil)
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if strings.Contains(text, accountNumber) {
		t.Fatal("export contains the full account number")
	}
	if strings.Contains(text, bankTransactionID) {
		t.Fatal("export contains the raw bank transaction ID")
	}
	if result.LastFour != "1234" || result.BookedCount != 1 {
		t.Fatalf("unexpected export metadata: %#v", result)
	}
}

func TestRunVersionDoesNotRequireCredentials(t *testing.T) {
	if err := run([]string{"version"}); err != nil {
		t.Fatalf("run(version) error = %v", err)
	}
}
