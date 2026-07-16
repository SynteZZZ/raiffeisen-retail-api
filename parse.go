package raiffeisen

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/shopspring/decimal"
)

const bankTimeLayout = "02.01.2006 15:04:05"

func decodeDashboardPreview(r io.Reader) ([]*DashboardPreviewAccount, error) {
	var rows [][]string
	if err := json.NewDecoder(bomRemover(r)).Decode(&rows); err != nil {
		return nil, fmt.Errorf("decode dashboard response: %w", err)
	}

	accounts := make([]*DashboardPreviewAccount, 0, len(rows))
	for i, row := range rows {
		if err := requireColumns("dashboard", i, row, 18); err != nil {
			return nil, err
		}
		available, err := parseDecimal("dashboard available amount", i, row[6])
		if err != nil {
			return nil, err
		}
		reserved, err := parseDecimal("dashboard reserved amount", i, row[4])
		if err != nil {
			return nil, err
		}
		total, err := parseDecimal("dashboard total amount", i, row[17])
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, &DashboardPreviewAccount{
			Number:              row[5],
			CurrencyCode:        row[11],
			CurrencyCodeNumeric: row[10],
			AvailableAmount:     available,
			ReservedAmount:      reserved,
			TotalAmount:         total,
		})
	}
	return accounts, nil
}

func decodeAccountBalances(r io.Reader) ([]*AccountBalance, error) {
	var rows [][]string
	if err := json.NewDecoder(bomRemover(r)).Decode(&rows); err != nil {
		return nil, fmt.Errorf("decode account balance response: %w", err)
	}
	location, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		return nil, fmt.Errorf("load bank timezone: %w", err)
	}

	accounts := make([]*AccountBalance, 0, len(rows))
	for i, row := range rows {
		if err := requireColumns("account balance", i, row, 15); err != nil {
			return nil, err
		}
		available, err := parseDecimal("available amount", i, row[5])
		if err != nil {
			return nil, err
		}
		total, err := parseDecimal("total amount", i, row[4])
		if err != nil {
			return nil, err
		}
		lastAmount, err := parseOptionalDecimal("last transaction amount", i, row[6])
		if err != nil {
			return nil, err
		}
		lastDate, err := parseOptionalBankTime("last transaction date", i, row[7], location)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(row[1]) == "" || strings.TrimSpace(row[13]) == "" {
			return nil, fmt.Errorf("account balance row %d: empty account or product identifier", i)
		}
		accounts = append(accounts, &AccountBalance{
			Number:                row[1],
			Description:           row[2],
			CurrencyCode:          row[3],
			CurrencyCodeNumeric:   row[14],
			ProductCoreID:         row[13],
			AvailableAmount:       available,
			TotalAmount:           total,
			LastTransactionAmount: lastAmount,
			LastTransactionDate:   lastDate,
		})
	}
	return accounts, nil
}

func decodeTurnover(r io.Reader) (*TransactionalAccountTurnover, error) {
	var response [][][]any
	if err := json.NewDecoder(bomRemover(r)).Decode(&response); err != nil {
		return nil, fmt.Errorf("decode turnover response: %w", err)
	}
	if len(response) == 0 {
		return &TransactionalAccountTurnover{Transactions: Transactions{}}, nil
	}
	if len(response[0]) < 2 {
		return nil, fmt.Errorf("turnover response: expected transaction table at index 1")
	}
	location, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		return nil, fmt.Errorf("load bank timezone: %w", err)
	}

	rows := response[0][1]
	transactions := make(Transactions, 0, len(rows))
	seenIDs := make(map[string]struct{}, len(rows))
	for i, raw := range rows {
		row, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("turnover row %d: expected array, got %T", i, raw)
		}
		if len(row) < 14 {
			return nil, fmt.Errorf("turnover row %d: expected at least 14 columns, got %d", i, len(row))
		}
		currencyNumeric, err := stringColumn("turnover", i, row, 1)
		if err != nil {
			return nil, err
		}
		currency, err := stringColumn("turnover", i, row, 2)
		if err != nil {
			return nil, err
		}
		dateText, err := stringColumn("turnover", i, row, 3)
		if err != nil {
			return nil, err
		}
		place, err := stringColumn("turnover", i, row, 6)
		if err != nil {
			return nil, err
		}
		reference, err := stringColumn("turnover", i, row, 7)
		if err != nil {
			return nil, err
		}
		outflowText, err := stringColumn("turnover", i, row, 8)
		if err != nil {
			return nil, err
		}
		inflowText, err := stringColumn("turnover", i, row, 9)
		if err != nil {
			return nil, err
		}
		description, err := stringColumn("turnover", i, row, 11)
		if err != nil {
			return nil, err
		}
		id, err := stringColumn("turnover", i, row, 12)
		if err != nil {
			return nil, err
		}
		typeText, err := stringColumn("turnover", i, row, 13)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("turnover row %d: empty transaction ID", i)
		}
		if _, exists := seenIDs[id]; exists {
			return nil, fmt.Errorf("turnover row %d: duplicate transaction ID", i)
		}
		seenIDs[id] = struct{}{}

		outflow, err := parseDecimal("outflow", i, outflowText)
		if err != nil {
			return nil, err
		}
		inflow, err := parseDecimal("inflow", i, inflowText)
		if err != nil {
			return nil, err
		}
		if (!outflow.IsZero() && !inflow.IsZero()) || (outflow.IsZero() && inflow.IsZero()) {
			return nil, fmt.Errorf("turnover row %d: expected exactly one non-zero amount", i)
		}
		amount := inflow
		if !outflow.IsZero() {
			amount = outflow.Neg()
		}
		date, err := time.ParseInLocation(bankTimeLayout, dateText, location)
		if err != nil {
			return nil, fmt.Errorf("turnover row %d: invalid date: %w", i, err)
		}
		transactions = append(transactions, &Transaction{
			CurrencyCodeNumeric: currencyNumeric,
			CurrencyCode:        currency,
			Date:                date,
			Place:               place,
			Reference:           reference,
			Amount:              amount,
			Description:         description,
			ID:                  id,
			Type:                TransactionType(typeText),
		})
	}
	return &TransactionalAccountTurnover{Transactions: transactions}, nil
}

func decodeReservedTransactions(r io.Reader) (ReservedTransactions, error) {
	var rows [][]string
	if err := json.NewDecoder(bomRemover(r)).Decode(&rows); err != nil {
		return nil, fmt.Errorf("decode reserved transactions response: %w", err)
	}
	location, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		return nil, fmt.Errorf("load bank timezone: %w", err)
	}

	transactions := make(ReservedTransactions, 0, len(rows))
	for i, row := range rows {
		if err := requireColumns("reserved transaction", i, row, 6); err != nil {
			return nil, err
		}
		amount, err := parseDecimal("reserved amount", i, row[3])
		if err != nil {
			return nil, err
		}
		if amount.IsZero() {
			return nil, fmt.Errorf("reserved transaction row %d: zero amount", i)
		}
		date, err := time.ParseInLocation(bankTimeLayout, row[1], location)
		if err != nil {
			return nil, fmt.Errorf("reserved transaction row %d: invalid date: %w", i, err)
		}
		transactions = append(transactions, &ReservedTransaction{
			Date:                date,
			Place:               row[2],
			Amount:              amount.Neg(),
			CurrencyCodeNumeric: row[5],
			CurrencyCode:        row[4],
		})
	}
	return transactions, nil
}

func requireColumns(kind string, rowIndex int, row []string, minimum int) error {
	if len(row) < minimum {
		return fmt.Errorf("%s row %d: expected at least %d columns, got %d", kind, rowIndex, minimum, len(row))
	}
	return nil
}

func stringColumn(kind string, rowIndex int, row []any, column int) (string, error) {
	value, ok := row[column].(string)
	if !ok {
		return "", fmt.Errorf("%s row %d column %d: expected string, got %T", kind, rowIndex, column, row[column])
	}
	return value, nil
}

func parseDecimal(field string, rowIndex int, value string) (decimal.Decimal, error) {
	parsed, err := decimal.NewFromString(value)
	if err != nil {
		return decimal.Zero, fmt.Errorf("row %d %s: invalid decimal: %w", rowIndex, field, err)
	}
	return parsed, nil
}

func parseOptionalDecimal(field string, rowIndex int, value string) (decimal.Decimal, error) {
	if strings.TrimSpace(value) == "" {
		return decimal.Zero, nil
	}
	return parseDecimal(field, rowIndex, value)
}

func parseOptionalBankTime(field string, rowIndex int, value string, location *time.Location) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, nil
	}
	parsed, err := time.ParseInLocation(bankTimeLayout, value, location)
	if err != nil {
		return time.Time{}, fmt.Errorf("row %d %s: invalid date: %w", rowIndex, field, err)
	}
	return parsed, nil
}
